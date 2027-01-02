import type { GeoBatch, GeoKey, GeoUpdate } from './geo'
import {
  normalizeAppRoutingView,
  normalizeBackupDiffSummary,
  normalizeBandwidthBatchProgress,
  normalizeBandwidthBatchResult,
  normalizeBandwidthTestProgress,
  normalizeBandwidthTestResult,
  normalizeCliShimDoctorReport,
  normalizeCliShimsConfig,
  normalizeCliShimSyncResult,
  normalizeConfigOverview,
  normalizeConnectionDiagnosticsSnapshot,
  normalizeCuratedRulePack,
  normalizeCustomInbound,
  normalizeCustomNodeDelayResult,
  normalizeCustomNodeShare,
  normalizeCustomNodesImportResult,
  normalizeDelayKind,
  normalizeDesktopInstalledAppList,
  normalizeDesktopProcessList,
  normalizeDnsCompareResult,
  normalizeDnsQueryResult,
  normalizeEngines,
  normalizeExitGuardView,
  normalizeExitIp,
  normalizeFirewallDriftReport,
  normalizeFirewallSyncResult,
  normalizeFullOverridePreview,
  normalizeGroupUsage,
  normalizeHomeLayout,
  normalizeKernel,
  normalizeIosEngines,
  normalizeLanGuardView,
  normalizeLinuxTunStatus,
  normalizeMcpAuditEntry,
  normalizeMcpConfirmRequest,
  normalizeMcpStatusView,
  normalizeMcpTokenResetView,
  normalizeNetworkContext,
  normalizeNodeDetailView,
  normalizeNodeServiceProbeResults,
  normalizeOverridePreview,
  normalizePalette,
  normalizeParseNodesResult,
  normalizePersistentKillSwitchStatus,
  normalizeProcessTreeSnapshot,
  normalizeResolvedAppTarget,
  normalizeRestoreJournal,
  normalizeRuleMatchResult,
  normalizeRuleRow,
  normalizeRuntimeLogLevelResult,
  normalizeSnapshot,
  normalizeSnapshotDiffView,
  normalizeSnapshotMeta,
  normalizeSyncStatus,
  normalizeTailscaleLogoutResult,
  normalizeTailscalePingResult,
  normalizeTailscaleStatus,
  normalizeTrafficDetail,
  normalizeTrafficHistory,
  normalizeUnlockAllReport,
  normalizeInsights,
  normalizeKillSwitchEvent,
  normalizeKillSwitchStatus,
  normalizeLeakReport,
  normalizeLeakTestItemEvent,
  normalizeServiceProbeItemEvent,
  normalizeServiceProbeResults,
  normalizeWebsiteCheckTargets,
  normalizeWebsiteProbeItemEvent,
  normalizeWebsiteProbeResults,
  normalizeVisualRulesPreview,
  normalizeWifiSceneStatus,
  normalizeWinServiceStatus,
  normalizeWslInboundConfig,
  normalizeWslStatus,
  normalizeAppRuleDegradation,
  HOTKEY_ACTIONS,
  type AppInfo,
  type AppRoutingConfig,
  type AppRoutingView,
  type AppRuleDegradation,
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
  type ConfigOverview,
  type ConnectionDiagnosticsQuery,
  type ConnectionDiagnosticsSnapshotView,
  type ConnectionRuleHit,
  type CuratedRulePack,
  type CustomInbound,
  type CustomNodeDelayResult,
  type ExitGuardConfig,
  type ExitGuardView,
  type FirewallDriftReport,
  type FirewallSyncResult,
  type HomeLayoutConfig,
  type LanGuardSettings,
  type LanGuardView,
  type McpAuditEntry,
  type McpConfigUpdate,
  type McpConfirmRequest,
  type McpStatusView,
  type McpTokenResetView,
  type NetworkContext,
  type PersistentKillSwitchStatus,
  type ProcessTreeSnapshotView,
  type ResolvedAppTarget,
  type RestoreJournal,
  type UnlockAllReport,
  type WebsiteCheckTarget,
  type WebsiteProbeItemEvent,
  type WebsiteProbeResult,
  type WslInboundConfig,
  type WslStatus,
  type CustomNodeShare,
  type CustomNodesImportResult,
  type DelayKind,
  type DesktopAppSplit,
  type DesktopInstalledAppList,
  type DesktopProcessList,
  type DialerTarget,
  type DnsCompareResult,
  type DnsQueryResult,
  type DnsQueryType,
  type EnginesState,
  type FullOverridePreview,
  type GroupUsage,
  type IosEngineState,
  type IosPrepareResult,
  type IosVpnStatus,
  type ExitIpInfo,
  type HotkeyAction,
  type HotkeyBinding,
  type HotkeySettings,
  type LandingRule,
  type LinuxTunStatus,
  type NodeDetailView,
  type NodeServiceProbeResult,
  type OverridePreview,
  type PalettePreference,
  type ParseNodesResult,
  type ProfileKind,
  type ProfileNameConflictPolicy,
  type KernelChannel,
  type KernelEngine,
  type KernelSettings,
  type KernelStatus,
  type LanguagePreference,
  type Mode,
  type ProvidersResult,
  type AppMode,
  type ProviderDetail,
  type GeoFile,
  type RemoteBackup,
  type RemoteBackupDetail,
  type RuleMatchInput,
  type RuleMatchResult,
  type RulesResult,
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
  type TrafficDetailKind,
  type TrafficDetailView,
  type TrafficHistoryView,
  type TrafficRange,
  type InsightsView,
  type KillSwitchEvent,
  type KillSwitchStatus,
  type LeakReport,
  type LeakTestItemEvent,
  type ServiceProbeItemEvent,
  type ServiceProbeResult,
  type UwpApp,
  type VisualProvidersState,
  type VisualRule,
  type VisualRulesPreview,
  type WebdavSettings,
  type WebdavTestResult,
  type WebServerStatus,
  type WifiSceneSettings,
  type WifiSceneStatus,
  type WinServiceStatus,
} from './types'
import { normalizeLanguage, normalizeLocale, t } from './i18n'
import {
  normalizeFavoriteNodes,
  normalizeHomePinnedGroups,
  toPlainFavoriteNodes,
} from './proxyFilters'
import { createDemoBackend } from './demo'
import { platformFromUrl } from './ui/platform'

/** Rule rows plus the runtime-disabled keys; the keys are never persisted. */
export interface RulesSnapshot extends RulesResult {
  disabled: string[]
}

/** One finished node from the `node-test` progress event. */
export interface NodeTestEvent {
  node: string
  delay: number | null
  failed: boolean
  tested: number
  total: number
  /** Backend test run sequence number used to discard late events from cancelled/prior runs (R3). */
  run_id?: number | null
  /** How `delay` was measured (`http` or `tcping`, R10). */
  delay_kind?: DelayKind | null
}

export type TailscaleLogin =
  | { status: 'authorized' }
  | { status: 'pending', origin: string, auth_url?: string }

/** Everything the UI can ask of the Rust side. Each mutating call returns the fresh snapshot. */
export interface Backend {
  readonly live: boolean
  shell(): Promise<ShellState>
  setTheme(theme: ThemePreference): Promise<void>
  setPalette(palette: PalettePreference): Promise<void>
  /** Store the language preference and return the effective locale (R42). */
  setLanguage(language: LanguagePreference): Promise<ShellState>
  setEntry(entry: string): Promise<void>
  /** Persist per-group favorited node names and refresh the desktop tray (R7). */
  setFavoriteNodes(favoriteNodes: Record<string, string[]>): Promise<ShellState>
  /** Persist Home pinned proxy group names (R7). */
  setHomePinnedGroups(groups: string[]): Promise<ShellState>
  /** Persist Home Bento module order/visibility (`null` restores defaults, R4). */
  setHomeLayout(layout: HomeLayoutConfig | null): Promise<ShellState>
  /** Persist custom Home website connectivity probe targets (`null` restores defaults, R6). */
  setWebsiteCheckTargets(targets: WebsiteCheckTarget[] | null): Promise<ShellState>
  appInfo(): Promise<AppInfo>
  /** Open the local data directory on desktop and return its resolved path (R7). */
  openDataDir(): Promise<string>
  setAutostart(enabled: boolean): Promise<AppInfo>
  setAppBehavior(
    closeToTray: boolean,
    silentStart: boolean,
    releaseUiOnClose: boolean,
    showTraySpeed?: boolean,
    floatingWindow?: boolean,
  ): Promise<AppInfo>
  /** Toggle the Windows/Linux compact floating speed status window (R10). */
  setFloatingWindow?(enabled: boolean): Promise<AppInfo>
  /** Bring up or recreate the desktop main window (R10). */
  showMainWindow?(): Promise<void>
  /** Desktop global shortcuts and whether this platform supports them (R39). */
  hotkeySettings(): Promise<HotkeySettings>
  /** Bind one action; an empty combo clears it. A rejection names the conflict. */
  setHotkey(action: HotkeyAction, combo: string): Promise<HotkeySettings>

  kernel(): Promise<KernelStatus>
  setChannel(channel: KernelChannel): Promise<KernelStatus>
  refreshKernel(): Promise<KernelStatus>
  /** Selected/running engine plus each packaged binary's availability. */
  engines(): Promise<EnginesState>
  /** Serialized switch; rejects with the reason when the target is refused. */
  setEngine(engine: KernelEngine): Promise<Snapshot>

  /** iOS only: engines served by the embedded packet-tunnel extensions. */
  iosEngines(): Promise<IosEngineState[]>
  /** iOS only: active App Group resource version, if the host prepared one. */
  iosActiveVersion(): Promise<string | null>
  iosSelected(): Promise<KernelEngine>
  /** iOS only: stage the active profile and prepare it for both extensions. */
  iosPrepareActive(version?: string, engine?: KernelEngine): Promise<IosPrepareResult>
  /** iOS only: prepare an already staged directory (host tests/diagnostics). */
  iosPrepare(version: string, stagedDir: string, engine?: KernelEngine): Promise<IosPrepareResult>
  iosSelect(engine: KernelEngine): Promise<KernelEngine>
  iosConnect(engine: KernelEngine, version: string): Promise<void>
  iosDisconnect(): Promise<void>
  iosStatus(engine: KernelEngine): Promise<IosVpnStatus | null>
  iosReload(engine: KernelEngine): Promise<void>
  iosPrune(keeping: string[]): Promise<void>

  state(connectionDetails?: boolean, previousCatalog?: Pick<Snapshot, 'node_catalog' | 'node_catalog_revision'>): Promise<Snapshot>
  addSubscription(url: string): Promise<Snapshot>
  addLocal(name: string, content: string): Promise<Snapshot>
  /** Stage a `billow://` or `clash://` install-config deep link for confirmation (R1, R2). */
  stageInstallLink(link: string): Promise<Snapshot>
  confirmInstall(): Promise<Snapshot>
  cancelInstall(): Promise<Snapshot>
  enable(id: string): Promise<Snapshot>
  update(id: string): Promise<Snapshot>
  refresh(id: string): Promise<Snapshot>
  refreshAll(): Promise<Snapshot>
  remove(id: string): Promise<Snapshot>
  /** Deep-copy a profile into an independent editable local copy without switching active state (R3). */
  duplicateProfile(id: string): Promise<Snapshot>
  /**
   * The exports below ask where to save. They return where the file went, `''` when the user
   * closed the save window, and `null` when the page has to download the file itself.
   */
  exportProfileYaml(id: string): Promise<string>
  /** Create or update a local multi-subscription composite profile (R8). */
  compositeProfileSave(input: SaveCompositeProfileInput): Promise<Snapshot>
  /** Resynthesize a composite profile from its current member profiles (R8). */
  resyncCompositeProfile(id: string): Promise<Snapshot>
  rename(id: string, name: string): Promise<Snapshot>
  setSource(id: string, url: string): Promise<Snapshot>
  setUserAgent(id: string, userAgent: string): Promise<Snapshot>
  setInterval(id: string, hours: number): Promise<Snapshot>
  /** Replace the age identities of a subscription; an empty text clears them. */
  setAgeKey(id: string, key: string): Promise<Snapshot>
  content(id: string): Promise<string>
  saveContent(id: string, content: string): Promise<Snapshot>
  /** The YAML the kernel runs for the active profile (or would run on the next connect). */
  effectiveConfig(): Promise<string>
  /** Structured view of the same config: options per layer, list counts, masked credentials. */
  configOverview(): Promise<ConfigOverview>
  /** This machine's private LAN address, or null when it cannot be told reliably. */
  lanAddress(): Promise<string | null>
  saveOverride(id: string, text: string): Promise<Snapshot>
  /** Apply an unsaved 覆写 to the profile: merged YAML plus script `console` output. Rejects with the reason. */
  previewOverride(id: string, text: string): Promise<OverridePreview>
  /** Read-only full override pipeline preview (raw -> global -> profile -> inline -> visual rules) (R4). */
  previewFullOverridePipeline(id: string, inlineDraft?: string | null): Promise<FullOverridePreview>
  /** Persist profile display ordering (R7). */
  reorderProfiles(ids: string[]): Promise<Snapshot>
  /** Persist custom-node display ordering (R7). */
  reorderCustomNodes(ids: string[]): Promise<Snapshot>

  /** Create or update a local/remote reusable override library item (R1). */
  saveOverrideItem(input: SaveOverrideItemInput): Promise<Snapshot>
  /** Remove an override library item and detach it from profiles (R1). */
  deleteOverrideItem(id: string): Promise<Snapshot>
  /** Toggle an override library item on or off (R1). */
  setOverrideItemEnabled(id: string, enabled: boolean): Promise<Snapshot>
  /** Reorder override library items (R1). */
  reorderOverrideItems(ids: string[]): Promise<Snapshot>
  /** Attach ordered non-global override items to a profile (R1). */
  setProfileOverrides(profileId: string, overrideIds: string[]): Promise<Snapshot>
  /** Explicitly confirm a remote JS override's SHA-256 digest after preview (R1). */
  confirmOverrideScript(id: string, sha256: string): Promise<Snapshot>
  /** Preview applying one override library item (optionally allowing unconfirmed remote JS) (R1). */
  previewOverrideItem(profileId: string, itemId: string, allowUnconfirmed?: boolean): Promise<OverridePreview>
  /** Manually refresh one remote override library item (R1). */
  refreshOverrideItem(id: string): Promise<Snapshot>

  /** Replace all visual routing rules with validation (R2). */
  saveVisualRules(rules: VisualRule[]): Promise<Snapshot>
  /** Add one visual routing rule (defaults to prepend) (R2). */
  addVisualRule(rule: VisualRule, prepend?: boolean): Promise<Snapshot>
  /** Preview compiled rule lines and missing-target warnings for a profile (R2). */
  previewVisualRules(profileId: string | null, rules: VisualRule[]): Promise<VisualRulesPreview>

  /** List built-in curated rule packs (R9). */
  curatedRulePacks(): Promise<CuratedRulePack[]>
  /** Persist visual rule-providers and proxy-providers with validation (R9). */
  saveVisualProviders(state: VisualProvidersState): Promise<Snapshot>
  /** Install, update, or remove a built-in curated rule pack with a routing policy (R9). */
  applyCuratedRulePack(packId: string, policy: string, enabled: boolean): Promise<Snapshot>

  /** List bounded local configuration snapshots (optionally filtered by profile id) (R3). */
  listSnapshots(profileId?: string | null): Promise<SnapshotMeta[]>
  /** Create an explicit manual checkpoint snapshot with optional note (R3). */
  createManualSnapshot(scope: string, profileId?: string | null, note?: string | null): Promise<SnapshotMeta>
  /** Read snapshot text vs current text for diff comparison (R3). */
  snapshotDiff(id: string): Promise<SnapshotDiffView>
  /** Reversibly roll back to a snapshot (captures a ManualRollback snapshot first) (R3). */
  rollbackSnapshot(id: string): Promise<Snapshot>
  /** Delete one snapshot by id (R3). */
  deleteSnapshot(id: string): Promise<boolean>
  /** Clear snapshots globally or for one scope (R3). */
  clearSnapshots(scope?: string | null): Promise<number>

  /** Windows optional background service mode status & lifecycle (R4). */
  winServiceStatus(): Promise<WinServiceStatus>
  installWinService(): Promise<WinServiceStatus>
  repairWinService(): Promise<WinServiceStatus>
  restartWinService(): Promise<WinServiceStatus>
  uninstallWinService(): Promise<WinServiceStatus>

  /** Cross-platform Wi-Fi / SSID scene automation status & controls (R5). */
  wifiSceneStatus(): Promise<WifiSceneStatus>
  setWifiSceneSettings(settings: WifiSceneSettings): Promise<WifiSceneStatus>
  requestWifiScenePermission(openSettings?: boolean): Promise<WifiSceneStatus>

  /** Preview URI/Base64/YAML custom-node input without persisting. */
  previewCustomNodesImport(raw: string): Promise<ParseNodesResult>
  /** Import one or more custom nodes with an optional default dialer target. */
  importCustomNodes(raw: string, dialer?: DialerTarget | null): Promise<CustomNodesImportResult>
  /** Create or update one custom node (simple SOCKS5/HTTP form or raw YAML snippet). */
  saveCustomNode(input: SaveCustomNodeInput): Promise<Snapshot>
  /** Remove a custom node by id. */
  deleteCustomNode(id: string): Promise<Snapshot>
  /** Enable or disable a custom node without removing it. */
  setCustomNodeEnabled(id: string, enabled: boolean): Promise<Snapshot>
  /** Toggle subscription overlay injection on or off (R4). */
  setCustomNodesOverlay(enabled: boolean): Promise<Snapshot>
  /** Replace landing routing rules and master rule toggle (R6). */
  saveLandingRules(rulesEnabled: boolean, rules: LandingRule[]): Promise<Snapshot>
  /** Activate managed zero-YAML pure custom-node profile (R5). */
  useCustomProfile(): Promise<Snapshot>
  /** Probe latency of one custom node directly through the running kernel (R7). */
  testCustomNode(id: string): Promise<CustomNodeDelayResult>
  /** Probe latency of all enabled custom nodes through the running kernel (R7). */
  testAllCustomNodes(): Promise<CustomNodeDelayResult[]>
  /** Export a standard share URI and raw YAML for one custom node (R7). */
  exportNodeShare(id: string): Promise<CustomNodeShare>

  connect(): Promise<Snapshot>
  disconnect(): Promise<Snapshot>
  setSystemProxy(enabled: boolean): Promise<Snapshot>
  setTun(enabled: boolean): Promise<Snapshot>
  setMode(mode: Mode): Promise<Snapshot>
  exclude(pkg: string): Promise<Snapshot>
  include(pkg: string): Promise<Snapshot>
  /** Replace one access-control mode's app list and make that mode current. */
  setAppRules(mode: AppMode, packages: string[]): Promise<Snapshot>
  /** Enumerate running desktop processes for per-app split routing (R6). */
  listDesktopProcesses(): Promise<DesktopProcessList>
  /** Scan installed desktop applications with async caching & graceful degradation (R8). */
  listDesktopInstalledApps(forceRefresh?: boolean): Promise<DesktopInstalledAppList>
  /** Save and apply desktop per-app / per-process split routing rules (R6). */
  setDesktopAppSplit(split: DesktopAppSplit): Promise<Snapshot>
  /** Read text from the native system clipboard (WKWebView fallback, R4/R8). */
  readSystemClipboard(): Promise<string>
  /** Read-only parameter details and share URI for any subscription, provider, or custom node (R2). */
  nodeDetail(name: string): Promise<NodeDetailView>

  selectNode(group: string, node: string): Promise<Snapshot>
  /** Release a fixed `url-test` / `fallback` group back to its own strategy (R28). */
  unfixGroup(group: string): Promise<Snapshot>
  testGroup(group: string): Promise<Snapshot>
  testAll(): Promise<Snapshot>
  tailscaleLogin(node: string, check: boolean, openOrigin?: string): Promise<TailscaleLogin>
  tailscaleStatus(node: string): Promise<TailscaleStatus>
  tailscalePing(node: string, target: string): Promise<TailscalePingResult>
  tailscaleLogout(node: string): Promise<TailscaleLogoutResult>
  testNode(node: string): Promise<Snapshot>
  /** Retest only currently failed/timed-out nodes globally or inside one group (R3). */
  testFailedNodes(group?: string | null): Promise<Snapshot>
  /** Cancel any in-flight node latency test; returns true when an active test was signalled (R3). */
  cancelNodeTest(): Promise<boolean>
  /** Subscribes to per-node progress while a node test runs. Returns an unsubscribe callback. */
  onNodeTest(handler: (event: NodeTestEvent) => void): Promise<() => void>

  closeConnection(id: string | null): Promise<Snapshot>
  /** Close every active connection (`null`) or exactly these ids; failures land in `notice` (R30). */
  closeConnections(ids: string[] | null): Promise<Snapshot>
  /** Export filtered active/closed connections CSV or JSON to a native file (or null in browser demo) (R1). */
  exportConnections(filename: string, content: string): Promise<string | null>
  /** Resolve `name` through the kernel's live DNS config (R31); failures come back in `error`. */
  dnsQuery(name: string, qtype: DnsQueryType): Promise<DnsQueryResult>
  /** Side-by-side direct (proxy-bypassing) vs proxy/kernel DNS comparison query (R7). */
  dnsCompareQuery(name: string, qtype: DnsQueryType, directServer?: string | null): Promise<DnsCompareResult>
  /** Query the exit IP through the local mixed port (R40); rejects with the reason. */
  exitIp(signal?: AbortSignal): Promise<ExitIpInfo>
  /** Turn the optional automatic exit IP query on or off (R40); off by default. */
  setExitIpAuto(enabled: boolean): Promise<AppInfo>
  /** Aggregated traffic history for a range (R43); the switch and rows come back together. */
  trafficHistory(range: TrafficRange, from?: string | null, to?: string | null): Promise<TrafficHistoryView>
  /** Turn traffic recording on or off (R43); off keeps the existing rows. */
  setTrafficRecording(enabled: boolean): Promise<AppInfo>
  /** Delete every recorded row, insights and links included; recording may continue afterwards. */
  clearTrafficHistory(): Promise<void>
  /** Export traffic stats CSV/JSON to a native file (returns saved path) or null in browser/demo mode (R8). */
  exportTrafficStats(filename: string, content: string): Promise<string | null>

  /**
   * Service availability (R1) through the current exit, or through one node
   * when `node` is given and per-node checks are on. A group check is the
   * caller looping node by node. Rejects when disconnected or busy.
   */
  serviceProbe(node?: string | null, services?: string[] | null, runId?: number | null): Promise<ServiceProbeResult[]>
  /** Concurrent multi-node service availability check using up to 3 `BILLOW-PROBE*` slots (R8). */
  serviceProbeGroup(nodes: string[], services?: string[] | null, runId?: number | null): Promise<NodeServiceProbeResult[]>
  /** Stop the running service or leak check; false when nothing was running. */
  cancelServiceProbe(): Promise<boolean>
  /** Progressive `service-probe-item` stream emitted as each service check completes. */
  onServiceProbeItem?(handler: (event: ServiceProbeItemEvent) => void): Promise<() => void>
  /** On-demand concurrent website connectivity check through the active proxy (R6). */
  websiteProbe?(targets?: WebsiteCheckTarget[] | null, runId?: number | null): Promise<WebsiteProbeResult[]>
  /** Cancel an in-flight website connectivity check (R6). */
  cancelWebsiteProbe?(): Promise<boolean>
  /** Progressive `website-probe-item` stream emitted as each website check completes (R6). */
  onWebsiteProbeItem?(handler: (event: WebsiteProbeItemEvent) => void): Promise<() => void>
  /** On-demand bounded speed test (idle latency, download, upload) through the current exit or a specific node. */
  bandwidthTest(options?: BandwidthTestOptions): Promise<BandwidthTestResult>
  /**
   * Cancel the speed test with this `testId`, also when it has not reached the backend yet;
   * without one, whichever is running. True when a running test was signalled (R8).
   */
  cancelBandwidthTest(testId?: string | null): Promise<boolean>
  /** Progressive `bandwidth-test-progress` stream emitted during an active bandwidth test (R8). */
  onBandwidthTestProgress?(handler: (event: BandwidthTestProgress) => void): Promise<() => void>
  /** Bounded sequential multi-node bandwidth speed-test queue (R10). */
  bandwidthTestBatch?(options: BandwidthBatchOptions): Promise<BandwidthBatchResult>
  /** Cancel an active multi-node bandwidth speed-test queue (R10). */
  cancelBandwidthTestBatch?(batchId?: string | null): Promise<boolean>
  /** Progressive `bandwidth-batch-progress` stream emitted during a batch bandwidth test (R10). */
  onBandwidthBatchProgress?(handler: (event: BandwidthBatchProgress) => void): Promise<() => void>
  /**
   * DNS / IPv6 / WebRTC leak test (R2, R7.5), measured on every platform. Candidates
   * matter only under the desktop system proxy; `null` means no WebView WebRTC
   * (the backend then runs a direct STUN Binding).
   */
  leakTest(webrtcCandidates: string[] | null, runId?: number | null): Promise<LeakReport>
  /** Progressive `leak-test-item` stream emitted as exit IP / DNS / IPv6 / WebRTC finish. */
  onLeakTestItem?(handler: (event: LeakTestItemEvent) => void): Promise<() => void>
  /** Optional ASN / type / risk lookup on the exit IP card (R3). */
  setExitIpDetails(enabled: boolean): Promise<AppInfo>
  /** Static insecure node marks in the node catalog (R4). */
  setInsecureNodeMarks(enabled: boolean): Promise<AppInfo>
  /** Per-app / per-domain recording alongside the traffic history (R7). */
  setTrafficInsights(enabled: boolean): Promise<AppInfo>
  /** Today's usage card on Home (R7). */
  setHomeTodayUsage(enabled: boolean): Promise<AppInfo>
  /** App and domain rows for a range (R7). */
  trafficInsights(range: TrafficRange, from?: string | null, to?: string | null): Promise<InsightsView>
  /** One app, domain or node: totals, daily trend and the related rows of the other two kinds. */
  trafficDetail(
    kind: TrafficDetailKind,
    name: string,
    from?: string | null,
    to?: string | null,
  ): Promise<TrafficDetailView>
  /** Delete the insight rows and their links; the traffic history stays. */
  clearTrafficInsights(): Promise<void>
  /** Kill Switch preference, platform support and current block (R5). */
  killSwitchStatus(): Promise<KillSwitchStatus>
  /** Rejects with the reason when the platform cannot block. */
  setKillSwitch(enabled: boolean, allowLan?: boolean | null): Promise<Snapshot>
  /** 恢复网络: lift the Kill Switch block and disconnect (R5). */
  restoreNetwork(): Promise<Snapshot>
  /** Automatic test / timeout hiding options of one profile (R6). */
  setProfileAutoOptions(id: string, autoTest: boolean, autoHideTimeouts: boolean, hideThreshold: number): Promise<Snapshot>
  /** Show every node the timeout rule hid in this profile again (R6). */
  restoreAutoHidden(id: string): Promise<Snapshot>
  /** `kill-switch-blocking` push event (R5). */
  onKillSwitchBlocking?(handler: (event: KillSwitchEvent) => void): Promise<() => void>

  rules(): Promise<RulesSnapshot>
  setRuleDisabled(key: string, disabled: boolean): Promise<RulesSnapshot>
  /** Atomically re-enable all temporarily disabled rules with a single kernel hot reload (R6). */
  restoreAllDisabledRules(): Promise<RulesSnapshot>
  /** Read-only static rule match evaluation against live rules and cached rule-sets. */
  matchRule(input: RuleMatchInput): Promise<RuleMatchResult>
  /** Whether current traffic can pass through this proxy group in rule mode (R9). */
  groupUsage(group: string): Promise<GroupUsage>
  /** Id of the custom rule a connection matched; null when it cannot be attributed to one (R10). */
  matchCustomRule(hit: ConnectionRuleHit): Promise<string | null>
  providers(): Promise<ProvidersResult>
  providerAction(kind: 'proxy' | 'rule', name: string, action: 'update' | 'healthcheck'): Promise<void>
  upgradeGeo(keys: GeoKey[], jsdelivrOnce: boolean, progress: (item: GeoUpdate) => void): Promise<GeoBatch>
  /** Opens the Windows UWP loopback exemption tool. */
  openUwpTool(): Promise<void>
  /** Lists installed Windows UWP / AppContainer apps with loopback exemption state. */
  listUwpApps(): Promise<UwpApp[]>
  /** Saves the desired exempted Windows UWP PackageFamilyNames. */
  saveUwpExemptions(familyNames: string[]): Promise<UwpApp[]>
  /** Check Linux `/dev/net/tun` accessibility and kernel network capabilities (R4). */
  linuxTunStatus(): Promise<LinuxTunStatus>
  /** Attempt graphical `pkexec setcap` elevation for Linux TUN and recheck status (R4). */
  authorizeLinuxTun(): Promise<LinuxTunStatus>
  /** Nodes of a proxy provider or rules of a rule provider. */
  /** A query filters a rule set's full content, beyond the rows a plain preview carries. */
  providerDetail(kind: 'proxy' | 'rule', name: string, query?: string): Promise<ProviderDetail>
  /** GEO database files the kernel loads, with size and modification time. */
  geoFiles(): Promise<GeoFile[]>
  flushCache(which: 'fakeip' | 'dns' | 'smart', profileId?: string): Promise<Snapshot>
  /** Stop and respawn the kernel with the running config; takeover and mode come back (R35). */
  restartKernel(): Promise<Snapshot>
  /** `PUT /debug/gc`; the kernel serves it only at log level debug (R35). */
  gcKernel(): Promise<void>
  clearLogs(): Promise<Snapshot>
  /** Persist and hot-switch the kernel log level without a full reload when supported (R8). */
  setRuntimeLogLevel(level: RuntimeLogLevel): Promise<RuntimeLogLevelResult>
  exportLogs(content: string): Promise<string>
  clearNotice(): Promise<Snapshot>
  saveSettings(settings: KernelSettings): Promise<Snapshot>
  syncTray(): Promise<void>

  /** Write a versioned backup file (plaintext v1 or encrypted v2) and return its full path (R38, R9). */
  exportBackup(passphrase?: string | null): Promise<string>
  /** Inspect a local backup text without restoring; reads outer metadata without passphrase (R9). */
  inspectBackupText(text: string, passphrase?: string | null): Promise<RemoteBackupDetail>
  /** Compute sanitized category-level diff between local state and a local backup file (R7). */
  diffBackupText(text: string, passphrase?: string | null): Promise<BackupDiffSummary>
  /** Replace all state or selected categories from backup text; captures a local snapshot first (R38, R7, R9). */
  restoreBackup(
    text: string,
    passphrase?: string | null,
    categories?: BackupCategory[] | null,
    profileConflict?: ProfileNameConflictPolicy | null,
  ): Promise<Snapshot>
  webdavSettings(): Promise<WebdavSettings>
  setWebdav(url: string, username: string, password: string): Promise<WebdavSettings>
  /** Forget the WebDAV account on this device; cloud files stay. */
  clearWebdav(): Promise<WebdavSettings>
  /** Test the WebDAV folder; only a success marks it usable. */
  testWebdav(): Promise<WebdavTestResult>
  /** Upload the current state by hand (optionally encrypted); returns the remote file name (R45, R9). */
  uploadBackup(passphrase?: string | null): Promise<string>
  listRemoteBackups(): Promise<RemoteBackup[]>
  restoreRemoteBackup(
    name: string,
    passphrase?: string | null,
    categories?: BackupCategory[] | null,
    profileConflict?: ProfileNameConflictPolicy | null,
  ): Promise<Snapshot>
  /** Read what a cloud backup holds without restoring it; decrypts when passphrase is supplied (R9). */
  inspectRemoteBackup(name: string, passphrase?: string | null): Promise<RemoteBackupDetail>
  /** Download and compute sanitized category-level diff against a remote WebDAV backup (R7). */
  diffRemoteBackup(name: string, passphrase?: string | null): Promise<BackupDiffSummary>
  /** Delete one cloud backup; only a user action calls this (R45). */
  deleteRemoteBackup(name: string): Promise<void>
  /** Delete every Billow backup in the cloud folder; resolves to how many went. */
  deleteAllRemoteBackups(): Promise<number>

  /** WebDAV bidirectional automatic cloud sync status, settings, OS keystore passphrase & conflict resolution (R6). */
  webdavSyncStatus(): Promise<SyncStatus>
  setWebdavSyncSettings(
    enabled: boolean,
    intervalMins: number,
    maxRemote: number,
    encrypted: boolean,
  ): Promise<SyncStatus>
  setWebdavSyncPassphrase(passphrase: string): Promise<SyncStatus>
  clearWebdavSyncPassphrase(): Promise<SyncStatus>
  triggerWebdavSync(passphrase?: string | null): Promise<SyncStatus>
  resolveWebdavSyncConflict(
    resolution: SyncConflictResolution,
    passphrase?: string | null,
  ): Promise<SyncStatus>

  onChange(handler: (snapshot: Snapshot) => void): Promise<() => void>
  /** Desktop tray asks the window to open a page or the add-profile dialog. */
  onTrayNavigate?(handler: (target: string) => void): Promise<() => void>
  /** Wi-Fi scene status push event (R5). */
  onWifiSceneChanged?(handler: (status: WifiSceneStatus) => void): Promise<() => void>
  /** WebDAV auto-sync status / conflict push event (R6). */
  onSyncStateChanged?(handler: (status: SyncStatus) => void): Promise<() => void>
  /** Shell state push event (e.g. after auto-sync pull restores favorites/pinned groups) (R6, R7). */
  onShellChanged?(handler: (shell: ShellState) => void): Promise<() => void>

  // --- R3: Per-Application Fine-Grained Routing & Split-Lanes ---
  getAppRouting?(): Promise<AppRoutingView>
  setAppRouting?(config: AppRoutingConfig): Promise<Snapshot>
  resolveAppFile?(path: string): Promise<ResolvedAppTarget>
  appRuleDegradations?(): Promise<AppRuleDegradation[]>
  snapshotStaticAppProxy?(nodeName: string, alias?: string | null, sourceProfile?: string | null): Promise<Snapshot>

  // --- R4 & R5: Custom Local Inbounds, WSL 2 Proxy & Windows Firewall ---
  getCustomInbounds?(): Promise<CustomInbound[]>
  setCustomInbounds?(inbounds: CustomInbound[]): Promise<Snapshot>
  getWslProxy?(): Promise<WslInboundConfig>
  setWslProxy?(config: WslInboundConfig): Promise<Snapshot>
  wslProxyStatus?(): Promise<WslStatus>
  syncInboundFirewall?(): Promise<FirewallSyncResult>
  detectInboundFirewallDrift?(): Promise<FirewallDriftReport>

  // --- R7: LAN Exposure Guard & Live Network Context ---
  getLanGuard?(): Promise<LanGuardView>
  setLanGuard?(settings: LanGuardSettings): Promise<LanGuardView>
  networkContext?(): Promise<NetworkContext>
  onLanGuardChanged?(handler: (view: LanGuardView) => void): Promise<() => void>

  // --- R8: Windows Persistent WFP Kill Switch & Emergency Unlock All ---
  persistentKillSwitchStatus?(): Promise<PersistentKillSwitchStatus>
  syncPersistentKillSwitch?(): Promise<PersistentKillSwitchStatus>
  emergencyUnlockAll?(): Promise<UnlockAllReport>

  // --- R9: AI & Exit Risk Guard + Desktop Native Notifications ---
  exitGuardStatus?(): Promise<ExitGuardView>
  setExitGuardConfig?(config: ExitGuardConfig): Promise<ExitGuardView>
  exitGuardCheckNow?(ruleId?: string | null): Promise<ExitGuardView>
  exitGuardAdoptBaseline?(ruleId: string): Promise<ExitGuardView>
  exitGuardPause?(ruleId?: string | null, durationSecs?: number | null): Promise<ExitGuardView>
  exitGuardResume?(ruleId?: string | null): Promise<ExitGuardView>
  testDesktopNotification?(): Promise<void>
  onExitGuardChanged?(handler: (view: ExitGuardView) => void): Promise<() => void>

  // --- R10: Connection Diagnostics & Process Tree ---
  connectionDiagnostics?(query?: ConnectionDiagnosticsQuery | null): Promise<ConnectionDiagnosticsSnapshotView>
  clearConnectionDiagnostics?(): Promise<boolean>
  processTree?(filter?: string | null, onlyWithConnections?: boolean): Promise<ProcessTreeSnapshotView>

  // --- R12: Sanitized Plaintext Export & Restore Journal ---
  exportSanitizedPlaintext?(): Promise<string | null>
  restoreJournalStatus?(): Promise<RestoreJournal | null>

  // --- R6: CLI Shims ---
  getCliShims?(): Promise<CliShimsConfig>
  setCliShims?(config: CliShimsConfig): Promise<CliShimsConfig>
  runCliShimSync?(): Promise<CliShimSyncResult>
  runCliShimDoctor?(): Promise<CliShimDoctorReport>
  onCliShimsChanged?(handler: (config: CliShimsConfig) => void): Promise<() => void>

  // --- R11: MCP Server & Interactive Confirmation ---
  mcpStatus?(): Promise<McpStatusView>
  setMcpConfig?(config: McpConfigUpdate): Promise<McpStatusView>
  mcpResetToken?(): Promise<McpTokenResetView>
  mcpAuditLogs?(limit?: number | null): Promise<McpAuditEntry[]>
  mcpRespondConfirmation?(requestId: string, approved: boolean): Promise<boolean>
  mcpPendingConfirmations?(): Promise<McpConfirmRequest[]>
  onMcpStatusChanged?(handler: (status: McpStatusView) => void): Promise<() => void>
  onMcpConfirmRequest?(handler: (req: McpConfirmRequest) => void): Promise<() => void>
}

export function normalizeNodeTest(raw: unknown): NodeTestEvent {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const delay =
    typeof value.delay === 'number' && Number.isFinite(value.delay) ? value.delay : null
  const runId =
    typeof value.run_id === 'number' && Number.isFinite(value.run_id) && value.run_id >= 0
      ? value.run_id
      : null
  const failed = Boolean(value.failed)
  const delayKind = !failed && delay !== null ? normalizeDelayKind(value.delay_kind) : null
  return {
    node: typeof value.node === 'string' ? value.node : '',
    delay,
    failed,
    tested: typeof value.tested === 'number' ? value.tested : 0,
    total: typeof value.total === 'number' ? value.total : 0,
    run_id: runId,
    ...(delayKind ? { delay_kind: delayKind } : {}),
  }
}

export function inTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

/**
 * Normalize an optional backup write passphrase fail-closed (R9):
 * `undefined`/`null` means plaintext v1, non-empty string means encrypted v2,
 * and an explicit empty string `''` is rejected instead of silently downgrading to plaintext.
 */
export function normalizeBackupWritePassphrase(passphrase?: string | null): string | null {
  if (passphrase === undefined || passphrase === null) return null
  if (passphrase === '') throw new Error('请输入备份口令后再加密')
  return passphrase
}

export function normalizeWebdav(raw: unknown): WebdavSettings {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  return {
    url: typeof value.url === 'string' ? value.url : '',
    username: typeof value.username === 'string' ? value.username : '',
    password: typeof value.password === 'string' ? value.password : '',
    folder: typeof value.folder === 'string' && value.folder ? value.folder : null,
    available: Boolean(value.available),
  }
}

export function normalizeRemoteBackupDetail(raw: unknown): RemoteBackupDetail {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const text = (field: unknown) => (typeof field === 'string' ? field : '')
  const count = (field: unknown) => (typeof field === 'number' && Number.isFinite(field) ? field : 0)
  const profiles = Array.isArray(value.profiles) ? value.profiles : []
  return {
    name: text(value.name),
    encrypted: Boolean(value.encrypted),
    app_version: text(value.app_version),
    platform: text(value.platform),
    device: text(value.device),
    created_ms: count(value.created_ms),
    size: count(value.size),
    profiles: profiles.map((entry) => {
      const item = entry && typeof entry === 'object' ? (entry as Record<string, unknown>) : {}
      const kind: ProfileKind =
        item.kind === 'subscription'
          ? 'subscription'
          : item.kind === 'composite'
            ? 'composite'
            : 'local'
      return {
        name: text(item.name),
        kind,
        active: Boolean(item.active),
      }
    }),
    override_count: count(value.override_count),
    visual_rule_count: count(value.visual_rule_count),
    visual_provider_count: count(value.visual_provider_count),
    custom_node_count: count(value.custom_node_count),
  }
}

export function normalizeRemoteBackup(raw: unknown): RemoteBackup {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const name = typeof value.name === 'string' ? value.name : ''
  const encrypted =
    typeof value.encrypted === 'boolean'
      ? value.encrypted
      : name.startsWith('billow-backup-enc-')
  return {
    name,
    device: typeof value.device === 'string' ? value.device : '',
    modified: typeof value.modified === 'string' ? value.modified : null,
    size: typeof value.size === 'number' && Number.isFinite(value.size) ? value.size : null,
    encrypted,
  }
}

function isHotkeyAction(value: unknown): value is HotkeyAction {
  return typeof value === 'string' && (HOTKEY_ACTIONS as readonly string[]).includes(value)
}

export function normalizeHotkeys(raw: unknown): HotkeySettings {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const rawBindings = Array.isArray(value.bindings) ? value.bindings : []
  const bindings: HotkeyBinding[] = []
  for (const entry of rawBindings) {
    const item = entry && typeof entry === 'object' ? (entry as Record<string, unknown>) : {}
    if (!isHotkeyAction(item.action) || typeof item.combo !== 'string' || !item.combo) continue
    bindings.push({
      action: item.action,
      combo: item.combo,
      active: Boolean(item.active),
      error: typeof item.error === 'string' ? item.error : null,
    })
  }
  return {
    available: Boolean(value.available),
    reason: typeof value.reason === 'string' ? value.reason : null,
    platform: typeof value.platform === 'string' ? value.platform : '',
    bindings,
  }
}

export interface WebBackendOptions {
  onUnauthorized?: () => void
}

export class WebAuthError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'WebAuthError'
    this.status = status
  }
}

interface RpcTransport {
  call<T>(command: string, args?: Record<string, unknown>): Promise<T>
  listen(event: string, handler: (payload: unknown) => void): Promise<() => void>
  upgradeGeo(keys: GeoKey[], jsdelivrOnce: boolean, onProgress: (item: GeoUpdate) => void): Promise<GeoBatch>
}

async function parseResponseBody(res: Response): Promise<unknown> {
  if (res.status === 204) return undefined
  if (typeof res.text === 'function') {
    const text = await res.text()
    if (!text) return undefined
    try {
      return JSON.parse(text)
    } catch {
      return text
    }
  }
  if (typeof res.json === 'function') {
    return res.json()
  }
  return undefined
}

function extractErrorMessage(body: unknown, status: number): string {
  if (body && typeof body === 'object') {
    const err = (body as Record<string, unknown>).error
    if (typeof err === 'string' && err.trim()) return err
  }
  if (typeof body === 'string' && body.trim()) return body.trim()
  return `HTTP ${status}`
}

/** True when URL query explicitly requests demo or platform preview mode (`?demo=` / `?platform=`). */
export function hasUrlDemoOverride(search?: string): boolean {
  const raw = search ?? (typeof window !== 'undefined' ? window.location?.search ?? '' : '')
  if (!raw) return false
  const params = new URLSearchParams(raw)
  return params.has('demo') || params.has('platform')
}

/**
 * Probe same-origin `GET /api/auth/status` to detect standalone `billow-server`.
 * Never probes inside Tauri or when `?demo=` / `?platform=` preview overrides are present.
 */
export async function probeWebServer(timeoutMs = 2500): Promise<WebServerStatus | null> {
  if (inTauri()) return null
  if (typeof window === 'undefined' || typeof fetch !== 'function') return null
  if (hasUrlDemoOverride()) return null

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null
  try {
    const res = await fetch('/api/auth/status', {
      method: 'GET',
      cache: 'no-store',
      credentials: 'same-origin',
      signal: controller?.signal,
    })
    if (!res.ok) return null
    const body = await parseResponseBody(res)
    if (!body || typeof body !== 'object') return null
    const record = body as Record<string, unknown>
    if (record.mode !== 'server'
      || typeof record.auth_required !== 'boolean'
      || typeof record.authenticated !== 'boolean') return null
    return {
      mode: 'server',
      auth_required: record.auth_required,
      authenticated: record.authenticated,
      version: typeof record.version === 'string' ? record.version : '',
      edition: typeof record.edition === 'string' ? record.edition : '',
      ...(typeof record.listen === 'string' ? { listen: record.listen } : {}),
      ...(typeof record.host_os === 'string' ? { host_os: record.host_os } : {}),
      ...(typeof record.host_arch === 'string' ? { host_arch: record.host_arch } : {}),
    }
  } catch {
    return null
  } finally {
    if (timer !== null) clearTimeout(timer)
  }
}

export async function loginWebServer(secret: string): Promise<void> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ secret }),
  })
  const body = await parseResponseBody(res).catch(() => undefined)
  if (!res.ok) {
    throw new WebAuthError(extractErrorMessage(body, res.status), res.status)
  }
  if (!body || typeof body !== 'object' || (body as Record<string, unknown>).authenticated !== true) {
    throw new WebAuthError('登录失败，请稍后重试', 502)
  }
}

export async function logoutWebServer(): Promise<void> {
  const res = await fetch('/api/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
  })
  if (!res.ok) {
    const body = await parseResponseBody(res).catch(() => undefined)
    throw new WebAuthError(extractErrorMessage(body, res.status), res.status)
  }
}

function createRpcBackend(transport: RpcTransport): Backend {
  let nextExitRunId = Date.now() * 1000
  const call = <T>(command: string, args?: Record<string, unknown>): Promise<T> =>
    transport.call<T>(command, args)
  /** `null`: the user closed the save window. */
  const saved = async (command: string, args?: Record<string, unknown>): Promise<string> =>
    (await call<string | null>(command, args)) ?? ''
  const snap = async (command: string, args?: Record<string, unknown>) =>
    normalizeSnapshot(await call<unknown>(command, args))
  const kern = async (command: string, args?: Record<string, unknown>) =>
    normalizeKernel(await call<unknown>(command, args))
  const rules = async (command: string, args?: Record<string, unknown>): Promise<RulesSnapshot> => {
    const raw = await call<RulesResult & { disabled?: unknown }>(command, args)
    return {
      rules: Array.isArray(raw.rules) ? raw.rules.map(normalizeRuleRow) : [],
      error: raw.error ?? null,
      disabled: Array.isArray(raw.disabled)
        ? raw.disabled.filter((key): key is string => typeof key === 'string')
        : [],
    }
  }
  const shellInfo = (raw: {
    theme?: unknown
    palette?: unknown
    last_entry?: unknown
    language?: unknown
    locale?: unknown
    favorite_nodes?: unknown
    home_pinned_groups?: unknown
    home_layout?: unknown
    website_check_targets?: unknown
    floating_window?: unknown
    server_mode?: unknown
  }): ShellState => ({
    theme: raw.theme === 'light' || raw.theme === 'dark' ? raw.theme : 'system',
    palette: normalizePalette(raw.palette),
    last_entry: typeof raw.last_entry === 'string' ? raw.last_entry : 'home',
    language: normalizeLanguage(raw.language),
    locale: normalizeLocale(raw.locale),
    favorite_nodes: toPlainFavoriteNodes(normalizeFavoriteNodes(raw.favorite_nodes)),
    home_pinned_groups: normalizeHomePinnedGroups(raw.home_pinned_groups),
    home_layout: normalizeHomeLayout(raw.home_layout),
    website_check_targets: normalizeWebsiteCheckTargets(raw.website_check_targets),
    ...(typeof raw.floating_window === 'boolean' ? { floating_window: raw.floating_window } : {}),
    ...(typeof raw.server_mode === 'boolean' ? { server_mode: raw.server_mode } : {}),
  })

  return {
    live: true,
    async shell() {
      return shellInfo(await call<Record<string, unknown>>('shell_state'))
    },
    async setTheme(theme) {
      await call('set_theme', { theme })
    },
    async setPalette(palette) {
      await call('set_palette', { palette })
    },
    async setLanguage(language) {
      return shellInfo(await call<Record<string, unknown>>('set_language', { language }))
    },
    async setEntry(entry) {
      await call('set_last_entry', { entry })
    },
    async setFavoriteNodes(favoriteNodes) {
      return shellInfo(
        await call<Record<string, unknown>>('set_favorite_nodes', { favoriteNodes }),
      )
    },
    async setHomePinnedGroups(groups) {
      return shellInfo(
        await call<Record<string, unknown>>('set_home_pinned_groups', { groups }),
      )
    },
    async setHomeLayout(layout) {
      return shellInfo(
        await call<Record<string, unknown>>('set_home_layout', { layout }),
      )
    },
    async setWebsiteCheckTargets(targets) {
      return shellInfo(
        await call<Record<string, unknown>>('set_website_check_targets', { targets }),
      )
    },
    appInfo: () => call<AppInfo>('app_info'),
    openDataDir: () => call<string>('open_data_dir'),
    setAutostart: (enabled) => call<AppInfo>('set_autostart', { enabled }),
    setAppBehavior: (closeToTray, silentStart, releaseUiOnClose, showTraySpeed, floatingWindow) =>
      call<AppInfo>('set_app_behavior', {
        closeToTray,
        silentStart,
        releaseUiOnClose,
        showTraySpeed: typeof showTraySpeed === 'boolean' ? showTraySpeed : null,
        floatingWindow: typeof floatingWindow === 'boolean' ? floatingWindow : null,
      }),
    setFloatingWindow: (enabled) => call<AppInfo>('set_floating_window', { enabled }),
    showMainWindow: async () => {
      await call<void>('show_main_window')
    },
    hotkeySettings: async () => normalizeHotkeys(await call<unknown>('hotkey_settings')),
    setHotkey: async (action, combo) =>
      normalizeHotkeys(await call<unknown>('set_hotkey', { action, combo })),

    kernel: () => kern('kernel_state'),
    setChannel: (channel) => kern('set_kernel_channel', { channel }),
    refreshKernel: () => kern('refresh_kernel'),
    engines: async () => normalizeEngines(await call<unknown>('kernel_engines')),
    setEngine: (engine) => snap('set_kernel_engine', { engine }),

    iosEngines: async () => normalizeIosEngines(await call<unknown>('ios_vpn_engines')),
    iosActiveVersion: async () => {
      const raw = await call<string | null>('ios_vpn_active_version')
      return typeof raw === 'string' && raw ? raw : null
    },
    iosSelected: async () => {
      const raw = await call<{ selected?: unknown }>('ios_vpn_selected')
      return raw?.selected === 'rust' ? 'rust' : 'mihomo'
    },
    iosPrepareActive: (version, engine) =>
      call<IosPrepareResult>('ios_vpn_prepare_active', { version: version ?? null, engine: engine ?? null }),
    iosPrepare: (version, stagedDir, engine) =>
      call<IosPrepareResult>('ios_vpn_prepare', { version, stagedDir, engine: engine ?? null }),
    iosSelect: async (engine) => {
      const raw = await call<{ selected?: unknown }>('ios_vpn_select', { engine })
      return raw?.selected === 'rust' ? 'rust' : 'mihomo'
    },
    iosConnect: (engine, version) => call<void>('ios_vpn_connect_with_tuning', { engine, version }),
    iosDisconnect: () => call<void>('ios_vpn_disconnect'),
    iosStatus: async (engine) => {
      const raw = await call<unknown>('ios_vpn_status', { engine })
      if (!raw || typeof raw !== 'object') return null
      return raw as IosVpnStatus
    },
    iosReload: (engine) => call<void>('ios_vpn_reload_with_tuning', { engine }),
    iosPrune: (keeping) => call<void>('ios_vpn_prune', { keeping }),

    async state(connectionDetails, previousCatalog) {
      const raw = await call<unknown>('profile_state', {
        connectionDetails,
        nodeCatalogRevision: previousCatalog?.node_catalog_revision,
      })
      return normalizeSnapshot(raw, previousCatalog)
    },
    addSubscription: (url) => snap('add_subscription_profile', { url }),
    addLocal: (name, content) => snap('add_local_profile', { name, content }),
    stageInstallLink: (link) => snap('stage_install_link', { link }),
    confirmInstall: () => snap('confirm_install_link'),
    cancelInstall: () => snap('cancel_install_link'),
    enable: (id) => snap('enable_profile', { id }),
    update: (id) => snap('update_profile', { id }),
    refresh: (id) => snap('refresh_profile', { id }),
    refreshAll: () => snap('refresh_all_profiles'),
    remove: (id) => snap('delete_profile', { id }),
    duplicateProfile: (id) => snap('duplicate_profile', { id }),
    exportProfileYaml: (id) => saved('export_profile_yaml', { id }),
    compositeProfileSave: (input) => snap('composite_profile_save', { input }),
    resyncCompositeProfile: (id) => snap('resync_composite_profile', { id }),
    rename: (id, name) => snap('rename_profile', { id, name }),
    setSource: (id, url) => snap('set_profile_source', { id, url }),
    setUserAgent: (id, userAgent) => snap('set_profile_user_agent', { id, userAgent }),
    setInterval: (id, hours) => snap('set_profile_interval', { id, hours }),
    setAgeKey: (id, key) => snap('set_profile_age_key', { id, key }),
    content: async (id) => (await call<string | null>('profile_content', { id })) ?? '',
    saveContent: (id, content) => snap('save_profile_content', { id, content }),
    effectiveConfig: () => call<string>('effective_config'),
    configOverview: async () => normalizeConfigOverview(await call<unknown>('config_overview')),
    lanAddress: async () => (await call<string | null>('lan_address')) ?? null,
    saveOverride: (id, text) => snap('save_profile_override', { id, text }),
    previewOverride: async (id, text) =>
      normalizeOverridePreview(await call<unknown>('preview_profile_override', { id, text })),
    previewFullOverridePipeline: async (id, inlineDraft) =>
      normalizeFullOverridePreview(
        await call<unknown>('preview_full_override_pipeline', {
          id,
          inlineDraft: inlineDraft ?? null,
        }),
      ),
    reorderProfiles: (ids) => snap('reorder_profiles', { ids }),
    reorderCustomNodes: (ids) => snap('reorder_custom_nodes', { ids }),

    saveOverrideItem: (input) => snap('save_override_item', { input }),
    deleteOverrideItem: (id) => snap('delete_override_item', { id }),
    setOverrideItemEnabled: (id, enabled) => snap('set_override_item_enabled', { id, enabled }),
    reorderOverrideItems: (ids) => snap('reorder_override_items', { ids }),
    setProfileOverrides: (profileId, overrideIds) =>
      snap('set_profile_overrides', { profileId, overrideIds }),
    confirmOverrideScript: (id, sha256) => snap('confirm_override_script', { id, sha256 }),
    previewOverrideItem: async (profileId, itemId, allowUnconfirmed) =>
      normalizeOverridePreview(
        await call<unknown>('preview_override_item', {
          profileId,
          itemId,
          allowUnconfirmed: allowUnconfirmed ?? false,
        }),
      ),
    refreshOverrideItem: (id) => snap('refresh_override_item', { id }),

    saveVisualRules: (rules) => snap('save_visual_rules', { rules }),
    addVisualRule: (rule, prepend) => snap('add_visual_rule', { rule, prepend: prepend ?? true }),
    previewVisualRules: async (profileId, rules) =>
      normalizeVisualRulesPreview(
        await call<unknown>('preview_visual_rules', { profileId: profileId ?? null, rules }),
      ),

    curatedRulePacks: async () => {
      const raw = await call<unknown>('curated_rule_packs')
      return Array.isArray(raw)
        ? raw.map(normalizeCuratedRulePack).filter((item): item is CuratedRulePack => item !== null)
        : []
    },
    saveVisualProviders: (state) => snap('save_visual_providers', { state }),
    applyCuratedRulePack: (packId, policy, enabled) =>
      snap('apply_curated_rule_pack', { packId, policy, enabled }),

    listSnapshots: async (profileId) => {
      const raw = await call<unknown>('list_snapshots', { profileId: profileId ?? null })
      return Array.isArray(raw)
        ? raw.map(normalizeSnapshotMeta).filter((item): item is SnapshotMeta => item !== null)
        : []
    },
    createManualSnapshot: async (scope, profileId, note) => {
      const raw = await call<unknown>('create_manual_snapshot', {
        scope,
        profileId: profileId ?? null,
        note: note ?? null,
      })
      const meta = normalizeSnapshotMeta(raw)
      if (!meta) throw new Error('创建检查点失败')
      return meta
    },
    snapshotDiff: async (id) =>
      normalizeSnapshotDiffView(await call<unknown>('snapshot_diff', { id })),
    rollbackSnapshot: (id) => snap('rollback_snapshot', { id }),
    deleteSnapshot: async (id) => Boolean(await call<unknown>('delete_snapshot', { id })),
    clearSnapshots: async (scope) => {
      const count = await call<unknown>('clear_snapshots', { scope: scope ?? null })
      return typeof count === 'number' ? count : 0
    },

    winServiceStatus: async () =>
      normalizeWinServiceStatus(await call<unknown>('win_service_status')),
    installWinService: async () =>
      normalizeWinServiceStatus(await call<unknown>('install_win_service')),
    repairWinService: async () =>
      normalizeWinServiceStatus(await call<unknown>('repair_win_service')),
    restartWinService: async () =>
      normalizeWinServiceStatus(await call<unknown>('restart_win_service')),
    uninstallWinService: async () =>
      normalizeWinServiceStatus(await call<unknown>('uninstall_win_service')),

    wifiSceneStatus: async () =>
      normalizeWifiSceneStatus(await call<unknown>('wifi_scene_status')),
    setWifiSceneSettings: async (settings) =>
      normalizeWifiSceneStatus(await call<unknown>('set_wifi_scene_settings', { settings })),
    requestWifiScenePermission: async (openSettings) =>
      normalizeWifiSceneStatus(
        await call<unknown>('request_wifi_scene_permission', {
          openSettings: openSettings ?? false,
        }),
      ),

    previewCustomNodesImport: async (raw) =>
      normalizeParseNodesResult(await call<unknown>('preview_custom_nodes_import', { raw })),
    importCustomNodes: async (raw, dialer) =>
      normalizeCustomNodesImportResult(
        await call<unknown>('import_custom_nodes', { raw, dialer: dialer ?? null }),
      ),
    saveCustomNode: (input) => snap('save_custom_node', { input }),
    deleteCustomNode: (id) => snap('delete_custom_node', { id }),
    setCustomNodeEnabled: (id, enabled) => snap('set_custom_node_enabled', { id, enabled }),
    setCustomNodesOverlay: (enabled) => snap('set_custom_nodes_overlay', { enabled }),
    saveLandingRules: (rulesEnabled, rules) => snap('save_landing_rules', { rulesEnabled, rules }),
    useCustomProfile: () => snap('use_custom_profile'),
    testCustomNode: async (id) =>
      normalizeCustomNodeDelayResult(await call<unknown>('test_custom_node', { id })),
    testAllCustomNodes: async () => {
      const raw = await call<unknown>('test_all_custom_nodes')
      return Array.isArray(raw) ? raw.map(normalizeCustomNodeDelayResult) : []
    },
    exportNodeShare: async (id) =>
      normalizeCustomNodeShare(await call<unknown>('export_node_share', { id })),

    connect: () => snap('connect_session'),
    disconnect: () => snap('disconnect_session'),
    setSystemProxy: (enabled) => snap('set_system_proxy', { enabled }),
    setTun: (enabled) => snap('set_tun_enabled', { enabled }),
    setMode: (mode) => snap('set_outbound_mode', { mode }),
    exclude: (packageName) => snap('exclude_package', { packageName }),
    include: (packageName) => snap('include_package', { packageName }),
    setAppRules: (mode, packages) => snap('set_app_rules', { mode, packages }),
    listDesktopProcesses: async () =>
      normalizeDesktopProcessList(await call<unknown>('list_desktop_processes')),
    listDesktopInstalledApps: async (forceRefresh) =>
      normalizeDesktopInstalledAppList(
        await call<unknown>('list_desktop_installed_apps', {
          forceRefresh: forceRefresh ?? false,
        }),
      ),
    setDesktopAppSplit: (split) => snap('set_desktop_app_split', { split }),
    readSystemClipboard: async () => {
      const raw = await call<unknown>('read_system_clipboard')
      return typeof raw === 'string' ? raw : ''
    },
    nodeDetail: async (name) =>
      normalizeNodeDetailView(await call<unknown>('node_detail', { name })),

    selectNode: (group, node) => snap('select_profile_node', { group, node }),
    unfixGroup: (group) => snap('unfix_profile_group', { group }),
    testGroup: (group) => snap('test_profile_group', { group }),
    testAll: () => snap('test_all_nodes'),
    tailscaleLogin: (node, check, openOrigin) => call<TailscaleLogin>('tailscale_login', { node, check, openOrigin }),
    tailscaleStatus: async (node) =>
      normalizeTailscaleStatus(await call<unknown>('tailscale_status', { node })),
    tailscalePing: async (node, target) =>
      normalizeTailscalePingResult(await call<unknown>('tailscale_ping', { node, target })),
    tailscaleLogout: async (node) =>
      normalizeTailscaleLogoutResult(await call<unknown>('tailscale_logout', { node })),
    testNode: (node) => snap('test_node', { node }),
    testFailedNodes: (group) => snap('test_failed_nodes', { group: group ?? null }),
    cancelNodeTest: async () => Boolean(await call<unknown>('cancel_node_test')),
    onNodeTest(handler) {
      return transport.listen('node-test', (payload) => handler(normalizeNodeTest(payload)))
    },

    closeConnection: (id) => snap('close_connection', { id }),
    closeConnections: (ids) => snap('close_connections', { ids }),
    exportConnections: (filename, content) =>
      saved('export_connections', { filename, content }),
    dnsQuery: async (name, qtype) => normalizeDnsQueryResult(await call<unknown>('dns_query', { name, qtype })),
    dnsCompareQuery: async (name, qtype, directServer) =>
      normalizeDnsCompareResult(
        await call<unknown>('dns_compare_query', {
          name,
          qtype,
          directServer: directServer ?? null,
        }),
      ),
    exitIp: async (signal) => {
      signal?.throwIfAborted()
      const runId = signal ? ++nextExitRunId : undefined
      const cancel = () => { void call<unknown>('exit_ip', { cancelRunId: runId }).catch(() => undefined) }
      signal?.addEventListener('abort', cancel, { once: true })
      try {
        const raw = await call<unknown>('exit_ip', runId ? { runId } : undefined)
        signal?.throwIfAborted()
        // `Ok(None)`: cancelled, on billow-server also by a newer lookup of another tab.
        if (raw === null) throw new Error('cancelled')
        const result = normalizeExitIp(raw)
        if (!result) throw new Error(t('exitIp.badResponse'))
        return result
      } finally {
        signal?.removeEventListener('abort', cancel)
      }
    },
    setExitIpAuto: (enabled) => call<AppInfo>('set_exit_ip_auto', { enabled }),
    trafficHistory: async (range, from, to) =>
      normalizeTrafficHistory(
        await call<unknown>('traffic_history', { range, from: from ?? null, to: to ?? null }),
      ),
    setTrafficRecording: (enabled) => call<AppInfo>('set_traffic_history', { enabled }),
    clearTrafficHistory: () => call<void>('clear_traffic_history'),
    exportTrafficStats: (filename, content) =>
      saved('export_traffic_stats', { filename, content }),
    serviceProbe: async (node, services, runId) =>
      normalizeServiceProbeResults(
        await call<unknown>('service_probe', {
          node: node ?? null,
          services: services ?? null,
          ...(runId != null ? { runId } : {}),
        }),
      ),
    serviceProbeGroup: async (nodes, services, runId) =>
      normalizeNodeServiceProbeResults(
        await call<unknown>('service_probe_group', {
          nodes,
          services: services ?? null,
          ...(runId != null ? { runId } : {}),
        }),
      ),
    cancelServiceProbe: async () => Boolean(await call<unknown>('cancel_service_probe')),
    onServiceProbeItem(handler) {
      return transport.listen('service-probe-item', (payload) => {
        const parsed = normalizeServiceProbeItemEvent(payload)
        if (parsed) handler(parsed)
      })
    },
    websiteProbe: async (targets, runId) =>
      normalizeWebsiteProbeResults(
        await call<unknown>('website_probe', {
          targets: targets ?? null,
          ...(runId != null ? { runId } : {}),
        }),
      ),
    cancelWebsiteProbe: async () => Boolean(await call<unknown>('cancel_website_probe')),
    onWebsiteProbeItem(handler) {
      return transport.listen('website-probe-item', (payload) => {
        const parsed = normalizeWebsiteProbeItemEvent(payload)
        if (parsed) handler(parsed)
      })
    },
    bandwidthTest: async (options) =>
      normalizeBandwidthTestResult(
        await call<unknown>('bandwidth_test', {
          node: options?.node ?? null,
          sourceId: options?.sourceId ?? null,
          customUrl: options?.customUrl ?? null,
          downloadOnly: options?.downloadOnly ?? false,
          maxDurationMs: options?.maxDurationMs ?? null,
          maxBytes: options?.maxBytes ?? null,
          ...(options?.runId != null ? { runId: options.runId } : {}),
          ...(options?.testId ? { testId: options.testId } : {}),
        }),
      ),
    cancelBandwidthTest: async (testId) =>
      Boolean(await call<unknown>('cancel_bandwidth_test', testId ? { testId } : undefined)),
    onBandwidthTestProgress(handler) {
      return transport.listen('bandwidth-test-progress', (payload) => {
        const parsed = normalizeBandwidthTestProgress(payload)
        if (parsed) handler(parsed)
      })
    },
    bandwidthTestBatch: async (options) =>
      normalizeBandwidthBatchResult(
        await call<unknown>('bandwidth_test_batch', {
          nodes: options.nodes,
          sourceId: options.sourceId ?? null,
          customUrl: options.customUrl ?? null,
          downloadOnly: options.downloadOnly ?? true,
          maxDurationMs: options.maxDurationMs ?? null,
          maxBytes: options.maxBytes ?? null,
          maxTotalBytes: options.maxTotalBytes ?? null,
          ...(options.runId != null ? { runId: options.runId } : {}),
          ...(options.batchId ? { batchId: options.batchId } : {}),
        }),
      ),
    cancelBandwidthTestBatch: async (batchId) =>
      Boolean(await call<unknown>('cancel_bandwidth_test_batch', batchId ? { batchId } : undefined)),
    onBandwidthBatchProgress(handler) {
      return transport.listen('bandwidth-batch-progress', (payload) => {
        const parsed = normalizeBandwidthBatchProgress(payload)
        if (parsed) handler(parsed)
      })
    },
    leakTest: async (webrtcCandidates, runId) =>
      normalizeLeakReport(
        await call<unknown>('leak_test', {
          webrtcCandidates,
          ...(runId != null ? { runId } : {}),
        }),
      ),
    onLeakTestItem(handler) {
      return transport.listen('leak-test-item', (payload) => {
        const parsed = normalizeLeakTestItemEvent(payload)
        if (parsed) handler(parsed)
      })
    },
    setExitIpDetails: (enabled) => call<AppInfo>('set_exit_ip_details', { enabled }),
    setInsecureNodeMarks: (enabled) => call<AppInfo>('set_insecure_node_marks', { enabled }),
    setTrafficInsights: (enabled) => call<AppInfo>('set_traffic_insights', { enabled }),
    setHomeTodayUsage: (enabled) => call<AppInfo>('set_home_today_usage', { enabled }),
    trafficInsights: async (range, from, to) =>
      normalizeInsights(
        await call<unknown>('traffic_insights', { range, from: from ?? null, to: to ?? null }),
      ),
    trafficDetail: async (kind, name, from, to) =>
      normalizeTrafficDetail(
        await call<unknown>('traffic_detail', { kind, name, from: from ?? null, to: to ?? null }),
      ),
    clearTrafficInsights: () => call<void>('clear_traffic_insights'),
    killSwitchStatus: async () => normalizeKillSwitchStatus(await call<unknown>('kill_switch_status')),
    setKillSwitch: (enabled, allowLan) =>
      snap('set_kill_switch', { enabled, allowLan: typeof allowLan === 'boolean' ? allowLan : null }),
    restoreNetwork: () => snap('restore_network'),
    setProfileAutoOptions: (id, autoTest, autoHideTimeouts, hideThreshold) =>
      snap('set_profile_auto_options', { id, autoTest, autoHideTimeouts, hideThreshold }),
    restoreAutoHidden: (id) => snap('restore_auto_hidden', { id }),
    onKillSwitchBlocking(handler) {
      return transport.listen('kill-switch-blocking', (payload) =>
        handler(normalizeKillSwitchEvent(payload)),
      )
    },
    rules: () => rules('kernel_rules'),
    setRuleDisabled: (key, disabled) =>
      rules('set_rule_disabled', { command: { key, disabled } }),
    restoreAllDisabledRules: () => rules('restore_all_disabled_rules'),
    matchRule: async (input) =>
      normalizeRuleMatchResult(
        await call<unknown>('match_rule', {
          input: {
            target: input.target,
            dst_port: input.dst_port ?? null,
            process: input.process ?? null,
            src_ip: input.src_ip ?? null,
            network: input.network ?? null,
            resolve_dns: Boolean(input.resolve_dns),
          },
        }),
      ),
    groupUsage: async (group) => normalizeGroupUsage(await call<unknown>('group_usage', { group })),
    matchCustomRule: async (hit) => {
      const id = await call<unknown>('match_custom_rule', {
        rule: hit.rule,
        rulePayload: hit.rule_payload,
        policy: hit.policy ?? null,
      })
      return typeof id === 'string' && id ? id : null
    },
    providers: async () => {
      const raw = await call<ProvidersResult>('kernel_providers')
      return { providers: Array.isArray(raw.providers) ? raw.providers : [], error: raw.error ?? null }
    },
    providerAction: (kind, name, action) => call<void>('provider_action', { kind, name, action }),
    upgradeGeo(keys, jsdelivrOnce, onProgress) {
      return transport.upgradeGeo(keys, jsdelivrOnce, onProgress)
    },
    openUwpTool: () => call<void>('open_uwp_tool'),
    listUwpApps: () => call<UwpApp[]>('list_uwp_apps'),
    saveUwpExemptions: (familyNames) => call<UwpApp[]>('save_uwp_exemptions', { familyNames }),
    linuxTunStatus: async () => normalizeLinuxTunStatus(await call<unknown>('linux_tun_status')),
    authorizeLinuxTun: async () => normalizeLinuxTunStatus(await call<unknown>('authorize_linux_tun')),
    providerDetail: (kind, name, query) => call<ProviderDetail>('provider_detail', { kind, name, query: query ?? null }),
    geoFiles: () => call<GeoFile[]>('geo_files'),
    flushCache: (which, profileId) => snap('flush_cache', { which, profileId }),
    restartKernel: () => snap('restart_kernel'),
    gcKernel: () => call<void>('kernel_gc'),
    clearLogs: () => snap('clear_logs'),
    setRuntimeLogLevel: async (level) =>
      normalizeRuntimeLogLevelResult(await call<unknown>('set_runtime_log_level', { level })),
    exportLogs: (content) => saved('export_logs', { content }),
    clearNotice: () => snap('clear_notice'),
    saveSettings: (settings) => snap('save_kernel_settings', { settings }),
    async syncTray() {
      await call('sync_tray').catch(() => undefined)
    },

    exportBackup: async (passphrase) =>
      saved('export_backup', { passphrase: normalizeBackupWritePassphrase(passphrase) }),
    inspectBackupText: async (text, passphrase) =>
      normalizeRemoteBackupDetail(
        await call<unknown>('inspect_backup_text', { text, passphrase: passphrase || null }),
      ),
    diffBackupText: async (text, passphrase) =>
      normalizeBackupDiffSummary(
        await call<unknown>('diff_backup_text', { text, passphrase: passphrase || null }),
      ),
    restoreBackup: (text, passphrase, categories, profileConflict) =>
      snap('restore_backup_text', {
        text,
        passphrase: passphrase || null,
        categories: categories ?? null,
        profileConflict: profileConflict ?? null,
      }),
    webdavSettings: async () => normalizeWebdav(await call<unknown>('webdav_settings')),
    setWebdav: async (url, username, password) =>
      normalizeWebdav(await call<unknown>('set_webdav_settings', { url, username, password })),
    clearWebdav: async () => normalizeWebdav(await call<unknown>('clear_webdav_settings')),
    testWebdav: async () => {
      const raw = await call<{ available?: unknown; error?: unknown }>('test_webdav')
      return {
        available: Boolean(raw?.available),
        error: typeof raw?.error === 'string' ? raw.error : null,
      }
    },
    uploadBackup: async (passphrase) =>
      call<string>('upload_backup', { passphrase: normalizeBackupWritePassphrase(passphrase) }),
    listRemoteBackups: async () => {
      const raw = await call<unknown>('list_remote_backups')
      return Array.isArray(raw) ? raw.map(normalizeRemoteBackup) : []
    },
    restoreRemoteBackup: (name, passphrase, categories, profileConflict) =>
      snap('restore_remote_backup', {
        name,
        passphrase: passphrase || null,
        categories: categories ?? null,
        profileConflict: profileConflict ?? null,
      }),
    inspectRemoteBackup: async (name, passphrase) =>
      normalizeRemoteBackupDetail(
        await call<unknown>('inspect_remote_backup', { name, passphrase: passphrase || null }),
      ),
    diffRemoteBackup: async (name, passphrase) =>
      normalizeBackupDiffSummary(
        await call<unknown>('diff_remote_backup', { name, passphrase: passphrase || null }),
      ),
    deleteRemoteBackup: async (name) => {
      await call<unknown>('delete_remote_backup', { name })
    },
    deleteAllRemoteBackups: async () => {
      const count = await call<unknown>('delete_all_remote_backups')
      return typeof count === 'number' ? count : 0
    },

    webdavSyncStatus: async () =>
      normalizeSyncStatus(await call<unknown>('webdav_sync_status')),
    setWebdavSyncSettings: async (enabled, intervalMins, maxRemote, encrypted) =>
      normalizeSyncStatus(
        await call<unknown>('set_webdav_sync_settings', {
          enabled,
          intervalMins,
          maxRemote,
          encrypted,
        }),
      ),
    setWebdavSyncPassphrase: async (passphrase) =>
      normalizeSyncStatus(await call<unknown>('set_webdav_sync_passphrase', { passphrase })),
    clearWebdavSyncPassphrase: async () =>
      normalizeSyncStatus(await call<unknown>('clear_webdav_sync_passphrase')),
    triggerWebdavSync: async (passphrase) =>
      normalizeSyncStatus(
        await call<unknown>('trigger_webdav_sync', { passphrase: passphrase ?? null }),
      ),
    resolveWebdavSyncConflict: async (resolution, passphrase) =>
      normalizeSyncStatus(
        await call<unknown>('resolve_webdav_sync_conflict', {
          resolution,
          passphrase: passphrase ?? null,
        }),
      ),

    onChange(handler) {
      return transport.listen('profile-changed', (payload) => handler(normalizeSnapshot(payload)))
    },

    onTrayNavigate(handler) {
      return transport.listen('tray-navigate', (payload) => {
        if (typeof payload === 'string') handler(payload)
      })
    },

    onWifiSceneChanged(handler) {
      return transport.listen('wifi-scene-changed', (payload) =>
        handler(normalizeWifiSceneStatus(payload)),
      )
    },

    onSyncStateChanged(handler) {
      return transport.listen('sync-state-changed', (payload) =>
        handler(normalizeSyncStatus(payload)),
      )
    },

    onShellChanged(handler) {
      return transport.listen('shell-changed', (payload) => {
        if (payload && typeof payload === 'object') {
          handler(shellInfo(payload as Record<string, unknown>))
        }
      })
    },

    // --- R3: Per-Application Fine-Grained Routing & Split-Lanes ---
    getAppRouting: async () => normalizeAppRoutingView(await call<unknown>('get_app_routing')),
    setAppRouting: (config) => snap('set_app_routing', { config }),
    resolveAppFile: async (path) =>
      normalizeResolvedAppTarget(await call<unknown>('resolve_app_file', { path })),
    appRuleDegradations: async () => {
      const raw = await call<unknown>('app_rule_degradations')
      return Array.isArray(raw)
        ? raw
            .map(normalizeAppRuleDegradation)
            .filter((item): item is AppRuleDegradation => item !== null)
        : []
    },
    snapshotStaticAppProxy: (nodeName, alias, sourceProfile) =>
      snap('snapshot_static_app_proxy', {
        nodeName,
        alias: alias ?? null,
        sourceProfile: sourceProfile ?? null,
      }),

    // --- R4 & R5: Custom Local Inbounds, WSL 2 Proxy & Windows Firewall ---
    getCustomInbounds: async () => {
      const raw = await call<unknown>('get_custom_inbounds')
      return Array.isArray(raw)
        ? raw
            .map(normalizeCustomInbound)
            .filter((item): item is CustomInbound => item !== null)
        : []
    },
    setCustomInbounds: (inbounds) => snap('set_custom_inbounds', { inbounds }),
    getWslProxy: async () => normalizeWslInboundConfig(await call<unknown>('get_wsl_proxy')),
    setWslProxy: (config) => snap('set_wsl_proxy', { config }),
    wslProxyStatus: async () => normalizeWslStatus(await call<unknown>('wsl_proxy_status')),
    syncInboundFirewall: async () =>
      normalizeFirewallSyncResult(await call<unknown>('sync_inbound_firewall')),
    detectInboundFirewallDrift: async () =>
      normalizeFirewallDriftReport(await call<unknown>('detect_inbound_firewall_drift')),

    // --- R7: LAN Exposure Guard & Live Network Context ---
    getLanGuard: async () => normalizeLanGuardView(await call<unknown>('get_lan_guard')),
    setLanGuard: async (settings) =>
      normalizeLanGuardView(await call<unknown>('set_lan_guard', { settings })),
    networkContext: async () => normalizeNetworkContext(await call<unknown>('network_context')),
    onLanGuardChanged(handler) {
      return transport.listen('lan-guard-changed', (payload) =>
        handler(normalizeLanGuardView(payload)),
      )
    },

    // --- R8: Windows Persistent WFP Kill Switch & Emergency Unlock All ---
    persistentKillSwitchStatus: async () =>
      normalizePersistentKillSwitchStatus(await call<unknown>('persistent_kill_switch_status')),
    syncPersistentKillSwitch: async () =>
      normalizePersistentKillSwitchStatus(await call<unknown>('sync_persistent_kill_switch')),
    emergencyUnlockAll: async () =>
      normalizeUnlockAllReport(await call<unknown>('emergency_unlock_all')),

    // --- R9: AI & Exit Risk Guard + Desktop Native Notifications ---
    exitGuardStatus: async () => normalizeExitGuardView(await call<unknown>('exit_guard_status')),
    setExitGuardConfig: async (config) =>
      normalizeExitGuardView(await call<unknown>('set_exit_guard_config', { config })),
    exitGuardCheckNow: async (ruleId) =>
      normalizeExitGuardView(
        await call<unknown>('exit_guard_check_now', { ruleId: ruleId ?? null }),
      ),
    exitGuardAdoptBaseline: async (ruleId) =>
      normalizeExitGuardView(await call<unknown>('exit_guard_adopt_baseline', { ruleId })),
    exitGuardPause: async (ruleId, durationSecs) =>
      normalizeExitGuardView(
        await call<unknown>('exit_guard_pause', {
          ruleId: ruleId ?? null,
          durationSecs: durationSecs ?? null,
        }),
      ),
    exitGuardResume: async (ruleId) =>
      normalizeExitGuardView(
        await call<unknown>('exit_guard_resume', { ruleId: ruleId ?? null }),
      ),
    testDesktopNotification: () => call<void>('test_desktop_notification'),
    onExitGuardChanged(handler) {
      return transport.listen('exit-guard-changed', (payload) =>
        handler(normalizeExitGuardView(payload)),
      )
    },

    // --- R10: Connection Diagnostics & Process Tree ---
    connectionDiagnostics: async (query) =>
      normalizeConnectionDiagnosticsSnapshot(
        await call<unknown>('connection_diagnostics', { query: query ?? null }),
      ),
    clearConnectionDiagnostics: async () => Boolean(await call<unknown>('clear_connection_diagnostics')),
    processTree: async (filter, onlyWithConnections) =>
      normalizeProcessTreeSnapshot(
        await call<unknown>('process_tree', {
          filter: filter ?? null,
          onlyWithConnections: Boolean(onlyWithConnections),
        }),
      ),

    // --- R12: Sanitized Plaintext Export & Restore Journal ---
    exportSanitizedPlaintext: () => saved('export_sanitized_plaintext'),
    restoreJournalStatus: async () =>
      normalizeRestoreJournal(await call<unknown>('restore_journal_status')),

    // --- R6: CLI Shims ---
    getCliShims: async () => normalizeCliShimsConfig(await call<unknown>('get_cli_shims')),
    setCliShims: async (config) =>
      normalizeCliShimsConfig(await call<unknown>('set_cli_shims', { config })),
    runCliShimSync: async () =>
      normalizeCliShimSyncResult(await call<unknown>('run_cli_shim_sync')),
    runCliShimDoctor: async () =>
      normalizeCliShimDoctorReport(await call<unknown>('run_cli_shim_doctor')),
    onCliShimsChanged(handler) {
      return transport.listen('cli-shims-changed', (payload) =>
        handler(normalizeCliShimsConfig(payload)),
      )
    },

    // --- R11: MCP Server & Interactive Confirmation ---
    mcpStatus: async () => normalizeMcpStatusView(await call<unknown>('mcp_status')),
    setMcpConfig: async (config) =>
      normalizeMcpStatusView(await call<unknown>('set_mcp_config', { config })),
    mcpResetToken: async () =>
      normalizeMcpTokenResetView(await call<unknown>('mcp_reset_token')),
    mcpAuditLogs: async (limit) => {
      const raw = await call<unknown>('mcp_audit_logs', { limit: limit ?? null })
      return Array.isArray(raw)
        ? raw
            .map(normalizeMcpAuditEntry)
            .filter((item): item is McpAuditEntry => item !== null)
        : []
    },
    mcpRespondConfirmation: async (requestId, approved) =>
      Boolean(await call<unknown>('mcp_respond_confirmation', { requestId, approved })),
    mcpPendingConfirmations: async () => {
      const raw = await call<unknown>('mcp_pending_confirmations')
      return Array.isArray(raw)
        ? raw
            .map(normalizeMcpConfirmRequest)
            .filter((item): item is McpConfirmRequest => item !== null)
        : []
    },
    onMcpStatusChanged(handler) {
      return transport.listen('mcp-status-changed', (payload) =>
        handler(normalizeMcpStatusView(payload)),
      )
    },
    onMcpConfirmRequest(handler) {
      return transport.listen('mcp-confirm-request', (payload) => {
        const parsed = normalizeMcpConfirmRequest(payload)
        if (parsed) handler(parsed)
      })
    },
  }
}

function createTauriBackend(): Backend {
  const call = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
    const { invoke } = await import('@tauri-apps/api/core')
    return invoke<T>(command, args)
  }
  return createRpcBackend({
    call,
    async listen(event, handler) {
      const { listen } = await import('@tauri-apps/api/event')
      return listen<unknown>(event, (ev) => handler(ev.payload))
    },
    async upgradeGeo(keys, jsdelivrOnce, onProgress) {
      const { Channel } = await import('@tauri-apps/api/core')
      const progress = new Channel<GeoUpdate>(onProgress)
      return call<GeoBatch>('upgrade_geo', { keys, jsdelivrOnce, progress })
    },
  })
}

export function createWebBackend(options?: WebBackendOptions): Backend {
  let eventSource: EventSource | null = null
  let totalListeners = 0
  const listeners = new Map<string, Set<(payload: unknown) => void>>()
  const boundEvents = new Map<string, EventListener>()

  const call = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
    const res = await fetch(`/api/rpc/${encodeURIComponent(command)}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(args ?? {}),
    })
    const body = await parseResponseBody(res)
    if (res.status === 401) {
      const message = extractErrorMessage(body, 401)
      options?.onUnauthorized?.()
      throw new WebAuthError(message, 401)
    }
    if (!res.ok) {
      throw new Error(extractErrorMessage(body, res.status))
    }
    return body as T
  }

  const ensureEventSource = () => {
    if (!eventSource && typeof EventSource !== 'undefined') {
      eventSource = new EventSource('/api/events', { withCredentials: true })
    }
    return eventSource
  }

  const listen = async (
    eventName: string,
    handler: (payload: unknown) => void,
  ): Promise<() => void> => {
    let set = listeners.get(eventName)
    if (!set) {
      set = new Set()
      listeners.set(eventName, set)
    }
    set.add(handler)
    totalListeners += 1

    const source = ensureEventSource()
    if (source && !boundEvents.has(eventName)) {
      const bound: EventListener = (ev) => {
        const rawData = (ev as MessageEvent).data
        let payload: unknown = rawData
        if (typeof rawData === 'string') {
          try {
            payload = JSON.parse(rawData)
          } catch {
            payload = rawData
          }
        }
        const current = listeners.get(eventName)
        if (!current) return
        for (const fn of Array.from(current)) {
          fn(payload)
        }
      }
      boundEvents.set(eventName, bound)
      source.addEventListener(eventName, bound)
    }

    let active = true
    return () => {
      if (!active) return
      active = false
      const current = listeners.get(eventName)
      if (current) {
        current.delete(handler)
        if (current.size === 0) {
          listeners.delete(eventName)
          const bound = boundEvents.get(eventName)
          if (bound) {
            eventSource?.removeEventListener(eventName, bound)
            boundEvents.delete(eventName)
          }
        }
      }
      totalListeners = Math.max(0, totalListeners - 1)
      if (totalListeners === 0 && eventSource) {
        eventSource.close()
        eventSource = null
        boundEvents.clear()
      }
    }
  }

  const rpc = createRpcBackend({
    call,
    listen,
    async upgradeGeo(keys, jsdelivrOnce, onProgress) {
      const unlisten = await listen('geo-update', (payload) => {
        if (payload && typeof payload === 'object') {
          onProgress(payload as GeoUpdate)
        }
      })
      try {
        return await call<GeoBatch>('upgrade_geo', { keys, jsdelivrOnce })
      } finally {
        unlisten()
      }
    },
  })
  return {
    ...rpc,
    async readSystemClipboard() {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.readText) {
        try {
          return await navigator.clipboard.readText()
        } catch {
          return ''
        }
      }
      return ''
    },
  }
}

/** Browser previews can pick the demo shape: `?platform=macos|ios|android|windows|linux` and `?demo=android|ios|empty|many|long|same-prefix`, comma-separated. Traffic stats: `traffic` (75 days, link data for part of them), `traffic-busy` (100 apps, 300 domains) and `traffic-fail` (every read fails). Speed test: `bandwidth-slow` (stays long enough in each phase to look at), `bandwidth-upload-fail` and `bandwidth-fail`. Diagnostics: `diagnostics-fail` (DNS, exit, services and leak checks get no answer). */
export function demoOptionsFromUrl(search?: string) {
  const rawSearch = search ?? (typeof window !== 'undefined' ? window.location.search : '')
  if (search === undefined && typeof window === 'undefined') return {}
  const params = new URLSearchParams(rawSearch)
  const flags = params.getAll('demo').join(',').split(',')
  const forcedPlatform = platformFromUrl(rawSearch)
  const isAndroid = forcedPlatform === 'android' || (!forcedPlatform && flags.includes('android'))
  const os =
    forcedPlatform && forcedPlatform !== 'android'
      ? forcedPlatform
      : !forcedPlatform && flags.includes('ios')
        ? 'ios'
        : undefined
  return {
    platform: isAndroid ? ('android' as const) : ('desktop' as const),
    // `os` reports AppInfo.platform ('ios'|'macos'|'windows'|'linux') so the shell renders platform-native UI.
    os,
    profiles: !flags.includes('empty'),
    manyProviders: flags.includes('many'),
    longNames: flags.includes('long'),
    samePrefix: flags.includes('same-prefix'),
    big: flags.includes('big'),
    latin: flags.includes('latin'),
    traffic: (['fail', 'busy'] as const).find((name) => flags.includes(`traffic-${name}`))
      ?? (flags.includes('traffic') ? ('history' as const) : undefined),
    bandwidth: (['slow', 'upload-fail', 'fail'] as const).find((name) => flags.includes(`bandwidth-${name}`)),
    diagnostics: flags.includes('diagnostics-fail') ? ('fail' as const) : undefined,
    nodeTest: (['flaky', 'timeout'] as const).find((name) => flags.includes(`test-${name}`)),
    customRule: flags.includes('custom-rule'),
  }
}

export function createBackend(): Backend {
  return inTauri() ? createTauriBackend() : createDemoBackend(demoOptionsFromUrl())
}
