import { parseHttpUrl } from './httpUrl'

export type Mode = 'rule' | 'global' | 'direct'
export type ThemePreference = 'system' | 'light' | 'dark'
export type PalettePreference = 'sapphire' | 'teal' | 'indigo' | 'terracotta' | 'berry' | 'graphite' | 'newyear'
export const PALETTES: readonly PalettePreference[] = ['sapphire', 'teal', 'indigo', 'terracotta', 'berry', 'graphite', 'newyear']
export function normalizePalette(value: unknown): PalettePreference {
  return typeof value === 'string' && (PALETTES as readonly string[]).includes(value)
    ? (value as PalettePreference)
    : 'sapphire'
}
/** Interface language: Simplified Chinese and English only (R42, R46). */
export type Locale = 'zh-CN' | 'en'
/** `system` follows the operating system language. */
export type LanguagePreference = 'system' | Locale
export type KernelChannel = 'stable' | 'preview'
/** Which kernel carries traffic. Older installs have no stored value and use Mihomo. */
export type KernelEngine = 'mihomo' | 'rust'
export type LogLevel = 'debug' | 'info' | 'warning' | 'error'
export const RUNTIME_LOG_LEVELS = ['debug', 'info', 'warning', 'error', 'silent'] as const
export type RuntimeLogLevel = (typeof RUNTIME_LOG_LEVELS)[number]
export type Platform = 'desktop' | 'android' | 'ios'

export type ProfileKind = 'subscription' | 'local' | 'composite'

export type CompositeDedupStrategy = 'prefix_source' | 'append_index' | 'keep_first'

export interface CompositeConfig {
  member_ids: string[]
  include_custom_nodes: boolean
  include_keywords: string[]
  exclude_keywords: string[]
  dedup: CompositeDedupStrategy
  auto_resync: boolean
  missing_members?: string[]
}

export interface SaveCompositeProfileInput {
  id?: string | null
  name: string
  config: CompositeConfig
}

export function defaultCompositeConfig(): CompositeConfig {
  return {
    member_ids: [],
    include_custom_nodes: false,
    include_keywords: [],
    exclude_keywords: [],
    dedup: 'prefix_source',
    auto_resync: true,
    missing_members: [],
  }
}

export interface ProfileItem {
  id: string
  name: string
  kind: ProfileKind
  source: string
  user_agent: string
  current: boolean
  failure: string | null
  refresh_failure?: string | null
  override_text: string
  override_ids?: string[]
  override_error: string | null
  used: number | null
  total: number | null
  expire: number | null
  last_success_ms: number | null
  /** Saved content can predate the available download history, for example after a restore. */
  has_content?: boolean
  interval_hours: number
  updated_ms: number | null
  proxy_count: number
  /** Public keys (`age1…`) of the age identities set for this subscription; never the secret. */
  age_recipients: string[]
  /** Test delays after each successful update of the running profile (R6); absent on older hosts. */
  auto_test?: boolean
  /** Hide nodes that timed out `hide_threshold` times in a row (R6). */
  auto_hide_timeouts?: boolean
  /** Consecutive timeouts before a node is hidden, 1–10 (default 3). */
  hide_threshold?: number
  /** Local multi-subscription composite configuration (R8); present when `kind === 'composite'`. */
  composite?: CompositeConfig | null
}

export interface InstalledApp {
  name: string
  package_name: string
  /** Preinstalled system app; hidden from the access-control list by default. */
  system: boolean
}

/** Android access control: listed apps bypass the VPN, or only listed apps use it. */
export type AppMode = 'exclude' | 'include'

/** How a reported latency value was measured (R10). */
export type DelayKind = 'http' | 'tcping'

/** Latency probe strategy configured in settings (R10). */
export type NodeTestMode = 'http' | 'tcping' | 'http_fallback_tcping'

export interface NodeItem {
  name: string
  /** Source reported by the kernel, independent of the visible node name. */
  provider_name?: string
  delay_ms: number | null
  /** Present when `delay_ms` is set (`http` or `tcping`, R10). */
  delay_kind?: DelayKind | null
  failed: boolean
  selected: boolean
  node_type: string
  /** Capability tags from the config: UDP, Reality/TLS, transport, Vision, Mux, TFO, MPTCP, 链式. */
  tags: string[]
  /** Upstream transit proxy or group when `dialer-proxy` is configured. */
  dialer_proxy?: string | null
  /**
   * Static insecurity reasons (R4): `cert_unverified`, `plaintext`, `weak_cipher`.
   * Present only while insecure node marks are on and the node has a reason.
   */
  insecure?: string[]
  /** Hidden by the consecutive-timeout rule (R6); absent when false. */
  auto_hidden?: boolean
}

export interface NodeGroup {
  name: string
  kind: 'manual' | 'auto'
  now: string
  sort: string
  nodes: NodeItem[]
  group_type: string
  /** Config `proxy-groups[].icon`; only http(s) and image data survive normalization. */
  icon: string | null
  /** `url-test` / `fallback`: picking a node fixes it until 恢复自动 (R28). Normalized snapshots always set these three. */
  pinnable?: boolean
  /** Node fixed on a pinnable group; null while the group picks by itself. */
  fixed?: string | null
  /** Config `hidden: true`: left out of group lists, still part of chains (R29). */
  hidden?: boolean
}

export interface SmartDecision {
  group: string
  member: string
  reason: string
  phase: string
}

export interface SmartEvent extends SmartDecision {
  time_ms: number
  count: number
}

export interface ProcessLineageNode {
  pid: number
  creation_time: number
  ppid: number | null
  name: string
  image_path: string | null
  redacted_cmdline: string | null
  cwd: string | null
  msix_package_family: string | null
  tombstone: boolean
}

export interface ConnectionRow {
  smartDecision?: SmartDecision
  id: string
  host: string
  outbound: string
  network: string
  conn_type: string
  destination: string
  source: string
  process: string
  rule: string
  rule_payload: string
  chains: string[]
  inboundName?: string | null
  processPath?: string | null
  processPid?: number | null
  matchOrigin?: string | null
  appRuleId?: string | null
  splitLaneId?: string | null
  sessionId?: string | null
  lineage?: ProcessLineageNode[]
  upload: number
  download: number
  start: string
}

export interface ClosedConnectionRow extends ConnectionRow {
  closed_at_ms: number
}

export interface LogLine {
  level: LogLevel
  message: string
  time_ms: number
  /** Structured kernel hint, so views never decide by matching Chinese text (T8). */
  hint?: 'port' | 'tun' | null
  /** Which listener failed for a port hint. */
  hint_kind?: 'mixed' | 'http' | 'socks' | 'redir' | 'tproxy' | null
}

export interface RuleRow {
  kind: string
  payload: string
  proxy: string
  /** `/rules` `extra.hitCount`; null when the kernel does not report hits. */
  hit_count: number | null
  /** `/rules` `extra.lastHit`; null when the kernel does not report hits. */
  last_hit: string | null
  /** Stable toggle key; null for kernel-injected rules absent from the config. */
  key: string | null
  /** True while the rule is temporarily removed from the runtime config. */
  disabled: boolean
}

export type SystemProxyMode = 'manual' | 'pac'

export interface SystemProxySettings {
  host: string
  mode: SystemProxyMode
  pac_script: string
  bypass: string[]
  tailscale_bypass?: string
  /** Periodically verify and restore OS system proxy when externally modified (R4). */
  guard?: boolean
}

export interface GeoUrls {
  geoip: string
  mmdb: string
  geosite: string
  asn: string
}

export interface FallbackFilterSettings {
  geoip: boolean
  geoip_code: string
  ipcidr: string[]
  domain: string[]
  geosite: string[]
}

export type FallbackFilter = FallbackFilterSettings

export interface DnsSettings {
  listen: string
  enhanced_mode: 'fake-ip' | 'redir-host' | 'normal'
  fake_ip_range: string
  fake_ip_range6: string
  /** `rule` (mihomo v1.19.x) reads the filter as rules ending in fake-ip / real-ip. */
  fake_ip_filter_mode: 'blacklist' | 'whitelist' | 'rule'
  fake_ip_filter: string[]
  ipv6: boolean
  prefer_h3: boolean
  cache_algorithm: 'lru' | 'arc'
  use_hosts: boolean
  use_system_hosts: boolean
  respect_rules: boolean
  direct_nameserver_follow_policy: boolean
  default_nameserver: string[]
  nameserver: string[]
  fallback: string[]
  fallback_filter: FallbackFilterSettings
  proxy_server_nameserver: string[]
  proxy_server_nameserver_policy: Record<string, string[]>
  direct_nameserver: string[]
  nameserver_policy: Record<string, string[]>
  hosts: Record<string, string[]>
  /** Sync Windows NRPT split-DNS rules into Billow Rust DNS (`Custom > NRPT > Built-in`, R2). */
  sync_nrpt?: boolean
  /** Strict DNS Fail-Closed mode on Billow Rust kernel (R2). */
  fail_closed?: boolean
  /** Three-layer IPv6 leak block preference (TUN data plane + AAAA suppression + WFP, R2). */
  block_ipv6?: boolean
  /** Intercept UDP/TCP port 853 (DoT/DoQ bypass) in desktop TUN (R2). */
  intercept_dot_doq_853?: boolean
}

export type DesktopAppSplitMode = 'exclude' | 'include'

export interface DesktopAppSplit {
  enabled: boolean
  mode: DesktopAppSplitMode
  processes: string[]
}

export interface ActiveRuntimeInstance {
  pid: number
  name: string
  path: string | null
  cmdline_sanitized: string | null
  cwd: string | null
  msix_package_family: string | null
  protected: boolean
}

export interface DesktopProcessEntry {
  name: string
  path: string | null
  protected: boolean
  is_shared_runtime?: boolean
  msix_package_family?: string | null
  active_instances?: ActiveRuntimeInstance[]
}

export interface DesktopProcessList {
  supported: boolean
  reason: string | null
  processes: DesktopProcessEntry[]
}

export interface DesktopInstalledApp {
  name: string
  process_name: string
  path: string | null
  app_id: string | null
  icon: string | null
  protected: boolean
  package_family?: string | null
  is_msix?: boolean
}

export type ResolvedAppTargetKind =
  | 'executable'
  | 'shortcut'
  | 'msix_package'
  | 'app_exec_link'
  | 'directory'

export interface ResolvedAppTarget {
  kind: ResolvedAppTargetKind
  display_name: string
  process_name: string | null
  path: string | null
  package_family: string | null
  icon: string | null
  protected: boolean
}

export interface DesktopInstalledAppList {
  supported: boolean
  reason: string | null
  cached: boolean
  apps: DesktopInstalledApp[]
}

export interface ExternalControllerSettings {
  enabled: boolean
  bind: string
  port: number
  secret: string
  cors_allow_origins: string[]
  cors_allow_private_network: boolean
}

export function defaultExternalController(): ExternalControllerSettings {
  return {
    enabled: false,
    bind: '127.0.0.1',
    port: 9090,
    secret: '',
    cors_allow_origins: ['*'],
    cors_allow_private_network: true,
  }
}

export interface LinuxSystemProxyStatus {
  desktop: string
  wm_name: string | null
  supported: boolean
  backend: string | null
  reason: string | null
  env_command: string
}

export interface TunSettings {
  /** '' leaves the stack to the profile, then the kernel (mips since mihomo v1.19.32). */
  stack: '' | 'mips' | 'mixed' | 'system' | 'gvisor'
  auto_route: boolean
  auto_detect_interface: boolean
  strict_route: boolean
  dns_hijack: string[]
  mtu: number
  device: string
  /** `tun.route-address`; null follows the profile. Desktop only. */
  route_address: string[] | null
  /** `tun.route-exclude-address`; null follows the profile. Desktop only. */
  route_exclude_address: string[] | null
  /** Auto-exclude active third-party VPN virtual adapters in desktop TUN route planning (R2). */
  auto_exclude_vpn?: boolean
  /** Custom VPN / corporate private CIDRs excluded from desktop TUN routing (R2). */
  vpn_exclude_cidrs?: string[]
}

/** Per-protocol sniff ports (`443` or `8000-9000`); null keeps the sniffer block's own. */
export interface SniffPorts {
  http: string[] | null
  tls: string[] | null
  quic: string[] | null
}

export interface ProviderRow {
  name: string
  kind: 'proxy' | 'rule'
  vehicle: string
  behavior: string
  format: string
  count: number
  updated_at: string
  used: number | null
  total: number | null
  expire: number | null
}

export interface ProvidersResult {
  providers: ProviderRow[]
  error: string | null
}

export type TailscaleRoutingScope = 'network' | 'custom'

export interface TailscaleRoutingSettings {
  enabled: boolean
  node_name: string
  scope: TailscaleRoutingScope
  routes: string[]
  magic_dns: boolean
  tailnet_domain: string
}

export function defaultTailscaleRouting(): TailscaleRoutingSettings {
  return {
    enabled: false,
    node_name: '',
    scope: 'network',
    routes: [],
    magic_dns: true,
    tailnet_domain: '',
  }
}

export type TailscaleRoutingStatus =
  | 'disabled'
  | 'active'
  | 'inactive_node_missing'
  | 'inactive_dns_disabled'
  | 'inactive_node_incompatible'
  | 'inactive_magic_dns_incompatible'
  | 'conflict_with_bypass'

export type TailscaleRoutingMissingReason =
  | 'no_profile'
  | 'no_node_selected'
  | 'node_disabled'
  | 'overlay_disabled'
  | 'node_not_found'
  | 'node_name_incompatible'
  | 'magic_dns_node_name_incompatible'

export interface TailscaleRoutingState {
  status: TailscaleRoutingStatus | string
  runtime_node_name: string | null
  missing_reason: TailscaleRoutingMissingReason | string | null
  dns_disabled: boolean
  conflict_with_bypass: boolean
  injected_rules: string[]
  injected_dns_policies: string[]
}

export function defaultTailscaleRoutingState(): TailscaleRoutingState {
  return {
    status: 'disabled',
    runtime_node_name: null,
    missing_reason: null,
    dns_disabled: false,
    conflict_with_bypass: false,
    injected_rules: [],
    injected_dns_policies: [],
  }
}

export type TailscalePhase =
  | 'idle'
  | 'unregistered'
  | 'pending_auth'
  | 'authorized'
  | 'connecting'
  | 'online'
  | 'key_expired'
  | 'error'

export type TailscalePeerPath = 'lan' | 'p2p' | 'derp' | 'idle'

export interface TailscaleSelfNode {
  hostname: string
  dns_name: string | null
  tailnet: string | null
  ips: string[]
  home_derp_id: number | null
  home_derp_code: string | null
  home_derp_name: string | null
  key_expiry: string | null
  via_dialer_proxy: boolean
}

export interface TailscaleExitNode {
  configured: string | null
  active_peer_name: string | null
  active_peer_ip: string | null
  allow_lan_access: boolean
}

export interface TailscalePeerStatus {
  name: string
  dns_name: string
  ips: string[]
  online: boolean
  path: TailscalePeerPath | string
  active_endpoint: string | null
  rtt_ms: number | null
  derp_region: number | null
  advertised_routes: string[]
  is_exit_node: boolean
  is_active_exit: boolean
}

export interface TailscaleStatus {
  phase: TailscalePhase | string
  self_node: TailscaleSelfNode
  exit_node: TailscaleExitNode
  peers: TailscalePeerStatus[]
  last_error: string | null
}

export interface TailscalePingResult {
  ok: boolean
  target: string
  resolved_ip: string | null
  path: TailscalePeerPath | string
  latency_ms: number | null
  error: string | null
}

export interface TailscaleLogoutResult {
  status: string
}

export interface KernelSettings {
  auto_connect: boolean
  close_connections_on_switch: boolean
  subscription_user_agent: string
  mixed_port: number | null
  allow_lan: boolean | null
  ipv6: boolean | null
  log_level: string | null
  unified_delay: boolean | null
  tcp_concurrent: boolean | null
  find_process_mode: string | null
  test_url: string
  test_timeout_ms: number
  /** Delay probe mode (`http`, `tcping`, `http_fallback_tcping`) (R10). */
  test_mode: NodeTestMode
  /** Delay probe concurrency (1–32; 0 means default 16) (R10). */
  test_concurrency: number
  /** Optional per-group delay test URL overrides (R10). */
  group_test_urls: Record<string, string>
  sniffer: boolean | null
  /** TCP keep-alive interval in seconds; 0 turns keep-alive off, null follows the profile. */
  keep_alive_interval: number | null
  /** `user:pass` pairs LAN clients sign in with; loopback stays exempt. */
  lan_auth: string[]
  /** Source ranges allowed to use the inbound ports; empty follows the profile. */
  lan_allowed_ips: string[]
  system_proxy: SystemProxySettings
  dns_override: boolean
  /** Sent only when toggling the override, never included in saved settings. */
  dns_impact_guard?: string
  dns: DnsSettings
  tun: TunSettings
  /** Desktop per-app / per-process split routing rules (R6, ADR-1). */
  desktop_app_split: DesktopAppSplit
  /** Per-application fine-grained routing, shared-runtime filters, split-lanes & LAN whitelist (R3). */
  app_routing?: AppRoutingConfig
  /** Up to 16 user-defined custom local proxy inbounds (R4). */
  custom_inbounds?: CustomInbound[]
  /** Dedicated Windows WSL 2 mixed proxy channel (R5, default OFF). */
  wsl_proxy?: WslInboundConfig
  /** Managed reversible Tailnet routing & MagicDNS injection (R3, ADR-5). */
  tailscale_routing: TailscaleRoutingSettings
  /** GEO databases; null follows the profile (false = db/MMDB, true = dat). */
  geodata_mode: boolean | null
  geodata_loader: 'standard' | 'memconservative' | null
  geo_auto_update: boolean | null
  geo_update_interval: number | null
  /** '' follows the profile's geox-url; otherwise a named mirror. */
  geo_source: GeoSource
  /** Individual URL overrides per GEO database. */
  geo_urls: GeoUrls
  /** Sniffer details layered on the final sniffer block while it is on; null follows it. */
  sniff_ports: SniffPorts
  sniff_force_domain: string[] | null
  sniff_skip_domain: string[] | null
  sniff_override_destination: boolean | null
  /** Extra inbound ports; 0 turns a listener off, null follows the profile. */
  socks_port: number | null
  /** mihomo `port`, the HTTP-only listener. */
  http_port: number | null
  redir_port: number | null
  tproxy_port: number | null
  /** Outbound interface; '' drops the profile's, null follows it. */
  interface_name: string | null
  /** Linux `routing-mark`; 0 drops the profile's, null follows it. */
  routing_mark: number | null
  /** Device-local: hidden probe group and listener for per-node service checks (R1). */
  node_probe?: boolean
  /** Device-local Kill Switch (R5); changed only through `set_kill_switch`. */
  kill_switch?: boolean
  kill_switch_allow_lan?: boolean
  /** Windows persistent WFP Kill Switch opt-in (R8, default OFF). */
  persistent_kill_switch?: boolean
  /** Windows persistent Kill Switch offline LAN/NAS whitelist opt-in (R8, default OFF). */
  kill_switch_offline_lan_whitelist?: boolean
  /** Optional external Clash/Mihomo controller API exposure (R12). */
  external_controller?: ExternalControllerSettings
}

export type GeoSource = '' | 'github' | 'jsdelivr' | 'testingcf'

export interface GeoFile {
  key: string
  label: string
  file: string
  exists: boolean
  size: number | null
  modified_ms: number | null
}

export interface ProviderProxy {
  name: string
  node_type: string
  tags: string[]
  delay_ms: number | null
  alive: boolean | null
}

export interface ProviderDetail {
  kind: 'proxy' | 'rule'
  name: string
  proxies: ProviderProxy[]
  rules: string[]
  total: number
  notice: string | null
  source: string | null
}

export const DNS_IMPACT_CATEGORIES = [
  'nameserver', 'nameserver-policy', 'fallback', 'default-nameserver',
  'proxy-server-nameserver', 'direct-nameserver', 'other', 'hosts',
] as const

export type DnsImpactCategory = typeof DNS_IMPACT_CATEGORIES[number]
export type DnsCategoryHashes = Partial<Record<DnsImpactCategory, string>>

export interface DnsImpact {
  dns_fields: number
  nameserver_count?: number
  policy_entries?: number
  host_entries: number
  overlapping_hosts?: number
  category_hashes?: DnsCategoryHashes
  fingerprint: string
  invalid: boolean
}

export interface ConfigValues {
  dns_impact?: DnsImpact
  mixed_port: number | null
  allow_lan: boolean | null
  ipv6: boolean | null
  log_level: string | null
  unified_delay: boolean | null
  tcp_concurrent: boolean | null
  find_process_mode: string | null
  keep_alive_interval: number | null
  disable_keep_alive: boolean | null
  socks_port: number | null
  /** The profile's own `port`; `mixed_port` falls back to it. */
  http_port: number | null
  redir_port: number | null
  tproxy_port: number | null
  interface_name: string | null
  routing_mark: number | null
  /** `sniffer.enable` in the profile. */
  sniffer: boolean | null
  sniff_http_ports: string[] | null
  sniff_tls_ports: string[] | null
  sniff_quic_ports: string[] | null
  sniff_force_domain: string[] | null
  sniff_skip_domain: string[] | null
  sniff_override_destination: boolean | null
  tun_route_address: string[] | null
  tun_route_exclude_address: string[] | null
}

export type OverrideSourceKind = 'local' | 'remote'
export type OverrideKind = 'yaml' | 'script'

export interface OverrideItemView {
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
  kind: OverrideKind
  content_sha256: string
  confirmed_script_sha256: string | null
  needs_script_confirmation: boolean
}

export interface SaveOverrideItemInput {
  id?: string | null
  name: string
  source_kind?: OverrideSourceKind
  global?: boolean
  enabled?: boolean
  content?: string
  url?: string
  user_agent?: string
  interval_hours?: number
  confirm_script_sha256?: string | null
}

export interface OverrideStepTrace {
  source_id: string
  name: string
  kind: string
  logs: string[]
  error: string | null
  skipped_reason: string | null
}

/** A 覆写 applied to its profile without saving. */
export interface OverridePreview {
  yaml: string
  logs: string[]
  rule_warnings?: string[]
  steps?: OverrideStepTrace[]
}

export interface PipelineStageCounts {
  proxies: number
  proxy_groups: number
  rules: number
  lines: number
}

export interface PipelineStageSummary {
  stage: string
  label: string
  steps: OverrideStepTrace[]
  counts: PipelineStageCounts
  changed_keys: string[]
  added_lines: number
  removed_lines: number
  yaml_preview: string
  truncated: boolean
  total_lines: number
  error: string | null
}

export interface FullOverridePreview {
  profile_id: string
  profile_name: string
  stages: PipelineStageSummary[]
  final_yaml: string
  final_truncated: boolean
  final_total_lines: number
  logs: string[]
  rule_warnings?: string[]
  visual_rule_warnings: VisualRuleWarning[]
  error_stage: string | null
  error: string | null
}

export const VISUAL_RULE_TYPES = [
  'DOMAIN',
  'DOMAIN-SUFFIX',
  'DOMAIN-KEYWORD',
  'DOMAIN-REGEX',
  'DOMAIN-WILDCARD',
  'IP-CIDR',
  'IP-CIDR6',
  'SRC-IP-CIDR',
  'GEOIP',
  'GEOSITE',
  'IP-ASN',
  'RULE-SET',
  'PROCESS-NAME',
  'PROCESS-PATH',
  'DST-PORT',
  'NETWORK',
] as const

export type VisualRuleType = (typeof VISUAL_RULE_TYPES)[number]

export type VisualRulePosition = 'prepend' | 'before_match'

export type VisualRuleScope =
  | { kind: 'global' }
  | { kind: 'profile'; profile_id: string }

export interface VisualRule {
  id: string
  enabled: boolean
  scope: VisualRuleScope
  rule_type: VisualRuleType
  value: string
  policy: string
  no_resolve: boolean
  note: string
  position?: VisualRulePosition
}

export interface VisualRulesState {
  next_id: number
  rules: VisualRule[]
}

export interface VisualRuleWarning {
  rule_id: string
  policy: string
  reason: string
}

export interface VisualRulesPreview {
  lines: string[]
  before_match_lines: string[]
  warnings: VisualRuleWarning[]
}

export function emptyVisualRulesState(): VisualRulesState {
  return { next_id: 1, rules: [] }
}

export type VisualRuleProviderBehavior = 'domain' | 'ipcidr' | 'classical'
export type VisualRuleProviderFormat = 'yaml' | 'mrs' | 'text'

export interface VisualRuleProvider {
  id: string
  enabled: boolean
  name: string
  url: string
  behavior: VisualRuleProviderBehavior
  format: VisualRuleProviderFormat
  interval: number
  policy: string
  no_resolve: boolean
  pack_id?: string | null
  note: string
}

export interface VisualProxyProvider {
  id: string
  enabled: boolean
  name: string
  url: string
  interval: number
  health_check_enable: boolean
  health_check_url: string
  health_check_interval: number
  filter: string
  exclude_filter: string
  override_prefix: string
  target_groups: string[]
  note: string
}

export interface VisualProvidersState {
  next_rule_id: number
  next_proxy_id: number
  rule_providers: VisualRuleProvider[]
  proxy_providers: VisualProxyProvider[]
}

export interface VisualProviderWarning {
  provider_id: string
  provider_name: string
  kind: 'rule' | 'proxy'
  reason: string
}

export interface CuratedRulePackProviderSpec {
  name: string
  url: string
  behavior: VisualRuleProviderBehavior
  format: VisualRuleProviderFormat
  interval: number
  no_resolve: boolean
}

export interface CuratedRulePack {
  id: string
  name: string
  description: string
  category: string
  default_policy: string
  upstream_repo: string
  update_strategy: string
  providers: CuratedRulePackProviderSpec[]
}

export function emptyVisualProvidersState(): VisualProvidersState {
  return {
    next_rule_id: 1,
    next_proxy_id: 1,
    rule_providers: [],
    proxy_providers: [],
  }
}

export function visualRuleSupportsNoResolve(ruleType: VisualRuleType): boolean {
  return (
    ruleType === 'IP-CIDR' ||
    ruleType === 'IP-CIDR6' ||
    ruleType === 'GEOIP' ||
    ruleType === 'RULE-SET' ||
    ruleType === 'IP-ASN'
  )
}

export function formatVisualRuleLine(
  rule: Pick<VisualRule, 'rule_type' | 'value' | 'policy' | 'no_resolve'>,
): string {
  const value = rule.value.trim()
  const policy = rule.policy.trim()
  if (rule.no_resolve && visualRuleSupportsNoResolve(rule.rule_type)) {
    return `${rule.rule_type},${value},${policy},no-resolve`
  }
  return `${rule.rule_type},${value},${policy}`
}

export type SnapshotTrigger =
  | 'subscription_update'
  | 'yaml_edit'
  | 'override_save'
  | 'visual_rules_save'
  | 'visual_providers_save'
  | 'auto_sync_pull'
  | 'manual_rollback'
  | 'manual_checkpoint'

export type SnapshotScope =
  | { kind: 'profile'; profile_id: string; profile_name: string }
  | { kind: 'workspace' }

export interface SnapshotMeta {
  id: string
  created_ms: number
  trigger: SnapshotTrigger
  scope: SnapshotScope
  content_sha256: string
  byte_size: number
  proxy_count: number
  rule_count: number
  summary: string
}

export interface SnapshotDiffView {
  meta: SnapshotMeta
  snapshot_text: string
  current_text: string
}

export type WinServiceState =
  | 'not_installed'
  | 'running'
  | 'stopped'
  | 'needs_repair'
  | 'unsupported'

export interface WinServiceStatus {
  supported: boolean
  state: WinServiceState
  service_name: string
  installed_version: string | null
  expected_version: string
  active_kernel_pid: number | null
  detail: string | null
}

export function defaultWinServiceStatus(): WinServiceStatus {
  return {
    supported: false,
    state: 'unsupported',
    service_name: 'BillowKernelService',
    installed_version: null,
    expected_version: '',
    active_kernel_pid: null,
    detail: null,
  }
}

export type WifiSceneAction = 'direct' | 'disconnect'
export type WifiPermissionState = 'granted' | 'denied' | 'restricted' | 'unknown'
export type WifiScenePlatformMode = 'desktop' | 'android' | 'ios_on_demand'
export type SceneNetworkKind = 'unknown' | 'wifi' | 'cellular' | 'wired' | 'none'
export type SceneConditionKind =
  | 'wifi_ssid'
  | 'cellular'
  | 'wired'
  | 'default_fallback'
  | 'ipv4_gateway'
  | 'local_cidr'
  | 'interface_name'
  | 'dns_suffix'
  | 'windows_network_category'
  | 'composite'

export type InterfaceMatchMode = 'contains' | 'exact'
export type WindowsNetworkCategory = 'public' | 'private' | 'domain'

export interface SceneMatchCondition {
  kind: SceneConditionKind
  values: string[]
  interface_match_mode?: InterfaceMatchMode
}

export interface NetworkContext {
  ssid: string | null
  network_kind: SceneNetworkKind
  ipv4_gateways: string[]
  local_cidrs: string[]
  local_ips: string[]
  interface_names: string[]
  dns_suffixes: string[]
  windows_network_category: WindowsNetworkCategory | null
  windows_network_categories: WindowsNetworkCategory[]
}

export function defaultNetworkContext(): NetworkContext {
  return {
    ssid: null,
    network_kind: 'unknown',
    ipv4_gateways: [],
    local_cidrs: [],
    local_ips: [],
    interface_names: [],
    dns_suffixes: [],
    windows_network_category: null,
    windows_network_categories: [],
  }
}

export interface SceneNodeSelection {
  group: string
  node: string
}

export interface SceneRuleActions {
  profile_id?: string | null
  mode?: Mode | null
  node_selections?: SceneNodeSelection[]
  disconnect?: boolean
}

export interface SceneRule {
  id: string
  name: string
  enabled: boolean
  condition: SceneConditionKind
  ssids: string[]
  values?: string[]
  interface_match_mode?: InterfaceMatchMode
  conditions?: SceneMatchCondition[]
  match_all?: boolean
  actions: SceneRuleActions
}

export interface WifiSceneCapabilities {
  conditions: SceneConditionKind[]
  background_full_actions: boolean
  background_actions: string[]
  limitation_note: string | null
}

export interface WifiSceneSettings {
  enabled: boolean
  trusted_ssids: string[]
  action: WifiSceneAction
  /** Ordered multi-rule scene list evaluated top-to-bottom (R11). */
  rules?: SceneRule[]
}

export interface WifiSceneStatus {
  enabled: boolean
  trusted_ssids: string[]
  action: WifiSceneAction
  rules?: SceneRule[]
  current_ssid: string | null
  current_network_kind?: SceneNetworkKind
  permission: WifiPermissionState
  active: boolean
  active_ssid: string | null
  active_rule_id?: string | null
  active_rule_name?: string | null
  overridden: boolean
  platform_mode: WifiScenePlatformMode | string
  capabilities?: WifiSceneCapabilities
  network_context?: NetworkContext
}

export function defaultWifiSceneCapabilities(
  platformMode: WifiScenePlatformMode | string = 'desktop',
): WifiSceneCapabilities {
  if (platformMode === 'ios_on_demand') {
    return {
      conditions: ['wifi_ssid'],
      background_full_actions: false,
      background_actions: ['disconnect'],
      limitation_note:
        'iOS 版为免去定位与 Wi-Fi 额外签名权限（便于仅用 Network Extensions + App Groups 重签），仅通过系统原生 NEOnDemandRule 支持按指定 Wi-Fi SSID 自动断开或离开后重连，不支持在应用内按网络条件自动切换订阅配置、出站模式或代理组节点。',
    }
  }
  if (platformMode === 'android') {
    return {
      conditions: ['wifi_ssid', 'cellular', 'default_fallback'],
      background_full_actions: true,
      background_actions: ['profile', 'mode', 'node', 'disconnect'],
      limitation_note: null,
    }
  }
  return {
    conditions: ['wifi_ssid', 'wired', 'default_fallback'],
    background_full_actions: true,
    background_actions: ['profile', 'mode', 'node', 'disconnect'],
    limitation_note: null,
  }
}

export function defaultWifiSceneSettings(): WifiSceneSettings {
  return { enabled: false, trusted_ssids: [], action: 'direct', rules: [] }
}

export function defaultWifiSceneStatus(): WifiSceneStatus {
  return {
    enabled: false,
    trusted_ssids: [],
    action: 'direct',
    rules: [],
    current_ssid: null,
    current_network_kind: 'unknown',
    permission: 'unknown',
    active: false,
    active_ssid: null,
    active_rule_id: null,
    active_rule_name: null,
    overridden: false,
    platform_mode: 'desktop',
    capabilities: defaultWifiSceneCapabilities('desktop'),
  }
}

export const BACKUP_CATEGORIES = [
  'profiles',
  'override_library',
  'visual_rules',
  'custom_nodes',
  'app_settings',
] as const

export type BackupCategory = (typeof BACKUP_CATEGORIES)[number]
export type CategorySource = 'local' | 'remote'
export type ProfileNameConflictPolicy = 'overwrite' | 'keep_copy'

export interface CategoryDiff {
  category: BackupCategory
  changed: boolean
  local_count: number
  remote_count: number
  added: string[]
  modified: string[]
  removed: string[]
  name_conflicts: string[]
}

export interface BackupDiffSummary {
  has_changes: boolean
  categories: CategoryDiff[]
}

export type SyncPhase = 'idle' | 'syncing' | 'synced' | 'conflict' | 'error'
export type SyncConflictResolution =
  | 'keep_local'
  | 'use_remote'
  | {
      merge_by_category: {
        categories: Partial<Record<BackupCategory, CategorySource>>
        profile_conflict?: ProfileNameConflictPolicy
      }
    }

export interface SyncConflictInfo {
  detected_ms: number
  local_hash: string
  remote_rev: number
  remote_file: string
  remote_device: string
  remote_updated_ms: number
  remote_encrypted: boolean
  remote_hash: string
  /** Structured sanitized local-vs-remote diff summary when readable (R7). */
  diff?: BackupDiffSummary | null
}

export interface SyncStatus {
  enabled: boolean
  interval_mins: number
  max_remote: number
  encrypted: boolean
  passphrase_stored: boolean
  secret_store_available: boolean
  secret_store_backend: string
  secret_store_reason: string | null
  phase: SyncPhase
  last_synced_ms: number | null
  last_synced_rev: number
  conflict: SyncConflictInfo | null
  last_error: string | null
  local_dirty: boolean
}

export function defaultSyncStatus(): SyncStatus {
  return {
    enabled: false,
    interval_mins: 15,
    max_remote: 10,
    encrypted: false,
    passphrase_stored: false,
    secret_store_available: false,
    secret_store_backend: 'none',
    secret_store_reason: null,
    phase: 'idle',
    last_synced_ms: null,
    last_synced_rev: 0,
    conflict: null,
    last_error: null,
    local_dirty: false,
  }
}

/**
 * Read-only summary of the running config. Each layer holds top-level options
 * only; list sections are counted and credentials arrive masked.
 */
export interface ConfigOverview {
  effective: Record<string, unknown>
  /** Profile with its 覆写 merged, before Billow's settings. */
  prepared: Record<string, unknown>
  /** The profile file alone. */
  profile: Record<string, unknown>
  counts: Record<string, number>
  group_types: Record<string, number>
  running: boolean
}

export function normalizeConfigOverview(raw: unknown): ConfigOverview {
  const value = obj(raw)
  const layer = (item: unknown): Record<string, unknown> =>
    item && typeof item === 'object' && !Array.isArray(item) ? (item as Record<string, unknown>) : {}
  const counts = (item: unknown): Record<string, number> =>
    Object.fromEntries(Object.entries(layer(item)).filter((entry): entry is [string, number] => typeof entry[1] === 'number'))
  return {
    effective: layer(value.effective),
    prepared: layer(value.prepared),
    profile: layer(value.profile),
    counts: counts(value.counts),
    group_types: counts(value.group_types),
    running: Boolean(value.running),
  }
}

/** Record types the DNS query tool offers (R31); the backend checks the same list. */
export const DNS_QUERY_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'HTTPS'] as const
export type DnsQueryType = (typeof DNS_QUERY_TYPES)[number]

/** What the query tool lets the user pick: one record type, or both address types at once. */
export const DNS_ADDRESS_PAIR = 'A+AAAA'
export type DnsQueryChoice = DnsQueryType | typeof DNS_ADDRESS_PAIR

export function dnsChoiceTypes(choice: DnsQueryChoice): DnsQueryType[] {
  return choice === DNS_ADDRESS_PAIR ? ['A', 'AAAA'] : [choice]
}

export interface DnsAnswer {
  type: string
  value: string
  ttl: number
}

export interface DnsQueryResult {
  name: string
  qtype: string
  /** DNS RCODE from the kernel; null when no answer arrived. */
  status: number | null
  answers: DnsAnswer[]
  elapsed_ms: number
  error: string | null
}

export interface DnsCompareResult {
  name: string
  qtype: string
  direct: DnsQueryResult
  proxy: DnsQueryResult
  direct_server: string
  differs: boolean
  fake_ip_detected: boolean
}

/**
 * Hostname check mirrored from the backend: 1–253 chars, dot-separated
 * 1–63 char labels of ASCII letters, digits, `-` or `_`, no edge hyphens.
 * A single trailing dot is allowed.
 */
export function isValidDnsName(raw: string): boolean {
  let name = raw.trim()
  if (name.endsWith('.')) name = name.slice(0, -1)
  if (!name || name.length > 253) return false
  return name
    .split('.')
    .every((label) => label.length > 0 && label.length <= 63 && /^[A-Za-z0-9_-]+$/.test(label) && !label.startsWith('-') && !label.endsWith('-'))
}

/** The host in pasted text: `https://host/path`, `host/path` and `host:port` all give `host`. */
export function dnsHostOf(raw: string): string {
  let text = raw.trim()
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(text)?.[0]
  if (scheme || /[/?#]|[^\x00-\x7f]/.test(text)) {
    try {
      // Only http(s) hosts are normalized by URL, so other schemes are read as http.
      text = new URL(`http://${text.slice(scheme?.length ?? 0)}`).hostname
    } catch {
      /* Not an address: keep what was typed, so the form can say what is wrong. */
    }
  } else if (/^[^:\s[]+:\d+$/.test(text)) {
    text = text.slice(0, text.lastIndexOf(':'))
  }
  return text.replace(/\.$/, '').trim()
}

export type DnsInput = { name: string; problem: null } | { name: null; problem: 'empty' | 'ip' | 'invalid' }

/**
 * Read a domain from what the user typed or pasted. `isValidDnsName` mirrors the
 * backend and accepts dotted numbers, so addresses are told apart here.
 */
export function parseDnsInput(raw: string): DnsInput {
  const name = dnsHostOf(raw)
  if (!name) return { name: null, problem: 'empty' }
  if (/^\d+(\.\d+){3}$/.test(name) || /^\[?[0-9a-f.]*:[0-9a-f:.]*(%\w+)?(\]|$)/i.test(name)) return { name: null, problem: 'ip' }
  return isValidDnsName(name) ? { name, problem: null } : { name: null, problem: 'invalid' }
}

export function normalizeDnsQueryResult(raw: unknown): DnsQueryResult {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const text = (item: unknown) => (typeof item === 'string' ? item : '')
  const count = (item: unknown) => (typeof item === 'number' && Number.isFinite(item) && item >= 0 ? item : 0)
  const answers = Array.isArray(value.answers) ? value.answers : []
  return {
    name: text(value.name),
    qtype: text(value.qtype),
    status: typeof value.status === 'number' && Number.isFinite(value.status) ? value.status : null,
    answers: answers
      .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object')
      .map((item) => ({ type: text(item.type), value: text(item.value), ttl: count(item.ttl) }))
      .filter((item) => item.value !== ''),
    elapsed_ms: count(value.elapsed_ms),
    error: typeof value.error === 'string' && value.error ? value.error : null,
  }
}

export function normalizeDnsCompareResult(raw: unknown): DnsCompareResult {
  const value = obj(raw)
  return {
    name: str(value.name),
    qtype: str(value.qtype),
    direct: normalizeDnsQueryResult(value.direct),
    proxy: normalizeDnsQueryResult(value.proxy),
    direct_server: str(value.direct_server),
    differs: Boolean(value.differs),
    fake_ip_detected: Boolean(value.fake_ip_detected),
  }
}

/**
 * One exit-IP lookup (R40): the IP the internet sees, its region and ISP, the
 * service that answered and when. Streaming unlock checks are out of scope (R47).
 */
export interface ExitIpInfo {
  ip: string
  region: string
  isp: string
  service: string
  time_ms: number
  /** Optional ipapi.is details (R3), only present while exit IP details are on. */
  asn_org?: string
  /** `datacenter` | `residential` | `mobile` | `vpn`. */
  ip_type?: string
  /** `low` | `medium` | `high`. */
  risk?: string
  /** ISO 3166-1 alpha-2, upper case. */
  country_code?: string
}

export function normalizeExitIp(raw: unknown): ExitIpInfo | null {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const text = (item: unknown) => (typeof item === 'string' ? item.trim() : '')
  const ip = text(value.ip)
  if (!ip) return null
  const asnOrg = text(value.asn_org)
  const ipType = text(value.ip_type).toLowerCase()
  const risk = text(value.risk).toLowerCase()
  const countryCode = text(value.country_code).toUpperCase()
  return {
    ip,
    region: text(value.region),
    isp: text(value.isp),
    service: text(value.service),
    time_ms:
      typeof value.time_ms === 'number' && Number.isFinite(value.time_ms) && value.time_ms > 0
        ? value.time_ms
        : Date.now(),
    // Detail fields stay absent unless the backend sent them, so the basic
    // lookup keeps its exact shape (R3).
    ...(asnOrg && { asn_org: asnOrg }),
    ...(EXIT_IP_TYPES.includes(ipType) && { ip_type: ipType }),
    ...(EXIT_IP_RISKS.includes(risk) && { risk }),
    ...(/^[A-Z]{2}$/.test(countryCode) && { country_code: countryCode }),
  }
}

const EXIT_IP_TYPES = ['datacenter', 'residential', 'mobile', 'vpn']
const EXIT_IP_RISKS = ['low', 'medium', 'high']

// ── Network diagnostics (R1, R2) ──

export type ProbeCategory = 'ai' | 'streaming' | 'gaming'

/** Built-in service ids, in the order the backend checks them. */
export const PROBE_SERVICES = [
  { id: 'chatgpt', name: 'ChatGPT', category: 'ai' as ProbeCategory },
  { id: 'claude', name: 'Claude', category: 'ai' as ProbeCategory },
  { id: 'gemini', name: 'Gemini', category: 'ai' as ProbeCategory },
  { id: 'netflix', name: 'Netflix', category: 'streaming' as ProbeCategory },
  { id: 'youtube_premium', name: 'YouTube Premium', category: 'streaming' as ProbeCategory },
  { id: 'disney_plus', name: 'Disney+', category: 'streaming' as ProbeCategory },
  { id: 'spotify', name: 'Spotify', category: 'streaming' as ProbeCategory },
  { id: 'tiktok', name: 'TikTok', category: 'streaming' as ProbeCategory },
  { id: 'steam', name: 'Steam', category: 'gaming' as ProbeCategory },
] as const

export type ProbeStatus = 'available' | 'restricted' | 'unavailable' | 'failed'

/** One service verdict; `reason` is a machine code the UI translates. */
export interface ServiceProbeResult {
  id: string
  name: string
  status: ProbeStatus
  region: string | null
  reason: string | null
  elapsed_ms: number
}

export function normalizeServiceProbeResult(raw: unknown): ServiceProbeResult | null {
  const row = obj(raw)
  const id = str(row.id)
  if (!id) return null
  const status = str(row.status)
  return {
    id,
    name: str(row.name) || id,
    status: status === 'available' || status === 'restricted' || status === 'unavailable' ? status : 'failed',
    region: optStr(row.region),
    reason: optStr(row.reason),
    elapsed_ms: num(row.elapsed_ms) ?? 0,
  }
}

export function normalizeServiceProbeResults(raw: unknown): ServiceProbeResult[] {
  return list(raw).flatMap((item) => {
    const normalized = normalizeServiceProbeResult(item)
    return normalized ? [normalized] : []
  })
}

/** One session-scoped node latency sample for sparkline & stability metrics (R8). */
export interface NodeDelaySample {
  delay: number | null
  failed: boolean
  at: number
}

export const HOME_LAYOUT_MODULES = [
  'traffic',
  'runtime',
  'plan',
  'today_usage',
  'exit_ip',
  'websites',
  'groups',
  'tailscale',
] as const

export type HomeLayoutModuleId = (typeof HOME_LAYOUT_MODULES)[number]

/** Persisted order and visibility of optional Home Bento modules (R4). */
export interface HomeLayoutConfig {
  order: HomeLayoutModuleId[]
  hidden: HomeLayoutModuleId[]
}

export function defaultHomeLayout(): HomeLayoutConfig {
  return {
    order: [...HOME_LAYOUT_MODULES],
    hidden: [],
  }
}

export function normalizeHomeLayout(
  raw: unknown,
  flags?: { autoExitIp?: boolean; homeTodayUsage?: boolean },
): HomeLayoutConfig {
  const valid = new Set<string>(HOME_LAYOUT_MODULES)
  const record = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {}
  const rawOrder = Array.isArray(record.order) ? record.order : []
  const rawHidden = Array.isArray(record.hidden) ? record.hidden : []

  const order: HomeLayoutModuleId[] = []
  const seenOrder = new Set<string>()
  for (const item of rawOrder) {
    if (typeof item !== 'string') continue
    const id = item.trim()
    if (valid.has(id) && !seenOrder.has(id)) {
      seenOrder.add(id)
      order.push(id as HomeLayoutModuleId)
    }
  }
  for (const id of HOME_LAYOUT_MODULES) {
    if (!seenOrder.has(id)) {
      seenOrder.add(id)
      order.push(id)
    }
  }

  const hidden: HomeLayoutModuleId[] = []
  const seenHidden = new Set<string>()
  for (const item of rawHidden) {
    if (typeof item !== 'string') continue
    const id = item.trim()
    if (valid.has(id) && !seenHidden.has(id)) {
      seenHidden.add(id)
      hidden.push(id as HomeLayoutModuleId)
    }
  }

  const applyFlag = (id: HomeLayoutModuleId, enabled: boolean | undefined) => {
    if (typeof enabled !== 'boolean') return
    const idx = hidden.indexOf(id)
    if (!enabled && idx === -1) hidden.push(id)
    else if (enabled && idx !== -1) hidden.splice(idx, 1)
  }
  applyFlag('exit_ip', flags?.autoExitIp)
  applyFlag('today_usage', flags?.homeTodayUsage)

  return { order, hidden }
}

export const MAX_WEBSITE_CHECK_TARGETS = 12

/** One user-configurable target for the Home on-demand website connectivity probe (R6). */
export interface WebsiteCheckTarget {
  id: string
  name: string
  url: string
}

export const DEFAULT_WEBSITE_CHECK_TARGETS: readonly WebsiteCheckTarget[] = [
  { id: 'google', name: 'Google', url: 'https://www.google.com/generate_204' },
  { id: 'github', name: 'GitHub', url: 'https://github.com' },
  { id: 'youtube', name: 'YouTube', url: 'https://www.youtube.com/generate_204' },
  { id: 'chatgpt', name: 'ChatGPT', url: 'https://chatgpt.com' },
  { id: 'cloudflare', name: 'Cloudflare', url: 'https://cp.cloudflare.com/generate_204' },
]

export function defaultWebsiteCheckTargets(): WebsiteCheckTarget[] {
  return DEFAULT_WEBSITE_CHECK_TARGETS.map((item) => ({ ...item }))
}

export function normalizeWebsiteCheckTargets(raw: unknown): WebsiteCheckTarget[] {
  if (!Array.isArray(raw)) return defaultWebsiteCheckTargets()
  const out: WebsiteCheckTarget[] = []
  const seenIds = new Set<string>()
  const seenUrls = new Set<string>()
  for (let i = 0; i < raw.length; i += 1) {
    if (out.length >= MAX_WEBSITE_CHECK_TARGETS) break
    const item = raw[i]
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    const url = typeof rec.url === 'string' ? rec.url.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 512) : ''
    const parsed = parseHttpUrl(url)
    if (!parsed) continue
    const urlKey = url.toLowerCase()
    if (seenUrls.has(urlKey)) continue
    seenUrls.add(urlKey)
    let name = typeof rec.name === 'string' ? rec.name.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 48) : ''
    if (!name) name = parsed.hostname.replace(/^www\./i, '') || 'Site'
    let id = typeof rec.id === 'string' ? rec.id.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 64) : ''
    if (!id || seenIds.has(id)) {
      let seq = i + 1
      while (seenIds.has(`site-${seq}`)) seq += 1
      id = `site-${seq}`
    }
    seenIds.add(id)
    out.push({ id, name, url })
  }
  return out
}

/** One website connectivity check result returned to the Home Bento card (R6). */
export interface WebsiteProbeResult {
  id: string
  name: string
  url: string
  ok: boolean
  status_code: number | null
  latency_ms: number | null
  error: string | null
}

export function normalizeWebsiteProbeResult(raw: unknown): WebsiteProbeResult | null {
  const row = obj(raw)
  const id = str(row.id)
  if (!id) return null
  const statusCode = num(row.status_code)
  const latencyMs = num(row.latency_ms)
  return {
    id,
    name: str(row.name) || id,
    url: str(row.url),
    ok: Boolean(row.ok),
    status_code: statusCode !== null ? Math.trunc(statusCode) : null,
    latency_ms: latencyMs !== null ? Math.max(0, Math.round(latencyMs)) : null,
    error: optStr(row.error),
  }
}

export function normalizeWebsiteProbeResults(raw: unknown): WebsiteProbeResult[] {
  return list(raw).flatMap((item) => {
    const normalized = normalizeWebsiteProbeResult(item)
    return normalized ? [normalized] : []
  })
}

/** Progressive `website-probe-item` event emitted as each site finishes (R6). */
export interface WebsiteProbeItemEvent {
  run_id: number | null
  result: WebsiteProbeResult
}

export function normalizeWebsiteProbeItemEvent(raw: unknown): WebsiteProbeItemEvent | null {
  const value = obj(raw)
  const result = normalizeWebsiteProbeResult(value.result)
  if (!result) return null
  const runId = num(value.run_id)
  return {
    run_id: runId !== null ? Math.trunc(runId) : null,
    result,
  }
}

/** Progressive `service-probe-item` event emitted as each service finishes. */
export interface ServiceProbeItemEvent {
  run_id: number | null
  node: string | null
  result: ServiceProbeResult
}

export function normalizeServiceProbeItemEvent(raw: unknown): ServiceProbeItemEvent | null {
  const value = obj(raw)
  const result = normalizeServiceProbeResult(value.result)
  if (!result) return null
  const runId = num(value.run_id)
  return {
    run_id: runId !== null ? Math.trunc(runId) : null,
    node: optStr(value.node),
    result,
  }
}

export interface NodeServiceProbeResult {
  node: string
  results: ServiceProbeResult[]
  error: string | null
}

export function normalizeNodeServiceProbeResult(raw: unknown): NodeServiceProbeResult | null {
  const value = obj(raw)
  const node = str(value.node)
  if (!node) return null
  return {
    node,
    results: normalizeServiceProbeResults(value.results),
    error: optStr(value.error),
  }
}

export function normalizeNodeServiceProbeResults(raw: unknown): NodeServiceProbeResult[] {
  return list(raw).flatMap((item) => {
    const parsed = normalizeNodeServiceProbeResult(item)
    return parsed ? [parsed] : []
  })
}

/** What a source can measure besides the download speed. */
export interface BandwidthCapability {
  upload: boolean
  latency: boolean
}

export interface BandwidthTestSource extends BandwidthCapability {
  id: string
  name: string
  url: string
}

export const BANDWIDTH_TEST_SOURCES: readonly BandwidthTestSource[] = [
  { id: 'cloudflare', name: 'Cloudflare', url: 'https://speed.cloudflare.com/__down', upload: true, latency: true },
  { id: 'hetzner', name: 'Hetzner', url: 'https://fsn1-speed.hetzner.com/100MB.bin', upload: false, latency: false },
  { id: 'cachefly', name: 'CacheFly', url: 'https://cachefly.cachefly.net/100mb.test', upload: false, latency: false },
]

/** Known before a run starts. Custom addresses and unknown sources only measure the download. */
export function bandwidthCapability(sourceId: string | null | undefined): BandwidthCapability {
  const source = BANDWIDTH_TEST_SOURCES.find((item) => item.id === sourceId)
  return { upload: source?.upload ?? false, latency: source?.latency ?? false }
}

export const DEFAULT_BANDWIDTH_MAX_DURATION_MS = 10_000
export const DEFAULT_BANDWIDTH_MAX_BYTES = 25 * 1024 * 1024

/** Everything except `cancelled` is a normal end. */
export type BandwidthStopReason = 'completed' | 'max_bytes' | 'max_duration' | 'cancelled'
export type BandwidthPhase = 'latency' | 'download' | 'upload'

export interface BandwidthTestOptions {
  node?: string | null
  sourceId?: string | null
  customUrl?: string | null
  /** Skip the upload; the download then gets the whole traffic cap. */
  downloadOnly?: boolean | null
  /** Cap of each phase. */
  maxDurationMs?: number | null
  /** Cap of download, upload and latency together. */
  maxBytes?: number | null
  runId?: number | null
  /** Unique across tabs, unlike `runId`; names the test when it is cancelled. The store fills it in. */
  testId?: string | null
}

/** Only bytes the server confirmed count. Rates are bytes per second. */
export interface BandwidthUpload {
  bytes_sent: number
  elapsed_ms: number
  avg_bps: number
  peak_bps: number
  /** `null` while the phase is running. */
  stop_reason: BandwidthStopReason | null
}

/** Shared by progress events and results. `null` means not measured, never 0. */
export interface BandwidthMeasurements {
  /** `null`: not run, still running, or failed. */
  download_stop_reason: BandwidthStopReason | null
  /** Error codes such as `timeout`, `http_403`, `tls_cert_invalid`, `connection_closed`, or a transport message. */
  download_error: string | null
  upload: BandwidthUpload | null
  upload_error: string | null
  idle_latency_ms: number | null
  jitter_ms: number | null
  /** Latency while the download / upload was running. */
  download_latency_ms: number | null
  upload_latency_ms: number | null
  /** As `download_error`, or `insufficient_samples`. */
  latency_error: string | null
  /** Traffic of the whole run, including unconfirmed uploads and an estimate for latency requests. */
  total_bytes: number
}

/** The unprefixed transfer fields always describe the download; upload figures are in `upload`. */
export interface BandwidthTestProgress extends BandwidthMeasurements {
  run_id: number | null
  /** The `testId` of the run; `null` when it was started without one. */
  test_id: string | null
  node: string | null
  url: string
  phase: BandwidthPhase
  phase_elapsed_ms: number
  /** Byte budget of the current phase. */
  phase_max_bytes: number
  /** Rate of the latest upload block; 0 outside the upload phase. */
  upload_current_bps: number
  bytes_received: number
  /** Cap of the whole run. */
  max_bytes: number
  elapsed_ms: number
  max_duration_ms: number
  current_bps: number
  avg_bps: number
  peak_bps: number
  done: boolean
  stop_reason: BandwidthStopReason | null
}

/** The unprefixed transfer fields are the download; they are 0 when `download_error` is set. */
export interface BandwidthTestResult extends BandwidthMeasurements {
  url: string
  node: string | null
  bytes_received: number
  elapsed_ms: number
  avg_bps: number
  peak_bps: number
  /** `cancelled` when any phase was cancelled; the finished phases keep their figures. */
  stop_reason: BandwidthStopReason
}

const BANDWIDTH_STOP_REASONS = new Set<BandwidthStopReason>([
  'completed',
  'max_bytes',
  'max_duration',
  'cancelled',
])

function normalizeBandwidthStopReason(raw: unknown): BandwidthStopReason | null {
  const value = str(raw) as BandwidthStopReason
  return BANDWIDTH_STOP_REASONS.has(value) ? value : null
}

const BANDWIDTH_PHASES: readonly BandwidthPhase[] = ['latency', 'download', 'upload']

function normalizeBandwidthMeasurements(value: Record<string, unknown>): BandwidthMeasurements {
  const upload = obj(value.upload)
  return {
    download_stop_reason: normalizeBandwidthStopReason(value.download_stop_reason),
    download_error: optStr(value.download_error),
    upload:
      num(upload.bytes_sent) === null
        ? null
        : {
            bytes_sent: num(upload.bytes_sent) ?? 0,
            elapsed_ms: num(upload.elapsed_ms) ?? 0,
            avg_bps: num(upload.avg_bps) ?? 0,
            peak_bps: num(upload.peak_bps) ?? 0,
            stop_reason: normalizeBandwidthStopReason(upload.stop_reason),
          },
    upload_error: optStr(value.upload_error),
    idle_latency_ms: num(value.idle_latency_ms),
    jitter_ms: num(value.jitter_ms),
    download_latency_ms: num(value.download_latency_ms),
    upload_latency_ms: num(value.upload_latency_ms),
    latency_error: optStr(value.latency_error),
    total_bytes: num(value.total_bytes) ?? num(value.bytes_received) ?? 0,
  }
}

export function normalizeBandwidthTestProgress(raw: unknown): BandwidthTestProgress | null {
  const value = obj(raw)
  const url = str(value.url)
  if (!url && value.bytes_received == null && value.elapsed_ms == null) return null
  const runId = num(value.run_id)
  return {
    ...normalizeBandwidthMeasurements(value),
    run_id: runId !== null ? Math.trunc(runId) : null,
    test_id: optStr(value.test_id),
    node: optStr(value.node),
    url,
    phase: BANDWIDTH_PHASES.find((phase) => phase === value.phase) ?? 'download',
    phase_elapsed_ms: num(value.phase_elapsed_ms) ?? num(value.elapsed_ms) ?? 0,
    phase_max_bytes: num(value.phase_max_bytes) ?? num(value.max_bytes) ?? DEFAULT_BANDWIDTH_MAX_BYTES,
    upload_current_bps: num(value.upload_current_bps) ?? 0,
    bytes_received: num(value.bytes_received) ?? 0,
    max_bytes: num(value.max_bytes) ?? DEFAULT_BANDWIDTH_MAX_BYTES,
    elapsed_ms: num(value.elapsed_ms) ?? 0,
    max_duration_ms: num(value.max_duration_ms) ?? DEFAULT_BANDWIDTH_MAX_DURATION_MS,
    current_bps: num(value.current_bps) ?? 0,
    avg_bps: num(value.avg_bps) ?? 0,
    peak_bps: num(value.peak_bps) ?? 0,
    done: Boolean(value.done),
    stop_reason: normalizeBandwidthStopReason(value.stop_reason),
  }
}

export function normalizeBandwidthTestResult(raw: unknown): BandwidthTestResult {
  const value = obj(raw)
  return {
    ...normalizeBandwidthMeasurements(value),
    url: str(value.url),
    node: optStr(value.node),
    bytes_received: num(value.bytes_received) ?? 0,
    elapsed_ms: num(value.elapsed_ms) ?? 0,
    avg_bps: num(value.avg_bps) ?? 0,
    peak_bps: num(value.peak_bps) ?? 0,
    stop_reason: normalizeBandwidthStopReason(value.stop_reason) ?? 'completed',
  }
}

export const DEFAULT_BATCH_BANDWIDTH_MAX_DURATION_MS = 6_000
export const DEFAULT_BATCH_BANDWIDTH_MAX_BYTES = 10 * 1024 * 1024
export const DEFAULT_BATCH_BANDWIDTH_TOTAL_MAX_BYTES = 200 * 1024 * 1024

export type BandwidthBatchItemStatus =
  | 'pending'
  | 'running'
  | 'done'
  | 'failed'
  | 'cancelled'
  | 'skipped'

export interface BandwidthBatchOptions {
  nodes: string[]
  sourceId?: string | null
  customUrl?: string | null
  downloadOnly?: boolean | null
  maxDurationMs?: number | null
  maxBytes?: number | null
  maxTotalBytes?: number | null
  runId?: number | null
  batchId?: string | null
}

export interface BandwidthBatchItemResult {
  node: string
  status: BandwidthBatchItemStatus
  avg_bps: number
  peak_bps: number
  bytes_received: number
  elapsed_ms: number
  idle_latency_ms: number | null
  stop_reason: BandwidthStopReason | null
  error: string | null
}

export interface BandwidthBatchProgress {
  run_id: number | null
  batch_id: string | null
  completed: number
  total: number
  current_node: string | null
  current_bps: number
  total_bytes: number
  max_total_bytes: number
  latest_item: BandwidthBatchItemResult | null
  done: boolean
  cancelled: boolean
}

export interface BandwidthBatchResult {
  batch_id: string | null
  url: string
  total: number
  completed: number
  total_bytes: number
  cancelled: boolean
  budget_exhausted: boolean
  items: BandwidthBatchItemResult[]
}

const BANDWIDTH_BATCH_STATUSES = new Set<BandwidthBatchItemStatus>([
  'pending',
  'running',
  'done',
  'failed',
  'cancelled',
  'skipped',
])

export function normalizeBandwidthBatchItem(raw: unknown): BandwidthBatchItemResult | null {
  const value = obj(raw)
  const node = str(value.node).trim()
  if (!node) return null
  const statusRaw = str(value.status) as BandwidthBatchItemStatus
  return {
    node,
    status: BANDWIDTH_BATCH_STATUSES.has(statusRaw) ? statusRaw : 'failed',
    avg_bps: num(value.avg_bps) ?? 0,
    peak_bps: num(value.peak_bps) ?? 0,
    bytes_received: num(value.bytes_received) ?? 0,
    elapsed_ms: num(value.elapsed_ms) ?? 0,
    idle_latency_ms: num(value.idle_latency_ms),
    stop_reason: normalizeBandwidthStopReason(value.stop_reason),
    error: optStr(value.error),
  }
}

export function normalizeBandwidthBatchProgress(raw: unknown): BandwidthBatchProgress | null {
  const value = obj(raw)
  if (value.total == null && value.completed == null && value.done == null) return null
  const runId = num(value.run_id)
  return {
    run_id: runId !== null ? Math.trunc(runId) : null,
    batch_id: optStr(value.batch_id),
    completed: Math.max(0, Math.trunc(num(value.completed) ?? 0)),
    total: Math.max(0, Math.trunc(num(value.total) ?? 0)),
    current_node: optStr(value.current_node),
    current_bps: num(value.current_bps) ?? 0,
    total_bytes: num(value.total_bytes) ?? 0,
    max_total_bytes: num(value.max_total_bytes) ?? DEFAULT_BATCH_BANDWIDTH_TOTAL_MAX_BYTES,
    latest_item: value.latest_item ? normalizeBandwidthBatchItem(value.latest_item) : null,
    done: Boolean(value.done),
    cancelled: Boolean(value.cancelled),
  }
}

export function normalizeBandwidthBatchResult(raw: unknown): BandwidthBatchResult {
  const value = obj(raw)
  const items = list(value.items)
    .map(normalizeBandwidthBatchItem)
    .filter((item): item is BandwidthBatchItemResult => item !== null)
  return {
    batch_id: optStr(value.batch_id),
    url: str(value.url),
    total: Math.max(items.length, Math.trunc(num(value.total) ?? 0)),
    completed: Math.max(0, Math.trunc(num(value.completed) ?? 0)),
    total_bytes: num(value.total_bytes) ?? 0,
    cancelled: Boolean(value.cancelled),
    budget_exhausted: Boolean(value.budget_exhausted),
    items,
  }
}

export interface NodeDetailField {
  key: string
  value: string
  sensitive: boolean
}

export type NodeDetailSource = 'profile' | 'provider_cache' | 'runtime_only'

export interface NodeDetailView {
  name: string
  protocol: string
  source: NodeDetailSource
  provider: string | null
  server: string | null
  port: number | null
  transport: string | null
  tls: boolean | null
  sni: string | null
  udp: boolean | null
  dialer_proxy: string | null
  tags: string[]
  insecure: string[]
  fields: NodeDetailField[]
  share_uri: string | null
  share_unsupported_reason: string | null
  has_sensitive_fields: boolean
  stripped_keys: string[]
  raw_yaml: string | null
}

export function normalizeNodeDetailView(raw: unknown): NodeDetailView {
  const value = obj(raw)
  const sourceRaw = str(value.source)
  const source: NodeDetailSource =
    sourceRaw === 'provider_cache' || sourceRaw === 'runtime_only' ? sourceRaw : 'profile'
  const fields: NodeDetailField[] = list(value.fields)
    .map((item) => {
      const entry = obj(item)
      const key = str(entry.key).trim()
      if (!key) return null
      return {
        key,
        value: str(entry.value),
        sensitive: Boolean(entry.sensitive),
      }
    })
    .filter((item): item is NodeDetailField => item !== null)
  return {
    name: str(value.name),
    protocol: str(value.protocol),
    source,
    provider: optStr(value.provider),
    server: optStr(value.server),
    port: optPort(value.port),
    transport: optStr(value.transport),
    tls: optBool(value.tls),
    sni: optStr(value.sni),
    udp: optBool(value.udp),
    dialer_proxy: optStr(value.dialer_proxy),
    tags: strings(value.tags).filter(Boolean),
    insecure: strings(value.insecure).filter(Boolean),
    fields,
    share_uri: optStr(value.share_uri),
    share_unsupported_reason: optStr(value.share_unsupported_reason),
    has_sensitive_fields: Boolean(value.has_sensitive_fields) || fields.some((f) => f.sensitive),
    stripped_keys: strings(value.stripped_keys).filter(Boolean),
    raw_yaml: optStr(value.raw_yaml),
  }
}

/** `incomplete` is only a network failure or a cancel (R7.5). */
export type LeakStatus = 'safe' | 'risk' | 'incomplete'
export type LeakCheckId = 'dns' | 'ipv6' | 'webrtc'
export type LeakTestPhase = 'exit_ip' | LeakCheckId

/**
 * One fact a conclusion rests on: `kind` is a code (`exit`, `resolver`,
 * `ipv6_exit`, `ipv6_device`, `stun_mapped`, `webrtc_candidate`, `fact`),
 * `value` an address or (for `fact`) a fact code, `label` extra context such
 * as the country and network of a resolver.
 */
export interface LeakEvidence {
  kind: string
  value: string
  label?: string
}

/** One leak item; `suggestions` are settings catalogue ids. */
export interface LeakCheck {
  id: LeakCheckId
  status: LeakStatus
  reason: string
  evidence: LeakEvidence[]
  suggestions: string[]
  /** Duration of this check in milliseconds; omitted when skipped or from older hosts. */
  elapsed_ms?: number | null
}

export interface LeakReport {
  dns: LeakCheck
  ipv6: LeakCheck
  webrtc: LeakCheck
}

/** Progressive `leak-test-item` event emitted as each leak-test phase completes. */
export interface LeakTestItemEvent {
  run_id: number | null
  phase: LeakTestPhase
  exit_ip?: ExitIpInfo | null
  check?: LeakCheck | null
}

export function normalizeLeakCheck(raw: unknown, id: LeakCheckId): LeakCheck {
  const value = obj(raw)
  const status = str(value.status)
  const elapsed = num(value.elapsed_ms)
  return {
    id,
    status: status === 'safe' || status === 'risk' ? status : 'incomplete',
    reason: str(value.reason) || 'request_failed',
    evidence: list(value.evidence).flatMap((item) => {
      const row = obj(item)
      const kind = str(row.kind)
      const text = str(row.value)
      if (!kind || !text) return []
      const label = optStr(row.label)
      return [label ? { kind, value: text, label } : { kind, value: text }]
    }),
    suggestions: strings(value.suggestions).filter(Boolean),
    ...(elapsed !== null && { elapsed_ms: Math.trunc(elapsed) }),
  }
}

export function normalizeLeakReport(raw: unknown): LeakReport {
  const value = obj(raw)
  return {
    dns: normalizeLeakCheck(value.dns, 'dns'),
    ipv6: normalizeLeakCheck(value.ipv6, 'ipv6'),
    webrtc: normalizeLeakCheck(value.webrtc, 'webrtc'),
  }
}

export function normalizeLeakTestItemEvent(raw: unknown): LeakTestItemEvent | null {
  const value = obj(raw)
  const phase = str(value.phase)
  if (phase !== 'exit_ip' && phase !== 'dns' && phase !== 'ipv6' && phase !== 'webrtc') return null
  const runId = num(value.run_id)
  const base: LeakTestItemEvent = {
    run_id: runId !== null ? Math.trunc(runId) : null,
    phase,
  }
  if (phase === 'exit_ip') {
    base.exit_ip = value.exit_ip != null ? normalizeExitIp(value.exit_ip) : null
  } else if (value.check != null) {
    base.check = normalizeLeakCheck(value.check, phase)
  }
  return base
}

// ── Traffic insights (R7) ──

/** Bucket names the backend uses for the folded tail and an unknown app. */
export const INSIGHT_OTHER = '*other*'
export const INSIGHT_UNKNOWN_APP = '*unknown*'

export interface InsightRow {
  name: string
  upload: number
  download: number
  proxy: number
  direct: number
}

export interface InsightsView {
  apps: InsightRow[]
  domains: InsightRow[]
  proxy: number
  direct: number
}

function insightRows(input: unknown): InsightRow[] {
  return list(input).flatMap((item) => {
    const row = obj(item)
    const name = str(row.name)
    if (!name) return []
    return [{
      name,
      upload: num(row.upload) ?? 0,
      download: num(row.download) ?? 0,
      proxy: num(row.proxy) ?? 0,
      direct: num(row.direct) ?? 0,
    }]
  })
}

export function normalizeInsights(raw: unknown): InsightsView {
  const value = obj(raw)
  return { apps: insightRows(value.apps), domains: insightRows(value.domains), proxy: num(value.proxy) ?? 0, direct: num(value.direct) ?? 0 }
}

// ── Traffic drill-down ──

/** The node name standing for direct traffic; `*other*` and `*unknown*` work as in the insights. */
export const TRAFFIC_DIRECT = '*direct*'

export type TrafficDetailKind = 'app' | 'domain' | 'node'

/** One date of the detail trend; `recorded` is false when the date has no link data at all. */
export interface TrafficDetailDay {
  date: string
  upload: number
  download: number
  recorded: boolean
}

/** One app, domain or node over a range. The list of its own kind is always empty. */
export interface TrafficDetailView {
  /** Whether links are being recorded right now. */
  enabled: boolean
  kind: TrafficDetailKind
  name: string
  from: string
  to: string
  retention_days: number
  /** Earliest date with link data, whatever the range; null when there is none. */
  links_since: string | null
  /**
   * Dimensions that lost rows to `*other*` at the daily limit on any date of the range.
   * When it includes `kind`, traffic of `name` may sit in `*other*`: its totals can be too
   * low, and zero does not mean no traffic. The related lists have their own length limit,
   * so they can end in `*other*` while this is empty.
   */
  folded_kinds: TrafficDetailKind[]
  upload: number
  download: number
  proxy: number
  direct: number
  daily: TrafficDetailDay[]
  apps: InsightRow[]
  domains: InsightRow[]
  nodes: InsightRow[]
}

export function normalizeTrafficDetail(raw: unknown): TrafficDetailView {
  const value = obj(raw)
  const kind = str(value.kind)
  return {
    enabled: Boolean(value.enabled),
    kind: kind === 'domain' || kind === 'node' ? kind : 'app',
    name: str(value.name),
    from: str(value.from),
    to: str(value.to),
    retention_days: num(value.retention_days) ?? 30,
    links_since: optStr(value.links_since),
    folded_kinds: (['app', 'domain', 'node'] as const).filter((item) => list(value.folded_kinds).includes(item)),
    upload: num(value.upload) ?? 0,
    download: num(value.download) ?? 0,
    proxy: num(value.proxy) ?? 0,
    direct: num(value.direct) ?? 0,
    daily: list(value.daily).flatMap((item) => {
      const day = obj(item)
      const date = str(day.date)
      if (!date) return []
      return [{ date, upload: num(day.upload) ?? 0, download: num(day.download) ?? 0, recorded: Boolean(day.recorded) }]
    }),
    apps: insightRows(value.apps),
    domains: insightRows(value.domains),
    nodes: insightRows(value.nodes),
  }
}

// ── Kill Switch (R5) ──

/** Why the Kill Switch cannot be used here. */
export type KillSwitchUnsupportedReason = 'service_required' | 'mihomo_linux' | 'macos_setuid' | 'platform'

export interface KillSwitchStatus {
  enabled: boolean
  allow_lan: boolean
  supported: boolean
  reason: string | null
  /** Desktop: blocking only covers traffic while TUN carries it. */
  needs_tun: boolean
  blocking: boolean
}

export function normalizeKillSwitchStatus(raw: unknown): KillSwitchStatus {
  const value = obj(raw)
  const supported = Boolean(value.supported)
  return {
    enabled: Boolean(value.enabled),
    allow_lan: Boolean(value.allow_lan),
    supported,
    reason: supported ? null : optStr(value.reason) ?? 'platform',
    needs_tun: Boolean(value.needs_tun),
    blocking: Boolean(value.blocking),
  }
}

/** `kill-switch-blocking` event: the block started (with the failure text) or ended. */
export interface KillSwitchEvent {
  blocking: boolean
  reason: string | null
}

export function normalizeKillSwitchEvent(raw: unknown): KillSwitchEvent {
  const value = obj(raw)
  const blocking = Boolean(value.blocking)
  return { blocking, reason: blocking ? optStr(value.reason) : null }
}

export type FailureHint = 'port' | 'tun'

export const CUSTOM_PROFILE_ID = '__custom__'
export const CUSTOM_PROFILE_NAME = '纯自建节点'
export const LANDING_GROUP_NAME = '自建落地'

export type DialerTarget =
  | { kind: 'direct' }
  | { kind: 'profile_group'; group: string | null }
  | { kind: 'fixed_proxy'; name: string }
  | { kind: 'custom_node'; id: string }

export interface CustomNode {
  id: string
  name: string
  enabled: boolean
  note: string
  protocol: string
  raw_yaml: string
  dialer: DialerTarget
}

export type LandingRuleKind =
  | { kind: 'preset'; id: string }
  | { kind: 'domain'; pattern: string }

export type LandingRuleTarget =
  | { kind: 'custom_group' }
  | { kind: 'custom_node'; id: string }

export interface LandingRule {
  id: string
  enabled: boolean
  rule: LandingRuleKind
  target: LandingRuleTarget
}

export interface CustomNodesState {
  overlay_enabled: boolean
  rules_enabled: boolean
  next_node_id: number
  next_rule_id: number
  nodes: CustomNode[]
  rules: LandingRule[]
}

export interface CustomNodeWarning {
  code: string
  node_id: string | null
  rule_id: string | null
  message: string
}

export interface LandingPresetInfo {
  id: string
  label: string
  domains: string[]
}

export interface ParsedCustomNode {
  name: string
  protocol: string
  server: string
  port: number
  raw_yaml: string
  note: string
}

export interface ParseItemError {
  index: number
  source: string
  reason: string
}

export interface ParseNodesResult {
  parsed: ParsedCustomNode[]
  errors: ParseItemError[]
}

export interface SimpleProxyForm {
  name: string
  protocol: 'socks5' | 'http' | string
  server: string
  port: number
  username: string
  password: string
  tls: boolean
  skip_cert_verify: boolean
  udp: boolean
}

export interface SaveCustomNodeInput {
  id?: string | null
  name?: string | null
  enabled?: boolean
  note?: string
  dialer?: DialerTarget
  simple?: SimpleProxyForm | null
  raw_yaml?: string | null
}

export interface CustomNodesImportResult {
  snapshot: Snapshot
  imported: CustomNode[]
  errors: ParseItemError[]
}

/** Direct latency probe result for one custom node (R7). */
export interface CustomNodeDelayResult {
  id: string
  name: string
  runtime_name: string | null
  delay_ms: number | null
  failed: boolean
  error: string | null
}

/** URI / YAML share payload for one custom node (R7). */
export interface CustomNodeShare {
  id: string
  name: string
  protocol: string
  uri: string | null
  reason: string | null
  yaml: string
  has_secret?: boolean
}

/** Result of switching the kernel log level at runtime (R8). */
export interface RuntimeLogLevelResult {
  level: RuntimeLogLevel
  applied_live: boolean
  snapshot: Snapshot
}

/** Linux TUN device accessibility, capabilities and graphical elevation status (R4). */
export interface LinuxTunStatus {
  supported: boolean
  tun_device_accessible: boolean
  kernel_path: string | null
  has_capabilities: boolean
  ready: boolean
  pkexec_available: boolean
  sudo_command: string | null
  message: string | null
}

export const DEFAULT_LANDING_PRESETS: readonly LandingPresetInfo[] = [
  {
    id: 'ai',
    label: 'AI 服务（ChatGPT / Claude / Gemini）',
    domains: [
      'openai.com',
      'chatgpt.com',
      'oaistatic.com',
      'oaiusercontent.com',
      'anthropic.com',
      'claude.ai',
      'claude.com',
      'gemini.google.com',
      'generativelanguage.googleapis.com',
      'aistudio.google.com',
      'deepmind.com',
      'perplexity.ai',
      'x.ai',
      'grok.com',
      'copilot.microsoft.com',
      'githubcopilot.com',
      'poe.com',
      'cursor.sh',
      'cursor.com',
      'mistral.ai',
      'cohere.com',
    ],
  },
  {
    id: 'streaming',
    label: '流媒体（Netflix / Disney+ / Spotify）',
    domains: [
      'netflix.com',
      'nflxvideo.net',
      'nflximg.net',
      'disneyplus.com',
      'disney-plus.net',
      'hulu.com',
      'spotify.com',
      'tiktok.com',
      'tiktokv.com',
    ],
  },
]

export function defaultLandingPresets(): LandingPresetInfo[] {
  return DEFAULT_LANDING_PRESETS.map((preset) => ({
    id: preset.id,
    label: preset.label,
    domains: [...preset.domains],
  }))
}

export function emptyCustomNodesState(): CustomNodesState {
  return {
    overlay_enabled: true,
    rules_enabled: true,
    next_node_id: 1,
    next_rule_id: 1,
    nodes: [],
    rules: [],
  }
}

export interface Snapshot {
  profiles: ProfileItem[]
  active_id: string | null
  mixed_port: number | null
  mode: Mode | null
  system_proxy: boolean
  tun: boolean
  vpn: boolean
  pending_url: string | null
  pending_name: string | null
  failure: string | null
  /** Structured settings shortcut for a failed action; null when no settings page applies (T8). */
  failure_hint: FailureHint | null
  input_error: string | null
  connected: boolean
  platform: Platform
  packet_tunnel: boolean
  /** Backend supports starting a temporary probe kernel for offline latency tests. */
  offline_node_test: boolean
  ios_engines: IosEngineState[] | null
  packet_session_state: 'unknown' | 'connected' | 'disconnected' | null
  packet_controller_ready: boolean | null
  tun_wanted: boolean
  excluded: string[]
  /** Allowlist used in `include` mode. */
  included: string[]
  app_mode: AppMode
  installed: InstalledApp[]
  node_catalog: NodeGroup[]
  node_catalog_revision?: string
  nodes_notice: string | null
  nodes_error: string | null
  kernel_running: boolean
  /** Engine selected for the next connection. */
  engine: KernelEngine
  /** Engine of the process actually running, or null when none runs. */
  running_engine: KernelEngine | null
  /** Version reported by the running engine, when it reports one. */
  engine_version: string | null
  /** Identity line of the running instance, for restart evidence. */
  engine_identity: string | null
  /** Kernel memory in bytes; null when the kernel does not report it. */
  kernel_memory: number | null
  /** Seconds since the kernel process started; null while it is not running. */
  kernel_uptime_secs: number | null
  connections: ConnectionRow[]
  /** Open connections the kernel reported, even if the list keeps only 500 rows. */
  smart_events: SmartEvent[]
  connection_total: number
  /** Set when `/connections` could not be read; an empty list is not a failure. */
  connections_error: string | null
  logs: LogLine[]
  upload: number | null
  download: number | null
  upload_total: number | null
  download_total: number | null
  settings: KernelSettings
  config_values: ConfigValues
  notice: string | null
  custom_nodes: CustomNodesState
  custom_nodes_warnings: CustomNodeWarning[]
  custom_profile_active: boolean
  landing_presets: LandingPresetInfo[]
  override_library: OverrideItemView[]
  visual_rules: VisualRulesState
  visual_rule_warnings: VisualRuleWarning[]
  visual_providers: VisualProvidersState
  visual_provider_warnings: VisualProviderWarning[]
  /** The active configuration declares proxy sets or rule sets, connected or not. */
  has_proxy_sets: boolean
  has_rule_sets: boolean
  /** Managed Tailnet routing / MagicDNS effective status & diagnostics (R3, ADR-5). */
  tailscale_routing_state: TailscaleRoutingState
  /** The Kill Switch keeps the network closed after the kernel died (R5); absent while false. */
  kill_switch_blocking?: boolean
  /** Structured Linux system proxy environment capability & WM guidance (R6). */
  linux_system_proxy?: LinuxSystemProxyStatus | null
  /** Runtime-only LAN Exposure Guard narrowing status (R7). Never mutates saved `allow_lan`. */
  lan_guard_narrowed?: boolean
  /** Summaries of configured custom local inbounds + WSL 2 channel for tray & UI (R4, R5). */
  custom_inbound_summaries?: CustomInboundTraySummary[]
  /** Explicit degradation warnings when running `app_routing` on Mihomo (R1, R3). */
  app_rule_degradations?: AppRuleDegradation[]
}

export interface KernelStatus {
  channel: KernelChannel
  failure: string | null
  ready: boolean
  version: string | null
}

/** One engine's packaged availability and running instance. */
export interface EngineInfo {
  id: KernelEngine
  label: string
  available: boolean
  version: string | null
  running: boolean
  instance: string | null
}

export interface EnginesState {
  selected: KernelEngine
  running: KernelEngine | null
  failure: string | null
  mihomo: EngineInfo
  rust: EngineInfo
}

/** One row from the iOS host (`ios_vpn_engines`). */
export interface IosEngineState {
  detailsAvailable?: boolean
  engine: KernelEngine
  installed: boolean
  connected: boolean
  version: string | null
  engineVersion: string | null
  lastError: string | null
}

export function normalizeIosEngines(raw: unknown): IosEngineState[] {
  return list(raw).flatMap((row) => {
    const value = obj(row)
    if (value.engine !== 'mihomo' && value.engine !== 'rust') return []
    return [{
      engine: value.engine, installed: Boolean(value.installed), connected: Boolean(value.connected),
      detailsAvailable: value.detailsAvailable !== false,
      version: optStr(value.version), engineVersion: optStr(value.engineVersion), lastError: optStr(value.lastError),
    } satisfies IosEngineState]
  })
}

/** Live counters + peak RSS from the Rust extension (`billow_ios_vpn_stats`). */
export interface IosVpnStats {
  running: boolean | null
  version: string | null
  generation: number | null
  reloads: number | null
  peakRssBytes: number | null
  residentBytes?: number | null
  footprintBytes?: number | null
  peakFootprintBytes?: number | null
  controllerPort?: number | null
  inPackets: number | null
  inBytes: number | null
  outPackets: number | null
  outBytes: number | null
  uploadTotal?: number | null
  downloadTotal?: number | null
  tcpOpened: number | null
  tcpClosed: number | null
  tcpRejected: number | null
  tcpFlows: number | null
  tcpFlowHigh: number | null
  udpDatagrams: number | null
  udpReplies: number | null
  udpFlows: number | null
  udpFlowHigh: number | null
  dnsQueries: number | null
  dnsFailures: number | null
  invalidPackets: number | null
  fragments: number | null
  unsupportedProtocols: number | null
  icmpDropped: number | null
  droppedInbound: number | null
  droppedEgress: number | null
  queueHigh: number | null
  queuedPackets: number | null
}

/** `ProviderStatus` from a running iOS packet-tunnel extension. */
export interface IosVpnStatus {
  extensionId: string
  engine: string
  embeddedVersion: string | null
  running: boolean
  version: string | null
  loopbackPort: number | null
  loopbackListen: string | null
  lastError: string | null
  errorCode: number | null
  startedAt: string | null
  /** Present for the Rust extension; null for Mihomo and older builds. */
  stats: IosVpnStats | null
}

export interface IosPrepareResult {
  version: string
  engines: string[]
  files: number
}

export interface IosVpnError {
  code: number
  message: string
  domain: string
}

export interface AppInfo {
  version: string
  edition?: KernelEngine | null
  platform: string
  autostart: boolean | null
  close_to_tray: boolean
  silent_start: boolean
  /** Desktop only; hidden while `close_to_tray` is off (R44). */
  release_ui_on_close: boolean
  /** Query the exit IP automatically; on for new installations (R40). */
  auto_exit_ip: boolean
  /** Keep a daily traffic history; on for new installations (R43). */
  traffic_history: boolean
  /** macOS menu bar live speed display; off by default (R3). */
  show_tray_speed: boolean
  /** Windows/Linux compact floating speed status window; off by default (R10). */
  floating_window?: boolean
  /** True on Linux Wayland sessions where compositors restrict always-on-top / positioning (R10). */
  floating_window_limited?: boolean
  data_dir: string | null
  /** ASN organisation, IP type, risk and flag on the exit IP card; on for new installations (R3). */
  exit_ip_details?: boolean
  /** Mark nodes with insecure settings; off by default (R4). */
  insecure_node_marks?: boolean
  /** Per-app / per-domain traffic insights; on for new installations (R7). */
  traffic_insights?: boolean
  /** Today's usage card on Home; on for new installations (R7). */
  home_today_usage?: boolean
}

/** The stats dialog's time range (R43); custom stays inside the retention window. */
export type TrafficRange = 'today' | '7d' | '30d' | 'custom'

/** How the stats table groups the same rows. */
export type TrafficGrouping = 'profile' | 'group' | 'node'

/** One aggregated row: a date, a profile, a group and an exit node (R43). */
export interface TrafficHistoryEntry {
  date: string
  profile: string
  profile_id?: string
  group: string
  node: string
  /** DIRECT / REJECT traffic, shown as one "Direct" row. */
  direct: boolean
  upload: number
  download: number
}

/** One hourly slot (`0..=23`) for a single local date (R8). */
export interface HourlyTrafficPoint {
  hour: number
  upload: number
  download: number
}

/** Everything the stats dialog needs: the switch, the window and the rows. */
export interface TrafficHistoryView {
  enabled: boolean
  retention_days: number
  today: string
  from: string
  to: string
  entries: TrafficHistoryEntry[]
  hourly_today?: HourlyTrafficPoint[]
  /** The 24 slots of a single-day range; empty unless `hourly_available`. */
  hourly?: HourlyTrafficPoint[]
  /** False when the day has no hourly data, which is not the same as zero traffic. */
  hourly_available?: boolean
  /** Earliest date with history; null before anything was recorded. */
  recorded_since?: string | null
}

/** Local `YYYY-MM-DD`; a traffic day is the user's calendar day. */
export function localDateKey(date = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

/** Shift a `YYYY-MM-DD` key by whole days, staying in local time. */
export function shiftDateKey(key: string, days: number): string {
  const [year, month, day] = key.split('-').map(Number)
  if (!year || !month || !day) return key
  return localDateKey(new Date(year, month - 1, day + days))
}

export function normalizeTrafficHistory(raw: unknown): TrafficHistoryView {
  const value = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const text = (item: unknown, fallback = '') => (typeof item === 'string' ? item : fallback)
  const count = (item: unknown) => (typeof item === 'number' && Number.isFinite(item) && item > 0 ? item : 0)
  const today = text(value.today) || localDateKey()
  const rows = Array.isArray(value.entries) ? value.entries : []
  const entries: TrafficHistoryEntry[] = []
  for (const row of rows) {
    if (!row || typeof row !== 'object') continue
    const item = row as Record<string, unknown>
    const date = text(item.date)
    if (!date) continue
    const profileId = text(item.profile_id)
    entries.push({
      date,
      profile: text(item.profile),
      ...(profileId && { profile_id: profileId }),
      group: text(item.group),
      node: text(item.node),
      direct: Boolean(item.direct),
      upload: count(item.upload),
      download: count(item.download),
    })
  }
  const hours = (input: unknown): HourlyTrafficPoint[] => {
    const hourlyMap = new Map<number, HourlyTrafficPoint>()
    for (const row of Array.isArray(input) ? input : []) {
      if (!row || typeof row !== 'object') continue
      const item = row as Record<string, unknown>
      const hour = typeof item.hour === 'number' && Number.isInteger(item.hour) && item.hour >= 0 && item.hour <= 23
        ? item.hour
        : null
      if (hour === null) continue
      hourlyMap.set(hour, {
        hour,
        upload: count(item.upload),
        download: count(item.download),
      })
    }
    return Array.from({ length: 24 }, (_, hour) => hourlyMap.get(hour) ?? { hour, upload: 0, download: 0 })
  }
  const hourlyAvailable = value.hourly_available === true
  return {
    enabled: Boolean(value.enabled),
    retention_days: count(value.retention_days) || 90,
    today,
    from: text(value.from) || today,
    to: text(value.to) || today,
    entries,
    hourly_today: hours(value.hourly_today),
    hourly: hourlyAvailable ? hours(value.hourly) : [],
    hourly_available: hourlyAvailable,
    recorded_since: text(value.recorded_since) || null,
  }
}

export interface ShellState {
  theme: ThemePreference
  palette: PalettePreference
  last_entry: string
  /** Stored preference: `system`, `zh-CN` or `en` (R42). */
  language: LanguagePreference
  /** Effective locale after `system` is resolved by the backend. */
  locale: Locale
  /** Favorited node names per proxy group (R7), synced via ShellBackup. */
  favorite_nodes: Record<string, string[]>
  /** Pinned proxy group names on the Home page (R7), synced via ShellBackup. */
  home_pinned_groups: string[]
  /** Home Bento module order and hidden set (R4), synced via ShellBackup. */
  home_layout?: HomeLayoutConfig
  /** Custom website connectivity probe targets (R6), synced via ShellBackup. */
  website_check_targets?: WebsiteCheckTarget[]
  /** Compact floating speed window switch on Windows/Linux (R10), mirrored from AppInfo for shell-changed sync. */
  floating_window?: boolean
  /** True when the UI is served by standalone `billow-server`. */
  server_mode?: boolean
}

/** Auth and host metadata reported by `GET /api/auth/status` on `billow-server`. */
export interface WebServerStatus {
  mode: 'server'
  auth_required: boolean
  authenticated: boolean
  version: string
  edition: string
  listen?: string
  host_os?: string
  host_arch?: string
}

/** A backup file the WebDAV listing reports (R38). */
export interface RemoteBackup {
  /** File name inside the configured folder, used to fetch it again. */
  name: string
  /** Device that uploaded it, recovered from the file name. */
  device: string
  /** Server `getlastmodified` text, shown as is. */
  modified: string | null
  size: number | null
  /** Whether the remote file name indicates an encrypted v2 backup (R7). */
  encrypted: boolean
}

/** WebDAV account and whether this session's connection test succeeded (R38). */
export interface WebdavSettings {
  url: string
  username: string
  password: string
  /** `<server>/billow/`, where backups are stored; null while the address is unusable. */
  folder: string | null
  available: boolean
}

/** One configuration listed in a backup's detail view; secrets stay out. */
export interface BackupProfileSummary {
  name: string
  kind: ProfileKind
  /** It was the active configuration when the backup was made. */
  active: boolean
}

/** What a local or cloud backup holds, read without restoring it (R38, R9, R7). */
export interface RemoteBackupDetail {
  name: string
  encrypted: boolean
  app_version: string
  platform: string
  device: string
  /** 0 when the exporting version did not record it. */
  created_ms: number
  size: number
  profiles: BackupProfileSummary[]
  override_count?: number
  visual_rule_count?: number
  visual_provider_count?: number
  custom_node_count?: number
}

export type BackupDetail = RemoteBackupDetail

export interface WebdavTestResult {
  available: boolean
  error: string | null
}

/** One thing a desktop global shortcut can do (R39, R7); the ids are stored as is. */
export type HotkeyAction =
  | 'connect'
  | 'proxy'
  | 'tun'
  | 'mode-rule'
  | 'mode-global'
  | 'mode-direct'
  | 'mode-cycle'
  | 'test-all'
  | 'refresh-all'
  | 'copy-proxy-env'
  | 'window'

export const HOTKEY_ACTIONS: readonly HotkeyAction[] = [
  'connect',
  'proxy',
  'tun',
  'mode-rule',
  'mode-global',
  'mode-direct',
  'mode-cycle',
  'test-all',
  'refresh-all',
  'copy-proxy-env',
  'window',
]

/** A saved binding; `active` is false when the system refused it at startup. */
export interface HotkeyBinding {
  action: HotkeyAction
  combo: string
  active: boolean
  error: string | null
}

/** Everything the hotkey section needs, including why it is disabled (R39). */
export interface HotkeySettings {
  available: boolean
  reason: string | null
  platform: string
  bindings: HotkeyBinding[]
}

export interface RulesResult {
  rules: RuleRow[]
  error: string | null
}

/** Whether current traffic can pass through a proxy group; `unknown` must stay silent (R9). */
export type GroupUsage = 'used' | 'unused' | 'unknown'

export function normalizeGroupUsage(raw: unknown): GroupUsage {
  return raw === 'used' || raw === 'unused' ? raw : 'unknown'
}

/** What a connection reports about the rule it matched (R10). */
export interface ConnectionRuleHit {
  rule: string
  rule_payload: string
  /** Policy the rule chose: the last entry of the connection's `chains`. */
  policy?: string | null
}

/** Input for read-only static rule match evaluation (`match_rule` IPC). */
export interface RuleMatchInput {
  target: string
  dst_port?: number | null
  process?: string | null
  src_ip?: string | null
  network?: string | null
  resolve_dns?: boolean
}

/** Confirmed rule hit aligned with `RulesView` row indexing. */
export interface RuleMatchHit {
  row_index: number
  rule_key: string | null
  kind: string
  payload: string
  proxy: string
  sub_rule: string | null
}

/** A rule that would have matched but was skipped because it is temporarily disabled. */
export interface RuleMatchCandidate {
  row_index: number
  rule_key: string | null
  kind: string
  payload: string
  proxy: string
  sub_rule: string | null
}

/** A rule ahead of `matched` that cannot be statically ruled out (zero false positives). */
export interface RuleMatchUncertain {
  row_index: number
  rule_key: string | null
  kind: string
  payload: string
  proxy: string
  reason: string
  provider_name: string | null
  needs_dns: boolean
}

/** Full result of read-only static rule match evaluation. */
export interface RuleMatchResult {
  normalized_host: string | null
  normalized_ip: string | null
  effective_port: number | null
  effective_process: string | null
  effective_src_ip?: string | null
  effective_network?: string | null
  matched: RuleMatchHit | null
  skipped_disabled: RuleMatchCandidate[]
  preceding_uncertain: RuleMatchUncertain[]
  dns_used?: boolean
  resolved_ips?: string[]
  fake_ip_detected?: boolean
}

export interface UwpApp {
  name: string
  display_name: string
  family_name: string
  sid: string
  exempted: boolean
}

export const DEFAULT_PAC_SCRIPT = `function FindProxyForURL(url, host) {
  if (
    isPlainHostName(host) ||
    shExpMatch(host, "*.local") ||
    shExpMatch(host, "*.lan") ||
    isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") ||
    isInNet(dnsResolve(host), "172.16.0.0", "255.240.0.0") ||
    isInNet(dnsResolve(host), "192.168.0.0", "255.255.0.0") ||
    isInNet(dnsResolve(host), "127.0.0.0", "255.0.0.0")
  ) {
    return "DIRECT";
  }
  return "PROXY %proxy-host%:%mixed-port%; SOCKS5 %proxy-host%:%mixed-port%; DIRECT";
}`

export const DEFAULT_PROXY_BYPASS: string[] = [
  'localhost',
  '127.*',
  '10.*',
  '172.16.*',
  '172.17.*',
  '172.18.*',
  '172.19.*',
  '172.20.*',
  '172.21.*',
  '172.22.*',
  '172.23.*',
  '172.24.*',
  '172.25.*',
  '172.26.*',
  '172.27.*',
  '172.28.*',
  '172.29.*',
  '172.30.*',
  '172.31.*',
  '192.168.*',
  '*.local',
  '*.lan',
  '<local>',
]

export const GEO_SOURCE_PRESETS: Record<Exclude<GeoSource, ''>, GeoUrls> = {
  github: {
    geoip: 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat',
    geosite: 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat',
    mmdb: 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb',
    asn: 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb',
  },
  jsdelivr: {
    geoip: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat',
    geosite: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat',
    mmdb: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb',
    asn: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb',
  },
  testingcf: {
    geoip: 'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat',
    geosite: 'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat',
    mmdb: 'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb',
    asn: 'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb',
  },
}

export function defaultSystemProxy(): SystemProxySettings {
  return {
    host: '',
    mode: 'manual',
    pac_script: DEFAULT_PAC_SCRIPT,
    bypass: [...DEFAULT_PROXY_BYPASS],
    guard: false,
  }
}

export function defaultGeoUrls(): GeoUrls {
  return {
    geoip: '',
    mmdb: '',
    geosite: '',
    asn: '',
  }
}

export function defaultFallbackFilter(): FallbackFilterSettings {
  return {
    geoip: true,
    geoip_code: 'CN',
    ipcidr: [],
    domain: [],
    geosite: [],
  }
}

export function defaultDesktopAppSplit(): DesktopAppSplit {
  return {
    enabled: false,
    mode: 'exclude',
    processes: [],
  }
}

export function defaultDns(): DnsSettings {
  return {
    listen: '',
    enhanced_mode: 'fake-ip',
    fake_ip_range: '198.18.0.1/16',
    fake_ip_range6: '',
    fake_ip_filter_mode: 'blacklist',
    fake_ip_filter: [
      '*.lan',
      '*.local',
      '*.localdomain',
      'localhost.ptlogin2.qq.com',
      '+.msftconnecttest.com',
      '+.msftncsi.com',
      '+.stun.*.*',
      '+.stun.*.*.*',
      'time.*.com',
      'ntp.*.com',
      '+.market.xiaomi.com',
    ],
    ipv6: false,
    prefer_h3: false,
    cache_algorithm: 'lru',
    use_hosts: true,
    use_system_hosts: true,
    respect_rules: false,
    direct_nameserver_follow_policy: false,
    default_nameserver: ['223.5.5.5', '119.29.29.29'],
    nameserver: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'],
    fallback: [],
    fallback_filter: defaultFallbackFilter(),
    proxy_server_nameserver: ['https://doh.pub/dns-query'],
    proxy_server_nameserver_policy: {},
    direct_nameserver: [],
    nameserver_policy: {},
    hosts: {},
    sync_nrpt: false,
    fail_closed: false,
    block_ipv6: false,
    intercept_dot_doq_853: false,
  }
}

export function defaultTun(): TunSettings {
  return {
    stack: '',
    auto_route: true,
    auto_detect_interface: true,
    strict_route: false,
    dns_hijack: ['any:53', 'tcp://any:53'],
    mtu: 1500,
    device: '',
    route_address: null,
    route_exclude_address: null,
    auto_exclude_vpn: false,
    vpn_exclude_cidrs: [],
  }
}

export function emptySniffPorts(): SniffPorts {
  return { http: null, tls: null, quic: null }
}

export function emptyConfigValues(): ConfigValues {
  return {
    mixed_port: null,
    allow_lan: null,
    ipv6: null,
    log_level: null,
    unified_delay: null,
    tcp_concurrent: null,
    find_process_mode: null,
    keep_alive_interval: null,
    disable_keep_alive: null,
    socks_port: null,
    http_port: null,
    redir_port: null,
    tproxy_port: null,
    interface_name: null,
    routing_mark: null,
    sniffer: null,
    sniff_http_ports: null,
    sniff_tls_ports: null,
    sniff_quic_ports: null,
    sniff_force_domain: null,
    sniff_skip_domain: null,
    sniff_override_destination: null,
    tun_route_address: null,
    tun_route_exclude_address: null,
  }
}

export function emptyKernelSettings(): KernelSettings {
  return {
    auto_connect: false,
    close_connections_on_switch: true,
    subscription_user_agent: '',
    geodata_mode: null,
    geodata_loader: null,
    geo_auto_update: null,
    geo_update_interval: null,
    geo_source: '',
    geo_urls: defaultGeoUrls(),
    sniffer: null,
    keep_alive_interval: null,
    lan_auth: [],
    lan_allowed_ips: [],
    system_proxy: defaultSystemProxy(),
    dns_override: false,
    dns: defaultDns(),
    tun: defaultTun(),
    desktop_app_split: defaultDesktopAppSplit(),
    tailscale_routing: defaultTailscaleRouting(),
    mixed_port: null,
    allow_lan: null,
    ipv6: null,
    log_level: null,
    unified_delay: null,
    tcp_concurrent: null,
    find_process_mode: null,
    test_url: '',
    test_timeout_ms: 0,
    test_mode: 'http',
    test_concurrency: 0,
    group_test_urls: {},
    sniff_ports: emptySniffPorts(),
    sniff_force_domain: null,
    sniff_skip_domain: null,
    sniff_override_destination: null,
    socks_port: null,
    http_port: null,
    redir_port: null,
    tproxy_port: null,
    interface_name: null,
    routing_mark: null,
    node_probe: false,
    kill_switch: false,
    kill_switch_allow_lan: false,
    external_controller: defaultExternalController(),
  }
}

export function emptySnapshot(): Snapshot {
  return {
    profiles: [],
    active_id: null,
    mixed_port: null,
    mode: null,
    system_proxy: false,
    tun: false,
    vpn: false,
    pending_url: null,
    pending_name: null,
    failure: null,
    failure_hint: null,
    input_error: null,
    connected: false,
    platform: 'desktop',
    packet_tunnel: false,
    offline_node_test: true,
    ios_engines: null,
    packet_session_state: null,
    packet_controller_ready: null,
    tun_wanted: false,
    excluded: [],
    included: [],
    app_mode: 'exclude',
    installed: [],
    node_catalog: [],
    nodes_notice: null,
    nodes_error: null,
    kernel_running: false,
    engine: 'mihomo',
    running_engine: null,
    engine_version: null,
    engine_identity: null,
    kernel_memory: null,
    kernel_uptime_secs: null,
    connections: [],
    smart_events: [],
    connection_total: 0,
    connections_error: null,
    logs: [],
    upload: null,
    download: null,
    upload_total: null,
    download_total: null,
    settings: emptyKernelSettings(),
    config_values: emptyConfigValues(),
    notice: null,
    custom_nodes: emptyCustomNodesState(),
    custom_nodes_warnings: [],
    custom_profile_active: false,
    landing_presets: defaultLandingPresets(),
    override_library: [],
    visual_rules: emptyVisualRulesState(),
    visual_rule_warnings: [],
    visual_providers: emptyVisualProvidersState(),
    visual_provider_warnings: [],
    has_proxy_sets: false,
    has_rule_sets: false,
    tailscale_routing_state: defaultTailscaleRoutingState(),
  }
}

const str = (value: unknown, fallback = ''): string => (typeof value === 'string' ? value : fallback)
const optStr = (value: unknown): string | null =>
  typeof value === 'string' && value.length > 0 ? value : null
const num = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null
const optBool = (value: unknown): boolean | null => (typeof value === 'boolean' ? value : null)
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])
const obj = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' ? (value as Record<string, unknown>) : {}

export function normalizeMode(value: unknown): Mode | null {
  const text = str(value).trim().toLowerCase()
  return text === 'rule' || text === 'global' || text === 'direct' ? text : null
}

function normalizeLevel(value: unknown): LogLevel {
  const text = str(value)
  return text === 'debug' || text === 'warning' || text === 'error' ? text : 'info'
}

export function normalizeDelayKind(raw: unknown): DelayKind | null {
  const text = str(raw).trim().toLowerCase()
  if (text === 'http' || text === 'tcping') return text
  return null
}

export function normalizeNodeTestMode(raw: unknown): NodeTestMode {
  const text = str(raw).trim().toLowerCase()
  if (text === 'tcping' || text === 'http_fallback_tcping') return text
  return 'http'
}

function normalizeNode(raw: unknown): NodeItem {
  const node = obj(raw)
  const failed = Boolean(node.failed)
  const delayMs = failed ? null : num(node.delay_ms)
  const delayKind = delayMs !== null ? normalizeDelayKind(node.delay_kind) : null
  const provider = optStr(node.provider_name)
  const dialer = optStr(node.dialer_proxy)
  const insecure = Array.isArray(node.insecure) ? strings(node.insecure).filter(Boolean) : []
  return {
    name: str(node.name),
    ...(provider?.trim() ? { provider_name: provider } : {}),
    delay_ms: delayMs,
    ...(delayKind ? { delay_kind: delayKind } : {}),
    failed,
    selected: Boolean(node.selected),
    node_type: str(node.node_type),
    tags: Array.isArray(node.tags) ? node.tags.filter((tag): tag is string => typeof tag === 'string' && tag.length > 0) : [],
    ...(dialer ? { dialer_proxy: dialer } : {}),
    // Both stay absent while their preference is off, keeping the node shape (R4, R6).
    ...(insecure.length ? { insecure } : {}),
    ...(node.auto_hidden === true ? { auto_hidden: true } : {}),
  }
}

function normalizeGroup(raw: unknown): NodeGroup {
  const group = obj(raw)
  return {
    name: str(group.name),
    kind: group.kind === 'auto' ? 'auto' : 'manual',
    now: str(group.now),
    sort: str(group.sort, 'default'),
    nodes: list(group.nodes).map(normalizeNode).filter((node) => node.name),
    group_type: str(group.group_type),
    icon: normalizeIcon(group.icon),
    pinnable: group.kind === 'auto' && group.pinnable === true,
    fixed: group.kind === 'auto' && group.pinnable === true ? optStr(group.fixed) || null : null,
    hidden: group.hidden === true,
  }
}

/** Only remote http(s) images and inline image data are usable as group icons. */
export function normalizeIcon(raw: unknown): string | null {
  const text = str(raw).trim()
  if (!text || /\s/.test(text)) return null
  const lower = text.toLowerCase()
  const allowed =
    lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('data:image/')
  return allowed ? text.slice(0, 2048) : null
}

export function normalizeRuleRow(raw: unknown): RuleRow {
  const rule = obj(raw)
  return {
    kind: str(rule.kind),
    payload: str(rule.payload),
    proxy: str(rule.proxy),
    hit_count: num(rule.hit_count),
    last_hit: optStr(rule.last_hit),
    key: optStr(rule.key),
    disabled: Boolean(rule.disabled),
  }
}

function normalizeRuleMatchHit(raw: unknown): RuleMatchHit | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const item = raw as Record<string, unknown>
  const rowIndex = num(item.row_index)
  return {
    row_index: rowIndex != null ? Math.max(0, Math.floor(rowIndex)) : 0,
    rule_key: optStr(item.rule_key),
    kind: str(item.kind),
    payload: str(item.payload),
    proxy: str(item.proxy),
    sub_rule: optStr(item.sub_rule),
  }
}

function normalizeRuleMatchUncertain(raw: unknown): RuleMatchUncertain | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const item = raw as Record<string, unknown>
  const rowIndex = num(item.row_index)
  return {
    row_index: rowIndex != null ? Math.max(0, Math.floor(rowIndex)) : 0,
    rule_key: optStr(item.rule_key),
    kind: str(item.kind),
    payload: str(item.payload),
    proxy: str(item.proxy),
    reason: str(item.reason),
    provider_name: optStr(item.provider_name),
    needs_dns: Boolean(item.needs_dns),
  }
}

export function normalizeRuleMatchResult(raw: unknown): RuleMatchResult {
  const value = obj(raw)
  const port = optPort(value.effective_port)
  return {
    normalized_host: optStr(value.normalized_host),
    normalized_ip: optStr(value.normalized_ip),
    effective_port: port != null && port >= 1 ? port : null,
    effective_process: optStr(value.effective_process),
    effective_src_ip: optStr(value.effective_src_ip),
    effective_network: optStr(value.effective_network),
    matched: normalizeRuleMatchHit(value.matched),
    skipped_disabled: list(value.skipped_disabled)
      .map(normalizeRuleMatchHit)
      .filter((item): item is RuleMatchCandidate => item !== null),
    preceding_uncertain: list(value.preceding_uncertain)
      .map(normalizeRuleMatchUncertain)
      .filter((item): item is RuleMatchUncertain => item !== null),
    dns_used: Boolean(value.dns_used),
    resolved_ips: strings(value.resolved_ips).filter(Boolean),
    fake_ip_detected: Boolean(value.fake_ip_detected),
  }
}

const strings = (value: unknown): string[] =>
  list(value).filter((item): item is string => typeof item === 'string')
/** A list that may be absent (null = follow the profile); an empty one counts as absent. */
const optStrings = (value: unknown): string[] | null => {
  if (!Array.isArray(value)) return null
  const items = value
    .map((item) => (typeof item === 'number' ? String(item) : item))
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
  return items.length ? items : null
}
const optPort = (value: unknown): number | null => {
  const port = num(value)
  return port != null && Number.isInteger(port) && port <= 65535 ? port : null
}

function normalizeStringMap(raw: unknown): Record<string, string[]> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  const out: Record<string, string[]> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const key = k.trim()
    if (!key) continue
    const items = typeof v === 'string' ? [v.trim()].filter(Boolean) : strings(v).map((s) => s.trim()).filter(Boolean)
    if (items.length) out[key] = items
  }
  return out
}

function normalizeSystemProxy(raw: unknown): SystemProxySettings {
  const base = defaultSystemProxy()
  if (!raw || typeof raw !== 'object') return base
  const value = obj(raw)
  const mode = str(value.mode)
  const pacScript = str(value.pac_script).trim()
  return {
    host: str(value.host).trim(),
    mode: mode === 'pac' ? 'pac' : 'manual',
    pac_script: pacScript || base.pac_script,
    bypass: Array.isArray(value.bypass) ? strings(value.bypass) : base.bypass,
    ...(str(value.tailscale_bypass) ? { tailscale_bypass: str(value.tailscale_bypass) } : {}),
    ...(typeof value.guard === 'boolean' ? { guard: value.guard } : {}),
  }
}

function normalizeGeoUrls(raw: unknown): GeoUrls {
  const base = defaultGeoUrls()
  if (!raw || typeof raw !== 'object') return base
  const value = obj(raw)
  return {
    geoip: str(value.geoip).trim(),
    mmdb: str(value.mmdb).trim(),
    geosite: str(value.geosite).trim(),
    asn: str(value.asn).trim(),
  }
}

export function normalizeFallbackFilter(raw: unknown): FallbackFilterSettings {
  const base = defaultFallbackFilter()
  if (!raw || typeof raw !== 'object') return base
  const value = obj(raw)
  const code = str(value.geoip_code).trim().toUpperCase()
  return {
    geoip: value.geoip !== false,
    geoip_code: code || base.geoip_code,
    ipcidr: strings(value.ipcidr).map((s) => s.trim()).filter(Boolean),
    domain: strings(value.domain).map((s) => s.trim()).filter(Boolean),
    geosite: strings(value.geosite).map((s) => s.trim()).filter(Boolean),
  }
}

export function normalizeDesktopAppSplit(raw: unknown): DesktopAppSplit {
  const base = defaultDesktopAppSplit()
  if (!raw || typeof raw !== 'object') return base
  const value = obj(raw)
  return {
    enabled: Boolean(value.enabled),
    mode: value.mode === 'include' ? 'include' : 'exclude',
    processes: strings(value.processes).map((s) => s.trim()).filter(Boolean),
  }
}

export function normalizeActiveRuntimeInstance(raw: unknown): ActiveRuntimeInstance | null {
  const entry = obj(raw)
  const name = str(entry.name).trim()
  const pid = num(entry.pid)
  if (!name || pid == null) return null
  return {
    pid: Math.max(0, Math.trunc(pid)),
    name,
    path: optStr(entry.path),
    cmdline_sanitized: optStr(entry.cmdline_sanitized),
    cwd: optStr(entry.cwd),
    msix_package_family: optStr(entry.msix_package_family),
    protected: Boolean(entry.protected),
  }
}

export function normalizeDesktopProcessList(raw: unknown): DesktopProcessList {
  const value = obj(raw)
  return {
    supported: Boolean(value.supported),
    reason: optStr(value.reason),
    processes: list(value.processes)
      .map((item): DesktopProcessEntry | null => {
        const entry = obj(item)
        const name = str(entry.name).trim()
        if (!name) return null
        const activeInstances = list(entry.active_instances)
          .map(normalizeActiveRuntimeInstance)
          .filter((inst): inst is ActiveRuntimeInstance => inst !== null)
        return {
          name,
          path: optStr(entry.path),
          protected: Boolean(entry.protected),
          ...(entry.is_shared_runtime ? { is_shared_runtime: true } : {}),
          ...(optStr(entry.msix_package_family) ? { msix_package_family: optStr(entry.msix_package_family) } : {}),
          ...(activeInstances.length ? { active_instances: activeInstances } : {}),
        }
      })
      .filter((item): item is DesktopProcessEntry => item !== null),
  }
}

export function normalizeDesktopInstalledAppList(raw: unknown): DesktopInstalledAppList {
  const value = obj(raw)
  return {
    supported: Boolean(value.supported),
    reason: optStr(value.reason),
    cached: Boolean(value.cached),
    apps: list(value.apps)
      .map((item): DesktopInstalledApp | null => {
        const entry = obj(item)
        const name = str(entry.name).trim()
        const processName = str(entry.process_name).trim()
        if (!name && !processName) return null
        const packageFamily = optStr(entry.package_family)
        return {
          name: name || processName,
          process_name: processName || name,
          path: optStr(entry.path),
          app_id: optStr(entry.app_id),
          icon: optStr(entry.icon),
          protected: Boolean(entry.protected),
          ...(packageFamily ? { package_family: packageFamily } : {}),
          ...(entry.is_msix ? { is_msix: true } : {}),
        }
      })
      .filter((item): item is DesktopInstalledApp => item !== null),
  }
}

export function normalizeExternalController(raw: unknown): ExternalControllerSettings {
  const base = defaultExternalController()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base
  const value = obj(raw)
  const portRaw = num(value.port)
  const origins = strings(value.cors_allow_origins)
  return {
    enabled: value.enabled === true,
    bind: str(value.bind).trim() || base.bind,
    port: portRaw && portRaw >= 1 && portRaw <= 65535 ? Math.floor(portRaw) : base.port,
    secret: str(value.secret),
    cors_allow_origins: origins.length > 0 ? origins : base.cors_allow_origins,
    cors_allow_private_network: value.cors_allow_private_network !== false,
  }
}

export function normalizeLinuxSystemProxyStatus(raw: unknown): LinuxSystemProxyStatus | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const value = obj(raw)
  const desktop = str(value.desktop).trim()
  if (!desktop) return null
  return {
    desktop,
    wm_name: optStr(value.wm_name),
    supported: Boolean(value.supported),
    backend: optStr(value.backend),
    reason: optStr(value.reason),
    env_command: str(value.env_command),
  }
}

export function normalizeCompositeConfig(raw: unknown): CompositeConfig {
  const base = defaultCompositeConfig()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base
  const value = obj(raw)
  const dedupRaw = str(value.dedup)
  const dedup: CompositeDedupStrategy =
    dedupRaw === 'append_index' || dedupRaw === 'keep_first' ? dedupRaw : 'prefix_source'
  const missing = strings(value.missing_members).map((s) => s.trim()).filter(Boolean)
  return {
    member_ids: strings(value.member_ids).map((s) => s.trim()).filter(Boolean),
    include_custom_nodes: Boolean(value.include_custom_nodes),
    include_keywords: strings(value.include_keywords).map((s) => s.trim()).filter(Boolean),
    exclude_keywords: strings(value.exclude_keywords).map((s) => s.trim()).filter(Boolean),
    dedup,
    auto_resync: value.auto_resync !== false,
    ...(missing.length > 0 ? { missing_members: missing } : {}),
  }
}

function normalizeDns(raw: unknown): DnsSettings {
  const value = obj(raw)
  const base = defaultDns()
  if (!raw || typeof raw !== 'object') return base
  const mode = str(value.enhanced_mode)
  const filterMode = str(value.fake_ip_filter_mode)
  const cacheAlgo = str(value.cache_algorithm)
  return {
    listen: str(value.listen),
    enhanced_mode: mode === 'redir-host' || mode === 'normal' ? mode : 'fake-ip',
    fake_ip_range: str(value.fake_ip_range, base.fake_ip_range),
    fake_ip_range6: str(value.fake_ip_range6).trim(),
    fake_ip_filter_mode: filterMode === 'whitelist' || filterMode === 'rule' ? filterMode : 'blacklist',
    fake_ip_filter: strings(value.fake_ip_filter),
    ipv6: Boolean(value.ipv6),
    prefer_h3: Boolean(value.prefer_h3),
    cache_algorithm: cacheAlgo === 'arc' ? 'arc' : 'lru',
    use_hosts: value.use_hosts !== false,
    use_system_hosts: value.use_system_hosts !== false,
    respect_rules: Boolean(value.respect_rules),
    direct_nameserver_follow_policy: Boolean(value.direct_nameserver_follow_policy),
    default_nameserver: strings(value.default_nameserver),
    nameserver: strings(value.nameserver),
    fallback: strings(value.fallback),
    fallback_filter: normalizeFallbackFilter(value.fallback_filter),
    proxy_server_nameserver: strings(value.proxy_server_nameserver),
    proxy_server_nameserver_policy: normalizeStringMap(value.proxy_server_nameserver_policy),
    direct_nameserver: strings(value.direct_nameserver),
    nameserver_policy: normalizeStringMap(value.nameserver_policy),
    hosts: normalizeStringMap(value.hosts),
    sync_nrpt: value.sync_nrpt === true,
    fail_closed: value.fail_closed === true,
    block_ipv6: value.block_ipv6 === true,
    intercept_dot_doq_853: value.intercept_dot_doq_853 === true,
  }
}

function normalizeTun(raw: unknown): TunSettings {
  const value = obj(raw)
  const base = defaultTun()
  if (!raw || typeof raw !== 'object') return base
  const stack = str(value.stack)
  return {
    stack: stack === 'system' || stack === 'gvisor' || stack === 'mixed' || stack === 'mips' ? stack : '',
    auto_route: value.auto_route !== false,
    auto_detect_interface: value.auto_detect_interface !== false,
    strict_route: Boolean(value.strict_route),
    dns_hijack: strings(value.dns_hijack),
    mtu: num(value.mtu) ?? base.mtu,
    device: str(value.device),
    route_address: optStrings(value.route_address),
    route_exclude_address: optStrings(value.route_exclude_address),
    auto_exclude_vpn: value.auto_exclude_vpn === true,
    vpn_exclude_cidrs: strings(value.vpn_exclude_cidrs).map((s) => s.trim()).filter(Boolean),
  }
}

export function normalizeTailscaleRouting(raw: unknown): TailscaleRoutingSettings {
  const base = defaultTailscaleRouting()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base
  const value = obj(raw)
  const scopeRaw = str(value.scope).trim().toLowerCase()
  return {
    enabled: Boolean(value.enabled),
    node_name: str(value.node_name).trim(),
    scope: scopeRaw === 'custom' ? 'custom' : 'network',
    routes: strings(value.routes).map((item) => item.trim()).filter(Boolean),
    magic_dns: value.magic_dns !== false,
    tailnet_domain: str(value.tailnet_domain).trim(),
  }
}

export function normalizeTailscaleRoutingState(raw: unknown): TailscaleRoutingState {
  const base = defaultTailscaleRoutingState()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base
  const value = obj(raw)
  return {
    status: str(value.status, base.status),
    runtime_node_name: optStr(value.runtime_node_name),
    missing_reason: optStr(value.missing_reason),
    dns_disabled: Boolean(value.dns_disabled),
    conflict_with_bypass: Boolean(value.conflict_with_bypass),
    injected_rules: strings(value.injected_rules),
    injected_dns_policies: strings(value.injected_dns_policies),
  }
}

export function normalizeTailscaleStatus(raw: unknown): TailscaleStatus {
  const value = obj(raw)
  const selfNode = obj(value.self_node)
  const exitNode = obj(value.exit_node)
  return {
    phase: str(value.phase, 'idle'),
    self_node: {
      hostname: str(selfNode.hostname),
      dns_name: optStr(selfNode.dns_name),
      tailnet: optStr(selfNode.tailnet),
      ips: strings(selfNode.ips),
      home_derp_id: num(selfNode.home_derp_id),
      home_derp_code: optStr(selfNode.home_derp_code),
      home_derp_name: optStr(selfNode.home_derp_name),
      key_expiry: optStr(selfNode.key_expiry),
      via_dialer_proxy: Boolean(selfNode.via_dialer_proxy),
    },
    exit_node: {
      configured: optStr(exitNode.configured),
      active_peer_name: optStr(exitNode.active_peer_name),
      active_peer_ip: optStr(exitNode.active_peer_ip),
      allow_lan_access: Boolean(exitNode.allow_lan_access),
    },
    peers: list(value.peers).map((item): TailscalePeerStatus => {
      const peer = obj(item)
      return {
        name: str(peer.name),
        dns_name: str(peer.dns_name),
        ips: strings(peer.ips),
        online: Boolean(peer.online),
        path: str(peer.path, 'idle'),
        active_endpoint: optStr(peer.active_endpoint),
        rtt_ms: num(peer.rtt_ms),
        derp_region: num(peer.derp_region),
        advertised_routes: strings(peer.advertised_routes),
        is_exit_node: Boolean(peer.is_exit_node),
        is_active_exit: Boolean(peer.is_active_exit),
      }
    }),
    last_error: optStr(value.last_error),
  }
}

export function normalizeTailscalePingResult(raw: unknown): TailscalePingResult {
  const value = obj(raw)
  return {
    ok: Boolean(value.ok),
    target: str(value.target),
    resolved_ip: optStr(value.resolved_ip),
    path: str(value.path, 'idle'),
    latency_ms: num(value.latency_ms),
    error: optStr(value.error),
  }
}

export function normalizeTailscaleLogoutResult(raw: unknown): TailscaleLogoutResult {
  const value = obj(raw)
  return {
    status: str(value.status),
  }
}

function normalizeSettings(raw: unknown): KernelSettings {
  const value = obj(raw)
  const geoSource = str(value.geo_source)
  const geoLoader = str(value.geodata_loader)
  return {
    auto_connect: Boolean(value.auto_connect),
    close_connections_on_switch: value.close_connections_on_switch !== false,
    subscription_user_agent: str(value.subscription_user_agent).trim(),
    geodata_mode: optBool(value.geodata_mode),
    geodata_loader: geoLoader === 'standard' || geoLoader === 'memconservative' ? geoLoader : null,
    geo_auto_update: optBool(value.geo_auto_update),
    geo_update_interval: num(value.geo_update_interval),
    geo_source: geoSource === 'github' || geoSource === 'jsdelivr' || geoSource === 'testingcf' ? geoSource : '',
    geo_urls: normalizeGeoUrls(value.geo_urls),
    sniffer: optBool(value.sniffer),
    keep_alive_interval: num(value.keep_alive_interval),
    lan_auth: strings(value.lan_auth),
    lan_allowed_ips: strings(value.lan_allowed_ips),
    system_proxy: normalizeSystemProxy(value.system_proxy),
    dns_override: Boolean(value.dns_override),
    dns: normalizeDns(value.dns),
    tun: normalizeTun(value.tun),
    desktop_app_split: normalizeDesktopAppSplit(value.desktop_app_split),
    app_routing: normalizeAppRoutingConfig(value.app_routing),
    custom_inbounds: list(value.custom_inbounds)
      .map(normalizeCustomInbound)
      .filter((item): item is CustomInbound => item !== null),
    wsl_proxy: normalizeWslInboundConfig(value.wsl_proxy),
    tailscale_routing: normalizeTailscaleRouting(value.tailscale_routing),
    mixed_port: num(value.mixed_port),
    allow_lan: optBool(value.allow_lan),
    ipv6: optBool(value.ipv6),
    log_level: optStr(value.log_level),
    unified_delay: optBool(value.unified_delay),
    tcp_concurrent: optBool(value.tcp_concurrent),
    find_process_mode: optStr(value.find_process_mode),
    test_url: str(value.test_url),
    test_timeout_ms: num(value.test_timeout_ms) ?? 0,
    test_mode: normalizeNodeTestMode(value.test_mode),
    test_concurrency: (() => {
      const rawConc = num(value.test_concurrency)
      if (rawConc == null || rawConc <= 0) return 0
      return Math.min(32, Math.max(1, Math.trunc(rawConc)))
    })(),
    group_test_urls: (() => {
      const rawMap = obj(value.group_test_urls)
      const out: Record<string, string> = {}
      for (const [group, rawUrl] of Object.entries(rawMap)) {
        if (!group.trim() || typeof rawUrl !== 'string') continue
        const trimmed = rawUrl.trim()
        if (trimmed) out[group] = trimmed
      }
      return out
    })(),
    sniff_ports: {
      http: optStrings(obj(value.sniff_ports).http),
      tls: optStrings(obj(value.sniff_ports).tls),
      quic: optStrings(obj(value.sniff_ports).quic),
    },
    sniff_force_domain: optStrings(value.sniff_force_domain),
    sniff_skip_domain: optStrings(value.sniff_skip_domain),
    sniff_override_destination: optBool(value.sniff_override_destination),
    socks_port: optPort(value.socks_port),
    http_port: optPort(value.http_port),
    redir_port: optPort(value.redir_port),
    tproxy_port: optPort(value.tproxy_port),
    interface_name: typeof value.interface_name === 'string' ? value.interface_name.trim() : null,
    routing_mark: num(value.routing_mark),
    node_probe: value.node_probe === true,
    kill_switch: value.kill_switch === true,
    kill_switch_allow_lan: value.kill_switch_allow_lan === true,
    persistent_kill_switch: value.persistent_kill_switch === true,
    kill_switch_offline_lan_whitelist: value.kill_switch_offline_lan_whitelist === true,
    external_controller: normalizeExternalController(value.external_controller),
  }
}

export function normalizeDialerTarget(raw: unknown): DialerTarget {
  const value = obj(raw)
  const kind = str(value.kind)
  if (kind === 'profile_group') {
    return { kind: 'profile_group', group: optStr(value.group) }
  }
  if (kind === 'fixed_proxy') {
    const name = str(value.name).trim()
    return name ? { kind: 'fixed_proxy', name } : { kind: 'direct' }
  }
  if (kind === 'custom_node') {
    const id = str(value.id).trim()
    return id ? { kind: 'custom_node', id } : { kind: 'direct' }
  }
  return { kind: 'direct' }
}

export function normalizeCustomNode(raw: unknown): CustomNode | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  const name = str(value.name).trim()
  if (!id || !name) return null
  return {
    id,
    name,
    enabled: value.enabled !== false,
    note: str(value.note),
    protocol: str(value.protocol),
    raw_yaml: str(value.raw_yaml),
    dialer: normalizeDialerTarget(value.dialer),
  }
}

export function normalizeLandingRule(raw: unknown): LandingRule | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  const ruleObj = obj(value.rule)
  const ruleKind = str(ruleObj.kind)
  let rule: LandingRuleKind | null = null
  if (ruleKind === 'preset') {
    const presetId = str(ruleObj.id).trim()
    if (presetId) rule = { kind: 'preset', id: presetId }
  } else if (ruleKind === 'domain') {
    const pattern = str(ruleObj.pattern).trim()
    if (pattern) rule = { kind: 'domain', pattern }
  }
  if (!rule) return null
  const targetObj = obj(value.target)
  const target: LandingRuleTarget =
    str(targetObj.kind) === 'custom_node' && str(targetObj.id).trim()
      ? { kind: 'custom_node', id: str(targetObj.id).trim() }
      : { kind: 'custom_group' }
  return {
    id,
    enabled: value.enabled !== false,
    rule,
    target,
  }
}

export function normalizeCustomNodesState(raw: unknown): CustomNodesState {
  if (!raw || typeof raw !== 'object') return emptyCustomNodesState()
  const value = obj(raw)
  return {
    overlay_enabled: value.overlay_enabled !== false,
    rules_enabled: value.rules_enabled !== false,
    next_node_id: Math.max(1, num(value.next_node_id) ?? 1),
    next_rule_id: Math.max(1, num(value.next_rule_id) ?? 1),
    nodes: list(value.nodes)
      .map(normalizeCustomNode)
      .filter((item): item is CustomNode => item !== null),
    rules: list(value.rules)
      .map(normalizeLandingRule)
      .filter((item): item is LandingRule => item !== null),
  }
}

export function normalizeCustomNodeWarning(raw: unknown): CustomNodeWarning | null {
  const value = obj(raw)
  const message = str(value.message).trim()
  if (!message) return null
  return {
    code: str(value.code, 'warning'),
    node_id: optStr(value.node_id),
    rule_id: optStr(value.rule_id),
    message,
  }
}

export function normalizeLandingPresetInfo(raw: unknown): LandingPresetInfo | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  const label = str(value.label).trim()
  if (!id || !label) return null
  return {
    id,
    label,
    domains: strings(value.domains)
      .map((item) => item.trim())
      .filter(Boolean),
  }
}

export function normalizeParseNodesResult(raw: unknown): ParseNodesResult {
  const value = obj(raw)
  const parsed: ParsedCustomNode[] = list(value.parsed)
    .map((item) => {
      const entry = obj(item)
      const name = str(entry.name).trim()
      const protocol = str(entry.protocol).trim()
      const server = str(entry.server).trim()
      const tailscale = protocol === 'tailscale'
      const port = tailscale ? 0 : optPort(entry.port)
      if (!name || !protocol || (!tailscale && !server) || port === null) return null
      return {
        name,
        protocol,
        server,
        port,
        raw_yaml: str(entry.raw_yaml),
        note: str(entry.note),
      }
    })
    .filter((item): item is ParsedCustomNode => item !== null)
  const errors: ParseItemError[] = list(value.errors)
    .map((item) => {
      const entry = obj(item)
      const reason = str(entry.reason).trim()
      if (!reason) return null
      return {
        index: num(entry.index) ?? 0,
        source: str(entry.source),
        reason,
      }
    })
    .filter((item): item is ParseItemError => item !== null)
  return { parsed, errors }
}

export function normalizeCustomNodesImportResult(raw: unknown): CustomNodesImportResult {
  const value = obj(raw)
  return {
    snapshot: normalizeSnapshot(value.snapshot),
    imported: list(value.imported)
      .map(normalizeCustomNode)
      .filter((item): item is CustomNode => item !== null),
    errors: normalizeParseNodesResult({ errors: value.errors }).errors,
  }
}

export function normalizeCustomNodeDelayResult(raw: unknown): CustomNodeDelayResult {
  const value = obj(raw)
  const failed = Boolean(value.failed)
  return {
    id: str(value.id),
    name: str(value.name),
    runtime_name: optStr(value.runtime_name),
    delay_ms: failed ? null : num(value.delay_ms),
    failed,
    error: optStr(value.error),
  }
}

export function normalizeCustomNodeShare(raw: unknown): CustomNodeShare {
  const value = obj(raw)
  return {
    id: str(value.id),
    name: str(value.name),
    protocol: str(value.protocol),
    uri: optStr(value.uri),
    reason: optStr(value.reason),
    yaml: str(value.yaml),
    has_secret: Boolean(value.has_secret),
  }
}

export function normalizeRuntimeLogLevel(value: unknown): RuntimeLogLevel {
  const text = str(value).trim().toLowerCase()
  return (RUNTIME_LOG_LEVELS as readonly string[]).includes(text) ? (text as RuntimeLogLevel) : 'info'
}

export function normalizeRuntimeLogLevelResult(raw: unknown): RuntimeLogLevelResult {
  const value = obj(raw)
  return {
    level: normalizeRuntimeLogLevel(value.level),
    applied_live: Boolean(value.applied_live),
    snapshot: normalizeSnapshot(value.snapshot),
  }
}

export function normalizeOverrideStepTrace(raw: unknown): OverrideStepTrace {
  const value = obj(raw)
  return {
    source_id: str(value.source_id),
    name: str(value.name),
    kind: str(value.kind, 'yaml'),
    logs: strings(value.logs),
    error: optStr(value.error),
    skipped_reason: optStr(value.skipped_reason),
  }
}

export function normalizeOverridePreview(raw: unknown): OverridePreview {
  const value = obj(raw)
  return {
    yaml: str(value.yaml),
    logs: strings(value.logs),
    rule_warnings: strings(value.rule_warnings),
    steps: list(value.steps).map(normalizeOverrideStepTrace),
  }
}

export function normalizePipelineStageSummary(raw: unknown): PipelineStageSummary {
  const value = obj(raw)
  const counts = obj(value.counts)
  return {
    stage: str(value.stage),
    label: str(value.label),
    steps: list(value.steps).map(normalizeOverrideStepTrace),
    counts: {
      proxies: num(counts.proxies) ?? 0,
      proxy_groups: num(counts.proxy_groups) ?? 0,
      rules: num(counts.rules) ?? 0,
      lines: num(counts.lines) ?? 0,
    },
    changed_keys: strings(value.changed_keys).filter(Boolean),
    added_lines: num(value.added_lines) ?? 0,
    removed_lines: num(value.removed_lines) ?? 0,
    yaml_preview: str(value.yaml_preview),
    truncated: Boolean(value.truncated),
    total_lines: num(value.total_lines) ?? 0,
    error: optStr(value.error),
  }
}

export function normalizeFullOverridePreview(raw: unknown): FullOverridePreview {
  const value = obj(raw)
  return {
    profile_id: str(value.profile_id),
    profile_name: str(value.profile_name),
    stages: list(value.stages).map(normalizePipelineStageSummary),
    final_yaml: str(value.final_yaml),
    final_truncated: Boolean(value.final_truncated),
    final_total_lines: num(value.final_total_lines) ?? 0,
    logs: strings(value.logs),
    rule_warnings: strings(value.rule_warnings),
    visual_rule_warnings: list(value.visual_rule_warnings)
      .map(normalizeVisualRuleWarning)
      .filter((item): item is VisualRuleWarning => item !== null),
    error_stage: optStr(value.error_stage),
    error: optStr(value.error),
  }
}

export function normalizeOverrideItemView(raw: unknown): OverrideItemView | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  if (!id) return null
  return {
    id,
    name: str(value.name),
    source_kind: value.source_kind === 'remote' ? 'remote' : 'local',
    global: Boolean(value.global),
    enabled: value.enabled !== false,
    content: str(value.content),
    url: str(value.url),
    user_agent: str(value.user_agent),
    interval_hours: num(value.interval_hours) ?? 0,
    updated_ms: num(value.updated_ms) || null,
    last_success_ms: num(value.last_success_ms) || null,
    failure: optStr(value.failure),
    kind: value.kind === 'script' ? 'script' : 'yaml',
    content_sha256: str(value.content_sha256),
    confirmed_script_sha256: optStr(value.confirmed_script_sha256),
    needs_script_confirmation: Boolean(value.needs_script_confirmation),
  }
}

function normalizeVisualRuleType(raw: unknown): VisualRuleType | null {
  const text = str(raw).trim().toUpperCase()
  return (VISUAL_RULE_TYPES as readonly string[]).includes(text) ? (text as VisualRuleType) : null
}

function normalizeVisualRuleScope(raw: unknown): VisualRuleScope {
  const value = obj(raw)
  if (value.kind === 'profile') {
    const profileId = str(value.profile_id).trim()
    if (profileId) return { kind: 'profile', profile_id: profileId }
  }
  return { kind: 'global' }
}

export function normalizeVisualRule(raw: unknown): VisualRule | null {
  const value = obj(raw)
  const ruleType = normalizeVisualRuleType(value.rule_type)
  if (!ruleType) return null
  const position: VisualRulePosition = value.position === 'before_match' ? 'before_match' : 'prepend'
  return {
    id: str(value.id).trim(),
    enabled: value.enabled !== false,
    scope: normalizeVisualRuleScope(value.scope),
    rule_type: ruleType,
    value: str(value.value),
    policy: str(value.policy),
    no_resolve: visualRuleSupportsNoResolve(ruleType) ? Boolean(value.no_resolve) : false,
    note: str(value.note),
    position,
  }
}

export function normalizeVisualRulesState(raw: unknown): VisualRulesState {
  if (!raw || typeof raw !== 'object') return emptyVisualRulesState()
  const value = obj(raw)
  return {
    next_id: Math.max(1, num(value.next_id) ?? 1),
    rules: list(value.rules)
      .map(normalizeVisualRule)
      .filter((item): item is VisualRule => item !== null),
  }
}

export function normalizeVisualRuleWarning(raw: unknown): VisualRuleWarning | null {
  const value = obj(raw)
  const reason = str(value.reason).trim()
  if (!reason) return null
  return {
    rule_id: str(value.rule_id),
    policy: str(value.policy),
    reason,
  }
}

export function normalizeVisualRulesPreview(raw: unknown): VisualRulesPreview {
  const value = obj(raw)
  return {
    lines: strings(value.lines),
    before_match_lines: strings(value.before_match_lines),
    warnings: list(value.warnings)
      .map(normalizeVisualRuleWarning)
      .filter((item): item is VisualRuleWarning => item !== null),
  }
}

function normalizeProviderBehavior(raw: unknown): VisualRuleProviderBehavior {
  const text = str(raw).trim().toLowerCase()
  if (text === 'ipcidr' || text === 'classical') return text
  return 'domain'
}

function normalizeProviderFormat(raw: unknown): VisualRuleProviderFormat {
  const text = str(raw).trim().toLowerCase()
  if (text === 'mrs' || text === 'text') return text
  return 'yaml'
}

export function normalizeVisualRuleProvider(raw: unknown): VisualRuleProvider | null {
  const value = obj(raw)
  const name = str(value.name).trim()
  if (!name) return null
  return {
    id: str(value.id).trim(),
    enabled: value.enabled !== false,
    name,
    url: str(value.url).trim(),
    behavior: normalizeProviderBehavior(value.behavior),
    format: normalizeProviderFormat(value.format),
    interval: num(value.interval) ?? 86400,
    policy: str(value.policy).trim(),
    no_resolve: value.no_resolve === true,
    pack_id: optStr(value.pack_id),
    note: str(value.note),
  }
}

export function normalizeVisualProxyProvider(raw: unknown): VisualProxyProvider | null {
  const value = obj(raw)
  const name = str(value.name).trim()
  if (!name) return null
  return {
    id: str(value.id).trim(),
    enabled: value.enabled !== false,
    name,
    url: str(value.url).trim(),
    interval: num(value.interval) ?? 3600,
    health_check_enable: value.health_check_enable !== false,
    health_check_url: str(value.health_check_url).trim() || 'https://www.gstatic.com/generate_204',
    health_check_interval: num(value.health_check_interval) ?? 300,
    filter: str(value.filter),
    exclude_filter: str(value.exclude_filter),
    override_prefix: str(value.override_prefix),
    target_groups: strings(value.target_groups),
    note: str(value.note),
  }
}

export function normalizeVisualProvidersState(raw: unknown): VisualProvidersState {
  if (!raw || typeof raw !== 'object') return emptyVisualProvidersState()
  const value = obj(raw)
  return {
    next_rule_id: Math.max(1, num(value.next_rule_id) ?? 1),
    next_proxy_id: Math.max(1, num(value.next_proxy_id) ?? 1),
    rule_providers: list(value.rule_providers)
      .map(normalizeVisualRuleProvider)
      .filter((item): item is VisualRuleProvider => item !== null),
    proxy_providers: list(value.proxy_providers)
      .map(normalizeVisualProxyProvider)
      .filter((item): item is VisualProxyProvider => item !== null),
  }
}

export function normalizeVisualProviderWarning(raw: unknown): VisualProviderWarning | null {
  const value = obj(raw)
  const reason = str(value.reason).trim()
  if (!reason) return null
  return {
    provider_id: str(value.provider_id),
    provider_name: str(value.provider_name),
    kind: str(value.kind) === 'proxy' ? 'proxy' : 'rule',
    reason,
  }
}

export function normalizeCuratedRulePack(raw: unknown): CuratedRulePack | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  const name = str(value.name).trim()
  if (!id || !name) return null
  const providers: CuratedRulePackProviderSpec[] = list(value.providers)
    .map((item) => {
      const entry = obj(item)
      const pName = str(entry.name).trim()
      const url = str(entry.url).trim()
      if (!pName || !url) return null
      return {
        name: pName,
        url,
        behavior: normalizeProviderBehavior(entry.behavior),
        format: normalizeProviderFormat(entry.format),
        interval: num(entry.interval) ?? 86400,
        no_resolve: entry.no_resolve === true,
      } satisfies CuratedRulePackProviderSpec
    })
    .filter((item): item is CuratedRulePackProviderSpec => item !== null)
  return {
    id,
    name,
    description: str(value.description),
    category: str(value.category),
    default_policy: str(value.default_policy) || 'DIRECT',
    upstream_repo: str(value.upstream_repo),
    update_strategy: str(value.update_strategy),
    providers,
  }
}

const SNAPSHOT_TRIGGERS = new Set<SnapshotTrigger>([
  'subscription_update',
  'yaml_edit',
  'override_save',
  'visual_rules_save',
  'visual_providers_save',
  'auto_sync_pull',
  'manual_rollback',
  'manual_checkpoint',
])

export function normalizeSnapshotMeta(raw: unknown): SnapshotMeta | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  if (!id) return null
  const triggerRaw = str(value.trigger) as SnapshotTrigger
  const trigger: SnapshotTrigger = SNAPSHOT_TRIGGERS.has(triggerRaw) ? triggerRaw : 'yaml_edit'
  const scopeObj = obj(value.scope)
  const scope: SnapshotScope =
    scopeObj.kind === 'profile' && str(scopeObj.profile_id).trim()
      ? {
          kind: 'profile',
          profile_id: str(scopeObj.profile_id).trim(),
          profile_name: str(scopeObj.profile_name),
        }
      : { kind: 'workspace' }
  return {
    id,
    created_ms: num(value.created_ms) ?? 0,
    trigger,
    scope,
    content_sha256: str(value.content_sha256),
    byte_size: num(value.byte_size) ?? 0,
    proxy_count: num(value.proxy_count) ?? 0,
    rule_count: num(value.rule_count) ?? 0,
    summary: str(value.summary),
  }
}

export function normalizeSnapshotDiffView(raw: unknown): SnapshotDiffView {
  const value = obj(raw)
  const meta = normalizeSnapshotMeta(value.meta) ?? {
    id: '',
    created_ms: 0,
    trigger: 'yaml_edit',
    scope: { kind: 'workspace' },
    content_sha256: '',
    byte_size: 0,
    proxy_count: 0,
    rule_count: 0,
    summary: '',
  }
  return {
    meta,
    snapshot_text: str(value.snapshot_text),
    current_text: str(value.current_text),
  }
}

const WIN_SERVICE_STATES = new Set<WinServiceState>([
  'not_installed',
  'running',
  'stopped',
  'needs_repair',
  'unsupported',
])

export function normalizeWinServiceStatus(raw: unknown): WinServiceStatus {
  const value = obj(raw)
  const stateRaw = str(value.state) as WinServiceState
  return {
    supported: Boolean(value.supported),
    state: WIN_SERVICE_STATES.has(stateRaw) ? stateRaw : 'unsupported',
    service_name: str(value.service_name, 'BillowKernelService'),
    installed_version: optStr(value.installed_version),
    expected_version: str(value.expected_version),
    active_kernel_pid: num(value.active_kernel_pid),
    detail: optStr(value.detail),
  }
}

const WIFI_PERMISSIONS = new Set<WifiPermissionState>(['granted', 'denied', 'restricted', 'unknown'])
const SCENE_NETWORK_KINDS = new Set<SceneNetworkKind>(['unknown', 'wifi', 'cellular', 'wired', 'none'])
const SCENE_CONDITION_KINDS = new Set<SceneConditionKind>([
  'wifi_ssid',
  'cellular',
  'wired',
  'default_fallback',
  'ipv4_gateway',
  'local_cidr',
  'interface_name',
  'dns_suffix',
  'windows_network_category',
  'composite',
])

export function normalizeNetworkContext(raw: unknown): NetworkContext {
  const value = obj(raw)
  const kindRaw = str(value.network_kind, 'unknown').toLowerCase() as SceneNetworkKind
  const parseCat = (v: unknown): WindowsNetworkCategory | null => {
    const s = str(v).toLowerCase()
    return s === 'public' || s === 'private' || s === 'domain' ? s : null
  }
  const cat = parseCat(value.windows_network_category)
  const cats = list(value.windows_network_categories)
    .map(parseCat)
    .filter((c): c is WindowsNetworkCategory => c !== null)
  return {
    ssid: optStr(value.ssid),
    network_kind: SCENE_NETWORK_KINDS.has(kindRaw) ? kindRaw : 'unknown',
    ipv4_gateways: strings(value.ipv4_gateways),
    local_cidrs: strings(value.local_cidrs),
    local_ips: strings(value.local_ips),
    interface_names: strings(value.interface_names),
    dns_suffixes: strings(value.dns_suffixes),
    windows_network_category: cat,
    windows_network_categories: cats,
  }
}

export function normalizeSceneRule(raw: unknown, index = 0): SceneRule | null {
  const value = obj(raw)
  const conditionRaw = str(value.condition, 'wifi_ssid').toLowerCase() as SceneConditionKind
  const condition: SceneConditionKind = SCENE_CONDITION_KINDS.has(conditionRaw)
    ? conditionRaw
    : 'wifi_ssid'
  const rawActions = obj(value.actions)
  const mode = normalizeMode(rawActions.mode)
  const profileId = optStr(rawActions.profile_id)?.trim() || null
  const nodeSelections: SceneNodeSelection[] = []
  const seenGroups = new Set<string>()
  for (const item of list(rawActions.node_selections)) {
    const entry = obj(item)
    const group = str(entry.group)
    const node = str(entry.node)
    if (!group.trim() || !node.trim() || seenGroups.has(group)) continue
    seenGroups.add(group)
    nodeSelections.push({ group, node })
  }
  const ssids =
    condition === 'wifi_ssid'
      ? Array.from(new Set(strings(value.ssids).map((s) => s.trim()).filter(Boolean)))
      : []
  const values = Array.from(new Set(strings(value.values).map((s) => s.trim()).filter(Boolean)))
  const ifaceMode: InterfaceMatchMode = value.interface_match_mode === 'exact' ? 'exact' : 'contains'
  const conditions: SceneMatchCondition[] = list(value.conditions)
    .map((item): SceneMatchCondition | null => {
      const c = obj(item)
      const k = str(c.kind).toLowerCase() as SceneConditionKind
      if (!SCENE_CONDITION_KINDS.has(k) || k === 'composite') return null
      const m: InterfaceMatchMode = c.interface_match_mode === 'exact' ? 'exact' : 'contains'
      return {
        kind: k,
        values: strings(c.values).map((s) => s.trim()).filter(Boolean),
        ...(k === 'interface_name' ? { interface_match_mode: m } : {}),
      }
    })
    .filter((c): c is SceneMatchCondition => c !== null)
  return {
    id: str(value.id).trim() || `rule-${index + 1}`,
    name: str(value.name).trim(),
    enabled: value.enabled !== false,
    condition,
    ssids,
    ...(values.length ? { values } : {}),
    ...(condition === 'interface_name' ? { interface_match_mode: ifaceMode } : {}),
    ...(conditions.length ? { conditions } : {}),
    ...(typeof value.match_all === 'boolean' ? { match_all: value.match_all } : {}),
    actions: {
      ...(profileId ? { profile_id: profileId } : {}),
      ...(mode ? { mode } : {}),
      ...(nodeSelections.length ? { node_selections: nodeSelections } : {}),
      disconnect: Boolean(rawActions.disconnect),
    },
  }
}

export function normalizeWifiSceneStatus(raw: unknown): WifiSceneStatus {
  const value = obj(raw)
  const permRaw = str(value.permission).toLowerCase() as WifiPermissionState
  const kindRaw = str(value.current_network_kind, 'unknown').toLowerCase() as SceneNetworkKind
  const platformMode = str(value.platform_mode, 'desktop')
  const action: WifiSceneAction = value.action === 'disconnect' ? 'disconnect' : 'direct'
  let trustedSsids = Array.from(
    new Set(
      strings(value.trusted_ssids)
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  )
  const hasExplicitRules = Array.isArray(value.rules)
  let rules = hasExplicitRules
    ? (value.rules as unknown[])
        .map((item, idx) => normalizeSceneRule(item, idx))
        .filter((item): item is SceneRule => item !== null)
    : []
  if (!hasExplicitRules && trustedSsids.length > 0) {
    rules = [
      {
        id: 'legacy-trusted-wifi',
        name: '信任 Wi-Fi',
        enabled: true,
        condition: 'wifi_ssid',
        ssids: [...trustedSsids],
        actions: action === 'disconnect' ? { disconnect: true } : { mode: 'direct', disconnect: false },
      },
    ]
  } else if (hasExplicitRules && rules.length === 0) {
    trustedSsids = []
  }
  const rawCaps = obj(value.capabilities)
  const defaultCaps = defaultWifiSceneCapabilities(platformMode)
  const capConditions = list(rawCaps.conditions)
    .map((c) => str(c).toLowerCase() as SceneConditionKind)
    .filter((c) => SCENE_CONDITION_KINDS.has(c))
  const capabilities: WifiSceneCapabilities =
    Object.keys(rawCaps).length > 0
      ? {
          conditions: capConditions.length ? capConditions : defaultCaps.conditions,
          background_full_actions:
            typeof rawCaps.background_full_actions === 'boolean'
              ? rawCaps.background_full_actions
              : defaultCaps.background_full_actions,
          background_actions: Array.isArray(rawCaps.background_actions)
            ? strings(rawCaps.background_actions).filter(Boolean)
            : defaultCaps.background_actions,
          limitation_note: optStr(rawCaps.limitation_note) ?? defaultCaps.limitation_note,
        }
      : defaultCaps
  return {
    enabled: Boolean(value.enabled),
    trusted_ssids: trustedSsids,
    action,
    rules,
    current_ssid: optStr(value.current_ssid),
    current_network_kind: SCENE_NETWORK_KINDS.has(kindRaw) ? kindRaw : 'unknown',
    permission: WIFI_PERMISSIONS.has(permRaw) ? permRaw : 'unknown',
    active: Boolean(value.active),
    active_ssid: optStr(value.active_ssid),
    active_rule_id: optStr(value.active_rule_id),
    active_rule_name: optStr(value.active_rule_name),
    overridden: Boolean(value.overridden),
    platform_mode: platformMode,
    capabilities,
    ...(value.network_context && typeof value.network_context === 'object'
      ? { network_context: normalizeNetworkContext(value.network_context) }
      : {}),
  }
}

const BACKUP_CATEGORY_SET = new Set<BackupCategory>(BACKUP_CATEGORIES)

export function normalizeCategoryDiff(raw: unknown): CategoryDiff | null {
  const value = obj(raw)
  const category = str(value.category) as BackupCategory
  if (!BACKUP_CATEGORY_SET.has(category)) return null
  return {
    category,
    changed: Boolean(value.changed),
    local_count: num(value.local_count) ?? 0,
    remote_count: num(value.remote_count) ?? 0,
    added: strings(value.added).filter(Boolean),
    modified: strings(value.modified).filter(Boolean),
    removed: strings(value.removed).filter(Boolean),
    name_conflicts: strings(value.name_conflicts).filter(Boolean),
  }
}

export function normalizeBackupDiffSummary(raw: unknown): BackupDiffSummary {
  const value = obj(raw)
  const categories = list(value.categories)
    .map(normalizeCategoryDiff)
    .filter((item): item is CategoryDiff => item !== null)
  return {
    has_changes: Boolean(value.has_changes) || categories.some((item) => item.changed),
    categories,
  }
}

const SYNC_PHASES = new Set<SyncPhase>(['idle', 'syncing', 'synced', 'conflict', 'error'])

export function normalizeSyncConflictInfo(raw: unknown): SyncConflictInfo | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const value = obj(raw)
  const remoteFile = str(value.remote_file).trim()
  if (!remoteFile) return null
  const diff = value.diff && typeof value.diff === 'object' ? normalizeBackupDiffSummary(value.diff) : null
  return {
    detected_ms: num(value.detected_ms) ?? 0,
    local_hash: str(value.local_hash),
    remote_rev: num(value.remote_rev) ?? 0,
    remote_file: remoteFile,
    remote_device: str(value.remote_device),
    remote_updated_ms: num(value.remote_updated_ms) ?? 0,
    remote_encrypted: Boolean(value.remote_encrypted),
    remote_hash: str(value.remote_hash),
    ...(diff ? { diff } : {}),
  }
}

export function normalizeSyncStatus(raw: unknown): SyncStatus {
  const value = obj(raw)
  const phaseRaw = str(value.phase) as SyncPhase
  return {
    enabled: Boolean(value.enabled),
    interval_mins: num(value.interval_mins) ?? 15,
    max_remote: num(value.max_remote) ?? 10,
    encrypted: Boolean(value.encrypted),
    passphrase_stored: Boolean(value.passphrase_stored),
    secret_store_available: Boolean(value.secret_store_available),
    secret_store_backend: str(value.secret_store_backend, 'none'),
    secret_store_reason: optStr(value.secret_store_reason),
    phase: SYNC_PHASES.has(phaseRaw) ? phaseRaw : 'idle',
    last_synced_ms: num(value.last_synced_ms) || null,
    last_synced_rev: num(value.last_synced_rev) ?? 0,
    conflict: normalizeSyncConflictInfo(value.conflict),
    last_error: optStr(value.last_error),
    local_dirty: Boolean(value.local_dirty),
  }
}

export function normalizeLinuxTunStatus(raw: unknown): LinuxTunStatus {
  const value = obj(raw)
  return {
    supported: Boolean(value.supported),
    tun_device_accessible: Boolean(value.tun_device_accessible),
    kernel_path: optStr(value.kernel_path),
    has_capabilities: Boolean(value.has_capabilities),
    ready: Boolean(value.ready),
    pkexec_available: Boolean(value.pkexec_available),
    sudo_command: optStr(value.sudo_command),
    message: optStr(value.message),
  }
}

/** Accepts whatever the backend sends and fills every field the UI reads. */
function normalizeSmartDecision(raw: unknown): SmartDecision | undefined {
  const value = obj(raw)
  if (!str(value.group).trim()) return undefined
  return {
    group: str(value.group),
    member: str(value.member),
    reason: str(value.reason) || 'unknown',
    phase: str(value.phase) || 'unknown',
  }
}

export function normalizeDnsCategoryHashes(raw: unknown): DnsCategoryHashes {
  const values = obj(raw)
  const hashes: DnsCategoryHashes = {}
  for (const key of DNS_IMPACT_CATEGORIES) {
    const value = str(values[key])
    if (/^[0-9a-f]{64}$/.test(value)) hashes[key] = value
  }
  return hashes
}

function normalizeDnsImpact(raw: unknown): DnsImpact | undefined {
  if (raw === undefined) return undefined
  const data = obj(raw)
  const dns_fields = num(data.dns_fields)
  const host_entries = num(data.host_entries)
  const fingerprint = str(data.fingerprint)
  if (data.invalid !== false || dns_fields == null || host_entries == null ||
    !Number.isSafeInteger(dns_fields) || !Number.isSafeInteger(host_entries) ||
    (dns_fields || host_entries ? !/^[0-9a-f]{64}$/.test(fingerprint) : data.fingerprint !== '')) {
    return { dns_fields: 0, host_entries: 0, fingerprint: '', invalid: true }
  }
  const nameserver_count = num(data.nameserver_count)
  const policy_entries = num(data.policy_entries)
  const overlap = num(data.overlapping_hosts)
  return {
    dns_fields, host_entries, fingerprint, invalid: false,
    overlapping_hosts: overlap != null && Number.isSafeInteger(overlap) && overlap <= host_entries ? overlap : undefined,
    category_hashes: normalizeDnsCategoryHashes(data.category_hashes),
    nameserver_count: nameserver_count != null && Number.isSafeInteger(nameserver_count) ? nameserver_count : undefined,
    policy_entries: policy_entries != null && Number.isSafeInteger(policy_entries) ? policy_entries : undefined,
  }
}

export function normalizeSnapshot(raw: unknown, previous?: Pick<Snapshot, 'node_catalog' | 'node_catalog_revision'>): Snapshot {
  const source = obj(raw)
  const config = obj(source.config_values)
  const nodeCatalogRevision = optStr(source.node_catalog_revision) ?? undefined
  return {
    profiles: list(source.profiles).map((item) => {
      const profile = obj(item)
      const kind: ProfileKind =
        profile.kind === 'local'
          ? 'local'
          : profile.kind === 'composite'
            ? 'composite'
            : 'subscription'
      const composite =
        profile.composite && typeof profile.composite === 'object'
          ? normalizeCompositeConfig(profile.composite)
          : undefined
      return {
        id: str(profile.id),
        name: str(profile.name),
        kind,
        source: str(profile.source),
        user_agent: str(profile.user_agent).trim(),
        current: Boolean(profile.current),
        failure: optStr(profile.failure),
        refresh_failure: optStr(profile.refresh_failure),
        override_text: str(profile.override_text),
        override_ids: strings(profile.override_ids).filter((item) => item.trim().length > 0),
        override_error: optStr(profile.override_error),
        used: num(profile.used),
        total: num(profile.total) || null,
        expire: num(profile.expire) || null,
        last_success_ms: num(profile.last_success_ms) || null,
        has_content: typeof profile.has_content === 'boolean' ? profile.has_content : undefined,
        interval_hours: num(profile.interval_hours) ?? 0,
        updated_ms: num(profile.updated_ms) || null,
        proxy_count: num(profile.proxy_count) ?? 0,
        age_recipients: Array.isArray(profile.age_recipients)
          ? profile.age_recipients.filter((item): item is string => typeof item === 'string' && item.length > 0)
          : [],
        ...(typeof profile.auto_test === 'boolean' && { auto_test: profile.auto_test }),
        ...(typeof profile.auto_hide_timeouts === 'boolean' && { auto_hide_timeouts: profile.auto_hide_timeouts }),
        ...(num(profile.hide_threshold) != null && {
          hide_threshold: Math.min(10, Math.max(1, Math.round(num(profile.hide_threshold)!))),
        }),
        ...(composite ? { composite } : {}),
      } satisfies ProfileItem
    }),
    active_id: optStr(source.active_id),
    mixed_port: num(source.mixed_port),
    mode: normalizeMode(source.mode),
    system_proxy: Boolean(source.system_proxy),
    tun: Boolean(source.tun),
    vpn: Boolean(source.vpn),
    pending_url: optStr(source.pending_url),
    pending_name: optStr(source.pending_name),
    failure: optStr(source.failure),
    failure_hint: source.failure_hint === 'port' || source.failure_hint === 'tun' ? source.failure_hint : null,
    input_error: optStr(source.input_error),
    connected: Boolean(source.connected),
    platform: source.platform === 'android' || source.platform === 'ios' ? source.platform : 'desktop',
    packet_tunnel: Boolean(source.packet_tunnel),
    offline_node_test: source.offline_node_test === undefined
      ? source.platform !== 'ios' && !source.packet_tunnel
      : Boolean(source.offline_node_test),
    ios_engines: Array.isArray(source.ios_engines) ? normalizeIosEngines(source.ios_engines) : null,
    packet_session_state: source.packet_session_state === 'connected' || source.packet_session_state === 'disconnected' ||
      source.packet_session_state === 'unknown' ? source.packet_session_state : null,
    packet_controller_ready: typeof source.packet_controller_ready === 'boolean' ? source.packet_controller_ready : null,
    tun_wanted: Boolean(source.tun_wanted),
    excluded: list(source.excluded).filter((item): item is string => typeof item === 'string'),
    included: list(source.included).filter((item): item is string => typeof item === 'string'),
    app_mode: source.app_mode === 'include' ? 'include' : 'exclude',
    installed: list(source.installed)
      .map((item) => ({ name: str(obj(item).name), package_name: str(obj(item).package_name), system: Boolean(obj(item).system) }))
      .filter((app) => app.package_name),
    node_catalog: nodeCatalogRevision && previous?.node_catalog_revision === nodeCatalogRevision
      ? previous.node_catalog
      : list(source.node_catalog).map(normalizeGroup).filter((group) => group.name),
    node_catalog_revision: nodeCatalogRevision,
    nodes_notice: optStr(source.nodes_notice),
    nodes_error: optStr(source.nodes_error),
    kernel_running: Boolean(source.kernel_running),
    engine: normalizeEngine(source.engine) ?? 'mihomo',
    running_engine: normalizeEngine(source.running_engine),
    engine_version: optStr(source.engine_version)?.replace(/^"(.*)"$/, '$1') || null,
    engine_identity: optStr(source.engine_identity),
    kernel_memory: num(source.kernel_memory),
    kernel_uptime_secs: num(source.kernel_uptime_secs),
    connections: list(source.connections).map((item) => {
      const row = obj(item)
      const lineage = list(row.lineage)
        .map(normalizeProcessLineageNode)
        .filter((node): node is ProcessLineageNode => node !== null)
      return {
        smartDecision: normalizeSmartDecision(row.smartDecision),
        id: str(row.id),
        host: str(row.host),
        outbound: str(row.outbound),
        network: str(row.network),
        conn_type: str(row.conn_type),
        destination: str(row.destination),
        source: str(row.source),
        process: str(row.process),
        rule: str(row.rule),
        rule_payload: str(row.rule_payload),
        chains: list(row.chains).filter((chain): chain is string => typeof chain === 'string'),
        ...(optStr(row.inboundName) ? { inboundName: optStr(row.inboundName) } : {}),
        ...(optStr(row.processPath) ? { processPath: optStr(row.processPath) } : {}),
        ...(num(row.processPid) != null ? { processPid: Math.trunc(num(row.processPid)!) } : {}),
        ...(optStr(row.matchOrigin) ? { matchOrigin: optStr(row.matchOrigin) } : {}),
        ...(optStr(row.appRuleId) ? { appRuleId: optStr(row.appRuleId) } : {}),
        ...(optStr(row.splitLaneId) ? { splitLaneId: optStr(row.splitLaneId) } : {}),
        ...(optStr(row.sessionId) ? { sessionId: optStr(row.sessionId) } : {}),
        ...(lineage.length ? { lineage } : {}),
        upload: num(row.upload) ?? 0,
        download: num(row.download) ?? 0,
        start: str(row.start),
      }
    }),
    smart_events: list(source.smart_events).slice(0, 48).flatMap((item) => {
      const row = obj(item)
      if (!str(row.phase) || !str(row.reason) || num(row.time_ms) == null) return []
      return [{ group: str(row.group), member: str(row.member), phase: str(row.phase), reason: str(row.reason),
        time_ms: num(row.time_ms)!, count: num(row.count) ?? 1 }]
    }),
    connection_total: num(source.connection_total) ?? 0,
    connections_error: optStr(source.connections_error),
    logs: list(source.logs).map((item) => {
      const line = obj(item)
      return {
        level: normalizeLevel(line.level),
        message: str(line.message),
        time_ms: num(line.time_ms) ?? 0,
        hint: line.hint === 'port' || line.hint === 'tun' ? line.hint : null,
        hint_kind: ['mixed', 'http', 'socks', 'redir', 'tproxy'].includes(str(line.hint_kind))
          ? (str(line.hint_kind) as 'mixed' | 'http' | 'socks' | 'redir' | 'tproxy')
          : null,
      }
    }),
    upload: num(source.upload),
    download: num(source.download),
    upload_total: num(source.upload_total),
    download_total: num(source.download_total),
    settings: normalizeSettings(source.settings),
    config_values: {
      dns_impact: normalizeDnsImpact(config.dns_impact),
      mixed_port: num(config.mixed_port),
      allow_lan: optBool(config.allow_lan),
      ipv6: optBool(config.ipv6),
      log_level: optStr(config.log_level),
      unified_delay: optBool(config.unified_delay),
      tcp_concurrent: optBool(config.tcp_concurrent),
      find_process_mode: optStr(config.find_process_mode),
      keep_alive_interval: num(config.keep_alive_interval),
      disable_keep_alive: optBool(config.disable_keep_alive),
      socks_port: num(config.socks_port),
      http_port: num(config.http_port),
      redir_port: num(config.redir_port),
      tproxy_port: num(config.tproxy_port),
      interface_name: optStr(config.interface_name),
      routing_mark: num(config.routing_mark),
      sniffer: optBool(config.sniffer),
      sniff_http_ports: optStrings(config.sniff_http_ports),
      sniff_tls_ports: optStrings(config.sniff_tls_ports),
      sniff_quic_ports: optStrings(config.sniff_quic_ports),
      sniff_force_domain: optStrings(config.sniff_force_domain),
      sniff_skip_domain: optStrings(config.sniff_skip_domain),
      sniff_override_destination: optBool(config.sniff_override_destination),
      tun_route_address: optStrings(config.tun_route_address),
      tun_route_exclude_address: optStrings(config.tun_route_exclude_address),
    },
    notice: optStr(source.notice),
    custom_nodes: normalizeCustomNodesState(source.custom_nodes),
    custom_nodes_warnings: list(source.custom_nodes_warnings)
      .map(normalizeCustomNodeWarning)
      .filter((item): item is CustomNodeWarning => item !== null),
    custom_profile_active:
      typeof source.custom_profile_active === 'boolean'
        ? source.custom_profile_active
        : optStr(source.active_id) === CUSTOM_PROFILE_ID,
    landing_presets: Array.isArray(source.landing_presets)
      ? source.landing_presets
          .map(normalizeLandingPresetInfo)
          .filter((item): item is LandingPresetInfo => item !== null)
      : defaultLandingPresets(),
    override_library: list(source.override_library)
      .map(normalizeOverrideItemView)
      .filter((item): item is OverrideItemView => item !== null),
    visual_rules: normalizeVisualRulesState(source.visual_rules),
    visual_rule_warnings: list(source.visual_rule_warnings)
      .map(normalizeVisualRuleWarning)
      .filter((item): item is VisualRuleWarning => item !== null),
    visual_providers: normalizeVisualProvidersState(source.visual_providers),
    visual_provider_warnings: list(source.visual_provider_warnings)
      .map(normalizeVisualProviderWarning)
      .filter((item): item is VisualProviderWarning => item !== null),
    // A server that does not say keeps both tabs.
    has_proxy_sets: source.has_proxy_sets !== false,
    has_rule_sets: source.has_rule_sets !== false,
    tailscale_routing_state: normalizeTailscaleRoutingState(source.tailscale_routing_state),
    // Omitted while false, like the backend payload (R5).
    ...(source.kill_switch_blocking === true && { kill_switch_blocking: true }),
    ...(source.linux_system_proxy ? { linux_system_proxy: normalizeLinuxSystemProxyStatus(source.linux_system_proxy) } : {}),
    ...(source.lan_guard_narrowed === true && { lan_guard_narrowed: true }),
    ...(Array.isArray(source.custom_inbound_summaries) && source.custom_inbound_summaries.length
      ? {
          custom_inbound_summaries: list(source.custom_inbound_summaries)
            .map(normalizeCustomInboundTraySummary)
            .filter((item): item is CustomInboundTraySummary => item !== null),
        }
      : {}),
    ...(Array.isArray(source.app_rule_degradations) && source.app_rule_degradations.length
      ? {
          app_rule_degradations: list(source.app_rule_degradations)
            .map(normalizeAppRuleDegradation)
            .filter((item): item is AppRuleDegradation => item !== null),
        }
      : {}),
  }
}

export function normalizeKernel(raw: unknown): KernelStatus {
  const value = obj(raw)
  return {
    channel: value.channel === 'preview' ? 'preview' : 'stable',
    failure: optStr(value.failure),
    ready: Boolean(value.ready),
    version: optStr(value.version),
  }
}

export function normalizeEngine(value: unknown): KernelEngine | null {
  return value === 'rust' ? 'rust' : value === 'mihomo' ? 'mihomo' : null
}

export function normalizeEngines(raw: unknown): EnginesState {
  const value = obj(raw)
  const info = (item: unknown, id: KernelEngine, label: string): EngineInfo => {
    const engine = obj(item)
    return {
      id,
      label: str(engine.label, label),
      available: Boolean(engine.available),
      version: optStr(engine.version),
      running: Boolean(engine.running),
      instance: optStr(engine.instance),
    }
  }
  return {
    selected: normalizeEngine(value.selected) ?? 'mihomo',
    running: normalizeEngine(value.running),
    failure: optStr(value.failure),
    mihomo: info(value.mihomo, 'mihomo', 'Mihomo'),
    rust: info(value.rust, 'rust', 'Rust'),
  }
}

/** Entries of a comma / whitespace / newline separated list, empty ones dropped. */
export function splitList(text: string): string[] {
  return text.split(/[\s,，;；]+/).map((item) => item.trim()).filter(Boolean)
}

function ipv4(text: string): boolean {
  const parts = text.split('.')
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function ipv6(text: string): boolean {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) return false
  const tail = text.includes('.') ? text.slice(text.lastIndexOf(':') + 1) : ''
  if (tail && !ipv4(tail)) return false
  const head = tail ? text.slice(0, text.lastIndexOf(':') + 1) + '0:0' : text
  const halves = head.split('::')
  if (halves.length > 2) return false
  const groups = halves.flatMap((half) => (half ? half.split(':') : []))
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return false
  return halves.length === 2 ? groups.length < 8 : groups.length === 8
}

/** An IP address or `ip/prefix` network, as the backend accepts it. */
export function isCidrEntry(entry: string): boolean {
  const [addr, prefix, ...rest] = entry.trim().split('/')
  if (rest.length || !addr) return false
  const v4 = ipv4(addr)
  if (!v4 && !ipv6(addr)) return false
  if (prefix === undefined) return true
  if (!/^\d{1,3}$/.test(prefix)) return false
  return Number(prefix) <= (v4 ? 32 : 128)
}

/** A sniff port entry: `443` or `8000-9000`, each end within 1–65535. */
export function isPortEntry(entry: string): boolean {
  const text = entry.replace(/\s+/g, '')
  const port = (part: string) => /^\d{1,5}$/.test(part) && Number(part) >= 1 && Number(part) <= 65535
  const range = /^(\d+)-(\d+)$/.exec(text)
  if (range) return port(range[1]!) && port(range[2]!) && Number(range[1]) <= Number(range[2])
  return port(text)
}

// ============================================================================
// R3–R12 Antlane-inspired Kernel & Developer Experience Extensions
// ============================================================================

// --- R3: Per-Application Fine-Grained Routing & Split-Lanes ---

export type DefaultAppPolicy = 'direct' | 'proxy' | 'block'
export type AppRuleAction = 'proxy' | 'direct' | 'block'
export type AppRuleTargetType = 'default' | 'group' | 'node' | 'static_node' | 'custom_node'
export type RuntimeFilterLogic = 'and' | 'or'
export type SplitLanePreset =
  | 'dev_package_managers'
  | 'github_releases'
  | 'ai_model_repos'
  | 'ide_extensions'
export type SplitLaneAction = 'direct' | 'default_rules' | 'target' | 'block'

export interface SplitLanePresetInfo {
  id: SplitLanePreset | string
  name_zh: string
  name_en: string
  description_zh: string
  description_en: string
  domains: string[]
}

export interface SplitLaneRule {
  id: string
  name: string
  enabled: boolean
  priority: number
  child_processes: string[]
  domains: string[]
  presets: SplitLanePreset[]
  action: SplitLaneAction
  target?: string | null
  allow_quic?: boolean | null
}

export interface LanBypassWhitelistEntry {
  cidr: string
  ports?: number[]
  note?: string
}

export interface StaticAppProxy {
  id: string
  name: string
  source_profile?: string
  raw_yaml: string
}

export interface AppRule {
  id: string
  name: string
  enabled: boolean
  action: AppRuleAction
  target_type: AppRuleTargetType
  target?: string | null
  fail_closed: boolean
  kill_switch: boolean
  process_names: string[]
  process_paths: string[]
  dir_prefixes: string[]
  msix_package_families: string[]
  cmdline_patterns: string[]
  cwd_prefixes: string[]
  filter_logic: RuntimeFilterLogic
  inherit_children: boolean
  allow_quic?: boolean | null
  bypass_tailscale: boolean
  bypass_lan_whitelist: boolean
  split_lanes: SplitLaneRule[]
  note?: string
}

export interface AppRoutingConfig {
  enabled: boolean
  default_policy: DefaultAppPolicy
  default_target?: string | null
  drop_quic_by_default: boolean
  lan_bypass_whitelist: LanBypassWhitelistEntry[]
  rules: AppRule[]
  static_proxies?: StaticAppProxy[]
  migrated_from_legacy?: boolean
}

export interface AppRuleDegradation {
  rule_id?: string | null
  feature: string
  message: string
}

export interface AppRoutingView {
  config: AppRoutingConfig
  presets: SplitLanePresetInfo[]
  degradations: AppRuleDegradation[]
  engine: KernelEngine | string
}

export function defaultAppRule(partial: Partial<AppRule> = {}): AppRule {
  return {
    id: partial.id ?? `app-rule-${Date.now().toString(36)}`,
    name: partial.name ?? '',
    enabled: partial.enabled ?? true,
    action: partial.action ?? 'proxy',
    target_type: partial.target_type ?? 'default',
    target: partial.target ?? null,
    fail_closed: partial.fail_closed ?? false,
    kill_switch: partial.kill_switch ?? false,
    process_names: partial.process_names ? [...partial.process_names] : [],
    process_paths: partial.process_paths ? [...partial.process_paths] : [],
    dir_prefixes: partial.dir_prefixes ? [...partial.dir_prefixes] : [],
    msix_package_families: partial.msix_package_families ? [...partial.msix_package_families] : [],
    cmdline_patterns: partial.cmdline_patterns ? [...partial.cmdline_patterns] : [],
    cwd_prefixes: partial.cwd_prefixes ? [...partial.cwd_prefixes] : [],
    filter_logic: partial.filter_logic ?? 'and',
    inherit_children: partial.inherit_children ?? true,
    allow_quic: partial.allow_quic ?? null,
    bypass_tailscale: partial.bypass_tailscale ?? false,
    bypass_lan_whitelist: partial.bypass_lan_whitelist ?? false,
    split_lanes: partial.split_lanes ? partial.split_lanes.map((lane) => ({ ...lane })) : [],
    note: partial.note ?? '',
  }
}

export function defaultSplitLaneRule(partial: Partial<SplitLaneRule> = {}): SplitLaneRule {
  return {
    id: partial.id ?? `lane-${Date.now().toString(36)}`,
    name: partial.name ?? '',
    enabled: partial.enabled ?? true,
    priority: partial.priority ?? 0,
    child_processes: partial.child_processes ? [...partial.child_processes] : [],
    domains: partial.domains ? [...partial.domains] : [],
    presets: partial.presets ? [...partial.presets] : [],
    action: partial.action ?? 'direct',
    target: partial.target ?? null,
    allow_quic: partial.allow_quic ?? null,
  }
}

export function defaultAppRoutingConfig(): AppRoutingConfig {
  return {
    enabled: false,
    default_policy: 'direct',
    default_target: null,
    drop_quic_by_default: true,
    lan_bypass_whitelist: [],
    rules: [],
    static_proxies: [],
    migrated_from_legacy: false,
  }
}

export const DEFAULT_SPLIT_LANE_PRESETS: SplitLanePresetInfo[] = [
  {
    id: 'dev_package_managers',
    name_zh: '开发包管理器',
    name_en: 'Dev Package Managers',
    description_zh: 'npm / PyPI / Cargo / Go / Maven / NuGet / Homebrew 等包仓库下载',
    description_en: 'npm, PyPI, Cargo, Go, Maven, NuGet, and Homebrew package registries',
    domains: [
      'registry.npmjs.org',
      '+.npmjs.org',
      'registry.yarnpkg.com',
      'pypi.org',
      'files.pythonhosted.org',
      'crates.io',
      'static.crates.io',
      'index.crates.io',
      'proxy.golang.org',
      'sum.golang.org',
      'rubygems.org',
      'repo1.maven.org',
      'repo.maven.apache.org',
      'services.gradle.org',
      'api.nuget.org',
      'globalcdn.nuget.org',
      'packagist.org',
      'repo.packagist.org',
      'pub.dev',
      'storage.googleapis.com',
      'formulae.brew.sh',
      'conda.anaconda.org',
    ],
  },
  {
    id: 'github_releases',
    name_zh: 'GitHub 发布与大文件',
    name_en: 'GitHub Releases & LFS',
    description_zh: 'GitHub Release 附件、源码归档、LFS 与 GHCR 容器镜像',
    description_en: 'GitHub release assets, archives, LFS, and GHCR images',
    domains: [
      'objects.githubusercontent.com',
      'release-assets.githubusercontent.com',
      'github-releases.githubusercontent.com',
      'codeload.github.com',
      'uploads.github.com',
      'raw.githubusercontent.com',
      'media.githubusercontent.com',
      'lfs.github.com',
      'pkg.github.com',
      'ghcr.io',
    ],
  },
  {
    id: 'ai_model_repos',
    name_zh: 'AI 模型仓库',
    name_en: 'AI Model Repositories',
    description_zh: 'Hugging Face / Ollama / Civitai / ModelScope 大模型权重下载',
    description_en: 'Hugging Face, Ollama, Civitai, and ModelScope model weights',
    domains: [
      'huggingface.co',
      '+.huggingface.co',
      'hf.co',
      '+.hf.co',
      'cdn-lfs.huggingface.co',
      'cdn-lfs-us-1.huggingface.co',
      'ollama.com',
      'registry.ollama.ai',
      'civitai.com',
      '+.civitai.com',
      'modelscope.cn',
      '+.modelscope.cn',
    ],
  },
  {
    id: 'ide_extensions',
    name_zh: 'IDE 插件市场与更新',
    name_en: 'IDE Extensions & Updates',
    description_zh: 'VS Code / Cursor / OpenVSX / JetBrains 插件市场与客户端更新',
    description_en: 'VS Code, Cursor, OpenVSX, and JetBrains marketplaces and updates',
    domains: [
      'marketplace.visualstudio.com',
      '+.vsassets.io',
      'update.code.visualstudio.com',
      'vscode.download.prss.microsoft.com',
      'az764295.vo.msecnd.net',
      'open-vsx.org',
      '+.open-vsx.org',
      'plugins.jetbrains.com',
      'download.jetbrains.com',
      'download-cdn.jetbrains.com',
      'downloads.cursor.sh',
      '+.cursor.sh',
    ],
  },
]

const SPLIT_LANE_PRESET_SET = new Set<SplitLanePreset>([
  'dev_package_managers',
  'github_releases',
  'ai_model_repos',
  'ide_extensions',
])

export function normalizeAppRuleDegradation(raw: unknown): AppRuleDegradation | null {
  const value = obj(raw)
  const feature = str(value.feature).trim()
  const message = str(value.message).trim()
  if (!feature && !message) return null
  return {
    rule_id: optStr(value.rule_id),
    feature,
    message,
  }
}

export function normalizeSplitLanePresetInfo(raw: unknown): SplitLanePresetInfo | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  if (!id) return null
  return {
    id,
    name_zh: str(value.name_zh),
    name_en: str(value.name_en),
    description_zh: str(value.description_zh),
    description_en: str(value.description_en),
    domains: strings(value.domains),
  }
}

export function normalizeSplitLaneRule(raw: unknown, index = 0): SplitLaneRule {
  const value = obj(raw)
  const actionRaw = str(value.action)
  const action: SplitLaneAction =
    actionRaw === 'default_rules' || actionRaw === 'target' || actionRaw === 'block'
      ? actionRaw
      : 'direct'
  const presets = strings(value.presets).filter((p): p is SplitLanePreset =>
    SPLIT_LANE_PRESET_SET.has(p as SplitLanePreset),
  )
  return {
    id: str(value.id).trim() || `lane-${index + 1}`,
    name: str(value.name).trim(),
    enabled: value.enabled !== false,
    priority: num(value.priority) ?? index,
    child_processes: strings(value.child_processes),
    domains: strings(value.domains),
    presets,
    action,
    target: optStr(value.target),
    allow_quic: optBool(value.allow_quic),
  }
}

export function normalizeAppRule(raw: unknown, index = 0): AppRule {
  const value = obj(raw)
  const actionRaw = str(value.action)
  const action: AppRuleAction =
    actionRaw === 'direct' || actionRaw === 'block' ? actionRaw : 'proxy'
  const targetTypeRaw = str(value.target_type)
  const target_type: AppRuleTargetType =
    targetTypeRaw === 'group' ||
    targetTypeRaw === 'node' ||
    targetTypeRaw === 'static_node' ||
    targetTypeRaw === 'custom_node'
      ? targetTypeRaw
      : 'default'
  return {
    id: str(value.id).trim() || `app-rule-${index + 1}`,
    name: str(value.name).trim(),
    enabled: value.enabled !== false,
    action,
    target_type,
    target: optStr(value.target),
    fail_closed: value.fail_closed === true,
    kill_switch: value.kill_switch === true,
    process_names: strings(value.process_names),
    process_paths: strings(value.process_paths),
    dir_prefixes: strings(value.dir_prefixes),
    msix_package_families: strings(value.msix_package_families),
    cmdline_patterns: strings(value.cmdline_patterns),
    cwd_prefixes: strings(value.cwd_prefixes),
    filter_logic: value.filter_logic === 'or' ? 'or' : 'and',
    inherit_children: value.inherit_children !== false,
    allow_quic: optBool(value.allow_quic),
    bypass_tailscale: value.bypass_tailscale === true,
    bypass_lan_whitelist: value.bypass_lan_whitelist === true,
    split_lanes: list(value.split_lanes).map((lane, i) => normalizeSplitLaneRule(lane, i)),
    note: str(value.note),
  }
}

export function normalizeAppRoutingConfig(raw: unknown): AppRoutingConfig {
  const base = defaultAppRoutingConfig()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base
  const value = obj(raw)
  const policyRaw = str(value.default_policy)
  const default_policy: DefaultAppPolicy =
    policyRaw === 'proxy' || policyRaw === 'block' ? policyRaw : 'direct'
  return {
    enabled: value.enabled === true,
    default_policy,
    default_target: optStr(value.default_target),
    drop_quic_by_default: value.drop_quic_by_default !== false,
    lan_bypass_whitelist: list(value.lan_bypass_whitelist)
      .map((item): LanBypassWhitelistEntry | null => {
        const entry = obj(item)
        const cidr = str(entry.cidr).trim()
        if (!cidr) return null
        const ports = list(entry.ports)
          .map((p) => num(p))
          .filter((p): p is number => p !== null && p > 0 && p <= 65535)
          .map((p) => Math.trunc(p))
        return {
          cidr,
          ...(ports.length ? { ports } : {}),
          ...(str(entry.note).trim() ? { note: str(entry.note).trim() } : {}),
        }
      })
      .filter((item): item is LanBypassWhitelistEntry => item !== null),
    rules: list(value.rules).map((rule, i) => normalizeAppRule(rule, i)),
    static_proxies: list(value.static_proxies)
      .map((item): StaticAppProxy | null => {
        const sp = obj(item)
        const name = str(sp.name).trim()
        const rawYaml = str(sp.raw_yaml).trim()
        if (!name || !rawYaml) return null
        return {
          id: str(sp.id).trim() || name,
          name,
          source_profile: str(sp.source_profile),
          raw_yaml: rawYaml,
        }
      })
      .filter((item): item is StaticAppProxy => item !== null),
    migrated_from_legacy: value.migrated_from_legacy === true,
  }
}

export function normalizeAppRoutingView(raw: unknown): AppRoutingView {
  const value = obj(raw)
  const presets = list(value.presets)
    .map(normalizeSplitLanePresetInfo)
    .filter((item): item is SplitLanePresetInfo => item !== null)
  return {
    config: normalizeAppRoutingConfig(value.config),
    presets: presets.length ? presets : DEFAULT_SPLIT_LANE_PRESETS,
    degradations: list(value.degradations)
      .map(normalizeAppRuleDegradation)
      .filter((item): item is AppRuleDegradation => item !== null),
    engine: normalizeEngine(value.engine) ?? 'mihomo',
  }
}

export function normalizeResolvedAppTarget(raw: unknown): ResolvedAppTarget {
  const value = obj(raw)
  const kindRaw = str(value.kind)
  const kind: ResolvedAppTargetKind =
    kindRaw === 'shortcut' ||
    kindRaw === 'msix_package' ||
    kindRaw === 'app_exec_link' ||
    kindRaw === 'directory'
      ? kindRaw
      : 'executable'
  return {
    kind,
    display_name: str(value.display_name),
    process_name: optStr(value.process_name),
    path: optStr(value.path),
    package_family: optStr(value.package_family),
    icon: optStr(value.icon),
    protected: value.protected === true,
  }
}

// --- R4 & R5: Custom Local Inbounds, WSL 2 Proxy & Windows Firewall ---

export type CustomInboundProtocol = 'mixed' | 'socks5' | 'http'
export type CustomInboundTargetType = 'default' | 'group' | 'node' | 'direct'

export interface CustomInbound {
  id: string
  name: string
  enabled: boolean
  protocol: CustomInboundProtocol
  port: number
  allow_lan: boolean
  listen?: string
  username?: string | null
  password?: string | null
  udp: boolean
  bypass_lan: boolean
  target_type: CustomInboundTargetType
  target?: string | null
  fail_closed: boolean
}

export interface CustomInboundTraySummary {
  id: string
  name: string
  protocol: string
  effective_listen: string
  port: number
  enabled: boolean
  allow_lan: boolean
  lan_narrowed: boolean
  is_wsl: boolean
  has_auth: boolean
  target_label: string
  proxy_url: string
}

export interface WslInboundConfig {
  enabled: boolean
  port: number
  target_type: 'default' | 'group' | 'node' | 'direct' | string
  target?: string | null
  bypass_lan: boolean
  udp: boolean
  fail_closed: boolean
}

export type WslNetworkMode = 'nat' | 'mirrored' | 'unknown'

export interface WslAdapterInfo {
  name: string
  ipv4: string
  prefix_len: number
  subnet_cidr: string
}

export interface WslDetection {
  supported: boolean
  wsl_installed: boolean
  network_mode: WslNetworkMode
  wslconfig_path?: string | null
  adapter?: WslAdapterInfo | null
  listen_addresses: string[]
  firewall_subnets: string[]
  proxy_host: string
  detail?: string | null
}

export interface WslStatus {
  config: WslInboundConfig
  detection: WslDetection
  inbound_name: string
  shell_export_command: string
  active: boolean
  firewall_synced: boolean
}

export interface FirewallDriftReport {
  supported: boolean
  in_sync: boolean
  desired_count: number
  observed_count: number
  missing: string[]
  stale: string[]
  mismatched: string[]
}

export interface FirewallSyncResult {
  supported: boolean
  added: string[]
  updated: string[]
  removed: string[]
  backend: string
}

export function defaultWslInboundConfig(): WslInboundConfig {
  return {
    enabled: false,
    port: 7898,
    target_type: 'default',
    target: null,
    bypass_lan: true,
    udp: true,
    fail_closed: true,
  }
}

export function normalizeCustomInbound(raw: unknown): CustomInbound | null {
  const value = obj(raw)
  const port = num(value.port)
  if (port == null || port < 1 || port > 65535) return null
  const protoRaw = str(value.protocol).toLowerCase()
  const protocol: CustomInboundProtocol =
    protoRaw === 'socks5' || protoRaw === 'http' ? protoRaw : 'mixed'
  const ttRaw = str(value.target_type).toLowerCase()
  const target_type: CustomInboundTargetType =
    ttRaw === 'group' || ttRaw === 'node' || ttRaw === 'direct' ? ttRaw : 'default'
  return {
    id: str(value.id).trim() || `inbound-${Math.trunc(port)}`,
    name: str(value.name).trim() || `${protocol.toUpperCase()}-${Math.trunc(port)}`,
    enabled: value.enabled !== false,
    protocol,
    port: Math.trunc(port),
    allow_lan: value.allow_lan === true,
    listen: str(value.listen).trim(),
    username: optStr(value.username),
    password: optStr(value.password),
    udp: value.udp !== false,
    bypass_lan: value.bypass_lan !== false,
    target_type,
    target: optStr(value.target),
    fail_closed: value.fail_closed !== false,
  }
}

export function normalizeCustomInboundTraySummary(raw: unknown): CustomInboundTraySummary | null {
  const value = obj(raw)
  const id = str(value.id).trim()
  const port = num(value.port)
  if (!id || port == null) return null
  return {
    id,
    name: str(value.name).trim() || id,
    protocol: str(value.protocol, 'Mixed'),
    effective_listen: str(value.effective_listen, '127.0.0.1'),
    port: Math.trunc(port),
    enabled: value.enabled !== false,
    allow_lan: value.allow_lan === true,
    lan_narrowed: value.lan_narrowed === true,
    is_wsl: value.is_wsl === true,
    has_auth: value.has_auth === true,
    target_label: str(value.target_label),
    proxy_url: str(value.proxy_url),
  }
}

export function normalizeWslInboundConfig(raw: unknown): WslInboundConfig {
  const base = defaultWslInboundConfig()
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return base
  const value = obj(raw)
  const port = num(value.port)
  const ttRaw = str(value.target_type, 'default').toLowerCase()
  return {
    enabled: value.enabled === true,
    port: port && port >= 1 && port <= 65535 ? Math.trunc(port) : base.port,
    target_type: ttRaw === 'group' || ttRaw === 'node' || ttRaw === 'direct' ? ttRaw : 'default',
    target: optStr(value.target),
    bypass_lan: value.bypass_lan !== false,
    udp: value.udp !== false,
    fail_closed: value.fail_closed !== false,
  }
}

export function normalizeWslStatus(raw: unknown): WslStatus {
  const value = obj(raw)
  const det = obj(value.detection)
  const modeRaw = str(det.network_mode, 'unknown').toLowerCase()
  const adapterRaw = det.adapter && typeof det.adapter === 'object' ? obj(det.adapter) : null
  return {
    config: normalizeWslInboundConfig(value.config),
    detection: {
      supported: det.supported === true,
      wsl_installed: det.wsl_installed === true,
      network_mode: modeRaw === 'nat' || modeRaw === 'mirrored' ? modeRaw : 'unknown',
      wslconfig_path: optStr(det.wslconfig_path),
      adapter: adapterRaw
        ? {
            name: str(adapterRaw.name),
            ipv4: str(adapterRaw.ipv4),
            prefix_len: num(adapterRaw.prefix_len) ?? 20,
            subnet_cidr: str(adapterRaw.subnet_cidr),
          }
        : null,
      listen_addresses: strings(det.listen_addresses),
      firewall_subnets: strings(det.firewall_subnets),
      proxy_host: str(det.proxy_host, '127.0.0.1'),
      detail: optStr(det.detail),
    },
    inbound_name: str(value.inbound_name, 'WSL 代理'),
    shell_export_command: str(value.shell_export_command),
    active: value.active === true,
    firewall_synced: value.firewall_synced !== false,
  }
}

export function normalizeFirewallDriftReport(raw: unknown): FirewallDriftReport {
  const value = obj(raw)
  return {
    supported: value.supported === true,
    in_sync: value.in_sync !== false,
    desired_count: num(value.desired_count) ?? 0,
    observed_count: num(value.observed_count) ?? 0,
    missing: strings(value.missing),
    stale: strings(value.stale),
    mismatched: strings(value.mismatched),
  }
}

export function normalizeFirewallSyncResult(raw: unknown): FirewallSyncResult {
  const value = obj(raw)
  return {
    supported: value.supported === true,
    added: strings(value.added),
    updated: strings(value.updated),
    removed: strings(value.removed),
    backend: str(value.backend, 'unsupported'),
  }
}

// --- R7: LAN Exposure Guard ---

export type LanGuardPolicy = 'public_only' | 'trusted_only'
export type LanGuardTrustState = 'unconfirmed' | 'trusted' | 'untrusted_public' | 'untrusted_other'
export type LanGuardReason =
  | 'disabled'
  | 'startup_unconfirmed'
  | 'public_network'
  | 'untrusted_network'
  | 'trusted_network'

export interface LanGuardSettings {
  enabled: boolean
  policy: LanGuardPolicy
  trusted_ssids: string[]
  trusted_gateways: string[]
  trusted_cidrs: string[]
  trusted_interfaces: string[]
  trusted_dns_suffixes: string[]
  allow_private_and_domain: boolean
}

export interface LanGuardStatus {
  enabled: boolean
  policy: LanGuardPolicy
  narrowed: boolean
  trust_state: LanGuardTrustState
  reason: LanGuardReason
  detail: string
}

export interface LanGuardView {
  settings: LanGuardSettings
  status: LanGuardStatus
}

export function defaultLanGuardSettings(): LanGuardSettings {
  return {
    enabled: false,
    policy: 'public_only',
    trusted_ssids: [],
    trusted_gateways: [],
    trusted_cidrs: [],
    trusted_interfaces: [],
    trusted_dns_suffixes: [],
    allow_private_and_domain: false,
  }
}

export function defaultLanGuardView(): LanGuardView {
  return {
    settings: defaultLanGuardSettings(),
    status: {
      enabled: false,
      policy: 'public_only',
      narrowed: false,
      trust_state: 'unconfirmed',
      reason: 'disabled',
      detail: '',
    },
  }
}

export function normalizeLanGuardView(raw: unknown): LanGuardView {
  const value = obj(raw)
  const s = obj(value.settings)
  const st = obj(value.status)
  const policy: LanGuardPolicy = s.policy === 'trusted_only' ? 'trusted_only' : 'public_only'
  const stPolicy: LanGuardPolicy = st.policy === 'trusted_only' ? 'trusted_only' : policy
  const trustRaw = str(st.trust_state, 'unconfirmed') as LanGuardTrustState
  const reasonRaw = str(st.reason, 'disabled') as LanGuardReason
  return {
    settings: {
      enabled: s.enabled === true,
      policy,
      trusted_ssids: strings(s.trusted_ssids),
      trusted_gateways: strings(s.trusted_gateways),
      trusted_cidrs: strings(s.trusted_cidrs),
      trusted_interfaces: strings(s.trusted_interfaces),
      trusted_dns_suffixes: strings(s.trusted_dns_suffixes),
      allow_private_and_domain: s.allow_private_and_domain === true,
    },
    status: {
      enabled: st.enabled === true,
      policy: stPolicy,
      narrowed: st.narrowed === true,
      trust_state: trustRaw,
      reason: reasonRaw,
      detail: str(st.detail),
    },
  }
}

// --- R8: Windows Persistent WFP Kill Switch & Unlock All ---

export interface SkippedPersistentRule {
  rule_id: string
  reason: string
}

export interface PersistentKillSwitchStatus {
  supported: boolean
  active: boolean
  persistent_filter_count: number
  dynamic_permit_active: boolean
  skipped_rules: SkippedPersistentRule[]
}

export interface UnlockAllReport {
  wfp_filters_removed: number
  dynamic_session_disarmed: boolean
  global_kill_switch_disabled: boolean
  disabled_app_kill_switches: number
  disabled_block_rules: number
  default_policy_reset_to_direct: boolean
  wifi_scene_disabled: boolean
  lan_guard_preserved: boolean
  changed_files: string[]
  summary: string
  recovery_hint: string
}

export function normalizePersistentKillSwitchStatus(raw: unknown): PersistentKillSwitchStatus {
  const value = obj(raw)
  return {
    supported: value.supported === true,
    active: value.active === true,
    persistent_filter_count: num(value.persistent_filter_count) ?? 0,
    dynamic_permit_active: value.dynamic_permit_active === true,
    skipped_rules: list(value.skipped_rules)
      .map((item) => {
        const entry = obj(item)
        const rule_id = str(entry.rule_id).trim()
        if (!rule_id) return null
        return { rule_id, reason: str(entry.reason) }
      })
      .filter((item): item is SkippedPersistentRule => item !== null),
  }
}

export function normalizeUnlockAllReport(raw: unknown): UnlockAllReport {
  const value = obj(raw)
  return {
    wfp_filters_removed: num(value.wfp_filters_removed) ?? 0,
    dynamic_session_disarmed: value.dynamic_session_disarmed === true,
    global_kill_switch_disabled: value.global_kill_switch_disabled === true,
    disabled_app_kill_switches: num(value.disabled_app_kill_switches) ?? 0,
    disabled_block_rules: num(value.disabled_block_rules) ?? 0,
    default_policy_reset_to_direct: value.default_policy_reset_to_direct === true,
    wifi_scene_disabled: value.wifi_scene_disabled === true,
    lan_guard_preserved: value.lan_guard_preserved !== false,
    changed_files: strings(value.changed_files),
    summary: str(value.summary),
    recovery_hint: str(value.recovery_hint),
  }
}

// --- R9: AI & Exit Risk Guard ---

export type AiServiceId = 'chatgpt' | 'claude' | 'gemini'
export type IpRiskLevel = 'low' | 'medium' | 'high'
export type DriftLockMode = 'off' | 'country' | 'exact_ip'
export type ExitGuardAction = 'alert_only' | 'circuit_break' | 'auto_failover'

export type ExitGuardScope =
  | { kind: 'group'; group: string }
  | { kind: 'app_rule'; rule_id: string; group?: string | null; inbound_name?: string | null }
  | { kind: 'inbound'; inbound_name: string; group?: string | null }

export interface ExitBaseline {
  ip: string
  countryCode?: string | null
  node?: string | null
  adoptedAtMs: number
}

export interface ExitGuardRule {
  id: string
  name: string
  enabled: boolean
  scope: ExitGuardScope
  allowedCountries: string[]
  requiredAiServices: AiServiceId[]
  maxRisk?: IpRiskLevel | null
  rejectDatacenter: boolean
  driftLock: DriftLockMode
  baseline?: ExitBaseline | null
  preCheckGate: boolean
  action: ExitGuardAction
  fallbackGroup?: string | null
  fallbackNodes: string[]
  circuitBreakOnFailoverExhausted: boolean
  intervalSecs?: number | null
  checkOnNodeChange: boolean
}

export interface ExitGuardConfig {
  enabled: boolean
  desktopNotifications: boolean
  defaultIntervalSecs: number
  cacheTtlSecs: number
  backoffBaseSecs: number
  backoffMaxSecs: number
  rules: ExitGuardRule[]
}

export interface ProbeVerdictView {
  status: string
  region?: string | null
  reason?: string | null
}

export interface ExitObservation {
  node?: string | null
  ip?: string | null
  region?: string | null
  isp?: string | null
  countryCode?: string | null
  ipType?: string | null
  risk?: IpRiskLevel | null
  exitIpError?: string | null
  aiVerdicts?: Partial<Record<AiServiceId, ProbeVerdictView>>
  observedAtMs: number
  fromCache: boolean
}

export type ExitViolation =
  | { kind: 'probe_failed'; detail: string }
  | { kind: 'country_not_allowed'; actual?: string | null; allowed: string[] }
  | { kind: 'ai_service_unavailable'; service: AiServiceId; status: string; reason?: string | null }
  | { kind: 'risk_exceeded'; actual: IpRiskLevel; max_allowed: IpRiskLevel }
  | { kind: 'datacenter_rejected'; ip_type: string }
  | { kind: 'drift_country_changed'; expected: string; actual?: string | null }
  | { kind: 'drift_ip_changed'; expected: string; actual?: string | null }

export type RuleGuardPhase =
  | 'disabled'
  | 'idle'
  | 'pre_check_blocking'
  | 'healthy'
  | 'alerting'
  | 'circuit_broken'
  | 'failover_switched'
  | 'paused'

export interface RuleRuntimeState {
  ruleId: string
  phase: RuleGuardPhase
  circuitBroken: boolean
  circuitBreakDegraded: boolean
  activeNode?: string | null
  switchedFrom?: string | null
  switchedTo?: string | null
  lastObservation?: ExitObservation | null
  lastViolations: ExitViolation[]
  lastCheckedAtMs?: number | null
  nextDueAtMs: number
  consecutiveFailures: number
  backoffUntilMs?: number | null
  pausedUntilMs?: number | null
  lastError?: string | null
}

export type ExitGuardEventKind =
  | 'pre_check_blocked'
  | 'violation_detected'
  | 'circuit_broken'
  | 'failover_switched'
  | 'recovered'
  | 'baseline_adopted'
  | 'paused'
  | 'resumed'
  | 'test_notification'

export interface ExitGuardNotification {
  kind: ExitGuardEventKind
  ruleId?: string | null
  title: string
  body: string
  timestampMs: number
}

export interface ExitGuardEvent {
  kind: ExitGuardEventKind
  ruleId: string
  ruleName: string
  timestampMs: number
  node?: string | null
  switchedFrom?: string | null
  switchedTo?: string | null
  violations: ExitViolation[]
  circuitBroken: boolean
  circuitBreakDegraded: boolean
  summary: string
  notification?: ExitGuardNotification | null
}

export interface ExitGuardBannerAlert {
  ruleId: string
  ruleName: string
  phase: RuleGuardPhase
  severity: 'warning' | 'error' | 'info' | string
  summary: string
  violations: ExitViolation[]
  currentNode?: string | null
  switchedTo?: string | null
  currentIp?: string | null
  currentCountry?: string | null
  canAdoptBaseline: boolean
  circuitBroken: boolean
  circuitBreakDegraded: boolean
  pausedUntilMs?: number | null
  timestampMs: number
}

export interface ExitGuardStatusSnapshot {
  enabled: boolean
  desktopNotifications: boolean
  globalPausedUntilMs?: number | null
  rules: RuleRuntimeState[]
  bannerAlerts: ExitGuardBannerAlert[]
  recentEvents: ExitGuardEvent[]
}

export interface ExitGuardView {
  config: ExitGuardConfig
  status: ExitGuardStatusSnapshot
}

export function defaultExitGuardConfig(): ExitGuardConfig {
  return {
    enabled: false,
    desktopNotifications: true,
    defaultIntervalSecs: 300,
    cacheTtlSecs: 60,
    backoffBaseSecs: 30,
    backoffMaxSecs: 900,
    rules: [],
  }
}

export function defaultExitGuardView(): ExitGuardView {
  return {
    config: defaultExitGuardConfig(),
    status: {
      enabled: false,
      desktopNotifications: true,
      globalPausedUntilMs: null,
      rules: [],
      bannerAlerts: [],
      recentEvents: [],
    },
  }
}

export function defaultExitGuardRule(partial: Partial<ExitGuardRule> = {}): ExitGuardRule {
  return {
    id: partial.id ?? `guard-${Date.now().toString(36)}`,
    name: partial.name ?? '',
    enabled: partial.enabled ?? true,
    scope: partial.scope ?? { kind: 'group', group: '' },
    allowedCountries: partial.allowedCountries ? [...partial.allowedCountries] : [],
    requiredAiServices: partial.requiredAiServices ? [...partial.requiredAiServices] : [],
    maxRisk: partial.maxRisk ?? null,
    rejectDatacenter: partial.rejectDatacenter ?? false,
    driftLock: partial.driftLock ?? 'off',
    baseline: partial.baseline ?? null,
    preCheckGate: partial.preCheckGate ?? false,
    action: partial.action ?? 'alert_only',
    fallbackGroup: partial.fallbackGroup ?? null,
    fallbackNodes: partial.fallbackNodes ? [...partial.fallbackNodes] : [],
    circuitBreakOnFailoverExhausted: partial.circuitBreakOnFailoverExhausted ?? true,
    intervalSecs: partial.intervalSecs ?? null,
    checkOnNodeChange: partial.checkOnNodeChange ?? true,
  }
}

export function normalizeExitGuardView(raw: unknown): ExitGuardView {
  if (!raw || typeof raw !== 'object') return defaultExitGuardView()
  const value = obj(raw)
  const cfg = obj(value.config)
  const st = obj(value.status)
  const rules = list(cfg.rules).map((item, idx): ExitGuardRule => {
    const r = obj(item)
    const rawScope = obj(r.scope)
    let scope: ExitGuardScope
    if (rawScope.kind === 'app_rule') {
      scope = {
        kind: 'app_rule',
        rule_id: str(rawScope.rule_id),
        group: optStr(rawScope.group),
        inbound_name: optStr(rawScope.inbound_name),
      }
    } else if (rawScope.kind === 'inbound') {
      scope = {
        kind: 'inbound',
        inbound_name: str(rawScope.inbound_name),
        group: optStr(rawScope.group),
      }
    } else {
      scope = { kind: 'group', group: str(rawScope.group) }
    }
    const maxRiskRaw = optStr(r.maxRisk)
    const maxRisk: IpRiskLevel | null =
      maxRiskRaw === 'low' || maxRiskRaw === 'medium' || maxRiskRaw === 'high' ? maxRiskRaw : null
    const driftRaw = str(r.driftLock)
    const driftLock: DriftLockMode =
      driftRaw === 'country' || driftRaw === 'exact_ip' ? driftRaw : 'off'
    const actionRaw = str(r.action)
    const action: ExitGuardAction =
      actionRaw === 'circuit_break' || actionRaw === 'auto_failover' ? actionRaw : 'alert_only'
    const blRaw = r.baseline && typeof r.baseline === 'object' ? obj(r.baseline) : null
    return {
      id: str(r.id).trim() || `guard-${idx + 1}`,
      name: str(r.name),
      enabled: r.enabled !== false,
      scope,
      allowedCountries: strings(r.allowedCountries),
      requiredAiServices: strings(r.requiredAiServices).filter(
        (s): s is AiServiceId => s === 'chatgpt' || s === 'claude' || s === 'gemini',
      ),
      maxRisk,
      rejectDatacenter: r.rejectDatacenter === true,
      driftLock,
      baseline: blRaw
        ? {
            ip: str(blRaw.ip),
            countryCode: optStr(blRaw.countryCode),
            node: optStr(blRaw.node),
            adoptedAtMs: num(blRaw.adoptedAtMs) ?? 0,
          }
        : null,
      preCheckGate: r.preCheckGate === true,
      action,
      fallbackGroup: optStr(r.fallbackGroup),
      fallbackNodes: strings(r.fallbackNodes),
      circuitBreakOnFailoverExhausted: r.circuitBreakOnFailoverExhausted !== false,
      intervalSecs: num(r.intervalSecs),
      checkOnNodeChange: r.checkOnNodeChange !== false,
    }
  })

  const runtimeRules = list(st.rules).map((item): RuleRuntimeState => {
    const r = obj(item)
    return {
      ruleId: str(r.ruleId),
      phase: str(r.phase, 'disabled') as RuleGuardPhase,
      circuitBroken: r.circuitBroken === true,
      circuitBreakDegraded: r.circuitBreakDegraded === true,
      activeNode: optStr(r.activeNode),
      switchedFrom: optStr(r.switchedFrom),
      switchedTo: optStr(r.switchedTo),
      lastObservation: (r.lastObservation as ExitObservation | null) ?? null,
      lastViolations: Array.isArray(r.lastViolations) ? (r.lastViolations as ExitViolation[]) : [],
      lastCheckedAtMs: num(r.lastCheckedAtMs),
      nextDueAtMs: num(r.nextDueAtMs) ?? 0,
      consecutiveFailures: num(r.consecutiveFailures) ?? 0,
      backoffUntilMs: num(r.backoffUntilMs),
      pausedUntilMs: num(r.pausedUntilMs),
      lastError: optStr(r.lastError),
    }
  })

  const bannerAlerts = list(st.bannerAlerts).map((item): ExitGuardBannerAlert => {
    const b = obj(item)
    return {
      ruleId: str(b.ruleId),
      ruleName: str(b.ruleName),
      phase: str(b.phase, 'alerting') as RuleGuardPhase,
      severity: str(b.severity, 'warning'),
      summary: str(b.summary),
      violations: Array.isArray(b.violations) ? (b.violations as ExitViolation[]) : [],
      currentNode: optStr(b.currentNode),
      switchedTo: optStr(b.switchedTo),
      currentIp: optStr(b.currentIp),
      currentCountry: optStr(b.currentCountry),
      canAdoptBaseline: b.canAdoptBaseline === true,
      circuitBroken: b.circuitBroken === true,
      circuitBreakDegraded: b.circuitBreakDegraded === true,
      pausedUntilMs: num(b.pausedUntilMs),
      timestampMs: num(b.timestampMs) ?? 0,
    }
  })

  return {
    config: {
      enabled: cfg.enabled === true,
      desktopNotifications: cfg.desktopNotifications !== false,
      defaultIntervalSecs: num(cfg.defaultIntervalSecs) ?? 300,
      cacheTtlSecs: num(cfg.cacheTtlSecs) ?? 60,
      backoffBaseSecs: num(cfg.backoffBaseSecs) ?? 30,
      backoffMaxSecs: num(cfg.backoffMaxSecs) ?? 900,
      rules,
    },
    status: {
      enabled: st.enabled === true,
      desktopNotifications: st.desktopNotifications !== false,
      globalPausedUntilMs: num(st.globalPausedUntilMs),
      rules: runtimeRules,
      bannerAlerts,
      recentEvents: Array.isArray(st.recentEvents) ? (st.recentEvents as ExitGuardEvent[]) : [],
    },
  }
}

// --- R10: Connection Diagnostics & Process Tree ---

export interface DiagnosticFixAction {
  action: string
  labelKey: string
  primary: boolean
  params?: Record<string, string>
}

export interface ConnectionDiagnosticAttribution {
  code: string
  severity: 'info' | 'warning' | 'error' | string
  titleKey: string
  descriptionKey: string
  readOnly: boolean
  fixActions: DiagnosticFixAction[]
}

export interface KernelCircuitBreaker {
  id: string
  group?: string | null
  ruleId?: string | null
  inboundName?: string | null
  reason?: string | null
  createdAtMs: number
}

export interface KernelDiagnosticEventView {
  id: number
  timestampMs: number
  diagnosticCode: string
  network: string
  host: string
  sniffHost?: string | null
  destinationIp?: string | null
  destinationPort: number
  sourceIp?: string | null
  sourcePort: number
  inboundName: string
  processName?: string | null
  processPath?: string | null
  pid?: number | null
  ruleId?: string | null
  splitLaneId?: string | null
  sessionId?: string | null
  rule: string
  target?: string | null
  matchOrigin?: string | null
  lineageChain: ProcessLineageNode[]
  detail: string
  attribution: ConnectionDiagnosticAttribution
}

export interface ConnectionDiagnosticsQuery {
  limit?: number
  code?: string
  process?: string
  inbound?: string
  readOnly?: boolean
}

export interface ConnectionDiagnosticsSnapshotView {
  supported: boolean
  unsupportedReason?: string | null
  events: KernelDiagnosticEventView[]
  total: number
  capacity: number
  circuitBreakers: KernelCircuitBreaker[]
}

export interface ProcessTreeNodeView {
  pid: number
  creation_time: number
  ppid: number | null
  name: string
  image_path: string | null
  redacted_cmdline: string | null
  cwd: string | null
  msix_package_family: string | null
  tombstone: boolean
  origin: string
  rule_id: string | null
  target: string | null
  session_id: string | null
  active_connections: number
  top_domains: [string, number][]
  children: ProcessTreeNodeView[]
}

export interface ProcessTreeSnapshotView {
  supported: boolean
  unsupportedReason?: string | null
  trees: ProcessTreeNodeView[]
  totalTrees: number
  totalNodes: number
  truncated: boolean
}

export function normalizeProcessLineageNode(raw: unknown): ProcessLineageNode | null {
  const value = obj(raw)
  const name = str(value.name).trim()
  const pid = num(value.pid)
  if (!name && pid == null) return null
  return {
    pid: pid != null ? Math.trunc(pid) : 0,
    creation_time: num(value.creation_time) ?? 0,
    ppid: num(value.ppid) != null ? Math.trunc(num(value.ppid)!) : null,
    name: name || `PID ${pid ?? 0}`,
    image_path: optStr(value.image_path),
    redacted_cmdline: optStr(value.redacted_cmdline),
    cwd: optStr(value.cwd),
    msix_package_family: optStr(value.msix_package_family),
    tombstone: value.tombstone === true,
  }
}

function normalizeDiagnosticFixAction(raw: unknown): DiagnosticFixAction | null {
  const value = obj(raw)
  const action = str(value.action).trim()
  if (!action) return null
  const rawParams = obj(value.params)
  const params: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawParams)) {
    if (typeof v === 'string' && v.trim()) params[k] = v
  }
  return {
    action,
    labelKey: str(value.labelKey ?? value.label_key),
    primary: value.primary === true,
    ...(Object.keys(params).length ? { params } : {}),
  }
}

export function normalizeConnectionDiagnosticAttribution(raw: unknown): ConnectionDiagnosticAttribution {
  const value = obj(raw)
  return {
    code: str(value.code, 'unknown'),
    severity: str(value.severity, 'info'),
    titleKey: str(value.titleKey ?? value.title_key),
    descriptionKey: str(value.descriptionKey ?? value.description_key),
    readOnly: value.readOnly === true || value.read_only === true,
    fixActions: list(value.fixActions ?? value.fix_actions)
      .map(normalizeDiagnosticFixAction)
      .filter((item): item is DiagnosticFixAction => item !== null),
  }
}

export function normalizeConnectionDiagnosticsSnapshot(raw: unknown): ConnectionDiagnosticsSnapshotView {
  const value = obj(raw)
  return {
    supported: value.supported === true,
    unsupportedReason: optStr(value.unsupportedReason ?? value.unsupported_reason),
    events: list(value.events).map((item): KernelDiagnosticEventView => {
      const ev = obj(item)
      return {
        id: num(ev.id) ?? 0,
        timestampMs: num(ev.timestampMs ?? ev.timestamp_ms) ?? 0,
        diagnosticCode: str(ev.diagnosticCode ?? ev.diagnostic_code),
        network: str(ev.network),
        host: str(ev.host),
        sniffHost: optStr(ev.sniffHost ?? ev.sniff_host),
        destinationIp: optStr(ev.destinationIp ?? ev.destination_ip),
        destinationPort: num(ev.destinationPort ?? ev.destination_port) ?? 0,
        sourceIp: optStr(ev.sourceIp ?? ev.source_ip),
        sourcePort: num(ev.sourcePort ?? ev.source_port) ?? 0,
        inboundName: str(ev.inboundName ?? ev.inbound_name),
        processName: optStr(ev.processName ?? ev.process_name),
        processPath: optStr(ev.processPath ?? ev.process_path),
        pid: num(ev.pid),
        ruleId: optStr(ev.ruleId ?? ev.rule_id),
        splitLaneId: optStr(ev.splitLaneId ?? ev.split_lane_id),
        sessionId: optStr(ev.sessionId ?? ev.session_id),
        rule: str(ev.rule),
        target: optStr(ev.target),
        matchOrigin: optStr(ev.matchOrigin ?? ev.match_origin),
        lineageChain: list(ev.lineageChain ?? ev.lineage_chain)
          .map(normalizeProcessLineageNode)
          .filter((n): n is ProcessLineageNode => n !== null),
        detail: str(ev.detail),
        attribution: normalizeConnectionDiagnosticAttribution(ev.attribution),
      }
    }),
    total: num(value.total) ?? 0,
    capacity: num(value.capacity) ?? 0,
    circuitBreakers: list(value.circuitBreakers ?? value.circuit_breakers).map((item): KernelCircuitBreaker => {
      const cb = obj(item)
      return {
        id: str(cb.id),
        group: optStr(cb.group),
        ruleId: optStr(cb.ruleId ?? cb.rule_id),
        inboundName: optStr(cb.inboundName ?? cb.inbound_name),
        reason: optStr(cb.reason),
        createdAtMs: num(cb.createdAtMs ?? cb.created_at_ms) ?? 0,
      }
    }),
  }
}

function normalizeProcessTreeNode(raw: unknown): ProcessTreeNodeView | null {
  const value = obj(raw)
  const name = str(value.name).trim()
  const pid = num(value.pid)
  if (!name && pid == null) return null
  const topDomains: [string, number][] = list(value.top_domains)
    .map((entry): [string, number] | null => {
      if (!Array.isArray(entry) || entry.length < 2) return null
      const domain = typeof entry[0] === 'string' ? entry[0].trim() : ''
      const count = typeof entry[1] === 'number' && Number.isFinite(entry[1]) ? entry[1] : 0
      return domain ? [domain, count] : null
    })
    .filter((item): item is [string, number] => item !== null)
  return {
    pid: pid != null ? Math.trunc(pid) : 0,
    creation_time: num(value.creation_time) ?? 0,
    ppid: num(value.ppid) != null ? Math.trunc(num(value.ppid)!) : null,
    name: name || `PID ${pid ?? 0}`,
    image_path: optStr(value.image_path),
    redacted_cmdline: optStr(value.redacted_cmdline),
    cwd: optStr(value.cwd),
    msix_package_family: optStr(value.msix_package_family),
    tombstone: value.tombstone === true,
    origin: str(value.origin, 'default'),
    rule_id: optStr(value.rule_id),
    target: optStr(value.target),
    session_id: optStr(value.session_id),
    active_connections: num(value.active_connections) ?? 0,
    top_domains: topDomains,
    children: list(value.children)
      .map(normalizeProcessTreeNode)
      .filter((c): c is ProcessTreeNodeView => c !== null),
  }
}

export function normalizeProcessTreeSnapshot(raw: unknown): ProcessTreeSnapshotView {
  const value = obj(raw)
  return {
    supported: value.supported === true,
    unsupportedReason: optStr(value.unsupportedReason ?? value.unsupported_reason),
    trees: list(value.trees)
      .map(normalizeProcessTreeNode)
      .filter((n): n is ProcessTreeNodeView => n !== null),
    totalTrees: num(value.totalTrees ?? value.total_trees) ?? 0,
    totalNodes: num(value.totalNodes ?? value.total_nodes) ?? 0,
    truncated: value.truncated === true,
  }
}

// --- R6: CLI Shims ---

export interface CliShimEntry {
  name: string
  enabled: boolean
  target?: string | null
  strict: boolean
  inheritChildren: boolean
  allowQuic: boolean
  bypassTailscale: boolean
  bypassLan: boolean
  cwd?: string | null
  prependArgs: string[]
  targetBinary?: string | null
  notes?: string
}

export interface CliShimsConfig {
  version: number
  pathEnabled: boolean
  shims: CliShimEntry[]
}

export function defaultCliShimsConfig(): CliShimsConfig {
  return {
    version: 1,
    pathEnabled: false,
    shims: [],
  }
}

export function normalizeCliShimsConfig(raw: unknown): CliShimsConfig {
  const value = obj(raw)
  return {
    version: num(value.version) ?? 1,
    pathEnabled: value.pathEnabled === true || value.path_enabled === true,
    shims: list(value.shims)
      .map((item): CliShimEntry | null => {
        const s = obj(item)
        const name = str(s.name).trim()
        if (!name) return null
        return {
          name,
          enabled: s.enabled !== false,
          target: optStr(s.target),
          strict: s.strict === true,
          inheritChildren: s.inheritChildren !== false && s.inherit_children !== false,
          allowQuic: s.allowQuic === true || s.allow_quic === true,
          bypassTailscale: s.bypassTailscale === true || s.bypass_tailscale === true,
          bypassLan: s.bypassLan === true || s.bypass_lan === true,
          cwd: optStr(s.cwd),
          prependArgs: strings(s.prependArgs ?? s.prepend_args),
          targetBinary: optStr(s.targetBinary ?? s.target_binary),
          notes: str(s.notes),
        }
      })
      .filter((item): item is CliShimEntry => item !== null),
  }
}

export interface CliShimSyncReport {
  shimsDir: string
  billowSha256: string
  created: string[]
  updated: string[]
  unchanged: string[]
  removed: string[]
}

export interface CliShimSyncResult {
  available: boolean
  ok: boolean
  ipcSynced: boolean
  cliBinary: string | null
  report: CliShimSyncReport | null
  error: string | null
}

export interface CliShimPathStatus {
  shimsDir: string
  pathEnabled: boolean
  inUserPath: boolean
  firstInUserPath: boolean
  inProcessPath: boolean
  firstInProcessPath: boolean
}

export interface CliShimDoctorShim {
  name: string
  enabled: boolean
  shimPath: string
  fileExists: boolean
  checksumOk: boolean
  sha256: string | null
  targetResolved: boolean
  resolvedTarget: string | null
  systemPathShadow: string | null
  processPathShadow: string | null
}

export interface CliShimDoctorIssue {
  severity: 'error' | 'warning' | 'info' | string
  code: string
  shim: string | null
  shadowedBy: string | null
  message: string
}

export interface CliShimDoctorReport {
  available: boolean
  ok: boolean
  cliBinary: string | null
  shimsDir: string
  billowBinary: string
  billowSha256: string
  ipcReachable: boolean
  pathStatus: CliShimPathStatus | null
  shims: CliShimDoctorShim[]
  issues: CliShimDoctorIssue[]
  error: string | null
}

export function normalizeCliShimSyncResult(raw: unknown): CliShimSyncResult {
  const value = obj(raw)
  const reportRaw = value.report && typeof value.report === 'object' ? obj(value.report) : null
  const report: CliShimSyncReport | null = reportRaw
    ? {
        shimsDir: str(reportRaw.shimsDir ?? reportRaw.shims_dir),
        billowSha256: str(reportRaw.billowSha256 ?? reportRaw.billow_sha256),
        created: strings(reportRaw.created),
        updated: strings(reportRaw.updated),
        unchanged: strings(reportRaw.unchanged),
        removed: strings(reportRaw.removed),
      }
    : null
  return {
    available: value.available !== false,
    ok: value.ok === true,
    ipcSynced: value.ipcSynced === true || value.ipc_synced === true,
    cliBinary: optStr(value.cliBinary ?? value.cli_binary),
    report,
    error: optStr(value.error),
  }
}

export function normalizeCliShimDoctorReport(raw: unknown): CliShimDoctorReport {
  const value = obj(raw)
  const psRaw =
    (value.pathStatus ?? value.path_status) && typeof (value.pathStatus ?? value.path_status) === 'object'
      ? obj(value.pathStatus ?? value.path_status)
      : null
  const pathStatus: CliShimPathStatus | null = psRaw
    ? {
        shimsDir: str(psRaw.shimsDir ?? psRaw.shims_dir),
        pathEnabled: psRaw.pathEnabled === true || psRaw.path_enabled === true,
        inUserPath: psRaw.inUserPath === true || psRaw.in_user_path === true,
        firstInUserPath: psRaw.firstInUserPath === true || psRaw.first_in_user_path === true,
        inProcessPath: psRaw.inProcessPath === true || psRaw.in_process_path === true,
        firstInProcessPath: psRaw.firstInProcessPath === true || psRaw.first_in_process_path === true,
      }
    : null
  const shims: CliShimDoctorShim[] = list(value.shims)
    .map((item): CliShimDoctorShim | null => {
      const s = obj(item)
      const name = str(s.name).trim()
      if (!name) return null
      return {
        name,
        enabled: s.enabled !== false,
        shimPath: str(s.shimPath ?? s.shim_path),
        fileExists: s.fileExists === true || s.file_exists === true,
        checksumOk: s.checksumOk === true || s.checksum_ok === true,
        sha256: optStr(s.sha256),
        targetResolved: s.targetResolved === true || s.target_resolved === true,
        resolvedTarget: optStr(s.resolvedTarget ?? s.resolved_target),
        systemPathShadow: optStr(s.systemPathShadow ?? s.system_path_shadow),
        processPathShadow: optStr(s.processPathShadow ?? s.process_path_shadow),
      }
    })
    .filter((item): item is CliShimDoctorShim => item !== null)
  const issues: CliShimDoctorIssue[] = list(value.issues)
    .map((item): CliShimDoctorIssue | null => {
      const i = obj(item)
      const message = str(i.message).trim()
      const code = str(i.code).trim()
      if (!message && !code) return null
      return {
        severity: str(i.severity) || 'info',
        code,
        shim: optStr(i.shim),
        shadowedBy: optStr(i.shadowedBy ?? i.shadowed_by),
        message,
      }
    })
    .filter((item): item is CliShimDoctorIssue => item !== null)
  return {
    available: value.available !== false,
    ok: value.ok === true,
    cliBinary: optStr(value.cliBinary ?? value.cli_binary),
    shimsDir: str(value.shimsDir ?? value.shims_dir),
    billowBinary: str(value.billowBinary ?? value.billow_binary),
    billowSha256: str(value.billowSha256 ?? value.billow_sha256),
    ipcReachable: value.ipcReachable === true || value.ipc_reachable === true,
    pathStatus,
    shims,
    issues,
    error: optStr(value.error),
  }
}

// --- R11: MCP Server & Interactive High-Risk Confirmation ---

export type McpPermissionTier = 'readonly' | 'controlled_write' | 'full_ops'

export interface McpConfigUpdate {
  stdioEnabled?: boolean
  httpEnabled?: boolean
  httpPort?: number
  permissionTier?: McpPermissionTier
  confirmTimeoutSecs?: number
}

export interface McpStatusView {
  stdioEnabled: boolean
  httpEnabled: boolean
  httpRunning: boolean
  httpListenAddr: string
  httpEndpointUrl: string
  httpPort: number
  permissionTier: McpPermissionTier
  confirmTimeoutSecs: number
  headless: boolean
  hasToken: boolean
  tokenMasked: string
  ipcEndpoint: string | null
  toolCount: number
  stdioClientConfig: Record<string, unknown>
  httpClientConfigMasked: Record<string, unknown>
  lastError?: string | null
}

export interface McpTokenResetView {
  token: string
  tokenMasked: string
  httpEndpointUrl: string
  httpClientConfig: Record<string, unknown>
  status: McpStatusView
}

export interface McpAuditEntry {
  timestampMs: number
  transport: string
  clientName: string
  tool: string
  tier: string
  decision: string
  redactedArgs: unknown
  durationMs: number
  error?: string | null
}

export interface McpConfirmRequest {
  requestId: string
  clientName: string
  transport: string
  tool: string
  actionSummary: string
  impactSummary: string
  redactedArgs: unknown
  createdAtMs: number
  expiresAtMs: number
}

export function defaultMcpStatusView(): McpStatusView {
  return {
    stdioEnabled: true,
    httpEnabled: false,
    httpRunning: false,
    httpListenAddr: '127.0.0.1:17890',
    httpEndpointUrl: 'http://127.0.0.1:17890/mcp',
    httpPort: 17890,
    permissionTier: 'readonly',
    confirmTimeoutSecs: 60,
    headless: false,
    hasToken: false,
    tokenMasked: '',
    ipcEndpoint: null,
    toolCount: 0,
    stdioClientConfig: { mcpServers: { billow: { command: 'billow', args: ['mcp'] } } },
    httpClientConfigMasked: {
      mcpServers: {
        billow: {
          url: 'http://127.0.0.1:17890/mcp',
          headers: { Authorization: 'Bearer ****' },
        },
      },
    },
    lastError: null,
  }
}

export function normalizeMcpStatusView(raw: unknown): McpStatusView {
  const base = defaultMcpStatusView()
  if (!raw || typeof raw !== 'object') return base
  const value = obj(raw)
  const tierRaw = str(value.permissionTier)
  const permissionTier: McpPermissionTier =
    tierRaw === 'controlled_write' || tierRaw === 'full_ops' ? tierRaw : 'readonly'
  const port = num(value.httpPort) ?? base.httpPort
  return {
    stdioEnabled: value.stdioEnabled !== false,
    httpEnabled: value.httpEnabled === true,
    httpRunning: value.httpRunning === true,
    httpListenAddr: str(value.httpListenAddr, `127.0.0.1:${port}`),
    httpEndpointUrl: str(value.httpEndpointUrl, `http://127.0.0.1:${port}/mcp`),
    httpPort: Math.trunc(port),
    permissionTier,
    confirmTimeoutSecs: num(value.confirmTimeoutSecs) ?? 60,
    headless: value.headless === true,
    hasToken: value.hasToken === true,
    tokenMasked: str(value.tokenMasked),
    ipcEndpoint: optStr(value.ipcEndpoint),
    toolCount: num(value.toolCount) ?? 0,
    stdioClientConfig:
      value.stdioClientConfig && typeof value.stdioClientConfig === 'object'
        ? (value.stdioClientConfig as Record<string, unknown>)
        : base.stdioClientConfig,
    httpClientConfigMasked:
      value.httpClientConfigMasked && typeof value.httpClientConfigMasked === 'object'
        ? (value.httpClientConfigMasked as Record<string, unknown>)
        : base.httpClientConfigMasked,
    lastError: optStr(value.lastError),
  }
}

export function normalizeMcpTokenResetView(raw: unknown): McpTokenResetView {
  const value = obj(raw)
  return {
    token: str(value.token),
    tokenMasked: str(value.tokenMasked),
    httpEndpointUrl: str(value.httpEndpointUrl),
    httpClientConfig:
      value.httpClientConfig && typeof value.httpClientConfig === 'object'
        ? (value.httpClientConfig as Record<string, unknown>)
        : {},
    status: normalizeMcpStatusView(value.status),
  }
}

export function normalizeMcpAuditEntry(raw: unknown): McpAuditEntry | null {
  const value = obj(raw)
  const tool = str(value.tool).trim()
  if (!tool) return null
  return {
    timestampMs: num(value.timestampMs) ?? 0,
    transport: str(value.transport),
    clientName: str(value.clientName),
    tool,
    tier: str(value.tier),
    decision: str(value.decision),
    redactedArgs: value.redactedArgs ?? {},
    durationMs: num(value.durationMs) ?? 0,
    error: optStr(value.error),
  }
}

export function normalizeMcpConfirmRequest(raw: unknown): McpConfirmRequest | null {
  const value = obj(raw)
  const requestId = str(value.requestId ?? value.request_id).trim()
  const tool = str(value.tool).trim()
  if (!requestId || !tool) return null
  return {
    requestId,
    clientName: str(value.clientName ?? value.client_name, 'MCP Client'),
    transport: str(value.transport, 'stdio'),
    tool,
    actionSummary: str(value.actionSummary ?? value.action_summary),
    impactSummary: str(value.impactSummary ?? value.impact_summary),
    redactedArgs: value.redactedArgs ?? value.redacted_args ?? {},
    createdAtMs: num(value.createdAtMs ?? value.created_at_ms) ?? Date.now(),
    expiresAtMs: num(value.expiresAtMs ?? value.expires_at_ms) ?? Date.now() + 60_000,
  }
}

// --- R12: Three-Phase Atomic Restore Journal ---

export type RestorePhase = 'snapshot_taken' | 'staged_write' | 'verified_commit' | 'rolled_back'

export interface RestoreJournal {
  restore_id: string
  started_ms: number
  updated_ms: number
  phase: RestorePhase
  backup_label: string
  protection_snapshot_id: string
  error?: string | null
}

export function normalizeRestoreJournal(raw: unknown): RestoreJournal | null {
  if (!raw || typeof raw !== 'object') return null
  const value = obj(raw)
  const id = str(value.restore_id).trim()
  if (!id) return null
  const phaseRaw = str(value.phase)
  const phase: RestorePhase =
    phaseRaw === 'staged_write' || phaseRaw === 'verified_commit' || phaseRaw === 'rolled_back'
      ? phaseRaw
      : 'snapshot_taken'
  return {
    restore_id: id,
    started_ms: num(value.started_ms) ?? 0,
    updated_ms: num(value.updated_ms) ?? 0,
    phase,
    backup_label: str(value.backup_label),
    protection_snapshot_id: str(value.protection_snapshot_id),
    error: optStr(value.error),
  }
}
