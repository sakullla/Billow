<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import BrandMark from '../components/BrandMark.vue'
import ChainPath from '../components/ChainPath.vue'
import ContextMenu from '../components/ContextMenu.vue'
import EmptyState from '../components/EmptyState.vue'
import FlagText from '../components/FlagText.vue'
import GroupChoice from '../components/GroupChoice.vue'
import GroupedList from '../components/GroupedList.vue'
import GroupMark from '../components/GroupMark.vue'
import HomeQuickGroupPicker, { type AnchorBox } from '../components/HomeQuickGroupPicker.vue'
import Icon from '../components/Icon.vue'
import ListRow from '../components/ListRow.vue'
import Menu, { type MenuInfo, type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import NodePickerModal from '../components/NodePickerModal.vue'
import PageHeader from '../components/PageHeader.vue'
import Segmented from '../components/Segmented.vue'
import Toggle from '../components/Toggle.vue'
import TrafficChart from '../components/TrafficChart.vue'
import {
  daysLeft,
  delayText,
  delayTone,
  formatBytes,
  formatSpeed,
  usagePercent,
} from '../lib/format'
import { orderPickableGroups, pickPrimaryGroup } from '../lib/homeTelemetry'
import { parseHttpUrl } from '../lib/httpUrl'
import { locale, t, tr } from '../lib/i18n'
import { requestProfileEdit, useProfileRecovery } from '../lib/profileRecovery'
import { canScanNativeQr, importQrFromCamera } from '../lib/qrImport'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { useStore } from '../lib/store'
import {
  lowQuotaMessage,
  parseInfoNodeQuota,
  resetDaysText,
  resolveProfileExpireSeconds,
} from '../lib/subscriptionQuota'
import {
  listTailscaleNodes,
  pickTailscaleNode,
  tailscaleEngineOf,
  tailscaleStage,
  tailscaleSummaryOf,
  type TailscaleTone,
} from '../lib/tailscaleStage'
import {
  MAX_WEBSITE_CHECK_TARGETS,
  type HomeLayoutModuleId,
  type Mode,
  type ProfileItem,
  type TrafficHistoryView,
  type WebsiteCheckTarget,
  type WebsiteProbeResult,
} from '../lib/types'
import { BRAND_LOGOS, type BrandLogo } from '../lib/ui/brandLogos'
import { choiceInfo, groupChoice } from '../lib/ui/groupChoice'
import { useLongPress } from '../lib/ui/longPress'
import { useServerMode } from '../lib/webSession'

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const connected = store.connected
const serverMode = useServerMode()
const lanOn = computed(() => snap.value.settings.allow_lan ?? snap.value.config_values.allow_lan ?? false)
const lanHost = ref<string | null>(null)
const lanEndpoint = computed(() => {
  const port = snap.value.mixed_port ?? snap.value.settings.mixed_port ?? snap.value.config_values.mixed_port ?? 7890
  return lanOn.value && lanHost.value ? `${lanHost.value}:${port}` : null
})
watch([serverMode, lanOn, connected], async ([server, on], _, onCleanup) => {
  let valid = true
  onCleanup(() => { valid = false })
  lanHost.value = null
  if (!server || !on) return
  const host = await store.backend.lanAddress().catch(() => null)
  if (valid && typeof host === 'string') lanHost.value = host
}, { immediate: true })

const trafficHistoryEnabled = computed(() => Boolean(store.app.value?.traffic_history))
const desktop = computed(() => !store.isAndroid.value && !store.isIos.value)
const profile = computed(() => store.current.value)
const recovery = useProfileRecovery(store)
const currentRecovery = computed(() => profile.value && recovery.value[profile.value.id])
const activeProfileLabel = computed(
  () => profile.value?.name ?? (snap.value.custom_profile_active ? tr('纯自建节点') : null),
)
const enabledCustomNodeCount = computed(
  () => snap.value.custom_nodes.nodes.filter((item) => item.enabled).length,
)

const MODES: { id: Mode; label: string }[] = [
  { id: 'rule', get label() { return tr('规则') } },
  { id: 'global', get label() { return tr('全局') } },
  { id: 'direct', get label() { return tr('直连') } },
]
/** Rows listed before 展开其余. */
const HOME_GROUP_LIMIT = 6
/** Read the label getters on every render so a language switch relabels the mode control. */
const modeOptions = computed(() => MODES.map(({ id, label }) => ({ id, label })))

const checkingVpn = computed(() => snap.value.packet_session_state === 'unknown' && !connected.value)
const takeoverOn = computed(() => serverMode.value || store.isIos.value || snap.value.packet_tunnel ? connected.value
  : store.isAndroid.value ? snap.value.vpn : snap.value.system_proxy || snap.value.tun)
const status = computed(() => {
  if (store.restarting.value) return { word: tr('重启中'), tone: 'pending' }
  if (store.connecting.value) return { word: connected.value ? tr('断开中') : tr('连接中'), tone: 'pending' }
  if (checkingVpn.value) return { word: tr('正在确认 VPN 状态'), tone: 'pending' }
  if (snap.value.kernel_running && !takeoverOn.value) return { word: tr('仅内核运行'), tone: 'on' }
  if (connected.value) return { word: tr('已连接'), tone: 'on' }
  return { word: tr('未连接'), tone: 'off' }
})

const bare = computed(() => snap.value.kernel_running && !takeoverOn.value)

/** Connection-state atmosphere token class (R1): neutral idle, accent proxy, green TUN/VPN, amber bare kernel. */
const heroAtmosphere = computed(() => {
  if (bare.value) return 'state-bare'
  if (!connected.value) return 'state-idle'
  if (snap.value.tun || snap.value.vpn || snap.value.packet_tunnel) return 'state-tun'
  return 'state-proxy'
})

/** One control owns connect, disconnect and the empty-state add action (R24). */
const connectLabel = computed(() => {
  if (!store.hasProfiles.value) return tr('添加配置')
  if (checkingVpn.value) return tr('正在确认 VPN 状态')
  if (store.restarting.value) return tr('重启中')
  if (store.connecting.value) return connected.value ? tr('断开中') : tr('连接中')
  return connected.value ? tr('断开') : t('action.connect')
})

const modeBusy = computed(() => Boolean(store.busy.mode))
const canTest = computed(() => snap.value.kernel_running || snap.value.offline_node_test)

/** Any running test blocks another; only a full run reads as 测速中 here. */
const testBlocked = computed(() => store.testing.value)
const testBusy = computed(() => store.activeTest.value?.kind === 'all')
const homeTestTitle = computed(() => {
  if (testBusy.value && store.testProgress.value.total > 0) {
    return tr('测速中 ({0}/{1})', { 0: store.testProgress.value.tested, 1: store.testProgress.value.total })
  }
  return tr('测试全部节点延迟')
})
const updateBusy = computed(() => (profile.value ? Boolean(store.busy[`update:${profile.value.id}`]) : false))

const pinnedGroups = computed(() => store.homePinnedGroups.value)

function isGroupPinned(name: string): boolean {
  return store.isHomeGroupPinned(name)
}

function togglePinGroup(name: string) {
  store.toggleHomePinnedGroup(name)
}

// ───────────── Home Bento layout customization (R4) ─────────────
const homeLayout = computed(() => store.homeLayout.value)
const hiddenModuleSet = computed(() => new Set<HomeLayoutModuleId>(homeLayout.value.hidden))

function isModuleVisible(id: HomeLayoutModuleId): boolean {
  return !hiddenModuleSet.value.has(id)
}

const showTrafficModule = computed(() => isModuleVisible('traffic'))
const showRuntimeModule = computed(() => isModuleVisible('runtime'))
const showHeroTelemetryPane = computed(() => showTrafficModule.value || showRuntimeModule.value)
const heroTelemetryOrder = computed<Array<'traffic' | 'runtime'>>(() =>
  homeLayout.value.order.filter((id): id is 'traffic' | 'runtime' =>
    (id === 'traffic' && showTrafficModule.value) || (id === 'runtime' && showRuntimeModule.value),
  ),
)

const customizeOpen = ref(false)
interface ModuleMeta {
  id: HomeLayoutModuleId
  icon: string
  label: string
  desc: string
}
const MODULE_METAS: Record<HomeLayoutModuleId, Omit<ModuleMeta, 'id'>> = {
  traffic: {
    icon: 'activity',
    get label() { return tr('实时流量图') },
    get desc() { return tr('下载与上传双色曲线及速率') },
  },
  runtime: {
    icon: 'cpu',
    get label() { return tr('运行态指标') },
    get desc() { return tr('活跃连接数、本次流量与内核内存') },
  },
  plan: {
    icon: 'layers',
    get label() { return tr('订阅余量') },
    get desc() { return tr('剩余流量进度条与到期提醒') },
  },
  today_usage: {
    icon: 'database',
    get label() { return tr('今日用量') },
    get desc() { return tr('当日流量总量与代理占比') },
  },
  exit_ip: {
    icon: 'globe',
    get label() { return tr('出口 IP') },
    get desc() { return tr('当前出口地址、地区与运营商') },
  },
  websites: {
    icon: 'zap',
    get label() { return tr('网站连通性') },
    get desc() { return tr('按需并发检测常用网站连通延迟') },
  },
  groups: {
    icon: 'route',
    get label() { return tr('常用代理组') },
    get desc() { return tr('首页快切节点与单组测速') },
  },
  tailscale: {
    icon: 'network',
    get label() { return 'Tailscale' },
    get desc() { return tr('Tailscale 组网状态与入口') },
  },
}

const HERO_TELEMETRY_MODULES = new Set<HomeLayoutModuleId>(['traffic', 'runtime'])

function toModuleMeta(id: HomeLayoutModuleId): ModuleMeta {
  return {
    id,
    icon: MODULE_METAS[id].icon,
    label: MODULE_METAS[id].label,
    desc: MODULE_METAS[id].desc,
  }
}

const heroConfigurableModules = computed<ModuleMeta[]>(() =>
  homeLayout.value.order
    .filter((id) => HERO_TELEMETRY_MODULES.has(id))
    .map(toModuleMeta),
)

const bentoConfigurableModules = computed<ModuleMeta[]>(() =>
  homeLayout.value.order
    .filter((id) => !HERO_TELEMETRY_MODULES.has(id) && (id !== 'tailscale' || store.tailscaleFeatureEnabled.value))
    .map(toModuleMeta),
)

const customizeZones = computed(() => [
  {
    id: 'hero' as const,
    label: tr('顶部监控区'),
    modules: heroConfigurableModules.value,
  },
  {
    id: 'bento' as const,
    label: tr('下方卡片区'),
    modules: bentoConfigurableModules.value,
  },
])

function toggleHomeModule(id: HomeLayoutModuleId, visible: boolean) {
  const hidden = homeLayout.value.hidden.filter((item) => item !== id)
  if (!visible) hidden.push(id)
  void store.setHomeLayout({
    order: [...homeLayout.value.order],
    hidden,
  })
}

function moveHomeModule(id: HomeLayoutModuleId, delta: -1 | 1) {
  const zoneIds = (HERO_TELEMETRY_MODULES.has(id) ? heroConfigurableModules.value : bentoConfigurableModules.value)
    .map((item) => item.id)
  const visIndex = zoneIds.indexOf(id)
  const targetVisIndex = visIndex + delta
  if (visIndex < 0 || targetVisIndex < 0 || targetVisIndex >= zoneIds.length) return
  const targetId = zoneIds[targetVisIndex]!
  const nextOrder = [...homeLayout.value.order]
  const a = nextOrder.indexOf(id)
  const b = nextOrder.indexOf(targetId)
  if (a < 0 || b < 0) return
  ;[nextOrder[a], nextOrder[b]] = [nextOrder[b]!, nextOrder[a]!]
  void store.setHomeLayout({
    order: nextOrder,
    hidden: [...homeLayout.value.hidden],
  })
}

function resetHomeLayout() {
  void store.resetHomeLayout()
}

// ───────────── Runtime summary (R3) ─────────────
const runningEngineLabel = computed(() => {
  if (snap.value.running_engine === 'rust') return 'Billow Rust'
  if (snap.value.running_engine === 'mihomo') return 'Mihomo'
  return ''
})

const sessionTraffic = computed<{ download: number; upload: number; total: number } | null>(() => {
  if (!snap.value.connected) return null
  const down = snap.value.download_total
  const up = snap.value.upload_total
  if (down == null && up == null) return null
  const d = Math.max(0, down ?? 0)
  const u = Math.max(0, up ?? 0)
  return { download: d, upload: u, total: d + u }
})

const sessionTotalCompact = computed(() => {
  const totals = sessionTraffic.value
  if (!totals || totals.total <= 0) return null
  return `↓ ${formatBytes(totals.download)} ↑ ${formatBytes(totals.upload)}`
})

const wifiSceneActive = computed(() => Boolean(store.wifiScene.value.active))
const wifiSceneSsid = computed(() => store.wifiScene.value.active_ssid || store.wifiScene.value.current_ssid || '')
/** What the scene did comes first; a long network name is cut before it. */
const wifiSceneDetail = computed(() => {
  const action = store.wifiScene.value.overridden ? tr('已手动覆盖')
    : store.wifiScene.value.action === 'disconnect' ? tr('自动断开') : tr('自动切直连')
  return [action, wifiSceneSsid.value].filter(Boolean).join(' · ')
})

const hasSyncConflict = computed(
  () => store.syncStatus.value.phase === 'conflict' || Boolean(store.syncStatus.value.conflict),
)
const syncConflictDevice = computed(() => store.syncStatus.value.conflict?.remote_device?.trim() || '')

/** Color of the Tailscale state for a shared tone. */
function tailscaleTagTone(tone: TailscaleTone): 'accent' | 'ok' | 'warn' | 'danger' | '' {
  if (tone === 'good') return 'ok'
  if (tone === 'warn') return 'warn'
  if (tone === 'poor') return 'danger'
  if (tone === 'accent') return 'accent'
  return ''
}

const tailscaleEntry = computed<{
  badge: string
  tone: 'accent' | 'ok' | 'warn' | 'danger' | ''
  summary: string
} | null>(() => {
  if (!store.tailscaleFeatureEnabled.value || !isModuleVisible('tailscale')) return null
  const s = snap.value
  const summary = tailscaleSummaryOf(store, serverMode.value)
  const enabledNodes = listTailscaleNodes(s).filter((item) => item.enabled)
  if (!enabledNodes.length && !summary.bypass) return null

  const tone = tailscaleTagTone(summary.tone)
  if (summary.kind === 'coexist' || !enabledNodes.length) {
    return {
      badge: tr('共存中'),
      tone: 'ok',
      summary:
        summary.bypass === 'network'
          ? tr('官方客户端共存 · 整个 Tailnet 网段')
          : tr('官方客户端共存 · {0}', { 0: summary.bypass }),
    }
  }

  const routing = s.settings.tailscale_routing
  const node = pickTailscaleNode(listTailscaleNodes(s), [routing?.node_name ?? '']) ?? enabledNodes[0]!
  const extra = enabledNodes.length > 1 ? ` +${enabledNodes.length - 1}` : ''
  const label = `${node.name}${extra}`

  if (summary.kind === 'conflict') {
    return { badge: summary.label, tone, summary: tr('{0} · 与官方共存规则重叠，点击处理', { 0: label }) }
  }
  if (summary.kind === 'online') {
    const tsStatus = store.tailscaleStatuses.value[node.runtimeName] ?? store.tailscaleStatuses.value[node.name]
    const ip = tsStatus?.self_node.ips[0] ?? ''
    const peers = tsStatus?.peers ?? []
    const onlinePeers = peers.filter((peer) => peer.online).length
    const text = [
      label,
      ip,
      peers.length ? tr('{0}/{1} 台设备在线', { 0: onlinePeers, 1: peers.length }) : '',
    ]
      .filter(Boolean)
      .join(' · ')
    return { badge: summary.label, tone, summary: text }
  }
  if (summary.kind === 'pending-auth' || summary.kind === 'unauthorized') {
    return { badge: summary.label, tone, summary: tr('{0} · 点击完成设备授权', { 0: label }) }
  }
  if (summary.kind === 'key-expired' || summary.kind === 'error') {
    return { badge: summary.label, tone, summary: tr('{0} · 点击查看状态或重置身份', { 0: label }) }
  }
  if (summary.kind === 'mihomo-ready' && s.tailscale_routing_state?.status === 'active') {
    return { badge: summary.label, tone, summary: tr('{0} · 托管分流与 MagicDNS 已启用', { 0: label }) }
  }
  const stage = tailscaleStage({
    engine: tailscaleEngineOf(store),
    kernelRunning: s.kernel_running,
    controllerReady: s.packet_controller_ready,
    node,
    hasActiveProfile: Boolean(s.active_id || s.custom_profile_active),
    phase: node.runtimeName ? store.tailscaleStatuses.value[node.runtimeName]?.phase ?? null : null,
    routingEnabled: Boolean(routing?.enabled),
  })
  if (!stage.primary || stage.stage === 'checking') {
    return { badge: summary.label, tone, summary: tr('{0} · 点击管理授权与拓扑', { 0: label }) }
  }
  return { badge: summary.label, tone, summary: `${label} · ${stage.primary.label}` }
})

/**
 * The exit IP row belongs to automatic lookup; one-off queries live in Diagnostics.
 * Showing it never asks: only automatic mode or opening the sheet sends a request (R3).
 */
const showExitIpRow = computed(() => store.autoExitIp.value && isModuleVisible('exit_ip'))

/** Regional indicator pair for an ISO country code; drawn by the system font, no network asset. */
function countryFlag(code: string | undefined): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(...[...code].map((letter) => 0x1f1e6 + letter.charCodeAt(0) - 65))
}

/** The carrier by name; its AS number is in the tooltip and the sheet. */
const exitIsp = computed(() => {
  const [, as = '', name = ''] = /^(?:(AS\d+)\s+)?(.*)$/.exec(store.exitIp.value?.isp ?? '') ?? []
  return { as, name: name || '—' }
})

/** A failed refresh keeps the previous address, so its reason stands beside the note that it is old. */
const exitIpFailure = computed(() =>
  store.exitIpError.value && !store.exitIpBusy.value ? tr(store.exitIpError.value) : '',
)

/** Flag before the region while exit IP details are on; the full details live in the sheet. */
const exitIpFlag = computed(() =>
  store.app.value?.exit_ip_details ? countryFlag(store.exitIp.value?.country_code) : '',
)

/**
 * 今日用量 (R7): read from the existing traffic history only while the card is on;
 * refreshed on mount, when turned on and when the connection changes, never on a timer.
 */
const todayUsageOn = computed(() => Boolean(store.app.value?.home_today_usage) && isModuleVisible('today_usage'))
const todayUsage = ref<TrafficHistoryView | null>(null)
let todayUsageSeq = 0
async function loadTodayUsage() {
  if (!todayUsageOn.value) {
    todayUsage.value = null
    return
  }
  const seq = ++todayUsageSeq
  try {
    const view = await store.backend.trafficHistory('today', null, null)
    if (seq === todayUsageSeq && todayUsageOn.value) todayUsage.value = view
  } catch (error) {
    console.error(error)
  }
}
watch(
  [todayUsageOn, () => snap.value.connected, () => store.trafficStatsOpen.value, trafficHistoryEnabled],
  ([on, , statsOpen]) => {
    if (!on) {
      todayUsageSeq += 1
      todayUsage.value = null
      return
    }
    if (!statsOpen) void loadTodayUsage()
  },
  { immediate: true },
)
const todaySummary = computed(() => {
  const view = todayUsage.value
  if (!view) return null
  let upload = 0
  let download = 0
  let direct = 0
  for (const entry of view.entries) {
    if (entry.date !== view.today) continue
    upload += entry.upload
    download += entry.download
    if (entry.direct) direct += entry.upload + entry.download
  }
  const total = upload + download
  return { upload, download, total, proxyShare: total > 0 ? Math.round(((total - direct) / total) * 100) : null }
})

// ───────────── On-demand website connectivity check (R6) ─────────────
const websiteTargets = computed(() => store.websiteCheckTargets.value)
const websiteResults = computed(() => store.websiteProbeResults.value)
const websiteBusy = computed(() => store.websiteProbeBusy.value)
const websiteBusyIds = computed(() => store.websiteProbeBusyIds.value)
const websiteStale = computed(() => store.websiteProbeStale.value)
const websiteError = computed(() => store.websiteProbeError.value)
const websiteManageOpen = ref(false)
const newSiteName = ref('')
const newSiteUrl = ref('')
const newSiteError = ref('')

function websiteBrandLogo(target: WebsiteCheckTarget): BrandLogo | null {
  const text = `${target.id} ${target.name} ${target.url}`.toLowerCase()
  if (text.includes('google')) return BRAND_LOGOS.google
  if (text.includes('github')) return BRAND_LOGOS.github
  if (text.includes('youtube') || text.includes('youtu.be')) return BRAND_LOGOS.youtube
  if (text.includes('chatgpt') || text.includes('openai')) return BRAND_LOGOS.openai
  if (text.includes('cloudflare')) return BRAND_LOGOS.cloudflare
  if (text.includes('claude') || text.includes('anthropic')) return BRAND_LOGOS.claude
  if (text.includes('telegram') || text.includes('t.me')) return BRAND_LOGOS.telegram
  if (text.includes('netflix')) return BRAND_LOGOS.netflix
  if (text.includes('spotify')) return BRAND_LOGOS.spotify
  if (text.includes('discord')) return BRAND_LOGOS.discord
  if (text.includes('reddit')) return BRAND_LOGOS.reddit
  if (text.includes('apple')) return BRAND_LOGOS.apple
  if (text.includes('microsoft')) return BRAND_LOGOS.microsoft
  return null
}

function websiteHost(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./i, '')
  } catch {
    return url
  }
}

function websiteResultStatus(result: WebsiteProbeResult | undefined): { text: string; tone: string; title: string } {
  if (!result) return { text: '—', tone: 'none', title: '' }
  if (result.ok) {
    const ms = result.latency_ms
    return {
      text: ms != null ? `${ms} ms` : tr('可达'),
      tone: delayTone(ms, false),
      title: result.status_code ? `HTTP ${result.status_code}${ms != null ? ` · ${ms} ms` : ''}` : `${ms ?? 0} ms`,
    }
  }
  const err = result.error ?? ''
  const label =
    err === 'timeout' ? tr('超时')
      : err === 'cancelled' ? tr('已取消')
        : err === 'invalid_url' ? tr('地址无效')
          : tr('失败')
  return {
    text: label,
    tone: 'poor',
    title: err ? `${label} (${err})` : label,
  }
}

function testAllWebsites() {
  if (!snap.value.connected || websiteBusy.value || !websiteTargets.value.length) return
  void store.runWebsiteProbe()
}

function testSingleWebsite(target: WebsiteCheckTarget) {
  if (!snap.value.connected || websiteBusyIds.value.has(target.id)) return
  void store.runWebsiteProbe([target.id])
}

function openWebsiteManage() {
  newSiteName.value = ''
  newSiteUrl.value = ''
  newSiteError.value = ''
  websiteManageOpen.value = true
}

function addWebsiteTarget() {
  newSiteError.value = ''
  if (websiteTargets.value.length >= MAX_WEBSITE_CHECK_TARGETS) {
    newSiteError.value = tr('最多添加 {0} 个检测目标', { 0: MAX_WEBSITE_CHECK_TARGETS })
    return
  }
  const rawUrl = newSiteUrl.value.trim()
  const parsed = parseHttpUrl(rawUrl)
  if (!parsed || (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')) {
    newSiteError.value = tr('请输入有效的 HTTPS/HTTP 网址')
    return
  }
  const lowerUrl = rawUrl.toLowerCase()
  if (websiteTargets.value.some((item) => item.url.toLowerCase() === lowerUrl)) {
    newSiteError.value = tr('该网址已在检测列表中')
    return
  }
  const name = newSiteName.value.trim() || parsed.hostname.replace(/^www\./i, '')
  const existingIds = new Set(websiteTargets.value.map((item) => item.id))
  const slugBase = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'site'
  let id = slugBase
  let seq = 2
  while (existingIds.has(id)) {
    id = `${slugBase}-${seq}`
    seq += 1
  }
  const next: WebsiteCheckTarget[] = [...websiteTargets.value, { id, name: name.slice(0, 48), url: rawUrl }]
  void store.setWebsiteCheckTargets(next)
  newSiteName.value = ''
  newSiteUrl.value = ''
}

function removeWebsiteTarget(id: string) {
  const next = websiteTargets.value.filter((item) => item.id !== id)
  void store.setWebsiteCheckTargets(next)
}

function resetWebsiteTargets() {
  newSiteError.value = ''
  void store.resetWebsiteCheckTargets()
}

// ───────────── Proxy groups (R5) ─────────────
const showAllGroups = ref(false)
const allPickableGroups = computed(() =>
  orderPickableGroups(store.nodeCatalog.value, snap.value.mode, pinnedGroups.value),
)
const primaryGroup = computed(() =>
  pickPrimaryGroup(store.nodeCatalog.value, snap.value.mode, pinnedGroups.value),
)
const secondaryPickableGroups = computed(() => {
  if (snap.value.mode === 'direct' || !primaryGroup.value) return allPickableGroups.value
  const primaryName = primaryGroup.value.name
  return allPickableGroups.value.filter((group) => group.name !== primaryName)
})
const manualGroups = computed(() =>
  showAllGroups.value ? secondaryPickableGroups.value : secondaryPickableGroups.value.slice(0, HOME_GROUP_LIMIT),
)
const hiddenGroupCount = computed(() => Math.max(0, secondaryPickableGroups.value.length - HOME_GROUP_LIMIT))
const showGroupsSection = computed(
  () => isModuleVisible('groups') && (allPickableGroups.value.length === 0 || secondaryPickableGroups.value.length > 0),
)

function openProfileOverride(id: string) {
  store.overrideRequest.value = { id, append: '' }
  store.go('profiles')
}

function recover(item: ProfileItem, fromSheet = false) {
  const action = recovery.value[item.id]!.action
  if (action === 'retry') {
    if (fromSheet) refreshFromSheet(item)
    else void store.update(item.id)
    return
  }
  profileSheetOpen.value = false
  if (action === 'override') openProfileOverride(item.id)
  else if (action === 'logs') store.go('logs')
  else requestProfileEdit(store, item.id, action === 'key')
}

const profileSheetOpen = ref(false)
const profileSheetQuery = ref('')
const switchingProfileId = ref<string | null>(null)
const sheetFailure = ref<{ id: string; reason: string } | null>(null)
const refreshedInSheet = ref(new Set<string>())
const sheetRefreshStatus = computed(() => {
  const map: Record<string, 'success' | 'error'> = {}
  for (const id of refreshedInSheet.value) {
    const update = store.profileUpdates[id]
    if (update?.state === 'failure') map[id] = 'error'
    if (update?.state === 'success' && !recovery.value[id]?.reason) map[id] = 'success'
  }
  return map
})

const pickerGroupName = ref<string | null>(null)
const pickerAnchor = ref<AnchorBox | null>(null)
const pickerGroup = computed(() =>
  pickerGroupName.value ? store.nodeIndex.value.byName.get(pickerGroupName.value) ?? null : null,
)
const welcomeDragging = ref(false)

function openNodePicker(groupName: string, event?: MouseEvent) {
  const el = event?.currentTarget instanceof HTMLElement ? event.currentTarget : null
  if (el) {
    const r = el.getBoundingClientRect()
    pickerAnchor.value = { top: r.top, bottom: r.bottom, left: r.left, right: r.right, width: r.width, height: r.height }
  } else {
    pickerAnchor.value = null
  }
  pickerGroupName.value = groupName
}

function closeNodePicker() {
  pickerGroupName.value = null
  pickerAnchor.value = null
}

const orderedProfiles = computed(() => snap.value.profiles)

function profileHost(url?: string | null): string {
  if (!url) return ''
  try {
    return new URL(url).hostname
  } catch {
    return url
  }
}

const profileSheetTokens = computed(() => splitQueryTokens(profileSheetQuery.value))
const showProfileSheetSearch = computed(
  () => orderedProfiles.value.length > 1 || profileSheetQuery.value.trim().length > 0,
)
const filteredSheetProfiles = computed(() => {
  const tokens = profileSheetTokens.value
  if (!tokens.length) return orderedProfiles.value
  return orderedProfiles.value.filter((item) => matchesTokens(`${item.name} ${profileHost(item.source)}`, tokens))
})

function isEnablingProfile(id: string): boolean {
  return switchingProfileId.value === id || Boolean(store.busy[`enable:${id}`])
}

function isUpdatingProfile(id: string): boolean {
  return Boolean(store.busy[`update:${id}`])
}

const isSheetSwitching = computed(
  () => switchingProfileId.value !== null || snap.value.profiles.some((item) => Boolean(store.busy[`enable:${item.id}`])),
)

function sheetFailureFor(id: string): string | null {
  return sheetFailure.value?.id === id ? sheetFailure.value.reason : null
}

function openProfileSheet() {
  sheetFailure.value = null
  profileSheetQuery.value = ''
  refreshedInSheet.value.clear()
  profileSheetOpen.value = true
}

function closeProfileSheet() {
  if (isSheetSwitching.value) return
  profileSheetOpen.value = false
}

function refreshFromSheet(item: ProfileItem) {
  if (item.kind !== 'subscription' || isSheetSwitching.value || isUpdatingProfile(item.id)) return
  refreshedInSheet.value.add(item.id)
  void store.update(item.id)
}

function sheetInitialFocus(): HTMLElement | null | undefined {
  if (typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true) {
    return undefined
  }
  const currentId = profile.value?.id ?? orderedProfiles.value[0]?.id
  if (!currentId) return undefined
  return document.querySelector<HTMLElement>(`[data-testid="sheet-profile-${CSS.escape(currentId)}"]`)
}

async function switchFromSheet(target: ProfileItem) {
  if (isSheetSwitching.value) return
  if (target.current) {
    sheetFailure.value = null
    profileSheetOpen.value = false
    return
  }
  switchingProfileId.value = target.id
  sheetFailure.value = null
  try {
    const result = await store.enable(target.id)
    const after = result?.profiles.find((item) => item.id === target.id)
    const succeeded = Boolean(
      result && result.active_id === target.id && after?.current && !after.failure && !after.override_error,
    )
    if (succeeded) {
      sheetFailure.value = null
      profileSheetOpen.value = false
      return
    }
    const reason =
      after?.failure ||
      after?.override_error ||
      (result ? result.failure || result.notice || result.input_error : null) ||
      store.lastRunError.value ||
      tr('配置未能启用')
    sheetFailure.value = { id: target.id, reason }
  } finally {
    switchingProfileId.value = null
  }
}

function addFromSheet() {
  if (isSheetSwitching.value) return
  profileSheetOpen.value = false
  store.adding.value = true
}
function manageFromSheet() {
  if (isSheetSwitching.value) return
  profileSheetOpen.value = false
  store.go('profiles')
}

const allowWelcomeDrag = computed(() => desktop.value && !props.compact)

function onWelcomeDragOver() {
  if (!allowWelcomeDrag.value) return
  welcomeDragging.value = true
}

function onWelcomeDragLeave(event: DragEvent) {
  const current = event.currentTarget as HTMLElement | null
  const next = event.relatedTarget as Node | null
  if (current && next && current.contains(next)) return
  welcomeDragging.value = false
}

function onWelcomeDrop(event: DragEvent) {
  welcomeDragging.value = false
  if (!allowWelcomeDrag.value) return
  void importFile(event.dataTransfer?.files?.[0])
}

const fileInput = ref<HTMLInputElement | null>(null)

function onWelcomeFile(event: Event) {
  const input = event.target as HTMLInputElement
  void importFile(input.files?.[0])
  input.value = ''
}

async function importFile(file: File | undefined) {
  if (!file || store.busy.add) return
  const before = snap.value.profiles.length
  await store.addLocal(file.name.replace(/\.(ya?ml|txt)$/i, ''), await file.text())
  if (snap.value.profiles.length > before) {
    store.toast(tr('已导入 {0}', { 0: file.name }), 'success')
    const added = snap.value.profiles[snap.value.profiles.length - 1]
    if (!snap.value.active_id && added) void store.enable(added.id)
  }
}

/** Phones scan with the system camera; desktops read codes from an image in the add dialog. */
const canScan = computed(() => store.isAndroid.value || store.isIos.value || canScanNativeQr())
const scanning = ref(false)

async function scanQr() {
  if (scanning.value) return
  scanning.value = true
  try {
    const outcome = await importQrFromCamera()
    if (outcome.status === 'cancelled') return
    if (outcome.status !== 'ok') {
      const reason = outcome.status === 'denied' ? tr('未获得相机权限，请在系统设置中允许访问相机，或改为从图片识别')
        : outcome.status === 'unavailable' ? tr('当前设备不支持相机扫码，请改为从图片识别')
          : outcome.status === 'unsupported' ? tr('二维码内容不是受支持的订阅链接或节点分享链接')
            : tr('没有识别到二维码')
      store.toast(reason, 'error')
      return
    }
    if (outcome.route.kind === 'nodes') {
      if (!store.customNodesVisible.value) await store.setCustomNodesFeatureEnabled(true)
      store.customNodeImportRequest.value = outcome.route.raw
      store.go('profiles')
      return
    }
    const link = outcome.route.kind === 'install-link' ? outcome.route.raw
      : `billow://install-config?url=${encodeURIComponent(outcome.route.url)}`
    const result = await store.stageInstallLink(link)
    if (result?.input_error) store.toast(tr(result.input_error), 'error')
  } finally {
    scanning.value = false
  }
}

/** Fallback quota parsed from subscription info pseudo-nodes when HTTP subscription-userinfo header is absent (shared with ProfilesView). */
const infoNodeQuota = computed(() => parseInfoNodeQuota(profile.value, store.nodeCatalog.value))
const expireSeconds = computed(() => resolveProfileExpireSeconds(profile.value, infoNodeQuota.value))
const expireDays = ref<number | null>(null)
watch(expireSeconds, (expire, _, onCleanup) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  function refresh() {
    const now = Date.now()
    expireDays.value = expire == null ? null : daysLeft(expire, now)
    if (expire == null || expire * 1000 <= now) return
    const day = 86_400_000
    timer = setTimeout(refresh, (expire * 1000 - now) % day || day)
  }
  refresh()
  onCleanup(() => clearTimeout(timer))
}, { immediate: true })

function planDate(seconds: number): string {
  return new Intl.DateTimeFormat(locale.value === 'en' ? 'en-US' : 'zh-CN', {
    month: locale.value === 'en' ? 'short' : 'long',
    day: 'numeric',
    year: daysLeft(seconds) > 300 ? 'numeric' : undefined,
  }).format(new Date(seconds * 1000))
}

const plan = computed<{
  label: string
  value: string
  note: string
  tone: '' | 'warn' | 'danger'
  title: string
  percent: number | null
} | null>(() => {
  if (!isModuleVisible('plan')) return null
  const item = profile.value
  if (!item) return null
  const info = infoNodeQuota.value
  const headerPercent = usagePercent(item.used, item.total)
  const percent = headerPercent ?? info?.usage?.percent ?? null
  const days = expireDays.value
  if (percent == null && !info?.remaining && days == null) return null

  let label = tr('订阅余量')
  let value = tr('不限流量')
  let total = ''
  let title = ''
  if (headerPercent != null) {
    value = formatBytes(Math.max(0, item.total! - item.used!))
    total = formatBytes(item.total)
    title = tr('已用 {0} / {1}（{2}%）', { 0: formatBytes(item.used), 1: total, 2: Math.round(headerPercent) })
  } else if (info?.remaining) {
    value = info.remaining.value
    total = info.usage?.total ?? ''
  } else if (info?.usage) {
    label = tr('订阅用量')
    value = `${info.usage.used} / ${info.usage.total}`
  }

  const lastDay = (expireSeconds.value ?? 0) - (item.expire ? 0 : 1)
  const low = lowQuotaMessage(percent)
  const ending = days == null ? ''
    : days < 0 ? tr('已过期')
      : days <= 1 ? tr('1 天内到期')
        : days <= 7 ? tr('剩 {0} 天到期', { 0: days })
          : tr('{0}到期', { 0: planDate(lastDay) })
  const reset = info?.resetDays ? resetDaysText(info.resetDays.value) : ''
  return {
    label,
    value,
    note: [low, ending, reset].filter(Boolean).join(tr('，')) || (total ? tr('共 {0}', { 0: total }) : ''),
    tone: (percent ?? 0) >= 98 || (days ?? 0) < 0 ? 'danger' : low || (days != null && days <= 7) ? 'warn' : '',
    title,
    percent,
  }
})

const failureText = computed(() => store.lastActionError.value)
const failureSettingsAction = computed<{ label: string; tab: 'network' | 'tun'; focus?: string } | null>(() => {
  if (!failureText.value) return null
  const hint = snap.value.failure_hint
  if (hint === 'port') return { get label() { return tr('更换端口') }, tab: 'network', focus: 'mixed-port' }
  if (hint === 'tun') return { get label() { return tr('TUN 设置') }, tab: 'tun' }
  return null
})

const profileFailure = computed(() => {
  const current = currentRecovery.value
  if (!current?.reason) return null
  if (current.action === 'retry' && failureText.value && tr(failureText.value) === tr(current.reason)) return null
  return current
})
const exitGuardAlerts = computed(() =>
  desktop.value && !serverMode.value ? store.exitGuard.value.status.bannerAlerts : [],
)
const topExitGuardAlert = computed(() => exitGuardAlerts.value[0] ?? null)
const topExitGuardPrimaryAdopt = computed(() => {
  const alert = topExitGuardAlert.value
  if (!alert || !alert.canAdoptBaseline || !alert.violations.length) return false
  return alert.violations.every(
    (v) => v.kind === 'drift_country_changed' || v.kind === 'drift_ip_changed',
  )
})

type NoticeId = 'kill-switch' | 'exit-guard' | 'failure' | 'profile' | 'override' | 'sync'
const notices = computed<NoticeId[]>(() => {
  const own = store.hasProfiles.value
  const active: [NoticeId, boolean][] = [
    ['kill-switch', store.killSwitchBlock.value.blocking],
    ['exit-guard', Boolean(topExitGuardAlert.value)],
    ['failure', own && Boolean(failureText.value)],
    ['profile', own && Boolean(profileFailure.value)],
    ['override', own && Boolean(profile.value?.override_error)],
    ['sync', hasSyncConflict.value],
  ]
  return active.filter(([, on]) => on).map(([id]) => id)
})
const NOTICE_LIMIT = 2
const showAllNotices = ref(false)
const foldedNoticeCount = computed(() => Math.max(0, notices.value.length - NOTICE_LIMIT))
const shownNotices = computed(() => new Set(showAllNotices.value ? notices.value : notices.value.slice(0, NOTICE_LIMIT)))
watch(foldedNoticeCount, (count) => { if (!count) showAllNotices.value = false })

const uptimeLabel = computed(() =>
  snap.value.connected && snap.value.kernel_uptime_secs != null ? uptimeText(snap.value.kernel_uptime_secs) : null,
)

const takeoverSummary = computed(() => {
  if (serverMode.value) {
    const scope = lanOn.value ? tr('局域网共享') : tr('仅本机代理')
    return snap.value.tun ? `${scope} · TUN` : scope
  }
  if (store.isAndroid.value || snap.value.packet_tunnel) return snap.value.vpn ? tr('VPN 已接管设备流量') : tr('VPN 未开启')
  const on: string[] = []
  if (snap.value.system_proxy) on.push(tr('系统代理'))
  if (snap.value.tun) on.push('TUN')
  return on.length ? tr('{0} 已开启', { 0: on.join(' · ') }) : tr('未接管系统流量')
})

const showDesktopTakeoverCard = computed(() => desktop.value && !snap.value.packet_tunnel)
const showRouteSummary = computed(
  () => !store.connectStage.value && (snap.value.kernel_running || connected.value) && !takeoverOn.value,
)
const showBareTakeoverActions = computed(
  () =>
    snap.value.kernel_running &&
    !takeoverOn.value &&
    !store.connecting.value &&
    (!showDesktopTakeoverCard.value || (!failureText.value && !connected.value)),
)

const proxyDetail = computed(() => {
  const sp = snap.value.settings.system_proxy
  const host = sp.host.trim()
  const port = snap.value.mixed_port ?? snap.value.settings.mixed_port ?? 7890
  if (sp.mode === 'pac') {
    return host ? tr('PAC 自动分流 · {0}', { 0: host }) : tr('PAC 脚本自动分流')
  }
  if (host && host !== '127.0.0.1') {
    return `${host}:${port}`
  }
  return null
})

const tunSubtitle = computed(() => {
  const stack = snap.value.settings.tun.stack?.trim()
  return snap.value.tun && stack ? tr('{0} 栈 · 全局接管', { 0: stack.toUpperCase() }) : tr('虚拟网卡接管全部流量')
})

const heroEyebrow = computed(() => {
  if (store.connecting.value) return tr('请稍候')
  if (store.isIos.value || snap.value.packet_tunnel) return connected.value ? tr('VPN 已接管设备流量') : tr('VPN 未开启')
  if (!snap.value.kernel_running) return tr('代理未运行')
  if (store.isAndroid.value) {
    return snap.value.vpn ? tr('VPN 已接管设备流量') : tr('VPN 未开启 · 未接管设备流量')
  }
  if (takeoverOn.value) return takeoverSummary.value
  const port = snap.value.mixed_port
  return port ? tr('未接管系统流量 · 仅端口 {0} 可用', { 0: port }) : tr('未接管系统流量')
})

const eyebrowParts = computed(() => {
  const text = heroEyebrow.value
  const cut = store.isAndroid.value && showRouteSummary.value ? text.indexOf(' · ') + 3 : 0
  return cut > 3 ? { lead: text.slice(0, cut), text: text.slice(cut) } : { lead: '', text }
})

function speedParts(value: number | null | undefined): { value: string; unit: string } {
  const text = formatSpeed(value)
  const cut = text.lastIndexOf(' ')
  return cut > 0 ? { value: text.slice(0, cut), unit: text.slice(cut + 1) } : { value: text, unit: '' }
}

function uptimeText(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds))
  const days = Math.floor(total / 86_400)
  const hours = Math.floor((total % 86_400) / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  if (days > 0) return tr('{0} 天 {1} 时', { 0: days, 1: hours })
  if (hours > 0) return tr('{0} 时 {1} 分', { 0: hours, 1: minutes })
  return minutes > 0 ? tr('{0} 分', { 0: minutes }) : tr('不到 1 分')
}

const showStatsEntry = computed(() => trafficHistoryEnabled.value && !todayUsageOn.value)
const showPlanCard = computed(() => Boolean(plan.value || (isModuleVisible('plan') && snap.value.custom_profile_active)))
const showTodayCard = computed(() => Boolean(todayUsageOn.value && todaySummary.value))

type SummaryItemId = 'plan' | 'today_usage' | 'exit_ip' | 'tailscale' | 'stats'
type BentoBlock =
  | { kind: 'summary'; key: string; items: SummaryItemId[] }
  | { kind: 'websites'; key: 'websites' }
  | { kind: 'groups'; key: 'groups' }

/** Ordered Bento blocks below Hero, dynamically repacking visible summary cards with zero empty holes (R2, R4). */
const bentoBlocks = computed<BentoBlock[]>(() => {
  const blocks: BentoBlock[] = []
  let currentSummary: SummaryItemId[] = []
  const flushSummary = () => {
    if (!currentSummary.length) return
    blocks.push({ kind: 'summary', key: `summary-${currentSummary.join('-')}`, items: currentSummary })
    currentSummary = []
  }

  for (const id of homeLayout.value.order) {
    if (id === 'traffic' || id === 'runtime') continue
    if (id === 'today_usage') {
      if (isModuleVisible('today_usage') && showTodayCard.value) currentSummary.push('today_usage')
      else if (showStatsEntry.value) currentSummary.push('stats')
      continue
    }
    if (!isModuleVisible(id)) continue
    if (id === 'plan') {
      if (showPlanCard.value) currentSummary.push('plan')
    } else if (id === 'exit_ip') {
      if (showExitIpRow.value) currentSummary.push('exit_ip')
    } else if (id === 'tailscale') {
      if (tailscaleEntry.value) currentSummary.push('tailscale')
    } else if (id === 'websites') {
      flushSummary()
      blocks.push({ kind: 'websites', key: 'websites' })
    } else if (id === 'groups') {
      flushSummary()
      if (showGroupsSection.value) blocks.push({ kind: 'groups', key: 'groups' })
    }
  }
  flushSummary()
  return blocks
})

const groupNames = computed(() => new Set(store.nodeCatalog.value.map((group) => group.name)))

const choiceSource = computed(() => ({
  index: store.nodeIndex.value,
  results: store.testResults.value,
  times: store.testTimes.value,
  connected: snap.value.connected,
}))
const groupRows = computed(() => manualGroups.value.map((group) => ({
  group,
  choice: groupChoice(group, choiceSource.value),
  pinned: isGroupPinned(group.name),
})))

const primaryNode = computed(() => {
  const group = primaryGroup.value
  if (!group) return null
  const choice = groupChoice(group, choiceSource.value)
  const { delay, delayKind, failed, target, current } = choice
  return {
    group,
    choice,
    hops: choice.hops.length ? choice.hops : [group.name],
    delay: { text: delayText(delay, failed), tone: current ? delayTone(delay, failed) : 'none', delayKind, target },
    pinned: isGroupPinned(group.name),
  }
})
const primaryTesting = computed(() => {
  const node = primaryNode.value
  if (!node) return false
  if (store.activeTest.value?.group === node.group.name) return true
  const { target } = node.delay
  return Boolean(target && store.pendingTests.value.has(target))
})
function retestPrimaryNode() {
  const node = primaryNode.value
  if (!node || !canTest.value || store.testing.value) return
  const { target } = node.delay
  if (target) void store.testNode(target)
  else void store.testGroup(node.group.name)
}

/** Test and pin in one menu: a long press on touch screens, 更多操作 for the keyboard and screen readers. */
const groupMenu = ref({ open: false, group: '', x: 0, y: 0 })
const groupMenuItems = computed<MenuItem[]>(() => {
  const reason = !canTest.value ? tr('未连接') : store.testing.value ? tr('测速中') : undefined
  return [
    { id: 'test', label: tr('测试该组延迟'), icon: 'zap', disabled: Boolean(reason), reason, testId: 'home-group-menu-test' },
    { id: 'pin', label: isGroupPinned(groupMenu.value.group) ? tr('取消置顶') : tr('置顶'), icon: 'pin', testId: 'home-group-menu-pin' },
  ]
})
const groupMenuInfo = computed<MenuInfo[]>(() => {
  const { group: name } = groupMenu.value
  const group = store.nodeIndex.value.byName.get(name)
  return [{ id: 'group', text: name }, ...(group ? choiceInfo(group, groupChoice(group, choiceSource.value)) : [])]
})
function onGroupMenuSelect(item: MenuItem) {
  const name = groupMenu.value.group
  if (item.id === 'test') void store.testGroup(name)
  else togglePinGroup(name)
}

function openGroupMenu(group: string, point = { x: 0, y: 0 }) {
  groupMenu.value = { open: true, group, ...point }
}
function openGroupMenuAt(event: MouseEvent, group: string) {
  const { left, bottom } = (event.currentTarget as HTMLElement).getBoundingClientRect()
  openGroupMenu(group, { x: left, y: bottom + 4 })
}

let pressPoint = { x: 0, y: 0 }
const groupPress = useLongPress<string>((name) => openGroupMenu(name, pressPoint), { ignore: '.icon-btn' })
function groupPressHandlers(name: string) {
  return {
    pointerdown: (event: PointerEvent) => {
      if (event.pointerType === 'mouse') return
      pressPoint = { x: event.clientX, y: event.clientY }
      groupPress.start(event, name)
    },
    pointermove: groupPress.move,
    pointerup: groupPress.end,
    pointercancel: groupPress.end,
    pointerleave: groupPress.end,
    touchend: (event: TouchEvent) => { if (groupPress.consumeClick()) event.preventDefault() },
  }
}
function onGroupClick(name: string, event?: MouseEvent) {
  if (!groupPress.consumeClick()) openNodePicker(name, event)
}

function onPrimary() {
  if (!store.hasProfiles.value) {
    store.adding.value = true
    return
  }
  void store.toggleConnection()
}

function refreshCurrentSubscription() {
  const item = profile.value
  if (!item || item.kind !== 'subscription' || updateBusy.value) return
  void store.update(item.id)
}

function copyExitIp() {
  const ip = store.exitIp.value?.ip
  if (!ip) return
  void store.copyText(ip, tr('已复制出口 IP'))
}

function refreshExitIp() {
  if (!snap.value.connected || store.exitIpBusy.value) return
  void store.queryExitIp({ manual: true })
}
</script>

<template>
  <div class="page home">
    <PageHeader v-if="store.hasProfiles.value" class="home-title" :title="tr('首页')">
      <template #actions>
        <button
          type="button"
          class="home-profile-switch"
          :data-testid="compact ? 'mobile-profile-trigger' : 'home-profile-switch'"
          :aria-label="activeProfileLabel ? tr('当前配置：{0}，点击切换配置', { 0: activeProfileLabel }) : tr('选择配置')"
          :title="activeProfileLabel ? tr('当前配置：{0}（点击切换配置）', { 0: activeProfileLabel }) : undefined"
          @click="snap.profiles.length ? openProfileSheet() : store.go('profiles')"
        >
          <span class="home-profile-name">{{ activeProfileLabel ?? tr('选择配置') }}</span>
          <Icon name="chevron-down" :size="14" />
        </button>
        <button
          type="button"
          class="icon-btn sm home-customize-btn"
          :title="tr('自定义首页')"
          :aria-label="tr('自定义首页')"
          data-testid="home-customize-btn"
          @click="customizeOpen = true"
        >
          <Icon name="sliders" :size="15" />
        </button>
      </template>
    </PageHeader>

    <!-- What needs attention, one row each, above everything else (R2). -->
    <div v-if="notices.length" class="grouped-list-body home-notices">
      <div v-if="shownNotices.has('kill-switch')" class="home-notice error" role="alert" data-testid="kill-switch-banner">
        <Icon name="shield" :size="18" class="home-notice-icon" />
        <div class="home-notice-text">
          <strong>{{ tr('Kill Switch 正在阻断网络') }}</strong>
          <span class="kill-switch-reason">{{ store.killSwitchBlock.value.reason ? tr(store.killSwitchBlock.value.reason) : tr('内核异常退出，已阻断全部流量以防真实 IP 泄漏') }}</span>
        </div>
        <div class="home-notice-actions">
          <button
            type="button"
            class="btn sm"
            :disabled="Boolean(store.busy.restoreNetwork)"
            data-testid="kill-switch-restore"
            @click="store.restoreNetwork()"
          >{{ tr('恢复网络') }}</button>
        </div>
      </div>

      <div
        v-if="shownNotices.has('exit-guard') && topExitGuardAlert"
        class="home-notice"
        :class="topExitGuardAlert.severity === 'error' ? 'error' : 'warn'"
        role="alert"
        data-testid="exit-guard-banner"
      >
        <Icon name="shield" :size="18" class="home-notice-icon" />
        <div class="home-notice-text">
          <strong>
            {{ tr('出口风控告警：{0}', { 0: topExitGuardAlert.ruleName || topExitGuardAlert.ruleId }) }}
            <template v-if="exitGuardAlerts.length > 1">
              {{ tr('（共 {0} 项）', { 0: exitGuardAlerts.length }) }}
            </template>
          </strong>
          <span>{{ topExitGuardAlert.summary }}</span>
        </div>
        <div class="home-notice-actions">
          <button
            v-if="topExitGuardPrimaryAdopt"
            type="button"
            class="btn sm"
            :disabled="Boolean(store.busy.exitGuard)"
            data-testid="exit-guard-adopt-baseline"
            @click="store.exitGuardAdoptBaseline(topExitGuardAlert.ruleId)"
          >{{ tr('采纳基线') }}</button>
          <button
            v-else
            type="button"
            class="btn sm"
            :disabled="Boolean(store.busy.exitGuard)"
            data-testid="exit-guard-pause-30m"
            @click="store.exitGuardPause(topExitGuardAlert.ruleId, 1800)"
          >{{ tr('暂停 30 分钟') }}</button>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="exit-guard-open"
            @click="store.go({ page: 'diagnostics' })"
          >{{ tr('查看详情') }}</button>
        </div>
      </div>

      <template v-if="store.hasProfiles.value">
        <div v-if="shownNotices.has('failure') && failureText" class="home-notice error" role="alert" data-testid="home-failure">
          <Icon name="alert" :size="18" class="home-notice-icon" />
          <div class="home-notice-text"><strong>{{ tr(failureText) }}</strong></div>
          <div class="home-notice-actions">
            <button
              v-if="failureSettingsAction"
              type="button"
              class="btn sm"
              data-testid="failure-open-settings"
              @click="store.openSettings(failureSettingsAction.tab, failureSettingsAction.focus)"
            >{{ failureSettingsAction.label }}</button>
            <button v-if="store.lastFailedAction.value" type="button" class="btn sm" data-testid="retry" @click="store.retryLastAction()">{{ tr('重试') }}</button>
            <button v-if="!connected && snap.kernel_running" type="button" class="btn ghost sm" data-testid="stop-failed-session" :disabled="store.connecting.value" @click="store.disconnect()">{{ tr('停止') }}</button>
            <button type="button" class="btn ghost sm" data-testid="failure-troubleshoot" @click="store.openTroubleshooting()">{{ tr('连接排障') }}</button>
            <button type="button" class="btn ghost sm" @click="store.go('logs')">{{ tr('查看日志') }}</button>
          </div>
        </div>

        <div v-if="shownNotices.has('profile') && profile && profileFailure" class="home-notice warn" role="alert" data-testid="home-profile-failure">
          <Icon name="alert" :size="18" class="home-notice-icon" />
          <div class="home-notice-text">
            <strong>{{ profile.kind === 'subscription' ? tr('订阅更新失败') : tr('配置加载失败') }}</strong>
            <span>{{ tr(profileFailure.reason ?? '') }}</span>
            <span v-if="profile.kind === 'subscription'" :title="profileFailure.attempt">{{ profileFailure.version }} · {{ profileFailure.success }}</span>
          </div>
          <div class="home-notice-actions">
            <button
              v-if="profile.kind !== 'subscription'"
              type="button"
              class="btn sm"
              data-testid="home-profile-open"
              @click="store.go('profiles')"
            >{{ tr('查看配置') }}</button>
            <button
              v-else-if="!(profile.override_error && profileFailure.action === 'override')"
              type="button"
              class="btn sm"
              :disabled="updateBusy"
              :aria-busy="updateBusy || undefined"
              :data-testid="`home-profile-${profileFailure.action}`"
              @click="recover(profile)"
            >
              <span v-if="updateBusy" class="spinner xs" aria-hidden="true" />
              {{ updateBusy ? tr('更新中') : profileFailure.label }}
            </button>
          </div>
        </div>

        <div v-if="shownNotices.has('override') && profile?.override_error" class="home-notice warn" role="alert" data-testid="home-override-error">
          <Icon name="alert" :size="18" class="home-notice-icon" />
          <div class="home-notice-text">
            <strong>{{ tr('覆写没有生效') }}</strong>
            <span>{{ tr(profile.override_error) }}</span>
          </div>
          <div class="home-notice-actions">
            <button type="button" class="btn sm" data-testid="home-override-fix" @click="openProfileOverride(profile.id)">{{ tr('修改覆写') }}</button>
          </div>
        </div>
      </template>

      <div v-if="shownNotices.has('sync')" class="home-notice warn" role="status" data-testid="home-sync-conflict">
        <Icon name="alert" :size="18" class="home-notice-icon" />
        <div class="home-notice-text">
          <strong>{{ tr('云同步有冲突') }}</strong>
          <span>{{ syncConflictDevice ? tr('「{0}」上的内容与本机不同，自动同步已暂停', { 0: syncConflictDevice }) : tr('云端内容与本机不同，自动同步已暂停') }}</span>
        </div>
        <div class="home-notice-actions">
          <button type="button" class="btn sm" data-testid="home-sync-conflict-open" @click="store.openSettings('backup', 'webdav-auto-sync')">{{ tr('前往处理') }}</button>
        </div>
      </div>

      <button
        v-if="foldedNoticeCount"
        type="button"
        class="home-notices-more"
        :aria-expanded="showAllNotices"
        data-testid="home-notices-more"
        @click="showAllNotices = !showAllNotices"
      >
        {{ showAllNotices ? tr('收起') : tr('另有 {0} 项', { 0: foldedNoticeCount }) }}
        <Icon name="chevron-down" :size="14" />
      </button>
    </div>

    <section
      v-if="!store.hasProfiles.value"
      class="home-welcome"
      :class="{ over: welcomeDragging && allowWelcomeDrag }"
      data-testid="welcome"
      @dragover.prevent="onWelcomeDragOver"
      @dragleave="onWelcomeDragLeave"
      @drop.prevent="onWelcomeDrop"
    >
      <BrandMark size="lg" />
      <h1 class="home-welcome-title" data-testid="status">{{ tr('欢迎使用 Billow') }}</h1>
      <p class="home-welcome-hint" data-testid="import-hint">
        {{ allowWelcomeDrag ? tr('粘贴订阅链接，或拖入 Clash / Mihomo YAML 文件。') : tr('粘贴订阅链接，或选择 Clash / Mihomo YAML 文件。') }}
      </p>
      <div class="home-welcome-actions">
        <button type="button" class="btn primary" data-testid="power" @click="store.adding.value = true">{{ tr('粘贴链接') }}</button>
        <button type="button" class="btn" :disabled="Boolean(store.busy.add)" data-testid="welcome-file" @click="fileInput?.click()">{{ tr('选择文件') }}</button>
        <button v-if="canScan" type="button" class="btn" :disabled="scanning" data-testid="welcome-scan" @click="scanQr">{{ tr('扫码') }}</button>
      </div>
      <input ref="fileInput" type="file" accept=".yaml,.yml,.txt" hidden data-testid="welcome-file-input" @change="onWelcomeFile" />
    </section>

    <div v-else class="home-grid">
      <!-- Fixed Core Bento Hero: Dual-column on wide screens (>= 960px), stacked on narrow/mobile (R1, R2, R3). -->
      <section
        class="home-connect"
        :class="[heroAtmosphere, status.tone, { bare, 'solo-hero': !showHeroTelemetryPane }]"
        data-testid="home-status"
      >
        <div class="home-control-center home-hero-card" :class="[heroAtmosphere, status.tone, { bare }]" data-testid="home-hero">
          <div class="home-state">
            <div class="home-status-head">
              <span class="home-status-dot" aria-hidden="true" />
              <h2 class="home-status-word" data-testid="status" aria-live="polite">{{ status.word }}</h2>
            </div>
            <div class="home-action" data-testid="home-action">
              <button
                type="button"
                class="home-power"
                :class="status.tone === 'pending' ? 'pending' : connected ? 'on' : 'off'"
                :disabled="status.tone === 'pending'"
                :aria-busy="status.tone === 'pending' || undefined"
                data-testid="power"
                @click="onPrimary"
              >
                <span v-if="status.tone === 'pending'" class="spinner sm" aria-hidden="true" data-testid="connect-spinner" />
                <Icon v-else name="power" :size="15" class="home-power-icon" />
                <span class="connect-label" :class="{ 'sr-only': status.tone === 'pending' }">{{ connectLabel }}</span>
              </button>
            </div>
            <!-- Fixed one-line height in every state so controls below never jump (R1, R2). -->
            <div class="home-status-line" :data-testid="bare ? 'takeover-hint' : undefined">
              <span v-if="store.connectStage.value" class="home-status-text" role="status">{{ store.connectStage.value }}</span>
              <span :class="showRouteSummary ? 'home-status-text' : 'sr-only'" data-testid="hero-eyebrow"><span v-if="eyebrowParts.lead" class="sr-only">{{ eyebrowParts.lead }}</span>{{ eyebrowParts.text }}</span>
              <span v-if="uptimeLabel && !store.connectStage.value && !showRouteSummary" class="tabular" data-testid="runtime-uptime">{{ uptimeLabel }}</span>
              <span
                v-if="sessionTotalCompact && (compact || !showRuntimeModule) && !store.connectStage.value && !showRouteSummary"
                class="home-session tabular"
                data-testid="hero-session-total"
              >{{ sessionTotalCompact }}</span>
              <button
                v-if="wifiSceneActive && !store.connectStage.value"
                type="button"
                class="home-scene"
                :title="`${tr('Wi-Fi 场景已生效')} · ${wifiSceneDetail}`"
                data-testid="home-wifi-scene-badge"
                @click="store.openSettings('network', 'wifi-scene')"
              >
                <Icon name="wifi" :size="14" />
                <span class="sr-only">{{ `${tr('Wi-Fi 场景已生效')} · ` }}</span>
                <span :class="showRouteSummary ? 'sr-only' : 'home-scene-text'">{{ wifiSceneDetail }}</span>
              </button>
              <span v-if="showBareTakeoverActions" class="home-bare-actions" data-testid="hero-bare-actions">
                <button
                  v-if="store.isAndroid.value"
                  type="button"
                  class="link-btn"
                  :disabled="store.connecting.value"
                  data-testid="hero-enable-vpn"
                  @click="store.connect()"
                >{{ tr('启用') }} VPN</button>
                <template v-else-if="!showDesktopTakeoverCard">
                  <button
                    type="button"
                    class="link-btn"
                    :disabled="Boolean(store.busy.proxy)"
                    :aria-busy="Boolean(store.busy.proxy) || undefined"
                    data-testid="hero-enable-proxy"
                    @click="store.setSystemProxy(true)"
                  >{{ tr('启用系统代理') }}</button>
                  <button
                    type="button"
                    class="link-btn"
                    :disabled="Boolean(store.busy.tun)"
                    :aria-busy="Boolean(store.busy.tun) || undefined"
                    data-testid="hero-enable-tun"
                    @click="store.setTun(true)"
                  >{{ tr('启用 TUN') }}</button>
                </template>
                <button v-if="!failureText && !connected" type="button" class="link-btn" data-testid="stop-bare-kernel" @click="store.disconnect()">{{ tr('停止') }}</button>
              </span>
            </div>
          </div>

          <div v-if="primaryNode && snap.mode !== 'direct'" class="home-node-row">
            <button
              type="button"
              class="home-node"
              data-testid="hero-node-pill"
              :title="tr('点击切换「{0}」节点', { 0: primaryNode.group.name })"
              v-on="groupPressHandlers(primaryNode.group.name)"
              @click="onGroupClick(primaryNode.group.name, $event)"
            >
              <GroupMark
                :name="primaryNode.group.name"
                :type="primaryNode.group.group_type"
                :icon="primaryNode.group.icon"
                :size="30"
                class="home-node-mark"
              />
              <span class="home-node-text">
                <ChainPath class="home-node-name" :hops="primaryNode.hops" :groups="groupNames" fold :exit-only="compact" />
                <span class="home-node-kicker">
                  <span :class="{ 'sr-only': primaryNode.group.now }">{{ tr('当前节点') }}</span>
                  <span v-if="primaryNode.group.now" class="home-node-group">{{ primaryNode.group.name }}</span>
                </span>
              </span>
              <span class="home-node-slot">
                <span
                  v-if="primaryNode.delay.tone !== 'none'"
                  class="delay home-node-delay tabular"
                  :class="primaryNode.delay.tone"
                  :title="primaryNode.delay.delayKind === 'tcping' ? tr('TCPing 握手延迟：{0}', { 0: primaryNode.delay.text }) : undefined"
                >
                  <span v-if="primaryNode.delay.delayKind === 'tcping'" class="home-delay-kind">TCP</span>
                  {{ primaryNode.delay.text }}
                </span>
              </span>
              <Icon name="chevron-right" :size="16" class="home-chevron" />
            </button>
            <button
              type="button"
              class="icon-btn sm home-more home-node-more"
              :title="tr('更多操作')"
              :aria-label="`${primaryNode.group.name} · ${tr('更多操作')}`"
              aria-haspopup="menu"
              :aria-expanded="groupMenu.open && groupMenu.group === primaryNode.group.name"
              data-testid="home-primary-more"
              @click="openGroupMenuAt($event, primaryNode.group.name)"
            >
              <Icon name="more" :size="15" />
            </button>
            <span v-if="!compact && (canTest || primaryNode.pinned)" class="home-node-actions">
              <button
                v-if="canTest"
                type="button"
                class="icon-btn sm home-reveal"
                :disabled="store.testing.value"
                :aria-busy="primaryTesting || undefined"
                :title="tr('重测当前节点延迟')"
                :aria-label="tr('重测当前节点延迟')"
                data-testid="home-retest-primary"
                @click="retestPrimaryNode"
              >
                <span v-if="primaryTesting" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="zap" :size="14" />
              </button>
              <button
                v-if="primaryNode.pinned"
                type="button"
                class="icon-btn sm home-reveal group-pin-btn active"
                aria-pressed="true"
                :aria-label="tr('取消置顶')"
                :title="tr('取消置顶')"
                :data-testid="`pin-group-${primaryNode.group.name}`"
                @click="togglePinGroup(primaryNode.group.name)"
              >
                <Icon name="pin" :size="14" />
              </button>
            </span>
          </div>
          <div v-else class="home-node-row home-node-note">
            <template v-if="snap.mode === 'direct'">
              <span>{{ tr('当前直连出站 · 不经过代理节点') }}</span>
              <button type="button" class="link-btn" :disabled="modeBusy" data-testid="home-switch-rule" @click="store.setMode('rule')">{{ tr('切回规则模式') }}</button>
            </template>
            <span v-else-if="!activeProfileLabel && !snap.profiles.length && snap.custom_nodes.nodes.length" data-testid="home-custom-only-hint">{{ tr('当前有 {0} 个自建节点，点击连接即可启用纯自建模式', { 0: snap.custom_nodes.nodes.length }) }}</span>
            <span v-else-if="!activeProfileLabel">{{ tr('选择一份配置后即可开启代理') }}</span>
            <span v-else>{{ snap.nodes_notice ? tr(snap.nodes_notice) : tr('这份配置没有可手动选择的代理组') }}</span>
          </div>

          <div class="home-controls" data-testid="control-card">
            <div class="home-mode" data-testid="mode-card">
              <div data-testid="mode-segmented">
                <Segmented
                  :model-value="snap.mode"
                  :options="modeOptions"
                  :label="tr('出站模式')"
                  :disabled="modeBusy"
                  block
                  @update:model-value="store.setMode"
                />
              </div>
              <p class="sr-only" aria-live="polite" data-testid="mode-hint">{{ modeBusy ? tr('切换中…') : '' }}</p>
            </div>

            <div v-if="showDesktopTakeoverCard" class="home-takeover" :class="{ web: serverMode }" data-testid="takeover-card">
              <div v-if="serverMode" class="home-takeover-cell" :class="{ on: lanOn }" data-testid="web-lan">
                <button
                  type="button"
                  class="home-takeover-label"
                  :title="tr('网络设置')"
                  :aria-label="`${tr('局域网共享')} · ${tr('网络设置')}`"
                  data-testid="lan-settings-link"
                  @click="store.openSettings('network', 'allow-lan')"
                >{{ tr('局域网共享') }}</button>
                <Toggle
                  :model-value="lanOn"
                  :busy="store.busy.settings"
                  :label="tr('局域网共享')"
                  data-testid="toggle-lan"
                  @update:model-value="(on) => store.saveSettings({ allow_lan: on })"
                />
              </div>
              <div v-else class="home-takeover-cell" :class="{ on: snap.system_proxy }" data-testid="takeover-tile-proxy">
                <button
                  type="button"
                  class="home-takeover-label"
                  :title="tr('系统代理设置')"
                  :aria-label="[tr('系统代理设置'), proxyDetail].filter(Boolean).join(' · ')"
                  data-testid="proxy-settings-link"
                  @click="store.openSettings('proxy')"
                >
                  <span>{{ tr('系统代理') }}</span>
                  <span v-if="proxyDetail" class="home-takeover-sub" :title="proxyDetail">{{ proxyDetail }}</span>
                </button>
                <Toggle
                  :model-value="snap.system_proxy"
                  :busy="store.busy.proxy"
                  :label="tr('系统代理')"
                  :title="proxyDetail || tr('浏览器与常规应用')"
                  data-testid="toggle-proxy"
                  @update:model-value="store.setSystemProxy"
                />
              </div>
              <div class="home-takeover-cell" :class="{ on: snap.tun }" data-testid="takeover-tile-tun">
                <button
                  type="button"
                  class="home-takeover-label"
                  :title="tr('TUN 设置')"
                  :aria-label="tr('TUN 设置')"
                  data-testid="tun-settings-link"
                  @click="store.openSettings('tun')"
                >TUN</button>
                <Toggle
                  :model-value="snap.tun"
                  :busy="store.busy.tun"
                  :label="tr('TUN 模式')"
                  :title="tunSubtitle"
                  data-testid="toggle-tun"
                  @update:model-value="store.setTun"
                />
              </div>
              <div v-if="serverMode" class="home-lan">
                <button
                  v-if="lanEndpoint && connected"
                  type="button"
                  class="link-btn"
                  :title="tr('复制局域网代理地址')"
                  data-testid="web-lan-copy"
                  @click="store.copyText(lanEndpoint, tr('已复制局域网代理地址'))"
                >{{ lanEndpoint }} <Icon name="copy" :size="11" /></button>
                <span v-else-if="!lanOn">{{ tr('仅本机代理') }}</span>
              </div>
            </div>
          </div>
        </div>

        <!-- Right Bento Telemetry & Runtime Card (R2, R3): live chart & metrics when connected; calm standby on desktop when idle. -->
        <template v-if="showHeroTelemetryPane">
          <div v-if="snap.connected" class="home-telemetry home-telemetry-card" data-testid="home-telemetry">
            <div class="home-telemetry-head">
              <div v-if="showTrafficModule" class="home-rates-values" data-testid="rates">
                <span class="home-rate">
                  <span class="rate-label"><Icon name="down" :size="12" class="rate-icon down" />{{ tr('下载') }}</span>
                  <span class="home-rate-value tabular">{{ speedParts(snap.download).value }}<small>{{ speedParts(snap.download).unit }}</small></span>
                </span>
                <span class="home-rate">
                  <span class="rate-label"><Icon name="up" :size="12" class="rate-icon up" />{{ tr('上传') }}</span>
                  <span class="home-rate-value tabular">{{ speedParts(snap.upload).value }}<small>{{ speedParts(snap.upload).unit }}</small></span>
                </span>
              </div>
              <span v-else class="home-telemetry-title">{{ tr('运行概览') }}</span>
              <button
                type="button"
                class="home-live-link"
                :title="tr('查看实时连接')"
                data-testid="home-active-connections"
                @click="store.go('connections')"
              >
                <span class="tabular">{{ tr('{0} 连接', { 0: snap.connection_total }) }}</span>
                <Icon name="chevron-right" :size="13" />
              </button>
            </div>

            <template v-for="part in heroTelemetryOrder" :key="part">
              <div v-if="part === 'traffic'" class="home-chart" data-testid="traffic-card">
                <TrafficChart
                  :up="store.traffic.value.up"
                  :down="store.traffic.value.down"
                  :height="compact ? 56 : 82"
                  :samples="store.trafficSamples.value"
                  :live="{ up: snap.upload, down: snap.download }"
                />
              </div>

              <div v-else-if="part === 'runtime'" class="home-runtime-strip" data-testid="home-runtime-card">
                <button
                  type="button"
                  class="home-runtime-metric clickable"
                  :title="tr('查看实时连接')"
                  data-testid="runtime-connections"
                  @click="store.go('connections')"
                >
                  <span class="home-runtime-label">{{ tr('活跃连接') }}</span>
                  <span class="home-runtime-value tabular">{{ snap.connection_total }}</span>
                </button>
                <button
                  v-if="sessionTraffic"
                  type="button"
                  class="home-runtime-metric clickable"
                  :title="tr('查看实时连接')"
                  data-testid="runtime-session-traffic"
                  @click="store.go('connections')"
                >
                  <span class="home-runtime-label">{{ tr('本次流量') }}</span>
                  <span class="home-runtime-value tabular">↓ {{ formatBytes(sessionTraffic.download) }} / ↑ {{ formatBytes(sessionTraffic.upload) }}</span>
                </button>
                <div v-if="snap.kernel_memory != null" class="home-runtime-metric" data-testid="runtime-memory">
                  <span class="home-runtime-label">{{ tr('内核内存') }}</span>
                  <span class="home-runtime-value tabular">{{ formatBytes(snap.kernel_memory) }}</span>
                </div>
                <div v-if="runningEngineLabel" class="home-runtime-metric engine" data-testid="runtime-engine">
                  <span class="home-runtime-label">{{ tr('运行内核') }}</span>
                  <span class="home-runtime-value">{{ runningEngineLabel }}</span>
                </div>
              </div>
            </template>
          </div>
          <div v-else class="home-telemetry-card idle" data-testid="home-telemetry-idle" aria-hidden="true">
            <div class="home-idle">
              <span class="home-idle-icon"><Icon name="activity" :size="20" /></span>
              <span class="home-idle-title">{{ tr('实时流量待机') }}</span>
              <span class="home-idle-sub">{{ tr('连接后显示双色流量图与运行指标') }}</span>
            </div>
          </div>
        </template>
      </section>

      <!-- Mobile 4-slot high-frequency direct navigation bar (R7): >= 44px touch targets, one tap from Home. -->
      <nav v-if="compact" class="home-mobile-shortcuts" :aria-label="tr('快捷入口')" data-testid="home-mobile-shortcuts">
        <button
          type="button"
          class="home-shortcut-tile"
          data-testid="mobile-shortcut-connections"
          @click="store.go('connections')"
        >
          <span class="home-shortcut-icon">
            <Icon name="activity" :size="18" />
            <span v-if="connected && snap.connection_total > 0" class="home-shortcut-badge tabular" data-testid="mobile-shortcut-conn-badge">{{ snap.connection_total > 99 ? '99+' : snap.connection_total }}</span>
          </span>
          <span class="home-shortcut-label">{{ tr('连接') }}</span>
        </button>
        <button
          type="button"
          class="home-shortcut-tile"
          data-testid="mobile-shortcut-rules"
          @click="store.go('rules')"
        >
          <span class="home-shortcut-icon"><Icon name="route" :size="18" /></span>
          <span class="home-shortcut-label">{{ tr('规则') }}</span>
        </button>
        <button
          type="button"
          class="home-shortcut-tile"
          data-testid="mobile-shortcut-logs"
          @click="store.go('logs')"
        >
          <span class="home-shortcut-icon"><Icon name="terminal" :size="18" /></span>
          <span class="home-shortcut-label">{{ tr('流量日志') }}</span>
        </button>
        <button
          type="button"
          class="home-shortcut-tile"
          data-testid="mobile-shortcut-diagnostics"
          @click="store.go('diagnostics')"
        >
          <span class="home-shortcut-icon"><Icon name="locate" :size="18" /></span>
          <span class="home-shortcut-label">{{ tr('诊断') }}</span>
        </button>
      </nav>

      <!-- Adaptive Bento modules rendered in user-configured order (R2, R4, R5, R6). -->
      <template v-for="block in bentoBlocks" :key="block.key">
        <section v-if="block.kind === 'summary'" class="home-info" :aria-label="tr('用量')">
          <template v-for="item in block.items" :key="item">
            <!-- Subscription plan card with embedded progress bar & quick refresh (R2) -->
            <div v-if="item === 'plan' && plan" class="home-info-card" data-testid="profile-card">
              <button
                type="button"
                class="home-info-hit"
                :title="plan.title || undefined"
                @click="store.go('profiles')"
              >
                <span class="home-info-head">
                  <span class="home-info-label">{{ plan.label }}<span class="sr-only"> · {{ profile?.name }}</span></span>
                  <span v-if="plan.percent != null" class="home-info-pct tabular" :class="plan.tone">{{ Math.round(plan.percent) }}%</span>
                </span>
                <span class="home-info-value tabular" data-testid="home-plan-value">{{ plan.value }}</span>
                <span
                  v-if="plan.percent != null"
                  class="home-plan-bar"
                  role="progressbar"
                  :aria-label="tr('订阅流量用量')"
                  aria-valuemin="0"
                  aria-valuemax="100"
                  :aria-valuenow="Math.round(plan.percent)"
                  data-testid="home-plan-bar"
                >
                  <span
                    :style="{ width: `${plan.percent > 0 ? Math.max(plan.percent, 1.5) : 0}%` }"
                    :class="plan.tone"
                  />
                </span>
                <span class="home-info-note" :class="plan.tone" data-testid="home-plan-note">{{ plan.note }}</span>
              </button>
              <button
                v-if="profile?.kind === 'subscription'"
                type="button"
                class="icon-btn sm home-card-action home-reveal"
                :disabled="updateBusy"
                :aria-busy="updateBusy || undefined"
                :title="updateBusy ? tr('更新中') : tr('更新订阅')"
                :aria-label="tr('更新订阅')"
                data-testid="home-plan-refresh"
                @click.stop="refreshCurrentSubscription"
              >
                <span v-if="updateBusy" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="refresh" :size="13" />
              </button>
            </div>
            <div v-else-if="item === 'plan' && snap.custom_profile_active" class="home-info-card" data-testid="profile-card">
              <button type="button" class="home-info-hit" @click="store.openProfilesAction('custom-nodes')">
                <span class="home-info-head">
                  <span class="home-info-label">{{ tr('纯自建节点') }}</span>
                </span>
                <span class="home-info-value tabular" data-testid="home-custom-profile-summary">{{ enabledCustomNodeCount }}</span>
                <span class="home-info-note">{{ tr('个节点已启用') }}</span>
              </button>
            </div>

            <!-- Today's usage card -->
            <template v-else-if="item === 'today_usage' && todaySummary">
              <div v-if="trafficHistoryEnabled || todaySummary.total" class="home-info-card">
                <button
                  type="button"
                  class="home-info-hit"
                  :title="`↓ ${formatBytes(todaySummary.download)}  ↑ ${formatBytes(todaySummary.upload)}`"
                  data-testid="today-usage-card"
                  @click="store.openTrafficStats('day')"
                >
                  <span class="home-info-head">
                    <span class="home-info-label">{{ tr('今日用量') }}</span>
                  </span>
                  <span class="home-info-value tabular" data-testid="today-usage-total">{{ formatBytes(todaySummary.total) }}</span>
                  <span v-if="todaySummary.proxyShare != null" class="home-info-note" data-testid="today-usage-share">{{ tr('代理占 {0}%', { 0: todaySummary.proxyShare }) }}</span>
                  <span v-else class="home-info-note" data-testid="today-usage-empty">{{ tr('今天还没有记录到流量') }}</span>
                </button>
              </div>
              <div v-else class="home-info-card">
                <button type="button" class="home-info-hit" data-testid="today-usage-enable" @click="store.setTrafficRecording(true)">
                  <span class="home-info-head">
                    <span class="home-info-label">{{ tr('今日用量') }}</span>
                  </span>
                  <span class="home-info-value action">{{ t('traffic.enable') }}</span>
                  <span class="home-info-note" data-testid="today-usage-off">{{ tr('开启后开始统计') }}</span>
                </button>
              </div>
            </template>

            <!-- Exit IP card: full-width on 390px mobile to prevent region/ISP truncation + quick copy/refresh (R2) -->
            <div v-else-if="item === 'exit_ip'" class="home-info-card home-info-card--wide" :class="{ stale: store.exitIpStale.value }">
              <button
                type="button"
                class="home-info-hit"
                data-testid="exit-ip-row"
                @click="store.openExitIpSheet()"
              >
                <span class="home-info-head">
                  <span class="home-info-label">{{ t('exitIp.title') }}</span>
                </span>
                <span class="home-info-value home-info-ip tabular">
                  <span v-if="store.exitIpBusy.value" class="spinner sm" role="status" :aria-label="t('exitIp.querying')" data-testid="exit-ip-busy" />
                  <span v-else-if="snap.connected && store.exitIp.value" :title="store.exitIp.value.ip" data-testid="exit-ip-value">{{ store.exitIp.value.ip }}</span>
                  <span v-else class="muted" aria-hidden="true">—</span>
                </span>
                <span v-if="!snap.connected" class="home-info-note" data-testid="exit-ip-offline">{{ t('exitIp.offline') }}</span>
                <span v-else-if="exitIpFailure || store.exitIpStale.value" class="home-info-note" :class="exitIpFailure ? 'danger' : 'warn'" :title="exitIpFailure || undefined">
                  <span v-if="exitIpFailure" role="alert" data-testid="exit-ip-error">{{ exitIpFailure }}</span>
                  <span v-if="store.exitIpStale.value" data-testid="exit-ip-stale">{{ exitIpFailure ? ' · ' : '' }}{{ t('exitIp.changed') }}</span>
                </span>
                <span v-else-if="store.exitIp.value" class="home-info-note home-exit-meta">
                  <span v-if="exitIpFlag" class="home-flag" aria-hidden="true" data-testid="exit-ip-flag"><FlagText :text="exitIpFlag" /></span>
                  <span data-testid="exit-ip-region" :title="t('exitIp.region', { region: store.exitIp.value.region || '—' })">{{ store.exitIp.value.region || '—' }}</span>{{ tr('，') }}<span data-testid="exit-ip-isp" :title="t('exitIp.isp', { isp: store.exitIp.value.isp || '—' })"><span v-if="exitIsp.as" class="sr-only">{{ `${exitIsp.as} ` }}</span>{{ exitIsp.name }}</span>
                </span>
                <span v-else class="home-info-note" data-testid="exit-ip-query">{{ store.exitIpBusy.value ? t('exitIp.querying') : tr('查看 IP、地区与运营商') }}</span>
              </button>
              <span v-if="snap.connected && store.exitIp.value && !store.exitIpBusy.value" class="home-card-actions home-reveal">
                <button
                  type="button"
                  class="icon-btn sm"
                  :title="tr('复制出口 IP')"
                  :aria-label="tr('复制出口 IP')"
                  data-testid="exit-ip-copy"
                  @click.stop="copyExitIp"
                >
                  <Icon name="copy" :size="13" />
                </button>
                <button
                  type="button"
                  class="icon-btn sm"
                  :title="tr('重新查询出口 IP')"
                  :aria-label="tr('重新查询出口 IP')"
                  data-testid="exit-ip-refresh"
                  @click.stop="refreshExitIp"
                >
                  <Icon name="refresh" :size="13" />
                </button>
              </span>
            </div>

            <!-- Tailscale summary card -->
            <div v-else-if="item === 'tailscale' && tailscaleEntry" class="home-info-card">
              <button type="button" class="home-info-hit" data-testid="home-tailscale-row" @click="store.openSettings('tailscale')">
                <span class="home-info-head">
                  <span class="home-info-label">Tailscale</span>
                </span>
                <span class="home-info-value" :class="tailscaleEntry.tone" data-testid="home-tailscale-badge">{{ tailscaleEntry.badge }}</span>
                <span class="home-info-note" :title="tailscaleEntry.summary" data-testid="home-tailscale-summary">{{ tailscaleEntry.summary }}</span>
              </button>
            </div>

            <!-- Traffic stats entry when today usage is off -->
            <div v-else-if="item === 'stats'" class="home-info-card">
              <button type="button" class="home-info-hit" data-testid="home-traffic-stats" @click="store.openTrafficStats()">
                <span class="home-info-head">
                  <span class="home-info-label">{{ t('traffic.viewStats') }}</span>
                </span>
                <span class="home-info-value action">{{ tr('查看') }}</span>
                <span class="home-info-note">{{ tr('按日、周、月查看用量') }}</span>
              </button>
            </div>
          </template>
        </section>

        <!-- On-demand Website Connectivity Quick-Test Bento Card (R6): strictly manual, zero background requests. -->
        <section v-else-if="block.kind === 'websites'" class="home-websites" :class="{ stale: websiteStale }" data-testid="home-websites-card">
          <header class="home-section-head">
            <div class="home-section-title-wrap">
              <h2 class="home-section-title">{{ tr('网站连通性') }}</h2>
              <span v-if="websiteStale" class="plain-tag warn" data-testid="websites-stale-badge">{{ tr('已过期') }}</span>
              <span v-else-if="!snap.connected" class="home-section-hint" data-testid="websites-offline-hint">{{ tr('连接后可测试') }}</span>
            </div>
            <div class="home-section-actions">
              <button
                type="button"
                class="link-btn"
                data-testid="websites-manage-btn"
                @click="openWebsiteManage"
              >{{ tr('管理') }}</button>
              <button
                v-if="websiteBusy"
                type="button"
                class="link-btn"
                data-testid="websites-cancel-btn"
                @click="store.cancelWebsiteProbe()"
              >{{ tr('取消') }}</button>
              <button
                type="button"
                class="btn sm home-websites-run"
                :disabled="!snap.connected || websiteBusy || !websiteTargets.length"
                :aria-busy="websiteBusy || undefined"
                :title="!snap.connected ? tr('连接后可测试') : tr('测试全部目标连通性')"
                data-testid="websites-test-all"
                @click="testAllWebsites"
              >
                <span v-if="websiteBusy" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="zap" :size="13" />
                <span>{{ websiteBusy ? tr('测速中') : tr('测试') }}</span>
              </button>
            </div>
          </header>

          <p v-if="websiteError" class="field-error small home-websites-error" role="alert" data-testid="websites-error">{{ tr(websiteError) }}</p>

          <div v-if="!websiteTargets.length" class="home-websites-empty">
            <span>{{ tr('暂未添加测试目标') }}</span>
            <button type="button" class="link-btn" @click="openWebsiteManage">{{ tr('添加网站') }}</button>
          </div>

          <div v-else class="home-websites-grid">
            <button
              v-for="target in websiteTargets"
              :key="target.id"
              type="button"
              class="home-site-tile"
              :class="{ stale: websiteStale && Boolean(websiteResults[target.id]), busy: websiteBusyIds.has(target.id) }"
              :disabled="!snap.connected || websiteBusyIds.has(target.id)"
              :title="snap.connected ? tr('点击重测 {0} ({1})', { 0: target.name, 1: target.url }) : tr('连接后可测试')"
              :data-testid="`website-tile-${target.id}`"
              @click="testSingleWebsite(target)"
            >
              <span class="home-site-icon" aria-hidden="true">
                <svg
                  v-if="websiteBrandLogo(target)"
                  viewBox="0 0 24 24"
                  width="15"
                  height="15"
                  :fill="websiteBrandLogo(target)!.color ?? 'currentColor'"
                >
                  <path :d="websiteBrandLogo(target)!.path" />
                </svg>
                <Icon v-else name="globe" :size="15" />
              </span>
              <span class="home-site-name">{{ target.name }}</span>
              <span class="home-site-result tabular">
                <span v-if="websiteBusyIds.has(target.id)" class="spinner xs" aria-hidden="true" />
                <span
                  v-else
                  class="delay"
                  :class="websiteResultStatus(websiteResults[target.id]).tone"
                  :title="websiteResultStatus(websiteResults[target.id]).title || undefined"
                  :data-testid="`website-result-${target.id}`"
                >{{ websiteResultStatus(websiteResults[target.id]).text }}</span>
              </span>
            </button>
          </div>
        </section>

        <!-- Proxy Groups Bento Section (R5): pinned > manual > auto, GroupMark icons, desktop quick picker & mobile drawer -->
        <GroupedList
          v-else-if="block.kind === 'groups'"
          class="home-groups"
          :class="{ 'direct-dim': snap.mode === 'direct' }"
          :title="tr('常用代理组')"
          data-testid="groups-card"
        >
          <template #action>
            <button v-if="snap.connected && manualGroups.length && testBusy" type="button" class="link-btn" data-testid="home-cancel-test" @click="store.cancelNodeTest()">{{ tr('取消') }}</button>
            <button
              v-if="snap.connected && manualGroups.length"
              type="button"
              class="link-btn"
              :disabled="testBlocked"
              :aria-busy="testBusy || undefined"
              :title="homeTestTitle"
              data-testid="home-test-all"
              @click="store.testAll()"
            >{{ testBusy ? tr('测速中') : tr('测速') }}</button>
            <button type="button" class="link-btn" :aria-label="tr('查看全部代理组')" data-testid="home-all-groups" @click="store.go('proxies')">{{ tr('全部') }}</button>
          </template>

          <div v-if="snap.mode === 'direct'" class="home-groups-direct" data-testid="home-groups-direct-hint">
            <span>{{ tr('当前为直连模式，所有流量直接连接目标') }}</span>
            <button type="button" class="link-btn" :disabled="modeBusy" @click="store.setMode('rule')">{{ tr('切回规则模式') }}</button>
          </div>

          <p v-if="!manualGroups.length" class="home-empty">{{ snap.nodes_notice ? tr(snap.nodes_notice) : tr('这份配置没有可手动选择的代理组') }}</p>
          <ListRow
            v-for="{ group, choice, pinned } in groupRows"
            :key="group.name"
            class="group-row"
            :data-group="group.name"
            :title="group.name"
            clickable
            v-on="groupPressHandlers(group.name)"
            @click="onGroupClick(group.name, $event)"
          >
            <template #leading>
              <GroupMark :name="group.name" :type="group.group_type" :icon="group.icon" :size="28" class="home-group-mark" />
            </template>
            <template #value>
              <span v-if="group.fixed" class="plain-tag" :title="tr('已固定使用 {0}', { 0: group.fixed })" data-testid="home-group-fixed">{{ tr('已固定') }}</span>
              <GroupChoice v-if="group.now" :group="group" :choice="choice" :compact="compact" data-testid="home-group-now" />
              <span v-else-if="group.kind === 'auto'" class="group-choice group-choice-name">{{ tr('连接后自动优选') }}</span>
            </template>
            <template #reveal>
              <button
                v-if="compact"
                type="button"
                class="icon-btn sm home-more"
                :title="tr('更多操作')"
                :aria-label="`${group.name} · ${tr('更多操作')}`"
                aria-haspopup="menu"
                :aria-expanded="groupMenu.open && groupMenu.group === group.name"
                :data-testid="`home-group-more-${group.name}`"
                @click="openGroupMenuAt($event, group.name)"
              >
                <Icon name="more" :size="15" />
              </button>
              <button
                v-if="!compact && canTest"
                type="button"
                class="icon-btn sm"
                :disabled="store.testing.value"
                :aria-busy="store.activeTest.value?.group === group.name || undefined"
                :aria-label="tr('测试「{0}」延迟', { 0: group.name })"
                :title="tr('测试「{0}」延迟', { 0: group.name })"
                :data-testid="`home-test-group-${group.name}`"
                @click="store.testGroup(group.name)"
              >
                <span v-if="store.activeTest.value?.group === group.name" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="zap" :size="14" />
              </button>
              <button
                v-if="!compact"
                type="button"
                class="icon-btn sm group-pin-btn"
                :class="{ active: pinned }"
                :aria-pressed="pinned"
                :aria-label="pinned ? tr('取消置顶') : tr('置顶')"
                :title="pinned ? tr('取消置顶') : tr('置顶')"
                :data-testid="`pin-group-${group.name}`"
                @click="togglePinGroup(group.name)"
              >
                <Icon name="pin" :size="14" />
              </button>
            </template>
          </ListRow>
          <button
            v-if="hiddenGroupCount > 0"
            type="button"
            class="home-groups-expand"
            data-testid="home-groups-expand"
            :aria-expanded="showAllGroups"
            @click="showAllGroups = !showAllGroups"
          >
            {{ showAllGroups ? tr('收起其余代理组') : tr('展开其余 {0} 个代理组', { 0: hiddenGroupCount }) }}
            <Icon name="chevron-down" :size="14" />
          </button>
        </GroupedList>
      </template>
    </div>

    <!-- Customize Home Modal (R4) -->
    <Modal
      :open="customizeOpen"
      :title="tr('自定义首页')"
      :subtitle="tr('控制首页显示的功能模块与排列顺序')"
      detent="medium"
      @close="customizeOpen = false"
    >
      <div class="home-customize-list" data-testid="home-customize-modal">
        <div class="home-customize-row locked">
          <span class="home-customize-icon"><Icon name="power" :size="16" /></span>
          <div class="home-customize-text">
            <strong>{{ tr('连接控制中枢') }}</strong>
            <span class="muted small">{{ tr('核心连接开关、当前节点与模式接管') }}</span>
          </div>
          <span class="plain-tag">{{ tr('固定') }}</span>
        </div>

        <section
          v-for="zone in customizeZones"
          :key="zone.id"
          class="home-customize-section"
          :data-testid="`home-customize-zone-${zone.id}`"
        >
          <h3 class="home-customize-heading">{{ zone.label }}</h3>
          <div
            v-for="(mod, index) in zone.modules"
            :key="mod.id"
            class="home-customize-row"
            :data-testid="`home-module-row-${mod.id}`"
          >
            <span class="home-customize-icon"><Icon :name="mod.icon" :size="16" /></span>
            <div class="home-customize-text">
              <strong>{{ mod.label }}</strong>
              <span class="muted small">{{ mod.desc }}</span>
            </div>
            <div class="home-customize-controls">
              <button
                type="button"
                class="icon-btn sm"
                :disabled="index === 0"
                :aria-label="tr('上移 {0}', { 0: mod.label })"
                :title="tr('上移')"
                :data-testid="`home-module-up-${mod.id}`"
                @click="moveHomeModule(mod.id, -1)"
              >
                <Icon name="up" :size="13" />
              </button>
              <button
                type="button"
                class="icon-btn sm"
                :disabled="index === zone.modules.length - 1"
                :aria-label="tr('下移 {0}', { 0: mod.label })"
                :title="tr('下移')"
                :data-testid="`home-module-down-${mod.id}`"
                @click="moveHomeModule(mod.id, 1)"
              >
                <Icon name="down" :size="13" />
              </button>
              <Toggle
                :model-value="isModuleVisible(mod.id)"
                :label="mod.label"
                :data-testid="`home-module-toggle-${mod.id}`"
                @update:model-value="(val) => toggleHomeModule(mod.id, val)"
              />
            </div>
          </div>
        </section>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="home-layout-reset" @click="resetHomeLayout">{{ tr('恢复默认布局') }}</button>
        <button type="button" class="btn primary" @click="customizeOpen = false">{{ tr('完成') }}</button>
      </template>
    </Modal>

    <!-- Website Targets Management Modal (R6) -->
    <Modal
      :open="websiteManageOpen"
      :title="tr('管理连通性测试目标')"
      :subtitle="tr('按需手动检测，绝不后台静默请求')"
      detent="medium"
      @close="websiteManageOpen = false"
    >
      <div class="website-manage" data-testid="websites-manage-modal">
        <form class="website-add-form" novalidate @submit.prevent="addWebsiteTarget">
          <input
            v-model="newSiteName"
            type="text"
            class="input"
            maxlength="48"
            :placeholder="tr('名称（可选，如 OpenAI）')"
            :aria-label="tr('网站名称')"
            data-testid="website-add-name"
          />
          <input
            v-model="newSiteUrl"
            type="url"
            class="input"
            maxlength="512"
            :placeholder="tr('https://example.com')"
            :aria-label="tr('网站地址')"
            data-testid="website-add-url"
          />
          <button type="submit" class="btn primary sm" data-testid="website-add-submit">
            <Icon name="plus" :size="14" />{{ tr('添加') }}
          </button>
        </form>
        <p v-if="newSiteError" class="field-error small" role="alert" data-testid="website-add-error">{{ newSiteError }}</p>

        <div class="website-manage-list">
          <div
            v-for="target in websiteTargets"
            :key="target.id"
            class="website-manage-row"
            :data-testid="`website-manage-row-${target.id}`"
          >
            <div class="website-manage-info">
              <strong>{{ target.name }}</strong>
              <span class="muted small mono">{{ websiteHost(target.url) }}</span>
            </div>
            <button
              type="button"
              class="icon-btn sm"
              :aria-label="tr('删除 {0}', { 0: target.name })"
              :title="tr('删除')"
              :data-testid="`website-remove-${target.id}`"
              @click="removeWebsiteTarget(target.id)"
            >
              <Icon name="trash" :size="14" />
            </button>
          </div>
          <p v-if="!websiteTargets.length" class="muted small website-manage-empty">{{ tr('列表为空，可添加自定义目标或恢复默认列表') }}</p>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="website-reset-defaults" @click="resetWebsiteTargets">{{ tr('恢复默认列表') }}</button>
        <button type="button" class="btn primary" @click="websiteManageOpen = false">{{ tr('完成') }}</button>
      </template>
    </Modal>

    <!-- Profile Switch Sheet -->
    <Modal
      :open="profileSheetOpen"
      :title="tr('切换配置')"
      detent="medium"
      :before-close="() => !isSheetSwitching"
      :initial-focus="sheetInitialFocus"
      @close="closeProfileSheet"
    >
      <div class="option-list profile-sheet-list" data-testid="home-profile-sheet">
        <label v-if="showProfileSheetSearch" class="search profile-sheet-search">
          <Icon name="search" :size="15" />
          <input
            v-model="profileSheetQuery"
            type="search"
            :placeholder="tr('筛选配置名称或域名')"
            :aria-label="tr('筛选配置名称或域名')"
            :disabled="isSheetSwitching"
            data-testid="profile-sheet-search"
          />
          <button
            v-if="profileSheetQuery"
            type="button"
            class="icon-btn xs"
            :aria-label="tr('清空筛选')"
            data-testid="profile-sheet-search-clear"
            @click="profileSheetQuery = ''"
          >
            <Icon name="x" :size="13" />
          </button>
        </label>

        <EmptyState
          v-if="!filteredSheetProfiles.length && profileSheetTokens.length"
          variant="no-match"
          compact
          :title="tr('没有匹配的配置')"
          data-testid="profile-sheet-empty"
        >
          <template #action>
            <button
              type="button"
              class="btn ghost sm"
              data-testid="profile-sheet-clear-filter"
              @click="profileSheetQuery = ''"
            >
              {{ tr('清空筛选') }}
            </button>
          </template>
        </EmptyState>

        <div
          v-for="item in filteredSheetProfiles"
          :key="item.id"
          class="profile-sheet-item"
          :class="{
            active: item.current,
            enabling: isEnablingProfile(item.id),
            failed: sheetFailureFor(item.id) !== null || sheetRefreshStatus[item.id] === 'error',
          }"
          :data-testid="`sheet-item-${item.id}`"
        >
          <div class="profile-sheet-main">
            <button
              type="button"
              class="option-row profile-sheet-row"
              :class="{ active: item.current, enabling: isEnablingProfile(item.id) }"
              :aria-current="item.current ? 'true' : undefined"
              :aria-busy="isEnablingProfile(item.id) || undefined"
              :aria-disabled="isSheetSwitching || undefined"
              :aria-describedby="sheetFailureFor(item.id) ? `sheet-error-${item.id}` : undefined"
              :data-testid="`sheet-profile-${item.id}`"
              @click="switchFromSheet(item)"
            >
              <span class="profile-sheet-body">
                <span class="profile-sheet-title-row">
                  <span class="option-label profile-sheet-name" :title="item.name">{{ item.name }}</span>
                  <span v-if="item.current" class="plain-tag" data-testid="sheet-current-tag">{{ tr('使用中') }}</span>
                </span>
                <span class="muted small">
                  {{ item.proxy_count ? tr('{0} 个节点', { 0: item.proxy_count }) : item.kind === 'local' ? tr('本地配置') : tr('远程订阅') }}
                  <template v-if="usagePercent(item.used, item.total) != null"> {{ tr('· 已用') }} {{ Math.round(usagePercent(item.used, item.total)!) }}%
                  </template>
                  <span v-if="isUpdatingProfile(item.id)" class="profile-sheet-refresh-note"> · {{ tr('更新中') }}</span>
                  <span v-else-if="sheetRefreshStatus[item.id] === 'success'" class="profile-sheet-refresh-note ok"> · {{ tr('已更新') }}</span>
                  <span v-else-if="sheetRefreshStatus[item.id] === 'error'" class="text-error"> · {{ tr('更新失败') }}</span>
                  <span v-else-if="item.expire && daysLeft(item.expire) < 0" class="text-error">{{ tr('· 已过期') }}</span>
                  <span v-else-if="item.expire && daysLeft(item.expire) <= 7" class="text-warn">{{ tr('· 剩 {0} 天', { 0: daysLeft(item.expire) }) }}</span>
                  <span v-else-if="recovery[item.id]?.reason || item.override_error" class="text-error">{{ tr('· 有异常') }}</span>
                </span>
              </span>
              <span
                v-if="isEnablingProfile(item.id)"
                class="profile-sheet-state pending"
                role="status"
                data-testid="sheet-enabling"
              >
                <span class="spinner xs" aria-hidden="true" />
                <span>{{ tr('正在启用') }}</span>
              </span>
              <Icon v-else-if="item.current" name="check" :size="18" class="option-check" aria-hidden="true" />
            </button>
            <button
              v-if="item.kind === 'subscription'"
              type="button"
              class="icon-btn sm profile-sheet-refresh"
              :class="sheetRefreshStatus[item.id]"
              :disabled="isSheetSwitching || isUpdatingProfile(item.id)"
              :aria-busy="isUpdatingProfile(item.id) || undefined"
              :aria-label="tr('更新订阅')"
              :title="isUpdatingProfile(item.id) ? tr('更新中') : sheetRefreshStatus[item.id] === 'success' ? tr('已更新') : sheetRefreshStatus[item.id] === 'error' ? tr('更新失败') : tr('更新订阅')"
              :data-testid="`sheet-refresh-${item.id}`"
              @click.stop="refreshFromSheet(item)"
            >
              <span v-if="isUpdatingProfile(item.id)" class="spinner xs" aria-hidden="true" />
              <Icon v-else-if="sheetRefreshStatus[item.id] === 'success'" name="check" :size="14" />
              <Icon v-else-if="sheetRefreshStatus[item.id] === 'error'" name="alert" :size="14" />
              <Icon v-else name="refresh" :size="14" />
            </button>
          </div>
          <div
            v-if="sheetFailureFor(item.id)"
            :id="`sheet-error-${item.id}`"
            class="profile-sheet-error field-error small"
            role="alert"
            :data-testid="`sheet-error-${item.id}`"
          >
            <Icon name="alert" :size="14" />
            <span class="grow">{{ tr(sheetFailureFor(item.id) ?? '') }}</span>
            <button
              type="button"
              class="btn ghost sm"
              :disabled="isSheetSwitching"
              :data-testid="`sheet-retry-${item.id}`"
              @click="switchFromSheet(item)"
            > {{ tr('重试') }} </button>
          </div>
          <div
            v-if="sheetRefreshStatus[item.id] === 'error'"
            :id="`sheet-refresh-error-${item.id}`"
            class="profile-sheet-error field-error small"
            role="alert"
            :data-testid="`sheet-refresh-error-${item.id}`"
          >
            <Icon name="alert" :size="14" />
            <span class="grow">
              {{ tr(recovery[item.id]?.reason ?? '') }}
              <strong>{{ recovery[item.id]?.version }}</strong>
              {{ recovery[item.id]?.attempt }} · {{ recovery[item.id]?.success }}
            </span>
            <button
              type="button"
              class="btn ghost sm"
              :disabled="isSheetSwitching || isUpdatingProfile(item.id)"
              :aria-busy="isUpdatingProfile(item.id) || undefined"
              :data-testid="`sheet-refresh-${recovery[item.id]?.action}-${item.id}`"
              @click.stop="recover(item, true)"
            >
              <span v-if="isUpdatingProfile(item.id)" class="spinner xs" aria-hidden="true" />
              {{ isUpdatingProfile(item.id) ? tr('更新中') : recovery[item.id]?.label }}
            </button>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="isSheetSwitching" @click="manageFromSheet">{{ tr('管理配置') }}</button>
        <button type="button" class="btn primary" :disabled="isSheetSwitching" @click="addFromSheet"><Icon name="plus" :size="15" />{{ tr('添加新配置') }}</button>
      </template>
    </Modal>

    <!-- Group context menu: bottom sheet on mobile, popover menu on desktop/tablet. -->
    <Menu
      v-if="compact"
      :open="groupMenu.open"
      :items="groupMenuItems"
      :info="groupMenuInfo"
      :label="groupMenu.group"
      @select="onGroupMenuSelect"
      @close="groupMenu.open = false"
    />
    <ContextMenu
      v-else
      :open="groupMenu.open"
      :x="groupMenu.x"
      :y="groupMenu.y"
      :items="groupMenuItems"
      :label="groupMenu.group"
      @select="onGroupMenuSelect"
      @close="groupMenu.open = false"
    />

    <!-- Desktop: lightweight in-place anchored quick picker; Mobile: single-hand bottom drawer (R5). -->
    <HomeQuickGroupPicker
      v-if="!compact"
      :open="Boolean(pickerGroup)"
      :group="pickerGroup"
      :anchor="pickerAnchor"
      @close="closeNodePicker"
    />
    <NodePickerModal
      v-else
      :open="Boolean(pickerGroup)"
      :group="pickerGroup"
      :compact="compact"
      @close="closeNodePicker"
    />
  </div>
</template>

<style scoped>
.profile-sheet-error strong {
  display: block;
}

.profile-sheet-error {
  flex-wrap: wrap;
}

.profile-sheet-search {
  margin-bottom: 4px;
}

.profile-sheet-main {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.profile-sheet-main .profile-sheet-row {
  flex: 1 1 auto;
  min-width: 0;
  width: auto;
}

.profile-sheet-refresh {
  flex: none;
  margin-right: 4px;
  color: var(--text-2);
}

.profile-sheet-refresh.success {
  color: var(--good-ink);
}

.profile-sheet-refresh.error {
  color: var(--poor-ink);
}

.profile-sheet-refresh-note.ok {
  color: var(--good-ink);
}
</style>
