<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import ChainPath from '../components/ChainPath.vue'
import BrandMark from '../components/BrandMark.vue'
import EmptyState from '../components/EmptyState.vue'
import GroupIcon from '../components/GroupIcon.vue'
import Icon from '../components/Icon.vue'
import Modal from '../components/Modal.vue'
import NodePickerModal from '../components/NodePickerModal.vue'
import Segmented from '../components/Segmented.vue'
import Toggle from '../components/Toggle.vue'
import TrafficChart from '../components/TrafficChart.vue'
import {
  daysLeft,
  delayText,
  delayTone,
  effectiveGroupDelay,
  formatBytes,
  formatDate,
  formatClock,
  formatRelative,
  formatSpeed,
  canPickNode,
  autoTypeLabel,
  isInfoNode,
  parseSubscriptionInfo,
  resolveChain,
  usagePercent,
  type SubscriptionInfo,
} from '../lib/format'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { useStore } from '../lib/store'
import { t, tr } from '../lib/i18n'
import { ipRiskLabel, ipTypeLabel } from '../lib/i18n/diagnostics'
import type { ExitIpInfo, Mode, NodeGroup, ProfileItem, TrafficHistoryView } from '../lib/types'

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const connected = store.connected
const trafficHistoryEnabled = computed(() => Boolean(store.app.value?.traffic_history))
const desktop = computed(() => !store.isAndroid.value && !store.isIos.value)
const profile = computed(() => store.current.value)
const activeProfileLabel = computed(
  () => profile.value?.name ?? (snap.value.custom_profile_active ? t('customNodes.standaloneActive') : null),
)
const enabledCustomNodeCount = computed(
  () => snap.value.custom_nodes.nodes.filter((item) => item.enabled).length,
)

const MODES: { id: Mode; label: string; hint: string; icon: string }[] = [
  { id: 'rule', get label() { return tr('规则') }, get hint() { return tr('按配置中的规则分流') }, icon: 'route' },
  { id: 'global', get label() { return tr('全局') }, get hint() { return tr('全部流量走当前节点') }, icon: 'globe' },
  { id: 'direct', get label() { return tr('直连') }, get hint() { return tr('新连接都不经过代理') }, icon: 'zap' },
]
/** Seconds of samples before the chart replaces its "collecting" note with curves (R2). */
const MIN_CHART_SAMPLES = 5
const MODE_OPTIONS = MODES.map(({ id, label, icon }) => ({ id, label, icon }))

const checkingVpn = computed(() => snap.value.packet_session_state === 'unknown' && !connected.value)
const takeoverOn = computed(() => store.isIos.value || snap.value.packet_tunnel ? connected.value
  : store.isAndroid.value ? snap.value.vpn : snap.value.system_proxy || snap.value.tun)
const status = computed(() => {
  if (store.restarting.value) return { word: tr('重启中'), tone: 'pending' }
  if (store.connecting.value) return { word: connected.value ? tr('断开中') : tr('连接中'), tone: 'pending' }
  if (checkingVpn.value) return { word: tr('正在确认 VPN 状态'), tone: 'pending' }
  if (snap.value.kernel_running && !takeoverOn.value) return { word: tr('仅内核运行'), tone: 'on' }
  if (connected.value) return { word: tr('已连接'), tone: 'on' }
  return { word: tr('未连接'), tone: 'off' }
})

/** One control owns connect, disconnect and the empty-state add action (R24). */
const connectLabel = computed(() => {
  if (!store.hasProfiles.value) return tr('添加配置')
  if (checkingVpn.value) return tr('正在确认 VPN 状态')
  if (store.restarting.value) return tr('重启中')
  if (store.connecting.value) return connected.value ? tr('断开中') : tr('连接中')
  return connected.value ? tr('断开') : tr('连接')
})
const connectIcon = computed(() => (store.hasProfiles.value ? 'power' : 'plus'))

const activeMode = computed(() => MODES.find((mode) => mode.id === snap.value.mode) ?? null)
const modeHint = computed(() => activeMode.value?.hint ?? tr('还没有读到出站模式'))
const modeBusy = computed(() => Boolean(store.busy.mode))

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

const wifiSceneActive = computed(() => Boolean(store.wifiScene.value.active))
const wifiSceneSsid = computed(() => store.wifiScene.value.active_ssid || store.wifiScene.value.current_ssid || '')
const wifiSceneTitle = computed(() => {
  const ssid = wifiSceneSsid.value
  const actionLabel = store.wifiScene.value.action === 'disconnect' ? tr('自动断开') : tr('自动切直连')
  if (store.wifiScene.value.overridden) {
    return ssid
      ? tr('Wi-Fi 场景已匹配「{0}」（已手动覆盖），点击管理', { 0: ssid })
      : tr('Wi-Fi 场景已生效（已手动覆盖），点击管理')
  }
  return ssid
    ? tr('Wi-Fi 场景已生效：{0}（{1}），点击管理', { 0: ssid, 1: actionLabel })
    : tr('Wi-Fi 场景已生效（{0}），点击管理', { 0: actionLabel })
})

const hasSyncConflict = computed(
  () => store.syncStatus.value.phase === 'conflict' || Boolean(store.syncStatus.value.conflict),
)
const syncConflictDevice = computed(() => store.syncStatus.value.conflict?.remote_device?.trim() || '')

const showExitIpCard = computed(
  () =>
    store.autoExitIp.value ||
    (snap.value.connected &&
      (store.exitIpManual.value ||
        store.exitIpBusy.value ||
        Boolean(store.exitIp.value) ||
        Boolean(store.exitIpError.value))),
)
const showExitIpTrigger = computed(() => snap.value.connected && !showExitIpCard.value)

/** Regional indicator pair for an ISO country code; drawn by the system font, no network asset. */
function countryFlag(code: string | undefined): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(...[...code].map((letter) => 0x1f1e6 + letter.charCodeAt(0) - 65))
}

/**
 * ipapi.is details on the exit IP card (R3). Only while the preference is on and the
 * lookup returned them; otherwise the card keeps its basic two lines.
 */
const exitIpDetails = computed(() => {
  const info: ExitIpInfo | null = store.exitIp.value
  if (!info || !store.app.value?.exit_ip_details) return null
  const flag = countryFlag(info.country_code)
  const parts = [
    info.asn_org ? { key: 'org', text: info.asn_org } : null,
    info.ip_type ? { key: 'type', text: ipTypeLabel(info.ip_type) } : null,
    info.risk ? { key: 'risk', text: ipRiskLabel(info.risk), tone: info.risk } : null,
  ].filter((part): part is { key: string; text: string; tone?: string } => part !== null)
  if (!flag && !parts.length) return null
  return { flag, parts }
})

/**
 * 今日用量 (R7): read from the existing traffic history only while the card is on;
 * refreshed on mount, when turned on and when the connection changes, never on a timer.
 */
const todayUsageOn = computed(() => Boolean(store.app.value?.home_today_usage))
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

function onGroupCardKeydown(event: KeyboardEvent, groupName: string) {
  if (event.target !== event.currentTarget) return
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault()
    openNodePicker(groupName)
  }
}

const showAllGroups = ref(false)
/** Config `hidden: true` groups stay out of the picker; chains below still pass through them (R29). The groups card also lists url-test / fallback groups, which can be pinned like select groups (R28). */
const allPickableGroups = computed(() => {
  const list = snap.value.node_catalog.filter(
    (group) => canPickNode(group) && !group.hidden && (snap.value.mode === 'global' || group.name !== 'GLOBAL'),
  )
  const byName = new Map(list.map((group) => [group.name, group]))
  const pinned: NodeGroup[] = []
  const pinnedSeen = new Set<string>()
  for (const name of pinnedGroups.value) {
    const match = byName.get(name)
    if (match && !pinnedSeen.has(name)) {
      pinned.push(match)
      pinnedSeen.add(name)
    }
  }
  const rest = list.filter((group) => !pinnedSeen.has(group.name))
  if (snap.value.mode === 'global') {
    const globalGroup = rest.find((group) => group.name === 'GLOBAL')
    if (globalGroup) {
      return [...pinned, globalGroup, ...rest.filter((group) => group.name !== 'GLOBAL')]
    }
  }
  return [...pinned, ...rest]
})
const manualGroups = computed(() => (showAllGroups.value ? allPickableGroups.value : allPickableGroups.value.slice(0, 8)))
const hiddenGroupCount = computed(() => Math.max(0, allPickableGroups.value.length - 8))
const primaryGroup = computed(() => {
  const groups = allPickableGroups.value
  if (!groups.length) return null
  if (snap.value.mode === 'global') {
    return groups.find((group) => group.name === 'GLOBAL') ?? groups[0]!
  }
  if (isGroupPinned(groups[0]!.name)) {
    return groups[0]!
  }
  return groups.find((group) => Boolean(group.now)) ?? groups[0]!
})
const primaryDelay = computed(() => (primaryGroup.value ? groupDelay(primaryGroup.value) : { text: '—', tone: 'none' }))

function openProfileOverride(id: string) {
  store.overrideRequest.value = { id, append: '' }
  store.go('profiles')
}

const profileSheetOpen = ref(false)
const profileSheetQuery = ref('')
const switchingProfileId = ref<string | null>(null)
const sheetFailure = ref<{ id: string; reason: string } | null>(null)
const sheetRefreshStatus = ref<Record<string, 'success' | 'error'>>({})
const sheetRefreshErrors = ref<Record<string, string>>({})
const pickerGroupName = ref<string | null>(null)
const pickerGroup = computed(() =>
  pickerGroupName.value ? snap.value.node_catalog.find((group) => group.name === pickerGroupName.value) ?? null : null,
)
const welcomeDragging = ref(false)

function openNodePicker(groupName: string) {
  pickerGroupName.value = groupName
}
function closeNodePicker() {
  pickerGroupName.value = null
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

function sheetRefreshErrorFor(id: string): string | null {
  return sheetRefreshErrors.value[id] ?? null
}

function openProfileSheet() {
  sheetFailure.value = null
  profileSheetQuery.value = ''
  sheetRefreshStatus.value = {}
  sheetRefreshErrors.value = {}
  profileSheetOpen.value = true
}

function closeProfileSheet() {
  if (isSheetSwitching.value) return
  profileSheetOpen.value = false
}

async function refreshFromSheet(item: ProfileItem) {
  if (item.kind !== 'subscription' || isSheetSwitching.value || isUpdatingProfile(item.id)) return
  const nextStatus = { ...sheetRefreshStatus.value }
  delete nextStatus[item.id]
  sheetRefreshStatus.value = nextStatus
  const nextErrors = { ...sheetRefreshErrors.value }
  delete nextErrors[item.id]
  sheetRefreshErrors.value = nextErrors

  const ok = await store.update(item.id)
  const after = snap.value.profiles.find((p) => p.id === item.id)
  const succeeded = ok && !after?.failure
  sheetRefreshStatus.value = {
    ...sheetRefreshStatus.value,
    [item.id]: succeeded ? 'success' : 'error',
  }
  if (succeeded) {
    const cleared = { ...sheetRefreshErrors.value }
    delete cleared[item.id]
    sheetRefreshErrors.value = cleared
  } else {
    const reason =
      store.profileUpdates[item.id]?.reason ||
      after?.failure ||
      store.lastRunError.value ||
      tr('更新失败')
    sheetRefreshErrors.value = {
      ...sheetRefreshErrors.value,
      [item.id]: reason,
    }
  }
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

async function onWelcomeDrop(event: DragEvent) {
  welcomeDragging.value = false
  if (!allowWelcomeDrag.value) return
  const file = event.dataTransfer?.files?.[0]
  if (!file) return
  const before = snap.value.profiles.length
  await store.addLocal(file.name.replace(/\.(ya?ml|txt)$/i, ''), await file.text())
  if (snap.value.profiles.length > before) {
    store.toast(tr('已导入 {0}', { 0: file.name }), 'success')
    const added = snap.value.profiles[snap.value.profiles.length - 1]
    if (!snap.value.active_id && added) void store.enable(added.id)
  }
}

const usage = computed(() => (profile.value ? usagePercent(profile.value.used, profile.value.total) : null))
const remainingBytes = computed(() => {
  const p = profile.value
  return p && p.total != null && p.used != null && p.total > 0 ? Math.max(0, p.total - p.used) : null
})
const expireDays = computed(() => (profile.value?.expire ? daysLeft(profile.value.expire) : null))

function stripInfoPrefix(name: string): string {
  return name.replace(/^\s*[【\[][^】\]]*[】\]]\s*/, '').trim() || name
}

function resetDaysText(days: number): string {
  if (days <= 0) return tr('今天重置')
  if (days === 1) return tr('明天重置')
  return tr('{0} 天后重置', { 0: days })
}

/** Fallback quota parsed from subscription info pseudo-nodes when HTTP subscription-userinfo header is absent (R4). */
const infoNodeQuota = computed<SubscriptionInfo | null>(() => {
  if (!profile.value || usage.value != null || profile.value.expire) return null
  const seen = new Set<string>()
  const texts: string[] = []
  for (const group of snap.value.node_catalog) {
    for (const node of group.nodes) {
      if (!isInfoNode(node.name)) continue
      const text = stripInfoPrefix(node.name)
      if (!seen.has(text)) {
        seen.add(text)
        texts.push(text)
      }
    }
  }
  if (!texts.length) return null
  const parsed = parseSubscriptionInfo(texts)
  if (!parsed.usage && !parsed.remaining && !parsed.expire && !parsed.resetDays) return null
  return parsed
})

/** Home failure banner: the store owns it so a retry clears it even when the backend keeps the reason. */
const failureText = computed(() => store.lastActionError.value)
const failureSettingsAction = computed<{ label: string; tab: 'network' | 'tun'; focus?: string } | null>(() => {
  if (!failureText.value) return null
  const hint = snap.value.failure_hint
  if (hint === 'port') return { get label() { return tr('更换端口') }, tab: 'network', focus: 'mixed-port' }
  if (hint === 'tun') return { get label() { return tr('TUN 设置') }, tab: 'tun' }
  return null
})

/** Only values the kernel actually reported survive; a missing reading hides the row (R24). */
const runtime = computed(() => {
  const items: { key: string; label: string; value: string }[] = []
  if (snap.value.connected) {
    items.push({ key: 'connections', get label() { return tr('活动连接') }, value: String(snap.value.connection_total) })
  }
  if (snap.value.kernel_uptime_secs != null) {
    items.push({ key: 'uptime', get label() { return tr('运行时长') }, value: uptimeText(snap.value.kernel_uptime_secs) })
  }
  if (snap.value.kernel_memory != null) {
    items.push({ key: 'memory', get label() { return tr('内核内存') }, value: formatBytes(snap.value.kernel_memory) })
  }
  const version = store.displayedKernel.value.version
  if (version) items.push({ key: 'kernel', get label() { return tr('内核版本') }, value: version })
  return items
})

const takeoverSummary = computed(() => {
  if (store.isAndroid.value || snap.value.packet_tunnel) return snap.value.vpn ? tr('VPN 已接管设备流量') : tr('VPN 未开启')
  const on: string[] = []
  if (snap.value.system_proxy) on.push(tr('系统代理'))
  if (snap.value.tun) on.push('TUN')
  return on.length ? tr('{0} 已开启', { 0: on.join(' · ') }) : tr('未接管系统流量')
})

const showDesktopTakeoverCard = computed(() => desktop.value && !snap.value.packet_tunnel)
const showBareTakeoverActions = computed(
  () =>
    snap.value.kernel_running &&
    !takeoverOn.value &&
    !store.connecting.value &&
    (!showDesktopTakeoverCard.value || (!failureText.value && !connected.value)),
)

const proxySubtitle = computed(() => {
  const sp = snap.value.settings.system_proxy
  const host = sp.host.trim()
  const port = snap.value.mixed_port ?? snap.value.settings.mixed_port ?? 7890
  if (sp.mode === 'pac') {
    return host ? tr('PAC 自动分流 · {0}', { 0: host }) : tr('PAC 脚本自动分流')
  }
  if (host && host !== '127.0.0.1') {
    return `${host}:${port}`
  }
  return snap.value.system_proxy ? `HTTP / SOCKS · :${port}` : tr('浏览器与常规应用')
})

const tunSubtitle = computed(() => {
  if (snap.value.tun) return tr('{0} 栈 · 全局接管', { 0: snap.value.settings.tun.stack.toUpperCase() })
  return tr('虚拟网卡接管全部流量')
})

/** The hero's first line answers "is my traffic going through Billow?", not just "is the kernel up?". */
const heroEyebrow = computed(() => {
  if (store.connecting.value) return tr('请稍候')
  if (store.isIos.value || snap.value.packet_tunnel) return connected.value ? tr('VPN 已接管设备流量') : tr('VPN 未开启')
  if (!snap.value.kernel_running) return tr('代理未运行')
  if (store.isAndroid.value) {
    return snap.value.vpn ? tr('VPN 已接管设备流量') : tr('VPN 未开启 · 未接管设备流量')
  }
  if (takeoverOn.value) return takeoverSummary.value
  const port = snap.value.mixed_port
  return port ? tr('内核运行中 · 未接管系统流量 · 仅端口 {0} 可用', { 0: port }) : tr('内核运行中 · 未接管系统流量')
})

/** "930 KB/s" → value + unit, so the number carries the weight and the unit stays quiet. */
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

const groupNames = computed(() => new Set(snap.value.node_catalog.map((group) => group.name)))

/**
 * Home group cards always reserve a delay slot (R1). Nested policy groups follow
 * their chain to the real exit server; disconnected, untested and DIRECT/REJECT read as "—".
 */
function groupDelay(group: NodeGroup): { text: string; tone: string } {
  const none = { text: '—', tone: 'none' }
  if (!snap.value.connected) return none
  const state = effectiveGroupDelay(group, snap.value.node_catalog, store.testResults.value)
  if (!state.target || (!state.failed && state.delay == null)) return none
  return { text: delayText(state.delay, state.failed), tone: delayTone(state.delay, state.failed) }
}

/** 自动选择 › 香港 01 when a group points at another group, so the real server stays visible (R14). */
function hopsOf(group: NodeGroup): string[] {
  const chain = resolveChain(group.name, snap.value.node_catalog)
  return chain.length ? chain : group.now ? [group.now] : []
}

function heroHopsOf(group: NodeGroup): string[] {
  if (!group.now) return [group.name]
  const hops = hopsOf(group)
  // On phones, drop policy group prefixes; keep an upstream transit server if chained.
  const serverTail = hops.filter((hop, idx) => idx === hops.length - 1 || (!groupNames.value.has(hop) && hop !== 'GLOBAL'))
  return serverTail.length ? serverTail : hops.slice(-1)
}

/** A country flag in the exit server's name, shown as the node card's badge. */
const heroFlag = computed(() => {
  const group = primaryGroup.value
  if (!group) return null
  const hops = group.now ? hopsOf(group) : [group.name]
  const exit = hops[hops.length - 1] ?? ''
  return exit.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0] ?? null
})

function onPrimary() {
  if (!store.hasProfiles.value) {
    store.adding.value = true
    return
  }
  void store.toggleConnection()
}

const portCopied = ref(false)
let portCopiedTimer: ReturnType<typeof setTimeout> | null = null
const exitIpCopied = ref(false)
let exitIpCopiedTimer: ReturnType<typeof setTimeout> | null = null

async function onCopyProxyEnv() {
  await store.copyProxyEnv()
  portCopied.value = true
  if (portCopiedTimer) clearTimeout(portCopiedTimer)
  portCopiedTimer = setTimeout(() => {
    portCopied.value = false
    portCopiedTimer = null
  }, 1600)
}

async function onCopyExitIp() {
  const ip = store.exitIp.value?.ip
  if (!ip) return
  await store.copyText(ip, t('exitIp.copied'))
  exitIpCopied.value = true
  if (exitIpCopiedTimer) clearTimeout(exitIpCopiedTimer)
  exitIpCopiedTimer = setTimeout(() => {
    exitIpCopied.value = false
    exitIpCopiedTimer = null
  }, 1600)
}

function toggleSystemProxyTile() {
  if (store.busy.proxy) return
  void store.setSystemProxy(!snap.value.system_proxy)
}

function toggleTunTile() {
  if (store.busy.tun) return
  void store.setTun(!snap.value.tun)
}

onBeforeUnmount(() => {
  if (portCopiedTimer) clearTimeout(portCopiedTimer)
  portCopiedTimer = null
  if (exitIpCopiedTimer) clearTimeout(exitIpCopiedTimer)
  exitIpCopiedTimer = null
})
</script>

<template>
  <div class="page home">
    <div v-if="store.hasProfiles.value && failureText" class="banner error" role="alert" data-testid="home-failure">
      <Icon name="alert" />
      <span class="grow">{{ tr(failureText) }}</span>
      <button
        v-if="failureSettingsAction"
        type="button"
        class="btn ghost sm"
        data-testid="failure-open-settings"
        @click="store.openSettings(failureSettingsAction.tab, failureSettingsAction.focus)"
      >
        {{ failureSettingsAction.label }}
      </button>
      <button
        v-if="store.lastFailedAction.value"
        type="button"
        class="btn ghost sm"
        data-testid="retry"
        @click="store.retryLastAction()"
      > {{ tr('重试') }} </button>
      <button v-if="!connected && snap.kernel_running" type="button" class="btn ghost sm" data-testid="stop-failed-session" :disabled="store.connecting.value" @click="store.disconnect()">{{ tr('停止') }}</button>
      <button type="button" class="btn ghost sm" @click="store.go('logs')">{{ tr('查看日志') }}</button>
    </div>

    <div
      v-if="hasSyncConflict"
      class="banner warn home-sync-conflict"
      role="status"
      data-testid="home-sync-conflict"
    >
      <Icon name="alert" :size="16" />
      <span class="grow">
        {{
          syncConflictDevice
            ? tr('WebDAV 自动同步检测到冲突（远端设备：{0}），已暂停自动同步', { 0: syncConflictDevice })
            : tr('WebDAV 自动同步检测到冲突，已暂停自动同步')
        }}
      </span>
      <button
        type="button"
        class="btn ghost sm"
        data-testid="home-sync-conflict-open"
        @click="store.openSettings('backup', 'webdav-auto-sync')"
      >
        {{ tr('前往处理') }}
      </button>
    </div>

    <section
      v-if="!store.hasProfiles.value"
      class="card welcome"
      :class="{ over: welcomeDragging && allowWelcomeDrag }"
      data-testid="welcome"
      @dragover.prevent="onWelcomeDragOver"
      @dragleave="onWelcomeDragLeave"
      @drop.prevent="onWelcomeDrop"
    >
      <div class="welcome-emblem">
        <BrandMark size="lg" />
      </div>
      <h1 class="status-word" data-testid="status">{{ tr('欢迎使用 Billow') }}</h1>
      <p class="hero-sub muted">{{ tr('轻量、纯净的现代网络代理客户端，导入一份配置即可开始') }}</p>
      <button type="button" class="connect-control" data-testid="power" @click="store.adding.value = true">
        <span class="connect-glyph"><Icon name="plus" :size="22" :stroke="2.2" /></span>
        <span class="connect-label">{{ tr('添加配置') }}</span>
      </button>
      <div class="welcome-steps" aria-hidden="true">
        <span><Icon name="link" :size="13" />{{ tr('粘贴订阅链接') }}</span>
        <span><Icon name="file" :size="13" />{{ allowWelcomeDrag ? tr('拖入本地文件') : tr('选择本地文件') }}</span>
        <span><Icon name="zap" :size="13" />{{ tr('一键开启分流') }}</span>
      </div>
      <p class="muted small welcome-hint" data-testid="import-hint">
        {{ allowWelcomeDrag ? tr('支持订阅链接与 Clash / Mihomo YAML 文件；也可直接将配置文件拖入此处。') : tr('支持订阅链接与 Clash / Mihomo YAML 文件。') }}
      </p>
    </section>

    <div v-else class="home-layout">
      <!-- Unified Cockpit Hero: state, 1-tap profile/node pills, primary power orb/trigger, live rates, chart & runtime -->
      <!-- Tide hero: state, the power orb, the exit node and live traffic. The card fills with the accent tide while traffic flows through Billow. -->
      <section class="card hero" :class="[status.tone, { bare: snap.kernel_running && !takeoverOn }]" data-testid="home-status">
        <div class="hero-tide" aria-hidden="true">
          <span class="tide-glow" />
          <svg class="tide-waves" viewBox="0 0 400 80" preserveAspectRatio="none">
            <path class="tide-wave a" d="M0 46 C 60 30 120 62 200 44 S 340 26 400 40 L 400 80 L 0 80 Z" />
            <path class="tide-wave b" d="M0 56 C 80 42 150 70 230 54 S 350 44 400 58 L 400 80 L 0 80 Z" />
          </svg>
        </div>
        <div class="hero-topbar">
          <div class="hero-status-group">
            <span class="hero-status-pill">
              <Icon v-if="snap.kernel_running && !takeoverOn && !store.connecting.value && !checkingVpn" name="alert" :size="13" aria-hidden="true" />
              <span v-else-if="takeoverOn && !store.connecting.value && !checkingVpn" class="live-dot" aria-hidden="true" />
              <span v-else-if="store.connecting.value || checkingVpn" class="spinner xs" aria-hidden="true" />
              <span v-else class="idle-dot" aria-hidden="true" />
              <span data-testid="hero-eyebrow">{{ heroEyebrow }}</span>
            </span>
            <button
              v-if="wifiSceneActive"
              type="button"
              class="hero-scene-badge"
              :title="wifiSceneTitle"
              data-testid="home-wifi-scene-badge"
              @click="store.openSettings('network', 'wifi-scene')"
            >
              <Icon name="network" :size="12" />
              <span>{{ tr('Wi-Fi 场景已生效') }}</span>
              <span v-if="wifiSceneSsid" class="hero-scene-ssid ellipsis">{{ wifiSceneSsid }}</span>
            </button>
          </div>
          <div class="hero-pills-right">
            <button
              v-if="showExitIpTrigger"
              type="button"
              class="hero-exit-ip-btn hero-util-btn"
              :title="t('exitIp.onDemandHint')"
              :aria-label="t('exitIp.query')"
              data-testid="home-exit-ip-trigger"
              @click="store.queryExitIp({ manual: true })"
            >
              <Icon name="globe" :size="13" />
              <span>{{ tr('查出口 IP') }}</span>
            </button>
            <button
              v-if="trafficHistoryEnabled && !snap.connected"
              type="button"
              class="hero-stats-btn hero-util-btn"
              :title="t('settings.traffic.viewButton')"
              :aria-label="t('settings.traffic.viewButton')"
              data-testid="home-traffic-stats"
              @click="store.openTrafficStats()"
            >
              <Icon name="activity" :size="13" />
              <span>{{ t('traffic.viewStats') }}</span>
            </button>
            <button
              v-if="desktop && snap.mixed_port"
              type="button"
              class="hero-port-btn hero-util-btn mono"
              :class="{ copied: portCopied }"
              :title="tr('点击复制终端环境变量 (127.0.0.1:{0})', { 0: snap.mixed_port })"
              data-testid="copy-proxy-cmd"
              @click="onCopyProxyEnv"
            >
              <span>:{{ snap.mixed_port }}</span>
              <Icon :name="portCopied ? 'check' : 'copy'" :size="12" />
            </button>
            <button
              v-if="activeProfileLabel"
              type="button"
              class="hero-profile-pill"
              data-testid="mobile-profile-trigger"
              :aria-label="tr('当前配置：{0}，点击切换配置', { 0: activeProfileLabel })"
              :title="tr('当前配置：{0}（点击切换配置）', { 0: activeProfileLabel })"
              @click="snap.profiles.length ? openProfileSheet() : store.go('profiles')"
            >
              <Icon :name="profile ? (profile.kind === 'local' ? 'file' : 'link') : 'layers'" :size="13" />
              <span class="hero-profile ellipsis">{{ activeProfileLabel }}</span>
              <Icon name="chevron-down" :size="13" />
            </button>
          </div>
        </div>

        <div class="hero-main">
          <div class="hero-action" data-testid="home-action">
            <button
              type="button"
              class="connect-control"
              :class="status.tone"
              :disabled="store.connecting.value || checkingVpn"
              :aria-busy="store.connecting.value || checkingVpn || undefined"
              data-testid="power"
              @click="onPrimary"
            >
              <span class="connect-halo" aria-hidden="true" />
              <span class="connect-glyph">
                <span v-if="store.connecting.value || checkingVpn" class="spinner sm" data-testid="connect-spinner" />
                <Icon v-else :name="connectIcon" :size="compact ? 34 : 30" :stroke="2.2" />
              </span>
              <span class="connect-label">{{ connectLabel }}</span>
            </button>
          </div>

          <div class="hero-state">
            <div class="hero-headline">
              <h1 class="status-word" data-testid="status">{{ status.word }}</h1>
              <span v-if="activeMode" class="hero-mode-badge" data-testid="hero-mode-badge">
                <Icon :name="activeMode.icon" :size="12" aria-hidden="true" />
                <span>{{ activeMode.label }}</span>
              </span>
            </div>
            <p v-if="store.connectStage.value" class="hero-sub muted" role="status">{{ store.connectStage.value }}</p>
            <div v-else class="hero-context">
              <button
                v-if="primaryGroup && snap.mode !== 'direct'"
                type="button"
                class="hero-node-pill"
                data-testid="hero-node-pill"
                :title="tr('点击切换「{0}」节点', { 0: primaryGroup.name })"
                @click="openNodePicker(primaryGroup.name)"
              >
                <span class="hero-node-badge" :class="{ flag: Boolean(heroFlag) }" aria-hidden="true">
                  <template v-if="heroFlag">{{ heroFlag }}</template>
                  <Icon v-else name="globe" :size="18" />
                </span>
                <span class="hero-node-text">
                  <!-- Phones show only the server (or relay → server) the traffic leaves through. -->
                  <ChainPath class="hero-node-name" :hops="compact ? heroHopsOf(primaryGroup) : (primaryGroup.now ? hopsOf(primaryGroup) : [primaryGroup.name])" :groups="groupNames" />
                  <span class="hero-node-group">{{ primaryGroup.name }}</span>
                </span>
                <span
                  v-if="primaryDelay.tone !== 'none'"
                  class="hero-node-delay mono"
                  :class="primaryDelay.tone"
                >{{ primaryDelay.text }}</span>
                <Icon name="chevron-right" :size="16" class="hero-node-chevron" />
              </button>
              <p v-else-if="snap.mode === 'direct'" class="hero-sub muted">
                <span>{{ tr('当前直连出站 · 不经过代理节点') }}</span>
                <button
                  type="button"
                  class="link-btn"
                  :disabled="modeBusy"
                  data-testid="home-switch-rule"
                  @click="store.setMode('rule')"
                >{{ tr('切回规则模式') }}</button>
              </p>
              <p v-else-if="!profile && !snap.custom_profile_active" class="hero-sub muted">{{ tr('选择一份配置后即可开启代理') }}</p>
              <p v-else class="hero-sub muted">
                <span>{{ activeMode ? tr('{0}模式', { 0: activeMode.label }) : tr('就绪') }}</span>
                <template v-if="snap.connected && snap.running_engine">
                  <span>· {{ tr('{0} 内核', { 0: snap.running_engine === 'rust' ? 'Rust' : 'Mihomo' }) }}</span>
                </template>
                <template v-if="store.isAndroid.value && snap.mixed_port">
                  <span>{{ tr('· 端口') }} {{ snap.mixed_port }}</span>
                </template>
              </p>
            </div>
          </div>
        </div>

        <div v-if="showBareTakeoverActions" class="hero-bare-actions" data-testid="hero-bare-actions">
          <template v-if="store.isAndroid.value">
            <button
              type="button"
              class="btn primary sm"
              :disabled="store.connecting.value"
              :aria-busy="store.connecting.value || undefined"
              data-testid="hero-enable-vpn"
              @click="store.connect()"
            >
              <Icon name="shield" :size="14" />
              <span>{{ tr('启用') }} VPN</span>
            </button>
          </template>
          <template v-else-if="!showDesktopTakeoverCard">
            <button
              type="button"
              class="btn primary sm"
              :disabled="Boolean(store.busy.proxy)"
              :aria-busy="Boolean(store.busy.proxy) || undefined"
              data-testid="hero-enable-proxy"
              @click="store.setSystemProxy(true)"
            >
              <span v-if="store.busy.proxy" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="monitor" :size="14" />
              <span>{{ tr('启用系统代理') }}</span>
            </button>
            <button
              type="button"
              class="btn ghost sm"
              :disabled="Boolean(store.busy.tun)"
              :aria-busy="Boolean(store.busy.tun) || undefined"
              data-testid="hero-enable-tun"
              @click="store.setTun(true)"
            >
              <span v-if="store.busy.tun" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="shield" :size="14" />
              <span>{{ tr('启用 TUN') }}</span>
            </button>
          </template>
          <button v-if="!failureText && !connected" type="button" class="btn ghost sm" data-testid="stop-bare-kernel" @click="store.disconnect()">{{ tr('停止') }}</button>
        </div>

        <!-- Live traffic: two rate tiles over one shared chart. -->
        <Transition name="hero-reveal">
          <div v-if="snap.connected" class="hero-traffic">
            <div class="hero-rates" data-testid="rates">
              <div class="rate down">
                <span class="rate-label"><span class="rate-icon"><Icon name="down" :size="12" :stroke="2.6" /></span>{{ tr('下载') }}</span>
                <span class="rate-value">{{ speedParts(snap.download).value }}<span class="rate-unit">{{ speedParts(snap.download).unit }}</span></span>
                <span v-if="snap.download_total != null" class="rate-total">{{ tr('本次') }} {{ formatBytes(snap.download_total) }}</span>
              </div>
              <div class="rate up">
                <span class="rate-label"><span class="rate-icon"><Icon name="up" :size="12" :stroke="2.6" /></span>{{ tr('上传') }}</span>
                <span class="rate-value">{{ speedParts(snap.upload).value }}<span class="rate-unit">{{ speedParts(snap.upload).unit }}</span></span>
                <span v-if="snap.upload_total != null" class="rate-total">{{ tr('本次') }} {{ formatBytes(snap.upload_total) }}</span>
              </div>
            </div>
            <div class="hero-chart" data-testid="traffic-card">
              <TrafficChart
                :up="store.traffic.value.up"
                :down="store.traffic.value.down"
                :height="compact ? 52 : 72"
                :collecting="store.trafficSamples.value < MIN_CHART_SAMPLES"
                hide-legend
              >
                <!-- History entry sits in the chart header only while traffic history recording is enabled (R4). -->
                <template v-if="trafficHistoryEnabled" #head-end>
                  <button type="button" class="chart-link" data-testid="open-traffic-stats" @click="store.openTrafficStats()">
                    {{ t('settings.traffic.open') }}<Icon name="chevron-right" :size="12" />
                  </button>
                </template>
              </TrafficChart>
            </div>
          </div>
        </Transition>

        <!-- Connections and uptime lead; kernel memory and version stay as a quiet footnote. -->
        <Transition name="hero-reveal">
          <dl v-if="snap.connected && runtime.length" class="runtime" data-testid="runtime">
            <div
              v-for="item in runtime"
              :key="item.key"
              class="runtime-item"
              :class="{ minor: item.key === 'memory' || item.key === 'kernel' }"
              :data-testid="`runtime-${item.key}`"
            >
              <dt>{{ item.label }}</dt>
              <dd>
                <button v-if="item.key === 'connections'" type="button" class="runtime-link" @click="store.go('connections')">
                  {{ item.value }}<Icon name="chevron-right" :size="13" />
                </button>
                <template v-else>{{ item.value }}</template>
              </dd>
            </div>
          </dl>
        </Transition>
      </section>

      <div class="home-columns">
        <div class="home-col">
          <!-- Control Center: Outbound Mode + Tactile Traffic Takeover Bento Tiles -->
          <section class="card home-aux-card control-card" data-testid="control-card">
            <div class="control-block" data-testid="mode-card">
              <header class="control-head">
                <h2>{{ tr('出站模式') }}</h2>
                <p class="mode-hint" aria-live="polite" data-testid="mode-hint">{{ modeBusy ? tr('切换中…') : modeHint }}</p>
              </header>
              <div class="mode-segmented" data-testid="mode-segmented">
                <Segmented
                  :model-value="snap.mode"
                  :options="MODE_OPTIONS"
                  :label="tr('出站模式')"
                  :disabled="modeBusy"
                  @update:model-value="store.setMode"
                />
              </div>
            </div>

            <div v-if="desktop && !snap.packet_tunnel" class="control-block takeover" data-testid="takeover-card">
              <header class="control-head">
                <h2>{{ tr('流量接管') }}</h2>
                <p
                  class="mode-hint takeover-hint-text"
                  :class="{ 'text-warn': snap.kernel_running && !takeoverOn }"
                  data-testid="takeover-hint"
                >
                  <Icon v-if="snap.kernel_running && !takeoverOn" name="alert" :size="13" aria-hidden="true" />
                  <span>{{ takeoverSummary }}</span>
                </p>
              </header>
              <div class="takeover-list">
                <div
                  class="takeover-row"
                  :class="{ active: snap.system_proxy, busy: Boolean(store.busy.proxy) }"
                  @click="toggleSystemProxyTile"
                >
                  <span class="takeover-icon"><Icon name="monitor" :size="16" /></span>
                  <div class="takeover-body">
                    <strong>{{ tr('系统代理') }}</strong>
                    <p class="ellipsis">{{ proxySubtitle }}</p>
                  </div>
                  <div class="takeover-actions" @click.stop>
                    <button
                      type="button"
                      class="icon-btn sm"
                      :title="tr('系统代理设置')"
                      :aria-label="tr('系统代理设置')"
                      data-testid="proxy-settings-link"
                      @click="store.openSettings('proxy')"
                    >
                      <Icon name="sliders" :size="14" />
                    </button>
                    <Toggle
                      :model-value="snap.system_proxy"
                      :busy="store.busy.proxy"
                      :label="tr('系统代理')"
                      data-testid="toggle-proxy"
                      @update:model-value="store.setSystemProxy"
                    />
                  </div>
                </div>

                <div
                  class="takeover-row"
                  :class="{ active: snap.tun, busy: Boolean(store.busy.tun) }"
                  @click="toggleTunTile"
                >
                  <span class="takeover-icon"><Icon name="shield" :size="16" /></span>
                  <div class="takeover-body">
                    <strong>{{ tr('TUN 模式') }}</strong>
                    <p class="ellipsis">{{ tunSubtitle }}</p>
                  </div>
                  <div class="takeover-actions" @click.stop>
                    <button
                      type="button"
                      class="icon-btn sm"
                      :title="tr('TUN 设置')"
                      :aria-label="tr('TUN 设置')"
                      data-testid="tun-settings-link"
                      @click="store.openSettings('tun')"
                    >
                      <Icon name="sliders" :size="14" />
                    </button>
                    <Toggle
                      :model-value="snap.tun"
                      :busy="store.busy.tun"
                      :label="tr('TUN 模式')"
                      data-testid="toggle-tun"
                      @update:model-value="store.setTun"
                    />
                  </div>
                </div>
              </div>
            </div>
          </section>

          <section class="card home-aux-card home-subscription" data-testid="profile-card">
            <header class="card-head">
              <h2>{{ tr('当前配置') }}</h2>
              <button type="button" class="btn ghost sm" @click="store.go('profiles')">{{ tr('管理') }}<Icon name="chevron-right" :size="14" /></button>
            </header>
            <template v-if="profile">
              <div class="sub-head">
                <span class="sub-icon"><Icon :name="profile.kind === 'local' ? 'file' : 'link'" /></span>
                <div class="grow min0">
                  <strong class="ellipsis">{{ profile.name }}</strong>
                  <p class="muted small">
                    {{ profile.kind === 'local' ? tr('本地配置') : tr('更新于 {0}', { 0: formatRelative(profile.updated_ms ?? profile.last_success_ms) }) }}
                    <template v-if="profile.proxy_count"> · {{ profile.proxy_count }} {{ tr('个节点') }}</template>
                  </p>
                </div>
                <button
                  v-if="profile.kind === 'subscription'"
                  type="button"
                  class="btn ghost sm"
                  :disabled="updateBusy"
                  :aria-busy="updateBusy || undefined"
                  data-testid="update-subscription"
                  @click="store.update(profile.id)"
                >
                  <span v-if="updateBusy" class="spinner xs" aria-hidden="true" />
                  <Icon v-else name="refresh" :size="14" />
                  {{ updateBusy ? tr('更新中') : tr('更新') }}
                </button>
              </div>
              <div v-if="usage != null || profile.expire" class="usage">
                <div v-if="usage != null" class="usage-bar">
                  <span
                    :style="{ width: `${usage > 0 ? Math.max(usage, 1.5) : 0}%` }"
                    :class="{
                      danger: usage >= 98 || (expireDays != null && expireDays < 0),
                      warn: usage > 85 && usage < 98 && (expireDays == null || expireDays >= 0),
                    }"
                  />
                </div>
                <div class="usage-text small">
                  <span v-if="usage != null" class="mono">
                    {{ formatBytes(profile.used) }} / {{ formatBytes(profile.total) }}
                    <span v-if="remainingBytes != null" class="muted">{{ tr('· 剩 {0}', { 0: formatBytes(remainingBytes) }) }}</span>
                  </span>
                  <span v-else class="muted">{{ tr('不限流量') }}</span>
                  <span
                    v-if="profile.expire"
                    :class="{
                      'text-error': expireDays != null && expireDays < 0,
                      'text-warn': expireDays != null && expireDays >= 0 && expireDays <= 7,
                    }"
                  >
                    {{ expireDays != null && expireDays < 0 ? tr('已过期') : tr('{0} 到期 · 剩 {1} 天', { 0: formatDate(profile.expire), 1: expireDays }) }}
                  </span>
                </div>
              </div>
              <div v-else-if="infoNodeQuota" class="usage" data-testid="home-info-quota">
                <div v-if="infoNodeQuota.usage" class="usage-bar">
                  <span
                    :style="{ width: `${infoNodeQuota.usage.percent > 0 ? Math.max(infoNodeQuota.usage.percent, 1.5) : 0}%` }"
                    :class="{
                      danger: infoNodeQuota.usage.percent >= 98,
                      warn: infoNodeQuota.usage.percent > 85 && infoNodeQuota.usage.percent < 98,
                    }"
                  />
                </div>
                <div class="usage-text small">
                  <span v-if="infoNodeQuota.usage" class="mono">
                    {{ infoNodeQuota.usage.used }} / {{ infoNodeQuota.usage.total }}
                    <span v-if="infoNodeQuota.remaining" class="muted">{{ tr('· 剩 {0}', { 0: infoNodeQuota.remaining.value }) }}</span>
                  </span>
                  <span v-else-if="infoNodeQuota.remaining" class="mono">{{ tr('剩余 {0}', { 0: infoNodeQuota.remaining.value }) }}</span>
                  <span v-if="infoNodeQuota.expire">{{ tr('到期 {0}', { 0: infoNodeQuota.expire.value }) }}</span>
                  <span v-else-if="infoNodeQuota.resetDays" class="muted">{{ resetDaysText(infoNodeQuota.resetDays.value) }}</span>
                </div>
              </div>
              <p v-else class="muted small">{{ tr('本地或无流量统计信息') }}</p>
              <p v-if="profile.failure" class="field-error home-profile-failure" role="alert">
                <Icon name="alert" :size="13" />
                <span class="grow">{{ tr(profile.failure) }}</span>
                <button
                  v-if="profile.kind === 'subscription'"
                  type="button"
                  class="btn ghost sm"
                  :disabled="updateBusy"
                  :aria-busy="updateBusy || undefined"
                  data-testid="home-profile-retry"
                  @click="store.update(profile.id)"
                >
                  <span v-if="updateBusy" class="spinner xs" aria-hidden="true" />
                  {{ updateBusy ? tr('更新中') : tr('重试') }}
                </button>
              </p>
              <p v-if="profile.override_error" class="field-error">
                <Icon name="alert" :size="13" /> {{ tr(profile.override_error) }}
                <button type="button" class="btn ghost sm" data-testid="home-override-fix" @click="openProfileOverride(profile.id)">{{ tr('修改覆写') }}</button>
              </p>
            </template>
            <template v-else-if="snap.custom_profile_active">
              <div class="sub-head" data-testid="home-custom-profile-summary">
                <span class="sub-icon"><Icon name="layers" /></span>
                <div class="grow min0">
                  <strong class="ellipsis">{{ t('customNodes.standaloneActive') }}</strong>
                  <p class="muted small">
                    {{ tr('独立使用 {0} 个已启用的自建节点', { 0: enabledCustomNodeCount }) }}
                  </p>
                </div>
              </div>
              <p class="muted small">{{ tr('未依赖远程订阅，可在配置页增删节点或配置落地分流规则') }}</p>
            </template>
            <p v-else-if="!snap.profiles.length && snap.custom_nodes.nodes.length > 0" class="empty-line muted" data-testid="home-custom-only-hint">
              {{ tr('当前有 {0} 个自建节点，点击连接即可启用纯自建模式', { 0: snap.custom_nodes.nodes.length }) }}
            </p>
            <p v-else class="empty-line muted">{{ tr('还没有启用配置，去配置页选择一份') }}</p>
          </section>

          <!-- Exit IP (R40, R7): shown when auto_exit_ip is enabled, or temporarily after a manual on-demand query. -->
          <section
            v-if="showExitIpCard"
            class="card home-aux-card exit-ip-card"
            :class="{ stale: store.exitIpStale.value }"
            data-testid="exit-ip-card"
          >
            <header class="card-head">
              <h2>
                {{ t('exitIp.title') }}
                <span v-if="store.exitIpStale.value" class="tag sm warn" data-testid="exit-ip-stale">{{ t('exitIp.changed') }}</span>
              </h2>
              <div class="card-head-actions">
                <button
                  type="button"
                  class="chip-btn exit-ip-auto-chip"
                  :class="{ active: store.autoExitIp.value }"
                  :aria-pressed="store.autoExitIp.value"
                  :title="store.autoExitIp.value ? tr('关闭自动查询出口 IP') : tr('开启连接或切节点后自动查询出口 IP')"
                  data-testid="exit-ip-auto-toggle"
                  @click="store.setAutoExitIp(!store.autoExitIp.value)"
                >
                  {{ store.autoExitIp.value ? tr('自动查询') : tr('开启自动查询') }}
                </button>
                <button
                  v-if="store.exitIp.value"
                  type="button"
                  class="btn ghost sm"
                  :class="{ 'accent-text': store.exitIpStale.value }"
                  :disabled="!snap.connected || store.exitIpBusy.value"
                  :aria-busy="store.exitIpBusy.value || undefined"
                  data-testid="exit-ip-refresh"
                  @click="store.queryExitIp({ manual: !store.autoExitIp.value })"
                >
                  <span v-if="store.exitIpBusy.value" class="spinner xs" aria-hidden="true" />
                  <Icon v-else name="refresh" :size="14" />
                  {{ store.exitIpBusy.value ? t('exitIp.querying') : t('exitIp.refresh') }}
                </button>
                <button
                  v-if="!store.autoExitIp.value"
                  type="button"
                  class="icon-btn sm"
                  :title="tr('收起')"
                  :aria-label="tr('收起')"
                  data-testid="exit-ip-dismiss"
                  @click="store.clearExitIp()"
                >
                  <Icon name="x" :size="14" />
                </button>
              </div>
            </header>
            <div v-if="store.exitIp.value" class="sub-head exit-ip-result" data-testid="exit-ip-result">
              <span class="sub-icon"><Icon name="globe" /></span>
              <div class="grow min0">
                <button
                  type="button"
                  class="exit-ip-value mono"
                  :class="{ copied: exitIpCopied }"
                  :title="t('exitIp.copy')"
                  data-testid="exit-ip-copy"
                  @click="onCopyExitIp"
                >
                  <span data-testid="exit-ip-value">{{ store.exitIp.value.ip }}</span><Icon :name="exitIpCopied ? 'check' : 'copy'" :size="12" class="exit-ip-copy-icon" />
                </button>
                <p class="muted small ellipsis exit-ip-line">
                  <span v-if="exitIpDetails?.flag" class="exit-ip-flag" aria-hidden="true" data-testid="exit-ip-flag">{{ exitIpDetails.flag }}</span>
                  <span data-testid="exit-ip-region" :title="t('exitIp.region', { region: store.exitIp.value.region || '—' })">{{ store.exitIp.value.region || '—' }}</span>
                  <span aria-hidden="true"> · </span>
                  <span data-testid="exit-ip-isp" :title="t('exitIp.isp', { isp: store.exitIp.value.isp || '—' })">{{ store.exitIp.value.isp || '—' }}</span>
                </p>
                <p v-if="exitIpDetails?.parts.length" class="small exit-ip-details" data-testid="exit-ip-details">
                  <span
                    v-for="part in exitIpDetails.parts"
                    :key="part.key"
                    class="exit-ip-detail"
                    :class="part.tone ? `risk-${part.tone}` : undefined"
                    :title="part.text"
                    :data-testid="`exit-ip-${part.key}`"
                  >{{ part.text }}</span>
                </p>
              </div>
            </div>
            <p v-if="store.exitIp.value" class="muted small exit-ip-meta" data-testid="exit-ip-meta">
              {{ t('exitIp.meta', { service: store.exitIp.value.service, time: formatClock(store.exitIp.value.time_ms) }) }}
            </p>
            <p v-if="store.exitIpError.value" class="field-error small exit-ip-note" role="alert" data-testid="exit-ip-error">
              <Icon name="alert" :size="13" />{{ tr(store.exitIpError.value) }}
            </p>
            <p v-if="!snap.connected" class="muted small exit-ip-note" data-testid="exit-ip-offline">
              {{ t('exitIp.offline') }}
            </p>
            <button
              v-if="!store.exitIp.value"
              type="button"
              class="btn sm block exit-ip-query"
              :disabled="!snap.connected || store.exitIpBusy.value"
              :aria-busy="store.exitIpBusy.value || undefined"
              data-testid="exit-ip-query"
              @click="store.queryExitIp({ manual: !store.autoExitIp.value })"
            >
              <span v-if="store.exitIpBusy.value" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="globe" :size="14" />
              {{
                store.exitIpBusy.value
                  ? t('exitIp.querying')
                  : store.exitIpError.value
                    ? t('exitIp.retry')
                    : t('exitIp.query')
              }}
            </button>
          </section>

          <!-- 今日用量 (R7): rendered only while the Home card preference is on. -->
          <section v-if="todayUsageOn" class="card home-aux-card today-usage-card" data-testid="today-usage-card">
            <header class="card-head">
              <h2>{{ tr('今日用量') }}</h2>
              <button
                v-if="trafficHistoryEnabled || todaySummary?.total"
                type="button"
                class="btn ghost sm"
                data-testid="today-usage-open"
                @click="store.openTrafficStats()"
              >{{ t('settings.traffic.open') }}<Icon name="chevron-right" :size="14" /></button>
            </header>
            <template v-if="todaySummary && (trafficHistoryEnabled || todaySummary.total)">
              <div class="today-usage-figures">
                <div class="today-usage-figure">
                  <span class="muted small"><Icon name="down" :size="12" class="today-usage-icon down" />{{ tr('下载') }}</span>
                  <strong class="mono" data-testid="today-usage-download">{{ formatBytes(todaySummary.download) }}</strong>
                </div>
                <div class="today-usage-figure">
                  <span class="muted small"><Icon name="up" :size="12" class="today-usage-icon up" />{{ tr('上传') }}</span>
                  <strong class="mono" data-testid="today-usage-upload">{{ formatBytes(todaySummary.upload) }}</strong>
                </div>
              </div>
              <div v-if="todaySummary.proxyShare != null" class="today-usage-share" data-testid="today-usage-share">
                <div class="usage-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" :aria-valuenow="todaySummary.proxyShare" :aria-label="tr('代理占比')">
                  <span :style="{ width: `${todaySummary.proxyShare}%` }" />
                </div>
                <span class="muted small">{{ tr('代理 {0}% · 直连 {1}%', { 0: todaySummary.proxyShare, 1: 100 - todaySummary.proxyShare }) }}</span>
              </div>
              <p v-else class="muted small" data-testid="today-usage-empty">{{ tr('今天还没有记录到流量') }}</p>
            </template>
            <p v-else-if="todayUsage" class="muted small today-usage-off" data-testid="today-usage-off">
              <span class="grow">{{ tr('今日用量来自流量历史，开启记录后开始统计') }}</span>
              <button
                type="button"
                class="btn ghost sm"
                data-testid="today-usage-enable"
                @click="store.setTrafficRecording(true)"
              >{{ t('traffic.enable') }}</button>
            </p>
          </section>
        </div>

        <div class="home-col">
          <section class="card home-aux-card home-groups" :class="{ 'direct-dim': snap.mode === 'direct' }" data-testid="groups-card">
            <header class="card-head">
              <h2> {{ tr('代理组') }}<span v-if="allPickableGroups.length" class="card-count">{{ allPickableGroups.length }}</span>
                <span v-if="snap.mode === 'direct' && manualGroups.length" class="tag sm">{{ tr('直连中') }}</span>
              </h2>
              <div class="card-head-actions">
                <!-- Fills the delay slots below without a detour through the proxy page. -->
                <button
                  v-if="snap.connected && manualGroups.length && testBusy"
                  type="button"
                  class="btn ghost sm"
                  data-testid="home-cancel-test"
                  @click="store.cancelNodeTest()"
                >
                  <Icon name="x" :size="13" />
                  {{ tr('取消') }}
                </button>
                <button
                  v-if="snap.connected && manualGroups.length"
                  type="button"
                  class="btn ghost sm"
                  :disabled="testBlocked"
                  :aria-busy="testBusy || undefined"
                  :title="homeTestTitle"
                  data-testid="home-test-all"
                  @click="store.testAll()"
                >
                  <span v-if="testBusy" class="spinner xs" aria-hidden="true" />
                  <Icon v-else name="zap" :size="14" />
                  {{ testBusy ? tr('测速中') : tr('测速') }}
                </button>
                <button type="button" class="btn ghost sm" @click="store.go('proxies')">{{ tr('查看全部') }}<Icon name="chevron-right" :size="14" /></button>
              </div>
            </header>
            <p v-if="snap.mode === 'direct' && manualGroups.length" class="card-note muted small">{{ tr('当前为直连模式，新发起的连接不经过代理组') }}</p>
            <p v-if="!manualGroups.length" class="empty-line muted">{{ snap.nodes_notice ? tr(snap.nodes_notice) : tr('这份配置没有可手动选择的代理组') }}</p>
            <div v-else class="home-groups-grid">
              <div
                v-for="group in manualGroups"
                :key="group.name"
                role="button"
                tabindex="0"
                class="group-row"
                :class="{ pinned: isGroupPinned(group.name) }"
                :data-group="group.name"
                @click="openNodePicker(group.name)"
                @keydown="onGroupCardKeydown($event, group.name)"
              >
                <span class="group-row-icon"><GroupIcon :icon="group.icon" :type="group.group_type" :size="20" /></span>
                <div class="group-row-text">
                  <span class="group-row-head">
                    <span class="group-row-name" :title="group.name">{{ group.name }}</span>
                    <span v-if="autoTypeLabel(group)" class="tag sm" data-testid="home-group-type">{{ autoTypeLabel(group) }}</span>
                    <span
                      v-if="group.fixed"
                      class="tag sm accent"
                      :title="tr('已固定使用 {0}', { 0: group.fixed })"
                      data-testid="home-group-fixed"
                    >{{ tr('已固定') }}</span>
                  </span>
                  <span class="group-row-now">
                    <ChainPath :hops="hopsOf(group)" :groups="groupNames" fold data-testid="home-group-now" />
                  </span>
                </div>
                <span class="group-row-side">
                  <button
                    type="button"
                    class="icon-btn xs group-pin-btn"
                    :class="{ active: isGroupPinned(group.name) }"
                    :aria-pressed="isGroupPinned(group.name)"
                    :aria-label="isGroupPinned(group.name) ? tr('取消置顶') : tr('置顶')"
                    :title="isGroupPinned(group.name) ? tr('取消置顶') : tr('置顶')"
                    :data-testid="`pin-group-${group.name}`"
                    @click.stop="togglePinGroup(group.name)"
                    @keydown.stop
                  >
                    <Icon name="pin" :size="12" />
                  </button>
                  <span
                    class="delay home-group-delay mono"
                    :class="groupDelay(group).tone"
                    data-testid="home-group-delay"
                  >{{ groupDelay(group).text }}</span>
                  <Icon name="chevron-right" :size="14" class="group-row-arrow" />
                </span>
              </div>
            </div>
            <button
              v-if="hiddenGroupCount > 0"
              type="button"
              class="btn ghost sm block home-groups-more"
              data-testid="home-groups-expand"
              @click="showAllGroups = !showAllGroups"
            >
              <Icon :name="showAllGroups ? 'up' : 'chevron-down'" :size="14" />
              {{ showAllGroups ? tr('收起其余代理组') : tr('展开其余 {0} 个代理组', { 0: hiddenGroupCount }) }}
            </button>
          </section>
        </div>
      </div>
    </div>

    <Modal
      :open="profileSheetOpen"
      :title="tr('切换配置')"
      :subtitle="tr('选择后立即启用，无需离开首页')"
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
            failed: sheetFailureFor(item.id) !== null || sheetRefreshErrorFor(item.id) !== null,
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
              <span class="sub-icon sm"><Icon :name="item.kind === 'local' ? 'file' : 'link'" :size="16" /></span>
              <span class="profile-sheet-body">
                <span class="profile-sheet-title-row">
                  <span class="option-label profile-sheet-name" :title="item.name">{{ item.name }}</span>
                  <span v-if="item.current" class="tag accent sm" data-testid="sheet-current-tag">{{ tr('使用中') }}</span>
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
                  <span v-else-if="item.failure || item.override_error" class="text-error">{{ tr('· 有异常') }}</span>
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
            v-if="sheetRefreshErrorFor(item.id)"
            :id="`sheet-refresh-error-${item.id}`"
            class="profile-sheet-error field-error small"
            role="alert"
            :data-testid="`sheet-refresh-error-${item.id}`"
          >
            <Icon name="alert" :size="14" />
            <span class="grow">{{ tr(sheetRefreshErrorFor(item.id) ?? '') }}</span>
            <button
              type="button"
              class="btn ghost sm"
              :disabled="isSheetSwitching || isUpdatingProfile(item.id)"
              :aria-busy="isUpdatingProfile(item.id) || undefined"
              :data-testid="`sheet-refresh-retry-${item.id}`"
              @click.stop="refreshFromSheet(item)"
            >
              <span v-if="isUpdatingProfile(item.id)" class="spinner xs" aria-hidden="true" />
              {{ isUpdatingProfile(item.id) ? tr('更新中') : tr('重试') }}
            </button>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="isSheetSwitching" @click="manageFromSheet">{{ tr('管理配置') }}</button>
        <button type="button" class="btn primary" :disabled="isSheetSwitching" @click="addFromSheet"><Icon name="plus" :size="15" />{{ tr('添加新配置') }}</button>
      </template>
    </Modal>
    <NodePickerModal
      :open="Boolean(pickerGroup)"
      :group="pickerGroup"
      :compact="compact"
      @close="closeNodePicker"
    />
  </div>
</template>

<style scoped>
.hero-stats-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  flex: none;
  padding: 0 9px;
  border-radius: var(--radius-pill);
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-3);
  font-size: var(--text-xs);
  font-weight: 580;
  -webkit-tap-highlight-color: transparent;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.hero-stats-btn .icon {
  flex: none;
  color: var(--text-3);
}

.hero-stats-btn:hover {
  background: var(--hover);
  color: var(--text);
}

.hero-stats-btn:hover .icon {
  color: var(--text-2);
}

.hero-stats-btn:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

:global(.compact .hero-stats-btn) {
  padding: 0 8px;
}

.exit-ip-auto-chip {
  height: 24px;
  padding: 0 8px;
  font-size: 11px;
  border-radius: var(--radius-pill);
  color: var(--text-3);
  border-color: var(--border);
  background: transparent;
}

.exit-ip-auto-chip.active {
  color: var(--accent-ink);
  border-color: color-mix(in srgb, var(--accent) 28%, var(--border));
  background: var(--accent-soft);
}

.exit-ip-result {
  margin-bottom: 0;
}

.exit-ip-value {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  font-size: var(--text-lg);
  font-weight: 650;
  color: var(--text);
  border-radius: 6px;
  padding: 0 4px;
  margin: 0 -4px;
  transition: background var(--dur-fast) var(--ease);
}

.exit-ip-value > span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.exit-ip-value:hover {
  background: var(--hover);
}

.exit-ip-copy-icon {
  flex: none;
  color: var(--muted);
  opacity: 0.55;
  transition: opacity var(--dur-fast) var(--ease);
}

.exit-ip-value:hover .exit-ip-copy-icon,
.exit-ip-value:focus-visible .exit-ip-copy-icon,
.exit-ip-value.copied .exit-ip-copy-icon {
  opacity: 1;
}

.exit-ip-value.copied .exit-ip-copy-icon {
  color: var(--good);
}

@media (hover: none) {
  .exit-ip-copy-icon {
    opacity: 0.55;
  }
}

.exit-ip-line {
  margin-top: 2px;
}

.exit-ip-flag {
  margin-right: 4px;
}

/* ipapi.is details (R3): one quiet wrapped line of small chips. */
.exit-ip-details {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 6px;
  margin-top: 6px;
}

.exit-ip-detail {
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 1px 7px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  color: var(--text-2);
  font-size: var(--text-xs);
}

.exit-ip-detail.risk-low {
  color: var(--good-ink, var(--text-2));
}

.exit-ip-detail.risk-medium {
  color: var(--fair-ink);
}

.exit-ip-detail.risk-high {
  color: var(--poor-ink, var(--poor));
}

/* 今日用量 (R7). */
.today-usage-figures {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.today-usage-figure {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.today-usage-figure span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.today-usage-figure strong {
  font-size: var(--text-lg);
  font-variant-numeric: tabular-nums;
}

.today-usage-icon.down {
  color: var(--data-down);
}

.today-usage-icon.up {
  color: var(--data-up);
}

.today-usage-share {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 12px;
}

.today-usage-off {
  display: flex;
  align-items: center;
  gap: 8px;
}

.exit-ip-card.stale .exit-ip-value,
.exit-ip-card.stale .exit-ip-line {
  opacity: 0.6;
}

.exit-ip-meta {
  margin-top: 10px;
  font-size: var(--text-xs);
}

.exit-ip-note {
  margin-top: 8px;
}

.exit-ip-query {
  margin-top: 10px;
}

.accent-text {
  color: var(--accent-ink);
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
