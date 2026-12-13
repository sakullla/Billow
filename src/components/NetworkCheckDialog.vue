<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import { locale, tr } from '../lib/i18n'
import {
  leakCheckLabel,
  leakEvidenceLabel,
  leakEvidenceValue,
  leakReasonLabel,
  leakStatusLabel,
  probeCategoryLabel,
  probeElapsedLabel,
  probeReasonLabel,
  probeStatusLabel,
} from '../lib/i18n/diagnostics'
import { entryById, type PlatformContext } from '../lib/settings/catalog'
import { useStore, type NetworkCheckTab } from '../lib/store'
import {
  PROBE_SERVICES,
  type ExitIpInfo,
  type LeakCheck,
  type LeakCheckId,
  type LeakEvidence,
  type LeakStatus,
  type ProbeCategory,
  type ServiceProbeResult,
} from '../lib/types'

/**
 * Network Diagnostics Center (R8): spacious tall sheet / 760px desktop panel
 * with a unified health & exit-IP header, progressive categorized AI /
 * Streaming / Gaming service availability matrix, and progressive DNS / IPv6 /
 * WebRTC leak dashboard with structured evidence and 1-tap settings remediation.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()

const bi = (zh: string, en: string) => (locale.value === 'en' ? en : zh)

const SERVICE_CATEGORIES: readonly ProbeCategory[] = ['ai', 'streaming', 'gaming']
const LEAK_ORDER: readonly LeakCheckId[] = ['dns', 'ipv6', 'webrtc']
const LEAK_ICONS: Record<LeakCheckId, string> = {
  dns: 'globe',
  ipv6: 'network',
  webrtc: 'wifi',
}

const request = computed(() => store.networkCheck.value)
const tab = ref<NetworkCheckTab>(request.value?.tab ?? 'services')
const connected = computed(() => store.snapshot.value.connected)
const nodes = computed(() => request.value?.nodes ?? [])
const title = computed(() =>
  request.value?.label ? tr('网络检测 · {0}', { 0: request.value.label }) : tr('网络检测'),
)

/** Regional indicator flag for an ISO-3166 alpha-2 country code. */
function countryFlag(code: string | null | undefined): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(...[...code].map((letter) => 0x1f1e6 + letter.charCodeAt(0) - 65))
}

/** Active exit summary shown in the health header when probing the current exit. */
const activeExitLabel = computed(() => {
  const snap = store.snapshot.value
  if (snap.mode === 'direct') return bi('直连模式', 'Direct mode')
  const primary = snap.node_catalog.find((group) => !group.hidden && group.now)
  if (primary?.now) return `${primary.name} · ${primary.now}`
  return bi('当前代理出口', 'Active proxy exit')
})

// ── Service availability (progressive) ──

interface ServiceRun {
  /** `null` checks the current exit. */
  node: string | null
  pending: boolean
  /** Streamed & finalized results keyed by service id. */
  items: Record<string, ServiceProbeResult>
  /** Final ordered array once the backend promise resolves. */
  results: ServiceProbeResult[] | null
  error: string | null
  collapsed: boolean
}

const serviceRuns = ref<ServiceRun[]>([])
const serviceRunning = ref(false)
let serviceStop = false
let disposed = false
let fullCheckStop = false
const fullCheckRunning = ref(false)
let activeOffService: (() => void) | null = null
let activeOffLeak: (() => void) | null = null

interface ServiceCategoryItem {
  id: string
  name: string
  result: ServiceProbeResult | null
}

interface ServiceCategoryGroup {
  category: ProbeCategory | 'other'
  label: string
  services: ServiceCategoryItem[]
  done: number
  available: number
}

function serviceCategoriesFor(run: ServiceRun): ServiceCategoryGroup[] {
  const builtInIds = new Set<string>(PROBE_SERVICES.map((svc) => svc.id))
  const groups: ServiceCategoryGroup[] = SERVICE_CATEGORIES.map((category) => {
    const services: ServiceCategoryItem[] = PROBE_SERVICES.filter((svc) => svc.category === category).map((svc) => ({
      id: svc.id,
      name: svc.name,
      result: run.items[svc.id] ?? null,
    }))
    const done = services.filter((item) => item.result !== null).length
    const available = services.filter((item) => item.result?.status === 'available').length
    return { category, label: probeCategoryLabel(category), services, done, available }
  })
  const extras: ServiceCategoryItem[] = Object.values(run.items)
    .filter((item) => !builtInIds.has(item.id))
    .map((item) => ({ id: item.id, name: item.name, result: item }))
  if (extras.length) {
    groups.push({
      category: 'other',
      label: bi('其他服务', 'Other Services'),
      services: extras,
      done: extras.length,
      available: extras.filter((item) => item.result?.status === 'available').length,
    })
  }
  return groups
}

function runStats(run: ServiceRun) {
  const values = Object.values(run.items)
  const completed = values.length
  const total = Math.max(PROBE_SERVICES.length, completed)
  const available = values.filter((item) => item.status === 'available').length
  return { completed, total, available }
}

const serviceSummary = computed(() => {
  if (!serviceRuns.value.length) return { completed: 0, total: 0, available: 0 }
  let completed = 0
  let total = 0
  let available = 0
  for (const run of serviceRuns.value) {
    if (run.error) {
      total += PROBE_SERVICES.length
      completed += PROBE_SERVICES.length
    } else {
      const stats = runStats(run)
      total += stats.total
      completed += stats.completed
      available += stats.available
    }
  }
  return { completed, total, available }
})

async function runServices() {
  if (serviceRunning.value || !connected.value) return
  serviceRunning.value = true
  serviceStop = false
  try {
    if (leakRunning.value) {
      const pending = current
      cancelLeak()
      await pending
      if (disposed || serviceStop) return
    }
    const targets: (string | null)[] = nodes.value.length ? [...nodes.value] : [null]
    serviceRuns.value = targets.map((node) => ({
      node,
      pending: true,
      items: {},
      results: null,
      error: null,
      collapsed: false,
    }))
    // A group check probes one node after another so cancelling stops between nodes too.
    for (const [index, node] of targets.entries()) {
      const run = serviceRuns.value[index]!
      if (serviceStop || disposed) {
        run.pending = false
        run.error = tr('已取消')
        continue
      }
      const runId = store.nextProbeRunId()
      const off = store.onServiceProbeItem((event) => {
        if (disposed || event.node !== node) return
        run.items = { ...run.items, [event.result.id]: event.result }
      }, runId)
      activeOffService = off
      try {
        const results = await store.serviceProbe(node, null, runId)
        if (disposed) return
        const merged: Record<string, ServiceProbeResult> = { ...run.items }
        for (const item of results) merged[item.id] = item
        run.items = merged
        run.results = results
      } catch (error) {
        if (disposed) return
        run.error = tr(error instanceof Error ? error.message : String(error))
      } finally {
        off()
        if (activeOffService === off) activeOffService = null
        run.pending = false
      }
    }
  } finally {
    serviceRunning.value = false
  }
}

function cancelServices() {
  serviceStop = true
  fullCheckStop = true
  void store.cancelServiceProbe()
}

function statusTone(status: string): string {
  if (status === 'available') return 'good'
  if (status === 'restricted') return 'fair'
  if (status === 'unavailable') return 'poor'
  return 'muted'
}

function latencyTone(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return ''
  if (ms < 200) return 'fast'
  if (ms >= 450) return 'slow'
  return ''
}

// ── Leak test (progressive) ──

const leakChecksMap = ref<Partial<Record<LeakCheckId, LeakCheck>>>({})
const leakExitIp = ref<ExitIpInfo | null>(null)
const leakExitPending = ref(false)
const leakGatheringWebrtc = ref(false)
const leakStarted = ref(false)
const leakError = ref<string | null>(null)
const leakRunning = ref(false)
/** Set by cancel; WebRTC gathering happens before any backend call, so cancelling must stop it locally. */
let leakStop = false
/** Ends an in-flight WebRTC gathering early. */
let stopGathering: (() => void) | null = null

/**
 * Only the desktop system proxy leaves browser WebRTC outside the kernel, so
 * only there do the WebView's own STUN candidates matter. TUN, VPN and the
 * Packet Tunnel are measured by the backend with a STUN Binding over SOCKS5.
 */
const gathersWebrtc = computed(() => {
  const snap = store.snapshot.value
  return !store.isAndroid.value && !store.isIos.value && !snap.packet_tunnel && !snap.tun
})

/**
 * STUN candidates the WebView exposes. `null` means this WebView has no
 * WebRTC at all; the backend then runs a direct STUN Binding instead.
 */
async function gatherWebrtcCandidates(timeoutMs = 2500): Promise<string[] | null> {
  const Peer = (globalThis as { RTCPeerConnection?: typeof RTCPeerConnection }).RTCPeerConnection
  if (typeof Peer !== 'function') return null
  let peer: RTCPeerConnection | null = null
  try {
    peer = new Peer({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] })
    const found = new Set<string>()
    const done = new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, timeoutMs)
      stopGathering = () => {
        clearTimeout(timer)
        resolve()
      }
      peer!.onicecandidate = (event) => {
        if (!event.candidate) {
          clearTimeout(timer)
          resolve()
          return
        }
        const address = event.candidate.address ?? event.candidate.candidate.split(' ')[4]
        if (address && !address.endsWith('.local')) found.add(address)
      }
    })
    peer.createDataChannel('billow')
    await peer.setLocalDescription(await peer.createOffer())
    await done
    return [...found]
  } catch {
    return null
  } finally {
    stopGathering = null
    peer?.close()
  }
}

async function runLeak() {
  if (leakRunning.value || !connected.value) return
  leakRunning.value = true
  leakStop = false
  let off: (() => void) | null = null
  try {
    if (serviceRunning.value) {
      const pending = current
      cancelServices()
      await pending
      if (disposed || leakStop) return
    }
    leakError.value = null
    leakChecksMap.value = {}
    leakExitIp.value = null
    leakExitPending.value = true
    leakStarted.value = true

    let candidates: string[] | null = null
    if (gathersWebrtc.value) {
      leakGatheringWebrtc.value = true
      candidates = await gatherWebrtcCandidates()
      leakGatheringWebrtc.value = false
    }
    if (disposed) return
    // Cancelled while gathering: the leak test was never sent, so do not start it now.
    if (leakStop) {
      leakStarted.value = false
      leakError.value = tr('已取消')
      return
    }
    const runId = store.nextProbeRunId()
    off = store.onLeakTestItem((event) => {
      if (disposed) return
      if (event.phase === 'exit_ip') {
        leakExitPending.value = false
        if (event.exit_ip) leakExitIp.value = event.exit_ip
      } else if (event.check) {
        leakExitPending.value = false
        leakChecksMap.value = { ...leakChecksMap.value, [event.phase]: event.check }
      }
    }, runId)
    activeOffLeak = off
    const report = await store.leakTest(candidates, runId)
    if (disposed) return
    leakChecksMap.value = {
      dns: report.dns,
      ipv6: report.ipv6,
      webrtc: report.webrtc,
    }
  } catch (error) {
    if (disposed) return
    if (!Object.keys(leakChecksMap.value).length) {
      leakStarted.value = false
    }
    leakError.value = tr(error instanceof Error ? error.message : String(error))
  } finally {
    off?.()
    if (activeOffLeak === off) activeOffLeak = null
    leakExitPending.value = false
    leakGatheringWebrtc.value = false
    leakRunning.value = false
  }
}

function cancelLeak() {
  leakStop = true
  fullCheckStop = true
  stopGathering?.()
  void store.cancelServiceProbe()
}

const leakCompletedCount = computed(
  () => LEAK_ORDER.filter((id) => Boolean(leakChecksMap.value[id])).length,
)

const leakHasActivity = computed(
  () => leakStarted.value || leakCompletedCount.value > 0 || Boolean(leakError.value),
)

const currentPendingLeakPhase = computed<LeakCheckId | null>(() => {
  if (!leakRunning.value || leakGatheringWebrtc.value || leakExitPending.value) return null
  return LEAK_ORDER.find((id) => !leakChecksMap.value[id]) ?? null
})

function statusToneOf(status: LeakStatus | 'running'): string {
  if (status === 'safe') return 'good'
  if (status === 'risk') return 'poor'
  if (status === 'running') return 'running'
  return 'fair'
}

/** Live or final leak verdict. Any risk wins; unfinished items leave verdict open. */
const leakVerdict = computed<{ status: LeakStatus | 'running'; text: string; hint: string } | null>(() => {
  if (!leakStarted.value) return null
  if (leakRunning.value) {
    const hint = leakGatheringWebrtc.value
      ? bi('正在收集本地 WebRTC 候选地址…', 'Gathering local WebRTC candidates…')
      : leakExitPending.value
        ? bi('正在获取代理出口位置…', 'Resolving proxy exit IP…')
        : currentPendingLeakPhase.value
          ? bi(`正在检测 ${leakCheckLabel(currentPendingLeakPhase.value)}…`, `Checking ${leakCheckLabel(currentPendingLeakPhase.value)}…`)
          : bi('正在整理检测结果…', 'Finalizing leak report…')
    return {
      status: 'running',
      text: bi('正在进行隐私与泄漏检测', 'Running privacy & leak checks'),
      hint,
    }
  }
  const checks = LEAK_ORDER.map((id) => leakChecksMap.value[id]).filter((item): item is LeakCheck => Boolean(item))
  if (!checks.length) return null
  const risks = checks.filter((check) => check.status === 'risk').length
  if (risks) {
    const cancelled = checks.some((check) => check.reason === 'cancelled')
    return {
      status: 'risk',
      text: tr('{0} 项有风险', { 0: risks }),
      hint: cancelled
        ? bi('已保留已完成项的风险结论，按下方建议调整设置', 'Completed risk findings preserved; adjust settings below')
        : tr('部分流量可能绕过代理，按下方建议调整设置'),
    }
  }
  if (checks.some((check) => check.status === 'incomplete')) {
    const cancelled = checks.some((check) => check.reason === 'cancelled')
    return {
      status: 'incomplete',
      text: tr('检测未完成'),
      hint: cancelled
        ? bi('已取消剩余项目，下方保留已完成项的结果', 'Remaining checks cancelled; completed results are kept below')
        : tr('网络异常导致部分项目没有结论，请稍后重新检测'),
    }
  }
  return { status: 'safe', text: tr('未发现泄漏'), hint: tr('DNS、IPv6 与 WebRTC 均经过代理出口') }
})

function isMismatchEvidence(check: LeakCheck, item: LeakEvidence): boolean {
  if (check.status !== 'risk') return false
  return (
    item.kind === 'resolver' ||
    item.kind === 'ipv6_device' ||
    item.kind === 'stun_mapped' ||
    item.kind === 'webrtc_candidate'
  )
}

const platform = computed<PlatformContext>(() => ({
  android: store.isAndroid.value,
  ios: store.isIos.value,
  packetTunnel: store.snapshot.value.packet_tunnel,
  windows: store.isWindows.value,
  linux: store.isLinux.value,
  mac: store.isMac.value,
}))

/** Suggested settings rows that exist on this platform. */
function suggestions(check: LeakCheck) {
  return check.suggestions.flatMap((id) => {
    const entry = entryById(id)
    if (!entry || (entry.when && !entry.when(platform.value))) return []
    return [{ id, tab: entry.tab, title: entry.title() }]
  })
}

function openSuggestion(item: { id: string; tab: string }) {
  close()
  store.openSettings(item.tab as Parameters<typeof store.openSettings>[0], item.id)
}

// ── Unified Header, Exit IP & Tabs ──

const displayExitIp = computed<ExitIpInfo | null>(() => leakExitIp.value ?? store.exitIp.value)
const displayExitFlag = computed(() => countryFlag(displayExitIp.value?.country_code))
const displayExitMeta = computed(() => {
  const info = displayExitIp.value
  if (!info) return ''
  return [info.region, info.isp].filter(Boolean).join(' · ')
})

async function refreshExitIp() {
  if (!connected.value || store.exitIpBusy.value) return
  const fresh = await store.queryExitIp({ manual: true })
  if (!disposed && fresh) {
    leakExitIp.value = null
  }
}

function connectNow() {
  void store.connect()
}

const tabs = computed(() => {
  const s = serviceSummary.value
  const servicesLabel = s.completed > 0
    ? `${tr('服务可用性')} ${s.available}/${s.total}`
    : tr('服务可用性')
  let leakLabel = tr('泄漏检测')
  const v = leakVerdict.value
  if (v && v.status !== 'running') {
    if (v.status === 'safe') leakLabel = `${tr('泄漏检测')} · ${leakStatusLabel('safe')}`
    else if (v.status === 'risk') leakLabel = `${tr('泄漏检测')} · ${v.text}`
    else leakLabel = `${tr('泄漏检测')} · ${leakStatusLabel('incomplete')}`
  }
  return [
    { id: 'services' as NetworkCheckTab, label: servicesLabel },
    { id: 'leak' as NetworkCheckTab, label: leakLabel },
  ]
})

const activeProgress = computed(() => {
  if (fullCheckRunning.value) {
    const serviceTotal = serviceSummary.value.total || PROBE_SERVICES.length
    const total = serviceTotal + LEAK_ORDER.length
    const completed = serviceSummary.value.completed + leakCompletedCount.value
    const pct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0
    const label = serviceRunning.value
      ? bi('全面体检 · 正在检测服务可用性…', 'Full check · Probing services…')
      : leakRunning.value
        ? bi(
            `全面体检 · ${leakVerdict.value?.hint ?? '正在检测隐私与泄漏…'}`,
            `Full check · ${leakVerdict.value?.hint ?? 'Running leak checks…'}`,
          )
        : bi('全面体检进行中…', 'Full check in progress…')
    return { completed, total, pct, tone: '', label }
  }
  if (tab.value === 'services') {
    const { completed, total, available } = serviceSummary.value
    const pct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0
    const tone = serviceRunning.value
      ? ''
      : total > 0 && available === total
        ? 'good'
        : available === 0 && completed > 0
          ? 'poor'
          : ''
    const label = serviceRunning.value
      ? bi(`正在检测服务可用性…`, 'Probing service availability…')
      : bi(`服务可用性：${available}/${total} 可用`, `Availability: ${available}/${total} available`)
    return { completed, total, pct, tone, label }
  }
  const completed = leakCompletedCount.value
  const total = LEAK_ORDER.length
  const pct = Math.min(100, Math.round((completed / total) * 100))
  const v = leakVerdict.value
  const tone = !v || v.status === 'running' ? '' : statusToneOf(v.status)
  const label = leakRunning.value
    ? v?.hint ?? bi('正在检测隐私与泄漏…', 'Running leak checks…')
    : v?.text ?? bi('隐私与泄漏检测', 'Privacy & leak test')
  return { completed, total: leakStarted.value ? total : 0, pct, tone, label }
})

// ── Lifecycle & Full Check ──

const running = computed(() => serviceRunning.value || leakRunning.value || fullCheckRunning.value)
let current: Promise<void> | null = null

function track(task: Promise<void>) {
  const tracked: Promise<void> = task.finally(() => {
    if (current === tracked) current = null
  })
  current = tracked
  return tracked
}

function start(which: NetworkCheckTab) {
  track(which === 'services' ? runServices() : runLeak())
}

function cancelActive() {
  fullCheckStop = true
  const hadService = serviceRunning.value
  const hadLeak = leakRunning.value || fullCheckRunning.value
  if (hadService) cancelServices()
  if (hadLeak) cancelLeak()
  if (!hadService && !hadLeak) void store.cancelServiceProbe()
}

async function runAll() {
  if (running.value || !connected.value || nodes.value.length) return
  fullCheckRunning.value = true
  fullCheckStop = false
  // Reset leak counters upfront so combined 0/12 progress reflects the new full run.
  leakChecksMap.value = {}
  leakStarted.value = false
  leakError.value = null
  try {
    await track(runServices())
    if (disposed || fullCheckStop || serviceStop) return
    await track(runLeak())
  } finally {
    fullCheckRunning.value = false
  }
}

function close() {
  emit('close')
}

watch(tab, (next) => {
  // The other tab starts on first view when idle; results stay until the user reruns.
  if (!connected.value || running.value) return
  if (next === 'services' && !serviceRuns.value.length) start('services')
  if (next === 'leak' && !leakStarted.value && !leakError.value) start('leak')
})

watch(connected, (isNow, was) => {
  if (!isNow) {
    leakExitIp.value = null
    return
  }
  if (isNow && !was && !running.value) {
    if (tab.value === 'services' && !serviceRuns.value.length) start('services')
    else if (tab.value === 'leak' && !leakStarted.value && !leakError.value) start('leak')
  }
})

// A new request (another node or group) replaces the previous run once the
// cancelled one has settled, so the two never compete for the probe group.
watch(
  () => request.value?.id,
  async (id, previous) => {
    if (id == null || previous == null || id === previous) return
    if (running.value) {
      serviceStop = true
      leakStop = true
      fullCheckStop = true
      stopGathering?.()
      void store.cancelServiceProbe()
    }
    await current
    if (disposed || request.value?.id !== id) return
    serviceRuns.value = []
    leakChecksMap.value = {}
    leakExitIp.value = null
    leakStarted.value = false
    leakError.value = null
    const next = request.value?.tab ?? 'services'
    if (tab.value === next) {
      if (connected.value) start(next)
    } else {
      tab.value = next
    }
  },
)

onMounted(() => {
  if (connected.value) start(tab.value)
})

onBeforeUnmount(() => {
  disposed = true
  fullCheckStop = true
  activeOffService?.()
  activeOffService = null
  activeOffLeak?.()
  activeOffLeak = null
  stopGathering?.()
  if (running.value) void store.cancelServiceProbe()
})
</script>

<template>
  <Modal :title="title" wide detent="tall" @close="close">
    <div class="netcheck" data-testid="network-check">
      <!-- Unified Health & Exit-IP Header -->
      <header class="diag-hero" data-testid="network-check-header">
        <div class="diag-hero-top">
          <div class="diag-target">
            <span class="icon-pill accent diag-target-icon" aria-hidden="true">
              <Icon :name="nodes.length ? 'server' : 'shield'" :size="17" />
            </span>
            <div class="diag-target-copy">
              <div class="diag-target-title">
                <span class="ellipsis">
                  {{ nodes.length ? (request?.label || nodes[0]) : bi('当前出口', 'Current exit') }}
                </span>
                <span v-if="nodes.length > 1" class="diag-target-pill">
                  {{ bi(`${nodes.length} 个节点`, `${nodes.length} nodes`) }}
                </span>
              </div>
              <span class="diag-target-sub">
                {{
                  !connected
                    ? bi('未连接代理', 'Proxy disconnected')
                    : nodes.length
                      ? tr('经隐藏探测组逐个检测节点，不改变当前选择')
                      : activeExitLabel
                }}
              </span>
            </div>
          </div>

          <div class="diag-hero-actions">
            <button
              v-if="!nodes.length && connected && !running"
              type="button"
              class="btn ghost sm"
              data-testid="network-check-run-all"
              @click="runAll"
            >
              <Icon name="sparkles" :size="14" />{{ bi('全面体检', 'Full check') }}
            </button>
            <button
              v-if="running"
              type="button"
              class="btn ghost sm"
              data-testid="network-check-cancel"
              @click="cancelActive"
            >
              <Icon name="stop" :size="14" />{{ tr('取消') }}
            </button>
            <button
              v-else-if="tab === 'services'"
              type="button"
              class="btn primary sm"
              :disabled="!connected"
              data-testid="network-check-run-services"
              @click="start('services')"
            >
              <Icon name="refresh" :size="14" />{{ serviceRuns.length ? tr('重新检测') : tr('开始检测') }}
            </button>
            <button
              v-else
              type="button"
              class="btn primary sm"
              :disabled="!connected"
              data-testid="network-check-run-leak"
              @click="start('leak')"
            >
              <Icon name="refresh" :size="14" />{{ leakHasActivity ? tr('重新检测') : tr('开始检测') }}
            </button>
          </div>
        </div>

        <!-- Integrated Exit IP Strip (cached or streamed from leak test; never auto-queries) -->
        <div v-if="connected && !nodes.length" class="diag-exit-bar" data-testid="network-check-exit-ip">
          <div class="diag-exit-main">
            <template v-if="displayExitIp">
              <span v-if="displayExitFlag" class="diag-exit-flag" aria-hidden="true">{{ displayExitFlag }}</span>
              <span class="diag-exit-ip">{{ displayExitIp.ip }}</span>
              <span v-if="displayExitMeta" class="diag-exit-meta">{{ displayExitMeta }}</span>
            </template>
            <template v-else-if="leakExitPending && leakRunning">
              <span class="spinner xs" aria-hidden="true" />
              <span class="muted small">{{ bi('正在获取代理出口 IP…', 'Resolving proxy exit IP…') }}</span>
            </template>
            <template v-else>
              <Icon name="locate" :size="14" class="muted" />
              <span class="muted small">{{ bi('出口 IP · 按需查询', 'Exit IP · On-demand') }}</span>
            </template>
          </div>
          <button
            type="button"
            class="btn ghost sm diag-exit-action"
            :disabled="store.exitIpBusy.value"
            :aria-label="bi('查询出口 IP', 'Check exit IP')"
            data-testid="network-check-refresh-exit-ip"
            @click="refreshExitIp"
          >
            <span v-if="store.exitIpBusy.value" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="refresh" :size="13" />
            {{ displayExitIp ? bi('刷新', 'Refresh') : bi('查询', 'Check') }}
          </button>
        </div>

        <!-- Live Progress Indicator -->
        <div
          v-if="connected && activeProgress.total > 0"
          class="diag-progress"
          data-testid="network-check-progress"
        >
          <div class="diag-progress-meta">
            <span class="ellipsis">{{ activeProgress.label }}</span>
            <span class="diag-progress-count">{{ activeProgress.completed }} / {{ activeProgress.total }}</span>
          </div>
          <div
            class="diag-progress-track"
            role="progressbar"
            :aria-valuenow="activeProgress.completed"
            aria-valuemin="0"
            :aria-valuemax="activeProgress.total"
          >
            <div
              class="diag-progress-fill"
              :class="activeProgress.tone"
              :style="{ width: `${activeProgress.pct}%` }"
            />
          </div>
        </div>
      </header>

      <Segmented
        v-model="tab"
        :options="tabs"
        size="sm"
        block
        :label="tr('检测项目')"
        data-testid="network-check-tabs"
      />

      <!-- Disconnected Empty State -->
      <div v-if="!connected" class="diag-offline" role="status" data-testid="network-check-offline">
        <span class="icon-pill lg accent diag-offline-icon" aria-hidden="true">
          <Icon name="shield-alert" :size="22" />
        </span>
        <div class="diag-offline-title">{{ tr('还没有连接，连接后才能检测') }}</div>
        <p class="diag-offline-desc">
          {{
            bi(
              '连接代理后即可实时检测 AI / 流媒体解锁状态，并实测 DNS、IPv6 与 WebRTC 泄漏风险。',
              'Connect to probe AI & streaming availability and run live DNS, IPv6, and WebRTC leak checks.',
            )
          }}
        </p>
        <div v-if="store.hasProfiles.value" class="diag-offline-actions">
          <button
            type="button"
            class="btn primary sm"
            :disabled="store.connecting.value"
            data-testid="network-check-connect"
            @click="connectNow"
          >
            <span v-if="store.connecting.value" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="power" :size="14" />
            {{ tr('立即连接') }}
          </button>
        </div>
      </div>

      <!-- Service Availability Matrix (Progressive AI / Streaming / Gaming) -->
      <section v-else-if="tab === 'services'" class="netcheck-pane" data-testid="network-check-services">
        <div class="diag-node-list">
          <div
            v-for="run in serviceRuns"
            :key="run.node ?? '__exit__'"
            :class="nodes.length ? 'diag-node-card' : 'diag-section'"
            :data-node="run.node ?? undefined"
            data-testid="network-check-node"
          >
            <button
              v-if="nodes.length"
              type="button"
              class="diag-node-head"
              :aria-expanded="!run.collapsed"
              @click="run.collapsed = !run.collapsed"
            >
              <Icon
                :name="run.collapsed ? 'chevron-right' : 'chevron-down'"
                :size="15"
                class="diag-node-chevron"
              />
              <span class="ellipsis">{{ run.node }}</span>
              <span class="diag-node-summary">
                <span v-if="run.pending" class="spinner xs" aria-hidden="true" />
                <span v-if="run.error" class="netcheck-badge poor">{{ tr('检测失败') }}</span>
                <span
                  v-else
                  class="netcheck-badge"
                  :class="runStats(run).completed ? (runStats(run).available ? 'good' : 'muted') : 'pending'"
                >
                  {{ runStats(run).available }}/{{ runStats(run).total }} {{ tr('可用') }}
                </span>
              </span>
            </button>

            <div v-show="!run.collapsed" :class="nodes.length ? 'diag-node-body' : ''">
              <p v-if="run.error" class="field-error small" role="alert" data-testid="network-check-error">
                <Icon name="alert" :size="13" />{{ run.error }}
              </p>

              <div v-else class="diag-categories">
                <div
                  v-for="group in serviceCategoriesFor(run)"
                  :key="group.category"
                  class="diag-category"
                  :data-category="group.category"
                >
                  <div class="diag-category-head">
                    <span class="diag-section-label">{{ group.label }}</span>
                    <span class="diag-category-count">
                      {{ group.available }}/{{ group.services.length }}
                    </span>
                  </div>
                  <ul class="diag-service-grid">
                    <li
                      v-for="svc in group.services"
                      :key="svc.id"
                      class="diag-service-card"
                      :class="svc.result ? `is-${svc.result.status}` : 'is-pending'"
                      :data-service="svc.id"
                      :data-status="svc.result ? svc.result.status : 'pending'"
                    >
                      <div class="diag-service-top">
                        <span class="diag-service-name">{{ svc.name }}</span>
                        <div class="diag-service-right">
                          <template v-if="svc.result">
                            <span v-if="svc.result.region" class="diag-region-pill" data-testid="service-region">
                              {{ svc.result.region }}
                            </span>
                            <span
                              v-if="svc.result.elapsed_ms > 0"
                              class="diag-latency"
                              :class="latencyTone(svc.result.elapsed_ms)"
                              data-testid="service-latency"
                            >
                              {{ probeElapsedLabel(svc.result.elapsed_ms) }}
                            </span>
                            <span class="netcheck-badge" :class="statusTone(svc.result.status)">
                              {{ probeStatusLabel(svc.result.status) }}
                            </span>
                          </template>
                          <template v-else>
                            <span class="diag-probing-label">
                              <span class="spinner xs" aria-hidden="true" />
                              {{ bi('检测中', 'Probing') }}
                            </span>
                          </template>
                        </div>
                      </div>
                      <span v-if="svc.result?.reason" class="diag-service-reason">
                        {{ probeReasonLabel(svc.result.reason) }}
                      </span>
                    </li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- Progressive Leak Test Dashboard (DNS / IPv6 / WebRTC) -->
      <section v-else class="netcheck-pane" data-testid="network-check-leak">
        <p v-if="leakError" class="field-error small" role="alert" data-testid="network-check-error">
          <Icon name="alert" :size="13" />{{ leakError }}
        </p>

        <template v-if="leakStarted">
          <div
            v-if="leakVerdict"
            class="leak-verdict"
            :class="statusToneOf(leakVerdict.status)"
            :data-status="leakVerdict.status"
            data-testid="leak-verdict"
          >
            <span class="leak-verdict-icon" aria-hidden="true">
              <span v-if="leakVerdict.status === 'running'" class="spinner sm" />
              <Icon
                v-else
                :name="leakVerdict.status === 'safe' ? 'shield-check' : leakVerdict.status === 'risk' ? 'shield-alert' : 'alert'"
                :size="20"
              />
            </span>
            <div class="grow min0">
              <div class="leak-verdict-title">{{ leakVerdict.text }}</div>
              <div class="leak-verdict-hint small">{{ leakVerdict.hint }}</div>
            </div>
          </div>

          <ul class="diag-leak-grid">
            <li
              v-for="id in LEAK_ORDER"
              :key="id"
              class="diag-leak-card"
              :class="leakChecksMap[id] ? `tone-${statusToneOf(leakChecksMap[id]!.status)}` : 'is-pending'"
              :data-check="id"
              :data-status="leakChecksMap[id] ? leakChecksMap[id]!.status : 'pending'"
            >
              <div class="diag-leak-head">
                <div class="diag-leak-id">
                  <span class="diag-leak-icon" aria-hidden="true">
                    <Icon :name="LEAK_ICONS[id]" :size="15" />
                  </span>
                  <span class="diag-leak-name">{{ leakCheckLabel(id) }}</span>
                </div>
                <div class="diag-leak-right">
                  <span
                    v-if="leakChecksMap[id]?.elapsed_ms != null && leakChecksMap[id]!.elapsed_ms! > 0"
                    class="diag-latency"
                    :class="latencyTone(leakChecksMap[id]!.elapsed_ms)"
                    data-testid="leak-latency"
                  >
                    {{ probeElapsedLabel(leakChecksMap[id]!.elapsed_ms) }}
                  </span>
                  <span
                    v-if="leakChecksMap[id]"
                    class="netcheck-badge"
                    :class="statusToneOf(leakChecksMap[id]!.status)"
                    data-testid="leak-status"
                  >
                    {{ leakStatusLabel(leakChecksMap[id]!.status) }}
                  </span>
                  <span v-else class="netcheck-badge pending" data-testid="leak-status">
                    <span v-if="currentPendingLeakPhase === id" class="spinner xs" aria-hidden="true" />
                    {{ currentPendingLeakPhase === id ? bi('检测中', 'Checking') : bi('等待中', 'Pending') }}
                  </span>
                </div>
              </div>

              <template v-if="leakChecksMap[id]">
                <p class="netcheck-reason small">{{ leakReasonLabel(leakChecksMap[id]!.reason) }}</p>

                <dl v-if="leakChecksMap[id]!.evidence.length" class="leak-evidence" data-testid="leak-evidence">
                  <div
                    v-for="(item, index) in leakChecksMap[id]!.evidence"
                    :key="`${item.kind}-${index}`"
                    class="leak-evidence-row"
                    :class="{ 'is-mismatch': isMismatchEvidence(leakChecksMap[id]!, item) }"
                    :data-kind="item.kind"
                  >
                    <dt>{{ leakEvidenceLabel(item.kind) }}</dt>
                    <dd class="min0">
                      <span :class="{ mono: item.kind !== 'fact' }">
                        {{ leakEvidenceValue(item.kind, item.value) }}
                      </span>
                      <span v-if="item.label" class="leak-evidence-extra">{{ item.label }}</span>
                    </dd>
                  </div>
                </dl>

                <div v-if="suggestions(leakChecksMap[id]!).length" class="netcheck-suggest">
                  <button
                    v-for="item in suggestions(leakChecksMap[id]!)"
                    :key="item.id"
                    type="button"
                    class="btn ghost sm diag-remedy-btn"
                    :data-suggestion="item.id"
                    @click="openSuggestion(item)"
                  >
                    {{ tr('前往「{0}」', { 0: item.title }) }}<Icon name="chevron-right" :size="13" />
                  </button>
                </div>
              </template>

              <div v-else class="diag-sk-stack" aria-hidden="true">
                <span class="diag-sk-bar w-70" />
                <span class="diag-sk-bar w-45" />
              </div>
            </li>
          </ul>
        </template>
      </section>
    </div>
  </Modal>
</template>
