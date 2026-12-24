<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import { useDialogPages } from './bandwidth/pages'
import LeakReport from './network-check/LeakReport.vue'
import NodeMatrix from './network-check/NodeMatrix.vue'
import ConnectButton from './network-check/ConnectButton.vue'
import PickNode from './network-check/PickNode.vue'
import ServiceGrid from './network-check/ServiceGrid.vue'
import { LEAK_ORDER, leakFixes, leakVerdictOf, type LeakFix, type LeakVerdict } from './network-check/leak'
import { useRunFocus } from './network-check/keepFocus'
import { leakSignature, resultSignature } from './network-check/recent'
import {
  ALL_SERVICE_IDS,
  cancelledCheck,
  failedServices,
  fromStored,
  isCancelled,
  measuredText,
  mergeResult,
  provenance,
  runStats,
  settleCancelled,
  settleError,
  toStored,
  unfinishedServices,
  verdictText,
  type ServiceRun,
} from './network-check/services'
import { tr } from '../lib/i18n'
import {
  leakCheckLabel,
  leakEvidenceLabel,
  leakEvidenceValue,
  leakReasonLabel,
  leakStatusLabel,
  probeElapsedLabel,
} from '../lib/i18n/diagnostics'
import type { PlatformContext } from '../lib/settings/catalog'
import { useStore, type NetworkCheckTab } from '../lib/store'
import { checkedServices, findServiceCheck, isCancellation, isMeasured, lastLeakCheck, saveServiceCheck, type CheckExit } from '../lib/toolResults'
import { PROBE_SERVICES, type ExitIpInfo, type LeakCheck, type LeakCheckId } from '../lib/types'

/**
 * Network check (R1, R2, R7, R8): service availability of the current exit or of
 * nodes, and the DNS / IPv6 / WebRTC leak test. The last result of a target is
 * shown again on open; only a target without one is checked right away.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()

const request = computed(() => store.networkCheck.value)
const tab = ref<NetworkCheckTab>(request.value?.tab ?? 'services')
const snap = store.snapshot
const connected = computed(() => snap.value.connected)
const nodes = computed(() => request.value?.nodes ?? [])
const title = computed(() =>
  request.value?.label ? tr('网络检测 · {0}', { 0: request.value.label }) : tr('网络检测'),
)

/** Regional indicator flag for an ISO-3166 alpha-2 country code. */
function countryFlag(code: string | null | undefined): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(...[...code].map((letter) => 0x1f1e6 + letter.charCodeAt(0) - 65))
}

const activeExitLabel = computed(() => {
  if (snap.value.mode === 'direct') return tr('直连模式')
  const primary = snap.value.node_catalog.find((group) => !group.hidden && group.now)
  return primary?.now ? `${primary.name} · ${primary.now}` : tr('当前代理出口')
})

let disposed = false
/** The connection dropped while something ran. */
const interrupted = ref(false)

/** Nodes can only be checked through the per-node listener; without it no request is sent. */
const probeOff = computed(() => nodes.value.length > 0 && !snap.value.settings.node_probe)

// ── Service selection ──

const selectedServiceIds = ref<string[]>(checkedServices.read())
const allServicesSelected = computed(() => selectedServiceIds.value.length === ALL_SERVICE_IDS.length)
const noServicesSelected = computed(() => selectedServiceIds.value.length === 0)
const pickerOpen = ref(false)

function selectServices(ids: readonly string[]) {
  if (serviceRunning.value) return
  selectedServiceIds.value = ALL_SERVICE_IDS.filter((id) => ids.includes(id))
  if (ids.length) checkedServices.write(selectedServiceIds.value)
}

function toggleService(id: string) {
  const now = selectedServiceIds.value
  selectServices(now.includes(id) ? now.filter((item) => item !== id) : [...now, id])
}

// ── Service checks ──

const serviceRuns = ref<ServiceRun[]>([])
/** Label of the target `serviceRuns` belongs to. The request may already name the next one while a run settles. */
let serviceLabel: string | null = null
const serviceRunning = ref(false)
/** The last run was cancelled. Matters when earlier results are still there and hide it. */
const serviceCancelled = ref(false)
let serviceStop = false
let fullCheckStop = false
const fullCheckRunning = ref(false)
let activeOffService: (() => void) | null = null
let activeOffLeak: (() => void) | null = null

const signatureOf = (node: string | null) => resultSignature(store, node)

function staleServices(run: ServiceRun): string[] {
  if (!connected.value) return []
  const now = signatureOf(run.node)
  return Object.values(run.items).filter((item) => isMeasured(item) && item.signature !== now).map((item) => item.id)
}
const servicesStale = computed(() => serviceRuns.value.some((run) => staleServices(run).length > 0))

function currentExit(): CheckExit {
  return { name: activeExitLabel.value, ip: store.exitIpStale.value ? null : store.exitIp.value?.ip ?? null }
}

/** A node is its own exit. */
const exitOf = (node: string | null) => (node === null ? currentExit() : null)

function restoreServices() {
  const saved = findServiceCheck(nodes.value)
  serviceRuns.value = saved ? saved.runs.map(fromStored) : []
  serviceLabel = request.value?.label ?? null
}

function saveServices() {
  const runs = serviceRuns.value
  const measured = runs.some((run) => run.error || Object.values(run.items).some(isMeasured))
  if (!measured) return
  saveServiceCheck({ at: Date.now(), label: serviceLabel, runs: runs.map(toStored) })
}

/** Whatever did not get an answer: cancelled, or left without one by the backend. */
function settlePending(reason: 'cancelled' | 'no_response') {
  for (const run of serviceRuns.value) {
    if (reason === 'cancelled') settleCancelled(run, Date.now(), signatureOf(run.node), exitOf(run.node))
    for (const id of run.pending) {
      const name = PROBE_SERVICES.find((service) => service.id === id)?.name ?? id
      if (run.error) continue
      mergeResult(run, { id, name, status: 'failed', region: null, reason, elapsed_ms: 0 }, Date.now(), signatureOf(run.node), exitOf(run.node))
    }
    run.pending = []
  }
}

interface Batch {
  nodes: (string | null)[]
  services: string[]
}

/** One backend call. Results arrive one by one and are merged, so other rows stay as they are. */
async function runBatch(batch: Batch, started: number) {
  const byNode = new Map(serviceRuns.value.map((run) => [run.node, run]))
  const origins = new Map(batch.nodes.map((node) => [node, { signature: signatureOf(node), exit: exitOf(node) }]))
  // An empty list would mean every service, so it never gets this far.
  const services = batch.services.length === ALL_SERVICE_IDS.length ? null : batch.services
  const runId = store.nextProbeRunId()
  const take = (node: string | null, result: Parameters<typeof mergeResult>[1]) => {
    const run = byNode.get(node)
    if (!run || disposed) return
    run.error = null
    if (isCancelled(result)) serviceCancelled.value = true
    const origin = origins.get(node)
    mergeResult(run, result, Date.now(), origin?.signature ?? '', origin?.exit ?? null, started)
  }
  const fail = (node: string | null, message: string) => {
    const run = byNode.get(node)
    if (!run || disposed) return
    if (isCancellation(message)) serviceCancelled.value = true
    const origin = origins.get(node)
    settleError(run, message, Date.now(), origin?.signature ?? '', origin?.exit ?? null, started)
  }
  const off = store.onServiceProbeItem((event) => take(event.node, event.result), runId)
  activeOffService = off
  try {
    if (batch.nodes.length > 1) {
      for (const entry of await store.serviceProbeGroup(batch.nodes as string[], services, runId)) {
        if (entry.error) fail(entry.node, entry.error)
        else for (const result of entry.results) take(entry.node, result)
      }
    } else {
      const node = batch.nodes[0] ?? null
      for (const result of await store.serviceProbe(node, services, runId)) take(node, result)
    }
  } catch (error) {
    for (const node of batch.nodes) fail(node, error instanceof Error ? error.message : String(error))
  } finally {
    off()
    if (activeOffService === off) activeOffService = null
  }
}

async function runBatches(batches: Batch[]) {
  if (serviceRunning.value || !connected.value || probeOff.value) return
  const wanted = batches.filter((batch) => batch.nodes.length && batch.services.length)
  if (!wanted.length) return
  serviceRunning.value = true
  serviceStop = false
  serviceCancelled.value = false
  interrupted.value = false
  const started = Date.now()
  try {
    if (leakRunning.value) {
      const pending = current
      cancelLeak()
      await pending
      if (disposed || serviceStop) return
    }
    for (const batch of wanted) {
      for (const run of serviceRuns.value) {
        if (batch.nodes.includes(run.node)) run.pending = [...batch.services]
      }
    }
    for (const batch of wanted) {
      if (serviceStop || disposed) break
      await runBatch(batch, started)
    }
  } finally {
    // An unmounted dialog has saved what it had already.
    if (!disposed) {
      settlePending(serviceStop ? 'cancelled' : 'no_response')
      saveServices()
      if (serviceStop) serviceCancelled.value = true
    }
    serviceRunning.value = false
  }
}

/** Check the selected services on every target. Earlier results give way as the new ones arrive. */
function runServices() {
  if (serviceRunning.value || noServicesSelected.value || probeOff.value) return Promise.resolve()
  const services = [...selectedServiceIds.value]
  const targets: (string | null)[] = nodes.value.length ? [...nodes.value] : [null]
  const before = new Map(serviceRuns.value.map((run) => [run.node, run]))
  if (connected.value) {
    serviceRuns.value = targets.map((node) => ({
      node,
      services,
      items: Object.fromEntries(Object.entries(before.get(node)?.items ?? {}).filter(([id]) => services.includes(id))),
      pending: [],
      error: null,
    }))
  }
  return runBatches([{ nodes: targets, services }])
}

/** Check part of the services again. Nodes missing the same ones share one call. */
function retestEach(pick: (run: ServiceRun) => string[]) {
  const batches = new Map<string, Batch>()
  for (const run of shownRuns.value) {
    const services = pick(run)
    const key = services.join()
    const batch = batches.get(key) ?? { nodes: [], services }
    batch.nodes.push(run.node)
    batches.set(key, batch)
  }
  track(runBatches([...batches.values()]))
}

function retest(run: ServiceRun, id: string) {
  track(runBatches([{ nodes: [run.node], services: [id] }]))
}

function cancelServices() {
  serviceStop = true
  fullCheckStop = true
  void store.cancelServiceProbe()
}

const total = (runs: readonly ServiceRun[]) => runs.map(runStats).reduce(
  (sum, item) => ({ done: sum.done + item.done, total: sum.total + item.total, available: sum.available + item.available }),
  { done: 0, total: 0, available: 0 },
)

// ── Leak test (progressive) ──

const leakChecksMap = ref<Partial<Record<LeakCheckId, LeakCheck>>>({})
const leakExitIp = ref<ExitIpInfo | null>(null)
const leakExitPending = ref(false)
const leakGatheringWebrtc = ref(false)
const leakStarted = ref(false)
const leakError = ref<string | null>(null)
const leakRunning = ref(false)
const leakAt = ref(0)
const leakExit = ref<CheckExit | null>(null)
const leakMeasuredOn = ref('')
/** Set by cancel; WebRTC gathering happens before any backend call, so cancelling must stop it locally. */
let leakStop = false
/** Notes of a cancelled run that left no result of its own. */
const CANCELLED = '已取消，未完成'
const KEPT = '本次检测已取消，下方是之前的结果'
const leakCancelled = computed(() => leakError.value === CANCELLED || leakError.value === KEPT)
/** Ends an in-flight WebRTC gathering early. */
let stopGathering: (() => void) | null = null

const leakChecks = computed(() => LEAK_ORDER.flatMap((id) => leakChecksMap.value[id] ?? []))
const leakSignatureNow = computed(() => leakSignature(store))
const leakStale = computed(() => connected.value && !leakRunning.value && leakMeasuredOn.value !== leakSignatureNow.value)

function restoreLeak() {
  const saved = lastLeakCheck.read()
  leakChecksMap.value = Object.fromEntries((saved?.checks ?? []).map((check) => [check.id, check]))
  leakStarted.value = Boolean(saved)
  leakAt.value = saved?.at ?? 0
  leakExit.value = saved?.exit ?? null
  leakMeasuredOn.value = saved?.signature ?? ''
}

/** Store a finished or partly finished test. One without any result leaves the previous one in place. */
function saveLeak(): boolean {
  const checks = LEAK_ORDER.map((id): LeakCheck =>
    leakChecksMap.value[id] ?? { id, status: 'incomplete', reason: 'cancelled', evidence: [], suggestions: [] })
  if (checks.every((check) => check.reason === 'cancelled')) return false
  leakAt.value = Date.now()
  lastLeakCheck.write({ at: leakAt.value, signature: leakMeasuredOn.value, exit: leakExit.value, checks })
  return true
}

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
  interrupted.value = false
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
    leakAt.value = 0
    leakMeasuredOn.value = leakSignatureNow.value
    leakExit.value = currentExit()

    let candidates: string[] | null = null
    if (gathersWebrtc.value) {
      leakGatheringWebrtc.value = true
      candidates = await gatherWebrtcCandidates()
      leakGatheringWebrtc.value = false
    }
    if (disposed) return
    // Cancelled while gathering: the leak test was never sent, so do not start it now.
    if (leakStop) {
      restoreLeak()
      leakError.value = leakStarted.value ? KEPT : CANCELLED
      return
    }
    const runId = store.nextProbeRunId()
    off = store.onLeakTestItem((event) => {
      if (disposed) return
      leakExitPending.value = false
      if (event.phase === 'exit_ip') {
        if (event.exit_ip) {
          leakExitIp.value = event.exit_ip
          leakExit.value = { name: activeExitLabel.value, ip: event.exit_ip.ip }
        }
      } else if (event.check) {
        leakChecksMap.value = { ...leakChecksMap.value, [event.phase]: event.check }
      }
    }, runId)
    activeOffLeak = off
    const report = await store.leakTest(candidates, runId)
    if (disposed) return
    leakChecksMap.value = { dns: report.dns, ipv6: report.ipv6, webrtc: report.webrtc }
    if (!saveLeak() && lastLeakCheck.read()) {
      restoreLeak()
      leakError.value = KEPT
    }
  } catch (error) {
    if (disposed) return
    if (!leakChecks.value.length || !saveLeak()) restoreLeak()
    leakError.value = error instanceof Error ? error.message : String(error)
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

const activeLeakPhase = computed<LeakCheckId | null>(() => {
  if (!leakRunning.value || leakGatheringWebrtc.value || leakExitPending.value) return null
  return LEAK_ORDER.find((id) => !leakChecksMap.value[id]) ?? null
})

const leakVerdict = computed<LeakVerdict | null>(() => {
  if (!leakStarted.value) return null
  if (!leakRunning.value) return leakChecks.value.length ? leakVerdictOf(leakChecks.value) : null
  const hint = leakGatheringWebrtc.value
    ? tr('正在收集本地 WebRTC 候选地址…')
    : activeLeakPhase.value
      ? tr('正在检测 {0}…', { 0: leakCheckLabel(activeLeakPhase.value) })
      : tr('正在获取代理出口位置…')
  return { status: 'running', text: tr('正在检测泄漏'), hint }
})

const platform = computed<PlatformContext>(() => ({
  android: store.isAndroid.value,
  ios: store.isIos.value,
  packetTunnel: snap.value.packet_tunnel,
  windows: store.isWindows.value,
  linux: store.isLinux.value,
  mac: store.isMac.value,
}))
const fixes = computed(() => (leakRunning.value ? [] : leakFixes(leakChecks.value, snap.value, platform.value)))

function openFix(item: LeakFix) {
  close()
  store.openSettings(item.tab as Parameters<typeof store.openSettings>[0], item.id)
}

// ── Header & progress ──

const displayExitIp = computed<ExitIpInfo | null>(() => leakExitIp.value ?? store.exitIp.value)
const displayExitMeta = computed(() => {
  const info = displayExitIp.value
  return info ? `${countryFlag(info.country_code)} ${[info.region, info.isp].filter(Boolean).join(' · ')}`.trim() : ''
})

async function refreshExitIp() {
  if (!connected.value || store.exitIpBusy.value) return
  const fresh = await store.queryExitIp({ manual: true })
  if (!disposed && fresh) leakExitIp.value = null
}

/** Only while something runs; the finished result has its own line. */
const progress = computed(() => {
  if (!running.value) return null
  const services = total(serviceRuns.value)
  const leaks = { done: leakChecks.value.length, total: LEAK_ORDER.length }
  const busy = serviceRunning.value ? services : leaks
  const { done, total: all } = fullCheckRunning.value
    ? { done: services.done + leaks.done, total: services.total + leaks.total }
    : busy
  const label = serviceRunning.value
    ? nodes.value.length > 1 ? tr('并发探测中（最多 3 路）…') : tr('正在检测服务可用性…')
    : leakVerdict.value?.hint ?? tr('正在检测泄漏')
  return { done, total: all, label, pct: all ? Math.min(100, Math.round((done / all) * 100)) : 0 }
})

function redactDiagnosticText(raw: string): string {
  return raw
    .replace(/https?:\/\/[^\s)]+/gi, '[redacted-url]')
    .replace(/(?:\/(?:Users|home|var|private|Library|AppData|storage|data)[^\s,;)]+|[A-Za-z]:\\[^\s,;)]+)/g, '[redacted-path]')
    .replace(/(token|password|passwd|secret|key|auth)=([^&\s]+)/gi, '$1=[redacted]')
    .replace(/AGE-SECRET-KEY-1[0-9A-Z]+/gi, '[redacted-key]')
}

const hasReportData = computed(() =>
  Boolean(displayExitIp.value) || serviceRuns.value.length > 0 || leakChecks.value.length > 0)

function buildRedactedReport(): string {
  const lines: string[] = []
  const targetLabel = nodes.value.length ? (request.value?.label || nodes.value.join(', ')) : activeExitLabel.value
  lines.push(`Billow Network Diagnostic Report (${new Date().toISOString()})`)
  lines.push(`Target: ${redactDiagnosticText(targetLabel)}`)
  lines.push(`Engine: ${store.displayedKernel.value.label}${store.displayedKernel.value.version ? ` ${store.displayedKernel.value.version}` : ''}`)

  if (displayExitIp.value) {
    const exit = displayExitIp.value
    const meta = [exit.country_code, exit.region, exit.isp].filter(Boolean).join(' · ')
    lines.push(`Exit IP: ${exit.ip}${meta ? ` (${redactDiagnosticText(meta)})` : ''}`)
  }

  if (serviceRuns.value.length) {
    lines.push('', '[Service Availability]')
    for (const run of serviceRuns.value) {
      lines.push(run.node ? `Node: ${redactDiagnosticText(run.node)}` : 'Current exit')
      if (run.error) lines.push(`  Error: ${redactDiagnosticText(tr(run.error))}`)
      for (const id of run.services) {
        const item = run.items[id]
        if (!item) continue
        const origin = isMeasured(item) ? [new Date(item.at).toISOString(), item.exit?.name, item.exit?.ip].filter(Boolean).join(' · ') : ''
        lines.push(`  - ${item.name}: ${redactDiagnosticText([verdictText(item), origin].filter(Boolean).join(' — '))}`)
      }
    }
  }

  if (leakChecks.value.length) {
    lines.push('', `[Leak Check]${leakAt.value ? ` ${new Date(leakAt.value).toISOString()}` : ''}`)
    if (leakVerdict.value) lines.push(`Summary: ${leakVerdict.value.text}`)
    for (const check of leakChecks.value) {
      const latency = check.elapsed_ms ? ` (${probeElapsedLabel(check.elapsed_ms)})` : ''
      lines.push(`  - ${leakCheckLabel(check.id)}: ${leakStatusLabel(check.status)}${latency} — ${leakReasonLabel(check.reason)}`)
      for (const ev of check.evidence) {
        const val = redactDiagnosticText(leakEvidenceValue(ev.kind, ev.value))
        const extra = ev.label ? ` (${redactDiagnosticText(ev.label)})` : ''
        lines.push(`      ${leakEvidenceLabel(ev.kind)}: ${val}${extra}`)
      }
    }
  }

  return lines.join('\n')
}

async function copyRedactedReport() {
  if (!hasReportData.value) return
  await store.copyText(buildRedactedReport(), tr('已复制检测报告，内含出口 IP 和节点名'))
}

const tabs = computed(() => [
  { id: 'services' as NetworkCheckTab, label: tr('服务可用性') },
  { id: 'leak' as NetworkCheckTab, label: tr('泄漏检测') },
])

// ── Node pages: matrix → node → choose a group. Each is a layer, so Escape and back leave one at a time ──

const root = ref<HTMLElement | null>(null)
const pages = useDialogPages<{ kind: 'node' | 'pick'; node: string }>(root)
const level = computed(() => pages.stack.value.at(-1)?.page ?? null)

const shownRuns = computed(() => (level.value ? serviceRuns.value.filter((run) => run.node === level.value!.node) : serviceRuns.value))
/** A single target shows its services directly; several show the matrix first. */
const gridRun = computed(() => (level.value || nodes.value.length < 2 ? shownRuns.value[0] ?? null : null))
const summary = computed(() => total(shownRuns.value))
const origin = computed(() => provenance(shownRuns.value))
const failedCount = computed(() => shownRuns.value.reduce((sum, run) => sum + failedServices(run).length, 0))
const unfinishedCount = computed(() => shownRuns.value.reduce((sum, run) => sum + unfinishedServices(run).length, 0))
const cancelled = computed(() => cancelledCheck(shownRuns.value))
const cancelNote = computed(() => {
  const part = cancelled.value
  if (part) return part.done ? tr('已完成 {0}/{1} 项，{2} 项可用', { 0: part.done, 1: part.total, 2: part.available }) : ''
  return serviceCancelled.value && summary.value.done ? tr(KEPT) : ''
})
const shownError = computed(() => {
  const errors = shownRuns.value.flatMap((run) => (run.error ? [run.error] : []))
  return errors.length && (gridRun.value || errors.length === shownRuns.value.length) ? errors[0]! : null
})
const pickable = computed(() => level.value?.node ?? (nodes.value.length === 1 ? nodes.value[0]! : null))
/** What the speed test would measure: the same exit or node. A group has no single one. */
const speedTarget = computed(() => pickable.value ?? (nodes.value.length ? undefined : null))
function openSpeedTest() {
  const node = speedTarget.value
  close()
  store.openBandwidthTest({ node, label: node })
}

// ── Lifecycle & full check ──

const running = computed(() => serviceRunning.value || leakRunning.value || fullCheckRunning.value)
useRunFocus(root, () => running.value)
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
  // Count the leak items from zero, so the combined progress covers the new run only.
  leakChecksMap.value = {}
  leakStarted.value = false
  leakError.value = null
  try {
    await track(runServices())
    if (disposed || fullCheckStop || serviceStop) return
    await track(runLeak())
  } finally {
    fullCheckRunning.value = false
    // Stopped before the leak test began: its last result is still the last result.
    if (!disposed && !leakStarted.value && !leakError.value) restoreLeak()
  }
}

function close() {
  emit('close')
}

/** Only a target without any result is checked without asking. */
function startIfEmpty() {
  if (!connected.value || running.value) return
  if (tab.value === 'services' && !serviceRuns.value.length) start('services')
  if (tab.value === 'leak' && !leakStarted.value && !leakError.value) start('leak')
}

watch(tab, startIfEmpty)

watch(connected, (isNow) => {
  if (isNow) return startIfEmpty()
  leakExitIp.value = null
  if (running.value) {
    interrupted.value = true
    cancelActive()
  }
})

function restore() {
  restoreServices()
  restoreLeak()
  leakExitIp.value = null
  leakError.value = null
  serviceCancelled.value = false
}

// A new request (another node or group) replaces the previous run once the
// cancelled one has settled, so the two never compete for the probe group.
watch(
  () => request.value?.id,
  async (id, previous) => {
    if (id == null || previous == null || id === previous) return
    pages.leaveAll()
    if (running.value) {
      serviceStop = true
      leakStop = true
      fullCheckStop = true
      stopGathering?.()
      void store.cancelServiceProbe()
    }
    await current
    if (disposed || request.value?.id !== id) return
    restore()
    tab.value = request.value?.tab ?? 'services'
    startIfEmpty()
  },
)

restore()
onMounted(startIfEmpty)

onBeforeUnmount(() => {
  // Closing stops the run; what it measured so far is kept for the next time.
  if (serviceRunning.value) {
    settlePending('cancelled')
    saveServices()
  }
  if (leakRunning.value) saveLeak()
  disposed = true
  serviceStop = true
  leakStop = true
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
    <div ref="root" class="netcheck" data-testid="network-check">
      <header v-if="level" class="netcheck-level">
        <button type="button" class="icon-btn" :aria-label="tr('返回')" :title="tr('返回')" data-page-back data-testid="network-check-back" @click="pages.back">
          <Icon name="chevron-left" :size="18" />
        </button>
        <div class="min0">
          <h3>{{ level.kind === 'pick' ? tr('选用该节点') : level.node }}</h3>
          <p v-if="level.kind === 'pick'" class="small muted">{{ level.node }}</p>
        </div>
      </header>

      <PickNode v-if="level?.kind === 'pick'" :key="level.node" :node="level.node" :from="request?.label ?? null" @done="pages.back" @cancel="pages.back" />

      <div v-show="level?.kind !== 'pick'" class="netcheck">
        <div v-if="connected && !nodes.length" class="diag-exit-bar" data-testid="network-check-exit-ip">
          <div class="diag-exit-main">
            <span class="diag-exit-name">{{ activeExitLabel }}</span>
            <template v-if="displayExitIp">
              <span class="diag-exit-ip">{{ displayExitIp.ip }}</span>
              <span v-if="displayExitMeta" class="diag-exit-meta">{{ displayExitMeta }}</span>
            </template>
            <span v-else-if="leakExitPending && leakRunning" class="muted small">{{ tr('正在获取代理出口位置…') }}</span>
          </div>
          <button
            type="button"
            class="btn ghost sm"
            :disabled="store.exitIpBusy.value"
            data-testid="network-check-refresh-exit-ip"
            @click="refreshExitIp"
          >
            <span v-if="store.exitIpBusy.value" class="spinner xs" aria-hidden="true" />
            {{ displayExitIp ? tr('刷新出口 IP') : tr('查询出口 IP') }}
          </button>
        </div>

        <Segmented v-if="!nodes.length" v-model="tab" :options="tabs" size="sm" block :label="tr('检测项目')" data-testid="network-check-tabs" />

        <div v-if="!connected" class="netcheck-offline" role="status" data-testid="network-check-offline">
          <Icon name="shield-alert" :size="18" />
          <span class="grow min0">{{ interrupted ? tr('连接已断开，检测已停止，已完成的结果保留在下方') : tr('还没有连接，连接后才能检测') }}</span>
        </div>

        <div v-else-if="probeOff" class="netcheck-offline" role="status" data-testid="network-check-probe-off">
          <Icon name="info" :size="18" />
          <span class="grow min0">{{ tr('检测指定节点需要先开启「允许按节点检测」，重新连接后生效，不会改变当前选择') }}</span>
        </div>

        <div v-if="progress" class="diag-progress" data-testid="network-check-progress">
          <div class="diag-progress-meta">
            <span class="ellipsis">{{ progress.label }}</span>
            <span class="diag-progress-count">{{ progress.done }} / {{ progress.total }}</span>
          </div>
          <div class="diag-progress-track" role="progressbar" :aria-label="progress.label" :aria-valuenow="progress.done" aria-valuemin="0" :aria-valuemax="progress.total">
            <div class="diag-progress-fill" :style="{ width: `${progress.pct}%` }" />
          </div>
        </div>

        <section v-if="tab === 'services' || nodes.length" class="netcheck-pane" data-testid="network-check-services">
          <div v-if="shownRuns.length && !serviceRunning" class="netcheck-summary" :data-state="cancelled ? 'cancelled' : undefined" role="status" data-testid="network-check-summary">
            <div class="min0 grow">
              <strong v-if="cancelled && (!shownError || cancelled.done)">{{ cancelled.text }}</strong>
              <strong v-else-if="!shownError || (summary.done && !cancelled)">{{ tr('{0}/{1} 可用', { 0: summary.available, 1: summary.total }) }}</strong>
              <strong v-else>{{ tr('检测失败') }}</strong>
              <p v-if="cancelNote" class="netcheck-meta small" data-testid="network-check-cancel-note">{{ cancelNote }}</p>
              <p v-if="origin.text" class="netcheck-meta small" data-testid="network-check-meta">
                {{ origin.text }}<span v-if="servicesStale" class="netcheck-stale" data-testid="network-check-stale"> · {{ nodes.length ? tr('配置已变化，结果可能已过期') : tr('出口已变化，结果可能已过期') }}</span>
              </p>
            </div>
            <button
              v-if="unfinishedCount && !probeOff"
              type="button"
              class="btn ghost sm"
              :disabled="!connected || running"
              data-testid="network-check-continue"
              @click="retestEach(unfinishedServices)"
            >{{ tr('继续检测（{0}）', { 0: unfinishedCount }) }}</button>
            <button
              v-if="failedCount && !probeOff"
              type="button"
              class="btn ghost sm"
              :disabled="!connected || running"
              data-testid="network-check-retest-failed"
              @click="retestEach(failedServices)"
            >{{ tr('重测失败项（{0}）', { 0: failedCount }) }}</button>
          </div>

          <p v-if="shownError" class="field-error small" role="alert" data-testid="network-check-error">
            <Icon name="alert" :size="13" />{{ tr(shownError) }}
          </p>

          <div v-if="!level || speedTarget" class="netcheck-picker" data-testid="network-check-service-picker">
            <div class="netcheck-bar">
              <button v-if="!level" type="button" class="link-btn small" :aria-expanded="pickerOpen || noServicesSelected" data-page-home data-testid="service-picker-toggle" @click="pickerOpen = !pickerOpen">
                {{ tr('检测的服务（{0}/{1}）', { 0: selectedServiceIds.length, 1: ALL_SERVICE_IDS.length }) }}
              </button>
              <button v-if="speedTarget !== undefined" type="button" class="link-btn small" :disabled="running" data-testid="network-check-bandwidth" @click="openSpeedTest">{{ speedTarget ? tr('测速该节点') : tr('带宽测速') }}</button>
            </div>
            <template v-if="!level && (pickerOpen || noServicesSelected)">
              <div class="diag-service-chips">
                <button
                  v-for="svc in PROBE_SERVICES"
                  :key="svc.id"
                  type="button"
                  class="chip-btn diag-service-chip"
                  :class="{ active: selectedServiceIds.includes(svc.id) }"
                  :disabled="serviceRunning"
                  :aria-pressed="selectedServiceIds.includes(svc.id)"
                  :data-testid="`service-toggle-${svc.id}`"
                  @click="toggleService(svc.id)"
                >{{ svc.name }}</button>
                <button
                  type="button"
                  class="link-btn small"
                  :disabled="serviceRunning"
                  :data-testid="allServicesSelected ? 'service-deselect-all' : 'service-select-all'"
                  @click="selectServices(allServicesSelected ? [] : ALL_SERVICE_IDS)"
                >{{ allServicesSelected ? tr('取消全选') : tr('全选') }}</button>
              </div>
              <p v-if="noServicesSelected" class="field-error small" role="alert" data-testid="service-selection-empty">
                <Icon name="alert" :size="13" /><span>{{ tr('请至少选择一项服务') }}</span>
              </p>
            </template>
          </div>

          <ServiceGrid
            v-if="gridRun && (!gridRun.error || Object.keys(gridRun.items).length)"
            :run="gridRun"
            :locked="!connected || running || probeOff"
            :stale="staleServices(gridRun)"
            :mixed="origin.mixed"
            :data-node="gridRun.node ?? undefined"
            data-testid="network-check-grid"
            @retest="retest(gridRun, $event)"
          />
          <NodeMatrix v-if="nodes.length > 1 && serviceRuns.length" v-show="!level" :runs="serviceRuns" :running="serviceRunning" @open="pages.open({ kind: 'node', node: $event }, $event)" />
        </section>

        <section v-else class="netcheck-pane" data-testid="network-check-leak">
          <p v-if="leakError" :class="leakCancelled ? 'muted small' : 'field-error small'" role="status" data-testid="network-check-error">
            <Icon :name="leakCancelled ? 'info' : 'alert'" :size="13" /> {{ tr(leakError) }}
          </p>
          <LeakReport
            v-if="leakVerdict"
            :verdict="leakVerdict"
            :checks="leakChecksMap"
            :active="activeLeakPhase"
            :meta="leakRunning ? '' : measuredText(leakAt, leakExit)"
            :stale="leakStale"
            :fixes="fixes"
            @fix="openFix"
          />
        </section>
      </div>
    </div>

    <template v-if="level?.kind !== 'pick'" #footer>
      <button v-if="hasReportData && !running && !level" type="button" class="btn ghost" data-testid="network-check-copy-report" @click="copyRedactedReport">
        {{ tr('复制报告') }}
      </button>
      <button
        v-if="!nodes.length && connected && !running"
        type="button"
        class="btn ghost"
        :disabled="noServicesSelected"
        data-testid="network-check-run-all"
        @click="runAll"
      >{{ tr('全面体检') }}</button>
      <button v-if="pickable && !running" type="button" class="btn" :class="level && !probeOff ? 'primary' : 'ghost'" data-testid="network-check-pick" @click="pages.open({ kind: 'pick', node: pickable })">
        {{ tr('选用该节点') }}
      </button>
      <button v-if="running" type="button" class="btn" data-run-button data-testid="network-check-cancel" @click="cancelActive">
        <Icon name="stop" :size="14" />{{ tr('取消检测') }}
      </button>
      <button
        v-else-if="connected && probeOff"
        type="button"
        class="btn primary"
        data-testid="network-check-enable-probe"
        @click="openFix({ id: 'node-probe', tab: 'nodes', title: '' })"
      >{{ tr('去开启') }}</button>
      <button
        v-else-if="!level && (tab === 'services' || nodes.length)"
        type="button"
        class="btn"
        :class="connected ? 'primary' : 'ghost'"
        :disabled="!connected || noServicesSelected"
        data-run-button
        data-testid="network-check-run-services"
        @click="start('services')"
      >{{ serviceRuns.length ? tr('重新检测') : tr('开始检测') }}</button>
      <button
        v-else-if="!level"
        type="button"
        class="btn"
        :class="fixes.length || !connected ? 'ghost' : 'primary'"
        :disabled="!connected"
        data-run-button
        data-testid="network-check-run-leak"
        @click="start('leak')"
      >{{ leakStarted || leakError ? tr('重新检测') : tr('开始检测') }}</button>
      <ConnectButton v-if="!connected" data-testid="network-check-connect" @leave="close" />
    </template>
  </Modal>
</template>
