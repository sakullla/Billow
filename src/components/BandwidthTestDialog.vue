<script lang="ts">
import { ref as sharedRef } from 'vue'

/** A run that closing the dialog stopped, so the next opening can say so. */
const stoppedByClosing = sharedRef(false)
</script>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import BandwidthCompare from './bandwidth/BandwidthCompare.vue'
import BandwidthFiguresPanel from './bandwidth/BandwidthFiguresPanel.vue'
import BandwidthHistory from './bandwidth/BandwidthHistory.vue'
import PageHead from './bandwidth/PageHead.vue'
import RateCurve, { type RateSample } from './bandwidth/RateCurve.vue'
import { useDialogPages } from './bandwidth/pages'
import { outdated, resultSignature } from './network-check/recent'
import { clock } from './network-check/services'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import {
  BANDWIDTH_BYTE_CAPS,
  BANDWIDTH_DURATION_CAPS,
  customUrlError,
  failureText,
  finalTransfer,
  plansUpload,
  rateText,
  runReport,
  runState,
  runTime,
  sourceName,
  targetName,
  type BandwidthRun,
} from '../lib/bandwidthSummary'
import { isInfoNode } from '../lib/format'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  addBandwidthResult,
  bandwidthHistory,
  bandwidthUnit,
  removeBandwidthResult,
  type BandwidthHistoryEntry,
  type BandwidthUnit,
} from '../lib/toolResults'
import {
  BANDWIDTH_TEST_SOURCES,
  bandwidthCapability,
  DEFAULT_BANDWIDTH_MAX_BYTES,
  DEFAULT_BANDWIDTH_MAX_DURATION_MS,
  type BandwidthPhase,
  type BandwidthTestProgress,
  type BandwidthTestResult,
} from '../lib/types'

/**
 * Speed test (R4-R6): target, start button and result first, everything else
 * folded away. Only a click starts a run, and closing the dialog stops it.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()
const root = ref<HTMLElement | null>(null)
const compact = typeof document !== 'undefined' && document.documentElement.classList.contains('compact')

// ── Target ──
const BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE'])
const request = computed(() => store.bandwidthTestRequest.value)
/** Empty: the current exit. */
const target = ref(request.value?.node ?? '')
const targetLabel = ref(request.value?.label ?? null)

const nodes = computed(() => {
  const catalog = store.nodeCatalog.value
  const groups = new Set(catalog.map((group) => group.name))
  const names = new Set<string>()
  for (const group of catalog) {
    for (const { name } of group.nodes) {
      if (!groups.has(name) && !BUILTIN_POLICIES.has(name.toUpperCase()) && !isInfoNode(name)) names.add(name)
    }
  }
  return names
})
/** Unknown while there is no catalog to look in. */
function nodeGone(name: string | null): boolean {
  if (!name || !nodes.value.size) return false
  return !nodes.value.has(name) && !store.nodeCatalog.value.some((group) => group.name === name)
}
const targetOptions = computed<SelectOption[]>(() => [
  { value: '', label: tr('当前出口') },
  ...(target.value && !nodes.value.has(target.value) ? [{ value: target.value, label: targetLabel.value ?? target.value }] : []),
  ...[...nodes.value].map((name) => ({ value: name, label: name })),
])
function chooseTarget(value: string | number) {
  target.value = String(value)
  targetLabel.value = target.value || null
}

// ── Options ──
const optionsOpen = ref(false)
const sourceId = ref<string>(BANDWIDTH_TEST_SOURCES[0]!.id)
const customUrl = ref('')
const urlError = ref<string | null>(null)
const items = ref<'both' | 'download'>('both')
const maxBytesKey = ref(String(DEFAULT_BANDWIDTH_MAX_BYTES))
const maxDurationKey = ref(String(DEFAULT_BANDWIDTH_MAX_DURATION_MS))

const capability = computed(() => bandwidthCapability(sourceId.value))
const downloadOnly = computed(() => !capability.value.upload || items.value === 'download')
const sourceOptions = computed(() => [
  ...BANDWIDTH_TEST_SOURCES.map(({ id, name }) => ({ id, label: name })),
  { id: 'custom', label: tr('自定义地址') },
])
const itemOptions = computed(() => [
  { id: 'both' as const, label: tr('下载与上传') },
  { id: 'download' as const, label: tr('仅下载') },
])
const byteOptions = computed(() => BANDWIDTH_BYTE_CAPS.map((bytes) => ({ id: String(bytes), label: `${bytes / 1024 / 1024} MB` })))
const durationOptions = computed(() => BANDWIDTH_DURATION_CAPS.map((ms) => ({ id: String(ms), label: tr('{0} 秒', { 0: ms / 1000 }) })))
const optionsSummary = computed(() => [
  sourceName(sourceId.value),
  downloadOnly.value ? tr('仅下载') : tr('下载与上传'),
  formatBytesCap(Number(maxBytesKey.value)),
  tr('{0} 秒', { 0: Number(maxDurationKey.value) / 1000 }),
  // Lines may only break between the parts.
].map((part) => part.replace(/ /g, '\u00a0')).join(' · '))
function formatBytesCap(bytes: number) {
  return `${bytes / 1024 / 1024} MB`
}
const cost = computed(() => {
  const cap = formatBytesCap(Number(maxBytesKey.value))
  if (!capability.value.upload) return tr('最多消耗 {0}。这个测速源只测下载，不测上传和延迟', { 0: cap })
  return downloadOnly.value ? tr('最多消耗 {0}，只测下载', { 0: cap }) : tr('最多消耗 {0}，下载与上传合计', { 0: cap })
})

// ── Readiness ──
const connected = computed(() => store.snapshot.value.connected)
const nodeProbe = computed(() => Boolean(store.snapshot.value.settings?.node_probe))
/** What stands in the way of a run, with the way out next to it. */
const blocker = computed(() => {
  if (!connected.value) {
    return store.hasProfiles.value
      ? { id: 'offline', text: tr('还没有连接，连接后才能测速'), action: tr('立即连接') }
      : { id: 'offline', text: tr('还没有配置，添加并连接后才能测速'), action: tr('添加配置') }
  }
  if (nodeGone(target.value)) return { id: 'missing', text: tr('当前配置中没有这个节点'), action: tr('改测当前出口') }
  if (target.value && !nodeProbe.value) {
    return { id: 'probe', text: tr('测指定节点需要先开启「允许按节点检测」，重新连接后生效，不会改变当前选择'), action: tr('去开启') }
  }
  return null
})
function resolveBlocker() {
  if (blocker.value?.id === 'missing') chooseTarget('')
  else if (blocker.value?.id === 'probe') openProbeSetting()
  else if (store.hasProfiles.value) void store.connect()
  else {
    emit('close')
    store.go('profiles')
  }
}
function openProbeSetting() {
  emit('close')
  store.openSettings('nodes', 'node-probe')
}

// ── Running ──
type Plan = Omit<BandwidthRun, 'at' | 'result'>
interface Outcome {
  plan: Plan
  at: number
  /** Null when nothing was measured. */
  run: BandwidthRun | null
  /** Set once it is in the history. */
  id: string | null
  error: string | null
  disconnected: boolean
}
const live = shallowRef<Plan | null>(null)
const outcome = shallowRef<Outcome | null>(null)
const progress = shallowRef<BandwidthTestProgress | null>(null)
const samples = ref<{ download: RateSample[]; upload: RateSample[] }>({ download: [], upload: [] })
const stopping = ref(false)
const running = computed(() => live.value !== null)
/** Shown until the next run: the last opening ended a run by closing. */
const closedEarly = ref(stoppedByClosing.value)
stoppedByClosing.value = false

let activeRunId: number | null = null
let offProgress: (() => void) | null = null
let connectionLost = false
let disposed = false

const phases = computed<BandwidthPhase[]>(() => {
  const plan = live.value
  if (!plan) return []
  return [
    ...(bandwidthCapability(plan.source_id).latency ? ['latency' as const] : []),
    'download' as const,
    ...(plansUpload(plan) ? ['upload' as const] : []),
  ]
})

function phaseShare(event: BandwidthTestProgress): number {
  const bytes = event.phase === 'download' ? event.bytes_received : event.phase === 'upload' ? event.upload?.bytes_sent ?? 0 : 0
  return Math.min(1, Math.max(bytes / (event.phase_max_bytes || 1), event.phase === 'latency' ? 0 : event.phase_elapsed_ms / (event.max_duration_ms || 1)))
}
const percent = computed(() => {
  const event = progress.value
  if (!event || !phases.value.length) return 0
  const done = Math.max(0, phases.value.indexOf(event.phase))
  return Math.round(((done + phaseShare(event)) / phases.value.length) * 100)
})
const phaseText = computed(() => {
  if (stopping.value) return tr('正在取消…')
  const phase = progress.value?.phase
  if (!phase) return tr('正在连接测速源…')
  const name = { latency: tr('正在测延迟'), download: tr('正在测下载'), upload: tr('正在测上传') }[phase]
  return phases.value.length > 1 ? `${name} · ${phases.value.indexOf(phase) + 1}/${phases.value.length}` : name
})

function onProgress(event: BandwidthTestProgress) {
  progress.value = event
  if (event.phase === 'latency' || event.done) return
  const bps = event.phase === 'download' ? event.current_bps : event.upload_current_bps
  if (bps > 0) samples.value[event.phase].push({ at: phaseShare(event), bps })
}

/** What had been measured when a run ended without a result of its own. */
function partialResult(): BandwidthTestResult | null {
  const event = progress.value
  return event && event.total_bytes > 0 ? { ...event, stop_reason: 'cancelled' } : null
}

async function start() {
  if (running.value || blocker.value) return
  if (sourceId.value === 'custom') {
    urlError.value = customUrlError(customUrl.value)
    if (urlError.value) {
      optionsOpen.value = true
      await nextTick()
      root.value?.querySelector<HTMLElement>('[data-testid="bandwidth-custom-url"]')?.focus()
      return
    }
  }
  const plan: Plan = {
    node: target.value || null,
    label: targetLabel.value,
    source_id: sourceId.value,
    download_only: downloadOnly.value,
    max_bytes: Number(maxBytesKey.value),
    max_duration_ms: Number(maxDurationKey.value),
    signature: resultSignature(store, target.value || null),
  }
  const custom = plan.source_id === 'custom'
  const runId = store.nextBandwidthRunId()
  activeRunId = runId
  live.value = plan
  outcome.value = null
  progress.value = null
  samples.value = { download: [], upload: [] }
  stopping.value = false
  closedEarly.value = false
  connectionLost = false
  optionsOpen.value = false
  const detach = store.onBandwidthTestProgress((event) => {
    if (!disposed && activeRunId === runId) onProgress(event)
  }, runId)
  offProgress = detach

  let result: BandwidthTestResult | null = null
  let error: string | null = null
  try {
    result = await store.bandwidthTest({
      node: plan.node,
      sourceId: custom ? null : plan.source_id,
      customUrl: custom ? customUrl.value.trim() : null,
      downloadOnly: plan.download_only,
      maxDurationMs: plan.max_duration_ms,
      maxBytes: plan.max_bytes,
      runId,
    })
  } catch (reason) {
    error = reason instanceof Error ? reason.message : String(reason)
  } finally {
    detach()
    if (offProgress === detach) offProgress = null
  }

  const at = Date.now()
  // Closing cancelled it, even when it finished before the cancel got there.
  if (disposed || activeRunId !== runId) return
  if (connectionLost || stopping.value) {
    result = result ? { ...result, stop_reason: 'cancelled' } : partialResult()
    error = null
  }
  const run = result && { ...plan, at, result }
  outcome.value = {
    plan,
    at,
    run,
    id: run ? record(run) : null,
    error,
    disconnected: connectionLost,
  }
  live.value = null
  stopping.value = false
}

/** Only runs that measured something are kept; cancelled ones are refused by the history itself. */
function record(run: BandwidthRun): string | null {
  if (runState(run) === 'failed') return null
  const { at, ...rest } = run
  return addBandwidthResult(rest, at)?.id ?? null
}

function stop() {
  if (!running.value || stopping.value) return
  stopping.value = true
  void store.cancelBandwidthTest()
}

watch(connected, (on) => {
  if (on || !running.value) return
  connectionLost = true
  stop()
})

/** Opened again for another target while on screen. */
watch(
  () => request.value?.id,
  (id) => {
    if (id == null) return
    if (running.value) void store.cancelBandwidthTest()
    activeRunId = null
    live.value = null
    outcome.value = null
    stopping.value = false
    pages.leaveAll()
    target.value = request.value?.node ?? ''
    targetLabel.value = request.value?.label ?? null
    if (request.value?.start) void start()
  },
)
onMounted(() => {
  if (request.value?.start) void start()
})

onBeforeUnmount(() => {
  disposed = true
  offProgress?.()
  offProgress = null
  if (!running.value) return
  stoppedByClosing.value = true
  void store.cancelBandwidthTest()
})

// ── Result on screen ──
const unit = computed<BandwidthUnit>({
  get: () => bandwidthUnit.read(),
  set: (value) => { bandwidthUnit.write(value) },
})
const unitOptions = [
  { id: 'mbps' as const, label: 'Mbps' },
  { id: 'mbytes' as const, label: 'MB/s' },
]
const history = computed(() => bandwidthHistory.read())
/** This opening's run, or the newest saved one. */
const shownRun = computed<BandwidthRun | null>(() => (outcome.value ? outcome.value.run : history.value[0] ?? null))
const shownPlan = computed(() => live.value ?? outcome.value?.plan ?? shownRun.value)
const status = computed(() => {
  if (outcome.value && !outcome.value.run) {
    return outcome.value.error === null
      ? { id: 'cancelled', tone: '', text: tr('已取消') }
      : { id: 'failed', tone: 'danger', text: tr('失败') }
  }
  return shownRun.value ? runStatus(shownRun.value) : null
})
function runStatus(run: BandwidthRun) {
  const id = runState(run)
  return {
    complete: { id, tone: 'ok', text: tr('已完成') },
    partial: { id, tone: 'warn', text: tr('部分完成') },
    failed: { id, tone: 'danger', text: tr('失败') },
    cancelled: { id, tone: '', text: tr('已取消，未完成') },
  }[id]
}
const runMeta = (run: Plan & { at?: number }) =>
  [...(run.at ? [clock(run.at)] : []), targetName(run), sourceName(run.source_id)].join(' · ')
const shownMeta = computed(() => {
  if (live.value) return runMeta(live.value)
  if (outcome.value) return runMeta(outcome.value.plan)
  return shownRun.value ? `${tr('上次结果')} · ${runMeta(shownRun.value)}` : ''
})

/** A saved result of another exit, or of a node from another profile. */
const shownStale = computed(() => {
  const run = running.value || outcome.value ? null : shownRun.value
  if (!run || !outdated(store, run.signature, resultSignature(store, run.node))) return ''
  return run.node ? tr('配置已变化，结果可能已过期') : tr('出口已变化，结果可能已过期')
})

/** The service check of the same target; this dialog gives way to it. */
function openServiceCheck() {
  const node = target.value
  const label = targetLabel.value ?? node
  emit('close')
  store.openNetworkCheck('services', node ? { nodes: [node], label } : undefined)
}

/** The source did not deliver: offer another one right there. */
const failure = computed(() => {
  const ended = outcome.value
  if (!ended || status.value?.id === 'cancelled') return null
  const download = ended.run?.result.download_error ?? null
  const reason = ended.error ?? download
  if (reason === null) return null
  const probe = Boolean(ended.plan.node) && /允许按节点检测|per-node checks/i.test(reason)
  return {
    text: ended.error === null ? null : tr('测速失败：{0}', { 0: failureText(reason) }),
    probe,
    other: probe ? null : BANDWIDTH_TEST_SOURCES.find((source) => source.id !== ended.plan.source_id) ?? null,
  }
})
function retryWith(id: string) {
  sourceId.value = id
  void start()
  focusStart()
}
function focusStart() {
  void nextTick(() => root.value?.querySelector<HTMLElement>('[data-page-home]')?.focus({ preventScroll: true }))
}
const startLabel = computed(() => {
  if (stopping.value) return tr('正在取消…')
  if (running.value) return tr('取消测速')
  if (status.value?.id === 'failed') return tr('重试')
  return outcome.value ? tr('重新测速') : tr('开始测速')
})

/** Phase changes and the outcome; never the running rate. */
const announcement = computed(() => {
  if (running.value) return phaseText.value
  const ended = outcome.value
  if (!ended) return ''
  if (ended.disconnected) return tr('连接已断开，测速已停止')
  if (!ended.run) return ended.error === null ? tr('已取消') : tr('测速失败：{0}', { 0: failureText(ended.error) })
  const rates = (['download', 'upload'] as const).flatMap((kind) => {
    const { bps } = finalTransfer(kind, ended.run!, ended.run!.result)
    return bps === null ? [] : [`${kind === 'download' ? tr('下载') : tr('上传')} ${rateText(bps, unit.value)}`]
  })
  return [status.value?.text, ...rates].join(' · ')
})

function copyRun(run: BandwidthRun) {
  void store.copyText(runReport(run, unit.value), tr('已复制测速结果'))
}

// ── History pages ──
type Page = { kind: 'history' } | { kind: 'entry'; id: string } | { kind: 'compare'; ids: [string, string] }
const selecting = ref(false)
const confirmingClear = ref(false)
const pages = useDialogPages<Page>(root, () => {
  if (!selecting.value) return false
  selecting.value = false
  return true
})
const page = computed(() => pages.stack.value.at(-1)?.page ?? null)
const find = (id: string) => history.value.find((entry) => entry.id === id) ?? null
const entry = computed(() => (page.value?.kind === 'entry' ? find(page.value.id) : null))
const compared = computed(() => {
  if (page.value?.kind !== 'compare') return null
  const [before, after] = page.value.ids.map(find)
  return before && after ? { before, after } : null
})

/** Why a saved run cannot be repeated with one tap. */
function retestBlock(run: BandwidthHistoryEntry): string | null {
  if (nodeGone(run.node)) return tr('当前配置中没有这个节点，无法重测')
  if (run.source_id === 'custom') return null
  if (!BANDWIDTH_TEST_SOURCES.some((source) => source.id === run.source_id)) return tr('这个测速源已不可用，无法重测')
  if (!connected.value) return tr('还没有连接，连接后才能重测')
  if (run.node && !nodeProbe.value) return tr('重测指定节点需要先开启「允许按节点检测」')
  return null
}
async function retest(run: BandwidthHistoryEntry) {
  if (running.value || retestBlock(run)) return
  target.value = run.node ?? ''
  targetLabel.value = run.label
  sourceId.value = run.source_id
  if (bandwidthCapability(run.source_id).upload) items.value = run.download_only ? 'download' : 'both'
  if (byteOptions.value.some(({ id }) => id === String(run.max_bytes))) maxBytesKey.value = String(run.max_bytes)
  if (durationOptions.value.some(({ id }) => id === String(run.max_duration_ms))) maxDurationKey.value = String(run.max_duration_ms)
  pages.leaveAll()
  const body = root.value?.closest<HTMLElement>('.modal-body')
  if (body) body.scrollTop = 0
  if (run.source_id === 'custom') {
    // The saved address has no query, so it may not be the one that was tested.
    customUrl.value = run.result.url
    urlError.value = null
    optionsOpen.value = true
    await nextTick()
    root.value?.querySelector<HTMLElement>('[data-testid="bandwidth-custom-url"]')?.focus()
    return
  }
  void start()
  focusStart()
}
function remove(id: string) {
  removeBandwidthResult(id)
  if (outcome.value?.id === id) outcome.value = null
  // The list goes along with its last row.
  if (history.value.length) void pages.leave()
  else {
    pages.leaveAll()
    focusStart()
  }
}
function clearHistory() {
  confirmingClear.value = false
  bandwidthHistory.write([])
  if (outcome.value?.id) outcome.value = null
  pages.leaveAll()
  focusStart()
}
</script>

<template>
  <Modal :title="tr('带宽测速')" wide detent="tall" @close="emit('close')">
    <div ref="root" class="bandwidth" data-testid="bandwidth-test-dialog">
      <p class="sr-only" role="status" data-testid="bandwidth-announcement">{{ announcement }}</p>

      <div v-show="!page" class="bw-page">
        <div class="bw-launch">
          <div class="bw-target" data-testid="bandwidth-target">
            <span class="small muted">{{ tr('测速目标') }}</span>
            <SelectField
              :model-value="target"
              :options="targetOptions"
              :label="tr('测速目标')"
              :sheet="compact"
              :disabled="running"
              data-testid="bandwidth-target-select"
              @update:model-value="chooseTarget"
            />
          </div>
          <!-- One button for both, so the keyboard focus stays on it. -->
          <button
            v-if="!blocker || running"
            type="button"
            class="btn bw-start"
            :class="{ primary: !running }"
            :disabled="stopping"
            data-page-home
            :data-testid="running ? 'bandwidth-stop' : 'bandwidth-start'"
            @click="running ? stop() : start()"
          >
            <Icon :name="running ? 'stop' : 'play'" :size="14" />{{ startLabel }}
          </button>
          <p v-if="!blocker || running" class="bw-cost small muted" data-testid="bandwidth-cost">{{ cost }}</p>
        </div>

        <div v-if="blocker && !running" class="bw-blocker" :data-testid="`bandwidth-${blocker.id}`">
          <span class="small">{{ blocker.text }}</span>
          <button
            type="button"
            class="btn primary"
            :disabled="blocker.id === 'offline' && store.connecting.value"
            data-page-home
            data-testid="bandwidth-resolve"
            @click="resolveBlocker"
          >
            <span v-if="blocker.id === 'offline' && store.connecting.value" class="spinner xs" aria-hidden="true" />{{ blocker.action }}
          </button>
        </div>

        <section class="bw-result" :aria-label="tr('测速结果')" data-testid="bandwidth-result">
          <p v-if="closedEarly && !running" class="bw-note small muted" data-testid="bandwidth-closed-early">
            <Icon name="info" :size="14" /><span>{{ tr('上次测速在关闭窗口时已取消，没有保存结果') }}</span>
          </p>
          <template v-if="shownPlan">
            <header class="bw-result-head">
              <div class="bw-result-state">
                <span v-if="running" class="bw-phase" data-testid="bandwidth-phase"><span class="spinner xs" aria-hidden="true" />{{ phaseText }}</span>
                <span v-else-if="status" class="tag" :class="status.tone" data-testid="bandwidth-status" :data-state="status.id">{{ status.text }}</span>
                <span class="small muted" data-testid="bandwidth-result-meta">{{ shownMeta }}<span v-if="shownStale" class="netcheck-stale" data-testid="bandwidth-stale"> · {{ shownStale }}</span></span>
              </div>
              <div class="bw-result-tools">
                <button v-if="!running && shownRun" type="button" class="icon-btn" :aria-label="tr('复制结果')" :title="tr('复制结果')" data-testid="bandwidth-copy" @click="copyRun(shownRun)">
                  <Icon name="copy" :size="15" />
                </button>
                <Segmented v-if="running || shownRun" v-model="unit" :options="unitOptions" :label="tr('速率单位')" size="sm" data-testid="bandwidth-unit" />
              </div>
            </header>

            <div v-if="running" class="diag-progress-track" role="progressbar" :aria-label="tr('测速进度')" :aria-valuenow="percent" aria-valuemin="0" aria-valuemax="100">
              <div class="diag-progress-fill" :style="{ width: `${percent}%` }" />
            </div>

            <p v-if="!running && outcome?.disconnected" class="bw-note small" data-testid="bandwidth-disconnected">
              <Icon name="info" :size="14" /><span>{{ tr('连接已断开，测速已停止') }}</span>
            </p>
            <div v-if="!running && failure" class="bw-failure small" data-testid="bandwidth-failure">
              <p v-if="failure.text" class="bw-note error" data-testid="bandwidth-error"><Icon name="alert" :size="14" /><span>{{ failure.text }}</span></p>
              <button v-if="failure.probe" type="button" class="btn sm" @click="openProbeSetting">{{ tr('打开设置') }}</button>
              <button v-else-if="failure.other && !blocker" type="button" class="btn sm" data-testid="bandwidth-switch-source" @click="retryWith(failure.other.id)">
                {{ tr('改用 {0} 重试', { 0: failure.other.name }) }}
              </button>
            </div>

            <BandwidthFiguresPanel v-if="running || shownRun" :plan="shownPlan" :run="running ? null : shownRun" :progress="progress" :unit="unit">
              <RateCurve
                v-if="running || (outcome && (samples.download.length || samples.upload.length))"
                :download="samples.download"
                :upload="plansUpload(shownPlan) ? samples.upload : null"
                :unit="unit"
              />
            </BandwidthFiguresPanel>
          </template>
          <p v-else class="bw-empty small muted" data-testid="bandwidth-empty">{{ tr('还没有测速结果') }}</p>
        </section>

        <div class="bw-more">
          <button
            type="button"
            class="bw-row"
            :aria-expanded="optionsOpen"
            :disabled="running"
            data-testid="bandwidth-options-toggle"
            @click="optionsOpen = !optionsOpen"
          >
            <span>{{ tr('测速选项') }}</span>
            <span class="small muted bw-row-value" data-testid="bandwidth-options-summary">{{ optionsSummary }}</span>
            <Icon name="chevron-down" :size="15" :class="{ flipped: optionsOpen }" />
          </button>
          <div v-if="optionsOpen" class="bw-options" data-testid="bandwidth-options">
            <div class="bw-field">
              <span class="small muted">{{ tr('测速源') }}</span>
              <Segmented v-model="sourceId" :options="sourceOptions" size="sm" scrollable :label="tr('测速源')" data-testid="bandwidth-source" @update:model-value="urlError = null" />
              <template v-if="sourceId === 'custom'">
                <input
                  v-model="customUrl"
                  class="input"
                  type="url"
                  spellcheck="false"
                  autocomplete="off"
                  placeholder="https://example.com/100mb.bin"
                  :aria-label="tr('自定义 HTTPS 地址')"
                  :aria-invalid="Boolean(urlError)"
                  aria-describedby="bandwidth-url-note"
                  data-testid="bandwidth-custom-url"
                  @input="urlError = null"
                />
                <p v-if="urlError" id="bandwidth-url-note" class="field-error" role="alert" data-testid="bandwidth-url-error"><Icon name="alert" :size="13" /><span>{{ urlError }}</span></p>
                <p v-else id="bandwidth-url-note" class="small muted">{{ tr('仅支持公开 HTTPS 地址；历史不保存地址中的参数') }}</p>
              </template>
            </div>
            <div v-if="capability.upload" class="bw-field">
              <span class="small muted">{{ tr('测速项目') }}</span>
              <Segmented v-model="items" :options="itemOptions" size="sm" :label="tr('测速项目')" data-testid="bandwidth-items" />
            </div>
            <div class="bw-field">
              <span class="small muted">{{ tr('流量上限') }}</span>
              <Segmented v-model="maxBytesKey" :options="byteOptions" size="sm" :label="tr('流量上限')" data-testid="bandwidth-max-bytes" />
            </div>
            <div class="bw-field">
              <span class="small muted">{{ tr('每阶段时长上限') }}</span>
              <Segmented v-model="maxDurationKey" :options="durationOptions" size="sm" :label="tr('每阶段时长上限')" data-testid="bandwidth-max-duration" />
            </div>
          </div>
          <button
            v-if="history.length"
            type="button"
            class="bw-row"
            :disabled="running"
            data-page-link="history"
            data-testid="bandwidth-open-history"
            @click="pages.open({ kind: 'history' }, 'history')"
          >
            <span>{{ tr('历史记录') }}</span>
            <span class="small muted bw-row-value">{{ history.length === 1 ? tr('1 条') : tr('{0} 条', { 0: history.length }) }}</span>
            <Icon name="chevron-right" :size="15" />
          </button>
          <button type="button" class="bw-row" :disabled="running" data-testid="bandwidth-open-check" @click="openServiceCheck">
            <span>{{ tr('服务可用性检测') }}</span>
            <span class="small muted bw-row-value ellipsis">{{ target ? targetLabel ?? target : tr('当前出口') }}</span>
            <Icon name="chevron-right" :size="15" />
          </button>
        </div>
      </div>

      <BandwidthHistory
        v-if="page?.kind === 'history'"
        v-model:selecting="selecting"
        :entries="history"
        :unit="unit"
        @back="pages.back"
        @open="(item) => pages.open({ kind: 'entry', id: item.id }, item.id)"
        @compare="(a, b) => pages.open({ kind: 'compare', ids: [a.id, b.id] }, 'compare')"
        @clear="confirmingClear = true"
      />
      <BandwidthCompare v-else-if="compared" :before="compared.before" :after="compared.after" :unit="unit" @back="pages.back" />
      <section v-else-if="entry" class="bw-page" :aria-label="targetName(entry)" data-testid="bandwidth-entry">
        <PageHead :title="targetName(entry)" :subtitle="`${runTime(entry.at)} · ${sourceName(entry.source_id)}`" @back="pages.back">
          <span class="tag" :class="runStatus(entry).tone">{{ runStatus(entry).text }}</span>
        </PageHead>
        <BandwidthFiguresPanel :plan="entry" :run="entry" :progress="null" :unit="unit" />
        <p v-if="retestBlock(entry)" id="bandwidth-retest-note" class="bw-note small muted" data-testid="bandwidth-retest-note">
          <Icon name="info" :size="14" /><span>{{ retestBlock(entry) }}</span>
        </p>
        <p v-else-if="entry.source_id === 'custom'" id="bandwidth-retest-note" class="bw-note small muted" data-testid="bandwidth-retest-note">
          <Icon name="info" :size="14" /><span>{{ tr('历史不保存地址中的参数，不能直接重测；请核对地址后再开始') }}</span>
        </p>
        <div class="bw-entry-actions">
          <button type="button" class="btn primary" :disabled="Boolean(retestBlock(entry))" aria-describedby="bandwidth-retest-note" data-testid="bandwidth-retest" @click="retest(entry)">
            {{ entry.source_id === 'custom' ? tr('填入地址') : tr('重测') }}
          </button>
          <button type="button" class="btn" data-testid="bandwidth-entry-copy" @click="copyRun(entry)"><Icon name="copy" :size="14" />{{ tr('复制') }}</button>
          <button type="button" class="btn ghost" data-testid="bandwidth-entry-delete" @click="remove(entry.id)"><Icon name="trash" :size="14" />{{ tr('删除') }}</button>
        </div>
      </section>
    </div>
  </Modal>

  <Modal :open="confirmingClear" :title="tr('清空测速历史')" @close="confirmingClear = false">
    <p class="small">{{ tr('将删除本机保存的全部测速结果，无法恢复。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" @click="confirmingClear = false">{{ tr('取消') }}</button>
      <button type="button" class="btn danger" data-testid="bandwidth-clear-confirm" @click="clearHistory">{{ tr('清空') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
/* The dialog is the measure, not the window. */
.bandwidth {
  container: bandwidth / inline-size;
  min-width: 0;
}

.bw-page {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

.bandwidth p {
  margin: 0;
}

.bw-launch {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
}

.bw-target {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

.bw-target .select-trigger {
  width: 100%;
}

.bw-start,
.bw-blocker .btn {
  min-height: var(--touch-min);
}

.bw-blocker {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--radius-card);
  background: var(--surface-2);
}

.bw-result {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px 14px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  background: var(--surface-2);
}

.bw-result-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.bw-result-state {
  display: flex;
  flex: 1;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 8px;
  min-width: 0;
  min-height: var(--segment-h-sm);
  overflow-wrap: anywhere;
}

.bw-phase {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: var(--text-md);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.bw-result-tools {
  display: flex;
  flex: none;
  align-items: center;
  gap: 4px;
}

.bw-note {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  overflow-wrap: anywhere;
}

.bw-note > .icon {
  flex: none;
  margin-top: 2px;
}

.bw-note.error {
  color: var(--poor-ink);
}

.bw-failure {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
}

.bw-empty {
  padding: 22px 0;
  text-align: center;
}

.bw-more {
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  overflow: hidden;
}

.bw-row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: var(--touch-min);
  padding: 8px 14px;
  font-size: var(--text-md);
  text-align: left;
}

.bw-row:hover:not(:disabled) {
  background: var(--hover);
}

.bw-row:focus-visible {
  outline-offset: -2px;
}

.bw-row:disabled {
  opacity: 0.55;
}

.bw-row > :first-child {
  flex: none;
}

.bw-row > .icon {
  flex: none;
  color: var(--text-3);
}

.bw-row > .icon.flipped {
  transform: rotate(180deg);
}

.bw-row-value {
  flex: 1;
  min-width: 0;
  text-align: right;
}

.bw-more > .bw-row:not(:first-child) {
  border-top: 1px solid var(--separator);
}

.bw-options {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 14px;
  padding: 4px 14px 14px;
}

.bw-field {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  min-width: 0;
}

.bw-field .input {
  width: 100%;
}

.bw-entry-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

@container bandwidth (min-width: 560px) {
  .bw-launch {
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: end;
  }

  .bw-target:only-child {
    grid-column: 1 / -1;
  }

  .bw-start {
    min-width: 128px;
    min-height: var(--input-h);
  }

  .bw-cost {
    grid-column: 1 / -1;
  }

  .bw-blocker {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
  }

  .bw-blocker .btn {
    flex: none;
    min-height: var(--control-h);
  }

  .bw-options {
    grid-template-columns: repeat(3, auto);
    justify-content: start;
    gap: 14px 24px;
  }

  .bw-options > :first-child {
    grid-column: 1 / -1;
    width: 100%;
  }
}
</style>
