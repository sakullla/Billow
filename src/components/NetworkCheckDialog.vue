<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import { tr } from '../lib/i18n'
import {
  leakCheckLabel,
  leakDetailLabel,
  leakLevelLabel,
  leakReasonLabel,
  probeReasonLabel,
  probeStatusLabel,
} from '../lib/i18n/diagnostics'
import { entryById, type PlatformContext } from '../lib/settings/catalog'
import { useStore, type NetworkCheckTab } from '../lib/store'
import type { LeakCheck, LeakReport, ServiceProbeResult } from '../lib/types'

/**
 * Network check (R1, R2): service availability through the current exit or
 * node by node, and a DNS / IPv6 / WebRTC leak test. It is loaded on demand,
 * runs only when the user asks, and every check can be cancelled.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()

const request = computed(() => store.networkCheck.value)
const tab = ref<NetworkCheckTab>(request.value?.tab ?? 'services')
const connected = computed(() => store.snapshot.value.connected)
const nodes = computed(() => request.value?.nodes ?? [])
const title = computed(() =>
  request.value?.label ? tr('网络检测 · {0}', { 0: request.value.label }) : tr('网络检测'),
)
const tabs = computed(() => [
  { id: 'services' as NetworkCheckTab, label: tr('服务可用性') },
  { id: 'leak' as NetworkCheckTab, label: tr('泄漏检测') },
])

// ── Service availability ──

interface ServiceRun {
  /** `null` checks the current exit. */
  node: string | null
  pending: boolean
  results: ServiceProbeResult[] | null
  error: string | null
}

const serviceRuns = ref<ServiceRun[]>([])
const serviceRunning = ref(false)
let serviceStop = false
let disposed = false

async function runServices() {
  if (serviceRunning.value || !connected.value) return
  serviceRunning.value = true
  serviceStop = false
  const targets: (string | null)[] = nodes.value.length ? [...nodes.value] : [null]
  serviceRuns.value = targets.map((node) => ({ node, pending: true, results: null, error: null }))
  // A group check is one node after another, so cancelling stops between nodes too.
  for (const [index, node] of targets.entries()) {
    const run = serviceRuns.value[index]!
    if (serviceStop || disposed) {
      run.pending = false
      run.error = tr('已取消')
      continue
    }
    try {
      run.results = await store.serviceProbe(node)
    } catch (error) {
      run.error = tr(error instanceof Error ? error.message : String(error))
    } finally {
      run.pending = false
    }
  }
  serviceRunning.value = false
}

function cancelServices() {
  serviceStop = true
  void store.cancelServiceProbe()
}

function statusTone(status: string): string {
  if (status === 'available') return 'good'
  if (status === 'restricted') return 'fair'
  if (status === 'unavailable') return 'poor'
  return 'muted'
}

// ── Leak test ──

const leak = ref<LeakReport | null>(null)
const leakError = ref<string | null>(null)
const leakRunning = ref(false)
/** Set by cancel; the WebRTC gathering happens before any backend call, so cancelling must stop it locally. */
let leakStop = false
/** Ends an in-flight WebRTC gathering early. */
let stopGathering: (() => void) | null = null

/**
 * STUN candidates the WebView exposes. `null` means this WebView has no
 * WebRTC at all, which the backend reports as unknown rather than safe.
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
  leakError.value = null
  leak.value = null
  try {
    const candidates = await gatherWebrtcCandidates()
    if (disposed) return
    // Cancelled while gathering: the leak test was never sent, so do not start it now.
    if (leakStop) {
      leakError.value = tr('已取消')
      return
    }
    leak.value = await store.leakTest(candidates)
  } catch (error) {
    leakError.value = tr(error instanceof Error ? error.message : String(error))
  } finally {
    leakRunning.value = false
  }
}

function cancelLeak() {
  leakStop = true
  stopGathering?.()
  void store.cancelServiceProbe()
}

const leakChecks = computed<LeakCheck[]>(() => (leak.value ? [leak.value.dns, leak.value.ipv6, leak.value.webrtc] : []))

function levelTone(level: string): string {
  if (level === 'safe') return 'good'
  if (level === 'risk') return 'poor'
  return 'muted'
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

// ── Lifecycle ──

const running = computed(() => serviceRunning.value || leakRunning.value)
let current: Promise<void> | null = null

function start(which: NetworkCheckTab) {
  const task = which === 'services' ? runServices() : runLeak()
  const tracked: Promise<void> = task.finally(() => {
    if (current === tracked) current = null
  })
  current = tracked
}

function close() {
  emit('close')
}

watch(tab, (next) => {
  // The other tab starts on first view; results stay until the user reruns.
  if (next === 'services' && !serviceRuns.value.length) start('services')
  if (next === 'leak' && !leak.value && !leakError.value) start('leak')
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
      stopGathering?.()
      void store.cancelServiceProbe()
    }
    await current
    if (disposed || request.value?.id !== id) return
    serviceRuns.value = []
    leak.value = null
    leakError.value = null
    const next = request.value?.tab ?? 'services'
    if (tab.value === next) start(next)
    else tab.value = next
  },
)

onMounted(() => {
  if (connected.value) start(tab.value)
})

onBeforeUnmount(() => {
  disposed = true
  stopGathering?.()
  if (running.value) void store.cancelServiceProbe()
})
</script>

<template>
  <Modal :title="title" wide @close="close">
    <div class="netcheck" data-testid="network-check">
      <Segmented
        v-model="tab"
        :options="tabs"
        size="sm"
        block
        :label="tr('检测项目')"
        data-testid="network-check-tabs"
      />

      <div v-if="!connected" class="banner info netcheck-offline" role="status" data-testid="network-check-offline">
        <Icon name="info" :size="15" />
        <span class="grow min0 small">{{ tr('还没有连接，连接后才能检测') }}</span>
      </div>

      <!-- Service availability (R1) -->
      <section v-if="tab === 'services'" class="netcheck-pane" data-testid="network-check-services">
        <div class="netcheck-head">
          <p class="muted small grow min0">
            {{
              nodes.length
                ? tr('经隐藏探测组逐个检测节点，不改变当前选择')
                : tr('经当前代理出口访问常用服务，判断能否使用')
            }}
          </p>
          <button
            v-if="serviceRunning"
            type="button"
            class="btn ghost sm"
            data-testid="network-check-cancel"
            @click="cancelServices"
          >
            <Icon name="stop" :size="14" />{{ tr('取消') }}
          </button>
          <button
            v-else
            type="button"
            class="btn sm"
            :disabled="!connected"
            data-testid="network-check-run-services"
            @click="runServices"
          >
            <Icon name="refresh" :size="14" />{{ serviceRuns.length ? tr('重新检测') : tr('开始检测') }}
          </button>
        </div>

        <div
          v-for="run in serviceRuns"
          :key="run.node ?? '__exit__'"
          class="netcheck-group"
          :data-node="run.node ?? undefined"
          data-testid="network-check-node"
        >
          <header v-if="nodes.length" class="netcheck-group-head">
            <span class="ellipsis">{{ run.node }}</span>
            <span v-if="run.pending" class="spinner sm" />
          </header>
          <p v-if="run.error" class="field-error small" role="alert" data-testid="network-check-error">
            <Icon name="alert" :size="13" />{{ run.error }}
          </p>
          <div v-else-if="run.pending && !run.results" class="netcheck-loading muted small">
            <span class="spinner sm" />{{ tr('检测中…') }}
          </div>
          <ul v-else-if="run.results" class="netcheck-list">
            <li
              v-for="item in run.results"
              :key="item.id"
              class="netcheck-row"
              :data-service="item.id"
              :data-status="item.status"
            >
              <span class="netcheck-name">{{ item.name }}</span>
              <span class="netcheck-meta muted small grow min0 ellipsis">
                <span v-if="item.region" class="mono">{{ item.region }}</span>
                <span v-if="item.reason">{{ probeReasonLabel(item.reason) }}</span>
              </span>
              <span class="netcheck-badge" :class="statusTone(item.status)">{{ probeStatusLabel(item.status) }}</span>
            </li>
          </ul>
        </div>
      </section>

      <!-- Leak test (R2) -->
      <section v-else class="netcheck-pane" data-testid="network-check-leak">
        <div class="netcheck-head">
          <p class="muted small grow min0">{{ tr('检查 DNS、IPv6 与 WebRTC 是否绕过代理暴露真实位置') }}</p>
          <button
            v-if="leakRunning"
            type="button"
            class="btn ghost sm"
            data-testid="network-check-cancel"
            @click="cancelLeak"
          >
            <Icon name="stop" :size="14" />{{ tr('取消') }}
          </button>
          <button
            v-else
            type="button"
            class="btn sm"
            :disabled="!connected"
            data-testid="network-check-run-leak"
            @click="runLeak"
          >
            <Icon name="refresh" :size="14" />{{ leak || leakError ? tr('重新检测') : tr('开始检测') }}
          </button>
        </div>
        <p v-if="leakError" class="field-error small" role="alert" data-testid="network-check-error">
          <Icon name="alert" :size="13" />{{ leakError }}
        </p>
        <div v-else-if="leakRunning" class="netcheck-loading muted small">
          <span class="spinner sm" />{{ tr('检测中…') }}
        </div>
        <ul v-else-if="leak" class="netcheck-list">
          <li
            v-for="check in leakChecks"
            :key="check.id"
            class="netcheck-row netcheck-leak"
            :data-check="check.id"
            :data-level="check.level"
          >
            <div class="netcheck-leak-main grow min0">
              <div class="netcheck-leak-title">
                <span class="netcheck-name">{{ leakCheckLabel(check.id) }}</span>
                <span class="netcheck-badge" :class="levelTone(check.level)">{{ leakLevelLabel(check.level) }}</span>
              </div>
              <p class="muted small">{{ leakReasonLabel(check.reason) }}</p>
              <p v-if="check.detail" class="muted small netcheck-detail">{{ leakDetailLabel(check.detail) }}</p>
              <div v-if="suggestions(check).length" class="netcheck-suggest">
                <button
                  v-for="item in suggestions(check)"
                  :key="item.id"
                  type="button"
                  class="btn ghost sm"
                  :data-suggestion="item.id"
                  @click="openSuggestion(item)"
                >
                  {{ tr('前往「{0}」', { 0: item.title }) }}<Icon name="chevron-right" :size="13" />
                </button>
              </div>
            </div>
          </li>
        </ul>
      </section>
    </div>
  </Modal>
</template>

<style scoped>
.netcheck {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.netcheck-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.netcheck-head {
  display: flex;
  align-items: center;
  gap: 10px;
}
.netcheck-head .btn {
  flex-shrink: 0;
}
.netcheck-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.netcheck-group-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  font-size: 13px;
}
.netcheck-loading {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 2px;
}
.netcheck-list {
  list-style: none;
  margin: 0;
  padding: 0;
  border: 1px solid var(--border);
  border-radius: var(--radius-card);
  background: var(--surface);
}
.netcheck-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 12px;
  min-height: 40px;
}
.netcheck-row + .netcheck-row {
  border-top: 1px solid var(--border);
}
.netcheck-name {
  font-weight: 550;
  white-space: nowrap;
}
.netcheck-meta {
  display: inline-flex;
  gap: 8px;
}
.netcheck-badge {
  flex-shrink: 0;
  padding: 2px 8px;
  border-radius: var(--radius-pill);
  font-size: 12px;
  font-weight: 600;
  background: var(--sunken);
  color: var(--muted);
}
.netcheck-badge.good {
  background: var(--good-soft);
  color: var(--good-ink);
}
.netcheck-badge.fair {
  background: var(--fair-soft);
  color: var(--fair-ink);
}
.netcheck-badge.poor {
  background: var(--poor-soft);
  color: var(--poor-ink);
}
.netcheck-leak {
  align-items: flex-start;
}
.netcheck-leak-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.netcheck-leak-main p {
  margin: 4px 0 0;
}
.netcheck-detail {
  word-break: break-all;
}
.netcheck-suggest {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 8px;
}
</style>
