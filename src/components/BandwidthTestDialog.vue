<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import { formatBytes, formatSpeed } from '../lib/format'
import { locale, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  BANDWIDTH_TEST_SOURCES,
  DEFAULT_BANDWIDTH_MAX_BYTES,
  DEFAULT_BANDWIDTH_MAX_DURATION_MS,
  type BandwidthStopReason,
  type BandwidthTestProgress,
  type BandwidthTestResult,
} from '../lib/types'

/**
 * On-demand bounded download bandwidth test (R8). Lazily mounted via
 * `defineAsyncComponent` in App.vue and strictly user-triggered (zero
 * background traffic on mount or idle).
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()
const bi = (zh: string, en: string) => (locale.value === 'en' ? en : zh)

const request = computed(() => store.bandwidthTestRequest.value)
const connected = computed(() => store.snapshot.value.connected)
const targetNode = computed(() => request.value?.node ?? null)
const targetLabel = computed(() => request.value?.label ?? targetNode.value ?? tr('当前出口'))

const sourceId = ref<string>(BANDWIDTH_TEST_SOURCES[0]!.id)
const customUrl = ref('')
const urlError = ref<string | null>(null)

const MAX_BYTES_OPTIONS = [
  { id: String(10 * 1024 * 1024), label: '10 MB' },
  { id: String(DEFAULT_BANDWIDTH_MAX_BYTES), label: '25 MB' },
  { id: String(50 * 1024 * 1024), label: '50 MB' },
] as const

const MAX_DURATION_OPTIONS = computed(() => [
  { id: '5000', label: `5 ${tr('秒')}` },
  { id: String(DEFAULT_BANDWIDTH_MAX_DURATION_MS), label: `10 ${tr('秒')}` },
  { id: '20000', label: `20 ${tr('秒')}` },
])

const sourceOptions = computed(() => [
  ...BANDWIDTH_TEST_SOURCES.map((src) => ({ id: src.id, label: src.name })),
  { id: 'custom', label: tr('自定义 HTTPS 地址') },
])

const maxBytesKey = ref<string>(String(DEFAULT_BANDWIDTH_MAX_BYTES))
const maxDurationKey = ref<string>(String(DEFAULT_BANDWIDTH_MAX_DURATION_MS))
const maxBytes = computed(() => Number(maxBytesKey.value) || DEFAULT_BANDWIDTH_MAX_BYTES)
const maxDurationMs = computed(() => Number(maxDurationKey.value) || DEFAULT_BANDWIDTH_MAX_DURATION_MS)

const running = ref(false)
const error = ref<string | null>(null)
const progress = ref<BandwidthTestProgress | null>(null)
const result = ref<BandwidthTestResult | null>(null)

let activeRunId: number | null = null
let offProgress: (() => void) | null = null
let disposed = false

const title = computed(() =>
  targetNode.value ? `${tr('带宽测速')} · ${targetLabel.value}` : tr('带宽测速'),
)

const currentBps = computed(() => progress.value?.current_bps ?? 0)
const avgBps = computed(() => result.value?.avg_bps ?? progress.value?.avg_bps ?? 0)
const peakBps = computed(() => result.value?.peak_bps ?? progress.value?.peak_bps ?? 0)
const bytesReceived = computed(() => result.value?.bytes_received ?? progress.value?.bytes_received ?? 0)
const elapsedMs = computed(() => result.value?.elapsed_ms ?? progress.value?.elapsed_ms ?? 0)
const stopReason = computed<BandwidthStopReason | null>(
  () => result.value?.stop_reason ?? progress.value?.stop_reason ?? null,
)

const progressPercent = computed(() => {
  const bytesCap = progress.value?.max_bytes || maxBytes.value || 1
  const durCap = progress.value?.max_duration_ms || maxDurationMs.value || 1
  const byBytes = Math.min(100, Math.round((bytesReceived.value / bytesCap) * 100))
  const byTime = Math.min(100, Math.round((elapsedMs.value / durCap) * 100))
  if (result.value && result.value.stop_reason !== 'cancelled') return 100
  return Math.max(byBytes, byTime)
})

const stopReasonLabel = computed(() => {
  switch (stopReason.value) {
    case 'completed':
      return tr('测速完成')
    case 'max_bytes':
      return tr('已达字节上限停止')
    case 'max_duration':
      return tr('已达时长上限停止')
    case 'cancelled':
      return tr('测速已取消')
    default:
      return null
  }
})

const dataNoticeText = computed(() =>
  tr('带宽测速将产生真实下行流量（单次上限 {0} / {1} 秒），移动网络下请注意流量消耗', {
    0: formatBytes(maxBytes.value),
    1: Math.round(maxDurationMs.value / 1000),
  }),
)

function validateCustomUrl(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return bi('请输入公开 HTTPS 测速地址', 'Enter a public HTTPS test URL')
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return bi('测速地址格式无效，请输入有效的公开 HTTPS 地址', 'Invalid URL format. Enter a valid public HTTPS URL')
  }
  if (parsed.protocol !== 'https:') {
    return bi('仅允许使用公开 HTTPS 测速地址', 'Only public HTTPS test URLs are allowed')
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (
    !host ||
    host === 'localhost' ||
    host === '::1' ||
    host === '::' ||
    host.startsWith('::ffff:') ||
    /^fe[89ab][0-9a-f]:/.test(host) ||
    /^f[cd][0-9a-f]{2}:/.test(host) ||
    /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(host)
  ) {
    return bi('仅允许使用公开 HTTPS 测速地址', 'Only public HTTPS test URLs are allowed')
  }
  return null
}

async function startTest() {
  if (running.value || !connected.value) return
  if (sourceId.value === 'custom') {
    const err = validateCustomUrl(customUrl.value)
    if (err) {
      urlError.value = err
      return
    }
  }
  urlError.value = null
  error.value = null
  progress.value = null
  result.value = null
  running.value = true

  const runId = store.nextBandwidthRunId()
  activeRunId = runId
  const detach = store.onBandwidthTestProgress((event) => {
    if (disposed || activeRunId !== runId) return
    progress.value = event
  }, runId)
  offProgress = detach

  try {
    const finalResult = await store.bandwidthTest({
      node: targetNode.value,
      sourceId: sourceId.value === 'custom' ? null : sourceId.value,
      customUrl: sourceId.value === 'custom' ? customUrl.value.trim() : null,
      maxDurationMs: maxDurationMs.value,
      maxBytes: maxBytes.value,
      runId,
    })
    if (disposed || activeRunId !== runId) return
    result.value = finalResult
  } catch (err) {
    if (disposed || activeRunId !== runId) return
    error.value = tr(err instanceof Error ? err.message : String(err))
  } finally {
    detach()
    if (offProgress === detach) offProgress = null
    if (activeRunId === runId) {
      running.value = false
    }
  }
}

function stopTest() {
  if (!running.value) return
  void store.cancelBandwidthTest()
}

function connectNow() {
  void store.connect()
}

watch(
  () => request.value?.id,
  (id, prev) => {
    if (id != null && prev != null && id !== prev) {
      if (running.value) void store.cancelBandwidthTest()
      activeRunId = null
      running.value = false
      progress.value = null
      result.value = null
      error.value = null
    }
  },
)

onBeforeUnmount(() => {
  disposed = true
  offProgress?.()
  offProgress = null
  if (running.value) void store.cancelBandwidthTest()
})
</script>

<template>
  <Modal
    :title="title"
    :subtitle="tr('按需单次下载测速（限时限流，零后台请求）')"
    wide
    @close="emit('close')"
  >
    <div class="bw-dialog" data-testid="bandwidth-test-dialog">
      <div class="bw-notice small" role="note" data-testid="bandwidth-data-notice">
        <Icon name="info" :size="14" />
        <span>{{ dataNoticeText }}</span>
      </div>

      <div v-if="!connected" class="diag-offline" role="status" data-testid="bandwidth-offline">
        <span class="icon-pill lg accent diag-offline-icon" aria-hidden="true">
          <Icon name="zap" :size="22" />
        </span>
        <div class="diag-offline-title">{{ bi('请先连接代理后再进行带宽测速', 'Connect the proxy before running a bandwidth test') }}</div>
        <div v-if="store.hasProfiles.value" class="diag-offline-actions">
          <button
            type="button"
            class="btn primary sm"
            :disabled="store.connecting.value"
            data-testid="bandwidth-connect"
            @click="connectNow"
          >
            <span v-if="store.connecting.value" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="power" :size="14" />
            {{ tr('立即连接') }}
          </button>
        </div>
      </div>

      <template v-else>
        <div class="bw-config">
          <div class="bw-row" data-testid="bandwidth-target">
            <span class="small muted">{{ tr('测速目标') }}</span>
            <span class="small strong">
              {{ targetNode ? `${tr('指定节点')} · ${targetLabel}` : tr('当前出口') }}
            </span>
          </div>

          <div class="bw-field">
            <span class="small muted">{{ tr('测速源') }}</span>
            <Segmented
              v-model="sourceId"
              :options="sourceOptions"
              size="sm"
              scrollable
              :disabled="running"
              :label="tr('测速源')"
              data-testid="bandwidth-source"
              @update:model-value="urlError = null"
            />
          </div>

          <div v-if="sourceId === 'custom'" class="bw-field">
            <input
              v-model="customUrl"
              class="input sm mono"
              type="url"
              spellcheck="false"
              autocomplete="off"
              placeholder="https://speed.cloudflare.com/__down?bytes=26214400"
              :disabled="running"
              :aria-label="tr('自定义 HTTPS 地址')"
              data-testid="bandwidth-custom-url"
              @input="urlError = null"
            />
            <p v-if="urlError" class="field-error small" role="alert" data-testid="bandwidth-url-error">
              <Icon name="alert" :size="13" /><span>{{ urlError }}</span>
            </p>
          </div>

          <div class="bw-caps">
            <div class="bw-field">
              <span class="small muted">{{ tr('单次流量上限') }}</span>
              <Segmented
                v-model="maxBytesKey"
                :options="MAX_BYTES_OPTIONS"
                size="sm"
                :disabled="running"
                :label="tr('单次流量上限')"
                data-testid="bandwidth-max-bytes"
              />
            </div>
            <div class="bw-field">
              <span class="small muted">{{ tr('单次时长上限') }}</span>
              <Segmented
                v-model="maxDurationKey"
                :options="MAX_DURATION_OPTIONS"
                size="sm"
                :disabled="running"
                :label="tr('单次时长上限')"
                data-testid="bandwidth-max-duration"
              />
            </div>
          </div>

          <div class="bw-actions">
            <button
              v-if="running"
              type="button"
              class="btn danger sm"
              data-testid="bandwidth-stop"
              @click="stopTest"
            >
              <Icon name="stop" :size="14" />{{ tr('停止测速') }}
            </button>
            <button
              v-else
              type="button"
              class="btn primary sm"
              data-testid="bandwidth-start"
              @click="startTest"
            >
              <Icon name="play" :size="14" />{{ tr('开始测速') }}
            </button>
            <span v-if="stopReasonLabel && !running" class="tag ok sm" data-testid="bandwidth-stop-reason">
              {{ stopReasonLabel }}
            </span>
          </div>
        </div>

        <p v-if="error" class="field-error small" role="alert" data-testid="bandwidth-error">
          <Icon name="alert" :size="14" /><span>{{ error }}</span>
        </p>

        <div
          v-if="running || progress || result"
          class="bw-results"
          aria-live="polite"
          data-testid="bandwidth-metrics"
        >
          <div class="diag-progress">
            <div class="diag-progress-meta">
              <span>{{ running ? bi('测速进行中…', 'Testing…') : (stopReasonLabel || tr('测速完成')) }}</span>
              <span class="diag-progress-count">{{ progressPercent }}%</span>
            </div>
            <div
              class="diag-progress-track"
              role="progressbar"
              :aria-valuenow="progressPercent"
              aria-valuemin="0"
              aria-valuemax="100"
            >
              <div
                class="diag-progress-fill"
                :class="{ good: Boolean(result && result.stop_reason !== 'cancelled') }"
                :style="{ width: `${progressPercent}%` }"
              />
            </div>
          </div>

          <div class="bw-metric-grid">
            <div class="bw-metric-card">
              <span class="small muted">{{ tr('实时速率') }}</span>
              <strong class="mono bw-metric-val" data-testid="bandwidth-current-speed">
                {{ formatSpeed(currentBps) }}
              </strong>
            </div>
            <div class="bw-metric-card">
              <span class="small muted">{{ tr('平均速率') }}</span>
              <strong class="mono bw-metric-val" data-testid="bandwidth-avg-speed">
                {{ formatSpeed(avgBps) }}
              </strong>
            </div>
            <div class="bw-metric-card">
              <span class="small muted">{{ tr('峰值速率') }}</span>
              <strong class="mono bw-metric-val" data-testid="bandwidth-peak-speed">
                {{ formatSpeed(peakBps) }}
              </strong>
            </div>
            <div class="bw-metric-card">
              <span class="small muted">{{ tr('已消耗流量') }}</span>
              <strong class="mono bw-metric-val" data-testid="bandwidth-bytes">
                {{ formatBytes(bytesReceived) }}
              </strong>
            </div>
            <div class="bw-metric-card">
              <span class="small muted">{{ tr('已用时') }}</span>
              <strong class="mono bw-metric-val" data-testid="bandwidth-elapsed">
                {{ (elapsedMs / 1000).toFixed(1) }} s
              </strong>
            </div>
          </div>
        </div>
      </template>
    </div>
  </Modal>
</template>

<style scoped>
.bw-dialog {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}
.bw-notice {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 9px 12px;
  border-radius: var(--radius-control);
  background: var(--fair-soft);
  border: 1px solid color-mix(in srgb, var(--fair) 26%, transparent);
  color: var(--fair-ink);
}
.bw-notice > svg {
  flex: none;
  margin-top: 2px;
}
.bw-config {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px 14px;
  border-radius: var(--radius-card);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
}
.bw-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.bw-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}
.bw-caps {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 560px) {
  .bw-caps {
    grid-template-columns: minmax(0, 1fr);
  }
}
.bw-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.bw-results {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px 14px;
  border-radius: var(--radius-card);
  background: var(--card-bg);
  border: 1px solid var(--card-border);
}
.bw-metric-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}
@media (max-width: 560px) {
  .bw-metric-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
.bw-metric-card {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border-subtle);
}
.bw-metric-val {
  font-size: var(--text-md);
  font-variant-numeric: tabular-nums;
}
</style>
