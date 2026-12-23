<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../Icon.vue'
import {
  failureText,
  finalTransfer,
  latencyText,
  liveTransfer,
  loadFinding,
  plansUpload,
  rateNumber,
  rateText,
  rateUnitLabel,
  stopText,
  uploadCaveat,
  type BandwidthFigures,
  type BandwidthRun,
  type Transfer,
} from '../../lib/bandwidthSummary'
import { formatBytes } from '../../lib/format'
import { tr } from '../../lib/i18n'
import type { BandwidthUnit } from '../../lib/toolResults'
import { bandwidthCapability, type BandwidthTestProgress } from '../../lib/types'

/** Figures of a run, live or finished, in the same places so nothing jumps when it ends. */
const props = defineProps<{
  plan: Pick<BandwidthRun, 'source_id' | 'download_only'>
  /** The finished run; null while it is running. */
  run: BandwidthRun | null
  progress: BandwidthTestProgress | null
  unit: BandwidthUnit
}>()

const figures = computed<BandwidthFigures | null>(() => props.run?.result ?? props.progress)
const capability = computed(() => bandwidthCapability(props.plan.source_id))

const transfers = computed(() =>
  (['download', 'upload'] as const).map((id: Transfer) => {
    const view = props.run ? finalTransfer(id, props.run, props.run.result) : liveTransfer(id, props.plan, props.progress)
    const note = {
      waiting: tr('等待中'),
      running: tr('实时速率'),
      done: view.peak ? tr('峰值 {0}', { 0: rateText(view.peak, props.unit) }) : '',
      stopped: tr('未完成，仅供参考'),
      failed: tr('失败：{0}', { 0: failureText(view.reason ?? '') }),
      skipped: capability.value.upload ? tr('已选择只测下载') : tr('测速源不支持'),
      none: tr('未测'),
    }[view.state]
    return { id, label: id === 'download' ? tr('下载') : tr('上传'), icon: id === 'download' ? 'down' : 'up', view, note }
  }),
)

const metrics = computed(() => {
  const value = figures.value
  const withUpload = plansUpload(props.plan)
  const items: { id: string; label: string; text: string }[] = []
  const latency = (id: string, label: string, ms: number | null | undefined, missing = '—') =>
    items.push({ id, label, text: ms == null ? missing : latencyText(ms) })
  if (capability.value.latency) {
    const measured = (kind: Transfer) => Boolean(props.run && finalTransfer(kind, props.run, props.run.result).state === 'done')
    latency('idle', tr('空闲延迟'), value?.idle_latency_ms)
    latency('jitter', tr('抖动'), value?.jitter_ms)
    latency('download-latency', tr('下载时延迟'), value?.download_latency_ms, measured('download') ? tr('数据不足') : '—')
    if (withUpload) latency('upload-latency', tr('上传时延迟'), value?.upload_latency_ms, measured('upload') ? tr('数据不足') : '—')
  }
  items.push({ id: 'bytes', label: tr('消耗流量'), text: value ? formatBytes(value.total_bytes) : '—' })
  return items
})

const finding = computed(() => (props.run ? loadFinding(props.run) : null))
const caveat = computed(() => (props.run ? uploadCaveat(props.run) : null))
const latencyFailure = computed(() => (props.run && figures.value?.latency_error ? failureText(figures.value.latency_error) : null))
const details = computed(() => {
  if (!props.run) return []
  const { result } = props.run
  const lines = [...(finding.value?.basis ?? [])]
  if (result.download_stop_reason) lines.push(tr('下载结束原因：{0}', { 0: stopText(result.download_stop_reason) }))
  if (result.upload?.stop_reason) lines.push(tr('上传结束原因：{0}', { 0: stopText(result.upload.stop_reason) }))
  lines.push(tr('上限：{0}，每阶段 {1} 秒', { 0: `${Math.round(props.run.max_bytes / 1024 / 1024)} MB`, 1: Math.round(props.run.max_duration_ms / 1000) }))
  return lines
})
</script>

<template>
  <div class="figures" data-testid="bandwidth-metrics">
    <div class="transfers">
      <div v-for="item in transfers" :key="item.id" class="transfer" :class="[item.id, item.view.state]" :data-testid="`bandwidth-${item.id}`" :data-state="item.view.state">
        <span class="transfer-label small"><Icon :name="item.icon" :size="13" />{{ item.label }}</span>
        <span class="transfer-rate">
          <strong :data-testid="`bandwidth-${item.id}-rate`">{{ item.view.bps === null ? '—' : rateNumber(item.view.bps, unit) }}</strong>
          <span v-if="item.view.bps !== null" class="muted small">{{ rateUnitLabel(unit) }}</span>
        </span>
        <span class="transfer-note small" :data-testid="`bandwidth-${item.id}-note`">{{ item.note }}</span>
      </div>
    </div>

    <p v-if="caveat" class="note small muted" data-testid="bandwidth-upload-caveat"><Icon name="info" :size="14" /><span>{{ caveat }}</span></p>

    <slot />

    <dl class="metrics" :class="{ single: metrics.length === 1 }">
      <div v-for="item in metrics" :key="item.id">
        <dt class="muted">{{ item.label }}</dt>
        <dd :data-testid="`bandwidth-${item.id}`">{{ item.text }}</dd>
      </div>
    </dl>

    <p v-if="latencyFailure" class="note small muted" data-testid="bandwidth-latency-error">
      <Icon name="info" :size="14" /><span>{{ tr('空闲延迟没有测到：{0}', { 0: latencyFailure }) }}</span>
    </p>
    <p v-if="finding" class="note small" :class="finding.tone" data-testid="bandwidth-finding">
      <Icon :name="finding.tone === 'good' ? 'check-circle' : finding.tone === 'warn' ? 'alert' : 'info'" :size="14" />
      <span>{{ finding.text }}</span>
    </p>
    <details v-if="run" class="basis small" data-testid="bandwidth-basis">
      <summary>{{ finding ? tr('判断依据与详情') : tr('测速详情') }}</summary>
      <ul class="muted">
        <li v-for="line in details" :key="line">{{ line }}</li>
      </ul>
    </details>
  </div>
</template>

<style scoped>
.figures {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  font-variant-numeric: tabular-nums;
}

.figures p,
.metrics {
  margin: 0;
}

.transfers {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.transfer {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.transfer-label {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: var(--text-2);
}

.transfer.download .icon {
  color: var(--data-down);
}

.transfer.upload .icon {
  color: var(--data-up);
}

.transfer-rate {
  display: flex;
  align-items: baseline;
  gap: 5px;
  white-space: nowrap;
}

.transfer-rate strong {
  font-size: var(--text-3xl);
  font-weight: 680;
  line-height: 1.2;
  letter-spacing: -0.02em;
}

.transfer:is(.waiting, .skipped, .none, .failed, .stopped) strong {
  color: var(--text-3);
}

.transfer-note {
  color: var(--text-3);
  overflow-wrap: anywhere;
}

.transfer.failed .transfer-note {
  color: var(--poor-ink);
}

.metrics {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px 12px;
  padding-top: 12px;
  border-top: 1px solid var(--separator);
}

.metrics dt {
  font-size: var(--text-xs);
}

.metrics dd {
  margin: 1px 0 0;
  font-size: var(--text-md);
  font-weight: 600;
}

.note {
  display: flex;
  align-items: flex-start;
  gap: 6px;
}

.note > .icon {
  flex: none;
  margin-top: 2px;
}

.note.good > .icon {
  color: var(--good);
}

.note.warn > .icon {
  color: var(--fair);
}

.basis summary {
  width: fit-content;
  color: var(--text-2);
  cursor: pointer;
}

.basis ul {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin: 6px 0 0;
  padding-left: 18px;
}

@container bandwidth (min-width: 560px) {
  .metrics {
    grid-template-columns: repeat(5, minmax(0, 1fr));
  }
}
</style>
