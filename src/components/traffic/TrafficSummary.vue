<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../Icon.vue'
import { formatBytes } from '../../lib/format'
import { t, tr } from '../../lib/i18n'
import type { Usage } from './rows'

/** Total, split, change and proxy share of what is selected (R1, R2). */
export interface SummaryChange {
  /** What it is measured against, or why there is no change to show. */
  label: string
  /** 0.12 for +12%; null shows the label alone. */
  change: number | null
  detail?: string
}

const props = defineProps<{
  title: string
  usage: Usage
  change: SummaryChange | null
  /** Null while an hour is selected, for which routes are not recorded. */
  route: { proxy: number; direct: number } | null
  /** Label of the button that goes back to the whole period. */
  resetLabel: string | null
}>()
const emit = defineEmits<{ reset: [] }>()

const changeText = computed(() => {
  const change = props.change?.change
  if (change === null || change === undefined) return null
  const percent = Math.round(Math.abs(change) * 100)
  if (!percent) return { icon: null, text: tr('持平') }
  const text = percent > 999 ? '>999%' : `${percent}%`
  return change > 0 ? { icon: 'up', text: tr('多 {0}', { 0: text }) } : { icon: 'down', text: tr('少 {0}', { 0: text }) }
})

const share = computed(() => {
  if (!props.route) return null
  const total = props.route.proxy + props.route.direct
  if (total <= 0) return null
  const proxy = Math.round((props.route.proxy / total) * 100)
  return { proxy, direct: 100 - proxy }
})
</script>

<template>
  <div class="summary" data-testid="traffic-totals">
    <div class="summary-head">
      <span class="muted small summary-title" data-testid="traffic-scope">{{ title }}</span>
      <button v-if="resetLabel" type="button" class="btn ghost sm summary-reset" data-testid="traffic-scope-reset" @click="emit('reset')">
        <Icon name="undo" :size="13" />{{ resetLabel }}
      </button>
    </div>
    <strong class="summary-total" data-testid="traffic-total-all">{{ formatBytes(usage.upload + usage.download) }}</strong>
    <div class="summary-split small">
      <span><Icon name="down" :size="12" class="down" /><span class="muted">{{ t('traffic.download') }}</span><b data-testid="traffic-total-download">{{ formatBytes(usage.download) }}</b></span>
      <span><Icon name="up" :size="12" class="up" /><span class="muted">{{ t('traffic.upload') }}</span><b data-testid="traffic-total-upload">{{ formatBytes(usage.upload) }}</b></span>
    </div>
    <div v-if="change" class="summary-change small" data-testid="traffic-change">
      <span>
        <span class="muted">{{ change.label }}</span>
        <b v-if="changeText" data-testid="traffic-change-value">{{ changeText.text }}</b>
      </span>
      <span v-if="change.detail" class="muted">{{ change.detail }}</span>
    </div>
    <div v-if="share && route" class="summary-share small" data-testid="traffic-proxy-share">
      <span class="summary-share-bar" aria-hidden="true"><span :style="{ width: `${share.proxy}%` }" /></span>
      <span class="summary-share-legend">
        <span :title="formatBytes(route.proxy)"><i class="proxy" aria-hidden="true" />{{ tr('代理 {0}%', { 0: share.proxy }) }}</span>
        <span :title="formatBytes(route.direct)"><i class="direct" aria-hidden="true" />{{ tr('直连 {0}%', { 0: share.direct }) }}</span>
      </span>
    </div>
  </div>
</template>

<style scoped>
.summary {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  font-variant-numeric: tabular-nums;
}

.summary-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  /* The reset button comes and goes without moving the total. */
  min-height: var(--control-h-sm);
}

.summary-title {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.summary-reset {
  flex: none;
}

.summary-total {
  font-size: var(--text-2xl);
  font-weight: 700;
  line-height: 1.1;
  letter-spacing: -0.02em;
}

.summary-split {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 16px;
}

.summary-split > span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
}

.summary-split .down {
  color: var(--data-down);
}

.summary-split .up {
  color: var(--data-up);
}

.summary b {
  font-weight: 600;
}

.summary-change {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.summary-change b {
  margin-left: 6px;
}

.summary-share {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 4px;
}

.summary-share-bar {
  display: block;
  height: 6px;
  border-radius: var(--radius-pill);
  background: color-mix(in srgb, var(--data-up) 45%, var(--control-track));
  overflow: hidden;
}

.summary-share-bar > span {
  display: block;
  height: 100%;
  background: var(--data-down);
}

.summary-share-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 16px;
}

.summary-share-legend i {
  display: inline-block;
  width: 8px;
  height: 8px;
  margin-right: 5px;
  border-radius: 50%;
}

.summary-share-legend .proxy {
  background: var(--data-down);
}

.summary-share-legend .direct {
  background: color-mix(in srgb, var(--data-up) 45%, var(--sunken));
}
</style>
