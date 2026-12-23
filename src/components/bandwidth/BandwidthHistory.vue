<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import Icon from '../Icon.vue'
import PageHead from './PageHead.vue'
import { finalTransfer, latencyText, rateText, runState, runTime, sourceName, targetName } from '../../lib/bandwidthSummary'
import { tr } from '../../lib/i18n'
import type { BandwidthHistoryEntry, BandwidthUnit } from '../../lib/toolResults'

/** Saved runs, newest first. Picking two opens the comparison. */
const props = defineProps<{ entries: readonly BandwidthHistoryEntry[]; unit: BandwidthUnit }>()
const selecting = defineModel<boolean>('selecting', { required: true })
const emit = defineEmits<{
  back: []
  open: [entry: BandwidthHistoryEntry]
  compare: [first: BandwidthHistoryEntry, second: BandwidthHistoryEntry]
  clear: []
}>()

const picked = ref<string[]>([])
watch(selecting, () => { picked.value = [] })

const rows = computed(() =>
  props.entries.map((entry) => {
    const rate = (kind: 'download' | 'upload') => {
      const { bps, state } = finalTransfer(kind, entry, entry.result)
      return bps === null ? (state === 'failed' ? tr('失败') : '—') : rateText(bps, props.unit)
    }
    const idle = entry.result.idle_latency_ms
    return {
      entry,
      target: targetName(entry),
      meta: [runTime(entry.at), sourceName(entry.source_id), ...(runState(entry) === 'partial' ? [tr('部分完成')] : [])].join(' · '),
      download: rate('download'),
      upload: rate('upload'),
      latency: idle === null ? '—' : latencyText(idle),
    }
  }),
)

function choose(entry: BandwidthHistoryEntry) {
  if (!selecting.value) return emit('open', entry)
  if (picked.value.includes(entry.id)) {
    picked.value = picked.value.filter((id) => id !== entry.id)
    return
  }
  const first = props.entries.find((item) => item.id === picked.value[0])
  if (!first) {
    picked.value = [entry.id]
    return
  }
  selecting.value = false
  // Older first, whichever was picked first.
  const [before, after] = first.at <= entry.at ? [first, entry] : [entry, first]
  emit('compare', before, after)
}
</script>

<template>
  <section class="history" :aria-label="tr('历史记录')" data-testid="bandwidth-history">
    <PageHead :title="tr('历史记录')" :subtitle="tr('仅存于本机，最多 50 条')" @back="emit('back')">
      <button
        v-if="entries.length > 1"
        type="button"
        class="btn sm"
        :class="{ ghost: selecting }"
        data-page-link="compare"
        data-testid="bandwidth-compare"
        @click="selecting = !selecting"
      >{{ selecting ? tr('取消') : tr('对比') }}</button>
      <button v-if="!selecting" type="button" class="btn ghost sm" data-testid="bandwidth-clear" @click="emit('clear')">{{ tr('清空') }}</button>
    </PageHead>

    <p v-if="selecting" class="small muted hint" role="status" data-testid="bandwidth-compare-hint">
      {{ picked.length ? tr('再选一条') : tr('选择两条结果进行对比') }}
    </p>

    <ul>
      <li v-for="row in rows" :key="row.entry.id">
        <button
          type="button"
          class="row"
          :class="{ picked: picked.includes(row.entry.id) }"
          :aria-pressed="selecting ? picked.includes(row.entry.id) : undefined"
          :data-page-link="row.entry.id"
          data-testid="bandwidth-history-row"
          @click="choose(row.entry)"
        >
          <span class="row-main">
            <span class="row-target">{{ row.target }}</span>
            <span class="muted small">{{ row.meta }}</span>
          </span>
          <span class="row-figures small">
            <span><Icon name="down" :size="12" class="down" /><span class="sr-only">{{ tr('下载') }}</span>{{ row.download }}</span>
            <span><Icon name="up" :size="12" class="up" /><span class="sr-only">{{ tr('上传') }}</span>{{ row.upload }}</span>
            <span class="muted"><span class="sr-only">{{ tr('空闲延迟') }}</span>{{ row.latency }}</span>
          </span>
          <Icon :name="selecting && picked.includes(row.entry.id) ? 'check' : 'chevron-right'" :size="15" class="row-end" :class="{ hidden: selecting && !picked.includes(row.entry.id) }" />
        </button>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.history {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}

.hint {
  margin: 0;
}

ul {
  margin: 0;
  padding: 0;
  list-style: none;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  overflow: hidden;
}

li + li {
  border-top: 1px solid var(--separator);
}

.row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 4px 10px;
  width: 100%;
  padding: 10px 12px;
  text-align: left;
}

.row:hover {
  background: var(--hover);
}

.row:focus-visible {
  outline-offset: -2px;
}

.row.picked {
  background: var(--accent-soft);
}

.row-main {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.row-target {
  font-size: var(--text-md);
  font-weight: 600;
  overflow-wrap: anywhere;
}

.row-figures {
  display: flex;
  flex-wrap: wrap;
  grid-row: 2;
  gap: 2px 14px;
  font-variant-numeric: tabular-nums;
}

.row-figures > span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  white-space: nowrap;
}

.row-figures .down {
  color: var(--data-down);
}

.row-figures .up {
  color: var(--data-up);
}

.row-end {
  grid-row: 1 / span 2;
  grid-column: 2;
  color: var(--text-3);
}

.row-end.hidden {
  visibility: hidden;
}

@container bandwidth (min-width: 560px) {
  .row {
    grid-template-columns: minmax(0, 1fr) auto auto;
  }

  .row-figures {
    display: grid;
    grid-row: 1;
    grid-column: 2;
    grid-template-columns: 104px 104px 62px;
  }

  .row-end {
    grid-row: 1;
    grid-column: 3;
  }
}
</style>
