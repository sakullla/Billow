<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../Icon.vue'
import PageHead from './PageHead.vue'
import { compareRuns, runTime, sameConditions, sourceName, targetName, type ComparisonRow } from '../../lib/bandwidthSummary'
import { tr } from '../../lib/i18n'
import type { BandwidthHistoryEntry, BandwidthUnit } from '../../lib/toolResults'

/** Two saved runs side by side, the older one first; differences read from old to new. */
const props = defineProps<{ before: BandwidthHistoryEntry; after: BandwidthHistoryEntry; unit: BandwidthUnit }>()
const emit = defineEmits<{ back: [] }>()

const rows = computed(() => compareRuns(props.before, props.after, props.unit))
const heads = computed(() => [
  { name: tr('较早'), run: props.before },
  { name: tr('较新'), run: props.after },
])
const comparable = computed(() => sameConditions(props.before, props.after))

function verdict(row: ComparisonRow): string {
  if (row.verdict === null) return tr('无法比较')
  if (row.verdict === 'same') return tr('相近')
  const faster = row.unit !== 'ms'
  if (row.verdict === 'better') return faster ? tr('更快') : tr('更低')
  return faster ? tr('更慢') : tr('更高')
}
</script>

<template>
  <section class="compare" :aria-label="tr('结果对比')" data-testid="bandwidth-comparison">
    <PageHead :title="tr('结果对比')" @back="emit('back')" />
    <dl>
      <div v-for="head in heads" :key="head.name">
        <dt class="muted">{{ head.name }}</dt>
        <dd>
          <strong>{{ targetName(head.run) }}</strong>
          <span class="muted small">{{ runTime(head.run.at) }} · {{ sourceName(head.run.source_id) }}</span>
        </dd>
      </div>
    </dl>
    <table>
      <thead>
        <tr>
          <th scope="col"><span class="sr-only">{{ tr('指标') }}</span></th>
          <th v-for="head in heads" :key="head.name" scope="col">{{ head.name }}</th>
          <th scope="col">{{ tr('变化') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in rows" :key="row.id" :data-testid="`bandwidth-compare-${row.id}`">
          <th scope="row">{{ row.label }}<span class="muted unit">{{ row.unit }}</span></th>
          <td>{{ row.before ?? '—' }}</td>
          <td>{{ row.after ?? '—' }}</td>
          <td :class="row.verdict">
            <span v-if="row.delta && row.verdict !== 'same'">{{ row.delta }}</span>
            <span class="verdict">{{ verdict(row) }}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-if="!comparable" class="small muted note" data-testid="bandwidth-compare-note">
      <Icon name="info" :size="14" /><span>{{ tr('两次的测速源、项目或上限不同，差异仅供参考') }}</span>
    </p>
  </section>
</template>

<style scoped>
.compare {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

dl {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
}

dl > div {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 12px;
  font-size: var(--text-md);
}

dd {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0 10px;
  margin: 0;
  overflow-wrap: anywhere;
}

dd strong {
  font-weight: 600;
}

table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
  font-size: var(--text-md);
  font-variant-numeric: tabular-nums;
}

th,
td {
  padding: 8px 6px;
  border-top: 1px solid var(--separator);
  text-align: right;
  vertical-align: top;
}

th:first-child {
  width: 29%;
  padding-left: 0;
  text-align: left;
}

th:last-child,
td:last-child {
  padding-right: 0;
}

thead th {
  border-top: 0;
  font-size: var(--text-xs);
  font-weight: 500;
}

.verdict,
.unit {
  display: block;
}

tbody th {
  font-weight: 500;
}

.unit,
.verdict {
  font-size: var(--text-xs);
  font-weight: 400;
}

td {
  font-weight: 600;
}

.better {
  color: var(--good-ink);
}

.worse {
  color: var(--poor-ink);
}

.note {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 0;
}

.note > .icon {
  flex: none;
  margin-top: 2px;
}
</style>
