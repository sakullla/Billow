<script setup lang="ts">
import { computed, ref } from 'vue'
import { tr } from '../../lib/i18n'
import { probeReasonLabel, probeStatusLabel } from '../../lib/i18n/diagnostics'
import Icon from '../Icon.vue'
import { isCancelled, runStats, serviceName, sortServices, verdictText, type ServiceRun } from './services'

/**
 * Nodes against services. Only the table scrolls sideways; the node column stays
 * in place. A service heading brings the nodes that can use it to the top.
 */
const props = defineProps<{ runs: readonly ServiceRun[]; running: boolean }>()
const emit = defineEmits<{ open: [node: string] }>()

const services = computed(() => sortServices(props.runs.flatMap((run) => run.services)))
const sortBy = ref<string | null>(null)
const isAvailable = (run: ServiceRun, id: string) => !run.pending.includes(id) && run.items[id]?.status === 'available'

/** Rows keep their place while results arrive, then the most useful nodes come first. */
const rows = computed(() => {
  const list = props.runs.map((run) => ({ run, stats: runStats(run) }))
  if (props.running) return list
  const id = sortBy.value
  return list.sort((a, b) =>
    (id ? Number(isAvailable(b.run, id)) - Number(isAvailable(a.run, id)) : 0) || b.stats.available - a.stats.available)
})

const ICONS: Record<string, string> = { available: 'check', restricted: 'alert', unavailable: 'x', failed: 'help' }
const cancelled = (run: ServiceRun) => run.services.some((id) => !run.pending.includes(id) && isCancelled(run.items[id]))
const legend = computed(() => [
  ...['available', 'restricted', 'unavailable', 'failed'].map((status) => ({ status, icon: ICONS[status]!, label: probeStatusLabel(status) })),
  ...(props.runs.some(cancelled) ? [{ status: 'cancelled', icon: '', label: probeReasonLabel('cancelled') }] : []),
])

function cell(run: ServiceRun, id: string) {
  const item = run.items[id]
  if (run.pending.includes(id)) return { status: 'pending', icon: '', region: '', label: tr('检测中') }
  if (!item) return { status: 'none', icon: '', region: '', label: tr('未检测') }
  if (isCancelled(item)) return { status: 'cancelled', icon: '', region: '', label: verdictText(item) }
  return { status: item.status, icon: ICONS[item.status] ?? 'help', region: item.region ?? '', label: verdictText(item) }
}
</script>

<template>
  <div class="matrix" data-testid="network-check-matrix">
    <div class="matrix-scroll" tabindex="0" role="region" :aria-label="tr('节点与服务对照')">
      <table>
        <thead>
          <tr>
            <th scope="col" class="node">{{ tr('节点') }}</th>
            <th v-for="id in services" :key="id" scope="col" :aria-sort="sortBy === id ? 'descending' : undefined">
              <button
                type="button"
                :class="{ active: sortBy === id }"
                :title="tr('{0} 可用的节点排在前面', { 0: serviceName(id) })"
                :data-testid="`matrix-sort-${id}`"
                @click="sortBy = sortBy === id ? null : id"
              >{{ serviceName(id) }}</button>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="{ run, stats } in rows" :key="run.node!" :data-node="run.node" data-testid="network-check-node">
            <th scope="row" class="node">
              <button type="button" :data-page-link="run.node" data-testid="matrix-open" @click="emit('open', run.node!)">
                <span class="name">{{ run.node }}</span>
                <span v-if="run.error" class="count poor">{{ tr('检测失败') }}</span>
                <span v-if="!run.error || stats.done" class="count">{{ tr('{0}/{1} 可用', { 0: stats.available, 1: stats.total }) }}</span>
                <span v-if="cancelled(run)" class="count">{{ tr('已取消') }}</span>
              </button>
            </th>
            <td
              v-for="id in services"
              :key="id"
              :class="cell(run, id).status"
              :data-service="id"
              :data-status="cell(run, id).status"
              :title="`${serviceName(id)} · ${cell(run, id).label}`"
            >
              <span v-if="cell(run, id).status === 'pending'" class="spinner xs" aria-hidden="true" />
              <Icon v-else-if="cell(run, id).icon" :name="cell(run, id).icon" :size="15" />
              <span v-else aria-hidden="true">–</span>
              <span v-if="cell(run, id).region" class="region" aria-hidden="true">{{ cell(run, id).region }}</span>
              <span class="sr-only">{{ cell(run, id).label }}</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="legend small muted">
      <span v-for="item in legend" :key="item.status" :class="item.status"><Icon v-if="item.icon" :name="item.icon" :size="13" /><span v-else aria-hidden="true">–</span>{{ item.label }}</span>
    </p>
  </div>
</template>

<style scoped>
.matrix {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}
.matrix-scroll {
  /* Contains the screen-reader text of the cells, which would widen the dialog otherwise. */
  position: relative;
  overflow-x: auto;
  overscroll-behavior-x: contain;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-control);
  background: var(--surface);
}
table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: var(--text-xs);
}
th,
td {
  min-width: 60px;
  padding: 6px 4px;
  border-top: 1px solid var(--separator);
  text-align: center;
  vertical-align: middle;
}
thead th {
  border-top: 0;
  font-weight: 600;
}
thead button {
  width: 100%;
  min-height: 32px;
  color: var(--text-2);
  font-size: inherit;
  font-weight: 600;
  line-height: 1.25;
}
thead button:hover,
thead button.active {
  color: var(--accent-ink);
}
thead button.active {
  text-decoration: underline;
  text-underline-offset: 3px;
}
.node {
  position: sticky;
  left: 0;
  z-index: 1;
  width: 150px;
  min-width: 128px;
  max-width: 180px;
  padding: 0 10px;
  background: var(--surface);
  border-right: 1px solid var(--separator);
  text-align: left;
}
tbody .node button {
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 1px;
  width: 100%;
  min-height: 46px;
  padding: 4px 0;
  text-align: left;
}
.name {
  display: -webkit-box;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  color: var(--text);
  font-size: var(--text-sm);
  font-weight: 600;
  overflow-wrap: anywhere;
}
tbody .node button:hover .name {
  color: var(--accent-ink);
}
.count {
  color: var(--text-3);
  font-weight: 500;
  font-variant-numeric: tabular-nums;
}
.count.poor {
  color: var(--poor-ink);
}
.region {
  display: block;
  color: var(--text-2);
}
.available .icon {
  color: var(--good-ink);
}
.restricted .icon {
  color: var(--fair-ink);
}
.unavailable .icon {
  color: var(--poor-ink);
}
.failed .icon,
.cancelled,
.none {
  color: var(--text-3);
}
.legend {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
  margin: 0;
}
.legend span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
</style>
