<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import EmptyState from '../EmptyState.vue'
import HighlightText from '../HighlightText.vue'
import Icon from '../Icon.vue'
import Segmented from '../Segmented.vue'
import { formatBytes } from '../../lib/format'
import { t, tr } from '../../lib/i18n'
import { matchesTokens, splitQueryTokens } from '../../lib/search'
import { listContentTop, useVirtualList } from '../../lib/ui/virtual'
import { percentLabel, sortRows, type TrafficRow, type TrafficSort } from './rows'

/**
 * A usage ranking: search, sort, the first few rows with the rest on demand, and
 * only the visible window of a long list in the page. Shares always refer to
 * `whole`, whatever is searched for or folded away.
 */
const props = withDefaults(
  defineProps<{
    rows: TrafficRow[]
    /** Bytes of the whole range. */
    whole: number
    /** Accessible name of the table, and the title of the name column unless `column` is set. */
    label: string
    column?: string
    limit?: number
    /** Show the search and sort controls. */
    controls?: boolean
    /** False while another level covers the list; it then keeps its scroll window. */
    active?: boolean
  }>(),
  { limit: 10, controls: true, active: true },
)
const emit = defineEmits<{ open: [row: TrafficRow] }>()
const query = defineModel<string>('query', { default: '' })
const sort = defineModel<TrafficSort>('sort', { default: 'total' })

/** Tables longer than this render only their visible rows. */
const WINDOW_FROM = 60

const root = ref<HTMLElement | null>(null)
const body = ref<HTMLTableSectionElement | null>(null)
const expanded = ref(false)

/** Only the total is known for a single route, so there is nothing else to sort by. */
const split = computed(() => props.rows.every((row) => row.download !== null))
const sortKey = computed<TrafficSort>(() => (split.value ? sort.value : 'total'))
const sortOptions = computed(() => [
  { id: 'total' as const, label: t('traffic.total') },
  { id: 'download' as const, label: t('traffic.download') },
  { id: 'upload' as const, label: t('traffic.upload') },
])

const tokens = computed(() => splitQueryTokens(query.value))
const matched = computed(() =>
  sortRows(tokens.value.length ? props.rows.filter((row) => matchesTokens(row.label, tokens.value)) : props.rows, sortKey.value),
)
/** A fold that hides one or two rows costs more than it saves. */
const foldable = computed(() => !tokens.value.length && matched.value.length > props.limit + 2)
const listed = computed(() => (foldable.value && !expanded.value ? matched.value.slice(0, props.limit) : matched.value))
const largest = computed(() => Math.max(1, ...matched.value.map((row) => row[sortKey.value] ?? row.total)))
const barWidth = (row: TrafficRow) => `${Math.max(1.5, ((row[sortKey.value] ?? row.total) / largest.value) * 100)}%`

// ── Windowing against the dialog's own scroller ──
const rowHeight = ref(44)
const windowed = computed(() => listed.value.length > WINDOW_FROM)
const list = useVirtualList(computed(() => listed.value.length), () => rowHeight.value)
const visible = computed(() =>
  windowed.value ? listed.value.slice(list.window.value.start, list.window.value.end) : listed.value,
)
const first = computed(() => (windowed.value ? list.window.value.start : 0))

function measure() {
  const scroller = root.value?.closest<HTMLElement>('.modal-body')
  if (!props.active || !windowed.value || !body.value || !scroller) return
  const height = body.value.querySelector('tr[data-key]')?.getBoundingClientRect().height
  if (height && Math.abs(height - rowHeight.value) > 0.5) rowHeight.value = height
  list.measure(scroller, listContentTop(body.value, scroller))
}

watch([body, windowed], ([element, on], _, onCleanup) => {
  const scroller = element?.closest<HTMLElement>('.modal-body')
  if (!scroller || !on) return
  measure()
  scroller.addEventListener('scroll', measure, { passive: true })
  const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure)
  observer?.observe(scroller)
  onCleanup(() => {
    observer?.disconnect()
    scroller.removeEventListener('scroll', measure)
  })
}, { flush: 'post' })
watch([listed, () => props.active], measure, { flush: 'post' })

/** A refresh can reorder the rows; the focused one keeps the focus. */
let focusedKey: string | null = null
watch(visible, () => {
  const focused = document.activeElement
  focusedKey = focused && body.value?.contains(focused)
    ? focused.closest<HTMLElement>('tr')?.dataset.key ?? null
    : null
}, { flush: 'pre' })
watch(visible, () => {
  if (focusedKey !== null && !body.value?.contains(document.activeElement)) focusRow(focusedKey)
  focusedKey = null
}, { flush: 'post' })

function focusRow(key: string): boolean {
  const row = [...(body.value?.querySelectorAll<HTMLElement>('tr[data-key]') ?? [])].find((item) => item.dataset.key === key)
  const button = row?.querySelector<HTMLElement>('button')
  button?.focus({ preventScroll: true })
  return Boolean(button)
}

function clearSearch() {
  query.value = ''
  void nextTick(() => root.value?.querySelector<HTMLElement>('input')?.focus())
}

/** Escape first empties the search; only an empty one leaves the page. */
function onSearchEscape(event: KeyboardEvent) {
  if (!query.value || event.isComposing) return
  event.preventDefault()
  event.stopPropagation()
  query.value = ''
}

async function toggleAll() {
  expanded.value = !expanded.value
  if (expanded.value) return
  await nextTick()
  root.value?.scrollIntoView?.({ block: 'nearest' })
}

onBeforeUnmount(() => {
  focusedKey = null
})
defineExpose({ focusRow })
</script>

<template>
  <div ref="root" class="ranking">
    <div v-if="controls" class="ranking-controls">
      <label class="search ranking-search">
        <Icon name="search" :size="15" />
        <input
          v-model="query"
          type="search"
          :placeholder="tr('搜索名称')"
          :aria-label="tr('搜索名称')"
          autocomplete="off"
          spellcheck="false"
          data-traffic-search
          data-testid="traffic-search"
          @keydown.escape="onSearchEscape"
        />
        <span v-if="tokens.length" class="ranking-count muted small" role="status" data-testid="traffic-match-count">{{ tr('匹配 {0} 项', { 0: matched.length }) }}</span>
        <button v-if="query" type="button" class="icon-btn sm" :aria-label="tr('清除搜索')" data-testid="traffic-search-clear" @click="clearSearch">
          <Icon name="x" :size="14" />
        </button>
      </label>
      <div class="ranking-options">
        <slot name="filters" />
        <Segmented
          v-if="split"
          v-model="sort"
          :options="sortOptions"
          :label="tr('排序方式')"
          size="sm"
          data-testid="traffic-sort"
        />
      </div>
    </div>

    <EmptyState v-if="!matched.length && tokens.length" variant="no-match" compact :description="tr('这个范围内没有名称包含「{0}」的项目', { 0: query.trim() })" data-testid="traffic-no-match">
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="traffic-no-match-clear" @click="clearSearch">{{ tr('清除搜索') }}</button>
      </template>
    </EmptyState>

    <table v-else class="traffic-table small" :class="{ single: !split }" :aria-label="label" :aria-rowcount="listed.length + 1">
      <thead>
        <tr>
          <th scope="col">{{ column ?? label }}</th>
          <template v-if="split">
            <th scope="col" class="num" :aria-sort="sortKey === 'download' ? 'descending' : undefined">{{ t('traffic.download') }}</th>
            <th scope="col" class="num" :aria-sort="sortKey === 'upload' ? 'descending' : undefined">{{ t('traffic.upload') }}</th>
          </template>
          <th scope="col" class="num" :aria-sort="sortKey === 'total' ? 'descending' : undefined">{{ t('traffic.total') }}</th>
        </tr>
      </thead>
      <tbody ref="body">
        <tr v-if="windowed && list.offset.value" class="traffic-spacer-row" aria-hidden="true">
          <td class="traffic-spacer" colspan="4" :style="{ height: `${list.offset.value}px` }" />
        </tr>
        <tr
          v-for="(row, index) in visible"
          :key="row.key"
          :class="{ openable: row.target }"
          data-testid="traffic-row"
          :data-key="row.key"
          :aria-rowindex="first + index + 2"
          @click="row.target && emit('open', row)"
        >
          <td class="traffic-label">
            <span class="traffic-label-line">
              <component
                :is="row.target ? 'button' : 'span'"
                :type="row.target ? 'button' : undefined"
                class="traffic-label-text"
                :class="{ muted: row.quiet }"
                :title="row.label"
              ><HighlightText :text="row.label" :query="query" /></component>
              <span class="traffic-percent" data-testid="traffic-row-percent">{{ percentLabel(row.total, whole) }}</span>
            </span>
            <span class="traffic-share" aria-hidden="true"><span :style="{ width: barWidth(row) }" /></span>
          </td>
          <template v-if="split">
            <td class="num part down" :data-label="t('traffic.download')">{{ formatBytes(row.download) }}</td>
            <td class="num part up" :data-label="t('traffic.upload')">{{ formatBytes(row.upload) }}</td>
          </template>
          <td class="num strong" :data-label="t('traffic.total')">
            {{ formatBytes(row.total) }}<Icon name="chevron-right" :size="13" class="traffic-open" :class="{ none: !row.target }" />
          </td>
        </tr>
        <tr v-if="windowed && list.tail.value" class="traffic-spacer-row" aria-hidden="true">
          <td class="traffic-spacer" colspan="4" :style="{ height: `${list.tail.value}px` }" />
        </tr>
      </tbody>
    </table>

    <button v-if="foldable" type="button" class="btn ghost sm ranking-more" :aria-expanded="expanded" data-testid="traffic-show-all" @click="toggleAll">
      {{ expanded ? tr('只看前 {0} 项', { 0: limit }) : tr('展开全部 {0} 项', { 0: matched.length }) }}
    </button>
  </div>
</template>

<style scoped>
.ranking {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.ranking-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.ranking-search {
  flex: 1 1 220px;
  min-width: 0;
  margin: 0;
}

.ranking-count {
  flex: none;
  white-space: nowrap;
}

.ranking-options {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  max-width: 100%;
}

.ranking-more {
  align-self: center;
}

/* Windowing swaps rows for spacers of the same height. Anchored to one of those
   rows, the browser would move the scroll position along with every swap. */
.traffic-table {
  overflow-anchor: none;
}

/* Narrow first: name and total on one line, the split below. A wide dialog turns it into columns. */
.traffic-table,
.traffic-table tbody {
  display: block;
  width: 100%;
}

.traffic-table thead {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
}

.traffic-table tr[data-key] {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  gap: 4px 12px;
  padding: 9px 0;
  border-bottom: 1px solid var(--separator);
}

/* Hidden rather than removed: every row is equally high, whichever of them are in the page. */
.traffic-table tr[data-key]:last-child {
  border-bottom-color: transparent;
}

.traffic-table tr.openable {
  cursor: pointer;
}

@media (hover: hover) {
  .traffic-table tr.openable:hover {
    background: var(--hover);
  }
}

.traffic-table td {
  padding: 0;
}

.traffic-table .traffic-label {
  grid-column: 1 / 3;
  min-width: 0;
}

.traffic-table .num {
  color: var(--text-2);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.traffic-table .num.strong {
  grid-column: 3;
  grid-row: 1;
  color: var(--text);
  font-weight: 600;
  text-align: right;
}

.traffic-table .num.part {
  grid-row: 2;
  font-size: var(--text-xs);
}

.traffic-table .num.part::before {
  content: attr(data-label);
  margin-right: 5px;
  color: var(--text-3);
}

.traffic-open {
  margin-left: 3px;
  vertical-align: -2px;
  color: var(--text-3);
}

.traffic-open.none {
  visibility: hidden;
}

.traffic-label-line {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
}

.traffic-label-text {
  flex: 0 1 auto;
  min-width: 0;
  padding: 0;
  overflow: hidden;
  border: 0;
  background: none;
  color: var(--text);
  font: inherit;
  font-weight: 560;
  text-align: left;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.traffic-label-text.muted {
  color: var(--text-3);
}

button.traffic-label-text {
  cursor: pointer;
}

button.traffic-label-text:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
  border-radius: 3px;
}

.traffic-label-text :deep(mark) {
  border-radius: 3px;
  background: var(--accent-soft);
  color: var(--accent-ink);
}

.traffic-percent {
  flex: none;
  color: var(--text-3);
  font-size: var(--text-xs);
  font-variant-numeric: tabular-nums;
}

.traffic-share {
  display: block;
  height: 4px;
  margin-top: 5px;
  border-radius: var(--radius-pill);
  background: var(--control-track);
  overflow: hidden;
}

.traffic-share > span {
  display: block;
  height: 100%;
  border-radius: var(--radius-pill);
  background: var(--data-down);
  opacity: 0.78;
}

.traffic-table .traffic-spacer-row,
.traffic-table .traffic-spacer {
  display: block;
  border: 0;
}

@container traffic (min-width: 600px) {
  .ranking-controls {
    flex-wrap: nowrap;
  }

  .ranking-options {
    flex: none;
    flex-wrap: nowrap;
  }

  .traffic-table {
    display: table;
    border-collapse: separate;
    border-spacing: 0;
    table-layout: fixed;
  }

  .traffic-table thead {
    position: static;
    display: table-header-group;
    clip: auto;
  }

  .traffic-table tbody {
    display: table-row-group;
  }

  .traffic-table tr[data-key],
  .traffic-table .traffic-spacer-row {
    display: table-row;
  }

  .traffic-table th {
    padding: 6px 8px;
    border-bottom: 1px solid var(--separator);
    color: var(--text-3);
    font-size: var(--text-xs);
    font-weight: 600;
    text-align: left;
  }

  .traffic-table th.num {
    width: 104px;
    text-align: right;
  }

  .traffic-table th[aria-sort] {
    color: var(--text);
  }

  .traffic-table tr[data-key] td {
    padding: 8px;
    border-bottom: 1px solid var(--separator);
  }

  .traffic-table tr[data-key]:last-child td {
    border-bottom-color: transparent;
  }

  .traffic-table .num.part,
  .traffic-table .num.strong {
    font-size: inherit;
    text-align: right;
  }

  .traffic-table .num.part::before {
    content: none;
  }

  .traffic-table .traffic-spacer {
    display: table-cell;
  }
}
</style>
