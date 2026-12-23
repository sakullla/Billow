<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed, defineComponent, h, inject, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, Teleport, Transition, watch, type Ref } from 'vue'
import ChainPath from '../components/ChainPath.vue'
import ContextMenu from '../components/ContextMenu.vue'
import EmptyState from '../components/EmptyState.vue'
import HighlightText from '../components/HighlightText.vue'
import Icon from '../components/Icon.vue'
import LargeTitleHeader from '../components/LargeTitleHeader.vue'
import Menu, { type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import PageToolbar from '../components/PageToolbar.vue'
import Segmented from '../components/Segmented.vue'
import SelectField from '../components/SelectField.vue'
import {
  compareText,
  connectionRules,
  extractEndpointIp,
  formatBytes,
  formatClock,
  formatDuration,
  formatSpeed,
  isFakeIp,
  processBasename,
  smartDecisionLabel,
} from '../lib/format'
import { ruleKindLabel, ruleKindSearchText, rulePayloadLabel } from '../lib/clashKeywords'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { useStore, type ConnectionProtocolFilter, type ConnectionRouteFilter } from '../lib/store'
import { useColumnResize } from '../lib/ui/columns'
import { useDynamicVirtualList, type DynamicHeightUpdate } from '../lib/ui/dynamicVirtual'
import { overlayDepth, registerLayer } from '../lib/ui/focus'
import { densityRows } from '../lib/ui/density'
import { useVirtualList } from '../lib/ui/virtual'
import {
  VISUAL_RULE_TYPES,
  visualRuleSupportsNoResolve,
  type ClosedConnectionRow,
  type ConnectionRow,
  type VisualRule,
  type VisualRuleType,
} from '../lib/types'

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const mobileBackBar = inject<Ref<boolean> | null>('mobileBackBar', null)
const backBarTargetExists = ref(
  typeof document !== 'undefined' && Boolean(document.getElementById('mobile-back-actions')),
)
watch(
  () => [props.compact, mobileBackBar?.value] as const,
  () => {
    backBarTargetExists.value =
      typeof document !== 'undefined' && Boolean(document.getElementById('mobile-back-actions'))
  },
  { flush: 'post' },
)
const useMobileBackActions = computed(() =>
  Boolean(props.compact && mobileBackBar?.value && backBarTargetExists.value),
)
const mobileMoreOpen = ref(false)
const mobileMoreAnchor = ref<HTMLElement | null>(null)

type ConnTab = 'active' | 'closed'
type ViewMode = 'details' | 'app' | 'domain'
type RouteFilter = ConnectionRouteFilter
type SortKey = 'time' | 'speed' | 'download' | 'upload' | 'host'
type AggregateSortKey = 'total' | 'count' | 'speed' | 'download' | 'upload'
const UNKNOWN_PROCESS_KEY = '__unknown__'
const SORTS: { id: SortKey; label: string }[] = [
  { id: 'time', get label() { return tr('时间') } },
  { id: 'speed', get label() { return tr('速度') } },
  { id: 'download', get label() { return tr('下载') } },
  { id: 'upload', get label() { return tr('上传') } },
  { id: 'host', get label() { return tr('主机') } },
]
const CLOSED_SORTS: { id: SortKey; label: string }[] = [
  { id: 'time', get label() { return tr('关闭时间') } },
  { id: 'download', get label() { return tr('下载') } },
  { id: 'upload', get label() { return tr('上传') } },
  { id: 'host', get label() { return tr('主机') } },
]
const AGG_SORTS: { id: AggregateSortKey; label: string }[] = [
  { id: 'total', get label() { return tr('总流量') } },
  { id: 'count', get label() { return tr('连接数') } },
  { id: 'speed', get label() { return tr('实时速率') } },
  { id: 'download', get label() { return tr('下载') } },
  { id: 'upload', get label() { return tr('上传') } },
]
const AGG_CLOSED_SORTS: { id: AggregateSortKey; label: string }[] = [
  { id: 'total', get label() { return tr('总流量') } },
  { id: 'count', get label() { return tr('连接数') } },
  { id: 'download', get label() { return tr('下载') } },
  { id: 'upload', get label() { return tr('上传') } },
]

/** Same number as --conn-row-h, which pins the rendered rows. */
const tableRow = () => densityRows.value.connection
const CARD_ROW = 92
/** Phone rows sit flush in one grouped list (hairline separators, no gap). */
const CARD_GAP = 0
const AGG_CARD_ROW = 84
const CONN_FILTERS_OPEN_KEY = 'billow:conn-filters-open'

const ConnectionDetailShell = defineComponent({
  name: 'ConnectionDetailShell',
  props: {
    open: { type: Boolean, required: true },
    compact: { type: Boolean, default: false },
    title: { type: String, required: true },
    subtitle: { type: String, default: '' },
    canPrev: { type: Boolean, default: false },
    canNext: { type: Boolean, default: false },
    positionLabel: { type: String, default: '' },
  },
  emits: ['close', 'prev', 'next', 'keydown'],
  setup(shellProps, { emit, slots }) {
    return () => {
      if (shellProps.compact) {
        return h(
          Modal,
          {
            open: shellProps.open,
            title: shellProps.title,
            subtitle: shellProps.subtitle || undefined,
            onClose: () => emit('close'),
          },
          slots,
        )
      }
      return h(Teleport, { to: 'body' }, [
        h(Transition, { name: 'conn-inspector-slide', appear: true }, () =>
          shellProps.open
            ? h(
                'div',
                {
                  class: 'conn-inspector-layer',
                  'data-testid': 'connection-inspector',
                },
                [
                  h(
                    'aside',
                    {
                      class: 'modal conn-inspector-panel',
                      role: 'complementary',
                      'aria-label': shellProps.title,
                      tabindex: '-1',
                      onKeydown: (event: KeyboardEvent) => emit('keydown', event),
                    },
                    [
                      h('header', { class: 'modal-head conn-inspector-head' }, [
                        h('div', { class: 'conn-inspector-title' }, [
                          h('h2', null, shellProps.title),
                          shellProps.subtitle
                            ? h('p', { class: 'muted small ellipsis', title: shellProps.subtitle }, shellProps.subtitle)
                            : null,
                        ]),
                        h('div', { class: 'conn-inspector-nav' }, [
                          shellProps.positionLabel
                            ? h(
                                'span',
                                { class: 'muted small mono conn-inspector-pos', 'data-testid': 'inspector-position' },
                                shellProps.positionLabel,
                              )
                            : null,
                          h(
                            'button',
                            {
                              type: 'button',
                              class: 'icon-btn sm',
                              disabled: !shellProps.canPrev,
                              'aria-label': tr('上一条连接'),
                              title: tr('上一条连接 (↑)'),
                              'data-testid': 'inspector-prev',
                              onClick: () => emit('prev'),
                            },
                            [h(Icon, { name: 'up', size: 14 })],
                          ),
                          h(
                            'button',
                            {
                              type: 'button',
                              class: 'icon-btn sm',
                              disabled: !shellProps.canNext,
                              'aria-label': tr('下一条连接'),
                              title: tr('下一条连接 (↓)'),
                              'data-testid': 'inspector-next',
                              onClick: () => emit('next'),
                            },
                            [h(Icon, { name: 'down', size: 14 })],
                          ),
                          h(
                            'button',
                            {
                              type: 'button',
                              class: 'icon-btn sm',
                              'aria-label': tr('关闭'),
                              title: tr('关闭 (Esc)'),
                              'data-testid': 'inspector-close',
                              onClick: () => emit('close'),
                            },
                            [h(Icon, { name: 'x', size: 16 })],
                          ),
                        ]),
                      ]),
                      h('div', { class: 'modal-body' }, slots.default ? slots.default() : []),
                      slots.footer ? h('footer', { class: 'modal-foot' }, slots.footer()) : null,
                    ],
                  ),
                ],
              )
            : null,
        ),
      ])
    }
  },
})

function readConnFiltersOpen(): boolean {
  try {
    return localStorage.getItem(CONN_FILTERS_OPEN_KEY) === 'true'
  } catch {
    return false
  }
}

function writeConnFiltersOpen(open: boolean) {
  try {
    localStorage.setItem(CONN_FILTERS_OPEN_KEY, open ? 'true' : 'false')
  } catch {
    /* storage unavailable */
  }
}

const connCols = useColumnResize('connections', [
  { id: 'host', defaultWidth: 256, minWidth: 150, maxWidth: 680 },
  { id: 'process', defaultWidth: 88, minWidth: 64, maxWidth: 360 },
  { id: 'rule', defaultWidth: 136, minWidth: 84, maxWidth: 480 },
  { id: 'chain', defaultWidth: 172, minWidth: 110, maxWidth: 640 },
  { id: 'speed', defaultWidth: 96, minWidth: 74, maxWidth: 220 },
  { id: 'download', defaultWidth: 68, minWidth: 58, maxWidth: 180 },
  { id: 'upload', defaultWidth: 68, minWidth: 58, maxWidth: 180 },
  { id: 'time', defaultWidth: 56, minWidth: 48, maxWidth: 180 },
], {
  measure: () => {
    const head = tableScroll.value
    if (!head) return {}
    return Object.fromEntries(
      ['host', 'process', 'rule', 'chain', 'speed', 'download', 'upload', 'time'].map((id) => [
        id,
        head.querySelector(`[data-testid="col-resize-${id}"]`)?.parentElement?.getBoundingClientRect().width ?? 0,
      ]),
    )
  },
})

/**
 * Until the user drags a divider, fluid column widths live on `<th>` (so hiding
 * `.col-up`/`.col-down`/`.col-process` via `@container` never shifts `<col>`
 * indices in WebKit) while the host column absorbs all remaining width.
 */
const connColStyle = (id: 'host' | 'process' | 'rule' | 'chain' | 'speed' | 'download' | 'upload' | 'time') => {
  if (connCols.customized.value) return { width: `${connCols.widths[id]}px` }
  return undefined
}

const connTableStyle = computed(() => {
  if (!connCols.customized.value) return undefined
  const total =
    connCols.widths.host +
    connCols.widths.process +
    connCols.widths.rule +
    connCols.widths.chain +
    connCols.widths.speed +
    connCols.widths.download +
    connCols.widths.upload +
    connCols.widths.time +
    36
  return { '--conn-table-w': `${total}px` }
})

const tab = ref<ConnTab>('active')
const viewMode = ref<ViewMode>('details')
const routeFilter = ref<RouteFilter>('all')
const protocolFilter = ref<ConnectionProtocolFilter>('all')
const activeOnly = ref(false)
const quickProcess = ref<string | null>(null)
const quickHost = ref<string | null>(null)
const filtersOpen = ref<boolean>(props.compact ? false : readConnFiltersOpen())
watch(
  () => props.compact,
  (compact) => {
    if (compact) filtersOpen.value = false
  },
)
const query = ref('')
const sortKey = ref<SortKey>('time')
const sortDir = ref<'asc' | 'desc'>('desc')
const aggSortKey = ref<AggregateSortKey>('total')
const aggSortDir = ref<'asc' | 'desc'>('desc')

const viewModeOptions = computed<{ id: ViewMode; label: string }[]>(() => [
  { id: 'details', label: tr('明细') },
  { id: 'app', label: tr('按应用') },
  { id: 'domain', label: tr('按域名') },
])

function toggleFiltersDrawer() {
  filtersOpen.value = !filtersOpen.value
  if (!props.compact) writeConnFiltersOpen(filtersOpen.value)
}

function closeFiltersDrawer() {
  filtersOpen.value = false
  if (!props.compact) writeConnFiltersOpen(false)
}

function setTab(next: ConnTab) {
  if (tab.value === next) return
  tab.value = next
  if (next === 'closed') {
    if (sortKey.value === 'speed') {
      sortKey.value = 'time'
      sortDir.value = 'desc'
    }
    if (aggSortKey.value === 'speed') {
      aggSortKey.value = 'total'
      aggSortDir.value = 'desc'
    }
  }
}

function setSort(key: SortKey) {
  sortKey.value = key
  sortDir.value = key === 'host' ? 'asc' : 'desc'
}

function toggleColumnSort(key: SortKey) {
  if (sortKey.value === key) {
    sortDir.value = sortDir.value === 'desc' ? 'asc' : 'desc'
  } else {
    setSort(key)
  }
}

function ariaSortOf(key: SortKey): 'ascending' | 'descending' | 'none' {
  if (sortKey.value !== key) return 'none'
  return sortDir.value === 'asc' ? 'ascending' : 'descending'
}

function setAggSort(key: AggregateSortKey) {
  aggSortKey.value = key
  aggSortDir.value = 'desc'
}

function toggleAggSort(key: AggregateSortKey) {
  if (aggSortKey.value === key) {
    aggSortDir.value = aggSortDir.value === 'desc' ? 'asc' : 'desc'
  } else {
    setAggSort(key)
  }
}

function ariaAggSortOf(key: AggregateSortKey): 'ascending' | 'descending' | 'none' {
  if (aggSortKey.value !== key) return 'none'
  return aggSortDir.value === 'asc' ? 'ascending' : 'descending'
}

const paused = ref(false)
const pausedAt = ref<number | null>(null)
const frozenRows = shallowRef<ConnectionRow[]>([])
const frozenIds = shallowRef(new Set<string>())
const frozenRates = shallowRef(new Map<string, { up: number; down: number }>())
const frozenTotal = ref(0)
const frozenUp = ref<number | null>(null)
const frozenDown = ref<number | null>(null)
const selecting = ref<string | null>(null)
const selectedHost = ref('')
const selectedLast = shallowRef<(ConnectionRow & { closed_at_ms?: number }) | null>(null)
const selectedAt = ref(Date.now())
const detailFromClosed = ref(false)
const rulePolicy = ref('DIRECT')
const confirmAll = ref(false)
const confirmClearClosed = ref(false)
/** Rows chosen when the close confirmation opened: `null` means every active connection (R30). */
const confirmIds = ref<string[] | null>(null)
const confirmCount = ref(0)
const confirmGroupLabel = ref<string | null>(null)
const returnNotice = ref<string | null>(null)
let restoringContext = false
const rates = shallowRef(new Map<string, { up: number; down: number }>())
let previous = new Map<string, { upload: number; download: number; at: number }>()
const hoverHold = ref(false)
const hoverOrder = shallowRef<string[]>([])
const aggHoverHold = ref(false)
const aggHoverOrder = shallowRef<string[]>([])
const armedCloseId = ref<string | null>(null)
let armedCloseTimer: ReturnType<typeof setTimeout> | null = null

const idOf = (row: ConnectionRow) => row.id || `${row.host}|${row.source}|${row.start}`
const closedRows = computed(() => store.closedConnections.value)

const groupNames = computed(() => new Set(store.nodeCatalog.value.map((group) => group.name)))
const dialersByNode = computed(() => store.nodeIndex.value.dialers)

/**
 * Mihomo lists chains from the server back to the rule's target; people read them forwards.
 * If the exit server declares a `dialer-proxy` that was not expanded in `chains`, insert it
 * right before the exit server so chained proxies always show their transit hop.
 */
function hopsOf(row: ConnectionRow): string[] {
  const hops = row.chains.length ? [...row.chains].reverse() : [row.outbound]
  if (row.smartDecision || hops.length === 0 || dialersByNode.value.size === 0) return hops
  const exit = hops[hops.length - 1]!
  const dialer = dialersByNode.value.get(exit)
  if (!dialer) return hops
  let transit = dialer
  if (groupNames.value.has(dialer)) {
    const sub = store.nodeIndex.value.resolve(dialer)
    transit = sub[sub.length - 1] || dialer
  }
  if (transit && !hops.includes(transit)) {
    hops.splice(hops.length - 1, 0, transit)
  }
  return hops
}

watch(
  () => snap.value.connections,
  (rows) => {
    const now = Date.now()
    const next = new Map<string, { upload: number; download: number; at: number }>()
    const speed = new Map<string, { up: number; down: number }>()
    for (const row of rows) {
      const key = idOf(row)
      const before = previous.get(key)
      next.set(key, { upload: row.upload, download: row.download, at: now })
      if (before) {
        const seconds = Math.max(0.25, (now - before.at) / 1000)
        speed.set(key, {
          up: Math.max(0, (row.upload - before.upload) / seconds),
          down: Math.max(0, (row.download - before.download) / seconds),
        })
      }
    }
    previous = next
    rates.value = speed
  },
  { immediate: true },
)

const rateOf = (row: ConnectionRow) =>
  (paused.value && tab.value === 'active' ? frozenRates.value : rates.value).get(idOf(row)) ?? { up: 0, down: 0 }

function clearArmedClose() {
  if (armedCloseTimer !== null) {
    clearTimeout(armedCloseTimer)
    armedCloseTimer = null
  }
  armedCloseId.value = null
  if (!hoverHold.value) hoverOrder.value = []
}

function pause() {
  clearArmedClose()
  hoverHold.value = false
  hoverOrder.value = []
  aggHoverHold.value = false
  aggHoverOrder.value = []
  frozenRows.value = snap.value.connections
  frozenIds.value = new Set(snap.value.connections.map(idOf))
  frozenRates.value = new Map(rates.value)
  frozenTotal.value = snap.value.connection_total || snap.value.connections.length
  frozenUp.value = snap.value.upload_total
  frozenDown.value = snap.value.download_total
  pausedAt.value = Date.now()
  paused.value = true
}

function resume() {
  clearArmedClose()
  hoverHold.value = false
  hoverOrder.value = []
  aggHoverHold.value = false
  aggHoverOrder.value = []
  paused.value = false
  pausedAt.value = null
  frozenRows.value = []
  frozenIds.value = new Set()
  frozenRates.value = new Map()
}

function togglePause() {
  if (paused.value) resume()
  else pause()
}

/** The list source: closed ring buffer in 已关闭, frozen or live snapshot in 活动 (R28). */
const activeSourceRows = computed(() => (paused.value ? frozenRows.value : snap.value.connections))
const sourceRows = computed<(ConnectionRow & { closed_at_ms?: number })[]>(() =>
  tab.value === 'closed' ? closedRows.value : activeSourceRows.value,
)

/** New ids that arrived after the freeze, so the pause screen can say how far behind it is. */
const newCount = computed(() => {
  if (!paused.value || tab.value !== 'active') return 0
  return snap.value.connections.filter((row) => !frozenIds.value.has(idOf(row))).length
})

const queryTokens = computed(() => splitQueryTokens(query.value))


const rejectedPolicies = new Set(['REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE'])

function connectionRoute(row: ConnectionRow): Exclude<RouteFilter, 'all'> {
  const exit = (row.chains[0] ?? row.outbound ?? '').toUpperCase()
  if (exit === 'DIRECT' || exit === 'COMPATIBLE') return 'direct'
  return rejectedPolicies.has(exit) ? 'reject' : 'proxy'
}

/** Rule type and content of a connection in config syntax. */
const kindOf = (row: ConnectionRow) => ruleKindLabel(row.rule, row.rule_payload)
const payloadOf = (row: ConnectionRow) => rulePayloadLabel(row.rule, row.rule_payload)
const ruleText = (row: ConnectionRow) => `${kindOf(row)}${row.rule_payload ? ` (${payloadOf(row)})` : ''}`

function networkOf(row: ConnectionRow): string {
  return (row.network || 'tcp').trim().toLowerCase()
}

const routeCounts = computed(() => {
  const counts = { proxy: 0, direct: 0, reject: 0 }
  for (const row of sourceRows.value) {
    counts[connectionRoute(row)] += 1
  }
  return counts
})

const routeOptions = computed<{ id: RouteFilter; label: string }[]>(() => [
  { id: 'all', label: tr('全部') },
  { id: 'proxy', label: routeCounts.value.proxy ? tr('代理 {0}', { 0: routeCounts.value.proxy }) : tr('代理') },
  { id: 'direct', label: routeCounts.value.direct ? tr('直连 {0}', { 0: routeCounts.value.direct }) : tr('直连') },
  { id: 'reject', label: routeCounts.value.reject ? tr('拦截 {0}', { 0: routeCounts.value.reject }) : tr('拦截') },
])

const protocolCounts = computed(() => {
  let tcp = 0
  let udp = 0
  for (const row of sourceRows.value) {
    const net = networkOf(row)
    if (net === 'tcp') tcp += 1
    else if (net === 'udp') udp += 1
  }
  return { tcp, udp }
})

const activeTransferCount = computed(() => {
  if (tab.value !== 'active') return 0
  let count = 0
  for (const row of sourceRows.value) {
    const r = rateOf(row)
    if (r.down + r.up >= 1) count += 1
  }
  return count
})

function topBuckets(counts: Map<string, number>, selected: string | null, max = 4): { name: string; count: number }[] {
  const sorted = [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || compareText(a[0], b[0]))
    .slice(0, max)
    .map(([name, count]) => ({ name, count }))
  if (selected && !sorted.some((item) => item.name === selected)) {
    sorted.unshift({ name: selected, count: counts.get(selected) ?? 0 })
    if (sorted.length > max) sorted.pop()
  }
  return sorted
}

const topProcesses = computed(() => {
  const counts = new Map<string, number>()
  let unknownCount = 0
  for (const row of sourceRows.value) {
    const name = processBasename(row.process).trim()
    if (!name) {
      unknownCount += 1
      continue
    }
    counts.set(name, (counts.get(name) ?? 0) + 1)
  }
  if (quickProcess.value === UNKNOWN_PROCESS_KEY) {
    counts.set(UNKNOWN_PROCESS_KEY, unknownCount)
  }
  return topBuckets(counts, quickProcess.value)
})

const topHosts = computed(() => {
  const counts = new Map<string, number>()
  for (const row of sourceRows.value) {
    const host = (row.host || '').trim()
    if (!host) continue
    counts.set(host, (counts.get(host) ?? 0) + 1)
  }
  return topBuckets(counts, quickHost.value)
})

const hasQuickFilter = computed(
  () =>
    protocolFilter.value !== 'all' ||
    (tab.value === 'active' && activeOnly.value) ||
    quickProcess.value !== null ||
    quickHost.value !== null,
)

const quickFilterCount = computed(() => {
  let count = 0
  if (protocolFilter.value !== 'all') count += 1
  if (tab.value === 'active' && activeOnly.value) count += 1
  if (quickProcess.value !== null) count += 1
  if (quickHost.value !== null) count += 1
  return count
})

const hasAvailableQuickFilters = computed(
  () =>
    protocolCounts.value.tcp > 0 ||
    protocolCounts.value.udp > 0 ||
    tab.value === 'active' ||
    topProcesses.value.length > 0 ||
    topHosts.value.length > 0 ||
    hasQuickFilter.value,
)

const isFiltered = computed(
  () => Boolean(query.value.trim()) || routeFilter.value !== 'all' || hasQuickFilter.value,
)

const mobileSheetFilterCount = computed(
  () =>
    quickFilterCount.value +
    (routeFilter.value !== 'all' ? 1 : 0) +
    (viewMode.value !== 'details' ? 1 : 0),
)

const filterBadgeCount = computed(() =>
  props.compact ? mobileSheetFilterCount.value : quickFilterCount.value,
)

const hasFilterTrigger = computed(() => Boolean(props.compact || hasAvailableQuickFilters.value))

interface ActiveFilterChip {
  id: string
  label: string
  clear: () => void
}

const activeMobileFilterChips = computed<ActiveFilterChip[]>(() => {
  const chips: ActiveFilterChip[] = []
  if (viewMode.value !== 'details') {
    chips.push({
      id: 'view-mode',
      label: viewMode.value === 'app' ? tr('按应用') : tr('按域名'),
      clear: () => {
        viewMode.value = 'details'
      },
    })
  }
  if (routeFilter.value !== 'all') {
    const routeLabel =
      routeFilter.value === 'proxy' ? tr('代理') : routeFilter.value === 'direct' ? tr('直连') : tr('拦截')
    chips.push({
      id: 'route',
      label: routeLabel,
      clear: () => {
        routeFilter.value = 'all'
      },
    })
  }
  if (protocolFilter.value !== 'all') {
    chips.push({
      id: 'protocol',
      label: protocolFilter.value.toUpperCase(),
      clear: () => {
        protocolFilter.value = 'all'
      },
    })
  }
  if (tab.value === 'active' && activeOnly.value) {
    chips.push({
      id: 'active-only',
      label: tr('活动传输中'),
      clear: () => {
        activeOnly.value = false
      },
    })
  }
  if (quickProcess.value !== null) {
    chips.push({
      id: 'process',
      label: quickProcess.value === UNKNOWN_PROCESS_KEY ? tr('未知进程') : quickProcess.value,
      clear: () => {
        quickProcess.value = null
      },
    })
  }
  if (quickHost.value !== null) {
    chips.push({
      id: 'host',
      label: quickHost.value,
      clear: () => {
        quickHost.value = null
      },
    })
  }
  return chips
})

const sortedRows = computed(() => {
  const tokens = queryTokens.value
  const route = routeFilter.value
  const protocol = protocolFilter.value
  const onlyActive = tab.value === 'active' && activeOnly.value
  const proc = quickProcess.value
  const host = quickHost.value
  const list = sourceRows.value.filter((row) => {
    if (route !== 'all' && connectionRoute(row) !== route) return false
    if (protocol !== 'all' && networkOf(row) !== protocol) return false
    if (onlyActive) {
      const r = rateOf(row)
      if (r.down + r.up < 1) return false
    }
    if (proc) {
      const rowProc = processBasename(row.process).trim()
      if (proc === UNKNOWN_PROCESS_KEY) {
        if (rowProc) return false
      } else if (rowProc !== proc) {
        return false
      }
    }
    if (host && (row.host || '').trim() !== host) return false
    if (!tokens.length) return true
    return matchesTokens(
      `${row.host} ${row.destination} ${row.process} ${ruleKindSearchText(row.rule, row.rule_payload)} ${row.rule_payload} ${payloadOf(row)} ${hopsOf(row).join(' ')} ${row.network} ${row.conn_type}`,
      tokens,
    )
  })
  const dir = sortDir.value === 'asc' ? -1 : 1
  switch (sortKey.value) {
    case 'speed':
      if (tab.value === 'closed') {
        list.sort((a, b) => dir * ((b.closed_at_ms ?? 0) - (a.closed_at_ms ?? 0)))
      } else {
        list.sort((a, b) => dir * (rateOf(b).down + rateOf(b).up - (rateOf(a).down + rateOf(a).up)))
      }
      break
    case 'download':
      list.sort((a, b) => dir * (b.download - a.download))
      break
    case 'upload':
      list.sort((a, b) => dir * (b.upload - a.upload))
      break
    case 'host':
      list.sort((a, b) => (sortDir.value === 'asc' ? 1 : -1) * compareText(a.host, b.host))
      break
    default:
      if (tab.value === 'closed') {
        list.sort((a, b) => dir * ((b.closed_at_ms ?? 0) - (a.closed_at_ms ?? 0)))
      } else {
        list.sort((a, b) => dir * (Date.parse(b.start || '0') - Date.parse(a.start || '0')))
      }
  }
  return list
})

/** Freeze row order while hovering on desktop or while a close button is armed so rows never jump under the pointer. */
const rows = computed(() => {
  const list = sortedRows.value
  if (tab.value !== 'active' || paused.value) return list
  if (!hoverHold.value && armedCloseId.value === null) return list
  const held = hoverOrder.value
  if (!held.length) return list
  const rank = new Map<string, number>()
  for (let i = 0; i < held.length; i += 1) rank.set(held[i]!, i)
  return [...list].sort((a, b) => {
    const ra = rank.get(idOf(a))
    const rb = rank.get(idOf(b))
    if (ra !== undefined && rb !== undefined) return ra - rb
    if (ra !== undefined) return -1
    if (rb !== undefined) return 1
    return 0
  })
})

function onTablePointerEnter(event: PointerEvent) {
  if (event.pointerType === 'touch' || coarsePointer() || tab.value !== 'active' || paused.value) return
  if (!hoverHold.value) hoverOrder.value = sortedRows.value.map(idOf)
  hoverHold.value = true
}

function onTablePointerLeave() {
  hoverHold.value = false
  if (armedCloseId.value === null) hoverOrder.value = []
}

interface AggregatedConnectionRow {
  key: string
  label: string
  filterValue: string
  unknown: boolean
  hasHost: boolean
  rowIds: string[]
  count: number
  speedDown: number
  speedUp: number
  speedTotal: number
  download: number
  upload: number
  total: number
}

const sortedAggregatedRows = computed<AggregatedConnectionRow[]>(() => {
  const mode = viewMode.value
  if (mode === 'details') return []
  const buckets = new Map<string, AggregatedConnectionRow>()
  const isActive = tab.value === 'active'
  for (const row of sortedRows.value) {
    let key: string
    let label: string
    let filterValue: string
    let unknown = false
    let hasHost = false
    if (mode === 'app') {
      const proc = processBasename(row.process).trim()
      unknown = !proc
      key = proc || UNKNOWN_PROCESS_KEY
      label = proc || tr('未知进程')
      filterValue = proc || UNKNOWN_PROCESS_KEY
    } else {
      const host = (row.host || '').trim()
      const fallback = extractEndpointIp(row.destination)?.ip || row.destination.trim()
      const name = host || fallback || '—'
      hasHost = Boolean(host)
      key = host ? `host:${host}` : `dest:${name}`
      label = name
      filterValue = name
    }
    let bucket = buckets.get(key)
    if (!bucket) {
      bucket = {
        key,
        label,
        filterValue,
        unknown,
        hasHost,
        rowIds: [],
        count: 0,
        speedDown: 0,
        speedUp: 0,
        speedTotal: 0,
        download: 0,
        upload: 0,
        total: 0,
      }
      buckets.set(key, bucket)
    }
    bucket.count += 1
    if (isActive && row.id) bucket.rowIds.push(row.id)
    bucket.download += row.download
    bucket.upload += row.upload
    bucket.total += row.download + row.upload
    if (isActive) {
      const r = rateOf(row)
      bucket.speedDown += r.down
      bucket.speedUp += r.up
      bucket.speedTotal += r.down + r.up
    }
  }
  const list = [...buckets.values()]
  const dir = aggSortDir.value === 'asc' ? -1 : 1
  list.sort((a, b) => {
    let diff = 0
    switch (aggSortKey.value) {
      case 'count':
        diff = b.count - a.count
        break
      case 'speed':
        diff = isActive ? b.speedTotal - a.speedTotal : b.total - a.total
        break
      case 'download':
        diff = b.download - a.download
        break
      case 'upload':
        diff = b.upload - a.upload
        break
      default:
        diff = b.total - a.total
    }
    if (diff !== 0) return dir * diff
    if (b.total !== a.total) return b.total - a.total
    return compareText(a.label, b.label)
  })
  return list
})

const aggregatedRows = computed<AggregatedConnectionRow[]>(() => {
  const list = sortedAggregatedRows.value
  if (tab.value !== 'active' || paused.value || !aggHoverHold.value) return list
  const held = aggHoverOrder.value
  if (!held.length) return list
  const rank = new Map<string, number>()
  for (let i = 0; i < held.length; i += 1) rank.set(held[i]!, i)
  return [...list].sort((a, b) => {
    const ra = rank.get(a.key)
    const rb = rank.get(b.key)
    if (ra !== undefined && rb !== undefined) return ra - rb
    if (ra !== undefined) return -1
    if (rb !== undefined) return 1
    return 0
  })
})

function onAggPointerEnter(event: PointerEvent) {
  if (event.pointerType === 'touch' || coarsePointer() || tab.value !== 'active' || paused.value) return
  if (!aggHoverHold.value) aggHoverOrder.value = sortedAggregatedRows.value.map((item) => item.key)
  aggHoverHold.value = true
}

function onAggPointerLeave() {
  aggHoverHold.value = false
  aggHoverOrder.value = []
}

function selectAggregate(item: AggregatedConnectionRow) {
  aggHoverHold.value = false
  aggHoverOrder.value = []
  const mode = viewMode.value
  viewMode.value = 'details'
  if (mode === 'app') {
    quickProcess.value = item.filterValue
    quickHost.value = null
    if (!props.compact) filtersOpen.value = true
  } else if (mode === 'domain') {
    if (item.hasHost) {
      quickHost.value = item.filterValue
      quickProcess.value = null
      if (!props.compact) filtersOpen.value = true
    } else {
      query.value = item.filterValue
      quickHost.value = null
      quickProcess.value = null
    }
  }
}

interface SpeedPresentation {
  idle: boolean
  hasDown: boolean
  hasUp: boolean
  downText: string
  upText: string
  title: string
}

function formatBidirectionalSpeed(down: number, up: number): SpeedPresentation {
  const hasDown = down >= 1
  const hasUp = up >= 1
  if (!hasDown && !hasUp) {
    return { idle: true, hasDown: false, hasUp: false, downText: '', upText: '', title: tr('当前无活动传输') }
  }
  const downText = hasDown ? formatSpeed(down) : ''
  const upText = hasUp ? formatSpeed(up) : ''
  const title =
    hasDown && hasUp
      ? tr('下载 {0} · 上传 {1}', { 0: downText, 1: upText })
      : hasDown
        ? tr('下载 {0}', { 0: downText })
        : tr('上传 {0}', { 0: upText })
  return { idle: false, hasDown, hasUp, downText, upText, title }
}

function aggSpeedDisplay(item: AggregatedConnectionRow): SpeedPresentation {
  return formatBidirectionalSpeed(item.speedDown, item.speedUp)
}

const tableScroll = ref<HTMLElement | null>(null)
const cardScroll = ref<HTMLElement | null>(null)
const aggTableScroll = ref<HTMLElement | null>(null)
const aggCardScroll = ref<HTMLElement | null>(null)
const table = useVirtualList(computed(() => rows.value.length), tableRow, 6, tableScroll)
const cards = useDynamicVirtualList(
  computed(() => rows.value.length),
  {
    estimateHeight: CARD_ROW,
    overscan: 4,
    keyOf: (index) => {
      const row = rows.value[index]
      return row ? `${idOf(row)}:${row.closed_at_ms ?? ''}` : index
    },
  },
)
const aggTable = useVirtualList(computed(() => aggregatedRows.value.length), tableRow, 6, aggTableScroll)
const aggCards = useVirtualList(computed(() => aggregatedRows.value.length), AGG_CARD_ROW, 4)
const tableRows = computed(() => rows.value.slice(table.window.value.start, table.window.value.end))
const cardRows = computed(() => rows.value.slice(cards.window.value.start, cards.window.value.end))
const visibleAggTableRows = computed(() =>
  aggregatedRows.value.slice(aggTable.window.value.start, aggTable.window.value.end),
)
const visibleAggCardRows = computed(() =>
  aggregatedRows.value.slice(aggCards.window.value.start, aggCards.window.value.end),
)

const cardElByKey = new Map<string, HTMLElement>()
const cardIndexByEl = new WeakMap<Element, number>()
let cardObserver: ResizeObserver | null = null

if (typeof ResizeObserver !== 'undefined') {
  cardObserver = new ResizeObserver((observed) => {
    const el = cardScroll.value
    const updates: DynamicHeightUpdate[] = []
    for (const item of observed) {
      const idx = cardIndexByEl.get(item.target)
      if (idx === undefined) continue
      const h = item.borderBoxSize?.[0]?.blockSize || item.contentRect.height || (item.target as HTMLElement).offsetHeight
      if (h > 0) updates.push({ index: idx, height: h + CARD_GAP })
    }
    if (updates.length) cards.setItemHeights(updates, el, { follow: false })
  })
}

function bindCardRow(key: string, index: number, el: unknown) {
  if (el instanceof HTMLElement) {
    const prev = cardElByKey.get(key)
    if (prev && prev !== el) {
      cardObserver?.unobserve(prev)
      cardIndexByEl.delete(prev)
    }
    cardElByKey.set(key, el)
    cardIndexByEl.set(el, index)
    cardObserver?.observe(el)
    const measured = el.getBoundingClientRect().height || el.offsetHeight
    if (measured > 0) cards.setItemHeight(index, measured + CARD_GAP, cardScroll.value, { follow: false })
  } else {
    const prev = cardElByKey.get(key)
    if (prev) {
      cardObserver?.unobserve(prev)
      cardIndexByEl.delete(prev)
      cardElByKey.delete(key)
    }
  }
}

function coarsePointer(): boolean {
  return typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true
}

function saveReturnContext(targetPage: 'proxies' | 'resources' | 'rules', includeDetail = true) {
  const listEl = props.compact ? cardScroll.value : tableScroll.value
  const fallbackScroll = props.compact ? cards.scrollTop.value : table.scrollTop.value
  store.connectionReturn.value = {
    sessionId: store.connectionSessionId.value,
    targetPage,
    tab: tab.value,
    query: query.value,
    routeFilter: routeFilter.value,
    protocolFilter: protocolFilter.value,
    activeOnly: activeOnly.value,
    quickProcess: quickProcess.value,
    quickHost: quickHost.value,
    sortKey: sortKey.value,
    sortDir: sortDir.value,
    listScrollTop: listEl ? listEl.scrollTop : fallbackScroll,
    paused: paused.value,
    pausedAt: pausedAt.value,
    frozenRows: [...frozenRows.value],
    frozenIds: [...frozenIds.value],
    frozenTotal: frozenTotal.value,
    frozenUp: frozenUp.value,
    frozenDown: frozenDown.value,
    connectionKey: includeDetail ? selecting.value : null,
    detailFromClosed: includeDetail ? detailFromClosed.value : false,
    rulePolicy: rulePolicy.value,
  }
}

function applyDiagnosticTarget() {
  const target = store.diagnosticTarget.value
  if (!target || target.kind !== 'connection-search') return
  store.diagnosticTarget.value = null
  viewMode.value = 'details'
  query.value = target.query
  routeFilter.value = 'all'
  protocolFilter.value = 'all'
  activeOnly.value = false
  quickProcess.value = null
  quickHost.value = null
}

async function restoreReturnContext() {
  const saved = store.connectionReturn.value
  if (!saved) {
    applyDiagnosticTarget()
    table.measure(tableScroll.value)
    cards.measure(cardScroll.value)
    return
  }
  store.connectionReturn.value = null

  // Disconnected session: keep the current disconnected empty state and never reopen stale details (R4).
  if (!snap.value.connected) {
    return
  }

  // Reconnected new session: restore filter/sort context, explain unavailability, never match by host (R4).
  if (saved.sessionId !== store.connectionSessionId.value) {
    restoringContext = true
    tab.value = 'active'
    query.value = saved.query
    routeFilter.value = saved.routeFilter
    protocolFilter.value = saved.protocolFilter ?? 'all'
    activeOnly.value = Boolean(saved.activeOnly)
    quickProcess.value = saved.quickProcess ?? null
    quickHost.value = saved.quickHost ?? null
    sortKey.value = saved.sortKey
    sortDir.value = saved.sortDir
    await nextTick()
    restoringContext = false
    table.measure(tableScroll.value)
    cards.measure(cardScroll.value)
    if (saved.connectionKey !== null) {
      returnNotice.value = tr('连接会话已重新建立，原连接记录已不可用')
    }
    if (!coarsePointer() && document.activeElement === document.body) {
      await nextTick()
      const target =
        document.querySelector<HTMLElement>('[data-testid="dismiss-return-notice"]') ??
        document.querySelector<HTMLElement>('[data-testid="connection-search"]')
      target?.focus({ preventScroll: true })
    }
    return
  }

  restoringContext = true
  tab.value = saved.tab
  query.value = saved.query
  routeFilter.value = saved.routeFilter
  protocolFilter.value = saved.protocolFilter ?? 'all'
  activeOnly.value = Boolean(saved.activeOnly)
  quickProcess.value = saved.quickProcess ?? null
  quickHost.value = saved.quickHost ?? null
  sortKey.value = saved.sortKey
  sortDir.value = saved.sortDir
  rulePolicy.value = saved.rulePolicy
  if (saved.paused) {
    paused.value = true
    pausedAt.value = saved.pausedAt
    frozenRows.value = saved.frozenRows
    frozenIds.value = new Set(saved.frozenIds)
    frozenTotal.value = saved.frozenTotal
    frozenUp.value = saved.frozenUp
    frozenDown.value = saved.frozenDown
  }
  table.scrollTop.value = saved.listScrollTop
  cards.scrollTop.value = saved.listScrollTop

  await nextTick()
  restoringContext = false

  const scroller = props.compact ? cardScroll.value : tableScroll.value
  if (scroller) {
    scroller.scrollTop = saved.listScrollTop
  }
  table.measure(tableScroll.value)
  cards.measure(cardScroll.value)

  if (saved.connectionKey !== null) {
    const liveMatch = !saved.detailFromClosed
      ? snap.value.connections.find((row) => idOf(row) === saved.connectionKey) ?? null
      : null
    if (liveMatch) {
      openDetail(liveMatch)
      if (rulePolicies.value.includes(saved.rulePolicy)) rulePolicy.value = saved.rulePolicy
      return
    }

    const closedMatch = closedRows.value.find((row) => idOf(row) === saved.connectionKey) ?? null
    if (closedMatch) {
      detailFromClosed.value = saved.detailFromClosed
      selecting.value = saved.connectionKey
      selectedHost.value = closedMatch.host || closedMatch.destination
      selectedLast.value = closedMatch
      selectedAt.value = closedMatch.closed_at_ms
      if (rulePolicies.value.includes(saved.rulePolicy)) rulePolicy.value = saved.rulePolicy
      return
    }

    const frozenMatch = saved.paused
      ? saved.frozenRows.find((row) => idOf(row) === saved.connectionKey) ?? null
      : null
    if (frozenMatch) {
      detailFromClosed.value = false
      selecting.value = saved.connectionKey
      selectedHost.value = frozenMatch.host || frozenMatch.destination
      selectedLast.value = frozenMatch
      selectedAt.value = saved.pausedAt ?? Date.now()
      if (rulePolicies.value.includes(saved.rulePolicy)) rulePolicy.value = saved.rulePolicy
      return
    }

    returnNotice.value = tr('原连接已结束且记录已不可用，已恢复筛选列表')
  }

  if (!coarsePointer() && document.activeElement === document.body) {
    await nextTick()
    const target =
      document.querySelector<HTMLElement>('[data-testid="dismiss-return-notice"]') ??
      document.querySelector<HTMLElement>('[data-testid="connection-search"]')
    target?.focus({ preventScroll: true })
  }
}

let releaseInspectorLayer: (() => void) | null = null

function onInspectorGlobalKeydown(event: KeyboardEvent) {
  if (event.defaultPrevented || event.isComposing || overlayDepth() > 0) return
  if (props.compact || selecting.value === null) return
  if (confirmAll.value || confirmClearClosed.value || ctxMenu.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    closeDetail()
    return
  }
  if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return
  const target = event.target as HTMLElement | null
  if (target?.closest('input, textarea, select, [contenteditable="true"], [role="menu"], [role="menuitem"], [role="radiogroup"]')) {
    return
  }
  event.preventDefault()
  stepSelection(event.key === 'ArrowDown' ? 1 : -1)
}

function syncInspectorLayer() {
  const active = !props.compact && selecting.value !== null
  if (active && !releaseInspectorLayer) {
    releaseInspectorLayer = registerLayer(() => closeDetail())
    document.addEventListener('keydown', onInspectorGlobalKeydown)
    if (!coarsePointer()) {
      void nextTick(() => {
        if (props.compact || selecting.value === null) return
        const panel = document.querySelector<HTMLElement>('.conn-inspector-panel')
        if (panel && !panel.contains(document.activeElement)) {
          panel.focus({ preventScroll: true })
        }
      })
    }
  } else if (!active && releaseInspectorLayer) {
    releaseInspectorLayer()
    releaseInspectorLayer = null
    document.removeEventListener('keydown', onInspectorGlobalKeydown)
  }
}

watch([() => props.compact, selecting], syncInspectorLayer, { flush: 'post' })

onMounted(() => {
  void nextTick(() => restoreReturnContext())
  syncInspectorLayer()
})

const pendingRevokes = new Map<ReturnType<typeof setTimeout>, string>()
const REVOKE_DELAY_MS = 1000

function flushPendingRevokes() {
  for (const [timer, url] of pendingRevokes) {
    clearTimeout(timer)
    URL.revokeObjectURL(url)
  }
  pendingRevokes.clear()
}

onBeforeUnmount(() => {
  clearArmedClose()
  flushPendingRevokes()
  cardObserver?.disconnect()
  cardObserver = null
  cardElByKey.clear()
  if (releaseInspectorLayer) {
    releaseInspectorLayer()
    releaseInspectorLayer = null
  }
  document.removeEventListener('keydown', onInspectorGlobalKeydown)
})

watch(
  () => store.diagnosticTarget.value,
  () => {
    applyDiagnosticTarget()
  },
)

// Empty/error states unmount the list, so a remount must not reuse the old offset
// or window index; a filter, sort or tab change returns to the first row (R31).
watch(tableScroll, (el) => {
  if (!el) {
    hoverHold.value = false
    hoverOrder.value = []
  }
  table.measure(el)
})
watch(cardScroll, (el) => cards.measure(el))
watch(aggTableScroll, (el) => {
  if (!el) {
    aggHoverHold.value = false
    aggHoverOrder.value = []
  }
  aggTable.measure(el)
})
watch(aggCardScroll, (el) => aggCards.measure(el))
watch(
  [query, routeFilter, protocolFilter, activeOnly, quickProcess, quickHost, sortKey, sortDir, aggSortKey, aggSortDir, tab, viewMode],
  () => {
    clearArmedClose()
    hoverOrder.value = hoverHold.value && tab.value === 'active' && !paused.value ? sortedRows.value.map(idOf) : []
    aggHoverOrder.value =
      aggHoverHold.value && tab.value === 'active' && !paused.value
        ? sortedAggregatedRows.value.map((item) => item.key)
        : []
    if (restoringContext) return
    returnNotice.value = null
    table.reset(tableScroll.value)
    cards.reset(cardScroll.value)
    aggTable.reset(aggTableScroll.value)
    aggCards.reset(aggCardScroll.value)
  },
)

// Totals and the count stay frozen with the list; only the live source moves.
const displayTotal = computed(() =>
  paused.value ? frozenTotal.value : snap.value.connection_total || snap.value.connections.length,
)
const displayUp = computed(() => (paused.value ? frozenUp.value : snap.value.upload_total))
const displayDown = computed(() => (paused.value ? frozenDown.value : snap.value.download_total))
const hiddenRows = computed(() =>
  tab.value === 'active' ? Math.max(0, displayTotal.value - activeSourceRows.value.length) : 0,
)

/** Phone sort lives in a sheet next to the scope switch; the "按" prefix keeps the trigger self-explaining. */
const sortOptions = computed(() =>
  (tab.value === 'closed' ? CLOSED_SORTS : SORTS).map((item) => ({ value: item.id, label: tr('按{0}', { 0: item.label }) })),
)
const aggSortOptions = computed(() =>
  (tab.value === 'closed' ? AGG_CLOSED_SORTS : AGG_SORTS).map((item) => ({ value: item.id, label: tr('按{0}', { 0: item.label }) })),
)

const tabOptions = computed<{ id: ConnTab; label: string }[]>(() => [
  { id: 'active', label: tr('活动 {0}', { 0: displayTotal.value }) },
  { id: 'closed', label: closedRows.value.length ? tr('已关闭 {0}', { 0: closedRows.value.length }) : tr('已关闭') },
])

const showToolbar = computed(
  () =>
    snap.value.connected &&
    (snap.value.connections.length > 0 ||
      closedRows.value.length > 0 ||
      paused.value ||
      Boolean(returnNotice.value) ||
      tab.value === 'closed' ||
      Boolean(query.value) ||
      routeFilter.value !== 'all' ||
      hasQuickFilter.value),
)

const detailRow = computed(() => {
  if (selecting.value === null || detailFromClosed.value) return null
  return snap.value.connections.find((row) => idOf(row) === selecting.value) ?? null
})
const detailSource = computed(() => detailRow.value ?? selectedLast.value)
const detailGone = computed(() => selecting.value !== null && !detailRow.value)
const detailClosedClock = computed(() => {
  const closedMs = selectedLast.value?.closed_at_ms
  if (closedMs) return formatClock(closedMs)
  return detailFromClosed.value ? formatClock(selectedAt.value) : ''
})
const detailDisconnectedText = computed(() => {
  if (detailFromClosed.value) {
    return detailClosedClock.value ? tr('已关闭 · 关闭于 {0}', { 0: detailClosedClock.value }) : tr('已关闭')
  }
  return detailClosedClock.value ? tr('已关闭 · 已断开 · 关闭于 {0}', { 0: detailClosedClock.value }) : tr('已关闭 · 已断开')
})

watch(detailRow, (row) => {
  if (!row) {
    if (selecting.value !== null && !detailFromClosed.value) {
      const closed = closedRows.value.find((item) => idOf(item) === selecting.value)
      if (closed) {
        selectedLast.value = closed
        selectedAt.value = closed.closed_at_ms
      }
    }
    return
  }
  selectedLast.value = row
  selectedAt.value = Date.now()
})

const ctxMenu = ref<{
  x: number
  y: number
  items: MenuItem[]
  row?: ConnectionRow & { closed_at_ms?: number }
  agg?: AggregatedConnectionRow
  trigger?: HTMLElement | null
} | null>(null)

// A dropped session or a restarted kernel invalidates the frozen rows and the open detail (R31).
watch(
  () => [snap.value.connected, snap.value.kernel_running] as const,
  ([connected]) => {
    if (connected) return
    tab.value = 'active'
    viewMode.value = 'details'
    routeFilter.value = 'all'
    protocolFilter.value = 'all'
    activeOnly.value = false
    quickProcess.value = null
    quickHost.value = null
    returnNotice.value = null
    ctxMenu.value = null
    resume()
    frozenRows.value = []
    frozenIds.value = new Set()
    if (selecting.value !== null) {
      selectedLast.value = null
      selecting.value = null
      selectedHost.value = ''
      detailFromClosed.value = false
    }
  },
)

function entryGroupOf(row: ConnectionRow): string | null {
  const entry = hopsOf(row)[0]
  return entry && groupNames.value.has(entry) ? entry : null
}

const detailEntryGroup = computed(() => (detailSource.value ? entryGroupOf(detailSource.value) : null))

const manualGroupNames = computed(() =>
  store.nodeCatalog.value
    .filter((group) => group.kind === 'manual' && (snap.value.mode === 'global' || group.name !== 'GLOBAL'))
    .map((group) => group.name),
)

const primaryManualGroup = computed(() => manualGroupNames.value[0] ?? null)

const rulePolicies = computed(() => {
  const set = new Set<string>(['DIRECT'])
  if (detailEntryGroup.value) set.add(detailEntryGroup.value)
  if (primaryManualGroup.value) set.add(primaryManualGroup.value)
  for (const name of manualGroupNames.value) {
    if (set.size >= 6) break
    set.add(name)
  }
  set.add('REJECT')
  return [...set]
})

function ruleSetOf(row: ConnectionRow): string | null {
  if (!row.rule_payload) return null
  return /^rule-?set$/i.test(row.rule.trim()) ? row.rule_payload.trim() : null
}

const detailRuleSet = computed(() => (detailSource.value ? ruleSetOf(detailSource.value) : null))

function openConnectionRuleSet(name: string) {
  saveReturnContext('resources', true)
  closeDetail(false)
  store.openProvider('rule', name)
}

const generatedRules = computed(() =>
  detailSource.value ? connectionRules(detailSource.value, rulePolicy.value) : [],
)

function isDomainHost(raw: string): boolean {
  const cleaned = raw.trim().replace(/:\d+$/, '')
  if (!cleaned || cleaned.includes(':')) return false
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(cleaned)) return false
  return cleaned.includes('.')
}

function dnsDomainOf(row: ConnectionRow): string | null {
  const host = (row.host || '').trim().replace(/:\d+$/, '')
  return isDomainHost(host) ? host : null
}

const detailDnsDomain = computed(() => (detailSource.value ? dnsDomainOf(detailSource.value) : null))

const selectedIndex = computed(() => {
  if (selecting.value === null) return -1
  return rows.value.findIndex((row) => idOf(row) === selecting.value)
})

const inspectorCanPrev = computed(() => selectedIndex.value > 0)
const inspectorCanNext = computed(() => selectedIndex.value >= 0 && selectedIndex.value < rows.value.length - 1)
const inspectorPositionLabel = computed(() =>
  selectedIndex.value >= 0 && rows.value.length > 0 ? `${selectedIndex.value + 1} / ${rows.value.length}` : '',
)

function stepSelection(delta: -1 | 1) {
  const list = rows.value
  if (!list.length) return
  const current = selectedIndex.value
  const nextIndex =
    current < 0 ? (delta > 0 ? 0 : list.length - 1) : Math.max(0, Math.min(list.length - 1, current + delta))
  if (nextIndex === current && current >= 0) return
  const target = list[nextIndex]
  if (!target) return
  openDetail(target)
  const scroller = tableScroll.value
  if (scroller && !props.compact) {
    const rowTop = nextIndex * tableRow()
    const rowBottom = rowTop + tableRow()
    const vp = scroller.clientHeight || 600
    if (rowTop < scroller.scrollTop) {
      scroller.scrollTop = rowTop
      table.measure(scroller)
    } else if (rowBottom > scroller.scrollTop + vp) {
      scroller.scrollTop = Math.max(0, rowBottom - vp)
      table.measure(scroller)
    }
  }
}

function onInspectorKeydown(event: KeyboardEvent) {
  if (event.defaultPrevented || event.isComposing || overlayDepth() > 0) return
  if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    closeDetail()
  }
}

const detailIsFakeIp = computed(() => {
  const dest = detailSource.value?.destination ?? ''
  return Boolean(dest && isFakeIp(dest))
})

function openConnectionGroup(group: string) {
  saveReturnContext('proxies', true)
  closeDetail(false)
  store.go('proxies', group)
}

function extractPort(endpoint: string): number | null {
  const trimmed = endpoint.trim()
  if (!trimmed) return null
  const ipv6 = trimmed.match(/^\[[^\]]+\]:(\d+)$/)
  if (ipv6) {
    const port = Number(ipv6[1])
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null
  }
  const idx = trimmed.lastIndexOf(':')
  if (idx > 0 && trimmed.indexOf(':') === idx) {
    const port = Number(trimmed.slice(idx + 1))
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null
  }
  return null
}

function openConnectionRuleMatch(row: ConnectionRow, fromDetail = false) {
  const target = (row.host || '').trim() || extractEndpointIp(row.destination)?.ip || row.destination.trim()
  if (!target) return
  saveReturnContext('rules', fromDetail)
  if (fromDetail) closeDetail(false)
  store.openRuleMatch({
    target,
    dstPort: extractPort(row.destination) ?? extractPort(row.host),
    process: row.process?.trim() || null,
    fromConnections: true,
  })
}

interface DetailStat {
  label: string
  value: string
  sub?: string
}

const detailStats = computed<DetailStat[]>(() => {
  const row = detailSource.value
  if (!row) return []
  const endAt = detailRow.value
    ? (paused.value && pausedAt.value && tab.value === 'active' ? pausedAt.value : Date.now())
    : (selectedLast.value?.closed_at_ms ?? selectedAt.value)
  const liveRate = detailRow.value ? rateOf(detailRow.value) : null
  return [
    {
      get label() { return tr('下载') },
      value: formatBytes(row.download),
      sub: liveRate && liveRate.down >= 1 ? formatSpeed(liveRate.down) : undefined,
    },
    {
      get label() { return tr('上传') },
      value: formatBytes(row.upload),
      sub: liveRate && liveRate.up >= 1 ? formatSpeed(liveRate.up) : undefined,
    },
    { get label() { return tr('持续') }, value: formatDuration(row.start, endAt) || tr('0 秒') },
    { get label() { return tr('网络') }, value: `${row.network.toUpperCase() || 'TCP'}${row.conn_type ? ` · ${row.conn_type}` : ''}` },
  ]
})

interface DetailEntry {
  label: string
  value: string
  copyValue?: string
  copyToast?: string
  badge?: string
}

const detail = computed<DetailEntry[]>(() => {
  const row = detailSource.value
  if (!row) return []
  const entries: DetailEntry[] = [
    { get label() { return tr('主机') }, value: row.host, copyValue: row.host, copyToast: tr('已复制主机') },
    {
      get label() { return tr('目标地址') },
      value: row.destination,
      copyValue: row.destination,
      copyToast: tr('已复制目标地址'),
      badge: detailIsFakeIp.value ? 'Fake-IP' : undefined,
    },
    { get label() { return tr('来源') }, value: row.source, copyValue: row.source, copyToast: tr('已复制来源地址') },
    { get label() { return tr('进程') }, value: row.process || tr('此连接未提供进程信息'), copyValue: row.process || undefined, copyToast: tr('已复制进程名') },
    { get label() { return tr('规则') }, value: row.rule ? ruleText(row) : '' },
    { get label() { return tr('代理链') }, value: hopsOf(row).join(' → ') },
  ]
  if (row.smartDecision) {
    const { reason, phase, group, member } = row.smartDecision
    entries.push(
      { label: tr('Smart 选路'), value: member ? [group, member].join(' → ') : group },
      { label: tr('选择原因'), value: smartDecisionLabel(reason, 'reason') },
      { label: tr('观测阶段'), value: smartDecisionLabel(phase, 'phase') },
    )
  }
  return entries.filter((item) => Boolean(item.value))
})

function openDetail(row: ConnectionRow & { closed_at_ms?: number }) {
  const isClosed = Boolean(row.closed_at_ms) || tab.value === 'closed'
  detailFromClosed.value = isClosed
  selecting.value = idOf(row)
  selectedHost.value = row.host || row.destination
  selectedLast.value = row
  selectedAt.value = row.closed_at_ms ?? Date.now()
  if (!rulePolicies.value.includes(rulePolicy.value)) {
    rulePolicy.value = 'DIRECT'
  }
}

function closeDetail(restoreFocus = true) {
  const closedKey = selecting.value
  selecting.value = null
  selectedHost.value = ''
  selectedLast.value = null
  detailFromClosed.value = false
  if (restoreFocus && closedKey && !coarsePointer()) {
    void nextTick(() => {
      const active = document.activeElement
      if (active && active !== document.body && !active.closest('.conn-inspector-panel')) return
      const target =
        document.querySelector<HTMLElement>(`[data-connection-id="${CSS.escape(closedKey)}"]`) ??
        document.querySelector<HTMLElement>('[data-testid="connection-search"]') ??
        document.querySelector<HTMLElement>('[data-testid="pause-connections"]')
      target?.focus({ preventScroll: true })
    })
  }
}

async function copySummary() {
  const row = detailSource.value
  if (!row) return
  const at = detailRow.value
    ? (paused.value && pausedAt.value && tab.value === 'active' ? pausedAt.value : Date.now())
    : (selectedLast.value?.closed_at_ms ?? selectedAt.value)
  const text = [
    tr('主机: {0}', { 0: row.host }),
    row.destination ? tr('目标地址: {0}', { 0: row.destination }) : '',
    row.process ? tr('进程: {0}', { 0: row.process }) : '',
    tr('规则: {0}', { 0: ruleText(row) }),
    tr('代理链: {0}', { 0: hopsOf(row).join(' → ') }),
    tr('下载: {0}', { 0: formatBytes(row.download) }),
    tr('上传: {0}', { 0: formatBytes(row.upload) }),
    tr('持续: {0}', { 0: formatDuration(row.start, at) }),
  ].filter(Boolean)
  await store.copyText(text.join('\n'), tr('已复制连接摘要'))
}

async function copyRule(rule: string) {
  await store.copyText(rule, tr('已复制规则：{0}', { 0: rule }))
}

function currentRuleScope() {
  const activeId = snap.value.active_id
  return activeId && !store.customProfileActive.value
    ? ({ kind: 'profile', profile_id: activeId } as const)
    : ({ kind: 'global' } as const)
}

function normalizeVisualRuleValue(type: VisualRuleType, raw: string): string {
  const trimmed = raw.trim()
  if (type === 'DOMAIN' || type === 'DOMAIN-SUFFIX' || type === 'DOMAIN-KEYWORD' || type === 'GEOSITE') {
    return trimmed.toLowerCase().replace(/^\.+|\.+$/g, '')
  }
  if (type === 'GEOIP') return trimmed.toUpperCase()
  return trimmed
}

function isDuplicateVisualRule(candidate: VisualRule): boolean {
  const scopeKey = candidate.scope.kind === 'profile' ? `profile:${candidate.scope.profile_id}` : 'global'
  const norm = normalizeVisualRuleValue(candidate.rule_type, candidate.value)
  return store.visualRules.value.rules.some((existing) => {
    if (!existing.enabled) return false
    const existingScope = existing.scope.kind === 'profile' ? `profile:${existing.scope.profile_id}` : 'global'
    return (
      existingScope === scopeKey &&
      existing.rule_type === candidate.rule_type &&
      normalizeVisualRuleValue(existing.rule_type, existing.value) === norm
    )
  })
}

function parseGeneratedVisualRule(ruleText: string): VisualRule | null {
  const parts = ruleText.split(',').map((part) => part.trim()).filter(Boolean)
  if (parts.length < 3) return null
  const rawType = parts[0]!.toUpperCase()
  if (!(VISUAL_RULE_TYPES as readonly string[]).includes(rawType)) return null
  const ruleType = rawType as VisualRuleType
  const value = parts[1]!
  const policy = parts[2]!
  const noResolve =
    visualRuleSupportsNoResolve(ruleType) &&
    parts.slice(3).some((flag) => flag.toLowerCase() === 'no-resolve')
  return {
    id: '',
    enabled: true,
    scope: currentRuleScope(),
    rule_type: ruleType,
    value,
    policy,
    no_resolve: noResolve,
    note: tr('来自连接详情'),
    position: 'prepend',
  }
}

async function quickAddVisualRule(candidate: VisualRule | null): Promise<boolean> {
  if (!candidate) {
    store.toast(tr('无法识别该规则类型'), 'error')
    return false
  }
  if (isDuplicateVisualRule(candidate)) {
    store.toast(tr('规则已存在，未重复添加'), 'info')
    return false
  }
  const res = await store.addVisualRule(candidate, true)
  return Boolean(res)
}

async function addRuleToVisualRules(ruleText: string) {
  const parsed = parseGeneratedVisualRule(ruleText)
  await quickAddVisualRule(parsed)
}

function ruleCandidateForRow(row: ConnectionRow, policy: string): VisualRule | null {
  const first = connectionRules(row, policy)[0]
  if (!first) return null
  return parseGeneratedVisualRule(first.rule)
}

function ruleCandidateForAgg(item: AggregatedConnectionRow, policy: string): VisualRule | null {
  if (viewMode.value === 'app') {
    if (item.unknown || !item.filterValue || item.filterValue === UNKNOWN_PROCESS_KEY) return null
    return {
      id: '',
      enabled: true,
      scope: currentRuleScope(),
      rule_type: 'PROCESS-NAME',
      value: item.filterValue,
      policy,
      no_resolve: false,
      note: tr('来自连接详情'),
      position: 'prepend',
    }
  }
  if (viewMode.value === 'domain') {
    const raw = item.label.trim()
    if (!raw || raw === '—') return null
    const ipInfo = extractEndpointIp(raw)
    if (ipInfo) {
      return {
        id: '',
        enabled: true,
        scope: currentRuleScope(),
        rule_type: ipInfo.v6 ? 'IP-CIDR6' : 'IP-CIDR',
        value: `${ipInfo.ip}/${ipInfo.v6 ? 128 : 32}`,
        policy,
        no_resolve: true,
        note: tr('来自连接详情'),
        position: 'prepend',
      }
    }
    const cleanHost = raw.replace(/:\d+$/, '').trim()
    if (!isDomainHost(cleanHost)) return null
    return {
      id: '',
      enabled: true,
      scope: currentRuleScope(),
      rule_type: 'DOMAIN-SUFFIX',
      value: cleanHost,
      policy,
      no_resolve: false,
      note: tr('来自连接详情'),
      position: 'prepend',
    }
  }
  return null
}

const quickRuleTarget = ref<{ label: string; makeRule: (policy: string) => VisualRule | null } | null>(null)

function triggerQuickRuleProxy(label: string, makeRule: (policy: string) => VisualRule | null) {
  const groups = manualGroupNames.value
  if (!groups.length) return
  if (groups.length === 1) {
    void quickAddVisualRule(makeRule(groups[0]!))
    return
  }
  quickRuleTarget.value = { label, makeRule }
}

async function applyQuickRuleGroup(policy: string) {
  const target = quickRuleTarget.value
  quickRuleTarget.value = null
  if (!target) return
  await quickAddVisualRule(target.makeRule(policy))
}

function writeRuleToOverride(rule: string) {
  const id = snap.value.active_id
  if (!id) {
    store.toast(tr('请先启用一份配置'), 'info')
    return
  }
  closeDetail()
  store.overrideRequest.value = { id, append: tr('# 由连接详情添加\n+rules:\n  - {0}\n', { 0: rule }) }
  store.go('profiles')
}

async function closeOne(row: ConnectionRow) {
  clearArmedClose()
  const result = await store.closeConnection(row.id)
  if (result && paused.value) {
    const key = idOf(row)
    const stillLive = result.connections.some((item) => idOf(item) === key || (row.id && item.id === row.id))
    if (!stillLive) {
      const before = frozenRows.value.length
      frozenRows.value = frozenRows.value.filter((item) => idOf(item) !== key && (!row.id || item.id !== row.id))
      const nextIds = new Set(frozenIds.value)
      nextIds.delete(key)
      frozenIds.value = nextIds
      if (frozenRows.value.length < before && frozenTotal.value > 0) {
        frozenTotal.value = Math.max(frozenRows.value.length, frozenTotal.value - 1)
      }
      const nextRates = new Map(frozenRates.value)
      nextRates.delete(key)
      frozenRates.value = nextRates
    }
  }
}

function onInlineCloseClick(row: ConnectionRow) {
  const key = idOf(row)
  if (armedCloseId.value === key) {
    void closeOne(row)
    return
  }
  if (!hoverHold.value && tab.value === 'active' && !paused.value) {
    hoverOrder.value = rows.value.map(idOf)
  }
  armedCloseId.value = key
  if (armedCloseTimer !== null) clearTimeout(armedCloseTimer)
  armedCloseTimer = setTimeout(() => {
    armedCloseTimer = null
    armedCloseId.value = null
    if (!hoverHold.value) hoverOrder.value = []
  }, 3000)
}

/** Without a search or route filter this closes everything; otherwise only the listed rows. */
function askCloseAll() {
  if (!rows.value.length) return
  // Only rows with a kernel id can be closed one by one; the count matches what is sent.
  const ids = isFiltered.value ? rows.value.map((row) => row.id).filter(Boolean) : null
  if (ids && !ids.length) return
  confirmIds.value = ids
  confirmCount.value = ids ? ids.length : Math.max(displayTotal.value, rows.value.length)
  confirmGroupLabel.value = null
  confirmAll.value = true
}

function askCloseAggregate(item: AggregatedConnectionRow) {
  if (tab.value !== 'active' || !item.rowIds.length) return
  confirmIds.value = [...item.rowIds]
  confirmCount.value = item.rowIds.length
  confirmGroupLabel.value = item.label
  confirmAll.value = true
}

async function disconnectAll() {
  confirmAll.value = false
  confirmGroupLabel.value = null
  clearArmedClose()
  const ids = confirmIds.value
  const result = await store.closeConnections(ids)
  if (result && paused.value) {
    // A paused list keeps its frozen rows; drop the ones the kernel was asked to close.
    const closed = ids ? new Set(ids) : null
    const live = new Set(result.connections.map((row) => idOf(row)))
    const before = frozenRows.value.length
    const nextRows = frozenRows.value.filter((row) =>
      closed ? !closed.has(row.id) || live.has(idOf(row)) : live.has(idOf(row)),
    )
    const removed = before - nextRows.length
    frozenRows.value = nextRows
    frozenIds.value = new Set(nextRows.map(idOf))
    if (removed > 0) {
      frozenTotal.value = Math.max(nextRows.length, frozenTotal.value - removed)
      const nextRates = new Map<string, { up: number; down: number }>()
      for (const row of nextRows) {
        const rate = frozenRates.value.get(idOf(row))
        if (rate) nextRates.set(idOf(row), rate)
      }
      frozenRates.value = nextRates
    }
  }
}

function confirmClearClosedAction() {
  confirmClearClosed.value = false
  store.clearClosedConnections()
}

function resetFilters() {
  query.value = ''
  routeFilter.value = 'all'
  protocolFilter.value = 'all'
  activeOnly.value = false
  quickProcess.value = null
  quickHost.value = null
  if (props.compact) viewMode.value = 'details'
}

function filterBy(value: string) {
  if (!value) return
  query.value = value
  closeDetail()
}

function openHeadMenu(event: MouseEvent) {
  if (props.compact || !connCols.customized.value) return
  event.preventDefault()
  ctxMenu.value = {
    x: event.clientX,
    y: event.clientY,
    items: [{ id: 'reset-cols', get label() { return tr('恢复默认列宽') }, icon: 'refresh' }],
  }
}

function buildQuickRuleMenuItems(canAdd: boolean): MenuItem[] {
  if (!canAdd) return []
  const items: MenuItem[] = [
    {
      id: 'quick-rule-direct',
      label: `${tr('一键添加规则')} · DIRECT`,
      icon: 'route',
      divider: true,
      testId: 'quick-rule-direct',
    },
    {
      id: 'quick-rule-reject',
      label: `${tr('一键添加规则')} · REJECT`,
      icon: 'shield',
      testId: 'quick-rule-reject',
    },
  ]
  if (manualGroupNames.value.length > 0) {
    items.push({
      id: 'quick-rule-proxy',
      label:
        manualGroupNames.value.length === 1
          ? `${tr('一键添加规则')} · ${manualGroupNames.value[0]}`
          : `${tr('一键添加规则')} · ${tr('走代理组')}`,
      icon: 'globe',
      testId: 'quick-rule-proxy',
    })
  }
  return items
}

function buildRowActions(row: ConnectionRow & { closed_at_ms?: number }): MenuItem[] {
  const entry = entryGroupOf(row)
  const rset = ruleSetOf(row)
  const directRule = connectionRules(row, 'DIRECT')[0]
  const canQuickRule = Boolean(ruleCandidateForRow(row, 'DIRECT'))
  const dnsDomain = dnsDomainOf(row)
  const items: MenuItem[] = [
    { id: 'detail', get label() { return tr('查看连接详情') }, icon: 'info' },
    { id: 'copy-host', get label() { return tr('复制目标主机') }, icon: 'copy' },
  ]
  if (row.host) items.push({ id: 'filter-host', get label() { return tr('筛选此主机') }, icon: 'filter' })
  if (row.process) {
    items.push({
      id: 'filter-process',
      label: tr('筛选进程「{0}」', { 0: processBasename(row.process) }),
      icon: 'filter',
    })
  }
  if (row.host || row.destination) {
    items.push({ id: 'match-rule', get label() { return tr('前往规则页匹配核验') }, icon: 'route' })
  }
  if (dnsDomain) {
    items.push({ id: 'dns-query', label: tr('DNS 查询「{0}」', { 0: dnsDomain }), icon: 'locate' })
  }
  items.push({ id: 'traffic-stats', get label() { return tr('查看流量统计') }, icon: 'activity' })
  if (entry) items.push({ id: 'open-group', label: tr('前往「{0}」', { 0: entry }), icon: 'globe' })
  if (rset) items.push({ id: 'open-ruleset', label: tr('查看规则集「{0}」', { 0: rset }), icon: 'database' })
  items.push(...buildQuickRuleMenuItems(canQuickRule))
  if (directRule) {
    items.push({ id: 'copy-direct', label: tr('复制直连规则 ({0})', { 0: directRule.label }), icon: 'route' })
    if (snap.value.active_id) {
      items.push({ id: 'write-direct', get label() { return tr('添加直连覆写') }, icon: 'layers' })
    }
  }
  if (tab.value === 'active' && !row.closed_at_ms) {
    items.push({ id: 'close', get label() { return tr('断开此连接') }, icon: 'x', danger: true })
  }
  return items
}

function buildAggActions(item: AggregatedConnectionRow): MenuItem[] {
  const canQuickRule = Boolean(ruleCandidateForAgg(item, 'DIRECT'))
  const items: MenuItem[] = [
    { id: 'agg-detail', get label() { return tr('查看明细') }, icon: 'list' },
  ]
  if (viewMode.value === 'domain' && item.hasHost && isDomainHost(item.label)) {
    items.push({ id: 'agg-dns', label: tr('DNS 查询「{0}」', { 0: item.label }), icon: 'locate' })
  }
  items.push(...buildQuickRuleMenuItems(canQuickRule))
  items.push({ id: 'traffic-stats', get label() { return tr('查看流量统计') }, icon: 'activity', divider: canQuickRule })
  if (tab.value === 'active' && item.rowIds.length) {
    items.push({
      id: 'agg-close',
      label: tr('断开该组 {0} 条连接', { 0: item.rowIds.length }),
      icon: 'x',
      danger: true,
    })
  }
  return items
}

function openRowMenu(row: ConnectionRow & { closed_at_ms?: number }, event: MouseEvent) {
  if (props.compact) return
  event.preventDefault()
  ctxMenu.value = { x: event.clientX, y: event.clientY, items: buildRowActions(row), row }
}

function openAggMenu(item: AggregatedConnectionRow, event: MouseEvent) {
  if (props.compact) return
  event.preventDefault()
  ctxMenu.value = { x: event.clientX, y: event.clientY, items: buildAggActions(item), agg: item }
}

function openAggCardMenu(item: AggregatedConnectionRow, event: MouseEvent) {
  const trigger = event.currentTarget as HTMLElement | null
  const rect = trigger?.getBoundingClientRect()
  const x = rect && (rect.width || rect.height) ? rect.right : event.clientX
  const y = rect && (rect.width || rect.height) ? rect.bottom + 4 : event.clientY
  ctxMenu.value = { x, y, items: buildAggActions(item), agg: item, trigger }
}

function openCardMenu(row: ConnectionRow & { closed_at_ms?: number }, event: MouseEvent) {
  const trigger = event.currentTarget as HTMLElement | null
  const rect = trigger?.getBoundingClientRect()
  const x = rect && (rect.width || rect.height) ? rect.right : event.clientX
  const y = rect && (rect.width || rect.height) ? rect.bottom + 4 : event.clientY
  ctxMenu.value = { x, y, items: buildRowActions(row), row, trigger }
}

function closeContextMenu(restoreFocus = true) {
  const trigger = ctxMenu.value?.trigger ?? null
  ctxMenu.value = null
  if (restoreFocus && trigger && !coarsePointer()) {
    void nextTick(() => {
      if (document.contains(trigger)) trigger.focus({ preventScroll: true })
    })
  }
}

function onContextSelect(item: MenuItem) {
  const row = ctxMenu.value?.row
  const agg = ctxMenu.value?.agg
  ctxMenu.value = null
  if (item.id === 'reset-cols') {
    connCols.resetAll()
    return
  }
  if (item.id === 'traffic-stats') {
    store.openTrafficStats()
    return
  }
  if (agg) {
    if (item.id === 'agg-detail') selectAggregate(agg)
    else if (item.id === 'agg-dns') store.openDnsQuery(agg.label)
    else if (item.id === 'agg-close') askCloseAggregate(agg)
    else if (item.id === 'quick-rule-direct') void quickAddVisualRule(ruleCandidateForAgg(agg, 'DIRECT'))
    else if (item.id === 'quick-rule-reject') void quickAddVisualRule(ruleCandidateForAgg(agg, 'REJECT'))
    else if (item.id === 'quick-rule-proxy') {
      triggerQuickRuleProxy(agg.label, (policy) => ruleCandidateForAgg(agg, policy))
    }
    return
  }
  if (!row) return
  const directRule = connectionRules(row, 'DIRECT')[0]
  if (item.id === 'detail') openDetail(row)
  else if (item.id === 'copy-host') void store.copyText(row.host || row.destination, tr('已复制目标主机'))
  else if (item.id === 'filter-host') filterBy(row.host)
  else if (item.id === 'filter-process') filterBy(row.process)
  else if (item.id === 'match-rule') openConnectionRuleMatch(row, false)
  else if (item.id === 'dns-query') store.openDnsQuery(dnsDomainOf(row) ?? undefined)
  else if (item.id === 'open-group') {
    const entry = entryGroupOf(row)
    if (entry) {
      saveReturnContext('proxies', false)
      store.go('proxies', entry)
    }
  } else if (item.id === 'open-ruleset') {
    const rset = ruleSetOf(row)
    if (rset) {
      saveReturnContext('resources', false)
      store.openProvider('rule', rset)
    }
  } else if (item.id === 'quick-rule-direct') void quickAddVisualRule(ruleCandidateForRow(row, 'DIRECT'))
  else if (item.id === 'quick-rule-reject') void quickAddVisualRule(ruleCandidateForRow(row, 'REJECT'))
  else if (item.id === 'quick-rule-proxy') {
    triggerQuickRuleProxy(row.host || row.process || row.destination, (policy) => ruleCandidateForRow(row, policy))
  } else if (item.id === 'copy-direct' && directRule) void copyRule(directRule.rule)
  else if (item.id === 'write-direct' && directRule) writeRuleToOverride(directRule.rule)
  else if (item.id === 'close') void closeOne(row)
}

function rowDuration(row: ConnectionRow & { closed_at_ms?: number }): string {
  if (row.closed_at_ms) return formatDuration(row.start, row.closed_at_ms)
  if (paused.value && pausedAt.value && tab.value === 'active') {
    return formatDuration(row.start, pausedAt.value)
  }
  return formatDuration(row.start)
}

function closedTimeText(row: ConnectionRow & { closed_at_ms?: number }): string {
  return row.closed_at_ms ? formatClock((row as ClosedConnectionRow).closed_at_ms) : '—'
}

function speedDisplay(row: ConnectionRow): SpeedPresentation {
  const r = rateOf(row)
  return formatBidirectionalSpeed(r.down, r.up)
}

function escapeCsvCell(value: string | number | boolean): string {
  let text = String(value)
  if (/^[\t\r ]*[=+\-@\t\r]/.test(text)) {
    text = `'${text}`
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`
  }
  return text
}

function buildExportTimestamp(): string {
  const now = new Date()
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`
}

function buildConnectionsCsv(list: readonly (ConnectionRow & { closed_at_ms?: number })[]): string {
  const header = [
    'id',
    'status',
    'host',
    'destination',
    'source',
    'network',
    'type',
    'process',
    'rule',
    'rule_payload',
    'chains',
    'outbound',
    'upload',
    'download',
    'start',
    'closed_at',
  ]
  const lines = [header.join(',')]
  for (const row of list) {
    const status = row.closed_at_ms || tab.value === 'closed' ? 'closed' : 'active'
    const chains = hopsOf(row).join(' -> ')
    const closedAt = row.closed_at_ms ? new Date(row.closed_at_ms).toISOString() : ''
    lines.push(
      [
        row.id,
        status,
        row.host,
        row.destination,
        row.source,
        row.network,
        row.conn_type,
        row.process,
        row.rule,
        row.rule_payload,
        chains,
        row.outbound,
        row.upload,
        row.download,
        row.start,
        closedAt,
      ]
        .map(escapeCsvCell)
        .join(','),
    )
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`
}

function buildConnectionsJson(list: readonly (ConnectionRow & { closed_at_ms?: number })[]): string {
  const records = list.map((row) => ({
    id: row.id,
    status: row.closed_at_ms || tab.value === 'closed' ? 'closed' : 'active',
    host: row.host,
    destination: row.destination,
    source: row.source,
    network: row.network,
    type: row.conn_type,
    process: row.process,
    rule: row.rule,
    rule_payload: row.rule_payload,
    chains: hopsOf(row),
    outbound: row.outbound,
    upload: row.upload,
    download: row.download,
    start: row.start,
    closed_at: row.closed_at_ms ? new Date(row.closed_at_ms).toISOString() : null,
  }))
  return `${JSON.stringify(records, null, 2)}\n`
}

function triggerBrowserDownload(content: string, mime: string, filename: string) {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  let clicked = false
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    link.style.display = 'none'
    document.body.appendChild(link)
    link.click()
    link.remove()
    clicked = true
  } finally {
    if (clicked) {
      const timer = setTimeout(() => {
        pendingRevokes.delete(timer)
        URL.revokeObjectURL(url)
      }, REVOKE_DELAY_MS)
      pendingRevokes.set(timer, url)
    } else {
      URL.revokeObjectURL(url)
    }
  }
}

async function exportCurrentView(format: 'csv' | 'json') {
  if (!rows.value.length) return
  const filename = `billow-connections-${tab.value}-${buildExportTimestamp()}.${format}`
  const content = format === 'csv' ? buildConnectionsCsv(rows.value) : buildConnectionsJson(rows.value)
  const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8'
  try {
    const savedPath = await store.exportConnections(filename, content)
    if (savedPath) {
      store.toast(tr('已导出到 {0}', { 0: savedPath }), 'success')
      return
    }
    triggerBrowserDownload(content, mime, filename)
    store.toast(tr('连接列表已导出'), 'success')
  } catch (error) {
    store.toast(
      tr('导出失败：{0}', { 0: error instanceof Error ? error.message : String(error) }),
      'error',
    )
  }
}

const moreItems = computed<MenuItem[]>(() => {
  const items: MenuItem[] = []
  const noRowsReason = isFiltered.value
    ? tr('没有匹配的连接')
    : tab.value === 'closed'
      ? tr('暂无已关闭连接')
      : tr('没有当前连接')
  items.push(
    {
      id: 'export-csv',
      label: tr('导出 CSV'),
      icon: 'download',
      disabled: !rows.value.length,
      reason: noRowsReason,
      testId: 'export-connections-csv',
    },
    {
      id: 'export-json',
      label: tr('导出 JSON'),
      icon: 'download',
      disabled: !rows.value.length,
      reason: noRowsReason,
      testId: 'export-connections-json',
    },
  )
  if (!props.compact && connCols.customized.value) {
    items.push({
      id: 'reset-cols',
      label: tr('恢复列宽'),
      icon: 'refresh',
      divider: true,
      testId: 'reset-conn-cols',
    })
  }
  if (tab.value === 'closed') {
    items.push({
      id: 'clear-closed',
      label: tr('清空记录'),
      icon: 'trash',
      danger: true,
      divider: true,
      disabled: !closedRows.value.length,
      reason: tr('暂无已关闭连接'),
      testId: 'clear-closed-connections',
    })
  } else {
    items.push({
      id: 'disconnect-all',
      label: isFiltered.value ? tr('关闭筛选结果') : tr('全部关闭'),
      icon: 'x',
      danger: true,
      divider: true,
      disabled: !rows.value.length,
      reason: isFiltered.value ? tr('没有匹配的连接') : tr('没有当前连接'),
      testId: 'disconnect-all',
    })
    if (closedRows.value.length > 0) {
      items.push({
        id: 'clear-closed',
        label: tr('清空记录'),
        icon: 'trash',
        badge: closedRows.value.length,
        danger: true,
        testId: 'clear-closed-connections',
      })
    }
  }
  return items
})

function onMore(item: MenuItem) {
  mobileMoreOpen.value = false
  if (item.id === 'export-csv') void exportCurrentView('csv')
  else if (item.id === 'export-json') void exportCurrentView('json')
  else if (item.id === 'reset-cols') connCols.resetAll()
  else if (item.id === 'clear-closed') confirmClearClosed.value = true
  else if (item.id === 'disconnect-all') askCloseAll()
}

</script>

<template>
  <div class="page connections">
    <Teleport v-if="useMobileBackActions" to="#mobile-back-actions">
      <button
        v-if="snap.connected && tab === 'active'"
        type="button"
        class="btn ghost sm mobile-back-pause"
        :class="{ active: paused }"
        :aria-pressed="paused"
        data-testid="pause-connections"
        @click="togglePause"
      >
        <Icon :name="paused ? 'play' : 'pause'" :size="14" />{{ paused ? tr('继续') : tr('暂停') }}
      </button>
      <div v-if="snap.connected && moreItems.length" ref="mobileMoreAnchor" class="menu-anchor">
        <button
          type="button"
          class="icon-btn menu-trigger"
          aria-haspopup="menu"
          :aria-expanded="mobileMoreOpen"
          :aria-label="tr('更多操作')"
          :title="tr('更多操作')"
          data-testid="page-toolbar-more"
          @click="mobileMoreOpen = !mobileMoreOpen"
        >
          <Icon name="more" :size="16" />
        </button>
        <Menu
          :open="mobileMoreOpen"
          :items="moreItems"
          :label="tr('更多操作')"
          :anchor="mobileMoreAnchor"
          @select="onMore"
          @close="mobileMoreOpen = false"
        />
      </div>
    </Teleport>

    <LargeTitleHeader :title="tr('连接')">
      <!-- Each fact wraps as a unit with its trailing separator, so no line starts with a stray dot. -->
      <template #subtitle>
        <span class="mono meta-line" data-testid="connection-summary">
          <span v-if="!snap.connected">{{ tr('未连接') }}</span>
          <template v-else-if="tab === 'closed'">
            <span v-if="isFiltered">{{ tr('当前筛选 {0} / 共 {1} 条已关闭连接', { 0: rows.length, 1: closedRows.length }) }}</span>
            <span v-else>{{ tr('已记录') }} {{ closedRows.length }} {{ tr('条已关闭连接') }}</span>
          </template>
          <template v-else>
            <span v-if="isFiltered">{{ tr('当前筛选 {0} / 共 {1} 条活动连接', { 0: rows.length, 1: displayTotal }) }}</span>
            <span v-else>{{ displayTotal }} {{ tr('个活动连接') }}</span>
            <span v-if="hiddenRows">{{ tr('显示前') }} {{ activeSourceRows.length }} {{ tr('条') }}</span>
            <span v-if="paused">{{ tr('暂停于') }} {{ formatClock(pausedAt ?? 0) }}</span>
            <span v-if="paused && newCount" data-testid="new-connections">{{ newCount }} {{ tr('条新连接') }}</span>
            <span :title="tr('本次累计下载')"><Icon name="down" :size="11" />{{ formatBytes(displayDown) }}</span>
            <span :title="tr('本次累计上传')"><Icon name="up" :size="11" />{{ formatBytes(displayUp) }}</span>
          </template>
        </span>
      </template>
      <!-- Nothing to pause while disconnected; phones mount pause & overflow inline in the back bar. -->
      <template v-if="!useMobileBackActions && snap.connected && tab === 'active'" #actions>
        <button
          type="button"
          class="btn ghost sm"
          :class="{ active: paused }"
          :aria-pressed="paused"
          data-testid="pause-connections"
          @click="togglePause"
        >
          <Icon :name="paused ? 'play' : 'pause'" :size="14" />{{ paused ? tr('继续') : tr('暂停') }}
        </button>
      </template>
    </LargeTitleHeader>

    <details v-if="snap.smart_events.length" class="card smart-events-card small" data-testid="smart-route-events">
      <summary class="smart-events-summary">
        <Icon name="sparkles" :size="14" class="smart-events-icon" />
        <span class="smart-events-title">{{ tr('近期 Smart 诊断') }}</span>
        <span class="tag sm mono">{{ snap.smart_events.length }}</span>
        <Icon name="chevron-right" :size="14" class="smart-events-chevron muted" />
      </summary>
      <ul class="smart-events-list">
        <li v-for="(event, index) in snap.smart_events" :key="index" class="smart-event-item">
          <time class="smart-event-time mono">{{ formatClock(event.time_ms) }}</time>
          <span class="smart-event-text grow">{{ [event.group, event.member, smartDecisionLabel(event.reason, 'reason'), smartDecisionLabel(event.phase, 'phase')].filter(Boolean).join(' · ') }}</span>
          <span v-if="event.count > 1" class="tag sm mono smart-event-count">× {{ event.count }}</span>
        </li>
      </ul>
    </details>

    <PageToolbar
      v-if="snap.connected"
      v-model="query"
      class="conn-toolbar"
      :class="{ 'is-compact': compact }"
      data-testid="connection-toolbar"
      :placeholder="tr('按主机、进程、规则或节点筛选')"
      :count="isFiltered ? `${rows.length}/${tab === 'active' ? displayTotal : closedRows.length}` : undefined"
      :menu-items="useMobileBackActions ? [] : moreItems"
      :menu-label="tr('更多操作')"
      search-test-id="connection-search"
      @select="onMore"
    >
      <template v-if="showToolbar" #filters>
        <Segmented
          :model-value="tab"
          :options="tabOptions"
          size="sm"
          :block="compact"
          :label="tr('连接范围')"
          class="conn-tab-seg"
          data-testid="connection-tab"
          @update:model-value="setTab"
        />
        <Segmented
          v-if="!compact"
          v-model="viewMode"
          :options="viewModeOptions"
          size="sm"
          :label="tr('查看方式')"
          data-testid="connection-view-mode"
        />
        <Segmented
          v-if="!compact"
          v-model="routeFilter"
          class="conn-route-filter"
          :options="routeOptions"
          size="sm"
          :label="tr('出站分流筛选')"
          data-testid="connection-route-filter"
        />
        <!-- The desktop table sorts from its column headers; phone cards pair sort with the single scope bar. -->
        <SelectField
          v-if="compact && viewMode === 'details'"
          :model-value="sortKey"
          :options="sortOptions"
          sheet
          size="sm"
          :label="tr('排序方式')"
          class="conn-sort"
          data-testid="connection-sort"
          @update:model-value="(key) => setSort(key as SortKey)"
        />
        <SelectField
          v-else-if="compact"
          :model-value="aggSortKey"
          :options="aggSortOptions"
          sheet
          size="sm"
          :label="tr('排序方式')"
          class="conn-sort"
          data-testid="connection-agg-sort"
          @update:model-value="(key) => setAggSort(key as AggregateSortKey)"
        />
      </template>
      <template v-if="showToolbar && (hasFilterTrigger || (!compact && isFiltered))" #actions>
        <button
          v-if="hasFilterTrigger"
          type="button"
          class="btn ghost sm tool-btn filter-drawer-toggle conn-filter-toggle"
          :class="{ active: filtersOpen || filterBadgeCount > 0 }"
          :aria-expanded="filtersOpen"
          :aria-pressed="filtersOpen"
          aria-controls="conn-filter-drawer"
          :aria-label="filtersOpen ? tr('收起快捷筛选') : tr('展开快捷筛选')"
          :title="filtersOpen ? tr('收起快捷筛选') : tr('展开快捷筛选')"
          data-testid="toggle-conn-filters"
          @click="toggleFiltersDrawer"
        >
          <Icon name="filter" :size="14" />
          <span class="filter-toggle-label">{{ tr('筛选') }}</span>
          <span v-if="filterBadgeCount" class="proxy-quick-count mono" data-testid="conn-quick-filter-badge">{{ filterBadgeCount }}</span>
        </button>
        <button
          v-if="!compact && isFiltered"
          type="button"
          class="btn ghost sm"
          data-testid="reset-connection-toolbar"
          @click="resetFilters"
        > {{ tr('重置') }} </button>
      </template>
    </PageToolbar>

    <div
      v-if="compact && showToolbar && activeMobileFilterChips.length"
      class="conn-active-chips"
      role="region"
      :aria-label="tr('筛选')"
      data-testid="conn-active-chips"
    >
      <button
        v-for="chip in activeMobileFilterChips"
        :key="chip.id"
        type="button"
        class="chip-btn conn-active-chip active"
        :data-testid="`conn-active-chip-${chip.id}`"
        @click="chip.clear()"
      >
        <span class="conn-quick-label">{{ chip.label }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        type="button"
        class="btn ghost sm conn-active-reset"
        data-testid="reset-connection-toolbar"
        @click="resetFilters"
      >
        {{ tr('重置') }}
      </button>
    </div>

    <div
      v-if="!compact && showToolbar && filtersOpen && hasAvailableQuickFilters"
      id="conn-filter-drawer"
      class="conn-filter-drawer"
      role="region"
      :aria-label="tr('快捷筛选')"
      data-testid="conn-filter-drawer"
    >
      <div class="conn-quick-row">
        <div
          v-if="protocolCounts.tcp > 0 || protocolFilter === 'tcp' || protocolCounts.udp > 0 || protocolFilter === 'udp' || tab === 'active'"
          class="conn-quick-group"
          role="group"
          :aria-label="tr('协议与状态')"
        >
          <span class="drawer-row-label" aria-hidden="true">{{ tr('类型') }}</span>
          <button
            v-if="protocolCounts.tcp > 0 || protocolFilter === 'tcp'"
            type="button"
            class="chip-btn conn-quick-chip"
            :class="{ active: protocolFilter === 'tcp' }"
            :aria-pressed="protocolFilter === 'tcp'"
            data-testid="conn-filter-tcp"
            @click="protocolFilter = protocolFilter === 'tcp' ? 'all' : 'tcp'"
          >
            <span>TCP</span>
            <span class="proxy-quick-count mono">{{ protocolCounts.tcp }}</span>
          </button>
          <button
            v-if="protocolCounts.udp > 0 || protocolFilter === 'udp'"
            type="button"
            class="chip-btn conn-quick-chip"
            :class="{ active: protocolFilter === 'udp' }"
            :aria-pressed="protocolFilter === 'udp'"
            data-testid="conn-filter-udp"
            @click="protocolFilter = protocolFilter === 'udp' ? 'all' : 'udp'"
          >
            <span>UDP</span>
            <span class="proxy-quick-count mono">{{ protocolCounts.udp }}</span>
          </button>
          <button
            v-if="tab === 'active'"
            type="button"
            class="chip-btn conn-quick-chip"
            :class="{ active: activeOnly }"
            :aria-pressed="activeOnly"
            data-testid="conn-filter-active"
            @click="activeOnly = !activeOnly"
          >
            <span>{{ tr('活动传输中') }}</span>
            <span v-if="activeTransferCount" class="proxy-quick-count mono">{{ activeTransferCount }}</span>
          </button>
        </div>

        <div
          v-if="topProcesses.length"
          class="conn-quick-group"
          role="group"
          :aria-label="tr('高频进程')"
        >
          <span class="drawer-row-label">{{ tr('进程') }}</span>
          <button
            v-for="item in topProcesses"
            :key="item.name"
            type="button"
            class="chip-btn conn-quick-chip"
            :class="{ active: quickProcess === item.name }"
            :aria-pressed="quickProcess === item.name"
            :data-testid="`conn-filter-process-${item.name}`"
            :title="`${item.name === UNKNOWN_PROCESS_KEY ? tr('未知进程') : item.name} · ${item.count}`"
            @click="quickProcess = quickProcess === item.name ? null : item.name"
          >
            <span class="conn-quick-label">{{ item.name === UNKNOWN_PROCESS_KEY ? tr('未知进程') : item.name }}</span>
            <span class="proxy-quick-count mono">{{ item.count }}</span>
          </button>
        </div>

        <div
          v-if="topHosts.length"
          class="conn-quick-group"
          role="group"
          :aria-label="tr('高频主机')"
        >
          <span class="drawer-row-label">{{ tr('主机') }}</span>
          <button
            v-for="item in topHosts"
            :key="item.name"
            type="button"
            class="chip-btn conn-quick-chip"
            :class="{ active: quickHost === item.name }"
            :aria-pressed="quickHost === item.name"
            :data-testid="`conn-filter-host-${item.name}`"
            :title="`${item.name} · ${item.count}`"
            @click="quickHost = quickHost === item.name ? null : item.name"
          >
            <span class="conn-quick-label">{{ item.name }}</span>
            <span class="proxy-quick-count mono">{{ item.count }}</span>
          </button>
        </div>

        <button
          v-if="hasQuickFilter"
          type="button"
          class="btn ghost sm conn-quick-reset"
          data-testid="reset-conn-quick-filters"
          @click="resetFilters"
        >
          <Icon name="x" :size="13" />
          {{ tr('重置筛选') }}
        </button>
      </div>
    </div>

    <div
      v-if="snap.connected && paused && tab === 'active'"
      class="banner paused-bar small"
      role="status"
      aria-live="polite"
      data-testid="connections-paused-bar"
    >
      <Icon name="pause" :size="14" />
      <span class="grow"> {{ tr('列表已暂停于') }} {{ formatClock(pausedAt ?? 0) }}<template v-if="newCount"> {{ tr('· 已缓存') }} {{ newCount }} {{ tr('条新连接') }}</template>
      </span>
      <button type="button" class="btn ghost sm" data-testid="resume-connections-bar" @click="resume()">
        <Icon name="play" :size="13" />{{ tr('继续刷新') }} </button>
    </div>

    <div
      v-if="snap.connected && returnNotice"
      class="banner info small"
      role="status"
      aria-live="polite"
      data-testid="connection-return-notice"
    >
      <Icon name="info" :size="14" />
      <span class="grow">{{ returnNotice }}</span>
      <button
        type="button"
        class="icon-btn sm"
        :aria-label="tr('关闭提示')"
        data-testid="dismiss-return-notice"
        @click="returnNotice = null"
      >
        <Icon name="x" :size="14" />
      </button>
    </div>

    <EmptyState v-if="!snap.connected" compact variant="unavailable" icon="activity" :title="tr('未连接')" :description="tr('连接后这里会实时显示经过 Billow 的连接。')">
      <template #action>
        <button
          type="button"
          class="btn primary sm"
          :disabled="store.connecting.value"
          :aria-busy="store.connecting.value || undefined"
          data-testid="empty-connect"
          @click="store.connect()"
        >
          <span v-if="store.connecting.value" class="spinner xs" aria-hidden="true" />
          <Icon v-else :name="store.hasProfiles.value ? 'power' : 'plus'" :size="14" />
          {{ store.hasProfiles.value ? (store.connecting.value ? tr('连接中') : tr('立即连接')) : tr('添加配置') }}
        </button>
      </template>
    </EmptyState>
    <EmptyState v-else-if="tab === 'active' && snap.connections_error" variant="error" :title="tr('读取失败')" :description="snap.connections_error">
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="retry-connections" @click="store.refresh()">{{ tr('重试') }}</button>
      </template>
    </EmptyState>
    <EmptyState v-else-if="!rows.length && isFiltered" variant="no-match" :title="tr('没有匹配的连接')" :description="tr('换一个关键词或切换出站范围，或清空当前筛选。')">
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="clear-connection-filter" @click="resetFilters">{{ tr('清空筛选') }}</button>
      </template>
    </EmptyState>
    <EmptyState
      v-else-if="!rows.length && tab === 'closed'"
      variant="no-data"
      icon="clock"
      :title="tr('暂无已关闭连接')"
      :description="tr('本次连接期间结束的请求会自动保留在这里，便于排查规则与节点链路。')"
    />
    <EmptyState v-else-if="!rows.length" variant="no-data" icon="activity" :title="tr('没有当前连接')" :description="tr('应用发起连接后会出现在这里。')">
      <template #action>
        <button type="button" class="btn ghost sm" @click="store.refresh()">{{ tr('刷新') }}</button>
      </template>
    </EmptyState>

    <template v-else>
      <div
        v-if="viewMode !== 'details' && hiddenRows > 0"
        class="banner info small conn-agg-slice-notice"
        role="status"
        data-testid="aggregate-slice-notice"
      >
        <Icon name="info" :size="14" />
        <span class="grow">{{ tr('当前聚合基于内核返回的前 {0} 条活动连接（共 {1} 条），未返回部分不计入统计。', { 0: activeSourceRows.length, 1: displayTotal }) }}</span>
      </div>

      <div
        v-if="viewMode !== 'details' && !compact"
        ref="aggTableScroll"
        class="card table-card conn-table conn-agg-table"
        :class="{ paused: paused && tab === 'active' }"
        data-testid="connection-aggregate-table"
        @scroll="aggTable.onScroll"
      >
      <table class="table virtual conn-agg-table-inner">
        <thead>
          <tr>
            <th class="col-agg-name">{{ viewMode === 'app' ? tr('进程') : tr('域名') }}</th>
            <th class="num col-agg-count" :aria-sort="ariaAggSortOf('count')">
              <button type="button" class="th-sort num" :class="{ active: aggSortKey === 'count' }" data-testid="agg-sort-count" @click="toggleAggSort('count')">
                {{ tr('连接数') }}
                <Icon v-if="aggSortKey === 'count'" :name="aggSortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
            </th>
            <th v-if="tab === 'active'" class="num col-agg-speed" :aria-sort="ariaAggSortOf('speed')">
              <button type="button" class="th-sort num" :class="{ active: aggSortKey === 'speed' }" data-testid="agg-sort-speed" @click="toggleAggSort('speed')">
                {{ tr('实时速率') }}
                <Icon v-if="aggSortKey === 'speed'" :name="aggSortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
            </th>
            <th class="num col-agg-bytes" :aria-sort="ariaAggSortOf('download')">
              <button type="button" class="th-sort num" :class="{ active: aggSortKey === 'download' }" data-testid="agg-sort-download" @click="toggleAggSort('download')">
                {{ tr('下载') }}
                <Icon v-if="aggSortKey === 'download'" :name="aggSortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
            </th>
            <th class="num col-agg-bytes" :aria-sort="ariaAggSortOf('upload')">
              <button type="button" class="th-sort num" :class="{ active: aggSortKey === 'upload' }" data-testid="agg-sort-upload" @click="toggleAggSort('upload')">
                {{ tr('上传') }}
                <Icon v-if="aggSortKey === 'upload'" :name="aggSortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
            </th>
            <th class="num col-agg-bytes" :aria-sort="ariaAggSortOf('total')">
              <button type="button" class="th-sort num" :class="{ active: aggSortKey === 'total' }" data-testid="agg-sort-total" @click="toggleAggSort('total')">
                {{ tr('总流量') }}
                <Icon v-if="aggSortKey === 'total'" :name="aggSortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
            </th>
            <th v-if="tab === 'active'" class="col-action" />
          </tr>
        </thead>
        <tbody @pointerenter="onAggPointerEnter" @pointerleave="onAggPointerLeave">
          <tr v-if="aggTable.offset.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggTable.offset.value}px` }">
            <td :colspan="tab === 'active' ? 7 : 5" />
          </tr>
          <tr
            v-for="(item, index) in visibleAggTableRows"
            :key="item.key"
            class="conn-agg-row"
            :data-row-index="aggTable.window.value.start + index"
            tabindex="0"
            :title="tr('点击切回明细并按此筛选')"
            :data-aggregate-key="item.key"
            data-testid="connection-aggregate-row"
            @click="selectAggregate(item)"
            @contextmenu="openAggMenu(item, $event)"
            @keydown.self.enter.prevent="selectAggregate(item)"
            @keydown.self.space.prevent="selectAggregate(item)"
          >
            <td>
              <div class="cell-host">
                <span class="ellipsis" :class="{ muted: item.unknown }" :title="item.label">{{ item.label }}</span>
              </div>
            </td>
            <td class="num mono">{{ item.count }}</td>
            <td
              v-if="tab === 'active'"
              class="num mono"
              :title="aggSpeedDisplay(item).title"
            >
              <span v-if="aggSpeedDisplay(item).idle" class="muted">—</span>
              <span v-else-if="aggSpeedDisplay(item).hasDown && aggSpeedDisplay(item).hasUp" class="conn-speed-dual" data-testid="conn-speed-dual">
                <span class="conn-rate-down">↓{{ aggSpeedDisplay(item).downText }}</span>
                <span class="conn-rate-up">↑{{ aggSpeedDisplay(item).upText }}</span>
              </span>
              <span v-else-if="aggSpeedDisplay(item).hasDown" class="conn-rate-down">↓{{ aggSpeedDisplay(item).downText }}</span>
              <span v-else class="conn-rate-up">↑{{ aggSpeedDisplay(item).upText }}</span>
            </td>
            <td class="num mono">{{ formatBytes(item.download) }}</td>
            <td class="num mono muted">{{ formatBytes(item.upload) }}</td>
            <td class="num mono strong">{{ formatBytes(item.total) }}</td>
            <td v-if="tab === 'active'" class="num">
              <button
                type="button"
                class="icon-btn sm conn-close"
                :disabled="!item.rowIds.length"
                :aria-label="tr('断开「{0}」的 {1} 条连接', { 0: item.label, 1: item.rowIds.length })"
                :title="tr('断开该组连接')"
                data-testid="agg-disconnect-group"
                @click.stop="askCloseAggregate(item)"
              >
                <Icon name="x" :size="14" />
              </button>
            </td>
          </tr>
          <tr v-if="aggTable.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggTable.tail.value}px` }">
            <td :colspan="tab === 'active' ? 7 : 5" />
          </tr>
        </tbody>
      </table>
    </div>

    <div
      v-else-if="viewMode !== 'details'"
      ref="aggCardScroll"
      class="conn-list-scroll"
      data-testid="connection-aggregate-list"
      @scroll="aggCards.onScroll"
    >
      <ul class="conn-list">
        <li v-if="aggCards.offset.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggCards.offset.value}px` }" />
        <li
          v-for="(item, index) in visibleAggCardRows"
          :key="item.key"
          class="card conn conn-agg-card"
          :data-row-index="aggCards.window.value.start + index"
          tabindex="0"
          :title="tr('点击切回明细并按此筛选')"
          :data-aggregate-key="item.key"
          data-testid="connection-aggregate-row"
          @click="selectAggregate(item)"
          @keydown.self.enter.prevent="selectAggregate(item)"
          @keydown.self.space.prevent="selectAggregate(item)"
        >
          <div class="conn-top">
            <strong class="ellipsis grow" :class="{ muted: item.unknown }">{{ item.label }}</strong>
            <span class="tag sm mono">{{ tr('{0} 条连接', { 0: item.count }) }}</span>
            <button
              v-if="tab === 'active'"
              type="button"
              class="icon-btn sm conn-close"
              :disabled="!item.rowIds.length"
              :aria-label="tr('断开「{0}」的 {1} 条连接', { 0: item.label, 1: item.rowIds.length })"
              :title="tr('断开该组连接')"
              data-testid="agg-disconnect-group"
              @click.stop="askCloseAggregate(item)"
            >
              <Icon name="x" :size="14" />
            </button>
            <button
              type="button"
              class="icon-btn sm conn-card-menu"
              :aria-label="tr('更多操作')"
              :title="tr('快捷操作')"
              data-testid="agg-card-actions"
              @click.stop="openAggCardMenu(item, $event)"
            >
              <Icon name="more" :size="15" />
            </button>
          </div>
          <div class="conn-meta conn-card-foot small muted">
            <span class="mono">↓{{ formatBytes(item.download) }}</span>
            <span class="mono">↑{{ formatBytes(item.upload) }}</span>
            <span
              v-if="tab === 'active' && !aggSpeedDisplay(item).idle"
              class="mono conn-speed-inline"
              :title="aggSpeedDisplay(item).title"
            >
              <span v-if="aggSpeedDisplay(item).hasDown && aggSpeedDisplay(item).hasUp" class="conn-speed-dual-inline" data-testid="conn-speed-dual">
                <span class="conn-rate-down">↓{{ aggSpeedDisplay(item).downText }}</span>
                <span class="conn-rate-up">↑{{ aggSpeedDisplay(item).upText }}</span>
              </span>
              <span v-else-if="aggSpeedDisplay(item).hasDown" class="conn-rate-down">↓{{ aggSpeedDisplay(item).downText }}</span>
              <span v-else class="conn-rate-up">↑{{ aggSpeedDisplay(item).upText }}</span>
            </span>
            <span class="grow" />
            <strong class="mono conn-agg-total">{{ tr('总流量') }} {{ formatBytes(item.total) }}</strong>
          </div>
        </li>
        <li v-if="aggCards.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggCards.tail.value}px` }" />
      </ul>
    </div>

    <div
      v-else-if="!compact"
      ref="tableScroll"
      class="card table-card conn-table"
      :class="{ paused: paused && tab === 'active', 'hover-held': hoverHold && !paused && tab === 'active' }"
      data-testid="connection-scroll"
      @scroll="table.onScroll"
    >
      <table class="table virtual resizable-table" :class="{ 'custom-cols': connCols.customized.value }" :style="connTableStyle">
        <colgroup>
          <col class="col-host" :style="connColStyle('host')" />
          <col class="col-process" :style="connColStyle('process')" />
          <col class="col-rule" :style="connColStyle('rule')" />
          <col class="col-chain" :style="connColStyle('chain')" />
          <col class="col-speed" :style="connColStyle('speed')" />
          <col class="col-down" :style="connColStyle('download')" />
          <col class="col-up" :style="connColStyle('upload')" />
          <col class="col-time" :style="connColStyle('time')" />
          <col class="col-action" :style="connCols.customized.value ? { width: '36px' } : undefined" />
        </colgroup>
        <thead @contextmenu="openHeadMenu">
          <tr>
            <th class="col-host" :aria-sort="ariaSortOf('host')">
              <button type="button" class="th-sort" :class="{ active: sortKey === 'host' }" @click="toggleColumnSort('host')"> {{ tr('主机') }} <Icon v-if="sortKey === 'host'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
              <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'host' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-host"
                @pointerdown="connCols.startResize('host', $event)"
                @dblclick="connCols.resetColumn('host', $event)"
                @click.stop
              />
            </th>
            <th class="col-process"> {{ tr('进程') }} <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'process' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-process"
                @pointerdown="connCols.startResize('process', $event)"
                @dblclick="connCols.resetColumn('process', $event)"
                @click.stop
              />
            </th>
            <th class="col-rule"> {{ tr('规则') }} <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'rule' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-rule"
                @pointerdown="connCols.startResize('rule', $event)"
                @dblclick="connCols.resetColumn('rule', $event)"
                @click.stop
              />
            </th>
            <th class="col-chain"> {{ tr('代理链') }} <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'chain' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-chain"
                @pointerdown="connCols.startResize('chain', $event)"
                @dblclick="connCols.resetColumn('chain', $event)"
                @click.stop
              />
            </th>
            <th class="num col-speed" :aria-sort="ariaSortOf(tab === 'closed' ? 'time' : 'speed')">
              <button
                type="button"
                class="th-sort num"
                :class="{ active: sortKey === (tab === 'closed' ? 'time' : 'speed') }"
                @click="toggleColumnSort(tab === 'closed' ? 'time' : 'speed')"
              >
                {{ tab === 'closed' ? tr('关闭于') : tr('速度') }}
                <Icon v-if="sortKey === (tab === 'closed' ? 'time' : 'speed')" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
              <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'speed' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-speed"
                @pointerdown="connCols.startResize('speed', $event)"
                @dblclick="connCols.resetColumn('speed', $event)"
                @click.stop
              />
            </th>
            <th class="num col-down" :aria-sort="ariaSortOf('download')">
              <button type="button" class="th-sort num" :class="{ active: sortKey === 'download' }" @click="toggleColumnSort('download')"> {{ tr('下载') }} <Icon v-if="sortKey === 'download'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
              <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'download' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-download"
                @pointerdown="connCols.startResize('download', $event)"
                @dblclick="connCols.resetColumn('download', $event)"
                @click.stop
              />
            </th>
            <th class="num col-up" :aria-sort="ariaSortOf('upload')">
              <button type="button" class="th-sort num" :class="{ active: sortKey === 'upload' }" @click="toggleColumnSort('upload')"> {{ tr('上传') }} <Icon v-if="sortKey === 'upload'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
              <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'upload' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-upload"
                @pointerdown="connCols.startResize('upload', $event)"
                @dblclick="connCols.resetColumn('upload', $event)"
                @click.stop
              />
            </th>
            <th class="num col-time" :aria-sort="tab === 'active' ? ariaSortOf('time') : undefined">
              <button v-if="tab === 'active'" type="button" class="th-sort num" :class="{ active: sortKey === 'time' }" @click="toggleColumnSort('time')"> {{ tr('时长') }} <Icon v-if="sortKey === 'time'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
              <span v-else>{{ tr('历时') }}</span>
              <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'time' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-time"
                @pointerdown="connCols.startResize('time', $event)"
                @dblclick="connCols.resetColumn('time', $event)"
                @click.stop
              />
            </th>
            <th class="col-action" />
          </tr>
        </thead>
        <tbody @pointerenter="onTablePointerEnter" @pointerleave="onTablePointerLeave">
          <tr v-if="table.offset.value" class="v-spacer" aria-hidden="true" :style="{ height: `${table.offset.value}px` }">
            <td colspan="9" />
          </tr>
          <tr
            v-for="(row, index) in tableRows"
            :key="`${idOf(row)}:${row.closed_at_ms ?? ''}`"
            :class="{ selected: selecting === idOf(row) }"
            :aria-selected="selecting === idOf(row) ? 'true' : undefined"
            :data-row-index="table.window.value.start + index"
            :data-connection-id="idOf(row)"
            tabindex="0"
            data-testid="connection-row"
            @click="openDetail(row)"
            @contextmenu="openRowMenu(row, $event)"
            @keydown.self.enter.prevent="openDetail(row)"
            @keydown.self.space.prevent="openDetail(row)"
          >
            <td>
              <div class="cell-host">
                <span class="net" :class="row.network">{{ row.network.toUpperCase() || 'TCP' }}</span>
                <span class="ellipsis" :title="row.host || row.destination">
                  <HighlightText :text="row.host || row.destination" :query="query" />
                </span>
              </div>
            </td>
            <td class="muted ellipsis col-process" :title="row.process || undefined">
              <template v-if="row.process">
                <HighlightText :text="row.process" :query="query" />
              </template>
              <template v-else>—</template>
            </td>
            <td class="conn-rule-cell" :title="ruleText(row)">
              <span class="conn-rule-type muted">
                <HighlightText :text="kindOf(row)" :query="query" />
              </span><span v-if="row.rule_payload" class="rule-payload-inline"><HighlightText :text="payloadOf(row)" :query="query" /></span>
            </td>
            <td><ChainPath :hops="hopsOf(row)" :groups="groupNames" pill fold /></td>
            <td v-if="tab === 'closed'" class="num mono muted">{{ closedTimeText(row) }}</td>
            <td
              v-else
              class="num mono"
              :title="speedDisplay(row).title"
            >
              <span v-if="speedDisplay(row).idle" class="muted">—</span>
              <span v-else-if="speedDisplay(row).hasDown && speedDisplay(row).hasUp" class="conn-speed-dual" data-testid="conn-speed-dual">
                <span class="conn-rate-down">↓{{ speedDisplay(row).downText }}</span>
                <span class="conn-rate-up">↑{{ speedDisplay(row).upText }}</span>
              </span>
              <span v-else-if="speedDisplay(row).hasDown" class="conn-rate-down">↓{{ speedDisplay(row).downText }}</span>
              <span v-else class="conn-rate-up">↑{{ speedDisplay(row).upText }}</span>
            </td>
            <td class="num mono col-down">{{ formatBytes(row.download) }}</td>
            <td class="num mono muted col-up">{{ formatBytes(row.upload) }}</td>
            <td class="num muted">{{ rowDuration(row) }}</td>
            <td class="num">
              <button
                v-if="tab === 'active'"
                type="button"
                class="icon-btn sm conn-close"
                :class="{ armed: armedCloseId === idOf(row) }"
                :data-armed="armedCloseId === idOf(row) ? 'true' : undefined"
                :aria-label="armedCloseId === idOf(row) ? tr('再次点击确认断开 {0}', { 0: row.host || row.destination }) : tr('断开 {0}', { 0: row.host || row.destination })"
                :title="armedCloseId === idOf(row) ? tr('再次点击确认断开') : tr('断开连接（需二次确认）')"
                @click.stop="onInlineCloseClick(row)"
              >
                <Icon :name="armedCloseId === idOf(row) ? 'check' : 'x'" :size="14" />
              </button>
            </td>
          </tr>
          <tr v-if="table.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${table.tail.value}px` }">
            <td colspan="9" />
          </tr>
        </tbody>
      </table>
    </div>

    <div v-else ref="cardScroll" class="conn-list-scroll" data-testid="connection-scroll" @scroll="cards.onScroll">
      <ul class="conn-list">
        <li v-if="cards.offset.value" class="v-spacer" aria-hidden="true" :style="{ height: `${cards.offset.value}px` }" />
        <li
          v-for="(row, index) in cardRows"
          :key="`${idOf(row)}:${row.closed_at_ms ?? ''}`"
          :ref="(el) => bindCardRow(`${idOf(row)}:${row.closed_at_ms ?? ''}`, cards.window.value.start + index, el)"
          :data-row-index="cards.window.value.start + index"
          :data-connection-id="idOf(row)"
          class="card conn"
          tabindex="0"
          data-testid="connection-row"
          @click="openDetail(row)"
          @keydown.self.enter.prevent="openDetail(row)"
          @keydown.self.space.prevent="openDetail(row)"
        >
          <div class="conn-top">
            <span class="net" :class="row.network">{{ row.network.toUpperCase() || 'TCP' }}</span>
            <strong class="ellipsis grow conn-host">
              <HighlightText :text="row.host || row.destination" :query="query" />
            </strong>
            <span v-if="tab === 'closed'" class="mono small muted">{{ closedTimeText(row) }}</span>
            <button
              v-else
              type="button"
              class="icon-btn sm conn-close"
              :class="{ armed: armedCloseId === idOf(row) }"
              :data-armed="armedCloseId === idOf(row) ? 'true' : undefined"
              :aria-label="armedCloseId === idOf(row) ? tr('再次点击确认断开 {0}', { 0: row.host || row.destination }) : tr('断开 {0}', { 0: row.host || row.destination })"
              :title="armedCloseId === idOf(row) ? tr('再次点击确认断开') : tr('断开连接（需二次确认）')"
              @click.stop="onInlineCloseClick(row)"
            >
              <Icon :name="armedCloseId === idOf(row) ? 'check' : 'x'" :size="14" />
            </button>
            <button
              type="button"
              class="icon-btn sm conn-card-menu"
              :aria-label="tr('更多操作')"
              :title="tr('快捷操作')"
              data-testid="conn-card-actions"
              @click.stop="openCardMenu(row, $event)"
            >
              <Icon name="more" :size="15" />
            </button>
          </div>
          <div class="conn-meta conn-card-route small" data-testid="connection-card-rule">
            <span
              v-if="row.rule"
              class="conn-rule-inline ellipsis muted"
              :title="ruleText(row)"
            >
              <HighlightText :text="kindOf(row)" :query="query" /><template v-if="row.rule_payload"><span class="conn-rule-sep">·</span><span class="mono"><HighlightText :text="payloadOf(row)" :query="query" /></span></template>
            </span>
            <ChainPath :hops="hopsOf(row)" :groups="groupNames" pill fold />
          </div>
          <div class="conn-meta conn-card-foot small muted" data-testid="connection-traffic">
            <span
              v-if="tab === 'active' && !speedDisplay(row).idle"
              class="mono conn-speed-inline"
              :title="speedDisplay(row).title"
            >
              <span v-if="speedDisplay(row).hasDown && speedDisplay(row).hasUp" class="conn-speed-dual-inline" data-testid="conn-speed-dual">
                <span class="conn-rate-down">↓{{ speedDisplay(row).downText }}</span>
                <span class="conn-rate-up">↑{{ speedDisplay(row).upText }}</span>
              </span>
              <span v-else-if="speedDisplay(row).hasDown" class="conn-rate-down">↓{{ speedDisplay(row).downText }}</span>
              <span v-else class="conn-rate-up">↑{{ speedDisplay(row).upText }}</span>
            </span>
            <span class="conn-bytes-inline mono">
              <span>↓{{ formatBytes(row.download) }}</span>
              <span>↑{{ formatBytes(row.upload) }}</span>
            </span>
            <span class="conn-foot-meta">
              <span v-if="row.process" class="ellipsis conn-process" :title="row.process">{{ processBasename(row.process) }}</span>
              <span class="tabular conn-duration">{{ rowDuration(row) }}</span>
            </span>
          </div>
        </li>
        <li v-if="cards.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${cards.tail.value}px` }" />
      </ul>
    </div>
    </template>

    <ConnectionDetailShell
      :open="selecting !== null"
      :compact="Boolean(compact)"
      :title="tr('连接详情')"
      :subtitle="selectedHost"
      :can-prev="inspectorCanPrev"
      :can-next="inspectorCanNext"
      :position-label="inspectorPositionLabel"
      @close="closeDetail()"
      @prev="stepSelection(-1)"
      @next="stepSelection(1)"
      @keydown="onInspectorKeydown"
    >
      <p
        v-if="detailGone"
        class="detail-status"
        :class="{ calm: detailFromClosed }"
        role="status"
        data-testid="detail-disconnected"
      >
        <Icon :name="detailFromClosed ? 'clock' : 'x'" :size="14" />
        <span>{{ detailDisconnectedText }}</span>
      </p>

      <dl v-if="detailStats.length" class="detail conn-detail-stats" data-testid="detail-stats">
        <div v-for="stat in detailStats" :key="stat.label" class="conn-stat-item">
          <dt class="conn-stat-label muted">{{ stat.label }}</dt>
          <dd class="conn-stat-body">
            <strong class="conn-stat-val mono">{{ stat.value }}</strong>
            <span v-if="stat.sub" class="conn-stat-sub mono">{{ stat.sub }}</span>
          </dd>
        </div>
      </dl>

      <dl class="detail conn-detail-grid">
        <template v-for="entry in detail" :key="entry.label">
          <dt>{{ entry.label }}</dt>
          <dd v-if="entry.label === tr('代理链') && detailSource" data-testid="detail-chain">
            <ChainPath :hops="hopsOf(detailSource)" :groups="groupNames" variant="steps" />
          </dd>
          <dd v-else class="mono detail-val-row">
            <span>{{ entry.value }}</span>
            <span v-if="entry.badge" class="tag sm" :title="tr('内核分配的虚拟映射地址')">{{ entry.badge }}</span>
            <button
              v-if="entry.copyValue && entry.copyToast"
              type="button"
              class="icon-btn xs detail-copy-inline"
              :aria-label="tr('复制{0}', { 0: entry.label })"
              :title="tr('复制{0}', { 0: entry.label })"
              @click="store.copyText(entry.copyValue, entry.copyToast)"
            >
              <Icon name="copy" :size="12" />
            </button>
          </dd>
        </template>
      </dl>

      <div v-if="detailSource" class="chips conn-detail-chips">
        <button
          v-if="detailEntryGroup"
          type="button"
          class="chip"
          data-testid="open-conn-group"
          @click="openConnectionGroup(detailEntryGroup)"
        >
          <Icon name="globe" :size="13" />{{ tr('前往「') }}{{ detailEntryGroup }}」
        </button>
        <button
          v-if="detailRuleSet"
          type="button"
          class="chip"
          data-testid="open-conn-ruleset"
          @click="openConnectionRuleSet(detailRuleSet)"
        >
          <Icon name="database" :size="13" />{{ tr('查看规则集「') }}{{ detailRuleSet }}」
        </button>
        <button
          v-if="detailSource.host || detailSource.destination"
          type="button"
          class="chip"
          data-testid="match-conn-rule"
          @click="openConnectionRuleMatch(detailSource, true)"
        >
          <Icon name="route" :size="13" />{{ tr('匹配规则核验') }}
        </button>
        <button
          v-if="detailDnsDomain"
          type="button"
          class="chip"
          data-testid="dns-query-conn"
          @click="store.openDnsQuery(detailDnsDomain)"
        >
          <Icon name="locate" :size="13" />{{ tr('DNS 查询') }}
        </button>
        <button
          v-if="detailSource.host"
          type="button"
          class="chip"
          data-testid="filter-conn-host"
          @click="filterBy(detailSource.host)"
        >
          <Icon name="filter" :size="13" />{{ tr('筛选此主机') }} </button>
        <button
          v-if="detailSource.process"
          type="button"
          class="chip"
          data-testid="filter-conn-process"
          @click="filterBy(detailSource.process)"
        >
          <Icon name="filter" :size="13" />{{ tr('筛选') }} {{ detailSource.process }}
        </button>
      </div>

      <section v-if="generatedRules.length" class="conn-rule-box" data-testid="conn-rule-box">
        <header class="conn-rule-head">
          <span class="small muted">{{ tr('复制为规则') }}</span>
          <div class="conn-rule-policies" role="group" :aria-label="tr('规则出站策略')">
            <button
              v-for="policy in rulePolicies"
              :key="policy"
              type="button"
              class="conn-policy-pill"
              :class="{ active: rulePolicy === policy }"
              :data-testid="`rule-policy-${policy}`"
              @click="rulePolicy = policy"
            >
              {{ policy }}
            </button>
          </div>
        </header>
        <div class="conn-rule-list">
          <div v-for="item in generatedRules" :key="item.id" class="conn-rule-row">
            <button
              type="button"
              class="conn-rule-copy"
              :data-testid="`copy-rule-${item.id}`"
              :title="tr('点击复制 {0}', { 0: item.rule })"
              @click="copyRule(item.rule)"
            >
              <span class="tag sm">{{ item.label }}</span>
              <code class="mono ellipsis">{{ item.rule }}</code>
              <Icon name="copy" :size="13" class="muted" />
            </button>
            <button
              type="button"
              class="btn tonal sm conn-rule-write"
              :disabled="Boolean(store.busy['visualRules:add'])"
              :data-testid="`add-visual-rule-${item.id}`"
              :title="tr('直接添加到可视化分流规则顶部')"
              @click="addRuleToVisualRules(item.rule)"
            >
              <Icon name="plus" :size="12" />{{ tr('加入规则') }}
            </button>
            <button
              v-if="snap.active_id"
              type="button"
              class="btn ghost sm conn-rule-write"
              :data-testid="`write-rule-${item.id}`"
              :title="tr('写入当前配置的覆写编辑器')"
              @click="writeRuleToOverride(item.rule)"
            > {{ tr('覆写') }} </button>
          </div>
        </div>
      </section>

      <template #footer>
        <button type="button" class="btn ghost" @click="closeDetail()">{{ tr('关闭') }}</button>
        <button type="button" class="btn ghost" data-testid="copy-connection" :disabled="!detailSource" @click="copySummary">
          <Icon name="copy" :size="15" />{{ tr('复制摘要') }} </button>
        <button
          v-if="!detailFromClosed"
          type="button"
          class="btn danger"
          data-testid="disconnect-connection"
          :disabled="!detailRow"
          @click="detailRow && closeOne(detailRow)"
        > {{ tr('断开连接') }} </button>
      </template>
    </ConnectionDetailShell>

    <Modal
      :open="confirmAll"
      :title="confirmGroupLabel ? tr('断开「{0}」的连接', { 0: confirmGroupLabel }) : confirmIds ? tr('关闭筛选结果') : tr('全部关闭')"
      @close="confirmAll = false; confirmGroupLabel = null"
    >
      <p class="small" data-testid="close-connections-count">
        <template v-if="confirmGroupLabel">
          {{ tr('关闭「{0}」下的 {1} 条连接，已建立的连接会立即中断。', { 0: confirmGroupLabel, 1: confirmCount }) }}
        </template>
        <template v-else>
          {{ tr('关闭') }} {{ confirmCount }} {{ tr('条连接') }}<template v-if="confirmIds">{{ tr('（仅当前筛选结果）') }}</template>{{ tr('，已建立的连接会立即中断。') }}
        </template>
      </p>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="cancel-disconnect-all" @click="confirmAll = false; confirmGroupLabel = null">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" data-testid="confirm-disconnect-all" @click="disconnectAll">{{ tr('关闭') }} {{ confirmCount }} {{ tr('条') }}</button>
      </template>
    </Modal>

    <Modal :open="confirmClearClosed" :title="tr('清空已关闭记录')" @close="confirmClearClosed = false">
      <p class="small" data-testid="clear-closed-count">
        {{ tr('将清空已记录的 {0} 条已关闭连接，操作无法撤销。', { 0: closedRows.length }) }}
      </p>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="cancel-clear-closed" @click="confirmClearClosed = false">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" data-testid="confirm-clear-closed" @click="confirmClearClosedAction">{{ tr('清空记录') }}</button>
      </template>
    </Modal>

    <Modal
      v-if="compact"
      :open="showToolbar && filtersOpen"
      :title="tr('快捷筛选')"
      detent="auto"
      @close="closeFiltersDrawer"
    >
      <div id="conn-filter-drawer" class="conn-filter-sheet" data-testid="conn-filter-drawer">
        <div class="conn-sheet-section">
          <span class="conn-sheet-label">{{ tr('查看方式') }}</span>
          <Segmented
            v-model="viewMode"
            :options="viewModeOptions"
            block
            size="sm"
            :label="tr('查看方式')"
            data-testid="connection-view-mode"
          />
        </div>
        <div class="conn-sheet-section">
          <span class="conn-sheet-label">{{ tr('出站分流筛选') }}</span>
          <Segmented
            v-model="routeFilter"
            class="conn-route-filter"
            :options="routeOptions"
            block
            size="sm"
            :label="tr('出站分流筛选')"
            data-testid="connection-route-filter"
          />
        </div>
        <div
          v-if="protocolCounts.tcp > 0 || protocolFilter === 'tcp' || protocolCounts.udp > 0 || protocolFilter === 'udp' || tab === 'active'"
          class="conn-sheet-section"
        >
          <span class="conn-sheet-label">{{ tr('协议与状态') }}</span>
          <div class="conn-quick-group" role="group" :aria-label="tr('协议与状态')">
            <button
              v-if="protocolCounts.tcp > 0 || protocolFilter === 'tcp'"
              type="button"
              class="chip-btn conn-quick-chip"
              :class="{ active: protocolFilter === 'tcp' }"
              :aria-pressed="protocolFilter === 'tcp'"
              data-testid="conn-filter-tcp"
              @click="protocolFilter = protocolFilter === 'tcp' ? 'all' : 'tcp'"
            >
              <span>TCP</span>
              <span class="proxy-quick-count mono">{{ protocolCounts.tcp }}</span>
            </button>
            <button
              v-if="protocolCounts.udp > 0 || protocolFilter === 'udp'"
              type="button"
              class="chip-btn conn-quick-chip"
              :class="{ active: protocolFilter === 'udp' }"
              :aria-pressed="protocolFilter === 'udp'"
              data-testid="conn-filter-udp"
              @click="protocolFilter = protocolFilter === 'udp' ? 'all' : 'udp'"
            >
              <span>UDP</span>
              <span class="proxy-quick-count mono">{{ protocolCounts.udp }}</span>
            </button>
            <button
              v-if="tab === 'active'"
              type="button"
              class="chip-btn conn-quick-chip"
              :class="{ active: activeOnly }"
              :aria-pressed="activeOnly"
              data-testid="conn-filter-active"
              @click="activeOnly = !activeOnly"
            >
              <span>{{ tr('活动传输中') }}</span>
              <span v-if="activeTransferCount" class="proxy-quick-count mono">{{ activeTransferCount }}</span>
            </button>
          </div>
        </div>
        <div v-if="topProcesses.length" class="conn-sheet-section">
          <span class="conn-sheet-label">{{ tr('高频进程') }}</span>
          <div class="conn-quick-group" role="group" :aria-label="tr('高频进程')">
            <button
              v-for="item in topProcesses"
              :key="item.name"
              type="button"
              class="chip-btn conn-quick-chip"
              :class="{ active: quickProcess === item.name }"
              :aria-pressed="quickProcess === item.name"
              :data-testid="`conn-filter-process-${item.name}`"
              :title="`${item.name === UNKNOWN_PROCESS_KEY ? tr('未知进程') : item.name} · ${item.count}`"
              @click="quickProcess = quickProcess === item.name ? null : item.name"
            >
              <span class="conn-quick-label">{{ item.name === UNKNOWN_PROCESS_KEY ? tr('未知进程') : item.name }}</span>
              <span class="proxy-quick-count mono">{{ item.count }}</span>
            </button>
          </div>
        </div>
        <div v-if="topHosts.length" class="conn-sheet-section">
          <span class="conn-sheet-label">{{ tr('高频主机') }}</span>
          <div class="conn-quick-group" role="group" :aria-label="tr('高频主机')">
            <button
              v-for="item in topHosts"
              :key="item.name"
              type="button"
              class="chip-btn conn-quick-chip"
              :class="{ active: quickHost === item.name }"
              :aria-pressed="quickHost === item.name"
              :data-testid="`conn-filter-host-${item.name}`"
              :title="`${item.name} · ${item.count}`"
              @click="quickHost = quickHost === item.name ? null : item.name"
            >
              <span class="conn-quick-label">{{ item.name }}</span>
              <span class="proxy-quick-count mono">{{ item.count }}</span>
            </button>
          </div>
        </div>
      </div>
      <template #footer>
        <button
          v-if="hasQuickFilter || routeFilter !== 'all' || viewMode !== 'details'"
          type="button"
          class="btn ghost"
          data-testid="reset-conn-quick-filters"
          @click="resetFilters"
        >
          {{ tr('重置筛选') }}
        </button>
        <button type="button" class="btn primary" data-testid="close-conn-filter-sheet" @click="closeFiltersDrawer">
          {{ tr('完成') }}
        </button>
      </template>
    </Modal>

    <Modal
      :open="Boolean(quickRuleTarget)"
      :title="tr('一键添加规则')"
      :subtitle="quickRuleTarget?.label"
      detent="auto"
      @close="quickRuleTarget = null"
    >
      <div class="stack-sm conn-quick-rule-picker" data-testid="quick-rule-group-modal">
        <p class="small muted">{{ tr('走代理组') }}</p>
        <div class="conn-quick-rule-groups">
          <button
            v-for="group in manualGroupNames"
            :key="group"
            type="button"
            class="btn ghost sm"
            :data-testid="`quick-rule-pick-${group}`"
            @click="applyQuickRuleGroup(group)"
          >
            <Icon name="globe" :size="13" />
            <span>{{ group }}</span>
          </button>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="quickRuleTarget = null">{{ tr('取消') }}</button>
      </template>
    </Modal>

    <ContextMenu
      :open="Boolean(ctxMenu)"
      :x="ctxMenu?.x ?? 0"
      :y="ctxMenu?.y ?? 0"
      :items="ctxMenu?.items ?? []"
      :label="tr('连接操作')"
      @select="onContextSelect"
      @close="closeContextMenu()"
    />
  </div>
</template>

<style scoped>
.conn-toolbar > * {
  min-width: 0;
  max-width: 100%;
}
.conn-toolbar.is-compact :deep(.segmented) {
  min-width: 0;
  max-width: 100%;
}
.conn-toolbar.is-compact :deep(.segmented .segment) {
  min-width: 0;
  padding-inline: 6px;
}
/* Phones: rows of one inset grouped list instead of separate cards. */
.conn-list-scroll {
  border-radius: var(--radius-card);
  background: var(--card-bg);
  border: 1px solid var(--card-border);
  box-shadow: var(--card-shadow), var(--card-highlight);
}
.conn-list {
  gap: 0;
}
.conn-list .conn {
  border: 0;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  padding: 10px 16px;
}
.conn-list .conn-meta > .mono,
.conn-list .conn-speed-inline {
  flex: none;
  white-space: nowrap;
  font-size: max(var(--font-min), 10.5px);
  letter-spacing: -0.02em;
}
.conn-list .conn-bytes-inline {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex: none;
  white-space: nowrap;
  font-size: max(var(--font-min), 10.5px);
  letter-spacing: -0.02em;
}
.conn-list .conn-card-foot {
  flex-wrap: wrap;
  row-gap: 2px;
  column-gap: 6px;
}
.conn-list .conn-foot-meta {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  margin-left: auto;
  min-width: 0;
  max-width: 100%;
  font-size: max(var(--font-min), 11px);
}
.conn-list .conn-foot-meta .conn-process {
  max-width: 92px;
}
.conn-list .conn-duration {
  flex: none;
  white-space: nowrap;
}
.conn-list .conn-process {
  min-width: 0;
}
.conn-list .conn + .conn {
  box-shadow: inset 0 0.5px 0 var(--separator);
}
.conn-list .conn:not(.conn-agg-card) {
  min-height: 84px;
  height: auto;
  overflow: visible;
}
.conn-agg-row {
  cursor: pointer;
}
.conn-agg-table td.strong {
  font-weight: 600;
  color: var(--text);
}
.conn-list .conn.conn-agg-card {
  cursor: pointer;
  /* Fixed-height virtual rows: strictly matches AGG_CARD_ROW (84px) with no gap. */
  display: flex;
  flex-direction: column;
  justify-content: center;
  height: 84px;
  min-height: 84px;
  max-height: 84px;
  box-sizing: border-box;
  overflow: hidden;
}
.conn-list .conn.conn-agg-card .conn-card-foot {
  flex-wrap: nowrap;
  overflow: hidden;
}
.conn-agg-total {
  color: var(--text);
}
.conn-agg-slice-notice {
  margin-bottom: var(--space-2);
}
.conn-quick-rule-groups {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.conn-speed-dual {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-end;
  line-height: 1.15;
  font-size: max(var(--font-min), 11px);
}
/* Type over content, like the stacked speeds: config types such as DOMAIN-KEYWORD
   would otherwise push the content out of the column in the default window. */
.conn-rule-type,
.rule-payload-inline {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  line-height: 1.2;
}
.rule-payload-inline {
  font-size: var(--text-xs);
}
/* The desktop tables are virtualized at the --conn-row-h pitch. Pin every data
   row to it so live content (stacked ↓/↑ speeds, wrapping pills) can never grow
   a row; otherwise scrollHeight changes each poll and the list jumps while
   scrolling. Cells center their content inside the fixed height. */
.conn-table tbody tr:not(.v-spacer) {
  height: var(--conn-row-h);
}
.conn-table tbody tr:not(.v-spacer) > td {
  height: var(--conn-row-h);
  max-height: var(--conn-row-h);
  padding-top: 0;
  padding-bottom: 0;
  box-sizing: border-box;
  vertical-align: middle;
}
.conn-speed-inline {
  flex: none;
  white-space: nowrap;
}
.conn-speed-dual-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.conn-table tbody tr.selected {
  background: color-mix(in srgb, var(--accent-soft) 58%, transparent);
}
.conn-close.armed {
  background: var(--poor);
  color: var(--on-poor, #fff);
  opacity: 1;
}
.conn-close.armed:hover {
  background: var(--poor);
  color: var(--on-poor, #fff);
}
.smart-events-card {
  padding: 0;
  overflow: hidden;
  border-color: var(--card-border-subtle);
  background: var(--surface-2);
  box-shadow: none;
}
.smart-events-summary {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  padding: 10px var(--space-3);
  cursor: pointer;
  list-style: none;
  user-select: none;
  font-weight: 580;
  color: var(--text);
}
.smart-events-summary::-webkit-details-marker {
  display: none;
}
.smart-events-icon {
  color: var(--accent-ink);
  flex: none;
}
.smart-events-title {
  flex: 1 1 auto;
  min-width: 0;
}
.smart-events-chevron {
  flex: none;
  transition: transform var(--dur-fast) var(--ease);
}
.smart-events-card[open] .smart-events-chevron {
  transform: rotate(90deg);
}
.smart-events-list {
  list-style: none;
  margin: 0;
  padding: 0 var(--space-3) var(--space-2);
  border-top: 1px solid var(--border);
  max-height: 180px;
  overflow-y: auto;
}
.smart-event-item {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  padding: 7px 0;
  border-bottom: 1px solid color-mix(in srgb, var(--border) 55%, transparent);
  color: var(--text-2);
}
.smart-event-item:last-child {
  border-bottom: 0;
}
.smart-event-time {
  flex: none;
  font-size: max(var(--font-min), 11px);
  color: var(--text-3);
  font-variant-numeric: tabular-nums;
}
.smart-event-text {
  min-width: 0;
  overflow-wrap: anywhere;
}
.smart-event-count {
  flex: none;
}

:global(.conn-inspector-layer) {
  position: fixed;
  top: var(--titlebar-h, 0px);
  right: 0;
  bottom: 0;
  left: 0;
  z-index: 40;
  display: flex;
  justify-content: flex-end;
  pointer-events: none;
}
:global(.conn-inspector-panel) {
  pointer-events: auto;
  width: min(440px, 44vw);
  max-width: 100vw;
  height: 100%;
  max-height: 100%;
  margin: 0;
  background: var(--overlay-surface);
  backdrop-filter: var(--glass-blur);
  -webkit-backdrop-filter: var(--glass-blur);
  border: 0;
  border-left: 1px solid var(--border-input);
  border-radius: var(--radius-panel) 0 0 var(--radius-panel);
  box-shadow: -16px 0 44px -12px rgba(16, 24, 48, 0.22), var(--card-highlight);
}
:global(.conn-inspector-head) {
  gap: var(--space-2);
  border-bottom: 1px solid var(--separator);
  padding-bottom: 12px;
}
:global(.conn-inspector-title) {
  min-width: 0;
  flex: 1 1 auto;
}
:global(.conn-inspector-nav) {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  flex: none;
}
:global(.conn-inspector-pos) {
  margin-right: 4px;
  font-variant-numeric: tabular-nums;
}
:global(.conn-inspector-slide-enter-active),
:global(.conn-inspector-slide-leave-active) {
  transition: opacity var(--dur-base) var(--ease);
}
:global(.conn-inspector-slide-enter-active .conn-inspector-panel),
:global(.conn-inspector-slide-leave-active .conn-inspector-panel) {
  transition: transform var(--dur-base) var(--ease);
}
:global(.conn-inspector-slide-enter-from),
:global(.conn-inspector-slide-leave-to) {
  opacity: 0;
}
:global(.conn-inspector-slide-enter-from .conn-inspector-panel),
:global(.conn-inspector-slide-leave-to .conn-inspector-panel) {
  transform: translateX(28px);
}
@media (prefers-reduced-motion: reduce) {
  :global(.conn-inspector-slide-enter-active),
  :global(.conn-inspector-slide-leave-active),
  :global(.conn-inspector-slide-enter-active .conn-inspector-panel),
  :global(.conn-inspector-slide-leave-active .conn-inspector-panel) {
    transition: none;
  }
}
</style>
