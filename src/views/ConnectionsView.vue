<script lang="ts">
export interface ConnectionQueryClause {
  negated: boolean
  regex: RegExp | null
  text: string
}

/**
 * Parses connection search input supporting:
 * - space-delimited AND terms
 * - exclude prefixes: `-term` or `!term`
 * - regex literals: `/pattern/` or `/pattern/i` (also `- /regex/` via `-/pattern/` or `!/pattern/`)
 */
export function parseConnectionQuery(raw: string): ConnectionQueryClause[] {
  const trimmed = raw.trim()
  if (!trimmed) return []
  const tokens = trimmed.split(/\s+/).filter(Boolean)
  const clauses: ConnectionQueryClause[] = []
  for (const token of tokens) {
    let negated = false
    let body = token
    if ((body.startsWith('-') || body.startsWith('!')) && body.length > 1) {
      negated = true
      body = body.slice(1)
    }
    const regexMatch = body.match(/^\/(.+)\/([gimsuy]*)$/)
    if (regexMatch) {
      const pattern = regexMatch[1]!
      // Strip stateful global/sticky flags so a single RegExp instance can safely test every row.
      const rawFlags = (regexMatch[2] ?? '').replace(/[gy]/g, '')
      const uniqueFlags = Array.from(new Set(rawFlags.split(''))).join('')
      const flags = uniqueFlags.includes('i') ? uniqueFlags : `${uniqueFlags}i`
      try {
        clauses.push({ negated, regex: new RegExp(pattern, flags), text: '' })
        continue
      } catch {
        // Fall through to literal matching while the user is editing an incomplete regex.
      }
    }
    clauses.push({ negated, regex: null, text: body.toLowerCase() })
  }
  return clauses
}

export function matchesConnectionQuery(haystack: string, clauses: readonly ConnectionQueryClause[]): boolean {
  if (!clauses.length) return true
  const lower = haystack.toLowerCase()
  for (const clause of clauses) {
    let hit: boolean
    if (clause.regex) {
      clause.regex.lastIndex = 0
      hit = clause.regex.test(haystack)
    } else {
      hit = lower.includes(clause.text)
    }
    if (clause.negated ? hit : !hit) return false
  }
  return true
}

export interface ConnTableMinWidthInput {
  containerWidth: number
  batchMode: boolean
  visibleCols: {
    process: boolean
    rule: boolean
    chain: boolean
    endpoints: boolean
    network: boolean
    download: boolean
    upload: boolean
    speed: boolean
    time: boolean
  }
}

const HOST_MIN_COL_WIDTH = 180
/** With only the default columns, a narrow split pane fits without sideways scrolling. */
const LEAN_NARROW_HOST_WIDTH = 150

/** A table this narrow sits beside an open detail panel, which shows the duration instead (`.col-time` in activity.css). */
const NO_TIME_WIDTH = 460
/** Narrower still, as in the default window, the node is left to the panel too (`.col-chain`). */
const NO_CHAIN_WIDTH = 400

/** No optional text or byte column is shown, so the node can take more room (`.lean-cols`). */
export function isLeanConnTable(cols: ConnTableMinWidthInput['visibleCols']): boolean {
  return !(cols.process || cols.rule || cols.endpoints || cols.network || cols.download || cols.upload)
}

/**
 * Computes the minimum total table width in default (non-resized) adaptive mode so fixed-layout
 * columns (download/upload, optional IP/protocol, multi-select, split inspector) never crush
 * the `width: auto` host column below `HOST_MIN_COL_WIDTH`; overflow scrolls cleanly inside `.table-card`.
 */
export function computeConnTableMinWidth({ containerWidth, batchMode, visibleCols }: ConnTableMinWidthInput): number {
  const cw = containerWidth > 0 ? containerWidth : 1020
  const lean = isLeanConnTable(visibleCols)
  let fixedPx = (lean && cw <= 656 ? LEAN_NARROW_HOST_WIDTH : HOST_MIN_COL_WIDTH) + 38 // host floor + action column
  let pct = 0
  if (batchMode) fixedPx += 34
  if (visibleCols.process && cw > 840) fixedPx += 92
  if (visibleCols.rule) {
    if (cw > 1150) pct += 0.13
    else if (cw > 656) fixedPx += 150
  }
  if (visibleCols.chain && cw > NO_CHAIN_WIDTH) {
    if (lean) pct += cw > 656 ? 0.28 : 0.24
    else pct += cw > 656 ? 0.19 : 0.26
  }
  if (visibleCols.endpoints) fixedPx += 148
  if (visibleCols.network) fixedPx += 96
  if (visibleCols.download) fixedPx += 82
  if (visibleCols.upload) fixedPx += 82
  if (visibleCols.speed) fixedPx += 92
  if (visibleCols.time && cw > NO_TIME_WIDTH) fixedPx += cw <= 840 ? 82 : 76
  return Math.ceil(fixedPx / (1 - pct))
}
</script>

<script setup lang="ts">
import { exportedText } from '../lib/exports'
import { t, tr } from '../lib/i18n'
import type { MessageKey } from '../lib/i18n/zh-CN'

import { computed, inject, nextTick, onBeforeUnmount, onMounted, reactive, ref, shallowRef, watch, type Ref } from 'vue'
import ChainPath from '../components/ChainPath.vue'
import ConnectionSpeed from '../components/ConnectionSpeed.vue'
import ContextMenu from '../components/ContextMenu.vue'
import DetailPanel from '../components/DetailPanel.vue'
import EmptyState from '../components/EmptyState.vue'
import HighlightText from '../components/HighlightText.vue'
import HostMark from '../components/HostMark.vue'
import Icon from '../components/Icon.vue'
import { type MenuInfo, type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import PageToolbar from '../components/PageToolbar.vue'
import Segmented from '../components/Segmented.vue'
import Toggle from '../components/Toggle.vue'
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
import { buildRulePrefill } from '../lib/visualRules'
import { useTabMemory } from '../lib/navigation'
import { useStore, type ConnectionProtocolFilter, type ConnectionRouteFilter } from '../lib/store'
import { useColumnResize } from '../lib/ui/columns'
import { useDynamicVirtualList, type DynamicHeightUpdate } from '../lib/ui/dynamicVirtual'
import { overlayDepth, registerLayer } from '../lib/ui/focus'
import { densityRows } from '../lib/ui/density'
import { useVirtualList } from '../lib/ui/virtual'
import {
  LANDING_GROUP_NAME,
  VISUAL_RULE_TYPES,
  visualRuleSupportsNoResolve,
  type ClosedConnectionRow,
  type ConnectionDiagnosticAttribution,
  type ConnectionDiagnosticsSnapshotView,
  type ConnectionRow,
  type DiagnosticFixAction,
  type ProcessTreeNodeView,
  type ProcessTreeSnapshotView,
  type VisualRule,
  type VisualRuleType,
} from '../lib/types'

/** A tab of the activity page, which shows the title. */
const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)

type ConnTab = 'active' | 'closed'
type ViewMode = 'details' | 'app' | 'domain' | 'node' | 'rule' | 'process-tree'
type RouteFilter = ConnectionRouteFilter
type SortKey = 'time' | 'speed' | 'download' | 'upload' | 'host'
type AggregateSortKey = 'total' | 'count' | 'speed' | 'download' | 'upload'
type ConnColId = 'host' | 'process' | 'rule' | 'chain' | 'endpoints' | 'network' | 'download' | 'upload' | 'speed' | 'time'
type ToggleableConnColId = Exclude<ConnColId, 'host'>
const UNKNOWN_PROCESS_KEY = '__unknown__'
const CONN_VISIBLE_COLS_KEY = 'billow:conn-visible-cols'
const CONN_COL_WIDTHS_KEY = 'billow:cols:connections'
/** The site column names the app below the host, so the app needs no column of its own. */
const DEFAULT_VISIBLE_COLS: Record<ToggleableConnColId, boolean> = {
  process: false,
  rule: false,
  chain: true,
  endpoints: false,
  network: false,
  download: false,
  upload: false,
  speed: true,
  time: true,
}
/** Defaults before 2026-12-28; a table someone already arranged keeps its columns. */
const EARLIER_VISIBLE_COLS: Record<ToggleableConnColId, boolean> = {
  process: true,
  rule: true,
  chain: true,
  endpoints: false,
  network: false,
  download: true,
  upload: true,
  speed: true,
  time: true,
}
const TOGGLEABLE_COL_ORDER: readonly ToggleableConnColId[] = [
  'process',
  'rule',
  'chain',
  'endpoints',
  'network',
  'download',
  'upload',
  'speed',
  'time',
]
const COL_LABELS = computed<Record<ToggleableConnColId, string>>(() => ({
  process: tr('应用'),
  rule: tr('规则'),
  chain: tr('节点'),
  endpoints: tr('源/目标 IP'),
  network: tr('协议类型'),
  download: tr('下载'),
  upload: tr('上传'),
  speed: tr('速度'),
  time: tr('时长'),
}))
const SORTS: { id: SortKey; label: string }[] = [
  { id: 'time', get label() { return tr('时间') } },
  { id: 'speed', get label() { return tr('速度') } },
  { id: 'download', get label() { return tr('下载') } },
  { id: 'upload', get label() { return tr('上传') } },
  { id: 'host', get label() { return tr('网站') } },
]
const CLOSED_SORTS: { id: SortKey; label: string }[] = [
  { id: 'time', get label() { return tr('关闭时间') } },
  { id: 'download', get label() { return tr('下载') } },
  { id: 'upload', get label() { return tr('上传') } },
  { id: 'host', get label() { return tr('网站') } },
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
const CARD_ROW = 62
/** Phone rows sit flush in one grouped list (hairline separators, no gap). */
const CARD_GAP = 0
const AGG_CARD_ROW = 62
const CONN_FILTERS_OPEN_KEY = 'billow:conn-filters-open'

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

function readVisibleCols(): Record<ToggleableConnColId, boolean> {
  try {
    const raw = localStorage.getItem(CONN_VISIBLE_COLS_KEY)
    if (!raw) return { ...(localStorage.getItem(CONN_COL_WIDTHS_KEY) ? EARLIER_VISIBLE_COLS : DEFAULT_VISIBLE_COLS) }
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const base = { ...EARLIER_VISIBLE_COLS }
    for (const id of TOGGLEABLE_COL_ORDER) {
      if (typeof parsed[id] === 'boolean') base[id] = parsed[id] as boolean
    }
    return base
  } catch {
    /* ignore malformed preference */
  }
  return { ...DEFAULT_VISIBLE_COLS }
}

function writeVisibleCols(cols: Record<ToggleableConnColId, boolean>) {
  try {
    localStorage.setItem(CONN_VISIBLE_COLS_KEY, JSON.stringify(cols))
  } catch {
    /* storage unavailable */
  }
}

const visibleCols = reactive<Record<ToggleableConnColId, boolean>>(readVisibleCols())
const columnsMenuOpen = ref(false)
const columnsPopover = ref<HTMLElement | null>(null)

function isColVisible(id: ToggleableConnColId): boolean {
  return visibleCols[id]
}

function toggleColVisible(id: ToggleableConnColId) {
  visibleCols[id] = !visibleCols[id]
  writeVisibleCols({ ...visibleCols })
}

function resetVisibleCols() {
  for (const id of TOGGLEABLE_COL_ORDER) visibleCols[id] = DEFAULT_VISIBLE_COLS[id]
  writeVisibleCols({ ...visibleCols })
  // The button leaves with the custom columns; focus stays in the popover so Escape still closes it.
  columnsPopover.value?.querySelector<HTMLElement>('input')?.focus({ preventScroll: true })
}

const hasCustomVisibleCols = computed(() =>
  TOGGLEABLE_COL_ORDER.some((id) => visibleCols[id] !== DEFAULT_VISIBLE_COLS[id]),
)

const ALL_COL_IDS: readonly ConnColId[] = [
  'host',
  'process',
  'rule',
  'chain',
  'endpoints',
  'network',
  'download',
  'upload',
  'speed',
  'time',
]

const connCols = useColumnResize('connections', [
  { id: 'host', defaultWidth: 230, minWidth: 150, maxWidth: 680 },
  { id: 'process', defaultWidth: 88, minWidth: 64, maxWidth: 360 },
  { id: 'rule', defaultWidth: 136, minWidth: 84, maxWidth: 480 },
  { id: 'chain', defaultWidth: 164, minWidth: 110, maxWidth: 640 },
  { id: 'endpoints', defaultWidth: 156, minWidth: 100, maxWidth: 420 },
  { id: 'network', defaultWidth: 96, minWidth: 68, maxWidth: 220 },
  { id: 'download', defaultWidth: 84, minWidth: 68, maxWidth: 200 },
  { id: 'upload', defaultWidth: 84, minWidth: 68, maxWidth: 200 },
  { id: 'speed', defaultWidth: 92, minWidth: 74, maxWidth: 220 },
  { id: 'time', defaultWidth: 58, minWidth: 48, maxWidth: 180 },
], {
  measure: () => {
    const head = tableScroll.value
    if (!head) return {}
    return Object.fromEntries(
      ALL_COL_IDS.map((id) => [
        id,
        head.querySelector(`[data-testid="col-resize-${id}"]`)?.parentElement?.getBoundingClientRect().width ?? 0,
      ]),
    )
  },
})

/**
 * Until the user drags a divider, fluid column widths live on `<th>` (so hiding
 * `.col-process` via `@container` never shifts `<col>` indices in WebKit) while
 * the host column absorbs all remaining width.
 */
const connColStyle = (id: ConnColId) => {
  if (connCols.customized.value) return { width: `${connCols.widths[id]}px` }
  return undefined
}

// Saved widths also stand for "keep my columns" on the next start, so save both together.
watch(connCols.customized, (customized) => {
  try {
    if (customized && !localStorage.getItem(CONN_VISIBLE_COLS_KEY)) writeVisibleCols({ ...visibleCols })
  } catch {
    /* storage unavailable */
  }
}, { immediate: true })

const batchMode = ref(false)
const selectedConnIds = ref<Set<string>>(new Set())

/** Nothing but the site, app, rule, node and duration: which of them comes last depends on the width (`.text-cols`). */
const textColsOnly = computed(() =>
  !(['endpoints', 'network', 'download', 'upload', 'speed'] as const).some((id) => visibleCols[id]))

const tableContainerWidth = ref(0)
let tableWidthObserver: ResizeObserver | null = null

const windowWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1024)
const workspace = ref<HTMLElement | null>(null)
const workspaceWidth = ref(0)
/** Room for the list and the panel side by side; narrower windows show the detail as a dialog. */
const SPLIT_MIN_WIDTH = 660
const PANEL_SPACE = 336
const contentWidth = computed(() => workspaceWidth.value || Math.max(360, windowWidth.value - 284))
const splitInspector = computed(() => !props.compact && contentWidth.value >= SPLIT_MIN_WIDTH)

const effectiveTableContainerWidth = computed(() => {
  if (tableContainerWidth.value > 0) return tableContainerWidth.value
  return contentWidth.value - (splitInspector.value && selecting.value !== null ? PANEL_SPACE : 0)
})

const connTableStyle = computed(() => {
  if (!connCols.customized.value) {
    const minW = computeConnTableMinWidth({
      containerWidth: effectiveTableContainerWidth.value,
      batchMode: batchMode.value,
      visibleCols,
    })
    return { '--conn-min-w': `${minW}px` }
  }
  let total = connCols.widths.host + 36
  if (batchMode.value) total += 34
  for (const id of TOGGLEABLE_COL_ORDER) {
    if (visibleCols[id]) total += connCols.widths[id]
  }
  return { '--conn-table-w': `${total}px` }
})

function onWindowResize() {
  if (typeof window !== 'undefined') windowWidth.value = window.innerWidth
}

function closeColumns(restoreFocus = false) {
  columnsMenuOpen.value = false
  if (restoreFocus) document.querySelector<HTMLElement>('.conn-toolbar .menu-trigger')?.focus({ preventScroll: true })
}

function onColumnsOutside(event: Event) {
  if (!columnsMenuOpen.value) return
  const target = event instanceof FocusEvent ? event.relatedTarget : event.target
  if (!(target instanceof Node) || columnsPopover.value?.contains(target)) return
  closeColumns()
}

const tab = ref<ConnTab>('active')
const viewMode = ref<ViewMode>('details')
const routeFilter = ref<RouteFilter>('all')
const protocolFilter = ref<ConnectionProtocolFilter>('all')
const activeOnly = ref(false)
const quickProcess = ref<string | null>(null)
const quickHost = ref<string | null>(null)
const quickNode = ref<string | null>(null)
const quickRule = ref<string | null>(null)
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
/** Set when the detail sent the user to the logs, so that coming back opens it again. */
const reopenKey = ref<string | null>(null)
useTabMemory('connections', {
  reopenKey, tab, viewMode, routeFilter, protocolFilter, activeOnly, quickProcess, quickHost, quickNode, quickRule,
  query, sortKey, sortDir, aggSortKey, aggSortDir,
})

const isDesktopPlatform = computed(() => !store.isAndroid.value && !store.isIos.value)
const viewModeOptions = computed<{ id: ViewMode; label: string }[]>(() => [
  { id: 'details', label: tr('不分组') },
  { id: 'app', label: tr('应用') },
  { id: 'domain', label: tr('网站') },
  { id: 'node', label: tr('节点') },
  { id: 'rule', label: tr('规则') },
  ...(isDesktopPlatform.value ? [{ id: 'process-tree' as const, label: tr('进程树') }] : []),
])
const groupedByLabel = computed<Record<Exclude<ViewMode, 'details'>, string>>(() => ({
  app: tr('按应用'),
  domain: tr('按网站'),
  node: tr('按节点'),
  rule: tr('按规则'),
  'process-tree': tr('进程树'),
}))

// ── R10: Process Tree & Connection Diagnostics Attribution ──
type ProcessTreeFilterMode = 'all' | 'controlled' | 'cli'
const processTreeFilter = ref<ProcessTreeFilterMode>('all')
const processTreeFilterOptions = computed<{ id: ProcessTreeFilterMode; label: string }[]>(() => [
  { id: 'controlled', label: tr('受控进程') },
  { id: 'cli', label: tr('CLI 与托管') },
  { id: 'all', label: tr('全部活跃') },
])
const processTreeOnlyWithConns = ref(false)
const processTreeLoading = ref(false)
const processTreeData = shallowRef<ProcessTreeSnapshotView | null>(null)
const collapsedTreeKeys = ref<Set<string>>(new Set())
const expandedTreeMetaKeys = ref<Set<string>>(new Set())
const diagData = shallowRef<ConnectionDiagnosticsSnapshotView | null>(null)
const diagLoading = ref(false)
const diagClearing = ref(false)
const diagClearedBeforeId = ref(0)
const diagNowMs = ref(Date.now())
const diagFixing = ref(false)
const diagCodeFilter = ref<string | null>(null)
const diagExpanded = ref(false)
const diagPanelOpen = ref(false)

// Routine policy outcomes (default direct routing, intentional IPv6 block,
// explicit REJECT rules, and routine QUIC->TCP fallback) are not actionable
// connection anomalies and must not spam the top banner.
const ROUTINE_DIAG_CODES = new Set([
  'quic_fallback',
  'unmatched_direct',
  'ipv6_blocked',
  'rule_blocked',
])
// Automatically age out banner anomalies after 2 minutes so anomalies from
// already-closed connections never accumulate forever.
const DIAG_BANNER_TTL_MS = 2 * 60 * 1000
let diagPollTimer: ReturnType<typeof setInterval> | null = null

interface FlatProcessTreeRow {
  key: string
  node: ProcessTreeNodeView
  depth: number
  parentRuleId: string | null
  hasChildren: boolean
  collapsed: boolean
  childCount: number
  isLast: boolean
  ancestorRails: boolean[]
}

function ptNodeKey(node: ProcessTreeNodeView): string {
  return `${node.pid}-${node.creation_time}`
}

function countDescendants(node: ProcessTreeNodeView): number {
  let total = node.children.length
  for (const child of node.children) total += countDescendants(child)
  return total
}

function flattenProcessTree(
  nodes: ProcessTreeNodeView[],
  depth = 0,
  inheritedRuleId: string | null = null,
  ancestorRails: boolean[] = [],
): FlatProcessTreeRow[] {
  const out: FlatProcessTreeRow[] = []
  const collapsedSet = collapsedTreeKeys.value
  for (let i = 0; i < nodes.length; i += 1) {
    const node = nodes[i]!
    const isLast = i === nodes.length - 1
    const key = ptNodeKey(node)
    const hasChildren = node.children.length > 0
    const collapsed = hasChildren && collapsedSet.has(key)
    const parentRuleId = inheritedRuleId ?? node.rule_id
    out.push({
      key,
      node,
      depth,
      parentRuleId,
      hasChildren,
      collapsed,
      childCount: hasChildren ? countDescendants(node) : 0,
      isLast,
      ancestorRails,
    })
    if (hasChildren && !collapsed) {
      const nextRails = depth === 0 ? [] : [...ancestorRails, !isLast]
      out.push(...flattenProcessTree(node.children, depth + 1, node.rule_id ?? inheritedRuleId, nextRails))
    }
  }
  return out
}

const flatProcessTreeRows = computed(() => flattenProcessTree(processTreeData.value?.trees ?? []))

function toggleTreeNode(key: string) {
  const next = new Set(collapsedTreeKeys.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  collapsedTreeKeys.value = next
}

function toggleTreeMeta(key: string) {
  const next = new Set(expandedTreeMetaKeys.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  expandedTreeMetaKeys.value = next
}

function processTreeIcon(node: ProcessTreeNodeView): string | null {
  return store.resolveDesktopAppIcon({
    processName: node.name,
    processPath: node.image_path,
  })
}

function processInitial(name: string): string {
  const stem = name.trim().replace(/\.(exe|app)$/i, '')
  return stem.slice(0, 1).toUpperCase() || '?'
}

function openPtMenu(item: FlatProcessTreeRow, event: MouseEvent) {
  if (ctxMenu.value?.ptRow?.key === item.key) {
    closeContextMenu(true)
    return
  }
  const trigger = event.currentTarget as HTMLElement | null
  const rect = trigger?.getBoundingClientRect()
  const x = rect && (rect.width || rect.height) ? rect.right : event.clientX
  const y = rect && (rect.width || rect.height) ? rect.bottom + 4 : event.clientY
  ctxMenu.value = {
    x,
    y,
    items: ptMenuItems(item),
    ptRow: item,
    label: item.node.name,
    trigger,
  }
}

function ptMenuItems(item: FlatProcessTreeRow): MenuItem[] {
  const items: MenuItem[] = [
    {
      id: 'create-rule',
      label: tr('新建应用规则'),
      icon: 'plus',
      testId: `pt-create-rule-${item.node.pid}`,
    },
  ]
  if (item.parentRuleId) {
    items.push({
      id: 'split-lane',
      label: tr('加入副通道'),
      icon: 'route',
      testId: `pt-split-lane-${item.node.pid}`,
    })
  }
  return items
}

function onPtMenuSelect(item: FlatProcessTreeRow, menuItem: MenuItem) {
  if (menuItem.id === 'create-rule') createAppRuleFromTree(item.node)
  else if (menuItem.id === 'split-lane') addSplitLaneFromTree(item.node, item.parentRuleId)
}

function primaryFixIndex(actions: readonly DiagnosticFixAction[]): number {
  const explicit = actions.findIndex((item) => item.primary)
  return explicit >= 0 ? explicit : 0
}

function collectConnTargetKeys(rows: readonly ConnectionRow[]): Set<string> {
  const keys = new Set<string>()
  for (const conn of rows) {
    const host = (conn.host || '').trim().toLowerCase()
    const dest = (conn.destination || '').trim().toLowerCase()
    if (dest) keys.add(dest)
    if (host) {
      keys.add(host)
      const portIdx = dest.lastIndexOf(':')
      if (portIdx > 0 && !dest.slice(portIdx + 1).includes(']')) {
        keys.add(`${host}${dest.slice(portIdx)}`)
      }
    }
  }
  return keys
}

const diagReadOnly = computed(() => tab.value === 'closed')
const diagEvents = computed(() => {
  if (tab.value !== 'active') return []
  const cutoff = diagNowMs.value - DIAG_BANNER_TTL_MS
  const activeTargets = collectConnTargetKeys(snap.value.connections)
  const closedTargets = collectConnTargetKeys(store.closedConnections.value)
  const seen = new Set<string>()
  const out = []
  for (const ev of diagData.value?.events ?? []) {
    if (!ev.diagnosticCode || ev.id <= diagClearedBeforeId.value) continue
    if (ROUTINE_DIAG_CODES.has(ev.diagnosticCode)) continue
    if (ev.timestampMs > 0 && ev.timestampMs < cutoff) continue
    const targetHost = (ev.sniffHost || ev.host || ev.destinationIp || '').trim().toLowerCase()
    const targetKey = targetHost
      ? ev.destinationPort > 0
        ? `${targetHost}:${ev.destinationPort}`
        : targetHost
      : ''
    // Skip events whose connection is already closed and no longer active.
    const isClosed = (targetKey && closedTargets.has(targetKey)) || (targetHost && closedTargets.has(targetHost))
    const isActive = (targetKey && activeTargets.has(targetKey)) || (targetHost && activeTargets.has(targetHost))
    if (isClosed && !isActive) continue
    const dedupKey = `${ev.diagnosticCode}|${targetKey}|${(ev.processName || '').toLowerCase()}|${ev.inboundName}`
    if (seen.has(dedupKey)) continue
    seen.add(dedupKey)
    out.push(ev)
  }
  return out
})
const diagIssueEvents = computed(() => diagEvents.value)
const diagQuicCount = computed(() => 0)
const diagErrorCount = computed(() =>
  diagIssueEvents.value.filter((ev) => ev.attribution.severity === 'error').length,
)
const diagBarTone = computed<'error' | 'warning' | 'calm'>(() => {
  if (diagErrorCount.value > 0) return 'error'
  if (diagIssueEvents.value.length > 0) return 'warning'
  return 'calm'
})
const diagCodeSummary = computed(() => {
  const map = new Map<string, { code: string; title: string; severity: string; count: number }>()
  for (const ev of diagEvents.value) {
    const existing = map.get(ev.diagnosticCode)
    if (existing) {
      existing.count += 1
    } else {
      map.set(ev.diagnosticCode, {
        code: ev.diagnosticCode,
        title: diagText(ev.attribution.titleKey) || ev.diagnosticCode,
        severity: ev.attribution.severity,
        count: 1,
      })
    }
  }
  return Array.from(map.values())
})
const filteredDiagEvents = computed(() =>
  diagCodeFilter.value
    ? diagEvents.value.filter((ev) => ev.diagnosticCode === diagCodeFilter.value)
    : diagEvents.value,
)
const visibleDiagEvents = computed(() =>
  diagExpanded.value ? filteredDiagEvents.value : filteredDiagEvents.value.slice(0, 3),
)

watch(diagCodeSummary, (items) => {
  if (diagCodeFilter.value && !items.some((item) => item.code === diagCodeFilter.value)) {
    diagCodeFilter.value = null
  }
})

async function refreshProcessTree() {
  if (!isDesktopPlatform.value) return
  processTreeLoading.value = true
  try {
    processTreeData.value = await store.fetchProcessTree(
      processTreeFilter.value === 'all' ? null : processTreeFilter.value,
      processTreeOnlyWithConns.value,
    )
  } finally {
    processTreeLoading.value = false
  }
}

async function refreshConnectionDiagnostics(readOnly = diagReadOnly.value) {
  diagNowMs.value = Date.now()
  if (!snap.value.kernel_running) {
    diagData.value = null
    return
  }
  diagLoading.value = true
  try {
    const next = await store.fetchConnectionDiagnostics({ limit: 200, readOnly })
    diagNowMs.value = Date.now()
    if (next && diagClearedBeforeId.value > 0) {
      const maxId = next.events.reduce((max, ev) => Math.max(max, ev.id), 0)
      if (maxId > 0 && maxId < diagClearedBeforeId.value) {
        // Kernel restarted with fresh event IDs starting from 1.
        diagClearedBeforeId.value = 0
      }
    }
    diagData.value = next
  } finally {
    diagLoading.value = false
  }
}

async function clearConnectionDiagnostics() {
  if (diagClearing.value || !diagEvents.value.length) return
  diagClearing.value = true
  const maxId = diagEvents.value.reduce((max, ev) => Math.max(max, ev.id), diagClearedBeforeId.value)
  diagClearedBeforeId.value = maxId
  diagCodeFilter.value = null
  diagExpanded.value = false
  diagPanelOpen.value = false
  if (diagData.value) {
    diagData.value = {
      ...diagData.value,
      events: [],
      total: 0,
    }
  }
  try {
    await store.clearConnectionDiagnostics()
    store.toast(tr('已清理连接异常记录'), 'success')
  } finally {
    diagClearing.value = false
  }
}

watch(
  [viewMode, processTreeFilter, processTreeOnlyWithConns, () => snap.value.kernel_running],
  ([mode]) => {
    if (mode === 'process-tree') {
      void store.ensureDesktopAppIcons()
      void refreshProcessTree()
    }
  },
  { immediate: true },
)

watch(
  () => snap.value.connections,
  () => {
    diagNowMs.value = Date.now()
  },
)

watch(
  [() => snap.value.kernel_running, tab],
  ([running, currentTab]) => {
    if (running) {
      void refreshConnectionDiagnostics(currentTab === 'closed')
    } else {
      diagData.value = null
      diagClearedBeforeId.value = 0
      diagPanelOpen.value = false
    }
  },
  { immediate: true },
)

function diagEventTarget(ev: {
  sniffHost?: string | null
  host: string
  destinationIp?: string | null
  destinationPort: number
}): string {
  const host = (ev.sniffHost || ev.host || '').trim()
  if (host) return ev.destinationPort > 0 ? `${host}:${ev.destinationPort}` : host
  const ip = (ev.destinationIp || '').trim()
  if (!ip) return ''
  if (ev.destinationPort > 0) {
    return ip.includes(':') ? `[${ip}]:${ev.destinationPort}` : `${ip}:${ev.destinationPort}`
  }
  return ip
}

function matchOriginLabel(origin: string | null | undefined): string {
  switch ((origin ?? '').toLowerCase()) {
    case 'direct':
      return tr('直接命中')
    case 'parent':
      return tr('父进程继承')
    case 'tombstone':
      return tr('父进程已退出 · 规则延续')
    case 'job':
      return tr('父进程继承')
    case 'cli':
      return tr('CLI 会话')
    case 'shim':
      return tr('命令托管')
    case 'default':
      return tr('默认策略')
    default:
      return origin || tr('直接命中')
  }
}

function diagText(key: string): string {
  if (!key) return ''
  return t(key as MessageKey)
}

function filterProcessFromTree(procName: string) {
  quickProcess.value = procName
  viewMode.value = 'details'
}

function createAppRuleFromTree(node: ProcessTreeNodeView) {
  store.openAppRuleAction({
    mode: 'create',
    processName: node.name,
    processPath: node.image_path,
  })
}

function addSplitLaneFromTree(node: ProcessTreeNodeView, parentRuleId: string | null) {
  if (!parentRuleId) return
  store.openAppRuleAction({
    mode: 'split_lane',
    ruleId: parentRuleId,
    processName: node.name,
    host: node.top_domains[0]?.[0] ?? null,
  })
}

function inferClientAttribution(
  row: ConnectionRow,
  readOnly: boolean,
): ConnectionDiagnosticAttribution | null {
  const outbound = row.outbound.trim().toUpperCase()
  const rule = row.rule.trim().toUpperCase()
  if (outbound === 'REJECT' || outbound === 'REJECT-DROP') {
    const isGuard = rule.includes('EXITGUARD') || rule.includes('CIRCUIT')
    if (isGuard) {
      return {
        code: 'exit_guard_blocked',
        severity: 'error',
        titleKey: 'connections.diag.exit_guard_blocked.title',
        descriptionKey: 'connections.diag.exit_guard_blocked.desc',
        readOnly,
        fixActions: readOnly
          ? []
          : [
              {
                action: 'adopt_exit_guard_baseline',
                labelKey: 'connections.fix.adopt_exit_guard_baseline',
                primary: true,
                params: {
                  ...(row.appRuleId ? { ruleId: row.appRuleId } : {}),
                  ...(row.inboundName ? { inboundName: row.inboundName } : {}),
                  ...(row.chains.at(-1) ? { group: row.chains.at(-1)! } : {}),
                },
              },
              {
                action: 'pause_exit_guard_30m',
                labelKey: 'connections.fix.pause_exit_guard_30m',
                primary: false,
                params: {
                  ...(row.appRuleId ? { ruleId: row.appRuleId } : {}),
                  ...(row.inboundName ? { inboundName: row.inboundName } : {}),
                  ...(row.chains.at(-1) ? { group: row.chains.at(-1)! } : {}),
                },
              },
            ],
      }
    }
    return {
      code: 'rule_blocked',
      severity: 'warning',
      titleKey: 'connections.diag.rule_blocked.title',
      descriptionKey: 'connections.diag.rule_blocked.desc',
      readOnly,
      fixActions: readOnly || !row.appRuleId
        ? []
        : [
            {
              action: 'edit_app_rule',
              labelKey: 'connections.fix.edit_app_rule',
              primary: true,
              params: { ruleId: row.appRuleId },
            },
          ],
    }
  }
  if (
    outbound === 'DIRECT' &&
    (rule === 'MATCH' || rule === 'FINAL' || row.matchOrigin === 'default') &&
    (row.process || row.processPath)
  ) {
    return {
      code: 'unmatched_direct',
      severity: 'info',
      titleKey: 'connections.diag.unmatched_direct.title',
      descriptionKey: 'connections.diag.unmatched_direct.desc',
      readOnly,
      fixActions: readOnly
        ? []
        : [
            {
              action: 'create_app_rule',
              labelKey: 'connections.fix.create_app_rule',
              primary: true,
              params: {
                ...(row.process ? { processName: processBasename(row.process) } : {}),
                ...(row.processPath ? { processPath: row.processPath } : {}),
                ...(row.host ? { host: row.host } : {}),
              },
            },
          ],
    }
  }
  return null
}

function findMatchingExitGuardRule(params: Record<string, string>) {
  return store.exitGuard.value.config.rules.find((r) => {
    if (params.ruleId && r.scope.kind === 'app_rule' && r.scope.rule_id === params.ruleId) {
      return true
    }
    if (
      params.inboundName &&
      ((r.scope.kind === 'inbound' && r.scope.inbound_name === params.inboundName) ||
        (r.scope.kind === 'app_rule' && r.scope.inbound_name === params.inboundName))
    ) {
      return true
    }
    if (
      params.group &&
      ((r.scope.kind === 'group' && r.scope.group === params.group) ||
        ((r.scope.kind === 'app_rule' || r.scope.kind === 'inbound') && r.scope.group === params.group))
    ) {
      return true
    }
    return false
  })
}

async function runDiagnosticFix(action: DiagnosticFixAction, readOnly = false) {
  if (diagFixing.value || readOnly) return
  diagFixing.value = true
  try {
    const params = action.params ?? {}
    switch (action.action) {
      case 'allow_rule_quic': {
        const ruleId = params.ruleId
        if (!ruleId) break
        const next = JSON.parse(JSON.stringify(store.appRouting.value))
        const target = next.rules.find((r: { id: string }) => r.id === ruleId)
        if (target) {
          target.allow_quic = true
          await store.setAppRouting(next)
        }
        break
      }
      case 'disable_ipv6_block': {
        await store.saveSettings({
          dns: { ...snap.value.settings.dns, block_ipv6: false },
        })
        break
      }
      case 'disable_dns_fail_closed': {
        await store.saveSettings({
          dns: { ...snap.value.settings.dns, fail_closed: false },
        })
        break
      }
      case 'start_kernel': {
        await store.connect()
        break
      }
      case 'adopt_exit_guard_baseline': {
        const guardRule =
          findMatchingExitGuardRule(params) ?? store.exitGuard.value.config.rules[0]
        if (guardRule) await store.exitGuardAdoptBaseline(guardRule.id)
        else store.go({ page: 'diagnostics' })
        break
      }
      case 'pause_exit_guard_30m': {
        const guardRule = findMatchingExitGuardRule(params)
        await store.exitGuardPause(guardRule?.id ?? null, 1800)
        break
      }
      case 'create_app_rule': {
        store.openAppRuleAction({
          mode: 'create',
          processName: params.processName ?? null,
          processPath: params.processPath ?? null,
          allowQuic: params.allowQuic === 'true' ? true : null,
        })
        break
      }
      case 'add_to_split_lane': {
        store.openAppRuleAction({
          mode: 'split_lane',
          ruleId: params.ruleId ?? null,
          processName: params.processName ?? null,
          host: params.host ?? null,
        })
        break
      }
      case 'edit_app_rule': {
        store.openAppRuleAction({
          mode: 'edit',
          ruleId: params.ruleId ?? null,
        })
        break
      }
      case 'rebind_target': {
        if (params.ruleId) {
          store.openAppRuleAction({ mode: 'edit', ruleId: params.ruleId })
        } else if (params.inboundName) {
          store.openSettings('developer', 'custom-inbounds')
        } else if (params.group) {
          store.go('proxies', params.group)
        } else {
          store.openSettings('developer', 'custom-inbounds')
        }
        break
      }
      case 'open_dns_settings': {
        store.openSettings('dns')
        break
      }
      case 'open_kill_switch_settings': {
        store.openSettings('tun')
        break
      }
    }
    if (snap.value.kernel_running) {
      void refreshConnectionDiagnostics(diagReadOnly.value)
    }
  } finally {
    diagFixing.value = false
  }
}

/** The activity page keeps search and filters in its header; `null` when this view stands alone. */
const toolbarHost = inject<Ref<HTMLElement | null> | null>('activityToolbar', null)
const backActions = inject<Ref<HTMLElement | null> | null>('mobileBackActions', null)
const columnsAvailable = computed(() => !props.compact && viewMode.value === 'details')
let releaseColumnsLayer: (() => void) | null = null
watch(columnsAvailable, (available) => {
  if (!available) columnsMenuOpen.value = false
})
watch(columnsPopover, (panel) => {
  releaseColumnsLayer?.()
  releaseColumnsLayer = panel ? registerLayer(() => closeColumns(true)) : null
  panel?.querySelector<HTMLElement>('input')?.focus({ preventScroll: true })
}, { flush: 'post' })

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
const frozenUpSpeed = ref(0)
const frozenDownSpeed = ref(0)
const selecting = ref<string | null>(null)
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
const confirmFromBatch = ref(false)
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
  frozenUpSpeed.value = liveTotalSpeed.value.up
  frozenDownSpeed.value = liveTotalSpeed.value.down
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

const queryClauses = computed(() => parseConnectionQuery(query.value))
const highlightQuery = computed(() =>
  queryClauses.value
    .filter((clause) => !clause.negated && !clause.regex && clause.text)
    .map((clause) => clause.text)
    .join(' '),
)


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

interface RouteOverviewSegment {
  route: Exclude<RouteFilter, 'all'>
  label: string
  count: number
  bytes: number
  share: number
}

interface RouteOverviewChip {
  kind: 'node' | 'app'
  name: string
  count: number
  bytes: number
}

const showRouteOverview = computed(
  () => snap.value.connected && tab.value === 'active' && activeSourceRows.value.length > 0,
)

const routeOverview = computed(() => {
  const list = activeSourceRows.value
  const totalCount = list.length
  if (!totalCount) {
    return { totalCount: 0, totalBytes: 0, segments: [] as RouteOverviewSegment[], chips: [] as RouteOverviewChip[] }
  }
  const routeStats: Record<Exclude<RouteFilter, 'all'>, { count: number; bytes: number }> = {
    proxy: { count: 0, bytes: 0 },
    direct: { count: 0, bytes: 0 },
    reject: { count: 0, bytes: 0 },
  }
  const nodeStats = new Map<string, { count: number; bytes: number }>()
  const appStats = new Map<string, { count: number; bytes: number }>()
  let totalBytes = 0

  for (const row of list) {
    const bytes = row.download + row.upload
    totalBytes += bytes
    const route = connectionRoute(row)
    routeStats[route].count += 1
    routeStats[route].bytes += bytes

    if (route === 'proxy') {
      const node = exitNodeOf(row)
      if (node && node.toUpperCase() !== 'DIRECT' && !rejectedPolicies.has(node.toUpperCase())) {
        const prev = nodeStats.get(node)
        if (prev) {
          prev.count += 1
          prev.bytes += bytes
        } else {
          nodeStats.set(node, { count: 1, bytes })
        }
      }
    }
    const app = processBasename(row.process).trim()
    if (app) {
      const prev = appStats.get(app)
      if (prev) {
        prev.count += 1
        prev.bytes += bytes
      } else {
        appStats.set(app, { count: 1, bytes })
      }
    }
  }

  const rawSegments: Array<{ route: Exclude<RouteFilter, 'all'>; label: string; count: number; bytes: number }> = [
    { route: 'proxy' as const, label: tr('代理 {0}', { 0: '' }).trim(), ...routeStats.proxy },
    { route: 'direct' as const, label: tr('直连 {0}', { 0: '' }).trim(), ...routeStats.direct },
    { route: 'reject' as const, label: tr('拦截 {0}', { 0: '' }).trim(), ...routeStats.reject },
  ].filter((seg) => seg.count > 0 || routeFilter.value === seg.route)

  const nonZeroCount = rawSegments.filter((seg) => seg.count > 0).length
  let assigned = 0
  let nonZeroSeen = 0
  const segments: RouteOverviewSegment[] = rawSegments.map((seg) => {
    if (seg.count === 0) return { ...seg, share: 0 }
    nonZeroSeen += 1
    const share =
      nonZeroSeen === nonZeroCount
        ? Math.max(0, 100 - assigned)
        : Math.round((seg.count / totalCount) * 100)
    assigned += share
    return { ...seg, share }
  })

  const sortBucket = (a: [string, { count: number; bytes: number }], b: [string, { count: number; bytes: number }]) =>
    b[1].count - a[1].count || b[1].bytes - a[1].bytes || compareText(a[0], b[0])

  const topNodes: RouteOverviewChip[] = [...nodeStats.entries()]
    .sort(sortBucket)
    .slice(0, 2)
    .map(([name, stat]) => ({ kind: 'node', name, count: stat.count, bytes: stat.bytes }))

  const appLimit = Math.max(1, 3 - topNodes.length)
  const topApps: RouteOverviewChip[] = [...appStats.entries()]
    .sort(sortBucket)
    .slice(0, appLimit)
    .map(([name, stat]) => ({ kind: 'app', name, count: stat.count, bytes: stat.bytes }))

  const chips: RouteOverviewChip[] = [...topNodes, ...topApps].slice(0, 3)

  return { totalCount, totalBytes, segments, chips }
})

function toggleOverviewRoute(route: Exclude<RouteFilter, 'all'>) {
  routeFilter.value = routeFilter.value === route ? 'all' : route
}

function toggleOverviewChip(chip: RouteOverviewChip) {
  if (chip.kind === 'node') {
    quickNode.value = quickNode.value === chip.name ? null : chip.name
  } else {
    quickProcess.value = quickProcess.value === chip.name ? null : chip.name
  }
}

function isOverviewChipActive(chip: RouteOverviewChip): boolean {
  return chip.kind === 'node' ? quickNode.value === chip.name : quickProcess.value === chip.name
}

const routeOptions = computed<{ id: RouteFilter; label: string }[]>(() => [
  { id: 'all', label: tr('全部') },
  { id: 'proxy', label: tr('代理 {0}', { 0: '' }).trim() },
  { id: 'direct', label: tr('直连 {0}', { 0: '' }).trim() },
  { id: 'reject', label: tr('拦截 {0}', { 0: '' }).trim() },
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
    routeFilter.value !== 'all' ||
    protocolFilter.value !== 'all' ||
    (tab.value === 'active' && activeOnly.value) ||
    quickProcess.value !== null ||
    quickHost.value !== null ||
    quickNode.value !== null ||
    quickRule.value !== null,
)

const quickFilterCount = computed(() => {
  let count = 0
  if (routeFilter.value !== 'all') count += 1
  if (protocolFilter.value !== 'all') count += 1
  if (tab.value === 'active' && activeOnly.value) count += 1
  if (quickProcess.value !== null) count += 1
  if (quickHost.value !== null) count += 1
  if (quickNode.value !== null) count += 1
  if (quickRule.value !== null) count += 1
  return count
})

const isFiltered = computed(
  () => Boolean(query.value.trim()) || hasQuickFilter.value,
)

/** What differs from the plain list of active connections, wherever it is chosen. */
const filterBadgeCount = computed(
  () => quickFilterCount.value + (viewMode.value !== 'details' ? 1 : 0) + (tab.value === 'closed' ? 1 : 0),
)

interface ActiveFilterChip {
  id: string
  label: string
  clear: () => void
}

const activeFilterChips = computed<ActiveFilterChip[]>(() => {
  const chips: ActiveFilterChip[] = []
  if (tab.value === 'closed') {
    chips.push({ id: 'scope', label: tr('已关闭 {0}', { 0: '' }).trim(), clear: () => setTab('active') })
  }
  if (viewMode.value !== 'details') {
    chips.push({
      id: 'view-mode',
      label: groupedByLabel.value[viewMode.value],
      clear: () => {
        viewMode.value = 'details'
      },
    })
  }
  if (routeFilter.value !== 'all') {
    chips.push({
      id: 'route',
      label: routeOptions.value.find((item) => item.id === routeFilter.value)?.label ?? '',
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
  if (quickNode.value !== null) {
    chips.push({
      id: 'node',
      label: `${tr('节点')}: ${quickNode.value}`,
      clear: () => {
        quickNode.value = null
      },
    })
  }
  if (quickRule.value !== null) {
    chips.push({
      id: 'rule',
      label: `${tr('规则')}: ${quickRule.value}`,
      clear: () => {
        quickRule.value = null
      },
    })
  }
  // The open desktop drawer already marks every choice it offers.
  if (!props.compact && filtersOpen.value) return chips.filter(({ id }) => id === 'node' || id === 'rule')
  return chips
})

function exitNodeOf(row: ConnectionRow): string {
  return (row.outbound || hopsOf(row)[hopsOf(row).length - 1] || 'DIRECT').trim()
}

const sortedRows = computed(() => {
  const clauses = queryClauses.value
  const route = routeFilter.value
  const protocol = protocolFilter.value
  const onlyActive = tab.value === 'active' && activeOnly.value
  const proc = quickProcess.value
  const host = quickHost.value
  const node = quickNode.value
  const rule = quickRule.value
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
    if (node && exitNodeOf(row) !== node) return false
    if (rule) {
      const rowRule = row.rule ? ruleText(row) : tr('无规则')
      if (rowRule !== rule) return false
    }
    if (!clauses.length) return true
    return matchesConnectionQuery(
      `${row.host} ${row.destination} ${row.source} ${row.process} ${ruleKindSearchText(row.rule, row.rule_payload)} ${row.rule_payload} ${payloadOf(row)} ${hopsOf(row).join(' ')} ${row.outbound} ${row.network} ${row.conn_type}`,
      clauses,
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
        const started = new Map(list.map((row) => [row, Date.parse(row.start || '0')]))
        list.sort((a, b) => dir * (started.get(b)! - started.get(a)!))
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
  if (mode === 'details' || mode === 'process-tree') return []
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
    } else if (mode === 'domain') {
      const host = (row.host || '').trim()
      const fallback = extractEndpointIp(row.destination)?.ip || row.destination.trim()
      const name = host || fallback || '—'
      hasHost = Boolean(host)
      key = host ? `host:${host}` : `dest:${name}`
      label = name
      filterValue = name
    } else if (mode === 'node') {
      const exit = exitNodeOf(row)
      key = `node:${exit}`
      label = exit
      filterValue = exit
    } else {
      const ruleLbl = row.rule ? ruleText(row) : tr('无规则')
      unknown = !row.rule
      key = `rule:${ruleLbl}`
      label = ruleLbl
      filterValue = ruleLbl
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
  quickProcess.value = null
  quickHost.value = null
  quickNode.value = null
  quickRule.value = null
  if (mode === 'app') {
    quickProcess.value = item.filterValue
  } else if (mode === 'domain') {
    if (item.hasHost) {
      quickHost.value = item.filterValue
    } else {
      query.value = item.filterValue
    }
  } else if (mode === 'node') {
    quickNode.value = item.filterValue
  } else if (mode === 'rule') {
    quickRule.value = item.filterValue
  }
}

const aggColumnHeader = computed(() => {
  if (viewMode.value === 'app') return tr('应用')
  if (viewMode.value === 'domain') return tr('网站')
  if (viewMode.value === 'node') return tr('节点 / 出站')
  return tr('规则')
})

function toggleBatchMode() {
  batchMode.value = !batchMode.value
  if (!batchMode.value) selectedConnIds.value = new Set()
}

function toggleSelectConn(id: string) {
  if (!id) return
  const next = new Set(selectedConnIds.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  selectedConnIds.value = next
}

const selectableRowIds = computed(() => rows.value.map((r) => r.id).filter(Boolean))
const filteredClosableIds = selectableRowIds
const allVisibleSelected = computed(
  () => selectableRowIds.value.length > 0 && selectableRowIds.value.every((id) => selectedConnIds.value.has(id)),
)

function toggleSelectAllConns() {
  const next = new Set(selectedConnIds.value)
  if (allVisibleSelected.value) {
    selectableRowIds.value.forEach((id) => next.delete(id))
  } else {
    selectableRowIds.value.forEach((id) => next.add(id))
  }
  selectedConnIds.value = next
}

function closeSelectedConnections() {
  const ids = [...selectedConnIds.value].filter(Boolean)
  if (!ids.length) return
  if (ids.length === 1) {
    void executeCloseIds(ids, true)
    return
  }
  confirmIds.value = ids
  confirmCount.value = ids.length
  confirmGroupLabel.value = null
  confirmFromBatch.value = true
  confirmAll.value = true
}

watch(
  [tab, viewMode, () => snap.value.connected],
  ([t, mode, connected]) => {
    if (t !== 'active' || mode !== 'details' || !connected) {
      batchMode.value = false
      selectedConnIds.value = new Set()
    }
  },
)

watch(selectableRowIds, (ids) => {
  if (!selectedConnIds.value.size) return
  const valid = new Set(ids)
  const next = new Set([...selectedConnIds.value].filter((id) => valid.has(id)))
  if (next.size !== selectedConnIds.value.size) selectedConnIds.value = next
})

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
  // The search is about what is going on now, wherever the list was left.
  setTab('active')
  viewMode.value = 'details'
  query.value = target.query
  routeFilter.value = 'all'
  protocolFilter.value = 'all'
  activeOnly.value = false
  quickProcess.value = null
  quickHost.value = null
  quickNode.value = null
  quickRule.value = target.rule ?? null
}

async function restoreReturnContext() {
  const saved = store.connectionReturn.value
  if (!saved) {
    const reopen = reopenKey.value
    reopenKey.value = null
    if (store.diagnosticTarget.value) applyDiagnosticTarget()
    else if (reopen && snap.value.connected) {
      const row = sourceRows.value.find((item) => idOf(item) === reopen) ?? closedRows.value.find((item) => idOf(item) === reopen)
      if (row) openDetail(row)
    }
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

/** Escape and the system back gesture leave the panel before the page. The dialog on narrow windows registers itself. */
const panelOpen = computed(() => splitInspector.value && selecting.value !== null)
function syncInspectorLayer() {
  if (panelOpen.value && !releaseInspectorLayer) {
    releaseInspectorLayer = registerLayer(() => closeDetail())
    document.addEventListener('keydown', onInspectorGlobalKeydown)
  } else if (!panelOpen.value && releaseInspectorLayer) {
    releaseInspectorLayer()
    releaseInspectorLayer = null
    document.removeEventListener('keydown', onInspectorGlobalKeydown)
  }
}

watch(panelOpen, syncInspectorLayer, { flush: 'post' })

onMounted(() => {
  window.addEventListener('resize', onWindowResize)
  document.addEventListener('pointerdown', onColumnsOutside)
  void nextTick(() => restoreReturnContext())
  syncInspectorLayer()
  diagPollTimer = setInterval(() => {
    if (snap.value.kernel_running && tab.value === 'active' && !paused.value && viewMode.value !== 'process-tree') {
      void refreshConnectionDiagnostics(false)
    }
  }, 5000)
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
  window.removeEventListener('resize', onWindowResize)
  document.removeEventListener('pointerdown', onColumnsOutside)
  if (diagPollTimer !== null) {
    clearInterval(diagPollTimer)
    diagPollTimer = null
  }
  releaseColumnsLayer?.()
  releaseColumnsLayer = null
  clearArmedClose()
  flushPendingRevokes()
  cardObserver?.disconnect()
  cardObserver = null
  tableWidthObserver?.disconnect()
  tableWidthObserver = null
  workspaceObserver?.disconnect()
  workspaceObserver = null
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
  tableWidthObserver?.disconnect()
  tableWidthObserver = null
  if (!el) {
    hoverHold.value = false
    hoverOrder.value = []
    tableContainerWidth.value = 0
  } else {
    tableContainerWidth.value = Math.round(el.clientWidth)
    if (typeof ResizeObserver !== 'undefined') {
      tableWidthObserver = new ResizeObserver((entries) => {
        const width = Math.round(entries[0]?.contentRect.width ?? el.clientWidth)
        if (width !== tableContainerWidth.value) tableContainerWidth.value = width
      })
      tableWidthObserver.observe(el)
    }
  }
  table.measure(el)
})
let workspaceObserver: ResizeObserver | null = null
watch(workspace, (el) => {
  workspaceObserver?.disconnect()
  workspaceObserver = null
  if (!el) return
  workspaceWidth.value = Math.round(el.clientWidth)
  if (typeof ResizeObserver === 'undefined') return
  workspaceObserver = new ResizeObserver(() => {
    workspaceWidth.value = Math.round(el.clientWidth)
  })
  workspaceObserver.observe(el)
}, { flush: 'post' })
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
  [query, routeFilter, protocolFilter, activeOnly, quickProcess, quickHost, quickNode, quickRule, sortKey, sortDir, aggSortKey, aggSortDir, tab, viewMode],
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
const liveTotalSpeed = computed(() => {
  let down = 0
  let up = 0
  for (const r of rates.value.values()) {
    down += r.down
    up += r.up
  }
  return {
    down: snap.value.download ?? down,
    up: snap.value.upload ?? up,
  }
})
const displayDownSpeed = computed(() => (paused.value ? frozenDownSpeed.value : liveTotalSpeed.value.down))
const displayUpSpeed = computed(() => (paused.value ? frozenUpSpeed.value : liveTotalSpeed.value.up))
const hiddenRows = computed(() =>
  tab.value === 'active' ? Math.max(0, displayTotal.value - activeSourceRows.value.length) : 0,
)

const tabOptions = computed<{ id: ConnTab; label: string }[]>(() => [
  { id: 'active', label: tr('进行中') },
  { id: 'closed', label: tr('已关闭 {0}', { 0: closedRows.value.length || '' }).trim() },
])

const scopeTotal = computed(() => tab.value === 'active' ? displayTotal.value : closedRows.value.length)
const searchCount = computed(() => isFiltered.value ? `${rows.value.length}/${scopeTotal.value}` : undefined)
const menuInfo = computed<MenuInfo[]>(() => {
  const { proxy, direct, reject } = routeCounts.value
  const info = [{
    id: 'routes',
    text: [tr('代理 {0}', { 0: proxy }), tr('直连 {0}', { 0: direct }), tr('拦截 {0}', { 0: reject })].join(' · '),
  }]
  if (tab.value === 'active') {
    info.push(
      {
        id: 'speed',
        text: `${tr('当前速度')} ↓ ${formatSpeed(displayDownSpeed.value)} ↑ ${formatSpeed(displayUpSpeed.value)}`,
      },
    )
  }
  return info
})

const showToolbar = computed(
  () =>
    snap.value.connected &&
    (snap.value.connections.length > 0 ||
      closedRows.value.length > 0 ||
      paused.value ||
      Boolean(returnNotice.value) ||
      tab.value === 'closed' ||
      Boolean(query.value) ||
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
  ptRow?: FlatProcessTreeRow
  label?: string
  trigger?: HTMLElement | null
  /** Opened from the detail panel, which the way back has to restore. */
  fromDetail?: boolean
} | null>(null)

watch(viewMode, (mode) => {
  if (mode !== 'process-tree' && ctxMenu.value?.ptRow) {
    ctxMenu.value = null
  }
})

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
    quickNode.value = null
    quickRule.value = null
    returnNotice.value = null
    ctxMenu.value = null
    resume()
    frozenRows.value = []
    frozenIds.value = new Set()
    if (selecting.value !== null) {
      selectedLast.value = null
      selecting.value = null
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
function stepSelection(delta: -1 | 1) {
  const list = rows.value
  if (!list.length) return
  const current = selectedIndex.value
  const nextIndex =
    current < 0 ? (delta > 0 ? 0 : list.length - 1) : Math.max(0, Math.min(list.length - 1, current + delta))
  if (nextIndex === current && current >= 0) return
  const target = list[nextIndex]
  if (!target) return
  const fromRow = document.activeElement?.closest('[data-connection-id]')
  openDetail(target)
  // The arrows started on a row: the focus moves along with the selection.
  if (fromRow) void nextTick(() => rowElement(idOf(target))?.focus({ preventScroll: true }))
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
  ]
})

/** "2 分，已下载 86 MB" below the host. */
const detailSubtitle = computed(() => {
  const [down, , lasted] = detailStats.value
  return down && lasted ? tr('{0}，已下载 {1}', { 0: lasted.value, 1: down.value }) : ''
})

/** The matched rule as a sentence; types without a common reading keep the config spelling. */
function ruleSentence(row: ConnectionRow): string {
  if (!row.rule) return tr('内核没有提供规则信息')
  const kind = kindOf(row)
  const payload = payloadOf(row)
  if (!payload && kind !== 'MATCH') return ruleText(row)
  const value = { 0: payload }
  switch (kind) {
    case 'DOMAIN': return tr('域名是 {0}', value)
    case 'DOMAIN-SUFFIX': return tr('域名属于 {0}', value)
    case 'DOMAIN-KEYWORD': return tr('域名包含 {0}', value)
    case 'DOMAIN-WILDCARD':
    case 'DOMAIN-REGEX': return tr('域名符合 {0}', value)
    case 'GEOSITE': return tr('网站分类 {0}', value)
    case 'GEOIP': return /^(lan|private)$/i.test(payload) ? tr('目标是局域网地址') : tr('目标地区 {0}', value)
    case 'IP-CIDR':
    case 'IP-CIDR6': return tr('目标 IP 属于 {0}', value)
    case 'SRC-IP-CIDR': return tr('来源 IP 属于 {0}', value)
    case 'PROCESS-NAME':
    case 'PROCESS-PATH': return tr('应用是 {0}', value)
    case 'DST-PORT': return tr('目标端口 {0}', value)
    case 'RULE-SET': return tr('规则集 {0}', value)
    case 'MATCH': return tr('其他规则都没命中，使用兜底规则')
    default: return ruleText(row)
  }
}

interface DetailEntry {
  label: string
  value: string
  copyValue?: string
  copyToast?: string
  badge?: string
}

/** Everything the three answers above leave out. */
const detail = computed<DetailEntry[]>(() => {
  const row = detailSource.value
  if (!row) return []
  const app = processBasename(row.process)
  const entries: DetailEntry[] = [
    {
      label: tr('目标地址'),
      value: row.destination,
      copyValue: row.destination,
      copyToast: tr('已复制目标地址'),
      badge: detailIsFakeIp.value ? 'Fake-IP' : undefined,
    },
    { label: tr('来源'), value: row.source, copyValue: row.source, copyToast: tr('已复制来源地址') },
    { label: tr('入口'), value: row.inboundName ?? '' },
    { label: tr('网络'), value: `${row.network.toUpperCase() || 'TCP'}${row.conn_type ? ` · ${row.conn_type}` : ''}` },
    { label: tr('进程'), value: app === row.process ? '' : row.process, copyValue: row.process, copyToast: tr('已复制进程名') },
    { label: tr('规则'), value: row.rule ? ruleText(row) : '' },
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

watch(
  [() => detailSource.value?.id ?? null, detailFromClosed],
  ([id, fromClosed]) => {
    if (id) void refreshConnectionDiagnostics(fromClosed)
  },
)

function extractEndpointPort(endpoint: string): number {
  const trimmed = endpoint.trim()
  if (!trimmed) return 0
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']:')
    if (closeIdx > 0) {
      const port = Number.parseInt(trimmed.slice(closeIdx + 2), 10)
      return Number.isInteger(port) && port > 0 ? port : 0
    }
    return 0
  }
  const firstColon = trimmed.indexOf(':')
  const lastColon = trimmed.lastIndexOf(':')
  if (lastColon > 0 && firstColon === lastColon) {
    const port = Number.parseInt(trimmed.slice(lastColon + 1), 10)
    return Number.isInteger(port) && port > 0 ? port : 0
  }
  return 0
}

const detailMatchedEvent = computed(() => {
  const row = detailSource.value
  const events = diagData.value?.events ?? []
  if (!row || !events.length) return null
  const rowHost = row.host.trim().toLowerCase()
  const rowDestIp = extractEndpointIp(row.destination)?.ip?.toLowerCase() ?? ''
  const rowDestPort = extractEndpointPort(row.destination)
  const rowNet = row.network.trim().toLowerCase()
  const rowProc = processBasename(row.process).trim().toLowerCase()
  return (
    events.find((ev) => {
      const evHost = ev.host.trim().toLowerCase()
      const evSniff = (ev.sniffHost ?? '').trim().toLowerCase()
      const evDestIp = (ev.destinationIp ?? '').trim().toLowerCase()
      const hostMatch = Boolean(rowHost && (evHost === rowHost || (evSniff && evSniff === rowHost)))
      const destIpMatch = Boolean(rowDestIp && evDestIp && evDestIp === rowDestIp)
      if (!hostMatch && !destIpMatch) return false

      const evNet = ev.network.trim().toLowerCase()
      if (rowNet && evNet && rowNet !== evNet) return false
      if (rowDestPort > 0 && ev.destinationPort > 0 && rowDestPort !== ev.destinationPort) {
        return false
      }

      if (row.processPid != null && ev.pid != null) {
        return row.processPid === ev.pid
      }
      const evProc = processBasename(ev.processName ?? '').trim().toLowerCase()
      if (rowProc && evProc) {
        return rowProc === evProc
      }
      return true
    }) ?? null
  )
})

const detailAttribution = computed<ConnectionDiagnosticAttribution | null>(() => {
  const row = detailSource.value
  if (!row) return null
  const readOnly = detailFromClosed.value
  if (detailMatchedEvent.value) {
    const attr = detailMatchedEvent.value.attribution
    return readOnly ? { ...attr, readOnly: true, fixActions: [] } : attr
  }
  return inferClientAttribution(row, readOnly)
})

const detailLineage = computed(() => {
  const row = detailSource.value
  if (!row) return []
  if (row.lineage?.length) return row.lineage
  return detailMatchedEvent.value?.lineageChain ?? []
})

/** Same starting point as the rule matcher: the site, else the address, else the app. */
function newRulePrefill(row: ConnectionRow) {
  const ip = extractEndpointIp(row.destination)?.ip ?? extractEndpointIp(row.host)?.ip ?? null
  const group = store.nodeCatalog.value.find(
    (item) => item.kind === 'manual' && !item.hidden && item.name !== 'GLOBAL' && item.name !== LANDING_GROUP_NAME,
  )
  return buildRulePrefill(
    {
      host: dnsDomainOf(row),
      ip: ip && !isFakeIp(ip) ? ip : null,
      process: processBasename(row.process),
      policy: exitNodeOf(row),
    },
    group?.name ?? null,
  )
}

function openNewRule(row: ConnectionRow, fromDetail = false, editRuleId: string | null = null) {
  const prefill = newRulePrefill(row)
  saveReturnContext('rules', fromDetail)
  if (fromDetail) closeDetail(false)
  store.openRulesAction('custom', { prefill, editRuleId })
}

/** The custom rule the connection in the panel matched; the main button edits it instead of adding another (R10). */
const detailRule = shallowRef<VisualRule | null>(null)
let ruleLookup: Promise<void> = Promise.resolve()
const lookupKey = computed(() => {
  const row = selecting.value === null ? null : detailSource.value
  return row ? JSON.stringify([idOf(row), row.rule, row.rule_payload, row.chains.at(-1)]) : null
})
watch(lookupKey, (key) => {
  detailRule.value = null
  const row = detailSource.value
  if (key === null || !row) return
  ruleLookup = store.customRuleOf(row).then((rule) => {
    if (lookupKey.value === key) detailRule.value = rule
  })
}, { immediate: true })

/** Looks the rule up once more: it may have been deleted or changed while the panel was open. */
async function openDetailRule(row: ConnectionRow) {
  const key = lookupKey.value
  await ruleLookup
  const shown = detailRule.value
  const rule = shown && await store.customRuleOf(row)
  if (key === null || lookupKey.value !== key) return
  const same = rule && shown && rule.id === shown.id && rule.rule_type === shown.rule_type && rule.value === shown.value
  if (shown && !same) store.toast(tr('原来的自定义规则已被删除或修改，请新建规则'), 'info')
  openNewRule(row, true, same ? rule.id : null)
}

const logTermOf = (row: ConnectionRow) => dnsDomainOf(row) ?? extractEndpointIp(row.destination)?.ip ?? row.host.trim()

function openConnectionLogs(row: ConnectionRow, fromDetail = false) {
  reopenKey.value = fromDetail ? idOf(row) : null
  store.openLogSearch(logTermOf(row))
}

function openDetail(row: ConnectionRow & { closed_at_ms?: number }) {
  const isClosed = Boolean(row.closed_at_ms) || tab.value === 'closed'
  detailFromClosed.value = isClosed
  selecting.value = idOf(row)
  selectedLast.value = row
  selectedAt.value = row.closed_at_ms ?? Date.now()
  if (!rulePolicies.value.includes(rulePolicy.value)) {
    rulePolicy.value = 'DIRECT'
  }
}

const rowElement = (key: string) => document.querySelector<HTMLElement>(`[data-connection-id="${CSS.escape(key)}"]`)
/** Outlives the selection, so the panel can hand the focus back after it has closed. */
let lastDetailKey: string | null = null

/** Where the focus goes when the row the panel was opened from is gone or scrolled away. */
function detailReturnFocus(): HTMLElement | null {
  if (coarsePointer()) return null
  return (
    (lastDetailKey ? rowElement(lastDetailKey) : null) ??
    document.querySelector<HTMLElement>('[data-testid="connection-search"]') ??
    document.querySelector<HTMLElement>('[data-testid="pause-connections"]')
  )
}

function closeDetail(restoreFocus = true) {
  const closedKey = selecting.value
  lastDetailKey = closedKey
  // The last row stays readable while the sheet slides away.
  selecting.value = null
  detailFromClosed.value = false
  if (!restoreFocus || !closedKey || coarsePointer()) return
  // The panel returns to the row it was opened from; after stepping through the list that is another one.
  void nextTick().then(() => nextTick()).then(() => {
    const active = document.activeElement
    const row = active?.closest('[data-connection-id]')
    if (active && active !== document.body && (!row || row.getAttribute('data-connection-id') === closedKey)) return
    detailReturnFocus()?.focus({ preventScroll: true })
  })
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
  const existing = store.duplicateRuleOf(candidate)
  if (existing) {
    store.toast(tr('规则已存在，未重复添加'), 'info', {
      label: tr('编辑已有规则'),
      onClick: () => store.openRulesAction('custom', { editRuleId: existing.id }),
    })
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

function syncPausedCacheAfterClose(ids: string[] | null, liveConnections: readonly ConnectionRow[]) {
  if (!paused.value) return
  // A paused list keeps its frozen rows; drop the ones the kernel was asked to close.
  const closed = ids ? new Set(ids) : null
  const live = new Set(liveConnections.map((row) => idOf(row)))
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

async function executeCloseIds(ids: string[] | null, clearBatchSelection = false) {
  clearArmedClose()
  const result = await store.closeConnections(ids)
  if (result) {
    syncPausedCacheAfterClose(ids, result.connections)
  }
  if (clearBatchSelection) {
    selectedConnIds.value = new Set()
    if (!rows.value.length) batchMode.value = false
  }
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
  confirmFromBatch.value = false
  confirmAll.value = true
}

function askCloseFiltered() {
  if (tab.value !== 'active' || !isFiltered.value) return
  const ids = filteredClosableIds.value
  if (!ids.length) return
  if (ids.length === 1) {
    void executeCloseIds(ids)
    return
  }
  confirmIds.value = ids
  confirmCount.value = ids.length
  confirmGroupLabel.value = null
  confirmFromBatch.value = false
  confirmAll.value = true
}

function askCloseAggregate(item: AggregatedConnectionRow) {
  if (tab.value !== 'active' || !item.rowIds.length) return
  if (item.rowIds.length === 1) {
    void executeCloseIds([item.rowIds[0]!])
    return
  }
  confirmIds.value = [...item.rowIds]
  confirmCount.value = item.rowIds.length
  confirmGroupLabel.value = item.label
  confirmFromBatch.value = false
  confirmAll.value = true
}

function closeConfirmAll() {
  confirmAll.value = false
  confirmIds.value = null
  confirmGroupLabel.value = null
  confirmFromBatch.value = false
}

async function disconnectAll() {
  const ids = confirmIds.value
  const fromBatch = confirmFromBatch.value
  closeConfirmAll()
  await executeCloseIds(ids, fromBatch)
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
  quickNode.value = null
  quickRule.value = null
}

/** Back to the plain list of active connections. */
function resetList() {
  resetFilters()
  setTab('active')
  viewMode.value = 'details'
}

/** A row can match by a rule that the list does not show; phones then name it. */
function matchedByRule(row: ConnectionRow): boolean {
  const clauses = queryClauses.value
  if (!row.rule || !clauses.length) return false
  const shown = `${row.host} ${row.destination} ${row.source} ${row.process} ${hopsOf(row).join(' ')} ${row.network} ${row.conn_type}`
  return !matchesConnectionQuery(shown, clauses)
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

function quickRuleItems(canAdd: boolean): MenuItem[] {
  if (!canAdd) return []
  const items: MenuItem[] = [
    { id: 'quick-rule-direct', label: 'DIRECT', icon: 'route', testId: 'quick-rule-direct' },
    { id: 'quick-rule-reject', label: 'REJECT', icon: 'shield', testId: 'quick-rule-reject' },
  ]
  if (manualGroupNames.value.length > 0) {
    items.push({
      id: 'quick-rule-proxy',
      label: manualGroupNames.value.length === 1 ? manualGroupNames.value[0]! : tr('走代理组'),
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
  const dnsDomain = dnsDomainOf(row)
  const hasTarget = Boolean(row.host || row.destination)
  const items: MenuItem[] = [{ id: 'detail', label: tr('查看连接详情'), icon: 'info' }]
  if (hasTarget || row.process) items.push({ id: 'new-rule', label: tr('新建规则'), icon: 'plus' })
  if (hasTarget) items.push({ id: 'match-rule', label: tr('查看规则'), icon: 'route' })
  if (hasTarget) items.push({ id: 'find-logs', label: tr('查找日志'), icon: 'terminal' })
  items.push({ id: 'copy-host', label: tr('复制目标主机'), icon: 'copy' })
  if (row.host) items.push({ id: 'filter-host', label: tr('筛选此主机'), icon: 'filter', divider: true })
  if (row.process) {
    items.push({
      id: 'filter-process',
      label: tr('筛选进程「{0}」', { 0: processBasename(row.process) }),
      icon: 'filter',
      divider: !row.host,
    })
  }
  if (dnsDomain) items.push({ id: 'dns-query', label: tr('DNS 查询'), icon: 'locate' })
  if (entry) items.push({ id: 'open-group', label: tr('前往「{0}」', { 0: entry }), icon: 'globe' })
  if (rset) items.push({ id: 'open-ruleset', label: tr('查看规则集「{0}」', { 0: rset }), icon: 'database' })
  items.push({ id: 'traffic-stats', label: tr('查看流量统计'), icon: 'activity' })
  const quick = quickRuleItems(Boolean(ruleCandidateForRow(row, 'DIRECT')))
  if (directRule) {
    quick.push({ id: 'copy-direct', label: tr('复制直连规则 ({0})', { 0: directRule.label }), icon: 'copy' })
    if (snap.value.active_id) quick.push({ id: 'write-direct', label: tr('添加直连覆写'), icon: 'layers' })
  }
  if (quick.length) items.push({ id: 'quick-rules', label: tr('一键添加规则'), icon: 'sparkles', children: quick })
  if (tab.value === 'active' && !row.closed_at_ms) {
    items.push({ id: 'close', label: tr('断开此连接'), icon: 'x', danger: true, divider: true })
  }
  return items
}

/** The panel already offers these as buttons and links. */
const IN_PANEL = new Set(['detail', 'new-rule', 'match-rule', 'find-logs', 'dns-query', 'open-group', 'open-ruleset', 'close'])
function buildDetailActions(row: ConnectionRow & { closed_at_ms?: number }): MenuItem[] {
  // While the main button edits the matched rule, adding another one is in here.
  const items = buildRowActions(row).filter((item) => !IN_PANEL.has(item.id) || (item.id === 'new-rule' && detailRule.value))
  return [
    { id: 'copy-summary', label: tr('复制摘要'), icon: 'copy' },
    ...items,
    { id: 'previous', label: tr('上一条连接'), icon: 'up', badge: props.compact ? undefined : '↑', divider: true, disabled: !inspectorCanPrev.value, reason: '', testId: 'inspector-prev' },
    { id: 'next', label: tr('下一条连接'), icon: 'down', badge: props.compact ? undefined : '↓', disabled: !inspectorCanNext.value, reason: '', testId: 'inspector-next' },
  ]
}

function openDetailMenu(event: MouseEvent) {
  const row = detailSource.value
  const trigger = event.currentTarget as HTMLElement | null
  if (!row || !trigger) return
  const rect = trigger.getBoundingClientRect()
  ctxMenu.value = { x: rect.right, y: rect.bottom + 4, items: buildDetailActions(row), row, trigger, fromDetail: true }
}

function buildAggActions(item: AggregatedConnectionRow): MenuItem[] {
  const quick = quickRuleItems(Boolean(ruleCandidateForAgg(item, 'DIRECT')))
  const items: MenuItem[] = [{ id: 'agg-detail', label: tr('查看明细'), icon: 'list' }]
  if (viewMode.value === 'domain' && item.hasHost && isDomainHost(item.label)) {
    items.push({ id: 'agg-dns', label: tr('DNS 查询'), icon: 'locate' })
  }
  items.push({ id: 'traffic-stats', label: tr('查看流量统计'), icon: 'activity' })
  if (quick.length) items.push({ id: 'quick-rules', label: tr('一键添加规则'), icon: 'sparkles', children: quick })
  if (tab.value === 'active' && item.rowIds.length) {
    items.push({
      id: 'agg-close',
      label: tr('断开该组 {0} 条连接', { 0: item.rowIds.length }),
      icon: 'x',
      danger: true,
      divider: true,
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
  const ptRow = ctxMenu.value?.ptRow
  const fromDetail = Boolean(ctxMenu.value?.fromDetail)
  ctxMenu.value = null
  if (item.id === 'reset-cols') {
    connCols.resetAll()
    return
  }
  if (item.id === 'traffic-stats') {
    store.openTrafficStats()
    return
  }
  if (ptRow) {
    onPtMenuSelect(ptRow, item)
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
  else if (item.id === 'new-rule') openNewRule(row, fromDetail)
  else if (item.id === 'find-logs') openConnectionLogs(row)
  else if (item.id === 'copy-summary') void copySummary()
  else if (item.id === 'previous') stepSelection(-1)
  else if (item.id === 'next') stepSelection(1)
  else if (item.id === 'copy-host') void store.copyText(row.host || row.destination, tr('已复制目标主机'))
  else if (item.id === 'filter-host') filterBy(row.host)
  else if (item.id === 'filter-process') filterBy(row.process)
  else if (item.id === 'match-rule') openConnectionRuleMatch(row, fromDetail)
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
    if (savedPath === '') return
    if (savedPath) {
      store.toast(exportedText(savedPath), 'success')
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

/** Sort choices, including the cumulative totals that have no column of their own; the badge names the current one. */
const sortMenuItem = computed<MenuItem>(() => {
  const grouped = viewMode.value !== 'details'
  const closed = tab.value === 'closed'
  const options: { id: string; label: string }[] = grouped
    ? closed ? AGG_CLOSED_SORTS : AGG_SORTS
    : closed ? CLOSED_SORTS : SORTS
  const labelOf = (item: { id: string; label: string }) =>
    item.id === 'download' ? tr('累计下载') : item.id === 'upload' ? tr('累计上传') : item.label
  const key: string = grouped ? aggSortKey.value : sortKey.value
  const arrow = (grouped ? aggSortDir.value : sortDir.value) === 'asc' ? '↑' : '↓'
  const current = options.find((item) => item.id === key)
  return {
    id: 'sort',
    label: tr('排序方式'),
    icon: 'sort',
    badge: current ? `${labelOf(current)} ${arrow}` : undefined,
    testId: 'connection-sort-menu',
    children: options.map((item) => ({
      id: `sort:${item.id}`,
      label: labelOf(item),
      checked: item.id === key,
      exclusive: true,
      badge: item.id === key ? arrow : undefined,
      testId: `connection-sort-option-${item.id}`,
    })),
  }
})

const moreItems = computed<MenuItem[]>(() => {
  const items: MenuItem[] = []
  // The desktop grouped table sorts by every total from its headers; phone cards have none.
  const sortable = props.compact || viewMode.value === 'details'
  if (sortable) items.push(sortMenuItem.value)
  if (showToolbar.value && columnsAvailable.value) {
    items.push({
      id: 'columns',
      label: tr('显示列'),
      icon: 'sliders',
      badge: `${TOGGLEABLE_COL_ORDER.filter((id) => visibleCols[id]).length + 1}/${ALL_COL_IDS.length}`,
      testId: 'conn-columns-toggle',
    })
  }
  if (tab.value === 'active' && viewMode.value === 'details' && (rows.value.length || batchMode.value)) {
    items.push({
      id: 'batch',
      label: batchMode.value ? tr('退出多选') : tr('多选批量关闭'),
      icon: 'list',
      testId: 'toggle-conn-batch',
    })
  }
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
      divider: items.length > 0,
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
  // Same as a column header: choosing the current key again reverses the order.
  if (item.id.startsWith('sort:')) {
    const key = item.id.slice('sort:'.length)
    if (viewMode.value === 'details') toggleColumnSort(key as SortKey)
    else toggleAggSort(key as AggregateSortKey)
  }
  else if (item.id === 'columns') columnsMenuOpen.value = true
  else if (item.id === 'batch') toggleBatchMode()
  else if (item.id === 'export-csv') void exportCurrentView('csv')
  else if (item.id === 'export-json') void exportCurrentView('json')
  else if (item.id === 'reset-cols') connCols.resetAll()
  else if (item.id === 'clear-closed') confirmClearClosed.value = true
  else if (item.id === 'disconnect-all') askCloseAll()
}

</script>

<template>
  <div class="page connections">
    <Teleport :to="toolbarHost ?? 'body'" :disabled="!toolbarHost">
      <PageToolbar
        v-model="query"
        :hide-search="!showToolbar"
        class="conn-toolbar"
        :class="{ 'is-compact': compact }"
        data-testid="connection-toolbar"
        :placeholder="tr('搜索网站或应用')"
        :search-label="tr('搜索网站、应用、规则或节点。-词 表示排除，/正则/ 按正则匹配')"
        :count="searchCount"
        menu-in-back-bar
        :menu-items="snap.connected ? moreItems : []"
        :menu-info="menuInfo"
        :menu-label="tr('更多操作')"
        search-test-id="connection-search"
        @select="onMore"
      >
        <template #actions>
          <button
            v-if="showToolbar"
            type="button"
            class="btn ghost sm conn-filter-toggle"
            :class="{ active: filterBadgeCount > 0 }"
            :aria-expanded="filtersOpen"
            aria-controls="conn-filter-drawer"
            :aria-label="filtersOpen ? tr('收起快捷筛选') : tr('展开快捷筛选')"
            data-testid="toggle-conn-filters"
            @click="toggleFiltersDrawer"
          >
            <span>{{ tr('筛选') }}</span>
            <span v-if="filterBadgeCount" class="activity-badge" data-testid="conn-quick-filter-badge">{{ filterBadgeCount }}</span>
          </button>
          <Teleport :to="backActions ?? 'body'" :disabled="!backActions">
            <button
              v-if="snap.connected && tab === 'active' && showToolbar"
              type="button"
              class="btn ghost sm"
              :class="{ active: paused, 'mobile-back-pause': compact }"
              :aria-pressed="paused"
              data-testid="pause-connections"
              @click="togglePause"
            >
              <Icon v-if="compact" :name="paused ? 'play' : 'pause'" :size="16" />
              <span>{{ paused ? tr('继续') : tr('暂停') }}</span>
            </button>
          </Teleport>
          <div
            v-if="columnsMenuOpen && columnsAvailable"
            ref="columnsPopover"
            class="conn-columns-popover"
            role="dialog"
            :aria-label="tr('显示列')"
            data-testid="conn-columns-popover"
            @keydown.esc.stop.prevent="closeColumns(true)"
            @focusout="onColumnsOutside"
          >
            <div class="conn-columns-head">
              <strong>{{ tr('显示列') }}</strong>
              <button
                v-if="hasCustomVisibleCols"
                type="button"
                class="link-btn small"
                data-testid="conn-cols-reset-visible"
                @click="resetVisibleCols"
              >{{ tr('恢复默认') }}</button>
            </div>
            <label v-for="colId in TOGGLEABLE_COL_ORDER" :key="colId" class="conn-col-option">
              <input
                type="checkbox"
                :checked="visibleCols[colId]"
                :data-testid="`conn-col-toggle-${colId}`"
                @change="toggleColVisible(colId)"
              />
              <span>{{ COL_LABELS[colId] }}</span>
            </label>
          </div>
        </template>
      </PageToolbar>
    </Teleport>

    <!-- The totals of this session, then what differs from the plain live list. -->
    <div
      v-if="snap.connected || snap.smart_events.length"
      class="conn-state"
      data-testid="conn-session-summary"
    >
      <span v-if="snap.connected" data-testid="conn-session-traffic">
        {{ tr('本次流量') }}
        <span class="conn-session-total"><span aria-hidden="true">↓</span><span class="sr-only">{{ tr('下载') }}</span> {{ formatBytes(displayDown) }}</span>
        <span class="conn-session-total"><span aria-hidden="true">↑</span><span class="sr-only">{{ tr('上传') }}</span> {{ formatBytes(displayUp) }}</span>
      </span>
      <span v-if="snap.connected && tab === 'active' && paused" class="conn-paused" role="status" data-testid="connections-paused-bar">
        {{ tr('列表已暂停于') }} {{ formatClock(pausedAt ?? 0) }}
        <template v-if="newCount">{{ tr('· 已缓存') }} <span data-testid="new-connections">{{ newCount }} {{ tr('条新连接') }}</span></template>
      </span>
      <div
        v-if="showToolbar && activeFilterChips.length"
        class="conn-active-chips"
        role="region"
        :aria-label="tr('筛选')"
        data-testid="conn-active-chips"
      >
        <button
          v-for="chip in activeFilterChips"
          :key="chip.id"
          type="button"
          class="chip-btn conn-active-chip"
          :data-testid="`conn-active-chip-${chip.id}`"
          @click="chip.clear()"
        >
          <span class="conn-quick-label">{{ chip.label }}</span>
          <Icon name="x" :size="12" />
        </button>
        <button
          v-if="compact || !filtersOpen"
          type="button"
          class="link-btn conn-active-reset"
          data-testid="reset-connection-toolbar"
          @click="resetList"
        >
          {{ tr('重置') }}
        </button>
      </div>
      <button
        v-if="snap.connected && tab === 'active' && isFiltered && filteredClosableIds.length > 0"
        type="button"
        class="btn ghost sm conn-disconnect-filtered"
        data-testid="disconnect-filtered-connections"
        @click="askCloseFiltered()"
      >
        <Icon name="x" :size="13" />
        <span>{{ tr('断开筛选结果 ({0})', { 0: filteredClosableIds.length }) }}</span>
      </button>
      <details v-if="snap.smart_events.length" class="smart-events" data-testid="smart-route-events">
        <summary class="smart-events-summary">
          {{ tr('近期 Smart 诊断') }} {{ snap.smart_events.length }}
          <Icon name="chevron-right" :size="12" class="smart-events-chevron" />
        </summary>
        <ul class="smart-events-list">
          <li v-for="(event, index) in snap.smart_events" :key="index" class="smart-event-item">
            <time class="smart-event-time">{{ formatClock(event.time_ms) }}</time>
            <span class="smart-event-text grow">{{ [event.group, event.member, smartDecisionLabel(event.reason, 'reason'), smartDecisionLabel(event.phase, 'phase')].filter(Boolean).join(' · ') }}</span>
            <span v-if="event.count > 1" class="muted smart-event-count">× {{ event.count }}</span>
          </li>
        </ul>
      </details>
    </div>

    <div
      v-if="batchMode && snap.connected && tab === 'active' && viewMode === 'details'"
      class="conn-batch-bar"
      role="region"
      :aria-label="tr('批量关闭连接')"
      data-testid="conn-batch-bar"
    >
      <button
        type="button"
        class="btn ghost sm"
        data-testid="conn-batch-select-all"
        @click="toggleSelectAllConns"
      >
        {{ allVisibleSelected ? tr('取消全选') : tr('全选当前') }}
      </button>
      <span class="muted small tabular" data-testid="conn-batch-count">{{ tr('已选 {0} 条', { 0: selectedConnIds.size }) }}</span>
      <span class="grow" />
      <button
        type="button"
        class="btn danger sm"
        :disabled="selectedConnIds.size === 0"
        data-testid="conn-batch-close"
        @click="closeSelectedConnections"
      >
        <Icon name="x" :size="13" />
        {{ tr('关闭已选') }}
      </button>
      <button
        type="button"
        class="btn ghost sm"
        data-testid="conn-batch-done"
        @click="toggleBatchMode"
      >
        {{ tr('完成') }}
      </button>
    </div>

    <span id="connection-summary" class="sr-only" data-testid="connection-summary">
      <template v-if="!snap.connected">{{ tr('未连接') }}</template>
      <template v-else-if="tab === 'closed'">
        <template v-if="isFiltered">{{ tr('当前筛选 {0} / 共 {1} 条已关闭连接', { 0: rows.length, 1: closedRows.length }) }}</template>
        <template v-else>{{ tr('已记录') }} {{ closedRows.length }} {{ tr('条已关闭连接') }}</template>
      </template>
      <template v-else-if="isFiltered">{{ tr('当前筛选 {0} / 共 {1} 条活动连接', { 0: rows.length, 1: displayTotal }) }}</template>
      <template v-else>{{ displayTotal }} {{ tr('个活动连接') }}</template>
    </span>

    <div
      v-if="!compact && showToolbar && filtersOpen"
      id="conn-filter-drawer"
      class="conn-filter-drawer"
      role="region"
      :aria-label="tr('快捷筛选')"
      data-testid="conn-filter-drawer"
    >
      <div class="conn-quick-row">
        <div class="conn-quick-group" data-testid="connection-scope">
          <span class="drawer-row-label" aria-hidden="true">{{ tr('范围') }}</span>
          <Segmented
            :model-value="tab"
            :options="tabOptions"
            size="sm"
            :label="tr('连接范围')"
            aria-describedby="connection-summary"
            data-testid="connection-tab"
            @update:model-value="setTab"
          />
        </div>
        <div class="conn-quick-group">
          <span class="drawer-row-label" aria-hidden="true">{{ tr('分组') }}</span>
          <Segmented
            v-model="viewMode"
            :options="viewModeOptions"
            size="sm"
            :label="tr('查看方式')"
            data-testid="connection-view-mode"
          />
        </div>
        <div class="conn-quick-group">
          <span class="drawer-row-label" aria-hidden="true">{{ tr('出站') }}</span>
          <Segmented
            v-model="routeFilter"
            :options="routeOptions"
            size="sm"
            :label="tr('出站分流筛选')"
            data-testid="connection-route-filter"
          />
        </div>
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
          <span class="drawer-row-label">{{ tr('应用') }}</span>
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
          <span class="drawer-row-label">{{ tr('网站') }}</span>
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
          class="link-btn conn-quick-reset"
          data-testid="reset-conn-quick-filters"
          @click="resetFilters"
        >
          {{ tr('重置筛选') }}
        </button>
      </div>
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

    <p
      v-if="snap.connected && !snap.connections_error && hiddenRows && activeSourceRows.length"
      class="small muted conn-slice-notice"
      role="status"
      :data-testid="viewMode === 'details' ? 'connection-slice-notice' : 'aggregate-slice-notice'"
    >
      {{ tr('内核仅返回前 {0} 条连接，共 {1} 条', { 0: activeSourceRows.length, 1: displayTotal }) }}
    </p>

    <section
      v-if="showRouteOverview"
      class="conn-route-overview"
      role="region"
      :aria-label="tr('实时分流占比')"
      data-testid="conn-route-overview"
    >
      <div class="conn-overview-top">
        <div class="conn-overview-legend" role="group" :aria-label="tr('出站分流占比')">
          <button
            v-for="seg in routeOverview.segments"
            :key="seg.route"
            type="button"
            class="conn-overview-stat"
            :class="[`is-${seg.route}`, { active: routeFilter === seg.route, dimmed: routeFilter !== 'all' && routeFilter !== seg.route }]"
            :aria-pressed="routeFilter === seg.route"
            :data-testid="`conn-overview-route-${seg.route}`"
            :data-share="seg.share"
            @click="toggleOverviewRoute(seg.route)"
          >
            <span class="conn-overview-dot" aria-hidden="true" />
            <span class="conn-overview-label">{{ seg.label }}</span>
            <span class="conn-overview-metric tabular">{{ seg.count }} ({{ seg.share }}%)</span>
            <span class="conn-overview-bytes tabular">{{ formatBytes(seg.bytes) }}</span>
          </button>
        </div>
        <div
          v-if="routeOverview.chips.length"
          class="conn-overview-chips"
          role="group"
          :aria-label="tr('活跃节点与应用')"
        >
          <button
            v-for="chip in routeOverview.chips"
            :key="`${chip.kind}:${chip.name}`"
            type="button"
            class="chip-btn conn-overview-chip"
            :class="{ active: isOverviewChipActive(chip) }"
            :aria-pressed="isOverviewChipActive(chip)"
            :data-testid="`conn-overview-chip-${chip.kind}-${chip.name}`"
            :title="`${chip.name} · ${chip.count} · ${formatBytes(chip.bytes)}`"
            @click="toggleOverviewChip(chip)"
          >
            <Icon :name="chip.kind === 'node' ? 'globe' : 'apps'" :size="12" />
            <span class="conn-quick-label">{{ chip.name }}</span>
            <span class="proxy-quick-count tabular">{{ chip.count }}</span>
          </button>
        </div>
      </div>
      <div class="conn-overview-bar" :aria-label="tr('分流比例条')">
        <button
          v-for="seg in routeOverview.segments.filter((s) => s.count > 0)"
          :key="seg.route"
          type="button"
          tabindex="-1"
          class="conn-overview-seg"
          :class="[`is-${seg.route}`, { active: routeFilter === seg.route, dimmed: routeFilter !== 'all' && routeFilter !== seg.route }]"
          :style="{ width: `${seg.share}%` }"
          :title="`${seg.label} ${seg.count} (${seg.share}%) · ${formatBytes(seg.bytes)}`"
          :data-testid="`conn-overview-bar-${seg.route}`"
          :data-share="seg.share"
          @click="toggleOverviewRoute(seg.route)"
        />
      </div>
    </section>

    <section
      v-if="viewMode !== 'process-tree' && snap.kernel_running && diagEvents.length"
      class="conn-diag-feed"
      :class="[diagBarTone, { open: diagPanelOpen }]"
      role="region"
      :aria-label="tr('连接异常诊断')"
      data-testid="conn-diagnostics-panel"
    >
      <header class="conn-diag-bar">
        <div class="conn-diag-bar-summary min0">
          <Icon
            :name="diagIssueEvents.length ? 'alert' : 'info'"
            :size="14"
            class="conn-diag-bar-icon"
            :class="diagBarTone"
          />
          <template v-if="diagIssueEvents.length">
            <strong class="conn-diag-bar-lead">{{ tr('发现 {0} 条连接异常', { 0: diagIssueEvents.length }) }}</strong>
            <span v-if="diagQuicCount" class="conn-diag-bar-sub">
              · {{ tr('含 {0} 条 QUIC 自动回退', { 0: diagQuicCount }) }}
            </span>
          </template>
          <span v-else class="conn-diag-bar-calm">
            {{ tr('{0} 条常规 QUIC 自动回退', { 0: diagQuicCount }) }}
          </span>
          <span v-if="diagReadOnly" class="conn-diag-bar-sub">· {{ tr('历史只读') }}</span>
        </div>
        <div class="conn-diag-bar-actions">
          <button
            v-if="diagPanelOpen"
            type="button"
            class="btn ghost sm"
            :disabled="diagLoading"
            data-testid="conn-diag-refresh"
            @click="refreshConnectionDiagnostics(diagReadOnly)"
          >
            {{ diagLoading ? tr('刷新中…') : tr('刷新') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            :disabled="diagClearing"
            data-testid="conn-diag-clear"
            @click="clearConnectionDiagnostics"
          >
            {{ tr('清理') }}
          </button>
          <button
            type="button"
            class="btn ghost sm conn-diag-toggle-btn"
            :aria-expanded="diagPanelOpen"
            data-testid="conn-diag-toggle"
            @click="diagPanelOpen = !diagPanelOpen"
          >
            <span>{{ diagPanelOpen ? tr('收起详情') : tr('查看详情') }}</span>
            <Icon name="chevron-right" :size="13" class="conn-diag-chevron" :class="{ open: diagPanelOpen }" />
          </button>
        </div>
      </header>

      <div v-if="diagPanelOpen" class="conn-diag-drawer" data-testid="conn-diag-drawer">
        <div v-if="diagCodeSummary.length > 1" class="conn-diag-feed-chips" role="group" :aria-label="tr('按异常原因筛选')">
          <button
            v-for="item in diagCodeSummary"
            :key="item.code"
            type="button"
            class="chip-btn conn-diag-chip"
            :class="[item.severity, { active: diagCodeFilter === item.code }]"
            :aria-pressed="diagCodeFilter === item.code"
            :data-testid="`conn-diag-code-${item.code}`"
            @click="diagCodeFilter = diagCodeFilter === item.code ? null : item.code"
          >
            <span>{{ item.title }}</span>
            <span class="proxy-quick-count tabular">{{ item.count }}</span>
          </button>
        </div>

        <div class="conn-diag-feed-list">
          <div
            v-for="ev in visibleDiagEvents"
            :key="`${ev.id}-${ev.timestampMs}`"
            class="conn-diag-feed-row"
            :class="ev.attribution.severity"
            :data-testid="`conn-diag-event-${ev.id}`"
          >
            <div class="conn-diag-feed-main min0">
              <div class="conn-diag-feed-meta">
                <span class="conn-diag-dot" :class="ev.attribution.severity" aria-hidden="true" />
                <strong class="conn-diag-feed-label">{{ diagText(ev.attribution.titleKey) || ev.diagnosticCode }}</strong>
                <span v-if="diagEventTarget(ev)" class="mono conn-diag-feed-target">{{ diagEventTarget(ev) }}</span>
                <span
                  v-if="ev.network || ev.processName || ev.inboundName"
                  class="conn-diag-feed-extra"
                >
                  {{ [ev.network?.toUpperCase(), ev.processName ? processBasename(ev.processName) : '', ev.inboundName].filter(Boolean).join(' · ') }}
                </span>
              </div>
              <p class="conn-diag-desc">{{ ev.detail || diagText(ev.attribution.descriptionKey) }}</p>
            </div>
            <div
              v-if="!diagReadOnly && !ev.attribution.readOnly && ev.attribution.fixActions.length"
              class="conn-diag-feed-actions"
            >
              <button
                v-for="(fix, fixIdx) in ev.attribution.fixActions"
                :key="fix.action"
                type="button"
                class="btn sm"
                :class="fixIdx === primaryFixIndex(ev.attribution.fixActions) ? 'primary' : 'ghost'"
                :disabled="diagFixing"
                :data-testid="`conn-diag-fix-${ev.id}-${fix.action}`"
                @click="runDiagnosticFix(fix, diagReadOnly)"
              >
                {{ diagText(fix.labelKey) || fix.action }}
              </button>
            </div>
          </div>
          <div v-if="filteredDiagEvents.length > 3" class="conn-diag-feed-more">
            <button
              type="button"
              class="link-btn"
              data-testid="conn-diag-show-more"
              @click="diagExpanded = !diagExpanded"
            >
              {{ diagExpanded ? tr('收起部分') : tr('展开全部 ({0})', { 0: filteredDiagEvents.length }) }}
            </button>
          </div>
        </div>
      </div>
    </section>

    <div ref="workspace" class="conn-workspace detail-layout" :class="{ 'is-split': panelOpen }">
      <div class="conn-main-pane">
    <section
      v-if="viewMode === 'process-tree'"
      class="table-card conn-process-tree"
      data-testid="connection-process-tree"
    >
      <header class="pt-toolbar">
        <div class="pt-filters">
          <Segmented
            v-model="processTreeFilter"
            :options="processTreeFilterOptions"
            :label="tr('进程树筛选')"
            size="sm"
            data-testid="pt-filter-segmented"
          />
          <div class="pt-toggle-wrap">
            <Toggle
              v-model="processTreeOnlyWithConns"
              :label="tr('仅看有连接')"
              data-testid="pt-only-conns"
            />
            <span class="pt-toggle-label">{{ tr('仅看有连接') }}</span>
          </div>
        </div>
        <button
          type="button"
          class="btn ghost sm"
          :disabled="processTreeLoading"
          data-testid="pt-refresh"
          @click="refreshProcessTree"
        >
          {{ processTreeLoading ? tr('刷新中…') : tr('刷新') }}
        </button>
      </header>

      <EmptyState
        v-if="!snap.kernel_running"
        variant="unavailable"
        icon="activity"
        :title="tr('连接后查看进程血缘树')"
        :description="tr('开启 Billow Rust 内核后可实时追踪父子进程继承与高频域名。')"
      />
      <EmptyState
        v-else-if="processTreeData && !processTreeData.supported"
        variant="unavailable"
        icon="info"
        :title="tr('当前内核不支持进程树')"
        :description="tr('开启 Billow Rust 内核后可实时追踪父子进程继承与高频域名。')"
      />
      <EmptyState
        v-else-if="!flatProcessTreeRows.length"
        variant="no-data"
        icon="activity"
        :title="tr('暂无进程血缘记录')"
        :description="tr('应用发起连接后会出现在这里。')"
      />
      <div v-else class="pt-list" role="tree" :aria-label="tr('进程树')">
        <div
          v-for="item in flatProcessTreeRows"
          :key="item.key"
          class="pt-row"
          :class="{ 'is-child': item.depth > 0, 'is-exited': item.node.tombstone }"
          role="treeitem"
          :aria-level="item.depth + 1"
          :aria-expanded="item.hasChildren ? !item.collapsed : undefined"
          :data-depth="item.depth"
          :data-testid="`pt-node-${item.node.pid}`"
        >
          <div v-if="item.depth > 0" class="pt-guides" aria-hidden="true">
            <span
              v-for="(drawRail, railIdx) in item.ancestorRails"
              :key="railIdx"
              class="pt-guide-col"
              :class="{ 'has-rail': drawRail }"
            />
            <span class="pt-guide-col pt-elbow" :class="{ 'is-last': item.isLast }" />
          </div>

          <div class="pt-lead">
            <button
              v-if="item.hasChildren"
              type="button"
              class="pt-twist"
              :aria-expanded="!item.collapsed"
              :aria-label="item.collapsed ? tr('展开子进程') : tr('折叠子进程')"
              :title="item.collapsed ? tr('展开子进程') : tr('折叠子进程')"
              :data-testid="`pt-toggle-${item.node.pid}`"
              @click="toggleTreeNode(item.key)"
            >
              <Icon name="chevron-right" :size="13" class="pt-twist-icon" :class="{ open: !item.collapsed }" />
            </button>
            <span v-else class="pt-twist-spacer" aria-hidden="true" />

            <span class="pt-avatar" aria-hidden="true">
              <img
                v-if="processTreeIcon(item.node)"
                :src="processTreeIcon(item.node)!"
                alt=""
                class="pt-avatar-img"
                loading="lazy"
              />
              <span v-else class="pt-avatar-fallback">{{ processInitial(item.node.name) }}</span>
            </span>
          </div>

          <div class="pt-main min0">
            <div class="pt-head">
              <span class="pt-name">{{ item.node.name }}</span>
              <span class="pt-pid mono">#{{ item.node.pid }}</span>
              <span v-if="item.collapsed" class="pt-folded-count tabular">+{{ item.childCount }}</span>
              <span class="pt-summary">
                {{ [matchOriginLabel(item.node.origin), item.node.target].filter(Boolean).join(' · ') }}
              </span>
              <span v-if="item.node.active_connections > 0" class="pt-stat ok tabular">
                {{ tr('{0} 连接', { 0: item.node.active_connections }) }}
              </span>
              <span
                v-if="item.node.tombstone && (item.node.origin ?? '').toLowerCase() !== 'tombstone'"
                class="pt-stat warn"
              >
                {{ tr('父进程已退出 · 规则延续') }}
              </span>
            </div>
            <div
              v-if="item.node.redacted_cmdline"
              class="pt-meta mono"
              :class="{ expanded: expandedTreeMetaKeys.has(item.key) }"
              :title="item.node.redacted_cmdline"
              @click="toggleTreeMeta(item.key)"
            >
              {{ item.node.redacted_cmdline }}
            </div>
            <div
              v-if="item.node.cwd"
              class="pt-meta mono"
              :class="{ expanded: expandedTreeMetaKeys.has(item.key) }"
              :title="item.node.cwd"
              @click="toggleTreeMeta(item.key)"
            >
              {{ tr('目录') }}: {{ item.node.cwd }}
            </div>
            <div v-if="item.node.top_domains.length" class="pt-domains">
              <span v-for="[domain, count] in item.node.top_domains.slice(0, 5)" :key="domain" class="pt-domain mono tabular">
                {{ domain }} ({{ count }})
              </span>
            </div>
          </div>

          <div class="pt-actions">
            <button
              type="button"
              class="btn ghost sm pt-filter-btn"
              :data-testid="`pt-filter-conn-${item.node.pid}`"
              @click="filterProcessFromTree(item.node.name)"
            >
              {{ tr('筛选连接') }}
            </button>
            <button
              type="button"
              class="icon-btn sm"
              :title="tr('更多操作')"
              :aria-label="tr('更多操作')"
              aria-haspopup="menu"
              :aria-expanded="ctxMenu?.ptRow?.key === item.key"
              :data-testid="`pt-more-${item.node.pid}`"
              @mousedown.stop
              @click="openPtMenu(item, $event)"
            >
              <Icon name="more" :size="15" />
            </button>
          </div>
        </div>
      </div>
    </section>

    <EmptyState v-else-if="!snap.connected" compact variant="unavailable" icon="activity" :title="tr('未连接')" :description="tr('连接后这里会实时显示经过 Billow 的连接。')">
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
    <EmptyState
      v-else-if="hiddenRows && !activeSourceRows.length"
      variant="unavailable"
      icon="activity"
      :title="tr('内核未返回连接明细')"
      :description="tr('活动 {0}', { 0: displayTotal })"
    >
      <template #action>
        <button type="button" class="btn ghost sm" @click="store.refresh()">{{ tr('刷新') }}</button>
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
        v-if="viewMode !== 'details' && !compact"
        ref="aggTableScroll"
        class="table-card conn-table conn-agg-table"
        :class="{ paused: paused && tab === 'active' }"
        data-testid="connection-aggregate-table"
        @scroll="aggTable.onScroll"
      >
      <table class="table virtual conn-agg-table-inner">
        <thead>
          <tr>
            <th class="col-agg-name">{{ aggColumnHeader }}</th>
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
            <th class="num col-agg-bytes col-agg-part" :aria-sort="ariaAggSortOf('download')">
              <button type="button" class="th-sort num" :class="{ active: aggSortKey === 'download' }" data-testid="agg-sort-download" @click="toggleAggSort('download')">
                {{ tr('下载') }}
                <Icon v-if="aggSortKey === 'download'" :name="aggSortDir === 'asc' ? 'up' : 'down'" :size="11" />
              </button>
            </th>
            <th class="num col-agg-bytes col-agg-part" :aria-sort="ariaAggSortOf('upload')">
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
          <!-- One cell without a colspan: narrow tables hide columns, and a span over them would bring them back empty. -->
          <tr v-if="aggTable.offset.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggTable.offset.value}px` }">
            <td />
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
                <HostMark v-if="viewMode === 'domain'" :host="item.label" :size="26" />
                <span class="ellipsis" :class="{ muted: item.unknown }" :title="item.label">{{ item.label }}</span>
              </div>
            </td>
            <td class="num mono">{{ item.count }}</td>
            <td v-if="tab === 'active'" class="num col-agg-speed">
              <ConnectionSpeed :down="item.speedDown" :up="item.speedUp" />
            </td>
            <td class="num mono col-agg-part">{{ formatBytes(item.download) }}</td>
            <td class="num mono muted col-agg-part">{{ formatBytes(item.upload) }}</td>
            <td class="num mono strong">{{ formatBytes(item.total) }}</td>
            <td v-if="tab === 'active'" class="num col-action">
              <button
                type="button"
                class="icon-btn sm conn-agg-close"
                :disabled="!item.rowIds.length"
                :aria-label="tr('断开「{0}」的 {1} 条连接', { 0: item.label, 1: item.rowIds.length })"
                :title="tr('断开该组全部连接')"
                data-testid="agg-disconnect-group"
                @click.stop="askCloseAggregate(item)"
              >
                <Icon name="x" :size="14" />
              </button>
            </td>
          </tr>
          <tr v-if="aggTable.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggTable.tail.value}px` }">
            <td />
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
          class="conn conn-agg-card"
          :data-row-index="aggCards.window.value.start + index"
          tabindex="0"
          :title="tr('点击切回明细并按此筛选')"
          :data-aggregate-key="item.key"
          data-testid="connection-aggregate-row"
          @click="selectAggregate(item)"
          @keydown.self.enter.prevent="selectAggregate(item)"
          @keydown.self.space.prevent="selectAggregate(item)"
        >
          <HostMark v-if="viewMode === 'domain'" :host="item.label" :size="30" />
          <div class="conn-card-main">
            <div class="conn-card-line">
              <strong class="ellipsis conn-host" :class="{ muted: item.unknown }">{{ item.label }}</strong>
              <span class="tabular">{{ formatBytes(item.total) }}</span>
            </div>
            <div class="conn-card-line conn-card-foot">
              <span class="ellipsis">{{ tr('{0} 条连接', { 0: item.count }) }}</span>
              <ConnectionSpeed v-if="tab === 'active'" :down="item.speedDown" :up="item.speedUp" />
            </div>
          </div>
          <button
            v-if="tab === 'active' && item.rowIds.length"
            type="button"
            class="icon-btn sm conn-agg-close"
            :aria-label="tr('断开「{0}」的 {1} 条连接', { 0: item.label, 1: item.rowIds.length })"
            :title="tr('断开该组全部连接')"
            data-testid="agg-disconnect-group"
            @click.stop="askCloseAggregate(item)"
          >
            <Icon name="x" :size="15" />
          </button>
          <button
            type="button"
            class="icon-btn sm conn-card-menu"
            :aria-label="tr('更多操作')"
            data-testid="agg-card-actions"
            @click.stop="openAggCardMenu(item, $event)"
          >
            <Icon name="more" :size="16" />
          </button>
        </li>
        <li v-if="aggCards.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${aggCards.tail.value}px` }" />
      </ul>
    </div>

    <div
      v-else-if="!compact"
      ref="tableScroll"
      class="table-card conn-table"
      :class="{ paused: paused && tab === 'active', 'hover-held': hoverHold && !paused && tab === 'active' }"
      data-testid="connection-scroll"
      @scroll="table.onScroll"
    >
      <table class="table virtual resizable-table" :class="{ 'custom-cols': connCols.customized.value, 'lean-cols': isLeanConnTable(visibleCols), 'app-below': !isColVisible('process'), 'text-cols': textColsOnly, 'with-chain': isColVisible('chain'), 'with-time': isColVisible('time') }" :style="connTableStyle">
        <colgroup>
          <col v-if="batchMode" class="col-select" :style="{ width: '34px' }" />
          <col class="col-host" :style="connColStyle('host')" />
          <col v-if="isColVisible('process')" class="col-process" :style="connColStyle('process')" />
          <col v-if="isColVisible('rule')" class="col-rule" :style="connColStyle('rule')" />
          <col v-if="isColVisible('chain')" class="col-chain" :style="connColStyle('chain')" />
          <col v-if="isColVisible('endpoints')" class="col-endpoints" :style="connColStyle('endpoints')" />
          <col v-if="isColVisible('network')" class="col-network" :style="connColStyle('network')" />
          <col v-if="isColVisible('download')" class="col-download" :style="connColStyle('download')" />
          <col v-if="isColVisible('upload')" class="col-upload" :style="connColStyle('upload')" />
          <col v-if="isColVisible('speed')" class="col-speed" :style="connColStyle('speed')" />
          <col v-if="isColVisible('time')" class="col-time" :style="connColStyle('time')" />
          <col class="col-action" :style="connCols.customized.value ? { width: '36px' } : undefined" />
        </colgroup>
        <thead @contextmenu="openHeadMenu">
          <tr>
            <th v-if="batchMode" class="col-select">
              <input
                type="checkbox"
                :checked="allVisibleSelected"
                :aria-label="allVisibleSelected ? tr('取消全选') : tr('全选当前')"
                @change="toggleSelectAllConns"
              />
            </th>
            <th class="col-host" :aria-sort="ariaSortOf('host')">
              <button type="button" class="th-sort" :class="{ active: sortKey === 'host' }" @click="toggleColumnSort('host')"> {{ isColVisible('process') ? tr('网站') : tr('网站与应用') }} <Icon v-if="sortKey === 'host'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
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
            <th v-if="isColVisible('process')" class="col-process"> {{ tr('应用') }} <span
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
            <th v-if="isColVisible('rule')" class="col-rule"> {{ tr('规则') }} <span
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
            <th v-if="isColVisible('chain')" class="col-chain"> {{ tr('节点') }} <span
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
            <th v-if="isColVisible('endpoints')" class="col-endpoints"> {{ tr('源/目标 IP') }} <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'endpoints' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-endpoints"
                @pointerdown="connCols.startResize('endpoints', $event)"
                @dblclick="connCols.resetColumn('endpoints', $event)"
                @click.stop
              />
            </th>
            <th v-if="isColVisible('network')" class="col-network"> {{ tr('协议类型') }} <span
                class="col-resizer"
                :class="{ active: connCols.resizingId.value === 'network' }"
                role="separator"
                aria-orientation="vertical"
                :title="tr('拖拽调整列宽，双击恢复默认')"
                data-testid="col-resize-network"
                @pointerdown="connCols.startResize('network', $event)"
                @dblclick="connCols.resetColumn('network', $event)"
                @click.stop
              />
            </th>
            <th v-if="isColVisible('download')" class="num col-download" :aria-sort="ariaSortOf('download')">
              <button
                type="button"
                class="th-sort num"
                :class="{ active: sortKey === 'download' }"
                data-testid="col-sort-download"
                @click="toggleColumnSort('download')"
              >
                {{ tr('下载') }}
                <Icon v-if="sortKey === 'download'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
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
            <th v-if="isColVisible('upload')" class="num col-upload" :aria-sort="ariaSortOf('upload')">
              <button
                type="button"
                class="th-sort num"
                :class="{ active: sortKey === 'upload' }"
                data-testid="col-sort-upload"
                @click="toggleColumnSort('upload')"
              >
                {{ tr('上传') }}
                <Icon v-if="sortKey === 'upload'" :name="sortDir === 'asc' ? 'up' : 'down'" :size="11" />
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
            <th v-if="isColVisible('speed')" class="num col-speed" :aria-sort="ariaSortOf(tab === 'closed' ? 'time' : 'speed')">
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
            <th v-if="isColVisible('time')" class="num col-time" :aria-sort="tab === 'active' ? ariaSortOf('time') : undefined">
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
            <td />
          </tr>
          <tr
            v-for="(row, index) in tableRows"
            :key="`${idOf(row)}:${row.closed_at_ms ?? ''}`"
            :class="{ selected: selecting === idOf(row), closable: tab === 'active' }"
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
            <td v-if="batchMode" class="col-select" @click.stop>
              <input
                type="checkbox"
                :checked="selectedConnIds.has(row.id)"
                :disabled="!row.id"
                :aria-label="tr('选择 {0}', { 0: row.host || row.destination })"
                :data-testid="`select-conn-${row.id}`"
                @change="toggleSelectConn(row.id)"
              />
            </td>
            <td class="conn-host-cell">
              <div class="cell-host">
                <HostMark :host="row.host || row.destination" :size="26" />
                <span class="ellipsis" :title="row.host || row.destination">
                  <HighlightText :text="row.host || row.destination" :query="highlightQuery" />
                </span>
                <!-- With a process column of its own, only where the table is too narrow for that. -->
                <span v-if="row.process" class="cell-host-process muted ellipsis" :title="row.process">
                  <HighlightText :text="processBasename(row.process)" :query="highlightQuery" />
                </span>
              </div>
            </td>
            <td v-if="isColVisible('process')" class="muted ellipsis col-process" :title="row.process || undefined">
              <template v-if="row.process">
                <HighlightText :text="row.process" :query="highlightQuery" />
              </template>
              <template v-else>—</template>
            </td>
            <td v-if="isColVisible('rule')" class="conn-rule-cell" :title="ruleText(row)">
              <span class="conn-rule-type">
                <HighlightText :text="kindOf(row)" :query="highlightQuery" />
              </span><span v-if="row.rule_payload" class="rule-payload-inline"><HighlightText :text="payloadOf(row)" :query="highlightQuery" /></span>
            </td>
            <td v-if="isColVisible('chain')" class="conn-route-cell">
              <div class="conn-route">
                <ChainPath :hops="hopsOf(row)" :groups="groupNames" fold exit-only />
              </div>
              <span
                v-if="isColVisible('rule') && row.rule && (row.rule.toUpperCase() !== 'MATCH' || row.rule_payload || query)"
                class="cell-route-rule muted ellipsis"
                :title="ruleText(row)"
              >
                <HighlightText :text="row.rule_payload ? payloadOf(row) : kindOf(row)" :query="highlightQuery" />
              </span>
            </td>
            <td v-if="isColVisible('endpoints')" class="mono muted ellipsis col-endpoints" :title="`${row.source} → ${row.destination}`">
              {{ row.destination || row.source || '—' }}
            </td>
            <td v-if="isColVisible('network')" class="mono muted ellipsis col-network">
              {{ `${row.network.toUpperCase() || 'TCP'}${row.conn_type ? ` · ${row.conn_type}` : ''}` }}
            </td>
            <td v-if="isColVisible('download')" class="num mono col-download" data-testid="conn-cell-download">
              {{ formatBytes(row.download) }}
            </td>
            <td v-if="isColVisible('upload')" class="num mono muted col-upload" data-testid="conn-cell-upload">
              {{ formatBytes(row.upload) }}
            </td>
            <td v-if="isColVisible('speed') && tab === 'closed'" class="num mono muted">{{ closedTimeText(row) }}</td>
            <td v-else-if="isColVisible('speed')" class="num col-speed">
              <ConnectionSpeed v-bind="rateOf(row)" />
            </td>
            <td v-if="isColVisible('time')" class="num muted col-time">{{ rowDuration(row) }}</td>
            <td class="num col-action">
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
            <td />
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
          class="conn"
          tabindex="0"
          data-testid="connection-row"
          @click="batchMode ? toggleSelectConn(row.id) : openDetail(row)"
          @keydown.self.enter.prevent="batchMode ? toggleSelectConn(row.id) : openDetail(row)"
          @keydown.self.space.prevent="batchMode ? toggleSelectConn(row.id) : openDetail(row)"
        >
          <input
            v-if="batchMode && tab === 'active'"
            type="checkbox"
            class="conn-card-check"
            :checked="selectedConnIds.has(row.id)"
            :disabled="!row.id"
            :aria-label="tr('选择 {0}', { 0: row.host || row.destination })"
            :data-testid="`select-conn-${row.id}`"
            @click.stop
            @change="toggleSelectConn(row.id)"
          />
          <HostMark :host="row.host || row.destination" :size="30" />
          <div class="conn-card-main">
            <div class="conn-card-line">
              <strong class="ellipsis conn-host"><HighlightText :text="row.host || row.destination" :query="highlightQuery" /></strong>
              <span class="conn-card-node"><ChainPath :hops="hopsOf(row)" :groups="groupNames" fold exit-only /></span>
            </div>
            <div class="conn-card-line conn-card-foot" data-testid="connection-traffic">
              <span class="ellipsis" :title="row.process || undefined">
                <template v-if="row.process"><HighlightText :text="processBasename(row.process)" :query="highlightQuery" /> · </template>{{ rowDuration(row) }}
              </span>
              <span v-if="tab === 'closed'" class="tabular">{{ closedTimeText(row) }}</span>
              <ConnectionSpeed v-else v-bind="rateOf(row)" />
            </div>
            <div v-if="matchedByRule(row)" class="ellipsis conn-card-foot" data-testid="connection-card-rule" :title="ruleText(row)">
              <HighlightText :text="ruleText(row)" :query="highlightQuery" />
            </div>
          </div>
          <button
            v-if="!batchMode"
            type="button"
            class="icon-btn sm conn-card-menu"
            :aria-label="tr('更多操作')"
            data-testid="conn-card-actions"
            @click.stop="openCardMenu(row, $event)"
          >
            <Icon name="more" :size="16" />
          </button>
        </li>
        <li v-if="cards.tail.value" class="v-spacer" aria-hidden="true" :style="{ height: `${cards.tail.value}px` }" />
      </ul>
    </div>
    </template>
      </div>

      <div class="conn-detail-slot">
        <DetailPanel
          v-bind="splitInspector ? { 'data-testid': 'connection-inspector', 'data-inspector-layout': 'split' } : {}"
          :open="selecting !== null"
          :title="detailSource?.host || detailSource?.destination || tr('连接详情')"
          :subtitle="detailSubtitle"
          :compact="!splitInspector"
          :return-focus="detailReturnFocus"
          @close="closeDetail()"
        >
          <div class="conn-detail" v-bind="splitInspector ? {} : { 'data-testid': 'connection-inspector', 'data-inspector-layout': 'drawer' }">
          <p
            v-if="detailGone"
            class="conn-detail-status"
            :class="{ calm: detailFromClosed }"
            role="status"
            data-testid="detail-disconnected"
          >{{ detailDisconnectedText }}</p>

          <template v-if="detailSource">
            <div v-if="detailAttribution" class="detail-step conn-diag-step">
              <div
                class="conn-diag-box"
                :class="detailAttribution.severity"
                data-testid="detail-diagnostic-attribution"
              >
                <div class="conn-diag-head">
                  <span class="conn-diag-dot" :class="detailAttribution.severity" aria-hidden="true" />
                  <span class="detail-step-label">{{ tr('连接异常诊断') }}</span>
                  <span v-if="detailFromClosed || detailAttribution.readOnly" class="conn-diag-readonly">
                    {{ tr('历史只读') }}
                  </span>
                </div>
                <div class="conn-diag-title">
                  <strong>{{ diagText(detailAttribution.titleKey) || detailAttribution.code }}</strong>
                </div>
                <p class="conn-diag-desc">{{ diagText(detailAttribution.descriptionKey) }}</p>
                <div
                  v-if="!detailFromClosed && !detailAttribution.readOnly && detailAttribution.fixActions.length"
                  class="conn-diag-actions"
                >
                  <button
                    v-for="(fix, fixIdx) in detailAttribution.fixActions"
                    :key="fix.action"
                    type="button"
                    class="btn sm"
                    :class="fixIdx === primaryFixIndex(detailAttribution.fixActions) ? 'primary' : 'ghost'"
                    :disabled="diagFixing"
                    :data-testid="`detail-fix-${fix.action}`"
                    @click="runDiagnosticFix(fix, detailFromClosed)"
                  >
                    {{ diagText(fix.labelKey) || fix.action }}
                  </button>
                </div>
              </div>
            </div>

            <div class="detail-step">
              <div class="detail-step-label">{{ tr('谁在访问') }}</div>
              <div v-if="detailSource.process" class="detail-step-value conn-who-line" :title="detailSource.process">
                <span>{{ processBasename(detailSource.process) }}</span>
                <span v-if="detailSource.matchOrigin" class="conn-meta-tag" data-testid="detail-match-origin">
                  {{ matchOriginLabel(detailSource.matchOrigin) }}
                </span>
                <span v-if="detailSource.inboundName" class="conn-meta-tag" data-testid="detail-inbound-name">
                  {{ detailSource.inboundName }}
                </span>
              </div>
              <div v-else class="muted">
                <span>{{ tr('内核没有提供应用信息') }}</span>
                <span v-if="detailSource.inboundName" class="conn-meta-tag" data-testid="detail-inbound-name">
                  {{ detailSource.inboundName }}
                </span>
              </div>
              <div v-if="detailLineage.length" class="conn-lineage" data-testid="detail-process-lineage">
                <span
                  v-for="(node, idx) in detailLineage"
                  :key="`${node.pid}-${idx}`"
                  class="conn-lineage-node mono"
                >
                  <span v-if="idx > 0" class="muted" aria-hidden="true">›</span>
                  <span>{{ node.name }}</span>
                  <span class="muted">#{{ node.pid }}</span>
                  <span v-if="node.tombstone" class="conn-lineage-exited">{{ tr('父进程已退出 · 规则延续') }}</span>
                </span>
              </div>
            </div>

            <div class="detail-step">
              <div class="detail-step-label">{{ tr('命中规则') }}</div>
              <div :class="detailSource.rule ? 'detail-step-value' : 'muted'" :title="detailSource.rule ? ruleText(detailSource) : undefined">{{ ruleSentence(detailSource) }}</div>
              <div v-if="detailSource.host || detailSource.destination" class="conn-detail-links">
                <button type="button" class="link-btn" data-testid="match-conn-rule" @click="openConnectionRuleMatch(detailSource, true)">{{ tr('查看规则') }}</button>
                <button v-if="detailRuleSet" type="button" class="link-btn" data-testid="open-conn-ruleset" @click="openConnectionRuleSet(detailRuleSet)">{{ tr('查看规则集') }}</button>
              </div>
            </div>

            <div class="detail-step">
              <div class="detail-step-label">{{ tr('从哪里出去') }}</div>
              <div class="detail-step-value conn-way" data-testid="detail-chain">
                <ChainPath :hops="hopsOf(detailSource)" :groups="groupNames" variant="steps" />
              </div>
              <div v-if="detailEntryGroup" class="conn-detail-links">
                <button type="button" class="link-btn" :title="tr('前往代理组「{0}」', { 0: detailEntryGroup })" data-testid="open-conn-group" @click="openConnectionGroup(detailEntryGroup)">{{ tr('查看代理组') }}</button>
              </div>
            </div>

            <div class="detail-step conn-detail-links" data-testid="conn-detail-lookups">
              <button type="button" class="link-btn" data-testid="find-conn-logs" @click="openConnectionLogs(detailSource, true)">{{ tr('查找日志') }}</button>
              <button v-if="detailDnsDomain" type="button" class="link-btn" data-testid="dns-query-conn" @click="store.openDnsQuery(detailDnsDomain)">{{ tr('DNS 查询') }}</button>
            </div>

            <details class="detail-step conn-more" data-testid="conn-detail-more">
              <summary>{{ tr('连接信息') }}<Icon name="chevron-right" :size="14" /></summary>
              <dl class="conn-detail-stats" data-testid="detail-stats">
                <div v-for="stat in detailStats" :key="stat.label" class="conn-stat-item">
                  <dt>{{ stat.label }}</dt>
                  <dd>{{ stat.value }}<span v-if="stat.sub">{{ stat.sub }}</span></dd>
                </div>
              </dl>
              <dl class="conn-detail-grid">
                <template v-for="entry in detail" :key="entry.label">
                  <dt>{{ entry.label }}</dt>
                  <dd>
                    <span>{{ entry.value }}</span>
                    <span v-if="entry.badge" class="plain-tag" :title="tr('内核分配的虚拟映射地址')">{{ entry.badge }}</span>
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
              <div class="conn-detail-links">
                <button type="button" class="link-btn" data-testid="copy-connection" @click="copySummary">{{ tr('复制摘要') }}</button>
                <button v-if="detailSource.host" type="button" class="link-btn" data-testid="filter-conn-host" @click="filterBy(detailSource.host)">{{ tr('筛选此主机') }}</button>
                <button v-if="detailSource.process" type="button" class="link-btn" :title="detailSource.process" data-testid="filter-conn-process" @click="filterBy(detailSource.process)">{{ tr('筛选此进程') }}</button>
              </div>
            </details>

            <details v-if="generatedRules.length" class="detail-step conn-more conn-rule-box" data-testid="conn-rule-box">
              <summary class="conn-rule-head">{{ tr('规则文本') }}<Icon name="chevron-right" :size="14" /></summary>
              <div class="conn-rule-policies" role="group" :aria-label="tr('规则出站策略')">
                <button
                  v-for="policy in rulePolicies"
                  :key="policy"
                  type="button"
                  class="conn-policy"
                  :aria-pressed="rulePolicy === policy"
                  :class="{ active: rulePolicy === policy }"
                  :data-testid="`rule-policy-${policy}`"
                  @click="rulePolicy = policy"
                >
                  {{ policy }}
                </button>
              </div>
              <div v-for="item in generatedRules" :key="item.id" class="conn-rule-row">
                <button
                  type="button"
                  class="conn-rule-copy"
                  :data-testid="`copy-rule-${item.id}`"
                  :aria-label="tr('点击复制 {0}', { 0: item.rule })"
                  :title="tr('点击复制 {0}', { 0: item.rule })"
                  @click="copyRule(item.rule)"
                >
                  <code class="mono">{{ item.rule }}</code>
                  <Icon name="copy" :size="13" />
                </button>
                <div class="conn-detail-links">
                  <button
                    type="button"
                    class="link-btn"
                    :disabled="Boolean(store.busy['visualRules:add'])"
                    :data-testid="`add-visual-rule-${item.id}`"
                    :aria-label="tr('加入规则') + ' · ' + item.label"
                    :title="tr('直接添加到可视化分流规则顶部')"
                    @click="addRuleToVisualRules(item.rule)"
                  >{{ tr('加入规则') }}</button>
                  <button
                    v-if="snap.active_id"
                    type="button"
                    class="link-btn"
                    :data-testid="`write-rule-${item.id}`"
                    :aria-label="tr('覆写') + ' · ' + item.label"
                    :title="tr('写入当前配置的覆写编辑器')"
                    @click="writeRuleToOverride(item.rule)"
                  >{{ tr('写入覆写') }}</button>
                </div>
              </div>
            </details>
          </template>
          </div>

          <template #footer>
            <button type="button" class="btn primary" :data-testid="detailRule ? 'edit-conn-rule' : 'new-conn-rule'" :disabled="!detailSource" @click="detailSource && openDetailRule(detailSource)">{{ detailRule ? tr('编辑规则') : tr('新建规则') }}</button>
            <button
              v-if="!detailFromClosed"
              type="button"
              class="btn"
              data-testid="disconnect-connection"
              :disabled="!detailRow"
              @click="detailRow && closeOne(detailRow)"
            >{{ tr('断开') }}</button>
            <button
              type="button"
              class="icon-btn conn-detail-menu"
              aria-haspopup="menu"
              :aria-expanded="Boolean(ctxMenu?.fromDetail)"
              :aria-label="tr('更多操作')"
              data-testid="conn-detail-actions"
              @click="openDetailMenu"
            >
              <Icon name="more" :size="16" />
            </button>
          </template>
        </DetailPanel>
      </div>
    </div>

    <Modal
      :open="confirmAll"
      :title="confirmGroupLabel ? tr('断开「{0}」的连接', { 0: confirmGroupLabel }) : confirmFromBatch ? tr('关闭已选') : confirmIds ? tr('关闭筛选结果') : tr('全部关闭')"
      @close="closeConfirmAll"
    >
      <p class="small" data-testid="close-connections-count">
        <template v-if="confirmGroupLabel">
          {{ tr('关闭「{0}」下的 {1} 条连接，已建立的连接会立即中断。', { 0: confirmGroupLabel, 1: confirmCount }) }}
        </template>
        <template v-else>
          {{ tr('关闭') }} {{ confirmCount }} {{ tr('条连接') }}<template v-if="confirmIds && !confirmFromBatch">{{ tr('（仅当前筛选结果）') }}</template>{{ tr('，已建立的连接会立即中断。') }}
        </template>
      </p>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="cancel-disconnect-all" @click="closeConfirmAll">{{ tr('取消') }}</button>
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
      :title="tr('筛选')"
      detent="auto"
      @close="closeFiltersDrawer"
    >
      <div id="conn-filter-drawer" class="conn-filter-sheet" data-testid="conn-filter-drawer">
        <div class="conn-sheet-section" data-testid="connection-scope">
          <span class="conn-sheet-label">{{ tr('范围') }}</span>
          <Segmented
            :model-value="tab"
            :options="tabOptions"
            block
            size="sm"
            :label="tr('连接范围')"
            aria-describedby="connection-summary"
            data-testid="connection-tab"
            @update:model-value="setTab"
          />
        </div>
        <div class="conn-sheet-section">
          <span class="conn-sheet-label">{{ tr('分组') }}</span>
          <Segmented
            v-model="viewMode"
            :options="viewModeOptions"
            block
            scrollable
            size="sm"
            :label="tr('查看方式')"
            data-testid="connection-view-mode"
          />
        </div>
        <div class="conn-sheet-section">
          <span class="conn-sheet-label">{{ tr('出站') }}</span>
          <Segmented
            v-model="routeFilter"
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
          <span class="conn-sheet-label">{{ tr('应用') }}</span>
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
          <span class="conn-sheet-label">{{ tr('网站') }}</span>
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
          v-if="filterBadgeCount"
          type="button"
          class="btn ghost"
          data-testid="reset-conn-quick-filters"
          @click="resetList"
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
      :label="ctxMenu?.label ?? tr('连接操作')"
      @select="onContextSelect"
      @close="closeContextMenu()"
    />
  </div>
</template>

<style scoped>
.conn-columns-popover {
  position: absolute;
  top: calc(100% + 6px);
  right: 0;
  z-index: 50;
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 188px;
  padding: 10px 8px 8px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  background: var(--overlay-surface);
  box-shadow: var(--shadow-md);
}
.conn-columns-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 8px 6px;
  font-size: var(--text-sm);
}
.conn-col-option {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 30px;
  padding: 0 8px;
  border-radius: var(--radius-xs);
  font-size: var(--text-md);
  cursor: pointer;
}
.conn-col-option:hover {
  background: var(--hover);
}
.conn-slice-notice {
  margin: 0;
}
.conn-quick-rule-groups {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

/* ── List and panel ── */
/* The list fills the window and scrolls inside; the panel is laid over its own column, so it can
   never push the page past the window, however long it is, and its buttons stay in view. */
.conn-workspace.detail-layout {
  flex: 1 1 auto;
  align-items: stretch;
  min-height: 0;
}
.conn-main-pane {
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.conn-main-pane > .table-card {
  flex: 1 1 240px;
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-card);
  background: var(--surface);
}
.conn-workspace:not(.is-split) > .conn-detail-slot {
  display: none;
}
.conn-detail-slot {
  position: relative;
  flex: 0 0 316px;
  min-height: 320px;
}
.conn-detail-slot > :deep(.detail-panel) {
  position: absolute;
  inset: 0 0 auto;
  max-height: 100%;
}

/* ── Table ── */
.conn-table .resizable-table:not(.custom-cols) {
  width: max(100%, var(--conn-min-w, 100%));
  min-width: max(100%, var(--conn-min-w, 100%));
}
.table:not(.custom-cols) th.col-select,
.table:not(.custom-cols) td.col-select {
  width: 34px;
  padding-inline: 14px 0;
  text-overflow: clip;
}
.table:not(.custom-cols) th.col-endpoints {
  width: 148px;
}
.table:not(.custom-cols) th.col-network {
  width: 96px;
}
.table:not(.custom-cols) th.col-download,
.table:not(.custom-cols) th.col-upload {
  width: 82px;
}
/* Type over content: config types such as DOMAIN-KEYWORD would otherwise push the content
   out of the column in the default window. */
.conn-rule-type,
.rule-payload-inline {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  line-height: 1.3;
}
.conn-rule-type:not(:last-child) {
  color: var(--text-3);
  font-size: var(--text-xs);
}
/* The desktop tables are virtualized at the --conn-row-h pitch. Pin every data
   row to it so live content can never grow a row; otherwise scrollHeight changes
   each poll and the list jumps while scrolling. Cells center their content inside
   the fixed height. */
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
.conn-table tbody tr.selected,
.conn-table tbody tr.selected:hover {
  background: var(--accent-soft);
}
.conn-close.armed,
.conn-close.armed:hover {
  background: var(--poor);
  color: var(--on-poor);
}

/* ── Phone rows ── */
.conn-list .conn.conn-agg-card {
  /* Fixed-height virtual rows: strictly matches AGG_CARD_ROW (62px) with no gap. */
  height: 62px;
  min-height: 62px;
  max-height: 62px;
  overflow: hidden;
}

/* ── Smart diagnostics ── */
.smart-events[open] {
  flex: 1 0 100%;
}
.smart-events-summary {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  cursor: pointer;
  list-style: none;
  user-select: none;
}
.smart-events-summary:hover {
  color: var(--text);
}
.smart-events-summary::-webkit-details-marker {
  display: none;
}
.smart-events-chevron {
  flex: none;
  transition: transform var(--dur-fast) var(--ease);
}
.smart-events[open] .smart-events-chevron {
  transform: rotate(90deg);
}
.smart-events-list {
  max-height: 180px;
  margin: 0;
  padding: 4px 0 0;
  overflow-y: auto;
  list-style: none;
}
.smart-event-item {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 6px 0;
  color: var(--text-2);
}
.smart-event-time {
  flex: none;
  color: var(--text-3);
}
.smart-event-text {
  min-width: 0;
  overflow-wrap: anywhere;
}
.smart-event-count {
  flex: none;
}

.conn-process-tree {
  display: flex;
  flex-direction: column;
  min-width: 0;
  overflow: hidden;
}

.pt-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--separator);
}

.pt-filters {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px 14px;
  min-width: 0;
}

.pt-toggle-wrap {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.pt-toggle-label {
  font-size: 12.5px;
  color: var(--text-2);
  white-space: nowrap;
}

.pt-list {
  display: flex;
  flex-direction: column;
  overflow-y: auto;
}

.pt-row {
  display: flex;
  align-items: stretch;
  gap: 10px;
  padding: 0 14px;
  border-bottom: 1px solid var(--separator);
  min-width: 0;
}

.pt-row:last-child {
  border-bottom: 0;
}

.pt-row.is-exited .pt-name {
  color: var(--text-2);
}

.pt-guides {
  display: flex;
  align-items: stretch;
  flex: none;
}

.pt-guide-col {
  position: relative;
  width: 22px;
  flex: none;
}

.pt-guide-col.has-rail::before {
  content: '';
  position: absolute;
  top: 0;
  bottom: 0;
  left: 10px;
  width: 1px;
  background: var(--border-strong);
}

.pt-elbow::before {
  content: '';
  position: absolute;
  top: 0;
  bottom: 0;
  left: 10px;
  width: 1px;
  background: var(--border-strong);
}

.pt-elbow.is-last::before {
  bottom: auto;
  height: 23px;
}

.pt-elbow::after {
  content: '';
  position: absolute;
  top: 23px;
  left: 10px;
  right: 2px;
  height: 1px;
  background: var(--border-strong);
}

.pt-lead {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  padding: 11px 0;
  flex: none;
}

.pt-twist {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 24px;
  padding: 0;
  border: 0;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--text-3);
  cursor: pointer;
  flex: none;
}

.pt-twist:hover {
  background: var(--hover);
  color: var(--text);
}

.pt-twist-spacer {
  width: 22px;
  height: 24px;
  flex: none;
}

.pt-twist-icon {
  transition: transform var(--dur-fast) var(--ease);
}

.pt-twist-icon.open {
  transform: rotate(90deg);
}

.pt-avatar {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  border-radius: 7px;
  background: var(--surface-2);
  border: 1px solid var(--separator);
  overflow: hidden;
  flex: none;
}

.pt-avatar-img {
  width: 20px;
  height: 20px;
  object-fit: contain;
}

.pt-avatar-fallback {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-2);
  line-height: 1;
}

.pt-main {
  display: flex;
  flex-direction: column;
  gap: 3px;
  flex: 1 1 0;
  padding: 10px 0;
}

.pt-head {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 4px 8px;
}

.pt-name {
  font-weight: 600;
  font-size: 13.5px;
  color: var(--text);
}

.pt-pid,
.pt-summary {
  font-size: 12px;
  color: var(--text-2);
}

.pt-folded-count {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--accent-ink);
}

.pt-stat {
  font-size: 12px;
  font-weight: 500;
}

.pt-stat.warn {
  color: var(--fair-ink);
}

.pt-stat.ok {
  color: var(--good-ink);
}

.pt-meta {
  font-size: 11.5px;
  color: var(--text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  cursor: pointer;
}

.pt-meta.expanded {
  white-space: normal;
  word-break: break-all;
}

.pt-domains {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 6px;
  margin-top: 2px;
}

.pt-domain {
  font-size: 11.5px;
  color: var(--text-2);
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--surface-2);
  border: 1px solid var(--separator);
}

.pt-actions {
  display: flex;
  align-items: center;
  flex-wrap: nowrap;
  gap: 4px;
  padding: 10px 0;
  flex: none;
  align-self: flex-start;
}

.pt-filter-btn {
  white-space: nowrap;
}

@media (max-width: 640px) {
  .pt-row {
    flex-wrap: wrap;
  }
  .pt-actions {
    width: 100%;
    padding-top: 0;
    justify-content: flex-end;
  }
}

.conn-who-line {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.conn-meta-tag {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--text-2);
}

.conn-lineage {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px 6px;
  margin-top: 6px;
  font-size: 11.5px;
  color: var(--text-2);
}

.conn-lineage-node {
  display: inline-flex;
  align-items: center;
  gap: 3px;
}

.conn-lineage-exited {
  color: var(--fair-ink);
  font-family: var(--font);
  font-size: 11.5px;
}

.conn-diag-step {
  border-top: 0;
  padding-top: 10px;
  padding-bottom: 10px;
}

.conn-diag-box {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--separator);
  background: var(--surface-2);
}

.conn-diag-box.warning {
  background: var(--fair-soft);
  border-color: color-mix(in srgb, var(--fair) 30%, var(--separator));
}

.conn-diag-box.error {
  background: var(--poor-soft);
  border-color: color-mix(in srgb, var(--poor) 30%, var(--separator));
}

.conn-diag-head {
  display: flex;
  align-items: center;
  gap: 6px;
}

.conn-diag-readonly {
  margin-left: auto;
  font-size: 11.5px;
  color: var(--text-3);
}

.conn-diag-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: none;
  background: var(--text-3);
}

.conn-diag-dot.warning {
  background: var(--fair);
}

.conn-diag-dot.error {
  background: var(--poor);
}

.conn-diag-title {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
  font-size: 13px;
  color: var(--text);
}

.conn-diag-desc {
  margin: 4px 0 0;
  font-size: 12px;
  color: var(--text-2);
  line-height: 1.48;
}

.conn-diag-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 10px;
}

.conn-diag-feed {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-card);
  background: var(--surface);
  overflow: hidden;
  min-width: 0;
}

.conn-diag-feed.error {
  border-color: color-mix(in srgb, var(--poor) 36%, var(--card-border-subtle));
}

.conn-diag-feed.warning {
  border-color: color-mix(in srgb, var(--fair) 36%, var(--card-border-subtle));
}

.conn-diag-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 40px;
  padding: 6px 12px 6px 14px;
}

.conn-diag-bar-summary {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12.5px;
  color: var(--text);
}

.conn-diag-bar-icon {
  flex: none;
  color: var(--text-3);
}

.conn-diag-bar-icon.error {
  color: var(--poor-ink);
}

.conn-diag-bar-icon.warning {
  color: var(--fair-ink);
}

.conn-diag-bar-lead {
  font-weight: 600;
}

.conn-diag-bar-sub,
.conn-diag-bar-calm {
  color: var(--text-2);
}

.conn-diag-bar-actions {
  display: flex;
  align-items: center;
  gap: 4px;
  flex: none;
}

.conn-diag-toggle-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.conn-diag-chevron {
  transition: transform var(--dur-fast) var(--ease);
}

.conn-diag-chevron.open {
  transform: rotate(90deg);
}

.conn-diag-drawer {
  border-top: 1px solid var(--separator);
}

.conn-diag-feed-chips {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  padding: 8px 14px;
  border-bottom: 1px solid var(--separator);
}

.conn-diag-chip.error {
  border-color: var(--poor-soft);
}

.conn-diag-chip.warning {
  border-color: var(--fair-soft);
}

.conn-diag-feed-list {
  display: flex;
  flex-direction: column;
}

.conn-diag-feed-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--separator);
  min-width: 0;
}

.conn-diag-feed-row:last-child {
  border-bottom: none;
}

.conn-diag-feed-row.error {
  background: color-mix(in srgb, var(--poor-soft) 40%, transparent);
}

.conn-diag-feed-row.warning {
  background: color-mix(in srgb, var(--fair-soft) 40%, transparent);
}

.conn-diag-feed-main {
  flex: 1 1 260px;
  min-width: 0;
}

.conn-diag-feed-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12.5px;
}

.conn-diag-feed-label {
  color: var(--text);
}

.conn-diag-feed-target {
  font-size: 12px;
  color: var(--text-2);
  word-break: break-all;
}

.conn-diag-feed-extra {
  font-size: 11.5px;
  color: var(--text-3);
}

.conn-diag-feed-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  flex: none;
}

.conn-diag-feed-more {
  padding: 8px 14px;
  text-align: center;
}
</style>
