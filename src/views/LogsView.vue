<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed, inject, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch, type Ref } from 'vue'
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
import { formatClock } from '../lib/format'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { useStore } from '../lib/store'
import { RUNTIME_LOG_LEVELS, type LogLevel, type LogLine, type RuntimeLogLevel } from '../lib/types'
import { useDynamicVirtualList, type DynamicHeightUpdate } from '../lib/ui/dynamicVirtual'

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

type Filter = 'all' | 'issues' | LogLevel
interface LogEntry {
  line: LogLine
  key: string
}
interface ExtractedLogTarget {
  target: string
  port: number | null
}

const FILTERS: { id: Filter; label: string; shortLabel: string }[] = [
  { id: 'all', get label() { return tr('全部') }, get shortLabel() { return tr('全部') } },
  // 'issues' is a combined view (warning + error); CSS separates it from the single-level chips.
  { id: 'issues', get label() { return tr('警告与错误') }, get shortLabel() { return 'WRN+ERR' } },
  { id: 'debug', get label() { return tr('调试') }, get shortLabel() { return 'DBG' } },
  { id: 'info', get label() { return tr('信息') }, get shortLabel() { return 'INF' } },
  { id: 'warning', get label() { return tr('警告') }, get shortLabel() { return 'WRN' } },
  { id: 'error', get label() { return tr('错误') }, get shortLabel() { return 'ERR' } },
]
const LABEL: Record<LogLevel, string> = { debug: 'DBG', info: 'INF', warning: 'WRN', error: 'ERR' }
const RUNTIME_LEVEL_LABELS: Record<RuntimeLogLevel, () => string> = {
  debug: () => tr('调试'),
  info: () => tr('信息'),
  warning: () => tr('警告'),
  error: () => tr('错误'),
  silent: () => tr('静默'),
}
const kernelLogLevel = computed<RuntimeLogLevel>(() => {
  const raw = (snap.value.settings.log_level || snap.value.config_values.log_level || 'info').trim().toLowerCase()
  return (RUNTIME_LOG_LEVELS as readonly string[]).includes(raw) ? (raw as RuntimeLogLevel) : 'info'
})
const runtimeLevelOptions = computed(() =>
  RUNTIME_LOG_LEVELS.map((level) => ({
    value: level,
    label: RUNTIME_LEVEL_LABELS[level](),
    hint: level,
  })),
)
/**
 * Below ~1100px the kernel output level select folds into the ··· menu so the
 * search field keeps its width; the filter chips only change what is shown.
 */
const NARROW_TOOLBAR_QUERY = '(max-width: 1100px)'
const narrowToolbar = ref(false)
let narrowQuery: MediaQueryList | null = null
function syncNarrowToolbar() {
  narrowToolbar.value = Boolean(narrowQuery?.matches)
}
if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
  narrowQuery = window.matchMedia(NARROW_TOOLBAR_QUERY)
  syncNarrowToolbar()
}
const runtimeLevelInMenu = computed(() => Boolean(props.compact) || narrowToolbar.value)
const RUNTIME_LEVEL_HELP = () => tr('修改内核记录哪些级别的日志；左侧筛选只影响当前显示，不改变内核。')

async function onRuntimeLogLevelChange(value: string | number) {
  const next = String(value) as RuntimeLogLevel
  if (next === kernelLogLevel.value || store.busy.logLevel) return
  await store.setRuntimeLogLevel(next)
}

const FILE_EXT_RE = /\.(?:ya?ml|json|mrs|dat|mmdb|metadb|txt|log|exe|dll|so|dylib|js|mjs|cjs|ts|css|html?|pem|key|crt|db|sqlite|zip|gz|tar|apk)$/i
const BRACKET_IPV6_RE = /\[([0-9a-fA-F:]*:[0-9a-fA-F:]+)\](?::(\d{1,5}))?/
const URL_HOST_RE = /https?:\/\/(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::(\d{1,5}))?/i
const IPV4_RE = /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?::(\d{1,5}))?\b/
const DOMAIN_RE = /\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63})(?::(\d{1,5}))?\b/g
const BARE_IPV6_RE = /\b((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{0,4}:){2,6}:[0-9a-fA-F]{0,4})\b/

function parsePort(raw?: string): number | null {
  if (!raw) return null
  const num = Number(raw)
  return Number.isInteger(num) && num >= 1 && num <= 65535 ? num : null
}

function extractFromSegment(segment: string): ExtractedLogTarget | null {
  const urlMatch = URL_HOST_RE.exec(segment)
  if (urlMatch?.[1]) {
    const rawHost = urlMatch[1].replace(/^\[|\]$/g, '')
    if (rawHost && !FILE_EXT_RE.test(rawHost)) {
      return { target: rawHost, port: parsePort(urlMatch[2]) }
    }
  }

  const ipv6Bracket = BRACKET_IPV6_RE.exec(segment)
  if (ipv6Bracket?.[1]) {
    return { target: ipv6Bracket[1], port: parsePort(ipv6Bracket[2]) }
  }

  const ipv4Match = IPV4_RE.exec(segment)
  const ipv4Index = ipv4Match?.index ?? Number.POSITIVE_INFINITY

  DOMAIN_RE.lastIndex = 0
  let domainMatch: RegExpExecArray | null = null
  let domainIndex = Number.POSITIVE_INFINITY
  for (let hit = DOMAIN_RE.exec(segment); hit; hit = DOMAIN_RE.exec(segment)) {
    const candidate = hit[1] ?? ''
    if (!candidate || FILE_EXT_RE.test(candidate)) continue
    domainMatch = hit
    domainIndex = hit.index
    break
  }

  if (domainMatch && domainIndex < ipv4Index) {
    return { target: domainMatch[1]!, port: parsePort(domainMatch[2]) }
  }
  if (ipv4Match?.[1]) {
    return { target: ipv4Match[1], port: parsePort(ipv4Match[2]) }
  }
  if (domainMatch?.[1]) {
    return { target: domainMatch[1], port: parsePort(domainMatch[2]) }
  }

  const bareV6 = BARE_IPV6_RE.exec(segment)
  if (bareV6?.[1] && (bareV6[1].includes('::') || /[a-fA-F]/.test(bareV6[1]) || bareV6[1].split(':').length >= 4)) {
    return { target: bareV6[1], port: null }
  }
  return null
}

/** Extract the first likely destination domain or IP (with optional port) from a log message. */
function extractLogTarget(message: string): ExtractedLogTarget | null {
  if (!message) return null
  const arrow = message.indexOf('-->')
  if (arrow >= 0) {
    const dst = extractFromSegment(message.slice(arrow + 3))
    if (dst) return dst
  }
  const shortArrow = message.indexOf('->')
  if (shortArrow >= 0 && shortArrow !== arrow + 1) {
    const dst = extractFromSegment(message.slice(shortArrow + 2))
    if (dst) return dst
  }
  return extractFromSegment(message)
}

function isDomainTarget(target: string): boolean {
  const cleaned = target.trim()
  if (!cleaned || cleaned.includes(':')) return false
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(cleaned)) return false
  return cleaned.includes('.')
}

const filter = ref<Filter>('all')
const query = ref('')
const paused = ref(false)
const pausedAt = ref<number | null>(null)
const frozen = shallowRef<LogLine[]>([])
const wrap = ref(true)
const follow = ref(true)
const confirmClear = ref(false)
const scroller = ref<HTMLElement | null>(null)
const rowMenuKey = ref<string | null>(null)
const detailLine = ref<LogLine | null>(null)
const ctxMenu = ref<{
  x: number
  y: number
  line: LogLine
  items: MenuItem[]
} | null>(null)

const detailExtracted = computed(() => (detailLine.value ? extractLogTarget(detailLine.value.message) : null))
const canPause = computed(() => paused.value || snap.value.connected || snap.value.logs.length > 0)
const debugFilterMuted = computed(() => filter.value === 'debug' && kernelLogLevel.value !== 'debug')
/** Disconnected with nothing buffered: the card shrinks to the empty state instead of a full-height blank panel. */
const idleEmpty = computed(() => !snap.value.connected && !snap.value.logs.length && !paused.value && !debugFilterMuted.value)

const lineKey = (line: LogLine) => `${line.time_ms}|${line.level}|${line.message}`

/** Pausing freezes the list and every count, while the store keeps buffering (R28). */
const source = computed(() => (paused.value ? frozen.value : snap.value.logs))

const needle = computed(() => query.value.trim().toLowerCase())
const queryTokens = computed(() => splitQueryTokens(query.value))
const isFiltered = computed(() => Boolean(needle.value) || filter.value !== 'all')

function matchesLevelFilter(level: LogLevel): boolean {
  if (filter.value === 'all') return true
  if (filter.value === 'issues') return level === 'warning' || level === 'error'
  return level === filter.value
}

/**
 * Filtered rows keep a content-stable key (`time|level|message` plus an
 * occurrence counter for duplicate lines). Trimming the front of the capped
 * buffer then leaves every surviving key intact, so measured row heights and
 * mounted nodes survive ring-buffer shifts (R3, R31).
 */
const entries = computed<LogEntry[]>(() => {
  const tokens = queryTokens.value
  const seen = new Map<string, number>()
  const result: LogEntry[] = []
  for (const line of source.value) {
    const base = lineKey(line)
    const occurrence = seen.get(base) ?? 0
    seen.set(base, occurrence + 1)
    if (!matchesLevelFilter(line.level)) continue
    if (tokens.length && !matchesTokens(`${line.level} ${LABEL[line.level]} ${line.message}`, tokens)) continue
    result.push({ line, key: `${base}#${occurrence}` })
  }
  return result
})

const lines = computed(() => entries.value.map((entry) => entry.line))
const entryCount = computed(() => entries.value.length)

const virtual = useDynamicVirtualList(entryCount, {
  estimateHeight: 32,
  overscan: 6,
  keyOf: (index) => entries.value[index]?.key ?? index,
})

const visibleEntries = computed(() => {
  const { start, end } = virtual.window.value
  const list = entries.value
  const slice: { entry: LogEntry; index: number }[] = []
  for (let i = start; i < end && i < list.length; i += 1) {
    slice.push({ entry: list[i]!, index: i })
  }
  return slice
})

const rowElByKey = new Map<string, HTMLElement>()
const rowIndexByEl = new WeakMap<Element, number>()
let rowObserver: ResizeObserver | null = null
let containerObserver: ResizeObserver | null = null
let lastScrollerWidth = 0

if (typeof ResizeObserver !== 'undefined') {
  rowObserver = new ResizeObserver((observed) => {
    const el = scroller.value
    const updates: DynamicHeightUpdate[] = []
    for (const item of observed) {
      const idx = rowIndexByEl.get(item.target)
      if (idx === undefined) continue
      const h = item.borderBoxSize?.[0]?.blockSize || item.contentRect.height || (item.target as HTMLElement).offsetHeight
      if (h > 0) updates.push({ index: idx, height: h })
    }
    if (updates.length) {
      const delta = virtual.setItemHeights(updates, el, { follow: follow.value })
      if (delta !== 0 && follow.value) void toBottom()
    }
  })
}

function bindRow(key: string, index: number, el: unknown) {
  if (el instanceof HTMLElement) {
    const prev = rowElByKey.get(key)
    if (prev && prev !== el) {
      rowObserver?.unobserve(prev)
      rowIndexByEl.delete(prev)
    }
    rowElByKey.set(key, el)
    rowIndexByEl.set(el, index)
    rowObserver?.observe(el)
    const measured = el.getBoundingClientRect().height || el.offsetHeight
    if (measured > 0) {
      virtual.setItemHeight(index, measured, scroller.value, { follow: follow.value })
    }
  } else {
    const prev = rowElByKey.get(key)
    if (prev) {
      rowObserver?.unobserve(prev)
      rowIndexByEl.delete(prev)
      rowElByKey.delete(key)
    }
  }
}

const counts = computed(() => {
  const totals: Record<LogLevel, number> = { debug: 0, info: 0, warning: 0, error: 0 }
  for (const line of source.value) totals[line.level] += 1
  return totals
})

const issuesCount = computed(() => counts.value.warning + counts.value.error)

function countOfFilter(id: Filter): number {
  if (id === 'all') return source.value.length
  if (id === 'issues') return issuesCount.value
  return counts.value[id]
}

/** Level counts ride on the filter so pausing freezes them too (R28). */
const filterOptions = computed(() =>
  FILTERS.map((option) => ({
    id: option.id,
    label: `${props.compact ? option.shortLabel : option.label} ${countOfFilter(option.id)}`,
  })),
)

const emptyActionReason = computed(() =>
  source.value.length ? tr('当前筛选无匹配日志') : tr('没有日志'),
)

/** Keep pause in reach and fold secondary log actions into one unified menu across desktop and mobile. */
const runtimeLevelMenuItem = computed<MenuItem>(() => ({
  id: 'runtime-level',
  label: tr('内核输出级别'),
  icon: 'sliders',
  badge: RUNTIME_LEVEL_LABELS[kernelLogLevel.value](),
  groupLabel: tr('修改内核输出（非筛选）'),
  divider: true,
  disabled: Boolean(store.busy.logLevel),
  testId: 'runtime-log-level-menu',
  children: RUNTIME_LOG_LEVELS.map((level) => ({
    id: `runtime-level:${level}`,
    label: `${RUNTIME_LEVEL_LABELS[level]()} · ${level}`,
    checked: level === kernelLogLevel.value,
    testId: `runtime-log-level-option-${level}`,
  })),
}))

const moreItems = computed<MenuItem[]>(() => [
  ...(runtimeLevelInMenu.value ? [runtimeLevelMenuItem.value] : []),
  {
    id: 'wrap',
    label: wrap.value ? tr('关闭自动换行') : tr('开启自动换行'),
    icon: 'list',
    checked: wrap.value,
  },
  {
    id: 'copy',
    label: isFiltered.value
      ? tr('复制筛选 ({0})', { 0: lines.value.length })
      : tr('复制 {0} 行', { 0: lines.value.length }),
    icon: 'copy',
    divider: true,
    disabled: !lines.value.length,
    reason: emptyActionReason.value,
    testId: 'copy-logs',
  },
  {
    id: 'export',
    label: isFiltered.value
      ? tr('导出筛选 ({0})', { 0: lines.value.length })
      : tr('导出日志'),
    icon: 'download',
    disabled: !lines.value.length,
    reason: emptyActionReason.value,
    testId: 'export-logs',
  },
  {
    id: 'clear',
    label: tr('清空日志'),
    icon: 'trash',
    danger: true,
    disabled: !snap.value.logs.length,
    reason: tr('没有日志'),
    testId: 'clear-logs',
  },
])
function onMore(item: MenuItem) {
  if (item.id.startsWith('runtime-level:')) void onRuntimeLogLevelChange(item.id.slice('runtime-level:'.length))
  else if (item.id === 'wrap') wrap.value = !wrap.value
  else if (item.id === 'copy') void copyFiltered()
  else if (item.id === 'export') void exportLogs()
  else if (item.id === 'clear') confirmClear.value = true
}

/** Lines buffered since the freeze, found from the frozen tail so a capped buffer still counts. */
const newCount = computed(() => {
  if (!paused.value || !pausedAt.value) return 0
  const live = snap.value.logs
  const tail = frozen.value.length ? lineKey(frozen.value[frozen.value.length - 1] as LogLine) : null
  if (tail) {
    const index = live.findIndex((line) => lineKey(line) === tail)
    if (index >= 0) return live.length - index - 1
  }
  return live.filter((line) => line.time_ms > (pausedAt.value ?? 0)).length
})

function pause() {
  frozen.value = snap.value.logs
  pausedAt.value = Date.now()
  paused.value = true
}

function resume() {
  paused.value = false
  pausedAt.value = null
  frozen.value = []
  if (follow.value) void toBottom(true)
}

function togglePause() {
  if (paused.value) resume()
  else pause()
}

function onUserScrollIntent() {
  virtual.clearProgrammaticScroll()
}

function onScroll(event: Event) {
  const el = scroller.value
  if (!el) return
  const { programmatic, nearBottom } = virtual.onScroll(event, 24)
  if (programmatic && follow.value) {
    if (!nearBottom) void toBottom()
    return
  }
  follow.value = nearBottom
}

async function toBottom(force = false) {
  if (!force && !follow.value) return
  await nextTick()
  const el = scroller.value
  if (el && (force || follow.value)) {
    virtual.scrollToBottom(el)
    await nextTick()
    if (scroller.value === el && (force || follow.value)) {
      virtual.scrollToBottom(el)
    }
  }
  if (force) follow.value = true
}

let lastEntryKeys: string[] = []
let lastFilterSig = ''

function currentFilterSig(): string {
  return `${filter.value}|${query.value}|${paused.value ? 1 : 0}`
}

// The count stays pinned at the 1000-line cap, so a length watcher goes silent
// there. Watching the row list itself re-pins follow-tail after every append or
// trim, and compensates scrollTop on front-trim while reading history (R3, R31, R5).
watch(
  entries,
  (nextEntries) => {
    const sig = currentFilterSig()
    const nextKeys = nextEntries.map((entry) => entry.key)
    if (
      sig === lastFilterSig &&
      lastEntryKeys.length > 0 &&
      nextKeys.length > 0 &&
      lastEntryKeys[0] !== nextKeys[0]
    ) {
      const trimIndex = lastEntryKeys.indexOf(nextKeys[0]!)
      if (trimIndex > 0) {
        virtual.compensateFrontTrim(lastEntryKeys.slice(0, trimIndex), scroller.value, {
          follow: follow.value,
        })
      }
    }
    lastEntryKeys = nextKeys
    lastFilterSig = sig
    if (follow.value) void toBottom()
  },
  { immediate: true },
)
watch(paused, (on) => {
  rowMenuKey.value = null
  ctxMenu.value = null
  if (!on && follow.value) void toBottom()
})
watch([filter, query], () => {
  rowMenuKey.value = null
  ctxMenu.value = null
})
watch(wrap, () => {
  virtual.invalidate(scroller.value, { keepScroll: true })
  if (follow.value) void toBottom()
})

onMounted(() => {
  narrowQuery?.addEventListener?.('change', syncNarrowToolbar)
  const el = scroller.value
  if (el) {
    virtual.measure(el)
    lastScrollerWidth = el.clientWidth
    if (typeof ResizeObserver !== 'undefined') {
      containerObserver = new ResizeObserver((observed) => {
        const current = scroller.value
        if (!current) return
        const width = observed[0]?.contentRect.width ?? current.clientWidth
        virtual.measure(current)
        if (lastScrollerWidth > 0 && Math.abs(width - lastScrollerWidth) >= 1) {
          virtual.invalidate(current, { keepScroll: true })
          if (follow.value) void toBottom()
        }
        lastScrollerWidth = width
      })
      containerObserver.observe(el)
    }
  }
  void toBottom(true)
})

onBeforeUnmount(() => {
  narrowQuery?.removeEventListener?.('change', syncNarrowToolbar)
  rowObserver?.disconnect()
  rowObserver = null
  containerObserver?.disconnect()
  containerObserver = null
  rowElByKey.clear()
})

function textOf(line: LogLine) {
  return `${formatClock(line.time_ms)} [${line.level}] ${line.message}`
}

async function copyLine(line: LogLine) {
  await store.copyText(textOf(line), tr('已复制这行日志'))
}

async function copyFiltered() {
  if (!lines.value.length) return
  const feedback = isFiltered.value
    ? tr('已复制筛选出的 {0} 行日志', { 0: lines.value.length })
    : tr('已复制 {0} 行日志', { 0: lines.value.length })
  await store.copyText(lines.value.map(textOf).join('\n'), feedback)
}

async function exportLogs() {
  if (!lines.value.length) return
  try {
    const path = await store.backend.exportLogs(lines.value.map(textOf).join('\n'))
    const feedback = isFiltered.value
      ? tr('已导出筛选出的 {0} 行日志到 {1}', { 0: lines.value.length, 1: path })
      : tr('已导出到 {0}', { 0: path })
    store.toast(feedback, 'success')
  } catch (err) {
    store.toast(tr('导出失败：{0}', { 0: err instanceof Error ? err.message : String(err) }), 'error')
  }
}

async function clear() {
  confirmClear.value = false
  rowMenuKey.value = null
  ctxMenu.value = null
  detailLine.value = null
  const result = await store.clearLogs()
  frozen.value = []
  pausedAt.value = paused.value ? Date.now() : null
  if (result) store.toast(tr('日志已清空'), 'success')
}

function resetFilters() {
  query.value = ''
  filter.value = 'all'
}

function rowMenuItems(line: LogLine): MenuItem[] {
  const extracted = extractLogTarget(line.message)
  const items: MenuItem[] = [
    { id: 'detail', label: tr('查看详情'), icon: 'info' },
    { id: 'copy', label: tr('复制这行'), icon: 'copy' },
    {
      id: 'level',
      label: filter.value === line.level ? tr('恢复全部级别') : tr('仅看 {0} 级别', { 0: LABEL[line.level] }),
      icon: 'filter',
    },
  ]
  if (extracted) {
    items.push(
      {
        id: 'filter-target',
        label: tr('日志内筛选「{0}」', { 0: extracted.target }),
        icon: 'search',
      },
      {
        id: 'open-connections',
        label: tr('在连接页搜索「{0}」', { 0: extracted.target }),
        icon: 'activity',
      },
      {
        id: 'open-rule-match',
        label: tr('在规则页匹配测试「{0}」', { 0: extracted.target }),
        icon: 'route',
      },
    )
    if (isDomainTarget(extracted.target)) {
      items.push({
        id: 'open-dns-query',
        label: tr('DNS 查询「{0}」', { 0: extracted.target }),
        icon: 'locate',
      })
    }
  }
  items.push({
    id: 'traffic-stats',
    label: tr('查看流量统计'),
    icon: 'activity',
  })
  return items
}

function toggleRowMenu(key: string) {
  ctxMenu.value = null
  rowMenuKey.value = rowMenuKey.value === key ? null : key
}

function openRowContextMenu(line: LogLine, event: MouseEvent) {
  rowMenuKey.value = null
  if (props.compact) {
    detailLine.value = line
    return
  }
  ctxMenu.value = {
    x: event.clientX,
    y: event.clientY,
    line,
    items: rowMenuItems(line),
  }
}

function onContextSelect(item: MenuItem) {
  const line = ctxMenu.value?.line
  ctxMenu.value = null
  if (!line) return
  onRowAction(item, line)
}

function onRowClick(line: LogLine, event: MouseEvent) {
  if (!props.compact) return
  const target = event.target as HTMLElement | null
  if (target?.closest('button, a, [role="menu"]')) return
  const selection = typeof window !== 'undefined' ? window.getSelection()?.toString() : ''
  if (selection && selection.trim()) return
  detailLine.value = line
}

function onRowAction(item: MenuItem, line: LogLine) {
  rowMenuKey.value = null
  ctxMenu.value = null
  if (item.id === 'detail') {
    detailLine.value = line
    return
  }
  if (item.id === 'copy') {
    void copyLine(line)
    return
  }
  if (item.id === 'level') {
    filter.value = filter.value === line.level ? 'all' : line.level
    return
  }
  if (item.id === 'traffic-stats') {
    store.openTrafficStats()
    return
  }
  const extracted = extractLogTarget(line.message)
  if (!extracted) return
  if (item.id === 'filter-target') {
    query.value = extracted.target
  } else if (item.id === 'open-connections') {
    store.openConnectionSearch(extracted.target)
  } else if (item.id === 'open-rule-match') {
    store.openRuleMatch({ target: extracted.target, dstPort: extracted.port })
  } else if (item.id === 'open-dns-query') {
    store.openDnsQuery(extracted.target)
  }
}

const conflictAction = computed<{ message: string; label: string; tab: 'network' | 'tun'; focus?: string } | null>(() => {
  if (snap.value.connected) return null
  for (let i = source.value.length - 1; i >= 0; i -= 1) {
    const line = source.value[i]!
    if (line.level !== 'error') continue
    if (line.hint === 'port') {
      const labels = {
        mixed: '混合代理端口',
        http: 'HTTP 端口',
        socks: 'SOCKS 端口',
        redir: 'redir 端口',
        tproxy: 'tproxy 端口',
      } as const
      const kind = tr(labels[line.hint_kind ?? 'mixed'])
      return {
        message: tr('本地监听端口冲突导致内核未能启动，可前往网络设置更换{0}后重新连接。', { 0: kind }),
        label: tr('更换{0}', { 0: kind }),
        tab: 'network',
        focus: line.hint_kind && line.hint_kind !== 'mixed' ? 'extra-ports' : 'mixed-port',
      }
    }
    if (line.hint === 'tun') {
      return {
        message: tr('虚拟网卡冲突导致内核未能启动，可前往 TUN 设置调整或关闭其他 VPN 后重试。'),
        get label() { return tr('TUN 设置') },
        tab: 'tun',
      }
    }
  }
  return null
})
</script>

<template>
  <div class="page logs">
    <Teleport v-if="useMobileBackActions" to="#mobile-back-actions">
      <button
        type="button"
        class="btn ghost sm mobile-back-pause"
        :class="{ active: paused }"
        :disabled="!canPause"
        :title="!canPause ? tr('未连接且暂无日志') : undefined"
        :aria-pressed="paused"
        data-testid="pause-logs"
        @click="togglePause"
      >
        <Icon :name="paused ? 'play' : 'pause'" :size="14" />{{ paused ? tr('继续') : tr('暂停') }}
      </button>
    </Teleport>

    <LargeTitleHeader :title="tr('日志')">
      <template #subtitle>
        <span data-testid="log-count">{{ source.length }} {{ tr('条') }}</span>
        <template v-if="isFiltered"> {{ tr('· 显示') }} {{ lines.length }} {{ tr('条') }}</template>
        <template v-if="counts.warning > 0 || counts.error > 0"> · {{ counts.warning }} {{ tr('警告 ·') }} {{ counts.error }} {{ tr('错误') }}</template>
        <template v-if="paused"> {{ tr('· 暂停于') }} {{ formatClock(pausedAt ?? 0) }}</template>
      </template>
      <template v-if="!useMobileBackActions" #actions>
        <button
          type="button"
          class="btn ghost sm"
          :class="{ active: paused }"
          :disabled="!canPause"
          :title="!canPause ? tr('未连接且暂无日志') : undefined"
          :aria-pressed="paused"
          data-testid="pause-logs"
          @click="togglePause"
        >
          <Icon :name="paused ? 'play' : 'pause'" :size="14" />{{ paused ? tr('继续') : tr('暂停') }}
        </button>
      </template>
    </LargeTitleHeader>
    <p v-if="paused" class="muted small log-status" role="status" aria-live="polite" data-testid="log-paused"> {{ tr('已暂停，新增') }} <strong data-testid="log-new">{{ newCount }}</strong> {{ tr('条日志；') }}<button type="button" class="link-btn" data-testid="log-resume-inline" @click="resume()">{{ tr('继续') }}</button>{{ tr('后追平。') }} </p>

    <PageToolbar
      v-model="query"
      class="log-toolbar"
      :placeholder="tr('搜索日志')"
      :count="isFiltered ? `${lines.length}/${source.length}` : undefined"
      :menu-items="moreItems"
      :menu-label="tr('更多日志操作')"
      @select="onMore"
    >
      <template #filters>
        <Segmented v-model="filter" class="log-level-filter" :options="filterOptions" size="sm" :scrollable="compact" :label="tr('日志级别')" />
        <div v-if="!runtimeLevelInMenu" class="log-runtime-level" :title="RUNTIME_LEVEL_HELP()">
          <span class="small muted log-runtime-label" data-testid="runtime-log-level-label">{{ tr('内核输出级别') }}</span>
          <Icon name="info" :size="13" class="log-runtime-help" :label="RUNTIME_LEVEL_HELP()" data-testid="runtime-log-level-help" />
          <SelectField
            :model-value="kernelLogLevel"
            :options="runtimeLevelOptions"
            :sheet="compact"
            size="sm"
            :label="tr('内核输出级别')"
            :disabled="Boolean(store.busy.logLevel)"
            data-testid="runtime-log-level-select"
            @update:model-value="onRuntimeLogLevelChange"
          />
        </div>
      </template>
      <template #actions>
        <button v-if="isFiltered" type="button" class="btn ghost sm" data-testid="reset-log-toolbar" @click="resetFilters"> {{ tr('重置') }} </button>
      </template>
    </PageToolbar>

    <div v-if="conflictAction" class="banner error log-conflict" role="alert" data-testid="log-conflict">
      <Icon name="alert" :size="16" />
      <span class="grow small">{{ conflictAction.message }}</span>
      <button
        type="button"
        class="btn ghost sm"
        data-testid="logs-open-settings"
        @click="store.openSettings(conflictAction.tab, conflictAction.focus)"
      >
        <Icon name="sliders" :size="14" />{{ conflictAction.label }}
      </button>
    </div>

    <div v-if="debugFilterMuted && lines.length" class="banner info small log-debug-hint" role="status" data-testid="logs-debug-hint">
      <Icon name="info" :size="15" />
      <span class="grow">{{ tr('当前内核输出级别为「{0}」，新的 DBG 日志不会被记录。', { 0: RUNTIME_LEVEL_LABELS[kernelLogLevel]() }) }}</span>
      <button
        type="button"
        class="btn ghost sm"
        :disabled="Boolean(store.busy.logLevel)"
        data-testid="logs-enable-debug"
        @click="onRuntimeLogLevelChange('debug')"
      >
        {{ tr('切换为调试') }}
      </button>
    </div>

    <div class="card log-card" :class="{ paused, 'is-idle': idleEmpty }" data-testid="log-card">
      <div
        ref="scroller"
        class="log-scroll"
        :class="{ 'no-wrap': !wrap }"
        data-testid="log-scroll"
        role="region"
        :aria-label="tr('日志内容')"
        tabindex="0"
        @scroll="onScroll"
        @wheel.passive="onUserScrollIntent"
        @touchstart.passive="onUserScrollIntent"
        @pointerdown.passive="onUserScrollIntent"
      >
        <EmptyState
          v-if="!lines.length && debugFilterMuted"
          compact
          variant="no-match"
          icon="terminal"
          :title="tr('当前未开启调试日志')"
          :description="tr('当前内核输出级别为「{0}」，不会输出 DBG 日志。切换到调试级别后可实时查看。', { 0: RUNTIME_LEVEL_LABELS[kernelLogLevel]() })"
          data-testid="logs-debug-empty"
        >
          <template #action>
            <div class="log-empty-actions">
              <button
                type="button"
                class="btn primary sm"
                :disabled="Boolean(store.busy.logLevel)"
                data-testid="logs-enable-debug"
                @click="onRuntimeLogLevelChange('debug')"
              >
                {{ tr('切换内核到调试级别') }}
              </button>
              <button
                v-if="source.length"
                type="button"
                class="btn ghost sm"
                data-testid="clear-log-filter"
                @click="resetFilters"
              >
                {{ tr('清空筛选') }}
              </button>
            </div>
          </template>
        </EmptyState>
        <EmptyState
          v-else-if="!lines.length && !source.length && !snap.connected"
          compact
          variant="unavailable"
          icon="terminal"
          :title="tr('暂无日志')"
          :description="tr('连接后内核输出会出现在这里。')"
        >
          <template #action>
            <button
              type="button"
              class="btn primary sm"
              :disabled="store.connecting.value"
              :aria-busy="store.connecting.value || undefined"
              data-testid="logs-empty-connect"
              @click="store.connect()"
            >
              <span v-if="store.connecting.value" class="spinner xs" aria-hidden="true" />
              <Icon v-else :name="store.hasProfiles.value ? 'power' : 'plus'" :size="14" />
              {{ store.hasProfiles.value ? (store.connecting.value ? tr('连接中') : tr('立即连接')) : tr('添加配置') }}
            </button>
          </template>
        </EmptyState>
        <EmptyState
          v-else-if="!lines.length"
          compact
          :variant="source.length ? 'no-match' : 'no-data'"
          :icon="source.length ? undefined : 'terminal'"
          :title="source.length ? tr('没有匹配的日志') : tr('暂无日志')"
          :description="source.length ? tr('换一个关键词或级别，或清空当前筛选。') : tr('内核输出会实时出现在这里。')"
        >
          <template v-if="source.length" #action>
            <button type="button" class="btn ghost sm" data-testid="clear-log-filter" @click="resetFilters">{{ tr('清空筛选') }}</button>
          </template>
        </EmptyState>
        <template v-else>
          <div
            v-if="virtual.offset.value > 0"
            class="log-spacer"
            aria-hidden="true"
            :style="{ height: `${virtual.offset.value}px` }"
          ></div>
          <div
            v-for="item in visibleEntries"
            :key="item.entry.key"
            :ref="(el) => bindRow(item.entry.key, item.index, el)"
            class="log-line"
            :class="[item.entry.line.level, { 'menu-open': rowMenuKey === item.entry.key, 'is-compact-row': compact }]"
            :data-log-index="item.index"
            :data-log-line="lineKey(item.entry.line)"
            :data-log-key="item.entry.key"
            @click="onRowClick(item.entry.line, $event)"
            @contextmenu.prevent="openRowContextMenu(item.entry.line, $event)"
          >
            <span class="log-time mono">{{ formatClock(item.entry.line.time_ms) }}</span>
            <button
              type="button"
              class="log-level mono"
              :title="filter === item.entry.line.level ? tr('点击恢复全部级别') : tr('仅看 {0} 级别日志', { 0: LABEL[item.entry.line.level] })"
              data-testid="log-level-badge"
              @click.stop="filter = filter === item.entry.line.level ? 'all' : item.entry.line.level"
            >{{ LABEL[item.entry.line.level] }}</button>
            <span class="log-msg mono">
              <HighlightText :text="item.entry.line.message" :query="query" />
            </span>
            <span v-if="compact" class="log-compact-chevron" aria-hidden="true">
              <Icon name="chevron-right" :size="14" />
            </span>
            <div v-else class="log-line-actions">
              <button
                type="button"
                class="icon-btn sm log-copy"
                :aria-label="tr('复制 {0} 的这行日志', { 0: formatClock(item.entry.line.time_ms) })"
                :title="tr('复制这行')"
                data-testid="copy-log-line"
                @click="copyLine(item.entry.line)"
              >
                <Icon name="copy" :size="13" />
              </button>
              <div class="menu-anchor log-row-menu">
                <button
                  type="button"
                  class="icon-btn sm log-more-btn"
                  :aria-label="tr('更多行操作')"
                  :title="tr('日志行操作')"
                  aria-haspopup="menu"
                  :aria-expanded="rowMenuKey === item.entry.key"
                  data-testid="log-line-more"
                  @click.stop="toggleRowMenu(item.entry.key)"
                >
                  <Icon name="more" :size="13" />
                </button>
                <Menu
                  v-if="rowMenuKey === item.entry.key"
                  :open="true"
                  :items="rowMenuItems(item.entry.line)"
                  :label="tr('日志行操作')"
                  @select="onRowAction($event, item.entry.line)"
                  @close="rowMenuKey = null"
                />
              </div>
            </div>
          </div>
          <div
            v-if="virtual.tail.value > 0"
            class="log-spacer"
            aria-hidden="true"
            :style="{ height: `${virtual.tail.value}px` }"
          ></div>
        </template>
      </div>
      <Transition name="menu-pop">
        <button v-if="!follow" type="button" class="jump" data-testid="log-jump" @click="toBottom(true)">
          <Icon name="down" :size="14" />{{ tr('最新') }} </button>
      </Transition>
    </div>

    <Modal
      :open="detailLine !== null"
      :title="tr('日志详情')"
      :subtitle="detailLine ? formatClock(detailLine.time_ms) : undefined"
      detent="medium"
      @close="detailLine = null"
    >
      <div v-if="detailLine" class="log-detail-body" data-testid="log-detail-body">
        <div class="log-detail-meta">
          <span class="log-level mono" :class="detailLine.level">{{ LABEL[detailLine.level] }}</span>
          <span class="mono small muted">{{ formatClock(detailLine.time_ms) }}</span>
          <span v-if="detailExtracted" class="tag sm mono">{{ detailExtracted.target }}{{ detailExtracted.port ? `:${detailExtracted.port}` : '' }}</span>
        </div>
        <pre class="log-detail-message mono" data-selectable>{{ detailLine.message }}</pre>
        <div class="chips log-detail-chips">
          <button
            type="button"
            class="chip"
            @click="filter = filter === detailLine.level ? 'all' : detailLine.level; detailLine = null"
          >
            <Icon name="filter" :size="13" />{{ filter === detailLine.level ? tr('恢复全部级别') : tr('仅看 {0} 级别', { 0: LABEL[detailLine.level] }) }}
          </button>
          <template v-if="detailExtracted">
            <button
              type="button"
              class="chip"
              @click="query = detailExtracted.target; detailLine = null"
            >
              <Icon name="search" :size="13" />{{ tr('日志内筛选') }}
            </button>
            <button
              type="button"
              class="chip"
              @click="store.openConnectionSearch(detailExtracted.target); detailLine = null"
            >
              <Icon name="activity" :size="13" />{{ tr('在连接页搜索') }}
            </button>
            <button
              type="button"
              class="chip"
              @click="store.openRuleMatch({ target: detailExtracted.target, dstPort: detailExtracted.port }); detailLine = null"
            >
              <Icon name="route" :size="13" />{{ tr('规则匹配测试') }}
            </button>
            <button
              v-if="isDomainTarget(detailExtracted.target)"
              type="button"
              class="chip"
              data-testid="log-detail-dns-query"
              @click="store.openDnsQuery(detailExtracted.target); detailLine = null"
            >
              <Icon name="locate" :size="13" />{{ tr('DNS 查询') }}
            </button>
          </template>
          <button
            type="button"
            class="chip"
            data-testid="log-detail-traffic-stats"
            @click="store.openTrafficStats(); detailLine = null"
          >
            <Icon name="activity" :size="13" />{{ tr('查看流量统计') }}
          </button>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="detailLine = null">{{ tr('关闭') }}</button>
        <button
          v-if="detailLine"
          type="button"
          class="btn primary"
          data-testid="log-detail-copy"
          @click="copyLine(detailLine)"
        >
          <Icon name="copy" :size="15" />{{ tr('复制这行') }}
        </button>
      </template>
    </Modal>

    <Modal :open="confirmClear" :title="tr('清空日志')" @close="confirmClear = false">
      <p class="small">{{ tr('将清空当前') }} {{ snap.logs.length }} {{ tr('条日志，操作无法撤销。') }}</p>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="cancel-clear-logs" @click="confirmClear = false">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" data-testid="confirm-clear-logs" @click="clear">{{ tr('清空日志') }}</button>
      </template>
    </Modal>

    <ContextMenu
      :open="Boolean(ctxMenu)"
      :x="ctxMenu?.x ?? 0"
      :y="ctxMenu?.y ?? 0"
      :items="ctxMenu?.items ?? []"
      :label="tr('日志行操作')"
      @select="onContextSelect"
      @close="ctxMenu = null"
    />
  </div>
</template>

<style scoped>
.log-runtime-level {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex: none;
}
.log-runtime-label {
  white-space: nowrap;
}
.log-runtime-help {
  margin-left: -2px;
  color: var(--text-3);
  cursor: help;
}
.log-empty-actions {
  display: inline-flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: var(--space-2);
}
.log-line.is-compact-row {
  cursor: pointer;
}
.log-detail-body {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
}
.log-detail-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--space-2);
}
.log-detail-meta .log-level.debug {
  background: var(--tint-violet);
  border-color: color-mix(in srgb, var(--tint-violet-ink) 22%, transparent);
  color: var(--tint-violet-ink);
}
.log-detail-meta .log-level.info {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent-ink);
}
.log-detail-meta .log-level.warning {
  background: var(--fair-soft);
  border-color: color-mix(in srgb, var(--fair) 28%, transparent);
  color: var(--fair-ink);
}
.log-detail-meta .log-level.error {
  background: var(--poor-soft);
  border-color: color-mix(in srgb, var(--poor) 28%, transparent);
  color: var(--poor-ink);
}
.log-detail-message {
  margin: 0;
  padding: var(--space-3);
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 0;
  box-shadow: none;
  font-size: var(--text-sm);
  line-height: var(--leading-relaxed);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  user-select: text;
  max-height: 44vh;
  overflow-y: auto;
}
.log-detail-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
</style>
