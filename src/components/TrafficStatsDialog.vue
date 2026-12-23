<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import DailyBars from './DailyBars.vue'
import EmptyState from './EmptyState.vue'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import Toggle from './Toggle.vue'
import TrafficDetail from './traffic/TrafficDetail.vue'
import TrafficRanking from './traffic/TrafficRanking.vue'
import TrafficSummary, { type SummaryChange } from './traffic/TrafficSummary.vue'
import {
  clockLabel,
  comparisonGapLabel,
  comparisonLabel,
  dayLabel,
  daySlots,
  fullDayLabel,
  hourSlots,
  hourTitle,
  periodTitle,
  spanLabel,
} from './traffic/labels'
import { historyRows, insightRowsOf, sortRows, sumUsage, type TrafficRow, type TrafficSort, type TrafficTarget, type Usage } from './traffic/rows'
import { formatBytes } from '../lib/format'
import { t, tr } from '../lib/i18n'
import { insightNameLabel } from '../lib/i18n/diagnostics'
import { useStore } from '../lib/store'
import { trafficPreferences, type TrafficPeriodKind, type TrafficStatsGrouping } from '../lib/toolResults'
import { trafficCsv, trafficExportName, trafficJson, type TrafficExport } from '../lib/trafficExport'
import {
  addDays,
  clipSpan,
  includesDay,
  isDateKey,
  oldestDay,
  pageAnchor,
  periodSpan,
  planComparison,
  relativeChange,
  sameSpan,
  spanLength,
  type DateSpan,
} from '../lib/trafficPeriods'
import { INSIGHT_UNKNOWN_APP, localDateKey, type HourlyTrafficPoint, type TrafficHistoryView } from '../lib/types'
import { layerDepth, registerLayer } from '../lib/ui/focus'
import { useServerMode } from '../lib/webSession'

/**
 * Traffic stats (R1-R3, R43): browse days, weeks and months, pick a column to
 * narrow everything below to that day, and drill into a row. Whatever is on
 * screen stays until the next range has arrived. Drill-downs are layers of the
 * same dialog, so Escape and the system back gesture leave them one at a time.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()
const serverMode = useServerMode()

/** How often the running period is read again while the dialog is visible. */
const REFRESH_MS = 10_000
const INSIGHT_DAYS = 30

const root = ref<HTMLElement | null>(null)
const preferences = trafficPreferences.read()
const kind = ref<TrafficPeriodKind>(store.trafficStatsPeriod.value ?? preferences.period)
const grouping = ref<TrafficStatsGrouping>(preferences.grouping)
function remember() {
  trafficPreferences.write({ period: kind.value, grouping: grouping.value })
}

// ── Period ──
/** The backend's calendar day; it wins over this clock once a range has been read. */
const today = ref(localDateKey())
const anchor = ref(today.value)
const custom = ref<DateSpan>({ from: addDays(today.value, -6), to: today.value })
/** The dates were typed in, so they no longer move along with today. */
const customChosen = ref(false)

const latest = computed(() => store.trafficStats.value)
const retention = computed(() => latest.value?.retention_days ?? 90)
const oldest = computed(() => oldestDay(today.value, retention.value))
/** The calendar period, with days still to come. */
const period = computed<DateSpan>(() => (kind.value === 'custom' ? custom.value : periodSpan(kind.value, anchor.value)))
/** The part of it that can hold data; this is what gets requested. */
const wanted = computed(() => clipSpan(period.value, oldest.value, today.value))
const running = computed(() => includesDay(period.value, today.value))
const previousAnchor = computed(() => pageAnchor(period.value, -1, oldest.value, today.value))
const nextAnchor = computed(() => pageAnchor(period.value, 1, oldest.value, today.value))

/** What is on screen: always one period together with its own rows. */
interface Shown {
  kind: TrafficPeriodKind
  period: DateSpan
  span: DateSpan
  today: string
  view: TrafficHistoryView
}
const shown = shallowRef<Shown | null>(null)
const revision = ref(0)
const stale = computed(() => Boolean(shown.value && !sameSpan(shown.value.period, period.value)))
const loadError = ref<string | null>(null)
let closed = false

const periodOptions = computed(() => [
  { id: 'day' as const, label: tr('日') },
  { id: 'week' as const, label: tr('周') },
  { id: 'month' as const, label: tr('月') },
  { id: 'custom' as const, label: t('traffic.range.custom') },
])
const title = computed(() => periodTitle(kind.value, period.value, today.value))
const subtitle = computed(() => {
  const dates = spanLabel(period.value, today.value)
  return dates === title.value ? '' : dates
})
const pageLabels = computed(() => ({
  day: [tr('前一天'), tr('后一天'), tr('回到今天')],
  week: [tr('前一周'), tr('后一周'), tr('回到本周')],
  month: [tr('前一个月'), tr('后一个月'), tr('回到本月')],
  custom: ['', '', ''],
})[kind.value])

/** Take over a fresh read, unless a newer range has been asked for since. */
function accept(view: TrafficHistoryView | null) {
  if (!view || closed) return
  if (view.today !== today.value) {
    // Midnight passed, or the server lives in another time zone.
    const following = kind.value !== 'custom' && running.value
    today.value = view.today
    if (following || anchor.value > view.today) anchor.value = view.today
    if (!customChosen.value) custom.value = { from: addDays(view.today, -6), to: view.today }
  }
  // A new day moved the range after it was requested: these rows are for the old one.
  if (!sameSpan(requested, wanted.value) && !sameSpan(view, wanted.value)) {
    reloadDue = true
    return
  }
  const changed = !sameSpan(shown.value?.period, period.value)
  shown.value = { kind: kind.value, period: period.value, span: wanted.value, today: today.value, view }
  if (changed) {
    focusDay.value = null
    focusHour.value = null
  }
  revision.value += 1
  loadError.value = null
  void loadInsights()
  void loadBaseline()
}
watch(latest, accept, { flush: 'sync' })
/** The store drops a request made while it hands over a result, so the next one waits for the read to end. */
let reloadDue = false
watch(store.trafficStatsBusy, (reading) => {
  if (reading || !reloadDue || closed) return
  void load()
})

let loadSeq = 0
let requested: DateSpan | null = null
async function load() {
  const seq = ++loadSeq
  reloadDue = false
  requested = wanted.value
  const { from, to } = requested
  const isToday = from === today.value && to === today.value
  await store.loadTrafficStats(isToday ? 'today' : 'custom', isToday ? null : from, isToday ? null : to)
  if (seq === loadSeq && !closed) loadError.value = store.trafficStatsError.value
}

function choosePeriod(next: TrafficPeriodKind) {
  if (next === kind.value) return
  const day = focusDay.value ?? wanted.value.to
  if (next === 'custom') {
    custom.value = { ...wanted.value }
    customChosen.value = false
  } else if (running.value && !focusDay.value) {
    anchor.value = today.value
  } else {
    anchor.value = day
  }
  kind.value = next
  remember()
  void load()
}

function page(to: string | null) {
  if (!to) return
  anchor.value = to
  void load()
}

/** The 24 hours of the selected day, as a period of its own. */
function openDay() {
  if (!focusDay.value) return
  anchor.value = focusDay.value
  kind.value = 'day'
  remember()
  void load()
}

function setCustom(end: 'from' | 'to', value: string) {
  if (!isDateKey(value)) return
  const next = clipSpan({ from: value, to: value }, oldest.value, today.value).from
  const { from, to } = custom.value
  custom.value = end === 'from'
    ? { from: next, to: next > to ? next : to }
    : { from: next < from ? next : from, to: next }
  customChosen.value = true
  void load()
}

// ── Selection ──
const focusDay = ref<string | null>(null)
const focusHour = ref<number | null>(null)
/** What the summary, the rankings and the export cover. */
const scope = computed<DateSpan>(() =>
  focusDay.value ? { from: focusDay.value, to: focusDay.value } : shown.value?.span ?? wanted.value,
)
const shownToday = computed(() => shown.value?.today ?? today.value)
const recordedSince = computed(() => {
  const view = shown.value?.view
  if (!view) return null
  // Older backends do not say; the oldest row on screen is the best known answer.
  return view.recorded_since ?? view.entries.reduce<string | null>((first, { date }) => (!first || date < first ? date : first), null)
})

function selectDay(key: string) {
  focusDay.value = focusDay.value === key ? null : key
  void loadInsights()
}
function selectHour(key: string) {
  focusHour.value = focusHour.value === Number(key) ? null : Number(key)
}
function resetSelection() {
  focusHour.value = null
  if (!focusDay.value) return
  focusDay.value = null
  void loadInsights()
}

const scopeEntries = computed(() => {
  const entries = shown.value?.view.entries ?? []
  return focusDay.value ? entries.filter((entry) => entry.date === focusDay.value) : entries
})
const scopeUsage = computed(() => sumUsage(scopeEntries.value))
const scopeBytes = computed(() => scopeUsage.value.upload + scopeUsage.value.download)

// ── Charts ──
const multiDay = computed(() => Boolean(shown.value && spanLength(shown.value.period) > 1))
const dayUsage = computed(() => {
  const days = new Map<string, Usage>()
  for (const entry of shown.value?.view.entries ?? []) {
    const day = days.get(entry.date) ?? { upload: 0, download: 0 }
    day.upload += entry.upload
    day.download += entry.download
    days.set(entry.date, day)
  }
  return days
})
const daily = computed(() => {
  const current = shown.value
  if (!current || !multiDay.value) return []
  const since = recordedSince.value
  return daySlots(current.period, current.today, dayUsage.value, (date) => Boolean(since && date >= since && date >= current.span.from))
})
/** Null when the day has no hourly data, which is not a day without traffic. */
const hours = computed<HourlyTrafficPoint[] | null>(() => {
  const current = shown.value
  if (!current || multiDay.value) return null
  const { view } = current
  if (view.hourly_available) return view.hourly ?? null
  const older = current.span.to === current.today ? view.hourly_today : undefined
  return older?.some((point) => point.upload + point.download > 0) ? older : null
})
const hourly = computed(() => {
  const isToday = shown.value?.span.to === localDateKey() && shownToday.value === localDateKey()
  return hours.value ? hourSlots(hours.value, isToday ? new Date().getHours() : null) : []
})
const focusedHour = computed(() => (focusHour.value === null ? null : hourly.value[focusHour.value] ?? null))

// ── Change against the previous period ──
const plan = computed(() => {
  const current = shown.value
  if (!current || focusDay.value) return null
  return planComparison(current.kind, current.period, {
    today: current.today,
    hour: finishedHours(),
    oldest: oldest.value,
    recordedSince: recordedSince.value,
  })
})
/** Hours of today that are over. A server elsewhere is only trusted up to its latest traffic. */
function finishedHours(): number {
  void revision.value
  if (shownToday.value !== localDateKey()) return 0
  const hour = new Date().getHours()
  if (!serverMode.value) return hour
  const last = (hours.value ?? []).reduce((max, point) => (point.upload + point.download > 0 ? point.hour : max), 0)
  return Math.min(hour, last)
}
const baseline = shallowRef<{ span: DateSpan; view: TrafficHistoryView } | null>(null)
let baselineSeq = 0
/** Finished days do not change, so one read per span is enough. */
async function loadBaseline() {
  const current = plan.value
  if (!current || typeof current === 'string' || sameSpan(baseline.value?.span, current.previous)) return
  const seq = ++baselineSeq
  const { from, to } = current.previous
  try {
    const view = await store.backend.trafficHistory('custom', from, to)
    if (seq === baselineSeq && !closed) baseline.value = { span: current.previous, view }
  } catch {
    // The period itself is on screen; only the comparison stays out until the next refresh.
  }
}

const change = computed<SummaryChange | null>(() => {
  const current = plan.value
  const on = shown.value
  if (!current || !on || focusHour.value !== null) return null
  if (typeof current === 'string') return { label: comparisonGapLabel(current, on.kind), change: null }
  if (!sameSpan(baseline.value?.span, current.previous)) return { label: comparisonLabel(on.kind, current, spanLength(on.period)), change: null }
  const before = baseline.value!.view
  let earlier: number
  let now: number
  if (current.basis === 'hours') {
    const until = current.untilHour ?? 0
    const bytesUntil = (points: readonly HourlyTrafficPoint[]) =>
      points.reduce((sum, point) => (point.hour < until ? sum + point.upload + point.download : sum), 0)
    if (!hours.value || !before.hourly_available) return { label: comparisonGapLabel('no-history', on.kind), change: null }
    now = bytesUntil(hours.value)
    earlier = bytesUntil(before.hourly ?? [])
  } else {
    const inside = sumUsage(on.view.entries.filter((entry) => includesDay(current.current, entry.date)))
    const past = sumUsage(before.entries)
    now = inside.upload + inside.download
    earlier = past.upload + past.download
  }
  const difference = relativeChange(now, earlier)
  if (difference === null) return { label: comparisonGapLabel('no-history', on.kind), change: null }
  const detail = current.basis === 'hours'
    ? tr('截至 {0}，昨天为 {1}', { 0: clockLabel(current.untilHour ?? 0), 1: formatBytes(earlier) })
    : current.basis === 'days'
      ? tr('截至昨日，{0}为 {1}', { 0: spanLabel(current.previous, on.today), 1: formatBytes(earlier) })
      : tr('{0}为 {1}', { 0: spanLabel(current.previous, on.today), 1: formatBytes(earlier) })
  return { label: comparisonLabel(on.kind, current, spanLength(on.period)), change: difference, detail }
})

// ── Rankings ──
const insightsOn = computed(() => Boolean(store.app.value?.traffic_insights))
const insights = computed(() => (insightsOn.value ? store.trafficInsights.value : null))
/** The range the insight rows on screen belong to. */
const insightsSpan = shallowRef<DateSpan | null>(null)
const insightsStale = computed(() => insightsOn.value && !sameSpan(insightsSpan.value, scope.value))
async function loadInsights() {
  if (!insightsOn.value || !shown.value) return
  // Always by date: "today" could already be the next day by the time it is read.
  const { from, to } = scope.value
  const view = await store.loadTrafficInsights('custom', from, to)
  if (view) insightsSpan.value = { from, to }
}
const insightsError = computed(() => (insightsOn.value ? store.trafficInsightsError.value : null))
/** Insight rows that cover exactly the selected range; the only ones that may be exported. */
const scopeInsights = computed(() => {
  const view = insightsStale.value ? null : insights.value
  return view && (view.apps.length || view.domains.length) ? view : null
})
watch(insightsOn, () => {
  insightsSpan.value = null
  void loadInsights()
})

const groupingOptions = computed(() => [
  { id: 'profile' as const, label: t('traffic.group.profile') },
  { id: 'group' as const, label: t('traffic.group.group') },
  { id: 'node' as const, label: t('traffic.group.node') },
  { id: 'app' as const, label: tr('按应用') },
  { id: 'domain' as const, label: tr('按域名') },
])
const groupingLabel = computed(() => groupingOptions.value.find((option) => option.id === grouping.value)?.label ?? '')
const insightKind = computed(() => (grouping.value === 'app' || grouping.value === 'domain' ? grouping.value : null))
const query = ref('')
const sort = ref<TrafficSort>('total')
const route = ref<'all' | 'proxy' | 'direct'>('all')
const routeOptions = computed(() => [
  { id: 'all' as const, label: tr('全部') },
  { id: 'proxy' as const, label: tr('经代理') },
  { id: 'direct' as const, label: tr('直连') },
])
function chooseGrouping(next: TrafficStatsGrouping) {
  if (next === grouping.value) return
  grouping.value = next
  query.value = ''
  remember()
}

const insightItems = computed(() =>
  insightKind.value ? (insightKind.value === 'app' ? insights.value?.apps : insights.value?.domains) ?? [] : [],
)
const rows = computed<TrafficRow[]>(() =>
  grouping.value === 'app' || grouping.value === 'domain'
    ? insightRowsOf(insightItems.value, grouping.value, route.value)
    : historyRows(scopeEntries.value, grouping.value),
)
/** Insights read a moment later than the history can be slightly ahead of it. */
const whole = computed(() => {
  const listed = sumUsage(insightItems.value)
  return Math.max(scopeBytes.value, listed.upload + listed.download)
})
const uncounted = computed(() => {
  if (!insightItems.value.length || insightsStale.value) return 0
  const listed = sumUsage(insightItems.value)
  const missing = scopeBytes.value - listed.upload - listed.download
  return missing > scopeBytes.value * 0.005 ? missing : 0
})
const insightsExpired = computed(() => scope.value.to < addDays(shownToday.value, 1 - INSIGHT_DAYS))
const hasUnknownApp = computed(() => grouping.value === 'app' && insightItems.value.some((item) => item.name === INSIGHT_UNKNOWN_APP))
const routeShare = computed(() => {
  let direct = 0
  for (const entry of scopeEntries.value) if (entry.direct) direct += entry.upload + entry.download
  return { proxy: scopeBytes.value - direct, direct }
})

// ── Drill-down ──
interface Level {
  id: number
  target: TrafficTarget
  release: () => void
  /** Layers open right after this one, to tell when something sits on top of it. */
  depth: number
  /** Where the page below was left. */
  scroll: number
  rowKey: string
}
const levels = ref<Level[]>([])
let nextLevel = 0
const scroller = () => root.value?.closest<HTMLElement>('.modal-body') ?? null
const topPage = () => root.value?.querySelector<HTMLElement>(`[data-level="${levels.value.at(-1)?.id ?? 'root'}"]`) ?? null

async function openRow(row: TrafficRow) {
  if (!row.target) return
  const release = registerLayer(back)
  levels.value.push({
    id: ++nextLevel,
    target: row.target,
    release,
    depth: layerDepth(),
    scroll: scroller()?.scrollTop ?? 0,
    rowKey: row.key,
  })
  await nextTick()
  const body = scroller()
  if (body) body.scrollTop = 0
  topPage()?.querySelector<HTMLElement>('[data-traffic-back]')?.focus({ preventScroll: true })
}

async function back() {
  const level = levels.value.pop()
  if (!level) return
  level.release()
  await nextTick()
  const body = scroller()
  if (body) {
    body.scrollTop = level.scroll
    // Windowed rows follow the scroll position before one of them can take the focus.
    body.dispatchEvent(new Event('scroll'))
    await nextTick()
  }
  const row = [...(topPage()?.querySelectorAll<HTMLElement>('tr[data-key]') ?? [])].find((item) => item.dataset.key === level.rowKey)
  row?.querySelector<HTMLElement>('button')?.focus({ preventScroll: true })
}

function leaveAll() {
  for (const level of levels.value.splice(0)) level.release()
}

/** Ahead of the dialog's own Escape, which would close everything at once. */
function onEscape(event: KeyboardEvent) {
  const level = levels.value.at(-1)
  if (event.key !== 'Escape' || event.isComposing || !level || layerDepth() > level.depth) return
  const field = event.target
  if (field instanceof HTMLInputElement && field.matches('[data-traffic-search]') && field.value) return
  event.preventDefault()
  event.stopPropagation()
  void back()
}

/** Clearing and switching insights off leave nothing to look into. */
watch(insightsOn, (on) => {
  if (!on) leaveAll()
})

// ── Recording ──
const enabled = computed(() => latest.value?.enabled ?? false)
const recordingBusy = ref(false)
async function enable() {
  recordingBusy.value = true
  await store.setTrafficRecording(true)
  recordingBusy.value = false
}
/** Insights are fed by the history recorder, so it is switched on along with them. */
async function enableInsights() {
  if (!enabled.value) await enable()
  if (enabled.value) await store.setTrafficInsights(true)
}

// ── Menu, clearing and export ──
const moreOpen = ref(false)
const moreAnchor = ref<HTMLElement | null>(null)
const confirmingClear = ref<false | 'all' | 'insights'>(false)
const busy = computed(() => store.trafficStatsBusy.value)
/** Waits for insights that are on their way, but not for ones that failed: the history stands on its own. */
const canExport = computed(() =>
  Boolean(shown.value && !stale.value && (!insightsStale.value || insightsError.value) && (scopeEntries.value.length || scopeInsights.value)),
)
const moreItems = computed<MenuItem[]>(() => [
  {
    id: 'export-csv', label: t('traffic.exportCsv'), icon: 'download', disabled: !canExport.value, testId: 'traffic-export-csv',
    groupLabel: tr(insightsStale.value && insightsError.value ? '导出范围：{0}，不含应用与域名' : '导出范围：{0}', { 0: spanLabel(scope.value, shownToday.value) }),
  },
  { id: 'export-json', label: t('traffic.exportJson'), icon: 'download', disabled: !canExport.value, testId: 'traffic-export-json' },
  { id: 'clear-insights', label: tr('清除洞察数据'), icon: 'trash', divider: true, testId: 'traffic-clear-insights' },
  { id: 'clear', label: t('traffic.clear'), icon: 'trash', danger: true, disabled: !recordedSince.value, testId: 'traffic-clear' },
])
function onMore(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'export-csv') void exportStats('csv')
  else if (item.id === 'export-json') void exportStats('json')
  else if (item.id === 'clear-insights') confirmingClear.value = 'insights'
  else if (item.id === 'clear') confirmingClear.value = 'all'
}

async function clearAll() {
  confirmingClear.value = false
  baselineSeq += 1
  baseline.value = null
  await store.clearTrafficHistory()
}
async function clearInsights() {
  confirmingClear.value = false
  await store.clearTrafficInsights()
  // Nothing is left on any day, so the empty rows hold for the range on screen as well.
  if (insights.value && !insights.value.apps.length && !insights.value.domains.length) insightsSpan.value = { ...scope.value }
}

const REVOKE_DELAY_MS = 1000
const pendingRevokes = new Map<ReturnType<typeof setTimeout>, string>()
function flushPendingRevokes() {
  for (const [timer, url] of pendingRevokes) {
    clearTimeout(timer)
    URL.revokeObjectURL(url)
  }
  pendingRevokes.clear()
}
function downloadInBrowser(content: string, mime: string, filename: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    // Revoking right away can cancel a download that has not started yet.
    const timer = setTimeout(() => {
      pendingRevokes.delete(timer)
      URL.revokeObjectURL(url)
    }, REVOKE_DELAY_MS)
    pendingRevokes.set(timer, url)
  }
}
async function exportStats(format: 'csv' | 'json') {
  if (!shown.value || !canExport.value) return
  const span = scope.value
  // The split per route is not recorded, so apps and domains are listed in full whatever the filter.
  // Rows left over from another range stay out; the history is grouped by profile instead.
  const listed = insightKind.value && !insightsStale.value
    ? { grouping: insightKind.value, rows: insightRowsOf(insightItems.value, insightKind.value) }
    : insightKind.value
      ? { grouping: 'profile' as const, rows: historyRows(scopeEntries.value, 'profile') }
      : { grouping: grouping.value, rows: rows.value }
  const data: TrafficExport = {
    span,
    period: shown.value.kind,
    grouping: listed.grouping,
    entries: scopeEntries.value,
    grouped: sortRows(listed.rows, 'total').map((row) => ({ label: row.label, upload: row.upload ?? 0, download: row.download ?? 0 })),
    daily: [...dayUsage.value]
      .filter(([date]) => includesDay(span, date))
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([date, usage]) => ({ date, ...usage })),
    hourly: hours.value,
    isToday: span.from === shownToday.value,
    insights: scopeInsights.value,
    insightLabel: insightNameLabel,
  }
  const [content, mime] = format === 'csv'
    ? [trafficCsv(data), 'text/csv;charset=utf-8']
    : [trafficJson(data), 'application/json;charset=utf-8']
  const filename = trafficExportName(span, format)
  try {
    const savedPath = await store.exportTrafficStats(filename, content)
    if (!savedPath) downloadInBrowser(content, mime, filename)
    store.toast(savedPath ? tr('已导出到 {0}', { 0: savedPath }) : t('traffic.exported'), 'success')
  } catch (error) {
    store.toast(tr('导出失败：{0}', { 0: error instanceof Error ? error.message : String(error) }), 'error')
  }
}

// ── Keeping the running period current ──
let clockDay = localDateKey()
function refresh() {
  if (document.hidden || busy.value) return
  const day = localDateKey()
  if (!running.value && day === clockDay) return
  clockDay = day
  void load()
}
let timer: ReturnType<typeof setInterval> | undefined

onMounted(() => {
  if (store.trafficStatsPeriod.value) remember()
  void load()
  timer = setInterval(refresh, REFRESH_MS)
  document.addEventListener('visibilitychange', refresh)
  document.addEventListener('keydown', onEscape, true)
})
onBeforeUnmount(() => {
  closed = true
  clearInterval(timer)
  document.removeEventListener('visibilitychange', refresh)
  document.removeEventListener('keydown', onEscape, true)
  leaveAll()
  flushPendingRevokes()
  store.releaseTrafficStats()
})
</script>

<template>
  <Modal :title="t('traffic.title')" wide detent="tall" @close="emit('close')">
    <div ref="root" class="traffic-stats" data-testid="traffic-stats">
      <EmptyState v-if="!shown && loadError" variant="error" :title="tr('没有读到流量统计')" :description="tr(loadError)" data-testid="traffic-error">
        <template #action>
          <button type="button" class="btn primary sm" :disabled="busy" data-testid="traffic-retry" @click="load">{{ tr('重试') }}</button>
        </template>
      </EmptyState>
      <EmptyState v-else-if="!shown" variant="loading" compact :title="t('traffic.loading')" description="" data-testid="traffic-loading" />

      <!-- Never recorded, or cleared while recording is off: how to start. -->
      <EmptyState v-else-if="!enabled && !recordedSince" icon="activity" :title="t('traffic.off')" :description="t('traffic.offDetail')" data-testid="traffic-off">
        <template #action>
          <button type="button" class="btn primary sm" :disabled="recordingBusy" data-testid="traffic-enable" @click="enable">{{ t('traffic.enable') }}</button>
        </template>
      </EmptyState>

      <template v-else>
        <div v-show="!levels.length" class="traffic-page" data-level="root">
          <!-- Recording is off but earlier rows exist: they stay readable and clearable. -->
          <div v-if="!enabled" class="traffic-banner small" data-testid="traffic-off">
            <Icon name="pause" :size="15" class="muted" />
            <span class="grow min0"><strong>{{ t('traffic.off') }}</strong><span class="muted"> · {{ t('traffic.offShort') }}</span></span>
            <button type="button" class="btn ghost sm" :disabled="recordingBusy" data-testid="traffic-enable" @click="enable">{{ t('traffic.enable') }}</button>
          </div>
          <div v-if="loadError" class="traffic-banner error small" role="alert" data-testid="traffic-error">
            <Icon name="alert" :size="15" />
            <span class="grow min0">
              {{ t('traffic.loadError', { reason: tr(loadError) }) }}
              <template v-if="stale"> · {{ tr('仍显示{0}的内容', { 0: periodTitle(shown.kind, shown.period, shown.today) }) }}</template>
            </span>
            <button type="button" class="btn ghost sm" :disabled="busy" data-testid="traffic-retry" @click="load">{{ tr('重试') }}</button>
          </div>

          <div class="traffic-nav">
            <Segmented
              class="traffic-kind"
              :model-value="kind"
              :options="periodOptions"
              :label="t('traffic.rangeLabel')"
              size="sm"
              block
              data-testid="traffic-range"
              @update:model-value="choosePeriod"
            />
            <div class="traffic-pager">
              <template v-if="kind !== 'custom'">
                <button type="button" class="icon-btn" :disabled="!previousAnchor" :aria-label="pageLabels[0]" :title="pageLabels[0]" data-testid="traffic-prev" @click="page(previousAnchor)">
                  <Icon name="chevron-left" :size="17" />
                </button>
                <div class="traffic-period" aria-live="polite">
                  <strong data-testid="traffic-period-title">{{ title }}</strong>
                  <span v-if="subtitle" class="muted">{{ subtitle }}</span>
                </div>
                <button type="button" class="icon-btn" :disabled="!nextAnchor" :aria-label="pageLabels[1]" :title="pageLabels[1]" data-testid="traffic-next" @click="page(nextAnchor)">
                  <Icon name="chevron-right" :size="17" />
                </button>
                <button v-if="!running" type="button" class="btn ghost sm" data-testid="traffic-current" @click="page(today)">{{ pageLabels[2] }}</button>
              </template>
              <div v-else class="traffic-dates" data-testid="traffic-custom">
                <input class="input" type="date" :value="custom.from" :min="oldest" :max="today" :aria-label="t('traffic.from')" data-testid="traffic-from" @change="setCustom('from', ($event.target as HTMLInputElement).value)" />
                <span class="muted" aria-hidden="true">–</span>
                <input class="input" type="date" :value="custom.to" :min="oldest" :max="today" :aria-label="t('traffic.to')" data-testid="traffic-to" @change="setCustom('to', ($event.target as HTMLInputElement).value)" />
              </div>
              <div ref="moreAnchor" class="menu-anchor traffic-more">
                <button type="button" class="icon-btn" aria-haspopup="menu" :aria-expanded="moreOpen" :aria-label="tr('更多操作')" :title="tr('更多操作')" data-testid="traffic-more" @click="moreOpen = !moreOpen">
                  <Icon name="more" :size="16" />
                </button>
                <Menu :open="moreOpen" :items="moreItems" :label="tr('更多操作')" :anchor="moreAnchor" @select="onMore" @close="moreOpen = false" />
              </div>
            </div>
          </div>

          <div class="traffic-content" :class="{ stale }" :aria-busy="stale">
            <EmptyState
              v-if="!shown.view.entries.length"
              compact
              icon="activity"
              :title="t('traffic.empty')"
              :description="recordedSince && shown.span.to < recordedSince
                ? tr('从{0}开始记录，更早的流量没有数据', { 0: dayLabel(recordedSince, shown.today) })
                : enabled ? t('traffic.emptyDetail') : t('traffic.offShort')"
              data-testid="traffic-empty"
            />
            <div v-else class="traffic-overview">
              <TrafficSummary
                :title="focusedHour ? hourTitle(focusHour!) : focusDay ? fullDayLabel(focusDay, shown.today) : t('traffic.total')"
                :usage="focusedHour ?? scopeUsage"
                :change="change"
                :route="focusedHour ? null : routeShare"
                :reset-label="focusedHour ? tr('看全天') : focusDay ? tr('看整个周期') : null"
                @reset="resetSelection"
              />
              <div class="traffic-chart">
                <DailyBars v-if="multiDay" :slots="daily" :label="t('traffic.daily')" :selected="focusDay" selectable @select="selectDay" />
                <DailyBars
                  v-else-if="hours"
                  mode="hourly"
                  :slots="hourly"
                  :label="tr('24 小时流量')"
                  :selected="focusHour === null ? null : String(focusHour)"
                  selectable
                  @select="selectHour"
                />
                <p v-else class="traffic-no-hours muted small" data-testid="traffic-no-hours">
                  <Icon name="clock" :size="15" /><span>{{ tr('这一天没有小时数据，小时数据只保留最近 7 天') }}</span>
                </p>
                <p v-if="multiDay || hours" class="traffic-chart-hint muted small">
                  <span v-if="focusedHour" data-testid="traffic-hour-note">{{ tr('排行没有小时数据，以下仍为全天') }}</span>
                  <template v-else-if="hours">{{ tr('点选某一小时，只看该小时的汇总') }}</template>
                  <button v-else-if="focusDay" type="button" class="link-btn" data-testid="traffic-open-day" @click="openDay">{{ tr('查看这一天的 24 小时') }}</button>
                  <template v-else>{{ tr('点选某一天，只看当天的汇总与排行') }}</template>
                </p>
              </div>
            </div>

            <div class="traffic-ranks">
              <Segmented
                class="traffic-grouping"
                :model-value="grouping"
                :options="groupingOptions"
                :label="t('traffic.groupingLabel')"
                size="sm"
                scrollable
                data-testid="traffic-grouping"
                @update:model-value="chooseGrouping"
              />

              <div v-if="insightKind && insightsError" class="traffic-banner error small" role="alert" data-testid="traffic-insights-error">
                <Icon name="alert" :size="15" />
                <span class="grow min0">
                  {{ t('traffic.loadError', { reason: tr(insightsError) }) }}
                  <template v-if="insightItems.length && insightsSpan"> · {{ tr('仍显示{0}的内容', { 0: spanLabel(insightsSpan, shown.today) }) }}</template>
                </span>
                <button type="button" class="btn ghost sm" :disabled="store.trafficInsightsBusy.value" data-testid="traffic-insights-retry" @click="loadInsights">{{ tr('重试') }}</button>
              </div>

              <EmptyState
                v-if="insightKind && !insightsOn"
                compact
                icon="sparkles"
                :title="tr('流量洞察未开启')"
                :description="tr('开启后按应用、域名和节点统计用量，并记录三者的关联，例如某个应用访问了哪些域名、经过哪个节点。数据仅存于本机，保留 30 天，不进入备份与同步。')"
                data-testid="traffic-insights-off"
              >
                <template #action>
                  <button type="button" class="btn primary sm" :disabled="recordingBusy || Boolean(store.busy['pref:insights'])" data-testid="traffic-enable-insights" @click="enableInsights">{{ tr('开启流量洞察') }}</button>
                </template>
              </EmptyState>
              <EmptyState v-else-if="insightKind && !insights && !insightsError" variant="loading" compact :title="t('traffic.loading')" description="" />
              <template v-else-if="insightKind ? insightItems.length : rows.length">
                <TrafficRanking
                  :key="grouping"
                  v-model:query="query"
                  v-model:sort="sort"
                  :class="{ stale: insightKind && insightsStale }"
                  :rows="rows"
                  :whole="whole"
                  :label="groupingLabel"
                  :column="tr('名称')"
                  :active="!levels.length"
                  @open="openRow"
                >
                  <template v-if="insightKind" #filters>
                    <Segmented v-model="route" :options="routeOptions" :label="tr('按线路筛选')" size="sm" data-testid="traffic-route" />
                  </template>
                </TrafficRanking>
                <p v-if="!rows.length" class="muted small" data-testid="traffic-route-empty">
                  {{ route === 'direct' ? tr('这个范围内没有直连流量') : tr('这个范围内没有代理流量') }}
                </p>
                <p v-if="insightKind && uncounted" class="traffic-note muted small" data-testid="traffic-uncounted">
                  <Icon name="info" :size="13" />
                  <span>{{ grouping === 'app' ? tr('另有 {0} 没有应用记录，例如开启流量洞察之前的流量', { 0: formatBytes(uncounted) }) : tr('另有 {0} 没有域名记录，例如直接访问 IP 的连接或开启流量洞察之前的流量', { 0: formatBytes(uncounted) }) }}</span>
                </p>
                <p v-if="hasUnknownApp" class="traffic-note muted small" data-testid="traffic-unknown-app-note">
                  <Icon name="info" :size="13" />
                  <span>{{ tr('无法识别进程的连接计入「未知应用」：Mihomo 取决于 find-process-mode 设置，iOS 与 macOS VPN 扩展无法获取进程信息') }}</span>
                </p>
              </template>
              <p v-else-if="insightKind ? !insightsError : shown.view.entries.length" class="traffic-note muted small" data-testid="traffic-rank-empty">
                <Icon name="info" :size="13" />
                <span>{{ insightKind && insightsExpired
                  ? tr('应用与域名数据只保留最近 30 天，这段时间已超出范围')
                  : insightKind && scopeBytes ? tr('这段时间没有应用与域名记录，开启流量洞察后产生的连接才会计入') : t('traffic.empty') }}</span>
              </p>
            </div>
          </div>

          <!-- The Home card switch lives with the data it shows (R7). -->
          <div v-if="insightsOn" class="traffic-home small" data-testid="traffic-home-usage-row">
            <span class="grow min0">{{ tr('在首页显示今日用量') }}</span>
            <Toggle
              :model-value="Boolean(store.app.value?.home_today_usage)"
              :busy="Boolean(store.busy['pref:todayUsage'])"
              :label="tr('在首页显示今日用量')"
              data-testid="traffic-home-usage-toggle"
              @update:model-value="store.setHomeTodayUsage"
            />
          </div>
          <p class="muted small" data-testid="traffic-retention">{{ t('settings.traffic.retention', { days: retention }) }}</p>
        </div>

        <TrafficDetail
          v-for="(level, index) in levels"
          v-show="index === levels.length - 1"
          :key="level.id"
          :data-level="level.id"
          :target="level.target"
          :scope="scope"
          :today="shown.today"
          :entries="scopeEntries"
          :insights="insightsStale ? null : insights"
          :insights-on="insightsOn"
          :recorded-since="recordedSince"
          :active="index === levels.length - 1"
          :revision="revision"
          @back="back"
          @open="openRow"
          @enable="enableInsights"
          @leave="emit('close')"
        />
      </template>
    </div>
  </Modal>

  <Modal :open="confirmingClear === 'all'" :title="t('traffic.clear')" detent="auto" @close="confirmingClear = false">
    <p class="small" data-testid="traffic-clear-confirm-box">{{ tr('将清除全部日期的流量历史，以及流量洞察的应用、域名和关联记录，不限于当前查看的范围。清除后无法恢复。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="traffic-clear-cancel" @click="confirmingClear = false">{{ t('traffic.clearCancel') }}</button>
      <button type="button" class="btn danger" data-testid="traffic-clear-confirm" @click="clearAll">{{ t('traffic.clearConfirmAction') }}</button>
    </template>
  </Modal>

  <Modal :open="confirmingClear === 'insights'" :title="tr('清除洞察数据')" detent="auto" @close="confirmingClear = false">
    <p class="small" data-testid="traffic-clear-insights-box">{{ tr('将清除全部日期的应用、域名及其与节点的关联记录，流量历史保留。清除后无法恢复。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="traffic-clear-insights-cancel" @click="confirmingClear = false">{{ t('traffic.clearCancel') }}</button>
      <button type="button" class="btn danger" data-testid="traffic-clear-insights-confirm" @click="clearInsights">{{ t('traffic.clearConfirmAction') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
/* The dialog is the measure, not the window: a wide sheet on a phone in landscape gets columns too. */
.traffic-stats {
  container: traffic / inline-size;
  min-width: 0;
}

.traffic-page,
.traffic-content,
.traffic-ranks {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

.traffic-ranks {
  gap: 10px;
}

.traffic-page p {
  margin: 0;
}

.traffic-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 8px 8px 13px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-control);
  background: var(--surface-2);
}

.traffic-banner.error {
  background: var(--poor-soft);
  color: var(--poor-ink);
}

.traffic-nav {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.traffic-pager {
  display: flex;
  align-items: center;
  gap: 4px;
  min-height: 40px;
}

.traffic-period {
  display: flex;
  flex-direction: column;
  align-items: center;
  min-width: 0;
  flex: 1;
  line-height: 1.3;
  text-align: center;
  white-space: nowrap;
}

.traffic-period .muted {
  font-size: var(--text-xs);
}

.traffic-more {
  margin-left: auto;
}

.traffic-dates {
  display: flex;
  flex: 1;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.traffic-dates .input {
  flex: 1 1 0;
  width: auto;
  min-width: 0;
}

/* Old content stays readable while the next range is on its way. */
.stale {
  opacity: 0.55;
}

.traffic-overview {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 10px 14px 12px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  background: var(--surface-2);
}

.traffic-chart {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.traffic-chart-hint {
  min-height: 18px;
  text-align: right;
}

.traffic-no-hours {
  display: flex;
  flex: 1;
  align-items: center;
  justify-content: center;
  gap: 7px;
  min-height: 60px;
}

.traffic-grouping {
  align-self: flex-start;
}

.traffic-note {
  display: flex;
  align-items: flex-start;
  gap: 6px;
}

.traffic-note > .icon {
  flex: none;
  margin-top: 2px;
}

.traffic-home {
  display: flex;
  align-items: center;
  gap: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--separator);
}

@container traffic (min-width: 600px) {
  .traffic-nav {
    flex-direction: row;
    align-items: center;
    gap: 14px;
  }

  .traffic-kind {
    flex: 0 0 250px;
    width: 250px;
  }

  .traffic-pager {
    flex: 1;
    min-width: 0;
  }

  .traffic-period {
    flex: none;
    min-width: 150px;
  }

  .traffic-dates .input {
    flex: 0 1 160px;
  }

  .traffic-overview {
    flex-direction: row;
    gap: 22px;
  }

  .traffic-overview > :first-child {
    flex: 0 0 216px;
  }
}
</style>
