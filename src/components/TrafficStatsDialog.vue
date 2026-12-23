<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import DailyBars from './DailyBars.vue'
import EmptyState from './EmptyState.vue'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import Toggle from './Toggle.vue'
import { formatBytes } from '../lib/format'
import { t, tr } from '../lib/i18n'
import { insightNameLabel } from '../lib/i18n/diagnostics'
import { useStore } from '../lib/store'
import { useVirtualList } from '../lib/ui/virtual'
import {
  INSIGHT_OTHER,
  INSIGHT_UNKNOWN_APP,
  localDateKey,
  shiftDateKey,
  type InsightRow,
  type TrafficGrouping,
  type TrafficRange,
} from '../lib/types'

/**
 * Traffic stats (R43): the switch state, today / 7 / 30 / custom ranges inside
 * the retention window (full-width segments), grouping by profile, group,
 * node, app or domain (one scrolling pill row that keeps the choice in view),
 * the total with its share per row, and daily bars. Export and clearing sit in
 * the ··· menu; clearing always asks first. With nothing to show the dialog
 * says why and offers the switch that fixes it.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()

/** App and domain groupings exist only while traffic insights are on (R7). */
type StatsGrouping = TrafficGrouping | 'app' | 'domain'
const grouping = ref<StatsGrouping>('profile')
const insightsOn = computed(() => Boolean(store.app.value?.traffic_insights))
const insights = computed(() => (insightsOn.value ? store.trafficInsights.value : null))
const range = ref<TrafficRange>(store.trafficStatsRange.value.range)
const from = ref(store.trafficStatsRange.value.from ?? '')
const to = ref(store.trafficStatsRange.value.to ?? '')
const confirmingClear = ref<false | 'all' | 'insights'>(false)
const moreOpen = ref(false)
const moreAnchor = ref<HTMLElement | null>(null)

const view = computed(() => store.trafficStats.value)
const busy = computed(() => store.trafficStatsBusy.value)
const enabled = computed(() => view.value?.enabled ?? false)
const retention = computed(() => view.value?.retention_days ?? 90)
const today = computed(() => view.value?.today ?? localDateKey())
const minDate = computed(() => shiftDateKey(today.value, -(retention.value - 1)))

const rangeOptions = computed(() => [
  { id: 'today' as TrafficRange, label: t('traffic.range.today') },
  { id: '7d' as TrafficRange, label: t('traffic.range.7d') },
  { id: '30d' as TrafficRange, label: t('traffic.range.30d') },
  { id: 'custom' as TrafficRange, label: t('traffic.range.custom') },
])

const groupingOptions = computed(() => [
  { id: 'profile' as StatsGrouping, label: t('traffic.group.profile') },
  { id: 'group' as StatsGrouping, label: t('traffic.group.group') },
  { id: 'node' as StatsGrouping, label: t('traffic.group.node') },
  ...(insightsOn.value
    ? [
        { id: 'app' as StatsGrouping, label: tr('按应用') },
        { id: 'domain' as StatsGrouping, label: tr('按域名') },
      ]
    : []),
])
const insightGrouping = computed(() => grouping.value === 'app' || grouping.value === 'domain')

watch(insightsOn, (on) => {
  if (on) {
    void loadInsights()
  } else if (insightGrouping.value) {
    grouping.value = 'profile'
  }
})

function insightRow(kind: 'app' | 'domain', item: InsightRow): GroupRow {
  return {
    key: `${kind}:${item.name}`,
    label: insightNameLabel(item.name),
    folded: item.name === INSIGHT_OTHER || item.name === INSIGHT_UNKNOWN_APP,
    upload: item.upload,
    download: item.download,
  }
}

/** Proxy vs direct share of the insight rows in this range (R7). */
const proxyShare = computed(() => {
  const current = insights.value
  if (!current) return null
  const total = current.proxy + current.direct
  if (total <= 0) return null
  const proxy = Math.round((current.proxy / total) * 100)
  return { proxy, direct: 100 - proxy, proxyBytes: current.proxy, directBytes: current.direct }
})
const hasUnknownApp = computed(
  () => grouping.value === 'app' && (insights.value?.apps ?? []).some((item) => item.name === INSIGHT_UNKNOWN_APP),
)

interface GroupRow {
  key: string
  label: string
  /** 其他 / 未知应用 buckets read quieter than named rows. */
  folded?: boolean
  profileId?: string
  upload: number
  download: number
}

/**
 * Group by captured profile identity or route label. DIRECT/REJECT shares a
 * dedicated row in every grouping.
 */
const rows = computed<GroupRow[]>(() => {
  const mode = grouping.value
  if (mode === 'app' || mode === 'domain') {
    const source = mode === 'app' ? insights.value?.apps : insights.value?.domains
    return (source ?? [])
      .map((item) => insightRow(mode, item))
      .filter((row) => row.upload > 0 || row.download > 0)
      .sort((left, right) => right.upload + right.download - (left.upload + left.download))
  }
  const groups = new Map<string, GroupRow>()
  for (const entry of view.value?.entries ?? []) {
    let label: string
    let key: string
    let profileId: string | undefined
    if (entry.direct) {
      label = t('traffic.direct')
      key = 'direct'
    } else if (mode === 'profile') {
      label = entry.profile || t('traffic.unknown')
      profileId = entry.profile_id
      key = profileId
        ? `profile-id:${JSON.stringify([profileId, entry.profile])}`
        : `profile:${entry.profile}`
    } else {
      const name = mode === 'group' ? entry.group : entry.node
      label = name || t('traffic.unknown')
      key = `${mode}:${name}`
    }
    const row = groups.get(key) ?? { key, label, profileId, upload: 0, download: 0 }
    row.upload += entry.upload
    row.download += entry.download
    groups.set(key, row)
  }
  const result = [...groups.values()].filter((row) => row.upload > 0 || row.download > 0)
  if (mode === 'profile') {
    const counts = new Map<string, number>()
    for (const row of result) counts.set(row.label, (counts.get(row.label) ?? 0) + 1)
    for (const row of result) {
      if (row.key !== 'direct' && (counts.get(row.label) ?? 0) > 1) {
        row.label = `${row.label} (${row.profileId || t('traffic.legacyProfile')})`
      }
    }
  }
  return result.sort((left, right) => right.upload + right.download - (left.upload + left.download))
})

const tableBody = ref<HTMLTableSectionElement | null>(null)
const rowHeight = ref(44)
const windowed = computed(() => rows.value.length > 80)
const list = useVirtualList(computed(() => rows.value.length), () => rowHeight.value)
const visibleRows = computed(() => windowed.value
  ? rows.value.slice(list.window.value.start, list.window.value.end)
  : rows.value)

watch([tableBody, rows], ([body], _, onCleanup) => {
  if (!body || !windowed.value) return
  const scroller = body.closest<HTMLElement>('.modal-body')
  if (!scroller) return
  let contentTop = 0
  const onScroll = () => list.measure(scroller, contentTop)
  const measure = () => {
    const row = body.querySelector<HTMLElement>('tr[data-key]')
    const height = row?.getBoundingClientRect().height
    if (height) rowHeight.value = height
    const top = body.getBoundingClientRect().top - scroller.getBoundingClientRect().top
    contentTop = scroller.scrollTop + top - scroller.clientTop
    onScroll()
  }
  measure()
  scroller.addEventListener('scroll', onScroll, { passive: true })
  const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure)
  observer?.observe(scroller)
  observer?.observe(body)
  onCleanup(() => {
    observer?.disconnect()
    scroller.removeEventListener('scroll', onScroll)
  })
}, { flush: 'post' })

const totals = computed(() =>
  rows.value.reduce((sum, row) => {
    sum.upload += row.upload
    sum.download += row.download
    return sum
  }, { upload: 0, download: 0 }),
)

/** Width of each row's share bar, relative to the largest row so small rows stay visible. */
const topRow = computed(() => {
  const first = rows.value[0]
  return first ? Math.max(1, first.upload + first.download) : 1
})
/** Share of the range total, shown beside each row. */
function rowPercent(row: GroupRow): string {
  const total = totals.value.upload + totals.value.download
  if (total <= 0) return '0%'
  const share = ((row.upload + row.download) / total) * 100
  return share > 0 && share < 1 ? '<1%' : `${Math.round(share)}%`
}
function rowShare(row: GroupRow): string {
  return `${Math.max(1.5, ((row.upload + row.download) / topRow.value) * 100)}%`
}

const groupingLabel = computed(
  () => groupingOptions.value.find((option) => option.id === grouping.value)?.label ?? '',
)

/** Every day of the range, including empty ones, so the bar chart keeps its axis. */
const days = computed<{ date: string; upload: number; download: number }[]>(() => {
  const current = view.value
  if (!current) return []
  const sums = new Map<string, { upload: number; download: number }>()
  for (const entry of current.entries) {
    const sum = sums.get(entry.date) ?? { upload: 0, download: 0 }
    sum.upload += entry.upload
    sum.download += entry.download
    sums.set(entry.date, sum)
  }
  const out: { date: string; upload: number; download: number }[] = []
  let date = current.from
  for (let guard = 0; date <= current.to && guard < 400; guard += 1) {
    const sum = sums.get(date)
    out.push({ date, upload: sum?.upload ?? 0, download: sum?.download ?? 0 })
    date = shiftDateKey(date, 1)
  }
  return out
})

/** A one-day range has nothing to compare day-over-day, so multi-day uses daily bars and today uses 24-hour bars (R43, R8). */
const showsDaily = computed(
  () => days.value.length > 1 && days.value.some((day) => day.upload > 0 || day.download > 0),
)

const hourlyToday = computed(() => view.value?.hourly_today ?? [])
const showsHourly = computed(
  () =>
    !showsDaily.value &&
    range.value === 'today' &&
    hourlyToday.value.some((point) => point.upload > 0 || point.download > 0),
)

function loadInsights(): Promise<unknown> {
  if (!insightsOn.value) return Promise.resolve(null)
  return store.loadTrafficInsights(range.value, from.value || null, to.value || null)
}

function load(): Promise<unknown> {
  // Insight rows are read only while insights are on, so the dialog keeps its single request otherwise.
  void loadInsights()
  return store.loadTrafficStats(range.value, from.value || null, to.value || null)
}

async function chooseRange(next: TrafficRange) {
  range.value = next
  if (next === 'custom') {
    from.value = from.value || view.value?.from || minDate.value
    to.value = to.value || view.value?.to || today.value
    if (from.value !== to.value) await load()
    return
  }
  from.value = ''
  to.value = ''
  await load()
}

function applyCustom() {
  if (range.value !== 'custom') return
  void load()
}

function enable() {
  void store.setTrafficRecording(true)
}

function enableInsights() {
  void store.setTrafficInsights(true)
}

const hasInsightsData = computed(
  () =>
    Boolean(
      insightsOn.value &&
        insights.value &&
        (insights.value.apps.length > 0 || insights.value.domains.length > 0),
    ),
)

/** Export and clearing live behind ···; clearing opens a confirmation first. */
const moreItems = computed<MenuItem[]>(() => {
  const hasEntries = Boolean(view.value?.entries.length)
  const canExport = hasEntries || hasInsightsData.value
  const items: MenuItem[] = [
    { id: 'export-csv', label: t('traffic.exportCsv'), icon: 'download', disabled: !canExport || busy.value, testId: 'traffic-export-csv' },
    { id: 'export-json', label: t('traffic.exportJson'), icon: 'download', disabled: !canExport || busy.value, testId: 'traffic-export-json' },
  ]
  if (insightsOn.value) {
    items.push({ id: 'clear-insights', label: tr('清除洞察数据'), icon: 'trash', divider: true, disabled: busy.value, testId: 'traffic-clear-insights' })
  }
  items.push({ id: 'clear', label: t('traffic.clear'), icon: 'trash', danger: true, divider: !insightsOn.value, disabled: !hasEntries || busy.value, testId: 'traffic-clear' })
  return items
})

function onMore(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'export-csv') void exportCsv()
  else if (item.id === 'export-json') void exportJson()
  else if (item.id === 'clear-insights') confirmingClear.value = 'insights'
  else if (item.id === 'clear') confirmingClear.value = 'all'
}

async function clearAll() {
  confirmingClear.value = false
  await store.clearTrafficHistory()
  if (insightsOn.value) void loadInsights()
}

async function clearInsights() {
  confirmingClear.value = false
  await store.clearTrafficInsights()
}

function escapeCsvCell(value: string | number | boolean): string {
  let text = String(value)
  // Guard against spreadsheet formula injection (=, +, -, @, tab, CR) even after leading whitespace.
  if (/^[\t\r ]*[=+\-@\t\r]/.test(text)) {
    text = `'${text}`
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`
  }
  return text
}

function exportFilename(ext: 'csv' | 'json'): string {
  const current = view.value
  const span = current ? (current.from === current.to ? current.from : `${current.from}_${current.to}`) : today.value
  return `billow-traffic-${span}.${ext}`
}

const pendingRevokes = new Map<ReturnType<typeof setTimeout>, string>()
const REVOKE_DELAY_MS = 1000

function flushPendingRevokes() {
  for (const [timer, url] of pendingRevokes) {
    clearTimeout(timer)
    URL.revokeObjectURL(url)
  }
  pendingRevokes.clear()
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

async function exportFile(content: string, mime: string, filename: string) {
  try {
    const savedPath = await store.exportTrafficStats(filename, content)
    if (savedPath) {
      store.toast(tr('已导出到 {0}', { 0: savedPath }), 'success')
      return
    }
    triggerBrowserDownload(content, mime, filename)
    store.toast(t('traffic.exported'), 'success')
  } catch (error) {
    store.toast(
      tr('导出失败：{0}', { 0: error instanceof Error ? error.message : String(error) }),
      'error',
    )
  }
}

async function exportCsv() {
  const current = view.value
  if (!current || (!current.entries.length && !hasInsightsData.value)) return
  const header = ['date', 'profile', 'group', 'node', 'direct', 'download', 'upload', 'total']
  const lines = [
    header.join(','),
    ...current.entries.map((entry) =>
      [
        entry.date,
        entry.profile,
        entry.group,
        entry.node,
        entry.direct ? 'true' : 'false',
        entry.download,
        entry.upload,
        entry.download + entry.upload,
      ]
        .map(escapeCsvCell)
        .join(','),
    ),
  ]
  if (insightsOn.value && insights.value) {
    if (insights.value.apps.length) {
      lines.push('')
      lines.push('insight_kind,name,download,upload,total,proxy,direct')
      for (const item of insights.value.apps) {
        lines.push(
          [
            'app',
            insightNameLabel(item.name),
            item.download,
            item.upload,
            item.download + item.upload,
            item.proxy,
            item.direct,
          ]
            .map(escapeCsvCell)
            .join(','),
        )
      }
    }
    if (insights.value.domains.length) {
      if (!insights.value.apps.length) {
        lines.push('')
        lines.push('insight_kind,name,download,upload,total,proxy,direct')
      }
      for (const item of insights.value.domains) {
        lines.push(
          [
            'domain',
            insightNameLabel(item.name),
            item.download,
            item.upload,
            item.download + item.upload,
            item.proxy,
            item.direct,
          ]
            .map(escapeCsvCell)
            .join(','),
        )
      }
    }
  }
  await exportFile(`\uFEFF${lines.join('\r\n')}\r\n`, 'text/csv;charset=utf-8', exportFilename('csv'))
}

async function exportJson() {
  const current = view.value
  if (!current || (!current.entries.length && !hasInsightsData.value)) return
  const payload = {
    exported_at: new Date().toISOString(),
    range: range.value,
    from: current.from,
    to: current.to,
    grouping: grouping.value,
    totals: {
      download: totals.value.download,
      upload: totals.value.upload,
      total: totals.value.download + totals.value.upload,
    },
    grouped: rows.value.map((row) => ({
      label: row.label,
      download: row.download,
      upload: row.upload,
      total: row.download + row.upload,
    })),
    daily: days.value,
    ...(showsHourly.value ? { hourly_today: hourlyToday.value } : {}),
    entries: current.entries,
    ...(hasInsightsData.value && insights.value
      ? {
          insights: {
            proxy: insights.value.proxy,
            direct: insights.value.direct,
            apps: insights.value.apps.map((item) => ({
              name: insightNameLabel(item.name),
              raw_name: item.name,
              download: item.download,
              upload: item.upload,
              total: item.download + item.upload,
              proxy: item.proxy,
              direct: item.direct,
            })),
            domains: insights.value.domains.map((item) => ({
              name: insightNameLabel(item.name),
              raw_name: item.name,
              download: item.download,
              upload: item.upload,
              total: item.download + item.upload,
              proxy: item.proxy,
              direct: item.direct,
            })),
          },
        }
      : {}),
  }
  await exportFile(JSON.stringify(payload, null, 2), 'application/json;charset=utf-8', exportFilename('json'))
}

onMounted(() => {
  void load()
})
onBeforeUnmount(() => {
  flushPendingRevokes()
  store.releaseTrafficStats()
})
</script>


<template>
  <Modal :title="t('traffic.title')" wide detent="medium" @close="emit('close')">
    <div class="traffic-stats" data-testid="traffic-stats">
      <p v-if="store.trafficStatsError.value" class="field-error small" role="alert" data-testid="traffic-error">
        <Icon name="alert" :size="13" />
        {{ t('traffic.loadError', { reason: store.trafficStatsError.value }) }}
      </p>

      <!-- Nothing recorded yet: only the switch is offered (R43). -->
      <template v-if="view && (enabled || view.entries.length)">
        <!-- Recording is off but earlier rows exist: they stay readable and clearable. -->
        <div v-if="!enabled" class="traffic-off-banner" data-testid="traffic-off">
          <Icon name="pause" :size="15" class="muted" />
          <span class="grow min0 small">
            <strong>{{ t('traffic.off') }}</strong>
            <span class="muted"> · {{ t('traffic.offShort') }}</span>
          </span>
          <button type="button" class="btn ghost sm accent-text" :disabled="busy" data-testid="traffic-enable" @click="enable">
            {{ t('traffic.enable') }}
          </button>
        </div>

        <Segmented
          class="traffic-range"
          :model-value="range"
          :options="rangeOptions"
          :label="t('traffic.rangeLabel')"
          size="sm"
          block
          data-testid="traffic-range"
          @update:model-value="chooseRange"
        />

        <div class="traffic-dims">
          <Segmented
            class="traffic-grouping"
            :model-value="grouping"
            :options="groupingOptions"
            :label="t('traffic.groupingLabel')"
            size="sm"
            scrollable
            data-testid="traffic-grouping"
            @update:model-value="(value) => (grouping = value)"
          />
          <div ref="moreAnchor" class="menu-anchor">
            <button
              type="button"
              class="icon-btn sm"
              aria-haspopup="menu"
              :aria-expanded="moreOpen"
              :aria-label="tr('更多操作')"
              :title="tr('更多操作')"
              data-testid="traffic-more"
              @click="moreOpen = !moreOpen"
            >
              <Icon name="more" :size="16" />
            </button>
            <Menu :open="moreOpen" :items="moreItems" :label="tr('更多操作')" :anchor="moreAnchor" @select="onMore" @close="moreOpen = false" />
          </div>
        </div>

        <div v-if="range === 'custom'" class="traffic-dates" data-testid="traffic-custom">
          <input
            v-model="from"
            class="input"
            type="date"
            :min="minDate"
            :max="to || today"
            :aria-label="t('traffic.from')"
            data-testid="traffic-from"
            @change="applyCustom"
          />
          <span class="muted" aria-hidden="true">–</span>
          <input
            v-model="to"
            class="input"
            type="date"
            :min="from || minDate"
            :max="today"
            :aria-label="t('traffic.to')"
            data-testid="traffic-to"
            @change="applyCustom"
          />
        </div>

        <template v-if="rows.length">
          <div class="traffic-summary" data-testid="traffic-totals">
            <div class="traffic-summary-main">
              <span class="muted small">{{ t('traffic.total') }}</span>
              <strong class="traffic-summary-value" data-testid="traffic-total-all">{{ formatBytes(totals.upload + totals.download) }}</strong>
            </div>
            <div class="traffic-summary-split small">
              <Icon name="down" :size="12" class="traffic-icon down" aria-hidden="true" />
              <span class="muted">{{ t('traffic.download') }}</span>
              <span class="mono" data-testid="traffic-total-download">{{ formatBytes(totals.download) }}</span>
              <Icon name="up" :size="12" class="traffic-icon up" aria-hidden="true" />
              <span class="muted">{{ t('traffic.upload') }}</span>
              <span class="mono" data-testid="traffic-total-upload">{{ formatBytes(totals.upload) }}</span>
            </div>
          </div>

          <div v-if="proxyShare" class="traffic-proxy-share small" data-testid="traffic-proxy-share">
            <span class="traffic-proxy-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" :aria-valuenow="proxyShare.proxy" :aria-label="tr('代理占比')">
              <span :style="{ width: `${proxyShare.proxy}%` }" />
            </span>
            <span class="traffic-proxy-legend">
              <span><span class="traffic-dot proxy" aria-hidden="true" />{{ tr('代理 {0}%', { 0: proxyShare.proxy }) }} <span class="muted mono">{{ formatBytes(proxyShare.proxyBytes) }}</span></span>
              <span><span class="traffic-dot direct" aria-hidden="true" />{{ tr('直连 {0}%', { 0: proxyShare.direct }) }} <span class="muted mono">{{ formatBytes(proxyShare.directBytes) }}</span></span>
            </span>
          </div>

          <DailyBars v-if="showsDaily" :days="days" />
          <div v-else-if="showsHourly" class="traffic-hourly-wrap" data-testid="traffic-hourly-section">
            <div class="small muted">{{ tr('今日 24 小时趋势') }}</div>
            <DailyBars mode="hourly" :hourly="hourlyToday" />
          </div>

          <p v-if="hasUnknownApp" class="muted small traffic-insight-note" data-testid="traffic-unknown-app-note">
            <Icon name="info" :size="13" />
            <span>{{ tr('无法识别进程的连接计入「未知应用」：Mihomo 取决于 find-process-mode 设置，iOS 与 macOS VPN 扩展无法获取进程信息') }}</span>
          </p>

          <table class="traffic-table small" :aria-rowcount="rows.length + 1">
            <thead>
              <tr>
                <th>{{ groupingLabel }}</th>
                <th class="num">{{ t('traffic.download') }}</th>
                <th class="num">{{ t('traffic.upload') }}</th>
                <th class="num">{{ t('traffic.total') }}</th>
              </tr>
            </thead>
            <tbody ref="tableBody">
              <tr v-if="windowed && list.offset.value" class="traffic-spacer-row" aria-hidden="true">
                <td class="traffic-spacer" colspan="4" :style="{ height: list.offset.value + 'px' }" />
              </tr>
              <tr v-for="(row, index) in visibleRows" :key="row.key" data-testid="traffic-row" :data-key="row.key"
                :aria-rowindex="(windowed ? list.window.value.start : 0) + index + 2">
                <td class="traffic-label">
                  <span class="traffic-label-line">
                    <span class="traffic-label-text" :class="{ muted: row.key === 'direct' || row.folded }" :title="row.label">{{ row.label }}</span>
                    <span class="traffic-percent mono" data-testid="traffic-row-percent">{{ rowPercent(row) }}</span>
                  </span>
                  <span class="traffic-share" aria-hidden="true"><span :style="{ width: rowShare(row) }" /></span>
                </td>
                <td class="num mono" :data-label="t('traffic.download')">{{ formatBytes(row.download) }}</td>
                <td class="num mono" :data-label="t('traffic.upload')">{{ formatBytes(row.upload) }}</td>
                <td class="num mono strong" :data-label="t('traffic.total')">{{ formatBytes(row.upload + row.download) }}</td>
              </tr>
              <tr v-if="windowed && list.tail.value" class="traffic-spacer-row" aria-hidden="true">
                <td class="traffic-spacer" colspan="4" :style="{ height: list.tail.value + 'px' }" />
              </tr>
            </tbody>
          </table>
        </template>

        <EmptyState
          v-else
          compact
          icon="activity"
          :title="t('traffic.empty')"
          :description="insightGrouping ? tr('开启流量洞察后产生的连接会按应用和域名汇总') : enabled ? t('traffic.emptyDetail') : t('traffic.offShort')"
          data-testid="traffic-empty"
        >
          <template v-if="!enabled || !insightsOn" #action>
            <button v-if="!enabled" type="button" class="btn primary sm" :disabled="busy" data-testid="traffic-empty-enable" @click="enable">
              {{ t('traffic.enable') }}
            </button>
            <button
              v-else
              type="button"
              class="btn ghost sm"
              :disabled="Boolean(store.busy['pref:insights'])"
              data-testid="traffic-enable-insights"
              @click="enableInsights"
            >
              <Icon name="sparkles" :size="14" />{{ tr('开启流量洞察，按应用和域名统计') }}
            </button>
          </template>
        </EmptyState>

        <!-- Insights extras (R7): the Home card switch lives with the data it shows. -->
        <div v-if="insightsOn" class="traffic-insight-row small" data-testid="traffic-home-usage-row">
          <span class="grow min0">{{ tr('在首页显示今日用量') }}</span>
          <Toggle
            :model-value="Boolean(store.app.value?.home_today_usage)"
            :busy="Boolean(store.busy['pref:todayUsage'])"
            :label="tr('在首页显示今日用量')"
            data-testid="traffic-home-usage-toggle"
            @update:model-value="store.setHomeTodayUsage"
          />
        </div>

        <p class="traffic-footnote muted small" data-testid="traffic-retention">{{ t('settings.traffic.retention', { days: retention }) }}</p>
      </template>

      <!-- Fresh install (or a cleared view while recording is off): how to start. -->
      <EmptyState
        v-else-if="view"
        icon="activity"
        :title="t('traffic.off')"
        :description="t('traffic.offDetail')"
        data-testid="traffic-off"
      >
        <template #action>
          <button type="button" class="btn primary sm" :disabled="busy" data-testid="traffic-enable" @click="enable">
            {{ t('traffic.enable') }}
          </button>
        </template>
      </EmptyState>

      <EmptyState v-else variant="loading" compact :title="t('traffic.loading')" description="" data-testid="traffic-loading" />
    </div>

  </Modal>

  <Modal :open="confirmingClear === 'all'" :title="t('traffic.clear')" detent="auto" @close="confirmingClear = false">
    <p class="small" data-testid="traffic-clear-confirm-box">{{ t('traffic.clearConfirm') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="traffic-clear-cancel" @click="confirmingClear = false">
        {{ t('traffic.clearCancel') }}
      </button>
      <button type="button" class="btn danger" data-testid="traffic-clear-confirm" @click="clearAll">
        {{ t('traffic.clearConfirmAction') }}
      </button>
    </template>
  </Modal>

  <Modal :open="confirmingClear === 'insights'" :title="tr('清除洞察数据')" detent="auto" @close="confirmingClear = false">
    <p class="small" data-testid="traffic-clear-insights-box">{{ tr('只清除应用与域名数据，流量历史保留。确定清除？') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="traffic-clear-insights-cancel" @click="confirmingClear = false">
        {{ t('traffic.clearCancel') }}
      </button>
      <button type="button" class="btn danger" data-testid="traffic-clear-insights-confirm" @click="clearInsights">
        {{ t('traffic.clearConfirmAction') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.traffic-stats {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

.traffic-off-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 8px 8px 13px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
  box-shadow: var(--card-highlight);
}

.accent-text {
  color: var(--accent-ink);
}

.traffic-range {
  width: 100%;
  min-width: 0;
}

.traffic-range :deep(.segment) {
  padding-inline: 6px;
}

/* Dimensions scroll sideways in one row, so every choice stays reachable at 390px; ··· stays pinned at the end. */
.traffic-dims {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: -4px;
  min-width: 0;
}

.traffic-grouping {
  flex: 1;
  min-width: 0;
}

.traffic-footnote {
  margin: 0;
}

.traffic-label-line {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
}

.traffic-label-line .traffic-label-text {
  flex: 1;
  min-width: 0;
}

.traffic-percent {
  flex: none;
  color: var(--text-3);
  font-size: var(--text-xs);
}

.traffic-dates {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: -6px;
}

.traffic-dates .input {
  width: auto;
  min-width: 0;
  flex: 1 1 130px;
}

.traffic-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 8px 20px;
  padding: 14px 16px;
  border-radius: var(--radius-card);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
  box-shadow: var(--card-highlight);
  min-width: 0;
}

.traffic-summary-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.traffic-summary-value {
  font-size: var(--text-2xl);
  font-weight: 700;
  line-height: 1.1;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}

.traffic-summary-split {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 6px;
  padding-bottom: 3px;
}

.traffic-summary-split .mono {
  margin-right: 10px;
  color: var(--text);
}

.traffic-summary-split .mono:last-child {
  margin-right: 0;
}

.traffic-icon {
  flex: none;
}

.traffic-icon.down {
  color: var(--data-down);
}

.traffic-icon.up {
  color: var(--data-up);
}

.traffic-table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
}

.traffic-table th,
.traffic-table td {
  padding: 8px 6px;
  text-align: left;
  border-bottom: 1px solid var(--border);
}

.traffic-table th:first-child,
.traffic-table td:first-child {
  padding-left: 0;
}

.traffic-table td.traffic-spacer {
  padding: 0;
  border: 0;
}

.traffic-table th:last-child,
.traffic-table td:last-child {
  padding-right: 0;
}

.traffic-table tbody tr:last-child td {
  border-bottom: 0;
}

.traffic-table th {
  font-weight: 600;
  color: var(--text-3);
  font-size: var(--text-xs);
  letter-spacing: 0.02em;
}

.traffic-table th:first-child {
  width: 46%;
}

.traffic-table .num {
  text-align: right;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
  color: var(--text-2);
}

.traffic-table .num.strong {
  color: var(--text);
  font-weight: 600;
}

.traffic-label {
  min-width: 0;
}

.traffic-label-text {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-weight: 560;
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

.traffic-proxy-share {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.traffic-proxy-bar {
  display: block;
  height: 7px;
  border-radius: var(--radius-pill);
  background: color-mix(in srgb, var(--data-up) 45%, var(--control-track));
  overflow: hidden;
}

.traffic-proxy-bar > span {
  display: block;
  height: 100%;
  background: var(--data-down);
}

.traffic-proxy-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 16px;
}

.traffic-proxy-legend > span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.traffic-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.traffic-dot.proxy {
  background: var(--data-down);
}

.traffic-dot.direct {
  background: color-mix(in srgb, var(--data-up) 45%, var(--sunken));
}

.traffic-insight-note {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 0;
}

.traffic-insight-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}

/* Below 560px (and compact sheets), stack each table row into a 2-row compact grid so 375px never clips figures. */
@media (max-width: 560px) {
  .traffic-table {
    display: block;
    table-layout: auto;
  }
  .traffic-table thead {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
    border: 0;
  }
  .traffic-table tbody {
    display: block;
    width: 100%;
  }
  .traffic-table tbody tr[data-key] {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 6px 8px;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
  }
  .traffic-table tbody tr[data-key]:last-child {
    border-bottom: 0;
  }
  .traffic-table tbody tr[data-key] td {
    padding: 0;
    border: 0;
  }
  .traffic-table tbody tr[data-key] td.traffic-label {
    grid-column: 1 / -1;
  }
  .traffic-table tbody tr[data-key] td.num {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    min-width: 0;
    text-align: left;
    font-size: var(--text-xs);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .traffic-table tbody tr[data-key] td.num::before {
    content: attr(data-label);
    font-family: var(--font);
    font-size: max(var(--font-min), 11px);
    font-weight: 500;
    color: var(--text-3);
  }
  .traffic-table tbody tr.traffic-spacer-row {
    display: block;
  }
  .traffic-table td.traffic-spacer {
    display: block;
    width: 100%;
  }
}

:global(.compact .traffic-table) {
  display: block;
  table-layout: auto;
}
:global(.compact .traffic-table thead) {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
  border: 0;
}
:global(.compact .traffic-table tbody) {
  display: block;
  width: 100%;
}
:global(.compact .traffic-table tbody tr[data-key]) {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 6px 8px;
  padding: 10px 0;
  border-bottom: 1px solid var(--border);
}
:global(.compact .traffic-table tbody tr[data-key]:last-child) {
  border-bottom: 0;
}
:global(.compact .traffic-table tbody tr[data-key] td) {
  padding: 0;
  border: 0;
}
:global(.compact .traffic-table tbody tr[data-key] td.traffic-label) {
  grid-column: 1 / -1;
}
:global(.compact .traffic-table tbody tr[data-key] td.num) {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  min-width: 0;
  text-align: left;
  font-size: var(--text-xs);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
:global(.compact .traffic-table tbody tr[data-key] td.num::before) {
  content: attr(data-label);
  font-family: var(--font);
  font-size: max(var(--font-min), 11px);
  font-weight: 500;
  color: var(--text-3);
}
:global(.compact .traffic-table tbody tr.traffic-spacer-row) {
  display: block;
}
:global(.compact .traffic-table td.traffic-spacer) {
  display: block;
  width: 100%;
}
.traffic-hourly-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
</style>
