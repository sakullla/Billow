<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import DailyBars from '../DailyBars.vue'
import Icon from '../Icon.vue'
import TrafficRanking from './TrafficRanking.vue'
import { formatBytes } from '../../lib/format'
import { t, tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import { spanLength, type DateSpan } from '../../lib/trafficPeriods'
import {
  INSIGHT_OTHER,
  INSIGHT_UNKNOWN_APP,
  TRAFFIC_DIRECT,
  type InsightsView,
  type TrafficDetailKind,
  type TrafficDetailView,
  type TrafficHistoryEntry,
} from '../../lib/types'
import { dayLabel, daySlots, spanLabel } from './labels'
import {
  historyKey,
  historyRows,
  insightRowsOf,
  isLinkKind,
  percentLabel,
  sumUsage,
  type TrafficRow,
  type TrafficTarget,
  type Usage,
} from './rows'

/**
 * One app, domain, node, profile or group over the range on screen. Usage comes
 * from the same rows as the ranking it was opened from; the related lists come
 * from the links, which start later and can be folded, so the page says what
 * they do not cover instead of showing zero.
 */
const props = defineProps<{
  target: TrafficTarget
  scope: DateSpan
  today: string
  /** History rows of the scope. */
  entries: TrafficHistoryEntry[]
  insights: InsightsView | null
  insightsOn: boolean
  recordedSince: string | null
  /** False while a deeper level covers this one. */
  active: boolean
  /** Changes after every refresh of the range. */
  revision: number
}>()
const emit = defineEmits<{ back: []; open: [row: TrafficRow]; leave: []; enable: [] }>()
const store = useStore()

const linkKind = computed<TrafficDetailKind | null>(() =>
  isLinkKind(props.target.kind) && (props.target.kind !== 'node' || props.insightsOn) ? props.target.kind : null,
)
const isDirect = computed(() => props.target.name === TRAFFIC_DIRECT && props.target.kind === 'node')

// ── Links ──
const detail = shallowRef<TrafficDetailView | null>(null)
const failure = ref<string | null>(null)
async function load() {
  const kind = linkKind.value
  if (!props.active || !kind) return
  const view = await store.loadTrafficDetail(kind, props.target.name, props.scope.from, props.scope.to)
  if (view) {
    detail.value = view
    failure.value = null
  } else if (props.active && store.trafficDetailError.value) {
    failure.value = store.trafficDetailError.value
  }
}
watch([() => props.active, () => props.revision, linkKind], () => void load(), { immediate: true })

// ── Usage ──
const history = computed(() => {
  const grouping = props.target.kind
  if (grouping === 'app' || grouping === 'domain') return null
  return props.entries.filter((entry) => historyKey(entry, grouping) === props.target.key)
})
const usage = computed<Usage | null>(() => {
  if (history.value?.length) return sumUsage(history.value)
  const rows = props.target.kind === 'app' ? props.insights?.apps : props.target.kind === 'domain' ? props.insights?.domains : null
  return rows?.find((row) => row.name === props.target.name) ?? detail.value ?? (linkKind.value ? null : { upload: 0, download: 0 })
})
const bytes = computed(() => (usage.value ? usage.value.upload + usage.value.download : 0))
const whole = computed(() => {
  const sum = sumUsage(props.entries)
  return Math.max(sum.upload + sum.download, bytes.value)
})
const linkedBytes = computed(() => (detail.value ? detail.value.upload + detail.value.download : 0))

const slots = computed(() => {
  const days = new Map<string, Usage>()
  if (history.value?.length) {
    for (const entry of history.value) {
      const day = days.get(entry.date) ?? { upload: 0, download: 0 }
      days.set(entry.date, { upload: day.upload + entry.upload, download: day.download + entry.download })
    }
    return daySlots(props.scope, props.today, days, (date) => Boolean(props.recordedSince && date >= props.recordedSince))
  }
  for (const day of detail.value?.daily ?? []) if (day.recorded) days.set(day.date, day)
  return daySlots(props.scope, props.today, days, () => false)
})
const showsTrend = computed(() =>
  spanLength(props.scope) > 1 && slots.value.some((slot) => slot.upload + slot.download > 0),
)

// ── What the links do not cover ──
/** The oldest links start inside the range, or there are none at all. */
const linksNote = computed(() => {
  const view = detail.value
  if (!view) return null
  if (!view.links_since) return tr('还没有关联数据。开启流量洞察后，新产生的连接会记录应用、域名和节点的关联。')
  if (view.links_since > props.scope.from) return tr('{0}之前没有关联数据', { 0: dayLabel(view.links_since, props.today) })
  if (view.daily.some((day) => !day.recorded && day.date <= props.today)) return tr('部分日期没有关联数据')
  return null
})
const foldedNote = computed(() => {
  const view = detail.value
  if (!view || isDirect.value || !view.folded_kinds.includes(view.kind) || props.target.name === INSIGHT_OTHER) return null
  return linkedBytes.value > 0
    ? tr('超出每日上限的部分明细已归入「其他」，实际用量可能更高')
    : tr('这一项的明细超出每日上限，已归入「其他」，不代表没有流量')
})
const partialNote = computed(() =>
  linkedBytes.value > 0 && linkedBytes.value < bytes.value * 0.995
    ? tr('以下关联排行合计 {0}，占总用量的 {1}', { 0: formatBytes(linkedBytes.value), 1: percentLabel(linkedBytes.value, bytes.value) })
    : null,
)

// ── Related rankings ──
const sections = computed(() => {
  const list: { id: string; label: string; rows: TrafficRow[]; whole: number }[] = []
  const add = (id: string, label: string, rows: TrafficRow[], sum: number) => {
    if (rows.length) list.push({ id, label, rows, whole: sum })
  }
  const view = detail.value
  if (view) {
    add('app', tr('应用'), insightRowsOf(view.apps, 'app'), linkedBytes.value)
    add('domain', tr('域名'), insightRowsOf(view.domains, 'domain'), linkedBytes.value)
    add('node', tr('节点'), insightRowsOf(view.nodes, 'node'), linkedBytes.value)
  }
  const rows = history.value
  if (rows?.length && !isDirect.value) {
    if (props.target.kind !== 'group') add('group', tr('代理组'), historyRows(rows, 'group'), bytes.value)
    if (props.target.kind !== 'node') add('node', tr('节点'), historyRows(rows, 'node'), bytes.value)
  }
  return list
})

const kindLabel = computed(() => ({
  app: tr('应用'), domain: tr('域名'), node: tr('节点'), group: tr('代理组'), profile: tr('配置'),
})[props.target.kind])

// ── Elsewhere ──
const named = computed(() => props.target.name !== INSIGHT_OTHER && props.target.name !== INSIGHT_UNKNOWN_APP)
/** Connections carry no profile name, so a profile cannot be searched for there. */
const canSearch = computed(() => props.target.kind !== 'profile' && Boolean(props.target.name) && named.value)
const canTestRules = computed(() => props.target.kind === 'domain' && named.value)
function openConnections() {
  store.openConnectionSearch(isDirect.value ? 'DIRECT' : props.target.name)
  emit('leave')
}
function testRules() {
  store.openRuleMatch({ target: props.target.name })
  emit('leave')
}
</script>

<template>
  <section class="detail" :aria-label="target.label" data-testid="traffic-detail" :data-target="target.key">
    <header class="detail-head">
      <button type="button" class="icon-btn" :aria-label="tr('返回')" :title="tr('返回')" data-traffic-back data-testid="traffic-back" @click="emit('back')">
        <Icon name="chevron-left" :size="18" />
      </button>
      <div class="min0 grow">
        <h3 :title="target.label" data-testid="traffic-detail-title">{{ target.label }}</h3>
        <p class="muted small">{{ kindLabel }} · {{ spanLabel(scope, today) }}</p>
      </div>
    </header>

    <div class="detail-usage" aria-live="polite" data-testid="traffic-detail-usage">
      <strong data-testid="traffic-detail-total">{{ usage && (bytes || !foldedNote) ? formatBytes(bytes) : '—' }}</strong>
      <span v-if="bytes" class="small detail-parts">
        <span><i class="down" aria-hidden="true">↓</i><span class="muted">{{ t('traffic.download') }}</span> {{ formatBytes(usage?.download) }}</span>
        <span><i class="up" aria-hidden="true">↑</i><span class="muted">{{ t('traffic.upload') }}</span> {{ formatBytes(usage?.upload) }}</span>
        <span class="muted">{{ tr('占这段时间的 {0}', { 0: percentLabel(bytes, whole) }) }}</span>
      </span>
    </div>

    <DailyBars v-if="showsTrend" :slots="slots" :label="t('traffic.daily')" />

    <div v-if="canSearch || canTestRules" class="detail-actions">
      <button v-if="canSearch" type="button" class="btn ghost sm" data-testid="traffic-detail-connections" @click="openConnections">
        <Icon name="activity" :size="14" />{{ tr('查看活动连接') }}
      </button>
      <button v-if="canTestRules" type="button" class="btn ghost sm" data-testid="traffic-detail-rules" @click="testRules">
        <Icon name="route" :size="14" />{{ tr('测试规则匹配') }}
      </button>
    </div>

    <div v-if="failure" class="detail-note error small" role="alert" data-testid="traffic-detail-error">
      <Icon name="alert" :size="14" />
      <span class="grow min0">{{ tr('关联数据读取失败：{0}', { 0: tr(failure) }) }}</span>
      <button type="button" class="btn ghost sm" data-testid="traffic-detail-retry" @click="load">{{ tr('重试') }}</button>
    </div>
    <p v-if="linksNote" class="detail-note muted small" data-testid="traffic-links-note"><Icon name="info" :size="14" /><span>{{ linksNote }}</span></p>
    <p v-if="foldedNote" class="detail-note muted small" data-testid="traffic-folded-note"><Icon name="info" :size="14" /><span>{{ foldedNote }}</span></p>
    <div v-if="target.kind === 'node' && !insightsOn" class="detail-note muted small" data-testid="traffic-detail-insights-off">
      <Icon name="info" :size="14" />
      <span class="grow min0">{{ tr('开启流量洞察后，可查看经过这里的应用和域名') }}</span>
      <button type="button" class="btn ghost sm" @click="emit('enable')">{{ tr('开启流量洞察') }}</button>
    </div>
    <p v-if="partialNote" class="detail-note muted small" data-testid="traffic-partial-note"><Icon name="info" :size="14" /><span>{{ partialNote }}</span></p>

    <p v-if="linkKind && !detail && !failure" class="muted small" role="status">{{ t('traffic.loading') }}</p>
    <div v-for="section in sections" :key="section.id" class="detail-section" :data-testid="`traffic-related-${section.id}`">
      <h4>{{ section.label }}</h4>
      <TrafficRanking
        :rows="section.rows"
        :whole="section.whole"
        :label="section.label"
        :column="tr('名称')"
        :limit="5"
        :controls="section.rows.length > 12"
        :active="active"
        @open="emit('open', $event)"
      />
    </div>
  </section>
</template>

<style scoped>
.detail {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

.detail-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.detail-head h3 {
  overflow: hidden;
  font-size: var(--text-lg);
  font-weight: 650;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.detail-usage {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 16px;
  font-variant-numeric: tabular-nums;
}

.detail-usage strong {
  font-size: var(--text-2xl);
  font-weight: 700;
  line-height: 1.15;
  letter-spacing: -0.02em;
}

.detail-parts {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 14px;
}

.detail-parts i {
  margin-right: 4px;
  font-style: normal;
}

.detail-parts .down {
  color: var(--data-down);
}

.detail-parts .up {
  color: var(--data-up);
}

.detail-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.detail-note {
  display: flex;
  align-items: center;
  gap: 7px;
  margin: 0;
}

.detail-note > .icon {
  flex: none;
}

.detail-note.error {
  color: var(--poor-ink);
}

.detail-section {
  min-width: 0;
}

.detail-section h4 {
  margin-bottom: 6px;
  font-size: var(--text-md);
  font-weight: 620;
}
</style>
