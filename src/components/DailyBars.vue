<script setup lang="ts">
import { computed } from 'vue'
import { formatBytes } from '../lib/format'
import { t, tr } from '../lib/i18n'
import type { HourlyTrafficPoint } from '../lib/types'

/**
 * Traffic bars for the stats dialog (R43, R8): one column per local day (multi-day
 * ranges) or per local hour `0..=23` (today view), download below and upload on top,
 * scaled to the busiest slot. Empty slots keep a hairline baseline so charts do not
 * collapse without painting empty grey tracks.
 */
const props = withDefaults(
  defineProps<{
    days?: { date: string; upload: number; download: number }[]
    hourly?: HourlyTrafficPoint[]
    mode?: 'daily' | 'hourly'
    height?: number
  }>(),
  { days: () => [], hourly: () => [], mode: 'daily', height: 112 },
)

interface BarSlot {
  key: string
  upload: number
  download: number
  label: string
  showLabel: boolean
  tooltip: string
}

const isHourly = computed(() => props.mode === 'hourly')

const slots = computed<BarSlot[]>(() => {
  if (isHourly.value) {
    const byHour = new Map(props.hourly.map((item) => [item.hour, item]))
    return Array.from({ length: 24 }, (_, hour) => {
      const point = byHour.get(hour) ?? { hour, upload: 0, download: 0 }
      const hh = String(hour).padStart(2, '0')
      const clock = `${hh}:00`
      return {
        key: `h-${hour}`,
        upload: point.upload,
        download: point.download,
        label: clock,
        showLabel: hour === 0 || hour === 6 || hour === 12 || hour === 18 || hour === 23,
        tooltip: `${clock}\n${t('traffic.download')} ${formatBytes(point.download)} · ${t('traffic.upload')} ${formatBytes(point.upload)}`,
      }
    })
  }
  const count = props.days.length
  const step = Math.ceil(count / 5)
  return props.days.map((day, index) => {
    const show =
      count <= 8 ||
      index === 0 ||
      index === count - 1 ||
      (index % step === 0 && count - 1 - index >= step / 2)
    const [, month, d] = day.date.split('-')
    const short = month && d ? `${Number(month)}/${Number(d)}` : day.date
    return {
      key: day.date,
      upload: day.upload,
      download: day.download,
      label: short,
      showLabel: show,
      tooltip: `${day.date}\n${t('traffic.download')} ${formatBytes(day.download)} · ${t('traffic.upload')} ${formatBytes(day.upload)}`,
    }
  })
})

const peak = computed(() => Math.max(1, ...slots.value.map((slot) => slot.upload + slot.download)))
const label = computed(() => {
  const upload = slots.value.reduce((sum, slot) => sum + slot.upload, 0)
  const download = slots.value.reduce((sum, slot) => sum + slot.download, 0)
  const titleText = isHourly.value ? tr('今日 24 小时趋势') : t('traffic.daily')
  return `${titleText}: ${t('traffic.download')} ${formatBytes(download)}, ${t('traffic.upload')} ${formatBytes(upload)}`
})

/** Share of the column height; any non-zero slot gets at least a visible sliver. */
function share(value: number): string {
  if (value <= 0) return '0%'
  return `${Math.max(3, (value / peak.value) * 100)}%`
}
</script>

<template>
  <div
    class="daily-bars"
    role="img"
    :aria-label="label"
    :data-testid="isHourly ? 'traffic-hourly-bars' : 'traffic-daily-bars'"
  >
    <div class="daily-bars-plot" :style="{ height: `${height}px` }">
      <div
        v-for="slot in slots"
        :key="slot.key"
        class="daily-bar"
        :class="{ empty: slot.upload + slot.download <= 0 }"
        :title="slot.tooltip"
        :data-testid="isHourly ? 'traffic-hourly-bar' : 'traffic-daily-bar'"
      >
        <span class="daily-bar-stack" :style="{ height: share(slot.upload + slot.download) }">
          <span class="daily-bar-up" :style="{ flexGrow: slot.upload }" />
          <span class="daily-bar-down" :style="{ flexGrow: slot.download }" />
        </span>
      </div>
    </div>
    <div class="daily-bars-axis" aria-hidden="true">
      <span v-for="slot in slots" :key="slot.key" class="daily-bar-label">
        {{ slot.showLabel ? slot.label : '' }}
      </span>
    </div>
  </div>
</template>

<style scoped>
.daily-bars {
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
}

.daily-bars-plot {
  display: flex;
  align-items: flex-end;
  gap: 3px;
  border-bottom: 1px solid var(--border);
}

.daily-bar {
  flex: 1 1 0;
  min-width: 2px;
  height: 100%;
  display: flex;
  align-items: flex-end;
  justify-content: center;
  border-radius: 4px 4px 0 0;
  transition: background var(--dur-fast) var(--ease);
}

.daily-bar:hover {
  background: var(--hover);
}

.daily-bar-stack {
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 28px;
  min-height: 0;
  border-radius: 4px 4px 1px 1px;
  overflow: hidden;
}

.daily-bar-down {
  flex-basis: 0;
  min-height: 0;
  background: var(--data-down);
}

.daily-bar-up {
  flex-basis: 0;
  min-height: 0;
  background: var(--data-up);
}

.daily-bars-axis {
  display: flex;
  gap: 3px;
}

.daily-bar-label {
  flex: 1 1 0;
  min-width: 2px;
  font-size: var(--text-xs);
  line-height: 1;
  color: var(--muted);
  text-align: center;
  white-space: nowrap;
  overflow: visible;
  font-variant-numeric: tabular-nums;
}
</style>
