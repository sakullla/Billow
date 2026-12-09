<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId } from 'vue'
import { formatSpeed } from '../lib/format'
import { tr } from '../lib/i18n'
import Icon from './Icon.vue'

/** `collecting` hides the curves until the session has enough samples to show a trend (R2). */
/** `hideLegend` is for hosts that already label both series (Home's rate column), so the key is not shown twice. */
const props = defineProps<{ up: number[]; down: number[]; height?: number; collecting?: boolean; hideLegend?: boolean }>()

const W = 600
const H = computed(() => props.height ?? 140)
const uid = useId()
const chartEl = ref<HTMLElement | null>(null)
const hoverIndex = ref<number | null>(null)

/** Highest rate in the window, shown as 峰值; `peak` below is only the rounded axis scale. */
const highest = computed(() => Math.max(0, ...props.up, ...props.down))

const peak = computed(() => {
  const max = Math.max(1, highest.value)
  // Round the scale up to a tidy step so the grid label does not jitter every second.
  const steps = [1, 2, 5]
  let unit = 1024
  while (true) {
    for (const step of steps) {
      if (step * unit >= max) return step * unit
    }
    unit *= 10
  }
})

function pointsOf(values: number[]): { x: number; y: number }[] {
  if (values.length < 2) return []
  const dx = W / (values.length - 1)
  const h = H.value - 8
  return values.map((value, index) => ({
    x: index * dx,
    y: H.value - 3 - Math.min(1, Math.max(0, value / peak.value)) * h,
  }))
}

/** Monotone cubic Hermite curve: smooth without overshooting zero or peaks. */
function smoothLine(values: number[]): string {
  const pts = pointsOf(values)
  const n = pts.length
  if (n < 2) return ''
  if (n === 2) {
    return `M${pts[0]!.x.toFixed(1)},${pts[0]!.y.toFixed(1)} L${pts[1]!.x.toFixed(1)},${pts[1]!.y.toFixed(1)}`
  }
  const dx: number[] = []
  const dy: number[] = []
  const m: number[] = []
  for (let i = 0; i < n - 1; i++) {
    const dxi = pts[i + 1]!.x - pts[i]!.x
    const dyi = pts[i + 1]!.y - pts[i]!.y
    dx.push(dxi)
    dy.push(dyi)
    m.push(dxi > 0 ? dyi / dxi : 0)
  }
  const tangents: number[] = [m[0]!]
  for (let i = 1; i < n - 1; i++) {
    if (m[i - 1]! * m[i]! <= 0) tangents.push(0)
    else tangents.push((m[i - 1]! + m[i]!) / 2)
  }
  tangents.push(m[n - 2]!)
  for (let i = 0; i < n - 1; i++) {
    const slope = m[i]!
    if (slope === 0) {
      tangents[i] = 0
      tangents[i + 1] = 0
    } else {
      const a = tangents[i]! / slope
      const b = tangents[i + 1]! / slope
      const hypot = Math.hypot(a, b)
      if (hypot > 3) {
        const scale = 3 / hypot
        tangents[i] = scale * a * slope
        tangents[i + 1] = scale * b * slope
      }
    }
  }
  const parts = [`M${pts[0]!.x.toFixed(1)},${pts[0]!.y.toFixed(1)}`]
  for (let i = 0; i < n - 1; i++) {
    const p0 = pts[i]!
    const p1 = pts[i + 1]!
    const step = dx[i]! / 3
    const c1x = p0.x + step
    const c1y = p0.y + tangents[i]! * step
    const c2x = p1.x - step
    const c2y = p1.y - tangents[i + 1]! * step
    parts.push(`C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p1.x.toFixed(1)},${p1.y.toFixed(1)}`)
  }
  return parts.join(' ')
}

function area(values: number[]): string {
  const path = smoothLine(values)
  return path ? `${path} L${W},${H.value} L0,${H.value} Z` : ''
}

function last(values: number[]): number {
  return values[values.length - 1] ?? 0
}

const downLine = computed(() => smoothLine(props.down))
const upLine = computed(() => smoothLine(props.up))
const downArea = computed(() => area(props.down))
const upArea = computed(() => area(props.up))

const sampleCount = computed(() => Math.min(props.down.length, props.up.length))

const inspected = computed(() => {
  const idx = hoverIndex.value
  const count = sampleCount.value
  if (idx == null || count < 2) return null
  const clamped = Math.min(Math.max(0, idx), count - 1)
  const downVal = props.down[clamped] ?? 0
  const upVal = props.up[clamped] ?? 0
  const ratioX = clamped / (count - 1)
  const h = H.value - 8
  const downY = H.value - 3 - Math.min(1, Math.max(0, downVal / peak.value)) * h
  const upY = H.value - 3 - Math.min(1, Math.max(0, upVal / peak.value)) * h
  const secsAgo = count - 1 - clamped
  return {
    xPct: ratioX * 100,
    svgX: ratioX * W,
    downY,
    upY,
    downVal,
    upVal,
    when: secsAgo === 0 ? tr('当前') : tr('{0} 秒前', { 0: secsAgo }),
  }
})

let touchActive = false

function updateHoverFromEvent(event: PointerEvent) {
  if (props.collecting) return
  const el = chartEl.value
  const count = sampleCount.value
  if (!el || count < 2) return
  const rect = el.getBoundingClientRect()
  if (rect.width <= 0) return
  const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width))
  hoverIndex.value = Math.round(ratio * (count - 1))
}

function onOutsidePointerDown(event: Event) {
  const target = event.target as Node | null
  if (chartEl.value && target && chartEl.value.contains(target)) return
  clearTouchOutside()
  hoverIndex.value = null
}

function clearTouchOutside() {
  touchActive = false
  if (typeof document !== 'undefined') {
    document.removeEventListener('pointerdown', onOutsidePointerDown, true)
  }
}

function onPointerDown(event: PointerEvent) {
  updateHoverFromEvent(event)
  if (event.pointerType === 'touch' && hoverIndex.value != null && !touchActive) {
    touchActive = true
    if (typeof document !== 'undefined') {
      document.addEventListener('pointerdown', onOutsidePointerDown, true)
    }
  }
}

function onPointerMove(event: PointerEvent) {
  updateHoverFromEvent(event)
}

function onPointerLeave(event: PointerEvent) {
  if (event.pointerType === 'touch' && touchActive) return
  clearTouchOutside()
  hoverIndex.value = null
}

function onPointerCancel() {
  clearTouchOutside()
  hoverIndex.value = null
}

onBeforeUnmount(() => {
  clearTouchOutside()
})

// The chart is the summary of the last minute, so the accessible name carries the numbers.
const label = computed(() =>
  props.collecting
    ? tr('正在采集流量数据')
    : tr('最近一分钟流量，峰值 {0}，当前下载 {1}，上传 {2}', { 0: formatSpeed(highest.value), 1: formatSpeed(last(props.down)), 2: formatSpeed(last(props.up)) }),
)
</script>

<template>
  <div class="chart-wrap" :class="{ idle: !collecting && highest === 0 }">
    <!-- One header row: the legend, swapped for the hovered sample's readout, so nothing ever stacks. -->
    <div class="chart-head" :class="{ inspecting: Boolean(inspected) }">
      <div v-if="inspected" class="chart-readout mono" aria-hidden="true" data-testid="chart-tooltip">
        <span class="muted">{{ inspected.when }}</span>
        <span class="down">↓ {{ formatSpeed(inspected.downVal) }}</span>
        <span class="up">↑ {{ formatSpeed(inspected.upVal) }}</span>
      </div>
      <!-- Same order as the rate cards above: download first (R2). -->
      <div v-else-if="!hideLegend" class="legend" aria-hidden="true" data-testid="chart-legend">
        <span class="legend-item down"><Icon name="down" :size="12" />{{ tr('下载') }}</span>
        <span class="legend-item up"><Icon name="up" :size="12" />{{ tr('上传') }}</span>
      </div>
      <span class="chart-head-end">
        <span v-if="!collecting && highest > 0" class="chart-peak" aria-hidden="true" :title="tr('最近一分钟内的最高速率（下载或上传）')" data-testid="chart-peak"> {{ tr('峰值') }} {{ formatSpeed(highest) }}
        </span>
        <slot name="head-end" />
      </span>
    </div>
    <div
      ref="chartEl"
      class="chart"
      @pointerdown="onPointerDown"
      @pointermove="onPointerMove"
      @pointerleave="onPointerLeave"
      @pointercancel="onPointerCancel"
    >
      <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" :height="H" role="img" :aria-label="label">
        <defs>
          <linearGradient :id="`${uid}-down`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--data-down)" stop-opacity="0.26" />
            <stop offset="100%" stop-color="var(--data-down)" stop-opacity="0.0" />
          </linearGradient>
          <linearGradient :id="`${uid}-up`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--data-up)" stop-opacity="0.20" />
            <stop offset="100%" stop-color="var(--data-up)" stop-opacity="0.0" />
          </linearGradient>
        </defs>
        <!-- One quiet mid guide instead of a dashed grid; the curves carry the information. -->
        <line x1="0" :x2="W" :y1="H / 2" :y2="H / 2" class="chart-grid" vector-effect="non-scaling-stroke" />
        <template v-if="!collecting">
          <path :d="downArea" :fill="`url(#${uid}-down)`" class="chart-area down" />
          <path :d="upArea" :fill="`url(#${uid}-up)`" class="chart-area up" />
          <path :d="downLine" class="chart-line down" vector-effect="non-scaling-stroke" stroke-linecap="round" />
          <path :d="upLine" class="chart-line up" vector-effect="non-scaling-stroke" stroke-linecap="round" />
        </template>
        <line
          v-if="inspected"
          :x1="inspected.svgX"
          :x2="inspected.svgX"
          y1="2"
          :y2="H - 2"
          class="chart-cursor"
          vector-effect="non-scaling-stroke"
        />
      </svg>
      <p v-if="collecting" class="chart-collecting small" role="status" data-testid="chart-collecting">{{ tr('正在采集流量…') }}</p>
      <template v-if="inspected && !collecting">
        <span class="chart-dot down" :style="{ left: `${inspected.xPct}%`, top: `${inspected.downY}px` }" aria-hidden="true" />
        <span class="chart-dot up" :style="{ left: `${inspected.xPct}%`, top: `${inspected.upY}px` }" aria-hidden="true" />
      </template>
    </div>
  </div>
</template>

<style scoped>
.chart-wrap {
  min-width: 0;
  max-width: 100%;
}

/* One fixed-height line. Hovering swaps the peak and links for the sample's
   readout in place, so the chart under the pointer never moves. */
.chart-head {
  flex-wrap: nowrap;
  gap: 10px;
  height: 20px;
  min-width: 0;
  overflow: hidden;
}

.chart-readout {
  display: inline-flex;
  flex: 1 1 auto;
  flex-wrap: nowrap;
  align-items: center;
  gap: 10px;
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
}

.chart-head-end {
  min-width: 0;
  margin-left: auto;
  white-space: nowrap;
}

.chart-head.inspecting .chart-head-end {
  display: none;
}

.chart {
  touch-action: pan-y;
}

:global(.compact .chart-readout) {
  gap: 8px;
  font-size: 11px;
}
</style>
