<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId } from 'vue'
import { formatSpeed } from '../lib/format'
import { tr } from '../lib/i18n'
import Icon from './Icon.vue'

/**
 * The window is pre-filled with zeros, so a fresh session draws the samples it
 * has over a flat baseline instead of a "collecting" placeholder (R3).
 * `hideLegend` is for hosts that already label both series (Home's rate column), so the key is not shown twice. */
const props = withDefaults(
  defineProps<{
    up: number[]
    down: number[]
    height?: number
    hideLegend?: boolean
    /**
     * `sqrt` lifts small rates so a quiet session still shows readable movement;
     * it also pads the plot 6px top and bottom and floats the peak label beside
     * the highest point. `linear` (default) is the original desktop chart.
     */
    scale?: 'linear' | 'sqrt'
    /**
     * Samples collected since connecting. When set, the chart keeps its fixed
     * per-second x axis and only the rightmost `samples` slots carry data; the
     * slots before the session stay on the (lifted) zero line.
     */
    samples?: number
    /**
     * Current rates from the live snapshot. While no sample has been collected,
     * the newest slot takes these so a fresh session shows a short ramp at the
     * right edge up to the rate shown beside the chart.
     */
    live?: { up?: number | null; down?: number | null }
  }>(),
  { height: undefined, hideLegend: false, scale: 'linear', samples: undefined, live: undefined },
)

const W = 600
const H = computed(() => props.height ?? 140)
const uid = useId()
const chartEl = ref<HTMLElement | null>(null)
const hoverIndex = ref<number | null>(null)

const soft = computed(() => props.scale === 'sqrt')
/** Vertical padding inside the plot: 6px in the soft (sqrt) chart, the original 5/3 split otherwise. */
const padTop = computed(() => (soft.value ? 6 : 5))
const padBottom = computed(() => (soft.value ? 6 : 3))

/**
 * Soft chart only: share of the plot kept under the zero line, so idle never hugs
 * the bottom edge, and the smallest axis scale, so a lone few-KB/s blip stays a
 * gentle bump instead of a full-height spike over a flat line.
 */
const SOFT_BASELINE = 0.16
const SOFT_MIN_SCALE = 16 * 1024

/** Samples collected since connecting, capped to the window; null when the host does not track a session. */
function collectedOf(values: number[]): number | null {
  if (props.samples == null) return null
  return Math.min(values.length, Math.max(0, Math.floor(props.samples)))
}

/**
 * With `samples` set, the x axis keeps its fixed slots (one per second of the
 * window) and only the rightmost collected span carries data; earlier slots sit
 * on the zero line, so two seconds never stretch across the whole minute. With
 * nothing collected yet, the newest slot takes the live rate, which draws a short
 * ramp at the right edge up to the rate shown beside the chart.
 */
function windowOf(values: number[], live: number | null | undefined): number[] {
  const collected = collectedOf(values)
  if (collected == null) return values
  const slots = Math.max(2, values.length)
  const padded = values.length >= slots ? values : [...Array<number>(slots - values.length).fill(0), ...values]
  const out = padded.map((value, index) => (index >= slots - collected ? value : 0))
  if (collected === 0) out[slots - 1] = Math.max(0, live ?? 0)
  return out
}
const upVals = computed(() => windowOf(props.up, props.live?.up))
const downVals = computed(() => windowOf(props.down, props.live?.down))

/** Highest rate in the window, shown as 峰值; `peak` below is only the rounded axis scale. */
const highest = computed(() => Math.max(0, ...upVals.value, ...downVals.value))

const peak = computed(() => {
  const max = Math.max(soft.value ? SOFT_MIN_SCALE : 1, highest.value)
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

/** Share of the plot height for a rate: linear, or square root above a lifted baseline in the soft chart. */
function shareOf(value: number): number {
  const ratio = Math.min(1, Math.max(0, value / peak.value))
  return soft.value ? SOFT_BASELINE + (1 - SOFT_BASELINE) * Math.sqrt(ratio) : ratio
}

function yOfShare(share: number): number {
  return H.value - padBottom.value - share * (H.value - padTop.value - padBottom.value)
}

/** Plot y for a rate inside the padding. */
function yOf(value: number): number {
  return yOfShare(shareOf(value))
}

/**
 * Drawn shares. The soft chart eases interior points with a 1-2-1 kernel so a single
 * blip in an idle minute reads as a soft hill; the newest and oldest points stay exact.
 */
function sharesOf(values: number[]): number[] {
  const raw = values.map(shareOf)
  if (!soft.value || raw.length < 3) return raw
  return raw.map((share, index) =>
    index === 0 || index === raw.length - 1 ? share : (raw[index - 1]! + 2 * share + raw[index + 1]!) / 4,
  )
}

function pointsOf(values: number[]): { x: number; y: number }[] {
  if (values.length < 2) return []
  const dx = W / (values.length - 1)
  return sharesOf(values).map((share, index) => ({ x: index * dx, y: yOfShare(share) }))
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

const downLine = computed(() => smoothLine(downVals.value))
const upLine = computed(() => smoothLine(upVals.value))
const downArea = computed(() => area(downVals.value))
const upArea = computed(() => area(upVals.value))

const sampleCount = computed(() => Math.min(downVals.value.length, upVals.value.length))

/** First slot holding real (or live-seeded) data; hovering never reads the empty slots before it. */
const firstDataIndex = computed(() => {
  const collected = collectedOf(props.down)
  if (collected == null) return 0
  return Math.max(0, sampleCount.value - Math.max(1, collected))
})

/** Soft chart: the peak label floats level with the highest drawn point (px from the top). */
const peakY = computed(() => {
  if (highest.value <= 0) return null
  const top = Math.max(...sharesOf(downVals.value), ...sharesOf(upVals.value))
  return yOfShare(top)
})
/**
 * Soft chart: horizontal placement of the peak label beside the highest point.
 * A peak in the right half puts the label to its left, so it never covers the
 * newest part of the curve; otherwise it sits to the right of the point.
 */
const peakSide = computed(() => {
  const count = sampleCount.value
  if (highest.value <= 0 || count < 2) return null
  const shares = [...sharesOf(downVals.value), ...sharesOf(upVals.value)]
  const top = Math.max(...shares)
  const index = shares.indexOf(top) % count
  const pct = (index / (count - 1)) * 100
  return pct > 50 ? { right: `calc(${(100 - pct).toFixed(2)}% + 8px)` } : { left: `calc(${pct.toFixed(2)}% + 8px)` }
})
/** Soft chart: y of the lifted zero line, where the idle note sits. */
const baselineY = computed(() => yOf(0))

const inspected = computed(() => {
  const idx = hoverIndex.value
  const count = sampleCount.value
  if (idx == null || count < 2) return null
  const clamped = Math.min(Math.max(firstDataIndex.value, idx), count - 1)
  const downVal = downVals.value[clamped] ?? 0
  const upVal = upVals.value[clamped] ?? 0
  const ratioX = clamped / (count - 1)
  const downY = yOfShare(sharesOf(downVals.value)[clamped] ?? 0)
  const upY = yOfShare(sharesOf(upVals.value)[clamped] ?? 0)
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
  tr('最近一分钟流量，峰值 {0}，当前下载 {1}，上传 {2}', { 0: formatSpeed(highest.value), 1: formatSpeed(last(downVals.value)), 2: formatSpeed(last(upVals.value)) }),
)
</script>

<template>
  <div class="chart-wrap" :class="{ idle: highest === 0, soft }" :data-scale="scale">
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
        <span v-if="highest > 0 && !soft" class="chart-peak" aria-hidden="true" :title="tr('最近一分钟内的最高速率（下载或上传）')" data-testid="chart-peak"> {{ tr('峰值') }} {{ formatSpeed(highest) }}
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
            <stop offset="0%" stop-color="var(--data-down)" :stop-opacity="soft ? 0.4 : 0.3" />
            <stop offset="58%" stop-color="var(--data-down)" stop-opacity="0.09" />
            <stop offset="100%" stop-color="var(--data-down)" stop-opacity="0.0" />
          </linearGradient>
          <linearGradient :id="`${uid}-up`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--data-up)" :stop-opacity="soft ? 0.32 : 0.22" />
            <stop offset="58%" stop-color="var(--data-up)" stop-opacity="0.06" />
            <stop offset="100%" stop-color="var(--data-up)" stop-opacity="0.0" />
          </linearGradient>
        </defs>
        <!-- Quiet mid and baseline guides; the smooth gradient curves carry the signal. -->
        <line x1="0" :x2="W" :y1="H / 2" :y2="H / 2" class="chart-grid" vector-effect="non-scaling-stroke" />
        <line x1="0" :x2="W" :y1="H - 1" :y2="H - 1" class="chart-base" vector-effect="non-scaling-stroke" />
        <path :d="downArea" :fill="`url(#${uid}-down)`" class="chart-area down" />
        <path :d="upArea" :fill="`url(#${uid}-up)`" class="chart-area up" />
        <path :d="downLine" class="chart-line down" vector-effect="non-scaling-stroke" stroke-linecap="round" />
        <path :d="upLine" class="chart-line up" vector-effect="non-scaling-stroke" stroke-linecap="round" />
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
      <template v-if="inspected">
        <span class="chart-dot down" :style="{ left: `${inspected.xPct}%`, top: `${inspected.downY}px` }" aria-hidden="true" />
        <span class="chart-dot up" :style="{ left: `${inspected.xPct}%`, top: `${inspected.upY}px` }" aria-hidden="true" />
      </template>
      <span
        v-if="soft && peakY != null && !inspected"
        class="chart-peak chart-peak-float"
        :style="{ top: `${peakY}px`, ...peakSide }"
        aria-hidden="true"
        :title="tr('最近一分钟内的最高速率（下载或上传）')"
        data-testid="chart-peak"
      >{{ tr('峰值') }} {{ formatSpeed(highest) }}</span>
      <span
        v-else-if="soft && highest === 0 && !inspected"
        class="chart-idle-note"
        :style="{ top: `${baselineY}px` }"
        aria-hidden="true"
        data-testid="chart-idle"
      >{{ tr('空闲') }}</span>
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
  height: 18px;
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

.chart-wrap.soft .chart-line {
  stroke-width: 2.2;
}

.chart-wrap.soft .chart-grid {
  display: none;
}

.chart-wrap.soft.idle .chart-line {
  opacity: 0.44;
  stroke-dasharray: 4 4;
}

.chart-wrap.soft.idle .chart-base {
  stroke: var(--text-4);
  stroke-dasharray: 3 5;
  opacity: 0.45;
}

.chart-peak-float,
.chart-idle-note {
  position: absolute;
  transform: translateY(-76%);
  padding: 2px 7px;
  border: 1px solid var(--card-border);
  border-radius: 999px;
  background: color-mix(in srgb, var(--surface) 94%, transparent);
  box-shadow: 0 1px 3px rgba(22, 23, 26, 0.08);
  color: var(--text-2);
  font-size: max(var(--font-min), 10.5px);
  font-weight: 560;
  font-variant-numeric: tabular-nums;
  line-height: 1.35;
  white-space: nowrap;
  pointer-events: none;
}

.chart-idle-note {
  right: auto;
  left: 50%;
  transform: translate(-50%, -50%);
  letter-spacing: 0.04em;
}

:global(.compact .chart-readout) {
  gap: 8px;
  font-size: max(var(--font-min), 11px);
}

@media (prefers-reduced-motion: reduce) {
  .chart-line {
    transition: none;
  }
}
</style>
