<script setup lang="ts">
import { computed } from 'vue'
import { rateText } from '../../lib/bandwidthSummary'
import { tr } from '../../lib/i18n'
import type { BandwidthUnit } from '../../lib/toolResults'

/**
 * Rates of one run. Each phase owns a fixed part of the width and fills it by
 * its own progress, so the curve never rescales sideways while it grows.
 */
export interface RateSample {
  /** Progress of the phase, 0 to 1. */
  at: number
  bps: number
}

const props = defineProps<{
  download: readonly RateSample[]
  /** Null when the run has no upload. */
  upload: readonly RateSample[] | null
  unit: BandwidthUnit
}>()

const W = 600
const H = 64
const peak = computed(() => [...props.download, ...(props.upload ?? [])].reduce((max, { bps }) => Math.max(max, bps), 0))

function shape(samples: readonly RateSample[], from: number, width: number) {
  if (!samples.length || !peak.value) return null
  const points = [{ at: 0, bps: samples[0]!.bps }, ...samples].map(
    ({ at, bps }) => `${(from + Math.min(1, at) * width).toFixed(1)},${(H - 2 - (bps / peak.value) * (H - 6)).toFixed(1)}`,
  )
  const end = from + Math.min(1, samples.at(-1)!.at) * width
  return { line: points.join(' '), area: `${from},${H} ${points.join(' ')} ${end.toFixed(1)},${H}` }
}

const half = computed(() => (props.upload ? W / 2 : W))
const series = computed(() => [
  { id: 'download', ...shape(props.download, 0, props.upload ? half.value - 4 : W) },
  { id: 'upload', ...shape(props.upload ?? [], half.value + 4, half.value - 4) },
].filter((item) => item.line))
</script>

<template>
  <figure class="curve" data-testid="bandwidth-curve" aria-hidden="true">
    <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none">
      <line v-if="upload" class="split" :x1="half" y1="0" :x2="half" :y2="H" />
      <line class="base" x1="0" :y1="H - 1" :x2="W" :y2="H - 1" />
      <g v-for="item in series" :key="item.id" :class="item.id">
        <polygon :points="item.area" />
        <polyline :points="item.line" />
      </g>
    </svg>
    <figcaption>{{ peak ? tr('曲线最高 {0}', { 0: rateText(peak, unit) }) : '\u00a0' }}</figcaption>
  </figure>
</template>

<style scoped>
.curve {
  margin: 0;
  min-width: 0;
}

.curve svg {
  display: block;
  width: 100%;
  height: 56px;
}

.curve line {
  stroke: var(--separator);
  vector-effect: non-scaling-stroke;
}

.curve polyline {
  fill: none;
  stroke: currentColor;
  stroke-width: 1.75;
  stroke-linejoin: round;
  vector-effect: non-scaling-stroke;
}

.curve polygon {
  fill: currentColor;
  opacity: 0.12;
}

.download {
  color: var(--data-down);
}

.upload {
  color: var(--data-up);
}

.curve figcaption {
  margin-top: 4px;
  color: var(--text-3);
  font-size: var(--text-xs);
  font-variant-numeric: tabular-nums;
  text-align: right;
}
</style>
