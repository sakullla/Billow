<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { formatBytes, formatNumber } from '../lib/format'
import { t, tr } from '../lib/i18n'
import type { BarSlot } from './traffic/labels'

/**
 * Traffic bars (R43, R1): one column per day or hour, download below and upload
 * on top, against a labelled scale. The columns are one tab stop: arrow keys
 * move, Enter selects. The line above the plot reads out the column under the
 * pointer, finger or focus, then the selected one, then the busiest.
 */
const props = withDefaults(
  defineProps<{
    slots: BarSlot[]
    mode?: 'daily' | 'hourly'
    /** Name of the chart for screen readers. */
    label: string
    selected?: string | null
    /** Without it the columns can still be read, but choosing one does nothing outside. */
    selectable?: boolean
  }>(),
  { mode: 'daily', selected: null, selectable: false },
)
const emit = defineEmits<{ select: [key: string] }>()

const plot = ref<HTMLElement | null>(null)
const active = ref<string | null>(null)
const readable = (slot: BarSlot) => !slot.state

const total = (slot: BarSlot) => slot.upload + slot.download
const busiest = computed(() =>
  props.slots.reduce<BarSlot | null>((best, slot) => (total(slot) > (best ? total(best) : 0) ? slot : best), null),
)

/** A round step (1024-based units) that covers the peak in at most four intervals. */
const scale = computed(() => {
  const peak = Math.max(1, busiest.value ? total(busiest.value) : 0)
  const power = Math.min(5, Math.floor(Math.log2(peak) / 10))
  const unit = 1024 ** power
  const steps = [0.5, 1, 2, 5, 10, 20, 50, 100, 200, 256]
  const step = steps.find((value) => (power > 0 || value >= 1) && (peak / unit) / value <= 4) ?? 256
  const count = Math.max(1, Math.ceil(peak / unit / step))
  const name = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'][power]!
  return {
    max: count * step * unit,
    ticks: Array.from({ length: count + 1 }, (_, index) => {
      const value = index * step
      return { at: (index / count) * 100, label: value ? `${formatNumber(value, value % 1 ? 1 : 0)} ${name}` : '0' }
    }),
  }
})

/** Any non-zero column gets at least a visible sliver. */
function heightOf(slot: BarSlot): string {
  const value = total(slot)
  return value > 0 ? `${Math.max(2, (value / scale.value.max) * 100)}%` : '0%'
}

const ticks = computed(() => {
  const count = props.slots.length
  if (props.mode === 'hourly') return new Set(['0', '6', '12', '18', '23'])
  const step = Math.ceil(count / 5)
  return new Set(props.slots
    .filter((_, index) => count <= 7 || index === 0 || index === count - 1 || (index % step === 0 && count - 1 - index >= step))
    .map((slot) => slot.key))
})

function describe(slot: BarSlot): string {
  if (slot.state === 'future') return tr('还没到')
  if (slot.state === 'missing') return tr('没有记录')
  return `${t('traffic.download')} ${formatBytes(slot.download)}, ${t('traffic.upload')} ${formatBytes(slot.upload)}`
}

const find = (key: string | null) => (key === null ? undefined : props.slots.find((slot) => slot.key === key))
const readout = computed(() => {
  const slot = find(active.value) ?? find(props.selected)
  if (slot) return { slot, busiest: false }
  return busiest.value ? { slot: busiest.value, busiest: true } : null
})

// ── Keyboard: one tab stop, on the selected column or the latest readable one ──
const focusKey = ref<string | null>(null)
const tabStop = computed(() => {
  const kept = find(focusKey.value) ?? find(props.selected)
  if (kept && readable(kept)) return kept.key
  return [...props.slots].reverse().find(readable)?.key ?? null
})
watch(() => props.mode, () => {
  focusKey.value = null
  active.value = null
})

function onKeydown(event: KeyboardEvent, index: number) {
  const step = { ArrowLeft: -1, ArrowRight: 1, Home: 1, End: -1 }[event.key]
  if (!step || event.metaKey || event.ctrlKey || event.altKey) return
  event.preventDefault()
  let next = event.key === 'Home' ? 0 : event.key === 'End' ? props.slots.length - 1 : index + step
  while (props.slots[next] && !readable(props.slots[next]!)) next += step
  const slot = props.slots[next]
  if (!slot) return
  focusKey.value = slot.key
  void nextTick(() => plot.value?.querySelector<HTMLElement>(`[data-slot="${slot.key}"]`)?.focus())
}

function onFocus(slot: BarSlot) {
  focusKey.value = slot.key
  active.value = slot.key
}

/** Columns can be 3px wide: a finger sliding along the plot reads each one in turn. */
function onPointerMove(event: PointerEvent) {
  const box = plot.value?.getBoundingClientRect()
  if (!box?.width) return
  const index = Math.floor(((event.clientX - box.left) / box.width) * props.slots.length)
  active.value = props.slots[Math.min(props.slots.length - 1, Math.max(0, index))]?.key ?? null
}

function onPointerLeave(event: PointerEvent) {
  // A lifted finger keeps its value readable; a mouse that left is done.
  if (event.pointerType !== 'touch') active.value = null
}

function choose(slot: BarSlot) {
  if (!readable(slot)) return
  active.value = null
  if (props.selectable) emit('select', slot.key)
  else active.value = slot.key
}
</script>

<template>
  <div
    class="daily-bars"
    :class="{ dense: slots.length > 40, narrow: slots.length > 7 }"
    role="group"
    :aria-label="label"
    :data-testid="mode === 'hourly' ? 'traffic-hourly-bars' : 'traffic-daily-bars'"
  >
    <div class="daily-bars-readout small" data-testid="traffic-bar-readout">
      <template v-if="readout">
        <span class="daily-bars-readout-title">
          <span v-if="readout.busiest" class="muted">{{ tr('最高') }}</span>{{ readout.slot.title }}
        </span>
        <span v-if="readout.slot.state" class="muted">{{ describe(readout.slot) }}</span>
        <span v-else class="daily-bars-readout-values">
          <span><i class="down" aria-hidden="true">↓</i>{{ formatBytes(readout.slot.download) }}</span>
          <span><i class="up" aria-hidden="true">↑</i>{{ formatBytes(readout.slot.upload) }}</span>
        </span>
      </template>
    </div>

    <div class="daily-bars-chart">
      <div class="daily-bars-scale" aria-hidden="true">
        <span v-for="tick in scale.ticks" :key="tick.at" :style="{ bottom: `${tick.at}%` }" data-testid="traffic-bar-tick">{{ tick.label }}</span>
      </div>
      <div class="daily-bars-area">
        <span v-for="tick in scale.ticks" :key="tick.at" class="daily-bars-line" :style="{ bottom: `${tick.at}%` }" aria-hidden="true" />
        <div ref="plot" class="daily-bars-plot" @pointerdown="onPointerMove" @pointermove="onPointerMove" @pointerleave="onPointerLeave">
          <button
            v-for="(slot, index) in slots"
            :key="slot.key"
            type="button"
            class="daily-bar"
            :class="[slot.state, { selected: slot.key === selected, active: slot.key === active, faded: selected !== null && slot.key !== selected }]"
            :tabindex="slot.key === tabStop ? 0 : -1"
            :aria-label="`${slot.title}: ${describe(slot)}`"
            :aria-pressed="selectable ? slot.key === selected : undefined"
            :aria-disabled="slot.state ? 'true' : undefined"
            :data-slot="slot.key"
            :data-testid="mode === 'hourly' ? 'traffic-hourly-bar' : 'traffic-daily-bar'"
            @click="choose(slot)"
            @keydown="onKeydown($event, index)"
            @focus="onFocus(slot)"
            @blur="active = null"
          >
            <span class="daily-bar-stack" :style="{ height: heightOf(slot) }">
              <span class="daily-bar-up" :style="{ flexGrow: slot.upload }" />
              <span class="daily-bar-down" :style="{ flexGrow: slot.download }" />
            </span>
          </button>
        </div>
      </div>
    </div>
    <div class="daily-bars-axis" aria-hidden="true">
      <span v-for="slot in slots" :key="slot.key" class="daily-bar-label" :class="{ selected: slot.key === selected }">
        {{ ticks.has(slot.key) ? slot.tick : '' }}
      </span>
    </div>
  </div>
</template>

<style scoped>
.daily-bars {
  --bar-gap: 3px;
  --scale-w: 50px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
  min-width: 0;
}

.daily-bars.dense {
  --bar-gap: 1px;
}

.daily-bars-readout {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 4px 10px;
  min-height: 18px;
  white-space: nowrap;
}

.daily-bars-readout-title {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  font-weight: 560;
}

.daily-bars-readout-title .muted {
  margin-right: 6px;
  font-weight: 400;
}

.daily-bars-readout-values {
  display: inline-flex;
  flex: none;
  gap: 10px;
  font-variant-numeric: tabular-nums;
}

.daily-bars-readout-values i {
  margin-right: 3px;
  font-style: normal;
}

.daily-bars-readout-values .down {
  color: var(--data-down);
}

.daily-bars-readout-values .up {
  color: var(--data-up);
}

.daily-bars-chart {
  display: flex;
  height: 128px;
  /* Room for the topmost scale label. */
  margin-top: 6px;
}

.daily-bars-scale {
  position: relative;
  flex: none;
  width: var(--scale-w);
}

.daily-bars-scale > span {
  position: absolute;
  right: 8px;
  transform: translateY(50%);
  font-size: var(--text-xs);
  line-height: 1;
  color: var(--muted);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.daily-bars-area {
  position: relative;
  flex: 1;
  min-width: 0;
}

.daily-bars-line {
  position: absolute;
  left: 0;
  right: 0;
  height: 1px;
  background: var(--separator);
  pointer-events: none;
}

.daily-bars-plot {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: flex-end;
  touch-action: pan-y;
}

/* The column owns its half of the gap, so there is no dead space between targets. */
.daily-bar {
  flex: 1 1 0;
  min-width: 0;
  height: 100%;
  display: flex;
  align-items: flex-end;
  justify-content: center;
  padding: 0 calc(var(--bar-gap) / 2);
  border: 0;
  border-radius: 4px 4px 0 0;
  background: transparent;
  cursor: pointer;
}

.daily-bar.active,
.daily-bar.selected {
  background: var(--hover);
}

.daily-bar:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -1px;
}

.daily-bar.future,
.daily-bar.missing {
  cursor: default;
}

.daily-bar.missing {
  background: repeating-linear-gradient(135deg, transparent 0 4px, var(--hover) 4px 6px);
}

.daily-bar.faded .daily-bar-stack {
  opacity: 0.42;
}

.daily-bar-stack {
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 28px;
  border-radius: 3px 3px 0 0;
  overflow: hidden;
}

.daily-bar-down,
.daily-bar-up {
  flex-basis: 0;
  min-height: 0;
}

.daily-bar-down {
  background: var(--data-down);
}

.daily-bar-up {
  background: var(--data-up);
}

.daily-bars-axis {
  display: flex;
  height: 12px;
  margin-left: var(--scale-w);
}

.daily-bar-label {
  display: flex;
  flex: 1 1 0;
  justify-content: center;
  min-width: 0;
  font-size: var(--text-xs);
  line-height: 1;
  color: var(--muted);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

/* Columns narrower than their label: the last one ends with the plot instead of sticking out. */
.narrow .daily-bar-label:last-child {
  justify-content: flex-end;
}

.daily-bar-label.selected {
  color: var(--text);
  font-weight: 600;
}
</style>
