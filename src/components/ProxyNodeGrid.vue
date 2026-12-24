<script lang="ts">
import { splitNodePrefix } from '../lib/format'

/**
 * Row geometry is the single source for both the windowing math and the CSS: every row
 * renders at exactly `--node-height`, so a virtualised group scrolls with the same stride
 * it paints. Phone list rows are 48px (name + protocol line), the phone two-column grid
 * 52px (two-line names), desktop list rows 44px and desktop cards 58px.
 */
export const NODE_ROW = {
  phoneList: { height: 48, gap: 0 },
  phoneGrid: { height: 52, gap: 8 },
  desktopList: { height: 44, gap: 0 },
  desktopCard: { height: 58, gap: 8 },
} as const

/** Widest tail, in half-width units: past this the start of a name would have no room left. */
const TAIL_MAX = 24
const SEPARATOR = /[\s|丨·/_\-]/
const graphemes = typeof Intl.Segmenter === 'function' ? new Intl.Segmenter(undefined, { granularity: 'grapheme' }) : null

function commonSuffix(a: string, b: string): number {
  let length = 0
  while (length < a.length && length < b.length && a[a.length - 1 - length] === b[b.length - 1 - length]) length += 1
  return length
}

/**
 * Where the tail of a node name starts, or `name.length` for no tail. A name that does not fit is
 * shortened before its tail, so the tail holds what tells the node from the others that start alike
 * (usually its number) and whole words before that, up to `fill` units.
 */
export function nodeNameTails(names: readonly string[]): (name: string, fill?: number) => number {
  const alike = new Map<string, string[]>()
  for (const name of names) {
    const { prefix, rest } = splitNodePrefix(name)
    const key = prefix + rest.slice(0, 4)
    const list = alike.get(key)
    if (list) list.push(name)
    else alike.set(key, [name])
  }
  // Sorted from their ends, the names with the longest common ending are neighbours.
  const shared = new Map<string, number>()
  for (const list of alike.values()) {
    const sorted = list.map((name) => [[...name].reverse().join(''), name] as const).sort((a, b) => (a[0] < b[0] ? -1 : 1))
    sorted.forEach(([, name], index) => {
      const around = [sorted[index - 1]?.[1], sorted[index + 1]?.[1]]
      shared.set(name, Math.max(0, ...around.map((other) => (other === undefined || other === name ? 0 : commonSuffix(name, other)))))
    })
  }
  const cache = new Map<string, number>()
  return (name, fill = 10) => {
    const key = `${fill}:${name}`
    const hit = cache.get(key)
    if (hit !== undefined) return hit
    const cut = tailStart(name, name.length - (shared.get(name) ?? 0) - 1, fill)
    cache.set(key, cut)
    return cut
  }
}

function tailStart(name: string, distinct: number, fill: number): number {
  const first = splitNodePrefix(name).prefix.length
  const parts = graphemes ? [...graphemes.segment(name)].map((part) => part.segment) : [...name]
  const search = (target: number): number | null => {
    let start = name.length
    let units = 0
    let cut: number | null = null
    let atWord = false
    for (let index = parts.length - 1; index >= 0; index -= 1) {
      const part = parts[index]!
      units += /^[\u0020-\u02ff]$/.test(part) ? 1 : 2
      start -= part.length
      if (units > TAIL_MAX || start < first) break
      if (start > target) continue
      const word = start === first || (SEPARATOR.test(parts[index - 1]!) && !SEPARATOR.test(part))
      if (cut === null || (word && (!atWord || units <= fill))) {
        cut = start
        atWord = word
      }
      if (atWord && units > fill) break
    }
    return cut
  }
  const cut = search(distinct) ?? search(name.length - 1) ?? name.length
  // Nothing left to shorten before the tail.
  return cut <= first ? name.length : cut
}
</script>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { NodeItem } from '../lib/types'

const props = defineProps<{ nodes: NodeItem[]; dense: boolean; list?: boolean; compact?: boolean }>()
const root = ref<HTMLElement | null>(null)
const header = ref<HTMLElement | null>(null)
const columns = ref(1)
const top = ref(0)
const viewport = ref(600)
const geometry = computed(() => props.compact
  ? (props.dense ? NODE_ROW.phoneGrid : NODE_ROW.phoneList)
  : props.list ? NODE_ROW.desktopList : NODE_ROW.desktopCard)
const gap = computed(() => geometry.value.gap)
const height = computed(() => geometry.value.height)
const stride = computed(() => height.value + gap.value)
// Small groups retain their natural wrapping and keyboard order.
const virtual = computed(() => props.nodes.length > 80)
/**
 * Off-screen grids wait as a sized placeholder until they scroll near the viewport, so
 * opening the page with many expanded groups only builds the cards that are visible.
 */
const PARK_MIN = 24
/** First paint only builds what is on screen; scrolling prepares grids a little ahead. */
const PARK_MOUNT_MARGIN = 120
const PARK_MARGIN = 600
const parked = ref(props.nodes.length > PARK_MIN && typeof IntersectionObserver !== 'undefined')
const parkedHeight = ref(0)
let parkObserver: IntersectionObserver | null = null
const rows = computed(() => Math.ceil(props.nodes.length / columns.value))
const range = computed<{ start: number; end: number }>((previous) => {
  if (!virtual.value) return { start: 0, end: rows.value }
  const start = Math.min(Math.max(0, Math.floor(top.value / stride.value) - 3), Math.max(0, rows.value - 1))
  const end = Math.min(rows.value, Math.max(start + 1, Math.ceil((top.value + viewport.value) / stride.value) + 3))
  return previous && previous.start === start && previous.end === end ? previous : { start, end }
})
const visible = computed(() => virtual.value
  ? props.nodes.slice(range.value.start * columns.value, range.value.end * columns.value) : props.nodes)
const before = computed(() => Math.max(0, range.value.start * stride.value - gap.value))
const after = computed(() => Math.max(0, (rows.value - range.value.end) * stride.value - gap.value))
let scroller: HTMLElement | null = null
let observer: ResizeObserver | null = null
let frame: number | null = null
let disposed = false
let mounted = false
let origin = 0
let layoutDirty = true

function measure() {
  const el = root.value
  if (!virtual.value || !el || !scroller) return
  const style = getComputedStyle(el)
  columns.value = Math.max(1, style.gridTemplateColumns.split(' ').filter(Boolean).length)
  const contentTop = header.value ? header.value.getBoundingClientRect().bottom + gap.value
    : el.getBoundingClientRect().top + (parseFloat(style.paddingTop) || 0)
  origin = scroller.scrollTop + contentTop - scroller.getBoundingClientRect().top
  top.value = scroller.scrollTop - origin
  layoutDirty = false
  viewport.value = scroller.clientHeight || 600
}

// Only layout changes require resolving grid tracks and measuring the header.
// A scrolling page can have dozens of expanded groups sharing this scroller.
function schedule() {
  if (disposed || !virtual.value || frame !== null) return
  frame = requestAnimationFrame(() => {
    frame = null
    if (layoutDirty) measure()
    else if (scroller) top.value = scroller.scrollTop - origin
  })
}

function invalidateLayout() {
  layoutDirty = true
  schedule()
}

function unpark() {
  parkObserver?.disconnect()
  parkObserver = null
  parked.value = false
  if (mounted) observe()
}

function updateParkedHeight() {
  const el = root.value
  if (!parked.value || !el) return
  const tracks = getComputedStyle(el).gridTemplateColumns.split(' ').filter(Boolean).length
  const perRow = Math.max(1, tracks)
  parkedHeight.value = Math.max(0, Math.ceil(props.nodes.length / perRow) * stride.value - gap.value)
}

/** Sized like the real grid (tracks resolve without items), or rendered now when already in view. */
function park() {
  const el = root.value
  if (!parked.value || !el) return
  const area = el.closest<HTMLElement>('.main')
  const view = area?.getBoundingClientRect()
  const rect = el.getBoundingClientRect()
  const viewTop = view?.top ?? 0
  const viewBottom = view ? view.top + (area!.clientHeight || view.height) : window.innerHeight
  const bottom = Number.isFinite(rect.bottom) ? rect.bottom : rect.top
  if (rect.top < viewBottom + PARK_MOUNT_MARGIN && bottom > viewTop - PARK_MOUNT_MARGIN) {
    unpark()
    return
  }
  updateParkedHeight()
  parkObserver = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.isIntersecting)) unpark()
  }, { root: area ?? null, rootMargin: `${PARK_MARGIN}px 0px` })
  parkObserver.observe(el)
}

async function reveal(name: string) {
  if (parked.value) {
    unpark()
    await nextTick()
  }
  const index = props.nodes.findIndex((node) => node.name === name)
  if (!virtual.value || index < 0 || !root.value || !scroller) return
  measure()
  const row = Math.floor(index / columns.value)
  scroller.scrollTop += row * stride.value - top.value - viewport.value / 2 + height.value / 2
  measure()
  await nextTick()
}

// Tab across a window boundary must reach the next node, not skip the unseen rows.
async function onKeydown(event: KeyboardEvent) {
  if (!virtual.value || event.key !== 'Tab' || !root.value) return
  const buttons = [...root.value.querySelectorAll<HTMLButtonElement>('button:not(:disabled):not([tabindex="-1"])')]
  const backward = event.shiftKey
  if (event.target !== (backward ? buttons[0] : buttons[buttons.length - 1])) return
  const index = backward ? range.value.start * columns.value - 1 : range.value.end * columns.value
  const node = props.nodes[index]
  if (!node) return
  event.preventDefault()
  await reveal(node.name)
  if (disposed) return
  const row = root.value?.querySelector(`[data-node="${CSS.escape(node.name)}"]`)
  const targets = row?.querySelectorAll<HTMLButtonElement>('button:not(:disabled):not([tabindex="-1"])')
  if (targets?.length) targets[backward ? targets.length - 1 : 0]?.focus({ preventScroll: true })
}

function observe() {
  if (!virtual.value || parked.value || scroller) return
  scroller = root.value?.closest<HTMLElement>('.main') ?? null
  scroller?.addEventListener('scroll', schedule, { passive: true })
  window.addEventListener('resize', invalidateLayout)
  if (typeof ResizeObserver !== 'undefined' && scroller) {
    observer = new ResizeObserver(invalidateLayout)
    observer.observe(scroller)
    // Other groups expanding changes this grid's position without resizing it.
    const page = root.value?.closest('.page') ?? scroller.firstElementChild
    if (page) observer.observe(page)
    if (root.value) observer.observe(root.value)
    if (header.value) observer.observe(header.value)
  }
  measure()
}
function disconnect() {
  observer?.disconnect()
  observer = null
  scroller?.removeEventListener('scroll', schedule)
  scroller = null
  window.removeEventListener('resize', invalidateLayout)
  if (frame !== null) cancelAnimationFrame(frame)
  frame = null
}
onMounted(() => { mounted = true; park(); observe() })
watch(virtual, (enabled) => {
  if (!mounted) return
  if (enabled) observe()
  else disconnect()
}, { flush: 'post' })
watch(() => [props.nodes, props.dense, props.list, props.compact], () => {
  if (parked.value) {
    if (props.nodes.length <= PARK_MIN) {
      unpark()
    } else {
      updateParkedHeight()
    }
  }
  if (!parked.value) void nextTick(invalidateLayout)
})
onBeforeUnmount(() => {
  disposed = true
  disconnect()
  parkObserver?.disconnect()
})
defineExpose({ reveal })
</script>

<template>
  <div ref="root" class="nodes" :class="{ dense, list, 'windowed-nodes': virtual }" :style="{ '--node-height': `${height}px`, '--node-gap': `${gap}px` }" @keydown="onKeydown">
    <div v-if="$slots.header" ref="header" class="node-grid-header"><slot name="header" /></div>
    <div v-if="parked" class="node-spacer" :style="{ height: `${parkedHeight}px` }" aria-hidden="true" data-testid="node-grid-parked" />
    <template v-else>
      <div v-if="range.start > 0" class="node-spacer" :style="{ height: `${before}px` }" aria-hidden="true" />
      <slot :nodes="visible" />
      <div v-if="range.end < rows" class="node-spacer" :style="{ height: `${after}px` }" aria-hidden="true" />
    </template>
  </div>
</template>

<style scoped>
.node-grid-header { grid-column: 1 / -1; display: grid; gap: inherit; }
.node-spacer { grid-column: 1 / -1; pointer-events: none; }
/* Rows always paint at the windowing height (no min-height drift between CSS and math). */
.nodes { gap: var(--node-gap); }
.nodes :deep(.node) { box-sizing: border-box; height: var(--node-height); min-height: 0; }
</style>
