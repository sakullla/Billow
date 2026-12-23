<script setup lang="ts">
import { onBeforeUnmount, onMounted, onUpdated, ref, watch } from 'vue'
import { locale, tr } from '../lib/i18n'
import { vDragScroll } from '../lib/ui/dragScroll'
import Icon from './Icon.vue'

/**
 * One row of tabs that scrolls sideways instead of wrapping or squeezing.
 * Wheel and mouse drag come from `v-drag-scroll` alone; touch and trackpads
 * scroll natively. Faded edges show there is more, `arrows` adds buttons for
 * mouse users, and the selected tab is always scrolled fully into view.
 * Attributes (class, role, label, test id) go to the scrolling element.
 */
defineOptions({ inheritAttrs: false })
const props = defineProps<{
  /** Id of the selected tab; a change scrolls it into view. */
  active: string | null
  tag?: 'div' | 'nav'
  /** Clickable arrows on the sides that have more tabs (desktop). */
  arrows?: boolean
}>()

const strip = ref<HTMLElement | null>(null)
const moreLeft = ref(false)
const moreRight = ref(false)
let observer: ResizeObserver | null = null
let lastWidth = 0

function reducedMotion(): boolean {
  return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true
}

function scrollStrip(left: number, smooth: boolean) {
  const el = strip.value
  if (!el) return
  const target = Math.max(0, Math.min(el.scrollWidth - el.clientWidth, left))
  if (smooth && !reducedMotion() && typeof el.scrollTo === 'function') el.scrollTo({ left: target, behavior: 'smooth' })
  else el.scrollLeft = target
}

function updateEdges() {
  const el = strip.value
  const max = el ? el.scrollWidth - el.clientWidth : 0
  moreLeft.value = Boolean(el) && max > 2 && el!.scrollLeft > 2
  moreRight.value = Boolean(el) && max > 2 && el!.scrollLeft < max - 2
}

/** Only the strip scrolls, so the page never jumps. */
function revealActive(smooth: boolean) {
  const el = strip.value
  const tab = el?.querySelector<HTMLElement>('[aria-current="page"], [aria-selected="true"]')
  if (el && tab) {
    const edge = props.arrows ? 40 : 28
    const box = el.getBoundingClientRect()
    const rect = tab.getBoundingClientRect()
    const before = rect.left - box.left - edge
    const after = rect.right - box.right + edge
    if (before < 0) scrollStrip(el.scrollLeft + before, smooth)
    else if (after > 0) scrollStrip(el.scrollLeft + Math.min(after, before), smooth)
  }
  updateEdges()
}

function onResize() {
  const width = strip.value?.clientWidth ?? 0
  if (width === lastWidth) return updateEdges()
  lastWidth = width
  revealActive(false)
}

function page(direction: 1 | -1) {
  const el = strip.value
  if (el) scrollStrip(el.scrollLeft + direction * Math.max(120, el.clientWidth * 0.7), true)
}

watch(() => props.active, () => revealActive(true), { flush: 'post' })
watch(locale, () => revealActive(false), { flush: 'post' })
onUpdated(updateEdges)
onMounted(() => {
  lastWidth = strip.value?.clientWidth ?? 0
  if (strip.value && typeof ResizeObserver !== 'undefined') {
    observer = new ResizeObserver(onResize)
    observer.observe(strip.value)
  }
  window.addEventListener('resize', onResize)
  revealActive(false)
})
onBeforeUnmount(() => {
  observer?.disconnect()
  window.removeEventListener('resize', onResize)
})
</script>

<template>
  <div class="scroll-tabs" :class="{ 'overflow-left': moreLeft, 'overflow-right': moreRight, 'with-arrows': arrows }">
    <component :is="tag ?? 'div'" ref="strip" v-drag-scroll class="scroll-tabs-strip" v-bind="$attrs" @scroll.passive="updateEdges">
      <slot />
    </component>
    <!-- Mouse shortcuts only: keyboard users reach every tab with the arrow keys. -->
    <template v-if="arrows">
      <button
        v-if="moreLeft"
        type="button"
        class="scroll-tabs-arrow left"
        tabindex="-1"
        :aria-label="tr('向左滚动')"
        data-testid="scroll-tabs-left"
        @click="page(-1)"
      >
        <Icon name="chevron-left" :size="15" />
      </button>
      <button
        v-if="moreRight"
        type="button"
        class="scroll-tabs-arrow right"
        tabindex="-1"
        :aria-label="tr('向右滚动')"
        data-testid="scroll-tabs-right"
        @click="page(1)"
      >
        <Icon name="chevron-right" :size="15" />
      </button>
    </template>
  </div>
</template>

<style scoped>
.scroll-tabs {
  position: relative;
  display: flex;
  min-width: 0;
  max-width: 100%;
  --fade: 28px;
}
.scroll-tabs.with-arrows {
  --fade: 40px;
}
.scroll-tabs-strip {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  overflow-x: auto;
  overflow-y: hidden;
  overscroll-behavior-x: contain;
  touch-action: pan-x pan-y;
  scroll-padding-inline: var(--fade);
  scrollbar-width: none;
}
.scroll-tabs-strip::-webkit-scrollbar {
  display: none;
}
.scroll-tabs-strip > :slotted(*) {
  flex: 0 0 auto;
  white-space: nowrap;
}
.scroll-tabs-strip.is-drag-scrolling {
  cursor: grabbing;
  user-select: none;
}
.overflow-left > .scroll-tabs-strip {
  -webkit-mask-image: linear-gradient(to right, transparent, #000 var(--fade));
  mask-image: linear-gradient(to right, transparent, #000 var(--fade));
}
.overflow-right > .scroll-tabs-strip {
  -webkit-mask-image: linear-gradient(to left, transparent, #000 var(--fade));
  mask-image: linear-gradient(to left, transparent, #000 var(--fade));
}
.overflow-left.overflow-right > .scroll-tabs-strip {
  -webkit-mask-image: linear-gradient(to right, transparent, #000 var(--fade), #000 calc(100% - var(--fade)), transparent);
  mask-image: linear-gradient(to right, transparent, #000 var(--fade), #000 calc(100% - var(--fade)), transparent);
}
.scroll-tabs-arrow {
  position: absolute;
  top: 50%;
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  border: 1px solid var(--card-border);
  border-radius: 50%;
  background: var(--surface);
  color: var(--text-2);
  transform: translateY(-50%);
}
.scroll-tabs-arrow:hover {
  color: var(--text);
  border-color: var(--border-input);
}
.scroll-tabs-arrow.left {
  left: 0;
}
.scroll-tabs-arrow.right {
  right: 0;
}
</style>
