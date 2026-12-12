<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { registerLayer } from '../lib/ui/focus'
import Icon from './Icon.vue'

export interface MenuItem {
  id: string
  label: string
  icon?: string
  danger?: boolean
  disabled?: boolean
  /** Visible reason shown next to a disabled item (never a tooltip-only hint). */
  reason?: string
  /** Optional compact count or status badge shown at the trailing edge. */
  badge?: string | number
  /** Highlights the item as needing attention (warning dot + warning-tinted badge/icon). */
  warn?: boolean
  /** Marks an active/selected toggle menu item. */
  checked?: boolean
  /** Renders an explicit divider line immediately before this item (ignored on the first item). */
  divider?: boolean
  /** Optional custom data-testid attribute in addition to data-menu-item. */
  testId?: string
}

const props = withDefaults(
  defineProps<{
    open?: boolean
    items: readonly MenuItem[]
    label?: string
    align?: 'start' | 'end'
    /** Optional anchor to treat as part of the menu for outside clicks. */
    anchor?: HTMLElement | null
  }>(),
  { open: true, align: 'end', anchor: null },
)
const emit = defineEmits<{ select: [item: MenuItem]; close: [] }>()

const root = ref<HTMLElement | null>(null)
const active = ref(0)
const above = ref(false)
const effectiveAlign = ref<'start' | 'end'>(props.align)
const menuStyle = ref<Record<string, string>>({})
const idPrefix = useId()
const resolvedLabel = computed(() => props.label ?? tr('操作'))
/** Phones (compact shell) present menus as a bottom action sheet instead of a popover. */
function isCompactViewport(): boolean {
  return typeof document !== 'undefined' && document.documentElement.classList.contains('compact')
}
const sheet = computed(() => props.open && isCompactViewport())
let trigger: HTMLElement | null = null
let releaseLayer: (() => void) | null = null
let mounted = false

function cleanupListeners() {
  document.removeEventListener('mousedown', onOutside)
  releaseLayer?.()
  releaseLayer = null
}

/**
 * Visible vertical band for the menu: the viewport intersected with every
 * ancestor that clips overflow (scrolling lists, cards). Flipping against the
 * viewport alone let row menus open into — and get cut off by — a scroll box.
 */
function visibleBand(el: HTMLElement): { top: number; bottom: number } {
  let top = 0
  let bottom = window.innerHeight || 768
  for (let node = el.parentElement; node && node !== document.body; node = node.parentElement) {
    const overflow = getComputedStyle(node).overflowY
    if (overflow === 'visible') continue
    const rect = node.getBoundingClientRect()
    if (rect.height <= 0) continue
    top = Math.max(top, rect.top)
    bottom = Math.min(bottom, rect.bottom)
  }
  return { top, bottom }
}

function activateMenu() {
  if (!mounted || !props.open) return
  active.value = 0
  above.value = false
  effectiveAlign.value = props.align
  menuStyle.value = {}
  const asSheet = sheet.value
  const focused = document.activeElement
  const anchorEl = props.anchor ?? root.value?.closest<HTMLElement>('.menu-anchor') ?? null
  trigger =
    (focused instanceof HTMLElement && focused !== document.body ? focused : null) ??
    (anchorEl?.matches('button, [role="button"], [tabindex]') ? anchorEl : null) ??
    anchorEl?.querySelector<HTMLElement>('[aria-haspopup], button, [role="button"]') ??
    null
  document.addEventListener('mousedown', onOutside)
  releaseLayer?.()
  releaseLayer = registerLayer(() => close(true))
  void nextTick(() => {
    if (!mounted || !props.open) return
    const el = root.value
    if (el && typeof window !== 'undefined' && !asSheet) {
      const nextStyle: Record<string, string> = {}
      const rect = el.getBoundingClientRect()
      const anchorRect = (trigger ?? anchorEl)?.getBoundingClientRect()
      const hasAnchorBox = Boolean(
        anchorRect &&
          (anchorRect.width > 0 || anchorRect.height > 0 || anchorRect.left !== 0 || anchorRect.right !== 0),
      )
      const band = visibleBand(el)
      if (rect.height > 0 && anchorRect) {
        const roomAbove = Math.max(0, anchorRect.top - band.top)
        const roomBelow = Math.max(0, band.bottom - anchorRect.bottom)
        if (rect.bottom > band.bottom - 8 && (roomAbove > rect.height + 12 || roomAbove > roomBelow)) {
          above.value = true
        }
        const available = Math.floor((above.value ? roomAbove : roomBelow) - 12)
        if (available > 0) {
          nextStyle['--menu-max-h'] = `${Math.max(120, Math.min(320, available))}px`
        }
      }
      const vw = window.innerWidth || 1024
      const pad = 8
      const maxW = Math.max(0, Math.min(260, vw - pad * 2))
      if (maxW > 0) {
        nextStyle['--menu-max-w'] = `${maxW}px`
      }
      if (rect.width > 0 && maxW > 0) {
        const effectiveWidth = Math.min(rect.width, maxW)
        const overflowFor = (left: number, right: number) =>
          Math.max(0, pad - left) + Math.max(0, right - (vw - pad))

        let boxLeft: number
        let boxRight: number
        if (effectiveAlign.value === 'end') {
          const endRight = rect.right
          const endLeft = endRight - effectiveWidth
          const endOverflow = overflowFor(endLeft, endRight)
          if (endOverflow > 0 && hasAnchorBox && anchorRect) {
            const startLeft = anchorRect.left
            const startRight = startLeft + effectiveWidth
            if (overflowFor(startLeft, startRight) < endOverflow) {
              effectiveAlign.value = 'start'
              boxLeft = startLeft
              boxRight = startRight
            } else {
              boxLeft = endLeft
              boxRight = endRight
            }
          } else {
            boxLeft = endLeft
            boxRight = endRight
          }
        } else {
          const startLeft = rect.left
          const startRight = startLeft + effectiveWidth
          const startOverflow = overflowFor(startLeft, startRight)
          if (startOverflow > 0 && hasAnchorBox && anchorRect) {
            const endRight = anchorRect.right
            const endLeft = endRight - effectiveWidth
            if (overflowFor(endLeft, endRight) < startOverflow) {
              effectiveAlign.value = 'end'
              boxLeft = endLeft
              boxRight = endRight
            } else {
              boxLeft = startLeft
              boxRight = startRight
            }
          } else {
            boxLeft = startLeft
            boxRight = startRight
          }
        }

        let shiftX = 0
        if (boxLeft < pad) {
          shiftX = Math.ceil(pad - boxLeft)
        } else if (boxRight > vw - pad) {
          shiftX = Math.floor(vw - pad - boxRight)
        }
        if (shiftX !== 0) {
          nextStyle['--menu-shift-x'] = `${shiftX}px`
        }
      }
      menuStyle.value = nextStyle
    }
    focusItem(active.value)
  })
}

function buttons(): HTMLButtonElement[] {
  return Array.from(root.value?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [])
}

function reasonId(index: number): string {
  return `${idPrefix}-reason-${props.items[index]?.id ?? index}`
}

function reasonText(item: MenuItem): string | undefined {
  return item.disabled ? (item.reason ?? tr('当前不可用')) : undefined
}

function hasBadge(item: MenuItem): boolean {
  return item.badge !== undefined && item.badge !== null && String(item.badge).length > 0
}

function hasTrail(item: MenuItem): boolean {
  return Boolean(reasonText(item) || item.warn || hasBadge(item) || item.checked)
}

function focusItem(index: number) {
  const list = buttons()
  if (!list.length) return
  const next = Math.min(Math.max(index, 0), list.length - 1)
  active.value = next
  list[next]?.focus({ preventScroll: true })
}

function move(step: number) {
  const count = props.items.length
  if (!count) return
  focusItem((active.value + step + count) % count)
}

function close(restoreFocus = false) {
  cleanupListeners()
  if (restoreFocus && trigger?.isConnected) trigger.focus({ preventScroll: true })
  trigger = null
  emit('close')
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    move(1)
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    move(-1)
  } else if (event.key === 'Home') {
    event.preventDefault()
    focusItem(0)
  } else if (event.key === 'End') {
    event.preventDefault()
    focusItem(props.items.length - 1)
  } else if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    close(true)
  } else if (event.key === 'Tab') {
    event.preventDefault()
    event.stopPropagation()
    close(true)
  }
}

function choose(item: MenuItem) {
  if (item.disabled) return
  cleanupListeners()
  emit('select', item)
  close(true)
}

function onOutside(event: Event) {
  const target = event.target
  if (!(target instanceof Node)) return
  if (root.value?.contains(target)) return
  if (trigger?.contains(target)) return
  if (props.anchor?.contains(target)) return
  close(false)
}

watch(
  () => props.items.length,
  () => {
    if (active.value >= props.items.length) active.value = Math.max(props.items.length - 1, 0)
  },
)

watch(
  () => props.open,
  (isOpen) => {
    if (!mounted || isOpen) return
    cleanupListeners()
    trigger = null
  },
  { flush: 'sync' },
)

watch(
  () => props.open,
  (isOpen) => {
    if (!mounted || !isOpen) return
    activateMenu()
  },
  { flush: 'post' },
)

onMounted(() => {
  mounted = true
  if (props.open) activateMenu()
})

onBeforeUnmount(() => {
  mounted = false
  cleanupListeners()
})
</script>

<template>
  <!-- Sheets render in <body>; data-focus-portal tells an enclosing dialog's focus trap to leave them alone. -->
  <Teleport to="body" :disabled="!sheet">
  <div v-if="open && sheet" class="menu-sheet-backdrop" aria-hidden="true" data-testid="menu-sheet-backdrop" data-focus-portal />
  <Transition :name="sheet ? 'menu-sheet' : 'menu-pop'" appear>
    <div
      v-if="open"
      ref="root"
      class="menu"
      :class="[effectiveAlign, { above, sheet }]"
      :style="menuStyle"
      :data-focus-portal="sheet ? '' : undefined"
      role="menu"
      :aria-label="resolvedLabel"
      @keydown="onKeydown"
    >
      <button
        v-for="(item, index) in items"
        :key="item.id"
        type="button"
        role="menuitem"
        class="menu-item"
        :class="{
          danger: item.danger,
          disabled: item.disabled,
          warn: item.warn,
          checked: item.checked,
          'has-divider': item.divider && index > 0,
        }"
        :tabindex="index === active ? 0 : -1"
        :aria-disabled="item.disabled ? 'true' : undefined"
        :aria-checked="typeof item.checked === 'boolean' ? (item.checked ? 'true' : 'false') : undefined"
        :aria-describedby="reasonText(item) ? reasonId(index) : undefined"
        :data-menu-item="item.id"
        :data-testid="item.testId || undefined"
        @click="choose(item)"
        @focus="active = index"
      >
        <Icon v-if="item.icon" :name="item.icon" :size="15" />
        <span class="menu-label">{{ item.label }}</span>
        <span v-if="hasTrail(item)" class="menu-trail">
          <span v-if="reasonText(item)" :id="reasonId(index)" class="menu-reason">{{ reasonText(item) }}</span>
          <span v-if="item.warn" class="menu-warn-dot" aria-hidden="true" />
          <span v-if="hasBadge(item)" class="menu-badge" :class="{ warn: item.warn }">{{ item.badge }}</span>
          <Icon v-if="item.checked" name="check" :size="14" class="menu-check" />
        </span>
      </button>
    </div>
  </Transition>
  <button
    v-if="open && sheet"
    type="button"
    class="menu-sheet-cancel"
    tabindex="-1"
    data-testid="menu-sheet-cancel"
    data-focus-portal
    @mousedown.stop
    @click="close(true)"
  >
    {{ tr('取消') }}
  </button>
  </Teleport>
</template>
