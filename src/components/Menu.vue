<script lang="ts">
export type MenuNavMode = 'pointer' | 'keyboard'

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
  /** Optional muted group heading rendered immediately before this item. */
  groupLabel?: string
  /** Optional nested secondary actions disclosed inline when this item is expanded. */
  children?: readonly MenuItem[]
  /** Optional compact horizontal sibling actions rendered on a single row (e.g., move up / move down). */
  inlineItems?: readonly MenuItem[]
  /** Optional custom data-testid attribute in addition to data-menu-item. */
  testId?: string
}

let modality: MenuNavMode = 'pointer'
let lastContextMenuKeyAt = 0
let modalityWired = false

function onGlobalPointer(event: Event) {
  if (event.type === 'contextmenu') {
    if (Date.now() - lastContextMenuKeyAt > 80) {
      modality = 'pointer'
    }
    return
  }
  modality = 'pointer'
}

function onGlobalKeydown(event: KeyboardEvent) {
  if (event.key === 'Shift' || event.key === 'Control' || event.key === 'Alt' || event.key === 'Meta') {
    return
  }
  modality = 'keyboard'
  if (event.key === 'ContextMenu' || (event.key === 'F10' && event.shiftKey)) {
    lastContextMenuKeyAt = Date.now()
  }
}

export function ensureMenuModalityTracking() {
  if (modalityWired || typeof document === 'undefined') return
  modalityWired = true
  document.addEventListener('pointerdown', onGlobalPointer, { capture: true, passive: true })
  document.addEventListener('mousedown', onGlobalPointer, { capture: true, passive: true })
  document.addEventListener('touchstart', onGlobalPointer, { capture: true, passive: true })
  document.addEventListener('contextmenu', onGlobalPointer, { capture: true, passive: true })
  document.addEventListener('keydown', onGlobalKeydown, { capture: true, passive: true })
}

export function currentMenuModality(): MenuNavMode {
  return modality
}

export function setMenuModality(next: MenuNavMode) {
  modality = next
}

ensureMenuModalityTracking()
</script>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { tr } from '../lib/i18n'
import { registerLayer } from '../lib/ui/focus'
import Icon from './Icon.vue'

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
const activeId = ref<string | null>(null)
const navMode = ref<MenuNavMode>('pointer')
const expandedIds = ref<Set<string>>(new Set())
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
let lastPointerPos: { x: number; y: number } | null = null

function firstItemId(items: readonly MenuItem[]): string | null {
  for (const item of items) {
    if (item.inlineItems?.length) return item.inlineItems[0]!.id
    return item.id
  }
  return null
}

function isExpanded(id: string): boolean {
  return expandedIds.value.has(id)
}

function submenuId(id: string): string {
  return `${idPrefix}-submenu-${id}`
}

function toggleSubmenu(id: string, force?: boolean): boolean {
  const next = new Set(expandedIds.value)
  const openNext = force ?? !next.has(id)
  if (openNext) next.add(id)
  else next.delete(id)
  expandedIds.value = next
  return openNext
}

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
  ensureMenuModalityTracking()
  expandedIds.value = new Set()
  activeId.value = firstItemId(props.items)
  navMode.value = currentMenuModality()
  lastPointerPos = null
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
          nextStyle['--menu-max-h'] = `${Math.max(120, Math.min(480, available))}px`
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
    focusButtonAt(0)
  })
}

function buttons(): HTMLButtonElement[] {
  return Array.from(root.value?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [])
}

function reasonId(id: string): string {
  return `${idPrefix}-reason-${id}`
}

function reasonText(item: MenuItem): string | undefined {
  return item.disabled ? (item.reason ?? tr('当前不可用')) : undefined
}

function hasBadge(item: MenuItem): boolean {
  return item.badge !== undefined && item.badge !== null && String(item.badge).length > 0
}

function hasTrail(item: MenuItem): boolean {
  return Boolean(reasonText(item) || item.warn || hasBadge(item) || item.checked || item.children?.length)
}

function focusButtonAt(index: number) {
  const list = buttons()
  if (!list.length) return
  const next = Math.min(Math.max(index, 0), list.length - 1)
  const target = list[next]
  if (!target) return
  activeId.value = target.getAttribute('data-menu-item')
  target.focus({ preventScroll: true })
}

function focusItemById(id: string) {
  const list = buttons()
  const idx = list.findIndex((btn) => btn.getAttribute('data-menu-item') === id)
  if (idx >= 0) focusButtonAt(idx)
}

function move(step: number) {
  const list = buttons()
  if (!list.length) return
  const currentIdx = list.findIndex((btn) => btn.getAttribute('data-menu-item') === activeId.value)
  const start = currentIdx >= 0 ? currentIdx : 0
  focusButtonAt((start + step + list.length) % list.length)
}

function findItemById(id: string | null): { item: MenuItem; parent: MenuItem | null } | null {
  if (!id) return null
  for (const item of props.items) {
    if (item.id === id) return { item, parent: null }
    if (item.children?.length) {
      for (const child of item.children) {
        if (child.id === id) return { item: child, parent: item }
      }
    }
    if (item.inlineItems?.length) {
      for (const sub of item.inlineItems) {
        if (sub.id === id) return { item: sub, parent: null }
      }
    }
  }
  return null
}

function enterKeyboardMode() {
  navMode.value = 'keyboard'
  setMenuModality('keyboard')
  lastPointerPos = null
}

function onMenuPointerDown() {
  navMode.value = 'pointer'
  setMenuModality('pointer')
}

function onMenuPointerMove(event: PointerEvent) {
  if (navMode.value !== 'keyboard') return
  const moved =
    Math.abs(event.movementX) > 0 ||
    Math.abs(event.movementY) > 0 ||
    (lastPointerPos !== null &&
      (Math.abs(event.clientX - lastPointerPos.x) > 2 || Math.abs(event.clientY - lastPointerPos.y) > 2))
  lastPointerPos = { x: event.clientX, y: event.clientY }
  if (!moved) return
  navMode.value = 'pointer'
  setMenuModality('pointer')
}

function close(restoreFocus = false) {
  cleanupListeners()
  expandedIds.value = new Set()
  if (restoreFocus && trigger?.isConnected) trigger.focus({ preventScroll: true })
  trigger = null
  emit('close')
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    enterKeyboardMode()
    move(1)
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    enterKeyboardMode()
    move(-1)
  } else if (event.key === 'Home') {
    event.preventDefault()
    enterKeyboardMode()
    focusButtonAt(0)
  } else if (event.key === 'End') {
    event.preventDefault()
    enterKeyboardMode()
    focusButtonAt(buttons().length - 1)
  } else if (event.key === 'ArrowRight') {
    const found = findItemById(activeId.value)
    if (found?.item.children?.length && !found.item.disabled) {
      event.preventDefault()
      enterKeyboardMode()
      const firstChildId = found.item.children[0]!.id
      if (!isExpanded(found.item.id)) {
        toggleSubmenu(found.item.id, true)
      }
      void nextTick(() => focusItemById(firstChildId))
    }
  } else if (event.key === 'ArrowLeft') {
    const found = findItemById(activeId.value)
    if (found?.parent && isExpanded(found.parent.id)) {
      event.preventDefault()
      enterKeyboardMode()
      const parentId = found.parent.id
      toggleSubmenu(parentId, false)
      void nextTick(() => focusItemById(parentId))
    } else if (found?.item.children?.length && isExpanded(found.item.id)) {
      event.preventDefault()
      enterKeyboardMode()
      toggleSubmenu(found.item.id, false)
    }
  } else if (event.key === 'Enter' || event.key === ' ') {
    enterKeyboardMode()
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
  if (item.children?.length) {
    const opened = toggleSubmenu(item.id)
    if (opened) {
      void nextTick(() => {
        root.value?.querySelector<HTMLElement>(`[data-menu-submenu="${item.id}"]`)?.scrollIntoView?.({ block: 'nearest' })
      })
    }
    return
  }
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
  () => props.items,
  (items) => {
    if (!findItemById(activeId.value)) {
      activeId.value = firstItemId(items)
    }
  },
)

watch(
  () => props.open,
  (isOpen) => {
    if (!mounted || isOpen) return
    cleanupListeners()
    expandedIds.value = new Set()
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
  ensureMenuModalityTracking()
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
      :data-nav-mode="navMode"
      :data-focus-portal="sheet ? '' : undefined"
      role="menu"
      :aria-label="resolvedLabel"
      @keydown="onKeydown"
      @pointerdown="onMenuPointerDown"
      @pointermove="onMenuPointerMove"
    >
      <template v-for="(item, index) in items" :key="item.id">
        <div
          v-if="item.groupLabel"
          class="menu-group-label"
          :class="{ 'has-divider': index > 0 }"
          role="presentation"
        >
          {{ item.groupLabel }}
        </div>
        <div
          v-if="item.inlineItems?.length"
          class="menu-inline-row"
          :class="{ 'has-divider': !item.groupLabel && item.divider && index > 0 }"
          role="group"
          :aria-label="item.label"
          :data-menu-group="item.id"
        >
          <button
            v-for="sub in item.inlineItems"
            :key="sub.id"
            type="button"
            role="menuitem"
            class="menu-item menu-inline-item"
            :class="{
              danger: sub.danger,
              disabled: sub.disabled,
              warn: sub.warn,
              checked: sub.checked,
            }"
            :tabindex="sub.id === activeId ? 0 : -1"
            :aria-disabled="sub.disabled ? 'true' : undefined"
            :aria-describedby="sub.disabled && sub.reason ? reasonId(sub.id) : undefined"
            :data-menu-item="sub.id"
            :data-testid="sub.testId || undefined"
            @click="choose(sub)"
            @focus="activeId = sub.id"
          >
            <Icon v-if="sub.icon" :name="sub.icon" :size="15" />
            <span class="menu-label">{{ sub.label }}</span>
            <span v-if="sub.disabled && sub.reason" :id="reasonId(sub.id)" class="menu-reason">{{ sub.reason }}</span>
          </button>
        </div>
        <template v-else>
          <button
            type="button"
            role="menuitem"
            class="menu-item"
            :class="{
              danger: item.danger,
              disabled: item.disabled,
              warn: item.warn,
              checked: item.checked,
              'has-divider': !item.groupLabel && item.divider && index > 0,
              'has-submenu': Boolean(item.children?.length),
              expanded: Boolean(item.children?.length && isExpanded(item.id)),
            }"
            :tabindex="item.id === activeId ? 0 : -1"
            :aria-disabled="item.disabled ? 'true' : undefined"
            :aria-checked="typeof item.checked === 'boolean' ? (item.checked ? 'true' : 'false') : undefined"
            :aria-haspopup="item.children?.length ? 'menu' : undefined"
            :aria-expanded="item.children?.length ? (isExpanded(item.id) ? 'true' : 'false') : undefined"
            :aria-controls="item.children?.length ? submenuId(item.id) : undefined"
            :aria-describedby="reasonText(item) ? reasonId(item.id) : undefined"
            :data-menu-item="item.id"
            :data-testid="item.testId || undefined"
            @click="choose(item)"
            @focus="activeId = item.id"
          >
            <Icon v-if="item.icon" :name="item.icon" :size="15" />
            <span class="menu-label">{{ item.label }}</span>
            <span v-if="hasTrail(item)" class="menu-trail">
              <span v-if="reasonText(item)" :id="reasonId(item.id)" class="menu-reason">{{ reasonText(item) }}</span>
              <span v-if="item.warn" class="menu-warn-dot" aria-hidden="true" />
              <span v-if="hasBadge(item)" class="menu-badge" :class="{ warn: item.warn }">{{ item.badge }}</span>
              <Icon v-if="item.checked" name="check" :size="14" class="menu-check" />
              <Icon v-if="item.children?.length" name="chevron-right" :size="14" class="menu-chevron" />
            </span>
          </button>
          <div
            v-if="item.children?.length && isExpanded(item.id)"
            :id="submenuId(item.id)"
            class="menu-submenu"
            role="group"
            :aria-label="item.label"
            :data-menu-submenu="item.id"
          >
            <button
              v-for="(child, childIdx) in item.children"
              :key="child.id"
              type="button"
              role="menuitem"
              class="menu-item menu-subitem"
              :class="{
                danger: child.danger,
                disabled: child.disabled,
                warn: child.warn,
                checked: child.checked,
                'has-divider': child.divider && childIdx > 0,
              }"
              :tabindex="child.id === activeId ? 0 : -1"
              :aria-disabled="child.disabled ? 'true' : undefined"
              :aria-checked="typeof child.checked === 'boolean' ? (child.checked ? 'true' : 'false') : undefined"
              :aria-describedby="reasonText(child) ? reasonId(child.id) : undefined"
              :data-menu-item="child.id"
              :data-testid="child.testId || undefined"
              @click="choose(child)"
              @focus="activeId = child.id"
            >
              <Icon v-if="child.icon" :name="child.icon" :size="15" />
              <span class="menu-label">{{ child.label }}</span>
              <span v-if="hasTrail(child)" class="menu-trail">
                <span v-if="reasonText(child)" :id="reasonId(child.id)" class="menu-reason">{{ reasonText(child) }}</span>
                <span v-if="child.warn" class="menu-warn-dot" aria-hidden="true" />
                <span v-if="hasBadge(child)" class="menu-badge" :class="{ warn: child.warn }">{{ child.badge }}</span>
                <Icon v-if="child.checked" name="check" :size="14" class="menu-check" />
              </span>
            </button>
          </div>
        </template>
      </template>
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
