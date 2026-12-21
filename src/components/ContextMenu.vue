<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { tr } from '../lib/i18n'
import { registerLayer } from '../lib/ui/focus'
import Icon from './Icon.vue'
import {
  currentMenuModality,
  ensureMenuModalityTracking,
  setMenuModality,
  type MenuItem,
  type MenuNavMode,
} from './Menu.vue'

const props = withDefaults(
  defineProps<{
    open?: boolean
    x: number
    y: number
    items: readonly MenuItem[]
    label?: string
  }>(),
  { open: true },
)
const emit = defineEmits<{ select: [item: MenuItem]; close: [] }>()

const root = ref<HTMLElement | null>(null)
const activeId = ref<string | null>(null)
const navMode = ref<MenuNavMode>('pointer')
const expandedIds = ref<Set<string>>(new Set())
const pos = ref({ left: props.x, top: props.y })
const maxHeight = ref<string | null>(null)
const idPrefix = useId()
const resolvedLabel = computed(() => props.label ?? tr('快捷操作'))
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

function cleanupListeners() {
  document.removeEventListener('mousedown', onPointerOutside)
  window.removeEventListener('scroll', onDismissScroll, true)
  window.removeEventListener('resize', onViewportResize)
  releaseLayer?.()
  releaseLayer = null
}

function onViewportResize() {
  close(false)
}

function activateMenu() {
  if (!mounted || !props.open) return
  ensureMenuModalityTracking()
  expandedIds.value = new Set()
  activeId.value = firstItemId(props.items)
  navMode.value = currentMenuModality()
  lastPointerPos = null
  pos.value = { left: props.x, top: props.y }
  maxHeight.value = null
  const focused = document.activeElement
  trigger = focused instanceof HTMLElement && focused !== document.body ? focused : null
  document.addEventListener('mousedown', onPointerOutside)
  window.addEventListener('scroll', onDismissScroll, true)
  window.addEventListener('resize', onViewportResize)
  releaseLayer?.()
  releaseLayer = registerLayer(() => close(true))
  void nextTick(() => {
    if (!mounted || !props.open) return
    clampToViewport()
    focusButtonAt(0)
  })
}

const menuStyle = computed(() => {
  const style: Record<string, string> = {
    left: `${pos.value.left}px`,
    top: `${pos.value.top}px`,
  }
  if (maxHeight.value) style['--menu-max-h'] = maxHeight.value
  return style
})

function buttons(): HTMLButtonElement[] {
  return Array.from(root.value?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [])
}

function clampToViewport() {
  const el = root.value
  if (!el || typeof window === 'undefined') {
    pos.value = { left: props.x, top: props.y }
    maxHeight.value = null
    return
  }
  const rect = el.getBoundingClientRect()
  const vw = window.innerWidth || 1024
  const vh = window.innerHeight || 768
  const pad = 10
  const capH = Math.max(160, Math.min(520, vh - pad * 2))
  let left = props.x
  let top = props.y
  if (rect.width > 0 && left + rect.width > vw - pad) {
    left = Math.max(pad, vw - rect.width - pad)
  }
  const effectiveH = rect.height > 0 ? Math.min(rect.height, capH) : 0
  let availableH = capH
  if (effectiveH > 0 && top + effectiveH > vh - pad) {
    const roomAbove = Math.max(0, props.y - pad)
    const roomBelow = Math.max(0, vh - pad - props.y)
    if (roomAbove >= effectiveH) {
      top = props.y - effectiveH
      availableH = Math.min(capH, roomAbove)
    } else if (roomAbove > roomBelow) {
      top = pad
      availableH = Math.max(160, Math.min(capH, roomAbove))
    } else {
      top = Math.max(pad, vh - pad - effectiveH)
      availableH = Math.max(160, Math.min(capH, vh - pad - top))
    }
  }
  maxHeight.value = `${Math.floor(availableH)}px`
  pos.value = { left: Math.max(pad, left), top: Math.max(pad, top) }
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

function choose(item: MenuItem) {
  if (item.disabled) return
  if (item.children?.length) {
    const opened = toggleSubmenu(item.id)
    void nextTick(() => {
      clampToViewport()
      if (opened) {
        root.value?.querySelector<HTMLElement>(`[data-menu-submenu="${item.id}"]`)?.scrollIntoView?.({ block: 'nearest' })
      }
    })
    return
  }
  cleanupListeners()
  emit('select', item)
  close(true)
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
      void nextTick(() => {
        clampToViewport()
        focusItemById(firstChildId)
      })
    }
  } else if (event.key === 'ArrowLeft') {
    const found = findItemById(activeId.value)
    if (found?.parent && isExpanded(found.parent.id)) {
      event.preventDefault()
      enterKeyboardMode()
      const parentId = found.parent.id
      toggleSubmenu(parentId, false)
      void nextTick(() => {
        clampToViewport()
        focusItemById(parentId)
      })
    } else if (found?.item.children?.length && isExpanded(found.item.id)) {
      event.preventDefault()
      enterKeyboardMode()
      toggleSubmenu(found.item.id, false)
      void nextTick(() => clampToViewport())
    }
  } else if (event.key === 'Enter' || event.key === ' ') {
    enterKeyboardMode()
  } else if (event.key === 'Escape' || event.key === 'Tab') {
    event.preventDefault()
    event.stopPropagation()
    close(true)
  }
}

function onPointerOutside(event: Event) {
  const target = event.target
  if (target instanceof Node && root.value?.contains(target)) return
  close(false)
}

function onDismissScroll(event: Event) {
  if (event.target instanceof Node && root.value?.contains(event.target)) return
  close(false)
}

watch(
  () => [props.x, props.y, props.items.length] as const,
  () => {
    if (!props.open) return
    expandedIds.value = new Set()
    activeId.value = firstItemId(props.items)
    navMode.value = currentMenuModality()
    pos.value = { left: props.x, top: props.y }
    void nextTick(() => {
      if (!mounted || !props.open) return
      clampToViewport()
      focusButtonAt(0)
    })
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
  <Teleport to="body">
    <Transition name="menu-pop" appear>
      <div
        v-if="open"
        ref="root"
        class="menu context-menu"
        :style="menuStyle"
        :data-nav-mode="navMode"
        role="menu"
        :aria-label="resolvedLabel"
        data-focus-portal
        data-testid="context-menu"
        @contextmenu.prevent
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
  </Teleport>
</template>
