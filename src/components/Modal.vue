<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed, defineComponent, ref, useId, watch, type PropType } from 'vue'
import { useFocusTrap } from '../lib/ui/focus'
import { haptic } from '../lib/ui/haptics'
import Icon from './Icon.vue'

const ModalTrap = defineComponent({
  name: 'ModalTrap',
  props: {
    getPanel: { type: Function as PropType<() => HTMLElement | null>, required: true },
    onClose: { type: Function as PropType<() => void>, required: true },
    initialFocus: { type: Function as PropType<() => HTMLElement | null | undefined>, required: true },
  },
  setup(trapProps) {
    useFocusTrap(trapProps.getPanel, {
      onClose: trapProps.onClose,
      initialFocus: trapProps.initialFocus,
    })
    return () => null
  },
})

const props = withDefaults(
  defineProps<{
    title: string
    open?: boolean
    wide?: boolean
    /** Sheet height preset on compact viewports (`auto`: >=36dvh, `medium`: >=56dvh, `tall`: 88dvh / 760px desktop). */
    detent?: 'auto' | 'medium' | 'tall'
    subtitle?: string
    /** Return false (or resolve false) to keep the dialog open, e.g. unsaved editor changes. */
    beforeClose?: () => boolean | Promise<boolean>
    /** Override the default first focus target. */
    initialFocus?: () => HTMLElement | null | undefined
    closeOnBackdrop?: boolean
  }>(),
  { open: true, detent: 'auto', closeOnBackdrop: true },
)
const emit = defineEmits<{ close: [] }>()

const panel = ref<HTMLElement | null>(null)
const bodyEl = ref<HTMLElement | null>(null)
const titleId = useId()
const subtitleId = useId()
const closing = ref(false)
const dragY = ref(0)
const dragging = ref(false)
let dragStartX = 0
let dragStartY = 0
let dragStartAt = 0
let dragTracking = false
let dragLocked = false

watch(() => props.open, (open) => {
  if (open) {
    dragY.value = 0
    dragging.value = false
    dragTracking = false
    dragLocked = false
  } else {
    dragging.value = false
    dragTracking = false
    dragLocked = false
  }
})

function onAfterLeave() {
  dragY.value = 0
  dragging.value = false
}

function readOverlayBaseAlpha(): number {
  if (typeof document !== 'undefined' && typeof getComputedStyle === 'function') {
    const raw = getComputedStyle(document.documentElement).getPropertyValue('--overlay-alpha').trim()
    const parsed = Number.parseFloat(raw)
    if (Number.isFinite(parsed) && parsed > 0 && parsed <= 1) return parsed
    const theme = document.documentElement.getAttribute('data-theme')
    if (theme === 'dark') return 0.58
  }
  return 0.34
}

const sheetStyle = computed(() => {
  if (dragY.value <= 0) return undefined
  return dragging.value
    ? { transform: `translateY(${dragY.value}px)`, transition: 'none' }
    : { transform: `translateY(${dragY.value}px)` }
})
const overlayStyle = computed(() => {
  if (dragY.value <= 0) return undefined
  const baseAlpha = readOverlayBaseAlpha()
  const alpha = Math.max(0.06, baseAlpha * (1 - dragY.value / 340))
  return {
    background: `rgba(var(--overlay-rgb, 12, 16, 24), ${alpha.toFixed(3)})`,
    ...(dragging.value ? { transition: 'none' } : {}),
  }
})

function isSheetViewport(): boolean {
  if (typeof document !== 'undefined' && document.documentElement.classList.contains('compact')) return true
  return typeof window !== 'undefined' && window.innerWidth < 760
}

function onSheetTouchStart(event: TouchEvent) {
  if (!isSheetViewport() || props.closeOnBackdrop === false || event.touches.length !== 1) return
  const target = event.target as HTMLElement | null
  if (target?.closest('input, textarea, select, [contenteditable="true"], [role="slider"]')) return
  const inHeader = Boolean(target?.closest('.modal-head, .modal-grabber'))
  const atTop = !bodyEl.value || bodyEl.value.scrollTop <= 0
  if (!inHeader && !atTop) return
  const touch = event.touches[0]!
  dragStartX = touch.clientX
  dragStartY = touch.clientY
  dragStartAt = Date.now()
  dragTracking = true
  dragLocked = false
}

function onSheetTouchMove(event: TouchEvent) {
  if (!dragTracking || event.touches.length !== 1) return
  const touch = event.touches[0]!
  const dx = touch.clientX - dragStartX
  const dy = touch.clientY - dragStartY
  if (!dragLocked) {
    if (dy <= 0) {
      if (dy < -8 || Math.abs(dx) > 12) dragTracking = false
      return
    }
    if (dy > 8 && dy > Math.abs(dx) * 1.2) {
      dragLocked = true
      dragging.value = true
    } else if (Math.abs(dx) > 12) {
      dragTracking = false
      return
    } else {
      return
    }
  }
  if (event.cancelable) event.preventDefault()
  dragY.value = Math.max(0, Math.round(dy))
}

async function onSheetTouchEnd() {
  if (!dragTracking) return
  const distance = dragY.value
  const elapsed = Math.max(1, Date.now() - dragStartAt)
  const velocity = distance / elapsed
  dragTracking = false
  dragLocked = false
  dragging.value = false
  if (distance > 96 || (distance > 32 && velocity > 0.45)) {
    haptic('light')
    const closed = await requestClose()
    if (!closed) dragY.value = 0
    return
  }
  dragY.value = 0
}

function onSheetTouchCancel() {
  dragTracking = false
  dragLocked = false
  dragging.value = false
  dragY.value = 0
}

async function requestClose(): Promise<boolean> {
  if (closing.value || !props.open) return false
  closing.value = true
  try {
    if (props.beforeClose && !(await props.beforeClose())) return false
    emit('close')
    return true
  } catch (error) {
    console.error(error)
    return false
  } finally {
    closing.value = false
  }
}

function onBackdrop() {
  if (props.closeOnBackdrop !== false) void requestClose()
}

/**
 * Touch screens: opening a sheet must not pop the keyboard or paint a focus ring
 * on the close button, so focus parks on the panel itself. Keyboards and mice
 * keep the first-control focus.
 */
function coarsePointer(): boolean {
  return typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true
}

function getPanel(): HTMLElement | null {
  return panel.value
}

function onTrapClose() {
  void requestClose()
}

function resolveInitialFocus(): HTMLElement | null | undefined {
  return props.initialFocus?.() ?? (coarsePointer() ? panel.value : undefined)
}
</script>

<template>
  <Teleport to="body">
    <Transition name="overlay-fade" appear @after-leave="onAfterLeave">
      <div v-if="open" class="overlay" :style="overlayStyle" @mousedown.self="onBackdrop">
        <section
          ref="panel"
          class="modal"
          :class="[`detent-${detent}`, { wide, dragging, 'has-footer': Boolean($slots.footer) }]"
          :data-detent="detent"
          :style="sheetStyle"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
          :aria-describedby="subtitle ? subtitleId : undefined"
          @touchstart.passive="onSheetTouchStart"
          @touchmove="onSheetTouchMove"
          @touchend="onSheetTouchEnd"
          @touchcancel="onSheetTouchCancel"
        >
          <div class="modal-grabber" aria-hidden="true">
            <span class="modal-grabber-bar" />
          </div>
          <header class="modal-head">
            <div class="min0">
              <h2 :id="titleId">{{ title }}</h2>
              <p v-if="subtitle" :id="subtitleId" class="muted small">{{ subtitle }}</p>
            </div>
            <button type="button" class="icon-btn" :aria-label="tr('关闭')" @click="requestClose">
              <Icon name="x" :size="16" />
            </button>
          </header>
          <div ref="bodyEl" class="modal-body">
            <slot />
          </div>
          <footer v-if="$slots.footer" class="modal-foot">
            <slot name="footer" />
          </footer>
        </section>
      </div>
    </Transition>
  </Teleport>
  <ModalTrap
    v-if="open"
    :get-panel="getPanel"
    :on-close="onTrapClose"
    :initial-focus="resolveInitialFocus"
  />
</template>
