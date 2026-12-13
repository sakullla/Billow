/**
 * Mouse affordances for horizontally scrolling strips whose scrollbar is hidden
 * (desktop tab bars): press-and-drag with the primary button scrolls the strip,
 * and a vertical wheel scrolls it horizontally. Touch and pen keep native panning.
 * A drag past the threshold swallows the click that would otherwise fire on the
 * item under the pointer, so dragging never switches tabs by accident.
 */
const DRAG_THRESHOLD = 5

export function attachDragScroll(el: HTMLElement): () => void {
  let pointerId: number | null = null
  let startX = 0
  let startScroll = 0
  let dragging = false
  let suppressClick = false

  function canScroll() {
    return el.scrollWidth > el.clientWidth + 1
  }

  function onPointerDown(event: PointerEvent) {
    if (event.pointerType !== 'mouse' || event.button !== 0 || !canScroll()) return
    pointerId = event.pointerId
    startX = event.clientX
    startScroll = el.scrollLeft
    dragging = false
    suppressClick = false
  }

  function onPointerMove(event: PointerEvent) {
    if (pointerId === null || event.pointerId !== pointerId) return
    const dx = event.clientX - startX
    if (!dragging) {
      if (Math.abs(dx) < DRAG_THRESHOLD) return
      dragging = true
      el.classList.add('is-drag-scrolling')
      try {
        el.setPointerCapture?.(pointerId)
      } catch {
        // Capture is best-effort; scrolling still follows while over the strip.
      }
    }
    event.preventDefault()
    el.scrollLeft = startScroll - dx
  }

  function end(event: PointerEvent) {
    if (pointerId === null || event.pointerId !== pointerId) return
    if (dragging) {
      suppressClick = true
      el.classList.remove('is-drag-scrolling')
      try {
        el.releasePointerCapture?.(pointerId)
      } catch {
        // Already released.
      }
    }
    pointerId = null
    dragging = false
  }

  function onClick(event: MouseEvent) {
    if (!suppressClick) return
    suppressClick = false
    event.preventDefault()
    event.stopPropagation()
  }

  function onWheel(event: WheelEvent) {
    if (!canScroll() || event.ctrlKey) return
    // Trackpads already send horizontal deltas; only translate a mostly vertical wheel.
    if (Math.abs(event.deltaY) <= Math.abs(event.deltaX)) return
    const before = el.scrollLeft
    el.scrollLeft = before + event.deltaY
    if (el.scrollLeft !== before) event.preventDefault()
  }

  function onDragStart(event: DragEvent) {
    // Native image/link drags would hijack the gesture.
    if (pointerId !== null) event.preventDefault()
  }

  el.addEventListener('pointerdown', onPointerDown)
  el.addEventListener('pointermove', onPointerMove)
  el.addEventListener('pointerup', end)
  el.addEventListener('pointercancel', end)
  el.addEventListener('click', onClick, true)
  el.addEventListener('wheel', onWheel, { passive: false })
  el.addEventListener('dragstart', onDragStart)

  return () => {
    el.removeEventListener('pointerdown', onPointerDown)
    el.removeEventListener('pointermove', onPointerMove)
    el.removeEventListener('pointerup', end)
    el.removeEventListener('pointercancel', end)
    el.removeEventListener('click', onClick, true)
    el.removeEventListener('wheel', onWheel)
    el.removeEventListener('dragstart', onDragStart)
    el.classList.remove('is-drag-scrolling')
  }
}

const detachers = new WeakMap<HTMLElement, () => void>()

/** `v-drag-scroll` — attach the mouse drag/wheel affordances to a horizontal strip. */
export const vDragScroll = {
  mounted(el: HTMLElement) {
    detachers.set(el, attachDragScroll(el))
  },
  beforeUnmount(el: HTMLElement) {
    detachers.get(el)?.()
    detachers.delete(el)
  },
}
