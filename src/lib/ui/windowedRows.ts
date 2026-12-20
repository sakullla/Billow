import { computed, nextTick, ref, watch, type Ref } from 'vue'
import { listContentTop, useVirtualList } from './virtual'

/** A fixed-height list or responsive card grid, optionally inside a scrolling page. */
export function useWindowedRows<T>(
  items: Readonly<Ref<readonly T[]>>,
  root: Readonly<Ref<HTMLElement | null>>,
  options: { height: number; gap?: number; grid?: boolean; parent?: string },
) {
  const stride = () => options.height + (options.gap ?? 0)
  const enabled = computed(() => items.value.length > 80)
  const columns = ref(1)
  const count = computed(() => Math.ceil(items.value.length / columns.value))
  const list = useVirtualList(count, stride, 4)
  const start = computed(() => enabled.value ? list.window.value.start * columns.value : 0)
  const end = computed(() => enabled.value ? list.window.value.end * columns.value : items.value.length)
  const rows = computed(() => items.value.slice(start.value, end.value)
    .map((item, offset) => ({ item, index: start.value + offset })))
  const before = computed(() => enabled.value ? Math.max(0, list.offset.value - (options.gap ?? 0)) : 0)
  const after = computed(() => enabled.value ? Math.max(0, list.tail.value - (options.gap ?? 0)) : 0)
  let scroller: HTMLElement | null = null
  let contentTop = 0

  watch([root, enabled], ([el, active], _, cleanup) => {
    list.reset()
    if (!el || !active) return
    const viewport = options.parent ? el.closest<HTMLElement>(options.parent) : el
    if (!viewport) return
    scroller = viewport
    const scroll = () => list.measure(viewport, contentTop)
    const measure = () => {
      if (options.grid) {
        const tracks = getComputedStyle(el).gridTemplateColumns
        columns.value = Math.max(1, tracks.split(' ').filter(Boolean).length)
      }
      contentTop = el === viewport ? 0 : listContentTop(el, viewport)
      scroll()
    }
    measure()
    viewport.addEventListener('scroll', scroll, { passive: true })
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure)
    observer?.observe(viewport)
    if (el !== viewport) {
      observer?.observe(el)
      if (el.parentElement) observer?.observe(el.parentElement)
    }
    cleanup(() => {
      observer?.disconnect()
      viewport.removeEventListener('scroll', scroll)
      scroller = null
    })
  }, { flush: 'post' })

  function reveal(index: number) {
    if (!scroller || (index >= start.value && index < end.value)) return
    const y = contentTop + Math.floor(index / columns.value) * stride()
    scroller.scrollTop = Math.max(0, y - (scroller.clientHeight - options.height) / 2)
    list.measure(scroller, contentTop)
  }

  // A keyboard user must be able to tab past the last mounted row.
  async function onTab(event: KeyboardEvent) {
    const el = root.value
    if (!enabled.value || !el || event.key !== 'Tab') return
    const controls = el.querySelectorAll<HTMLElement>('button:not(:disabled):not([tabindex="-1"])')
    const back = event.shiftKey
    if (event.target !== controls[back ? 0 : controls.length - 1]) return
    const index = back ? start.value - 1 : end.value
    if (index < 0 || index >= items.value.length) return
    event.preventDefault()
    reveal(index)
    await nextTick()
    const targets = el.querySelectorAll<HTMLElement>(`[data-window-index="${index}"] button:not(:disabled):not([tabindex="-1"])`)
    targets[back ? targets.length - 1 : 0]?.focus()
  }

  return { rows, enabled, before, after, reveal, onTab }
}
