import { nextTick, onBeforeUnmount, onMounted, ref, type Ref } from 'vue'
import { layerDepth, registerLayer } from '../../lib/ui/focus'

/**
 * Sub-pages inside one dialog. Each is a dismissible layer, so Escape and the
 * system back gesture leave them one at a time, and leaving puts the scroll
 * position and the focus back where the page was opened.
 */
interface OpenPage<T> {
  page: T
  release: () => void
  /** Layers open right after this one, to tell when something sits on top of it. */
  depth: number
  scroll: number
  /** `data-page-link` of the control that opened it. */
  link: string | null
}

export function useDialogPages<T>(
  root: Ref<HTMLElement | null>,
  /** Return true when the top page used "back" itself. */
  intercept: () => boolean = () => false,
) {
  const stack = ref([]) as Ref<OpenPage<T>[]>
  const scroller = () => root.value?.closest<HTMLElement>('.modal-body') ?? null

  async function open(page: T, link: string | null = null) {
    const release = registerLayer(back)
    stack.value = [...stack.value, { page, release, depth: layerDepth(), scroll: scroller()?.scrollTop ?? 0, link }]
    await nextTick()
    const body = scroller()
    if (body) body.scrollTop = 0
    root.value?.querySelector<HTMLElement>('[data-page-back]')?.focus({ preventScroll: true })
  }

  function back() {
    if (!intercept()) void leave()
  }

  async function leave() {
    const top = stack.value.at(-1)
    if (!top) return
    stack.value = stack.value.slice(0, -1)
    top.release()
    await nextTick()
    const body = scroller()
    if (body) body.scrollTop = top.scroll
    const links = [...(root.value?.querySelectorAll<HTMLElement>('[data-page-link]') ?? [])]
    const target = links.find((item) => item.dataset.pageLink === top.link)
      ?? root.value?.querySelector<HTMLElement>('[data-page-back], [data-page-home]')
    target?.focus({ preventScroll: true })
  }

  function leaveAll() {
    for (const { release } of stack.value) release()
    stack.value = []
  }

  /** Ahead of the dialog's own Escape, which would close everything at once. */
  function onEscape(event: KeyboardEvent) {
    const top = stack.value.at(-1)
    if (event.key !== 'Escape' || event.isComposing || !top || layerDepth() > top.depth) return
    event.preventDefault()
    event.stopPropagation()
    back()
  }

  onMounted(() => document.addEventListener('keydown', onEscape, true))
  onBeforeUnmount(() => {
    document.removeEventListener('keydown', onEscape, true)
    leaveAll()
  })

  return { stack, open, back, leave, leaveAll }
}
