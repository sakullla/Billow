import { nextTick, watch, type Ref } from 'vue'

/**
 * Starting and ending a run swaps or disables buttons, which would drop the keyboard focus
 * out of the dialog. It moves to the button that stops the run and back to where it was.
 * A focus that is still on a usable control is left alone.
 */
export function useRunFocus(root: Ref<HTMLElement | null>, running: () => boolean) {
  let origin: HTMLElement | null = null
  const lost = (el: Element | null) => !el || el === document.body || !el.isConnected || el.matches(':disabled')

  watch(running, async (on) => {
    // Before the update: the element that is about to go.
    const before = document.activeElement as HTMLElement | null
    if (on) origin = before
    await nextTick()
    if (!lost(document.activeElement)) return
    const dialog = root.value?.closest<HTMLElement>('.modal')
    const back = !on && origin && dialog?.contains(origin) && !lost(origin) ? origin : null
    const target = back ?? dialog?.querySelector<HTMLElement>('[data-run-button]:not(:disabled)')
    target?.focus({ preventScroll: true })
  })
}
