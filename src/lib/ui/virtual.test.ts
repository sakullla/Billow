import { effectScope, nextTick, ref } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useDynamicVirtualList } from './dynamicVirtual'
import { useVirtualList } from './virtual'

const scopes: Array<() => void> = []
let resized: (() => void) | null = null

afterEach(() => {
  scopes.splice(0).forEach((stop) => stop())
  resized = null
  vi.unstubAllGlobals()
})

function container(height: number) {
  const el = document.createElement('div')
  Object.defineProperty(el, 'clientHeight', { value: height, configurable: true, writable: true })
  return el as HTMLElement & { clientHeight: number }
}

describe.each(['fixed', 'dynamic'] as const)('%s virtual list following its scroller', (kind) => {
  function mountList(el: HTMLElement, pitch: () => number) {
    vi.stubGlobal('ResizeObserver', class {
      constructor(callback: () => void) { resized = callback }
      observe() {}
      unobserve() {}
      disconnect() {}
    })
    const scope = effectScope()
    scopes.push(() => scope.stop())
    return scope.run(() => {
      const count = ref(500)
      const scroller = ref<HTMLElement | null>(el)
      return kind === 'fixed'
        ? useVirtualList(count, pitch, 2, scroller)
        : useDynamicVirtualList(count, { estimateHeight: pitch, overscan: 2, scroller })
    })!
  }

  it('keeps the first visible row when the row height changes with the density', async () => {
    const pitch = ref(50)
    const el = container(500)
    const list = mountList(el, () => pitch.value)
    el.scrollTop = 100 * 50 + 10
    list.measure(el)

    for (const next of [40, 45, 50]) {
      pitch.value = next
      await nextTick()
      expect(Math.floor(el.scrollTop / next)).toBe(100)
      expect(list.window.value.start).toBe(98)
      expect(list.offset.value).toBe(98 * next)
      expect(list.offset.value + (list.window.value.end - 98) * next + list.tail.value).toBe(500 * next)
    }
  })

  it('stays at the top when nothing was scrolled', async () => {
    const pitch = ref(50)
    const el = container(500)
    const list = mountList(el, () => pitch.value)
    list.measure(el)
    pitch.value = 40
    await nextTick()
    expect(el.scrollTop).toBe(0)
    expect(list.window.value.start).toBe(0)
  })

  it('fills a container that grew without a scroll', async () => {
    const el = container(400)
    const list = mountList(el, () => 40)
    list.measure(el)
    expect(list.window.value.end).toBeLessThan(20)
    await nextTick()
    el.clientHeight = 1200
    resized!()
    expect(list.window.value.end).toBeGreaterThanOrEqual(30)
  })
})
