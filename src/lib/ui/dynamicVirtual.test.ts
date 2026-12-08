import { nextTick, ref } from 'vue'
import { describe, expect, it } from 'vitest'
import { useDynamicVirtualList } from './dynamicVirtual'

function makeContainer(clientHeight = 320, scrollTop = 0, scrollHeight = 0) {
  const el = document.createElement('div')
  Object.defineProperty(el, 'clientHeight', { value: clientHeight, configurable: true })
  Object.defineProperty(el, 'scrollHeight', {
    get: () => scrollHeight,
    set: (v: number) => {
      scrollHeight = v
    },
    configurable: true,
  })
  el.scrollTop = scrollTop
  return el
}

describe('useDynamicVirtualList', () => {
  it('uses estimated heights before measurement and windows 1000 rows tightly', () => {
    const count = ref(1000)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 4 })
    const el = makeContainer(320, 0)
    list.measure(el)

    expect(list.totalHeight.value).toBe(32000)
    expect(list.window.value.start).toBe(0)
    // 320 / 32 = 10 visible + 4 overscan below = 14
    expect(list.window.value.end).toBe(14)
    expect(list.offset.value).toBe(0)
    expect(list.tail.value).toBe((1000 - 14) * 32)
  })

  it('recomputes offsets and totalHeight when measured row heights arrive', () => {
    const count = ref(20)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 2 })
    const el = makeContainer(160, 0)
    list.measure(el)

    // Row 0 wraps to 96px (+64px), row 1 wraps to 64px (+32px)
    expect(list.setItemHeight(0, 96)).toBe(64)
    expect(list.setItemHeight(1, 64)).toBe(32)
    // Sub-pixel / identical update is a no-op
    expect(list.setItemHeight(0, 96.2)).toBe(0)
    // Invalid height is ignored
    expect(list.setItemHeight(2, 0)).toBe(0)
    expect(list.setItemHeight(2, Number.NaN)).toBe(0)

    expect(list.heightOf(0)).toBe(96)
    expect(list.heightOf(1)).toBe(64)
    expect(list.offsetOf(1)).toBe(96)
    expect(list.offsetOf(2)).toBe(160)
    expect(list.totalHeight.value).toBe(20 * 32 + 64 + 32)
  })

  it('preserves visual scroll anchor when not following (history reading)', () => {
    const count = ref(100)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 3 })
    const el = makeContainer(320, 640)
    list.measure(el)
    expect(list.scrollTop.value).toBe(640)

    // Row 5 is strictly above scrollTop (5 * 32 = 160 < 640): growing by +48 shifts scrollTop by +48
    const deltaAbove = list.setItemHeight(5, 80, el, { follow: false })
    expect(deltaAbove).toBe(48)
    expect(list.scrollTop.value).toBe(688)
    expect(el.scrollTop).toBe(688)

    // Row 25 is below scrollTop: growing does NOT push scrollTop away from reading position
    const deltaBelow = list.setItemHeight(25, 96, el, { follow: false })
    expect(deltaBelow).toBe(64)
    expect(list.scrollTop.value).toBe(688)
    expect(el.scrollTop).toBe(688)
  })

  it('stays pinned to bottom in follow mode when rows expand or append', () => {
    const count = ref(50)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 3 })
    const el = makeContainer(320, 0, 1600)
    list.measure(el)
    list.scrollToBottom(el)
    expect(list.scrollTop.value).toBe(1600 - 320)

    // Last row wraps taller while following -> scrollTop advances to new bottom
    list.setItemHeight(49, 96, el, { follow: true })
    expect(list.totalHeight.value).toBe(50 * 32 + 64)
    expect(list.scrollTop.value).toBe(list.totalHeight.value - 320)
    expect(el.scrollTop).toBe(list.totalHeight.value - 320)

    // Append 10 new logs and scrollToBottom
    count.value = 60
    list.scrollToBottom(el)
    expect(list.scrollTop.value).toBe(list.totalHeight.value - 320)
  })

  it('invalidates cached heights on wrap/width change while optionally keeping scroll', () => {
    const count = ref(100)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 2 })
    const el = makeContainer(320, 500)
    list.measure(el)
    list.setItemHeight(10, 120)
    expect(list.heightOf(10)).toBe(120)

    // Toggling word wrap while reading history keeps scrollTop instead of jumping
    list.invalidate(el, { keepScroll: true })
    expect(list.heightOf(10)).toBe(32)
    expect(list.scrollTop.value).toBe(500)
    expect(el.scrollTop).toBe(500)

    // Full invalidation resets scrollTop to 0
    list.invalidate(el)
    expect(list.scrollTop.value).toBe(0)
    expect(el.scrollTop).toBe(0)
  })

  it('keeps measured heights attached to stable keys across ring-buffer shifts', () => {
    const items = ref(Array.from({ length: 10 }, (_, i) => ({ id: i + 1 })))
    const count = ref(items.value.length)
    const list = useDynamicVirtualList(count, {
      estimateHeight: 32,
      overscan: 2,
      keyOf: (index) => items.value[index]?.id ?? index,
    })

    // Measure item id=5 (at index 4) as 88px
    list.setItemHeight(4, 88)
    expect(list.heightOf(4)).toBe(88)

    // Drop first 2 items and append 2 new items (ring-buffer shift)
    items.value = [...items.value.slice(2), { id: 11 }, { id: 12 }]
    // Item id=5 is now at index 2 and still has height 88px
    expect(list.heightOf(2)).toBe(88)
    expect(list.heightOf(4)).toBe(32)
  })

  it('prunes evicted keys during setItemHeight when ring buffer stays at fixed count', () => {
    const baseKey = ref(0)
    const count = ref(10)
    const list = useDynamicVirtualList(count, {
      estimateHeight: 32,
      overscan: 2,
      keyOf: (index) => baseKey.value + index,
    })

    // Measure key=0 as 96px, then rotate keys past the 2048 pruning threshold with fixed count=10
    list.setItemHeight(0, 96)
    expect(list.heightOf(0)).toBe(96)
    for (let step = 1; step <= 2060; step++) {
      baseKey.value = step
      list.setItemHeight(0, 64)
    }
    // Current live key (2060) retains its measured height
    expect(list.heightOf(0)).toBe(64)
    // Evicted key (0) was pruned and falls back to estimateHeight (32)
    baseKey.value = 0
    expect(list.heightOf(0)).toBe(32)
  })

  it('clamps window safely when list shrinks or refills from empty', async () => {
    const count = ref(100)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 2 })
    const el = makeContainer(320, 2500)
    list.measure(el)
    expect(list.window.value.start).toBeGreaterThan(50)

    // Shrink list dramatically
    count.value = 5
    expect(list.window.value.start).toBe(0)
    expect(list.window.value.end).toBe(5)

    // Empty then refill resets scrollTop to 0
    count.value = 0
    await nextTick()
    expect(list.window.value).toEqual({ start: 0, end: 0 })
    count.value = 40
    await nextTick()
    expect(list.scrollTop.value).toBe(0)
    expect(list.window.value.start).toBe(0)
  })

  it('batches multiple row measurements in setItemHeights and preserves scroll anchor', () => {
    const count = ref(60)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 2 })
    const el = makeContainer(320, 640, 1920)
    list.measure(el)

    // Row 2 (64px) and row 10 (320px) are above scrollTop=640; row 30 (960px) is below.
    const totalDelta = list.setItemHeights(
      [
        { index: 2, height: 80 }, // +48 above
        { index: 10, height: 64 }, // +32 above
        { index: 30, height: 96 }, // +64 below
        { index: -1, height: 50 }, // ignored
        { index: 99, height: 50 }, // ignored
      ],
      el,
      { follow: false },
    )

    expect(totalDelta).toBe(48 + 32 + 64)
    expect(list.heightOf(2)).toBe(80)
    expect(list.heightOf(10)).toBe(64)
    expect(list.heightOf(30)).toBe(96)
    // Only rows strictly above scrollTop shift the reading position (+48 + +32 = +80)
    expect(list.scrollTop.value).toBe(720)
    expect(el.scrollTop).toBe(720)
    expect(list.totalHeight.value).toBe(60 * 32 + 144)
  })

  it('compensates scroll position on front-trim using exact measured heights when reading history', () => {
    const items = ref(Array.from({ length: 100 }, (_, i) => ({ id: `k-${i}` })))
    const count = ref(items.value.length)
    const list = useDynamicVirtualList(count, {
      estimateHeight: 32,
      overscan: 2,
      keyOf: (index) => items.value[index]?.id ?? index,
    })
    const el = makeContainer(320, 1200, 3200)
    list.measure(el)

    // Measure k-0 as a wrapped 96px line; k-1 stays unmeasured (32px estimate)
    list.setItemHeight(0, 96)
    expect(list.heightOf(0)).toBe(96)

    // Simulate ring-buffer trimming k-0 and k-1 from the front while reading history
    const removed = ['k-0', 'k-1']
    items.value = [...items.value.slice(2), { id: 'k-100' }, { id: 'k-101' }]
    const trimmedHeight = list.compensateFrontTrim(removed, el, { follow: false })

    expect(trimmedHeight).toBe(96 + 32)
    expect(list.scrollTop.value).toBe(1200 - 128)
    expect(el.scrollTop).toBe(1200 - 128)
    // Clamps cleanly to 0 if trimmed height exceeds current scrollTop
    el.scrollTop = 20
    list.measure(el)
    list.compensateFrontTrim(['k-2', 'k-3'], el, { follow: false })
    expect(list.scrollTop.value).toBe(0)
    expect(el.scrollTop).toBe(0)
  })

  it('distinguishes programmatic follow scroll echoes from genuine user upward scrolls', () => {
    const count = ref(100)
    const list = useDynamicVirtualList(count, { estimateHeight: 32, overscan: 2 })
    let scrollH = 3200
    const el = document.createElement('div')
    Object.defineProperty(el, 'clientHeight', { value: 320, configurable: true })
    Object.defineProperty(el, 'scrollHeight', { get: () => scrollH, configurable: true })
    el.scrollTop = 0

    list.measure(el)
    list.scrollToBottom(el)
    expect(el.scrollTop).toBe(2880)

    // A newly mounted wrapped row expands scrollHeight before the scroll event fires:
    // remaining > 24, yet scrollTop is still at the programmatic target -> programmatic: true!
    scrollH = 3360
    const echo = list.onScroll({ currentTarget: el } as unknown as Event)
    expect(echo.programmatic).toBe(true)
    expect(echo.nearBottom).toBe(false)

    // Re-pin to bottom, then simulate user scrolling up
    list.scrollToBottom(el)
    expect(el.scrollTop).toBe(3040)
    el.scrollTop = 1200
    const userUp = list.onScroll({ currentTarget: el } as unknown as Event)
    expect(userUp.programmatic).toBe(false)
    expect(userUp.nearBottom).toBe(false)

    // Explicit user interaction clears programmatic guard immediately
    list.scrollToBottom(el)
    list.clearProgrammaticScroll()
    scrollH = 3500
    const afterInput = list.onScroll({ currentTarget: el } as unknown as Event)
    expect(afterInput.programmatic).toBe(false)
  })
})
