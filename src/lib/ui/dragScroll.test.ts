import { afterEach, describe, expect, it, vi } from 'vitest'
import { attachDragScroll } from './dragScroll'

function strip(scrollWidth = 900, clientWidth = 400) {
  const el = document.createElement('nav')
  Object.defineProperty(el, 'scrollWidth', { configurable: true, get: () => scrollWidth })
  Object.defineProperty(el, 'clientWidth', { configurable: true, get: () => clientWidth })
  let left = 0
  Object.defineProperty(el, 'scrollLeft', {
    configurable: true,
    get: () => left,
    set: (value: number) => {
      left = Math.max(0, Math.min(scrollWidth - clientWidth, value))
    },
  })
  const button = document.createElement('button')
  el.appendChild(button)
  document.body.appendChild(el)
  return { el, button }
}

function pointer(type: string, clientX: number, pointerType = 'mouse', button = 0) {
  return new PointerEvent(type, { bubbles: true, cancelable: true, clientX, pointerId: 1, pointerType, button })
}

describe('attachDragScroll', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('scrolls the strip when dragged with the left mouse button and swallows the trailing click', () => {
    const { el, button } = strip()
    const detach = attachDragScroll(el)
    const onClick = vi.fn()
    button.addEventListener('click', onClick)

    button.dispatchEvent(pointer('pointerdown', 300))
    button.dispatchEvent(pointer('pointermove', 280))
    button.dispatchEvent(pointer('pointermove', 180))
    expect(el.scrollLeft).toBe(120)
    expect(el.classList.contains('is-drag-scrolling')).toBe(true)
    button.dispatchEvent(pointer('pointerup', 180))
    button.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))

    expect(onClick).not.toHaveBeenCalled()
    expect(el.classList.contains('is-drag-scrolling')).toBe(false)

    // A plain click afterwards still activates the tab.
    button.dispatchEvent(pointer('pointerdown', 100))
    button.dispatchEvent(pointer('pointerup', 101))
    button.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
    expect(onClick).toHaveBeenCalledTimes(1)
    detach()
  })

  it('ignores touch, non-primary buttons and strips that do not overflow', () => {
    const touch = strip()
    attachDragScroll(touch.el)
    touch.button.dispatchEvent(pointer('pointerdown', 300, 'touch'))
    touch.button.dispatchEvent(pointer('pointermove', 100, 'touch'))
    expect(touch.el.scrollLeft).toBe(0)

    touch.button.dispatchEvent(pointer('pointerdown', 300, 'mouse', 2))
    touch.button.dispatchEvent(pointer('pointermove', 100))
    expect(touch.el.scrollLeft).toBe(0)

    const fits = strip(400, 400)
    attachDragScroll(fits.el)
    fits.button.dispatchEvent(pointer('pointerdown', 300))
    fits.button.dispatchEvent(pointer('pointermove', 100))
    expect(fits.el.scrollLeft).toBe(0)
  })

  it('maps a vertical mouse wheel to horizontal scrolling', () => {
    const { el } = strip()
    attachDragScroll(el)
    const wheel = new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: 100 })
    el.dispatchEvent(wheel)
    expect(el.scrollLeft).toBe(100)
    expect(wheel.defaultPrevented).toBe(true)

    const horizontal = new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaX: 40, deltaY: 5 })
    el.dispatchEvent(horizontal)
    expect(el.scrollLeft).toBe(100)
    expect(horizontal.defaultPrevented).toBe(false)
  })

  it('stops reacting after detach', () => {
    const { el, button } = strip()
    attachDragScroll(el)()
    button.dispatchEvent(pointer('pointerdown', 300))
    button.dispatchEvent(pointer('pointermove', 100))
    expect(el.scrollLeft).toBe(0)
  })
})
