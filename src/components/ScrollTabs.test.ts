import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { h, nextTick, ref } from 'vue'
import ScrollTabs from './ScrollTabs.vue'

const TAB = 100
const VIEW = 300
const COUNT = 8

/** Eight 100px tabs in a 300px strip; happy-dom has no layout, so geometry is stubbed. */
function setup(props: { active: string | null; arrows?: boolean }, view = VIEW) {
  vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener() {}, removeEventListener() {} }))
  let left = 0
  const proto = HTMLElement.prototype
  const isStrip = (el: HTMLElement) => el.classList.contains('scroll-tabs-strip')
  vi.spyOn(proto, 'scrollWidth', 'get').mockImplementation(function (this: HTMLElement) { return isStrip(this) ? TAB * COUNT : 0 })
  vi.spyOn(proto, 'clientWidth', 'get').mockImplementation(function (this: HTMLElement) { return isStrip(this) ? view : 0 })
  vi.spyOn(proto, 'scrollLeft', 'get').mockImplementation(() => left)
  vi.spyOn(proto, 'scrollLeft', 'set').mockImplementation((value: number) => {
    left = Math.max(0, Math.min(TAB * COUNT - view, value))
  })
  vi.spyOn(proto, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
    if (isStrip(this)) return { left: 0, right: view } as DOMRect
    const x = Number(this.dataset.index ?? 0) * TAB - left
    return { left: x, right: x + TAB } as DOMRect
  })
  const clicked = vi.fn()
  const active = ref(props.active)
  const wrapper = mount(ScrollTabs, {
    attachTo: document.body,
    props: { ...props, tag: 'nav' },
    attrs: { class: 'my-bar', 'aria-label': 'Tabs' },
    slots: {
      default: () => Array.from({ length: COUNT }, (_, index) =>
        h('button', { 'data-index': index, 'aria-current': active.value === `t${index}` ? 'page' : undefined, onClick: () => clicked(index) }, `Tab ${index}`)),
    },
  })
  const strip = wrapper.get('.scroll-tabs-strip')
  const scrollTo = async (value: number) => {
    ;(strip.element as HTMLElement).scrollLeft = value
    await strip.trigger('scroll')
  }
  const select = async (id: string) => {
    active.value = id
    await wrapper.setProps({ active: id })
    await nextTick()
  }
  return { wrapper, strip, select, clicked, scrollTo, position: () => left }
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

describe('ScrollTabs', () => {
  it('puts attributes on the scrolling element and shows an arrow only where more tabs hide', async () => {
    const { wrapper, strip, scrollTo, position } = setup({ active: 't0', arrows: true })
    await nextTick()
    expect(strip.element.tagName).toBe('NAV')
    expect(strip.classes()).toContain('my-bar')
    expect(strip.attributes('aria-label')).toBe('Tabs')
    const left = () => wrapper.find('[data-testid="scroll-tabs-left"]')
    const right = () => wrapper.find('[data-testid="scroll-tabs-right"]')
    expect([left().exists(), right().exists()]).toEqual([false, true])

    await right().trigger('click')
    expect(position()).toBe(210)
    await scrollTo(210)
    expect([left().exists(), right().exists()]).toEqual([true, true])
    await scrollTo(500)
    expect([left().exists(), right().exists()]).toEqual([true, false])
    expect(wrapper.classes()).toContain('overflow-left')
    expect(wrapper.classes()).not.toContain('overflow-right')
  })

  it('has no arrows on touch layouts and no cues when everything fits', async () => {
    const touch = setup({ active: 't0' })
    await nextTick()
    expect(touch.wrapper.classes()).toContain('overflow-right')
    expect(touch.wrapper.find('.scroll-tabs-arrow').exists()).toBe(false)
    touch.wrapper.unmount()
    vi.restoreAllMocks()

    const fits = setup({ active: 't0', arrows: true }, TAB * COUNT)
    await nextTick()
    expect(fits.wrapper.classes()).not.toContain('overflow-right')
    expect(fits.wrapper.find('.scroll-tabs-arrow').exists()).toBe(false)
  })

  it('scrolls the selected tab fully into view, clear of the arrows, on mount and on change', async () => {
    const { select, position } = setup({ active: 't5', arrows: true })
    await nextTick()
    // Tab 5 spans 500–600 and must end 40px before the strip's right edge.
    expect(position()).toBe(340)
    await select('t7')
    expect(position()).toBe(500)
    await select('t1')
    expect(position()).toBe(60)
  })

  it('moves once per wheel event and swallows the click that ends a drag', async () => {
    const { strip, clicked, position } = setup({ active: 't0', arrows: true })
    strip.element.dispatchEvent(new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: 50 }))
    expect(position()).toBe(50)

    const tab = strip.findAll('button')[2]!.element
    const pointer = (type: string, clientX: number) =>
      tab.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, clientX, pointerId: 1, pointerType: 'mouse', button: 0 }))
    pointer('pointerdown', 200)
    pointer('pointermove', 100)
    pointer('pointerup', 100)
    tab.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
    expect(position()).toBe(150)
    expect(clicked).not.toHaveBeenCalled()
  })
})
