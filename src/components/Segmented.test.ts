import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { nextTick } from 'vue'
import Segmented from './Segmented.vue'

const options = [
  { id: 'profile', label: '配置' },
  { id: 'group', label: '代理组' },
  { id: 'node', label: '节点' },
  { id: 'app', label: '应用' },
  { id: 'host', label: '域名' },
] as const

type Id = (typeof options)[number]['id']

afterEach(() => {
  document.body.innerHTML = ''
})

/** happy-dom has no layout: give every segment a 90px slot in a 200px wide row. */
function fakeLayout(row: HTMLElement) {
  Object.defineProperty(row, 'clientWidth', { configurable: true, value: 200 })
  row.querySelectorAll<HTMLElement>('.segment').forEach((segment, index) => {
    Object.defineProperty(segment, 'offsetLeft', { configurable: true, value: index * 90 })
    Object.defineProperty(segment, 'offsetWidth', { configurable: true, value: 90 })
  })
}

describe('Segmented', () => {
  it('keeps radiogroup semantics and roving tab stop', () => {
    const wrapper = mount(Segmented<Id>, { props: { modelValue: 'group', options, label: '分组' } })
    const group = wrapper.get('[role="radiogroup"]')
    expect(group.attributes('aria-label')).toBe('分组')
    expect(wrapper.findAll('[role="radio"]').map((radio) => radio.attributes('tabindex'))).toEqual(['-1', '0', '-1', '-1', '-1'])
    expect(group.classes()).not.toContain('scrollable')
  })

  it('scrolls the selected segment of a scrollable row into view, both ways, without touching the page', async () => {
    const wrapper = mount(Segmented<Id>, {
      attachTo: document.body,
      props: { modelValue: 'profile', options, scrollable: true },
    })
    const row = wrapper.get('.segmented').element as HTMLElement
    expect(row.classList.contains('scrollable')).toBe(true)
    fakeLayout(row)
    row.scrollLeft = 0

    await wrapper.setProps({ modelValue: 'host' })
    await nextTick()
    // Segment 5 spans 360–450px: its right edge (plus a 12px margin) lands at the row's right edge.
    expect(row.scrollLeft).toBe(450 + 12 - 200)

    await wrapper.setProps({ modelValue: 'group' })
    await nextTick()
    expect(row.scrollLeft).toBe(90 - 12)
  })
})
