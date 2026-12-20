import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import Modal from './Modal.vue'
import SelectField from './SelectField.vue'

async function settle() {
  await flushPromises()
  await nextTick()
  await flushPromises()
}

function press(target: EventTarget, key: string, shiftKey = false) {
  target.dispatchEvent(new KeyboardEvent('keydown', { key, shiftKey, bubbles: true, cancelable: true }))
}

afterEach(() => {
  document.body.innerHTML = ''
  document.documentElement.classList.remove('compact')
  vi.restoreAllMocks()
})

function mountModal() {
  const main = document.createElement('div')
  main.className = 'main'
  document.body.appendChild(main)
  const trigger = document.createElement('button')
  trigger.textContent = '打开'
  document.body.appendChild(trigger)
  trigger.focus()
  const wrapper = mount(Modal, {
    attachTo: document.body,
    props: { title: '测试弹层', subtitle: '说明文字' },
    slots: {
      default: '<button id="first" autofocus>第一个</button><button id="last">最后一个</button>',
      footer: '<button id="foot">确定</button>',
    },
  })
  return { wrapper, trigger, main }
}

describe('Modal', () => {
  it('moves focus in, labels the dialog from the title and makes the background inert', async () => {
    const { wrapper, main } = mountModal()
    await settle()
    const dialog = document.body.querySelector<HTMLElement>('[role="dialog"]')
    expect(dialog).not.toBeNull()
    const labelledBy = dialog?.getAttribute('aria-labelledby')
    expect(labelledBy).toBeTruthy()
    expect(document.getElementById(labelledBy ?? '')?.textContent).toBe('测试弹层')
    expect(dialog?.getAttribute('aria-modal')).toBe('true')
    expect(document.activeElement?.id).toBe('first')
    expect(main.hasAttribute('inert')).toBe(true)
    expect(main.style.overflow).toBe('hidden')
    const outside = document.createElement('button')
    outside.id = 'outside'
    main.appendChild(outside)
    outside.focus()
    expect(document.activeElement?.id).toBe('first')
    wrapper.unmount()
    expect(main.hasAttribute('inert')).toBe(false)
    expect(main.style.overflow).toBe('')
  })

  it('loops Tab inside the dialog and restores focus to the trigger on close', async () => {
    const { wrapper, trigger } = mountModal()
    await settle()
    const foot = document.getElementById('foot')
    foot?.focus()
    press(foot ?? document, 'Tab')
    expect(document.activeElement?.getAttribute('aria-label')).toBe('关闭')

    const close = document.querySelector<HTMLElement>('.modal-head .icon-btn')
    close?.focus()
    press(close ?? document, 'Tab', true)
    expect(document.activeElement?.id).toBe('foot')

    press(document.activeElement ?? document, 'Escape')
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
    expect(document.activeElement).toBe(trigger)
  })

  it('only closes the topmost dialog on Escape', async () => {
    const first = mount(Modal, { attachTo: document.body, props: { title: '第一层' } })
    const second = mount(Modal, { attachTo: document.body, props: { title: '第二层' } })
    await settle()
    press(document.activeElement ?? document, 'Escape')
    expect(second.emitted('close')).toHaveLength(1)
    expect(first.emitted('close')).toBeUndefined()
    second.unmount()
    first.unmount()
  })

  it('keeps the dialog open when beforeClose declines', async () => {
    const wrapper = mount(Modal, {
      attachTo: document.body,
      props: { title: '编辑', beforeClose: () => false },
    })
    await settle()
    press(document.activeElement ?? document, 'Escape')
    await settle()
    expect(wrapper.emitted('close')).toBeUndefined()
    wrapper.unmount()
  })

  it('closes a compact bottom sheet on downward drag without snapping back to translateY(0) first', async () => {
    document.documentElement.classList.add('compact')
    const wrapper = mount(Modal, {
      attachTo: document.body,
      props: { title: '底抽屉', open: true },
    })
    await settle()
    const modal = document.body.querySelector<HTMLElement>('.modal')!
    const head = modal.querySelector<HTMLElement>('.modal-head')!
    const touch = (clientY: number) => [{ clientX: 100, clientY } as Touch]

    head.dispatchEvent(new TouchEvent('touchstart', { touches: touch(100), bubbles: true }))
    head.dispatchEvent(new TouchEvent('touchmove', { touches: touch(240), bubbles: true, cancelable: true }))
    await nextTick()
    expect(modal.style.transform).toBe('translateY(140px)')
    const overlay = document.body.querySelector<HTMLElement>('.overlay')!
    expect(overlay.style.background).toContain('var(--overlay-rgb')

    head.dispatchEvent(new TouchEvent('touchend', { bubbles: true }))
    await settle()
    expect(wrapper.emitted('close')).toHaveLength(1)
    // Stays displaced during close instead of flashing back to 0 before leave transition.
    expect(modal.style.transform).toBe('translateY(140px)')
    wrapper.unmount()
  })

  it('resets sheet drag displacement when beforeClose declines', async () => {
    document.documentElement.classList.add('compact')
    const wrapper = mount(Modal, {
      attachTo: document.body,
      props: { title: '未保存', open: true, beforeClose: () => false },
    })
    await settle()
    const modal = document.body.querySelector<HTMLElement>('.modal')!
    const head = modal.querySelector<HTMLElement>('.modal-head')!
    const touch = (clientY: number) => [{ clientX: 100, clientY } as Touch]

    head.dispatchEvent(new TouchEvent('touchstart', { touches: touch(100), bubbles: true }))
    head.dispatchEvent(new TouchEvent('touchmove', { touches: touch(230), bubbles: true, cancelable: true }))
    await nextTick()
    expect(modal.style.transform).toBe('translateY(130px)')

    head.dispatchEvent(new TouchEvent('touchend', { bubbles: true }))
    await settle()
    expect(wrapper.emitted('close')).toBeUndefined()
    expect(modal.style.transform).toBe('')
    wrapper.unmount()
  })

  it('supports detent presets, renders mobile grabber handle, tracks footer class, and syncs drag backdrop alpha', async () => {
    document.documentElement.classList.add('compact')
    document.documentElement.style.setProperty('--overlay-alpha', '0.58')
    try {
      const tall = mount(Modal, {
        attachTo: document.body,
        props: { title: '网络检测', open: true, detent: 'tall', wide: true },
        slots: { default: '<p>内容</p>' },
      })
      await settle()
      const dialog = document.body.querySelector<HTMLElement>('[role="dialog"]')!
      expect(dialog.getAttribute('data-detent')).toBe('tall')
      expect(dialog.classList.contains('detent-tall')).toBe(true)
      expect(dialog.classList.contains('wide')).toBe(true)
      expect(dialog.classList.contains('has-footer')).toBe(false)
      const grabber = dialog.querySelector<HTMLElement>('.modal-grabber')!
      expect(grabber).not.toBeNull()

      // Dragging from the grabber syncs backdrop opacity with --overlay-alpha.
      const touch = (clientY: number) => [{ clientX: 120, clientY } as Touch]
      grabber.dispatchEvent(new TouchEvent('touchstart', { touches: touch(100), bubbles: true }))
      grabber.dispatchEvent(new TouchEvent('touchmove', { touches: touch(134), bubbles: true, cancelable: true }))
      await nextTick()
      const overlay = document.body.querySelector<HTMLElement>('.overlay')!
      // 0.58 * (1 - 34/340) = 0.522
      expect(overlay.style.background).toContain('0.522')
      tall.unmount()

      const mediumWithFooter = mount(Modal, {
        attachTo: document.body,
        props: { title: '中型抽屉', open: true, detent: 'medium' },
        slots: { default: '<p>正文</p>', footer: '<button type="button">保存</button>' },
      })
      await settle()
      const mediumDialog = document.body.querySelector<HTMLElement>('[role="dialog"]')!
      expect(mediumDialog.getAttribute('data-detent')).toBe('medium')
      expect(mediumDialog.classList.contains('detent-medium')).toBe(true)
      expect(mediumDialog.classList.contains('has-footer')).toBe(true)
      mediumWithFooter.unmount()
    } finally {
      document.documentElement.style.removeProperty('--overlay-alpha')
    }
  })
})

describe('SelectField accessibility and viewport dismissal', () => {
  const options = Array.from({ length: 10 }, (_, idx) => ({
    value: `opt-${idx}`,
    label: `选项 ${idx}`,
  }))

  it.each([false, true])('windows long node options and reaches distant selections (sheet=%s)', async (sheet) => {
    const wrapper = mount(SelectField, {
      attachTo: document.body,
      props: {
        modelValue: 950, label: '前置节点', sheet,
        options: Array.from({ length: 1000 }, (_, value) => ({ value, label: `Node ${value}` })),
      },
    })
    try {
      await wrapper.get('button.select-trigger').trigger('click')
      await settle()
      const list = document.querySelector<HTMLElement>('[role="listbox"]')!
      expect(list.querySelectorAll('[role="option"]').length).toBeLessThan(40)
      expect(list.querySelector('[aria-selected="true"]')?.textContent).toContain('Node 950')
      await wrapper.setProps({ sheet: !sheet })
      await settle()
      const resized = document.querySelector<HTMLElement>(sheet ? '.select-options' : '.option-list')!
      expect(resized.querySelector('[aria-selected="true"]')?.textContent).toContain('Node 950')
      const firstIndex = Number(resized.querySelector('[role="option"]')?.getAttribute('aria-posinset')) - 1
      const top = resized.querySelector<HTMLElement>('.window-spacer')!
      expect(parseFloat(top.style.height)).toBe(sheet ? firstIndex * 35 - 1 : firstIndex * 50 - 2)
      await wrapper.setProps({ sheet })
      await settle()
      const restored = document.querySelector<HTMLElement>(sheet ? '.option-list' : '.select-options')!
      press(restored, 'End')
      await settle()
      expect(restored.querySelector('[data-option-value="999"]')).not.toBeNull()
      restored.querySelector<HTMLElement>('[data-option-value="999"]')!.click()
      expect(wrapper.emitted('update:modelValue')).toEqual([[999]])
    } finally {
      wrapper.unmount()
    }
  })

  it('exposes combobox ARIA attributes and closes when the trigger scrolls out of view', async () => {
    const wrapper = mount(SelectField, {
      attachTo: document.body,
      props: { modelValue: 'opt-2', options, label: '选择项' },
    })
    const trigger = wrapper.get('button.select-trigger')
    expect(trigger.attributes('role')).toBe('combobox')
    expect(trigger.attributes('aria-expanded')).toBe('false')

    await trigger.trigger('click')
    await settle()

    expect(trigger.attributes('aria-expanded')).toBe('true')
    const controlsId = trigger.attributes('aria-controls')
    expect(controlsId).toBeTruthy()
    expect(document.getElementById(controlsId!)?.getAttribute('role')).toBe('listbox')
    const activeId = trigger.attributes('aria-activedescendant')
    expect(document.getElementById(activeId!)?.getAttribute('data-option-value')).toBe('opt-2')

    // Simulate trigger scrolling off the top of the viewport.
    vi.spyOn(trigger.element, 'getBoundingClientRect').mockReturnValue({
      top: -60,
      bottom: -20,
      left: 10,
      right: 160,
      width: 150,
      height: 40,
      x: 10,
      y: -60,
      toJSON() {},
    } as DOMRect)
    window.dispatchEvent(new Event('scroll'))
    await settle()
    expect(document.body.querySelector('[data-testid="select-popover"]')).toBeNull()
    wrapper.unmount()
  })

  it('supports arrow navigation and scrolls the active option into view in sheet mode', async () => {
    const scrollIntoView = vi.fn()
    const original = HTMLElement.prototype.scrollIntoView
    HTMLElement.prototype.scrollIntoView = scrollIntoView
    try {
      const wrapper = mount(SelectField, {
        attachTo: document.body,
        props: { modelValue: 'opt-1', options, label: '排序方式', sheet: true },
      })
      await wrapper.get('button.select-trigger').trigger('click')
      await settle()
      expect(scrollIntoView).toHaveBeenCalled()

      const search = document.body.querySelector<HTMLInputElement>('[data-testid="select-sheet-search"]')!
      press(search, 'ArrowDown')
      await nextTick()
      press(search, 'Enter')
      await settle()
      expect(wrapper.emitted('update:modelValue')).toEqual([['opt-2']])
      wrapper.unmount()
    } finally {
      HTMLElement.prototype.scrollIntoView = original
    }
  })

  it('focuses the active option and supports Arrow/Home/End/Enter in a non-searchable sheet', async () => {
    const smallOptions = [
      { value: 'time', label: '按时间' },
      { value: 'download', label: '按下载' },
      { value: 'upload', label: '按上传' },
      { value: 'host', label: '按域名' },
    ]
    const wrapper = mount(SelectField, {
      attachTo: document.body,
      props: { modelValue: 'download', options: smallOptions, label: '排序方式', sheet: true },
    })
    await wrapper.get('button.select-trigger').trigger('click')
    await settle()

    // Initial focus lands on the currently selected option row (not the modal close button).
    expect(document.activeElement?.getAttribute('data-option-value')).toBe('download')

    press(document.activeElement!, 'ArrowDown')
    await settle()
    expect(document.activeElement?.getAttribute('data-option-value')).toBe('upload')

    press(document.activeElement!, 'End')
    await settle()
    expect(document.activeElement?.getAttribute('data-option-value')).toBe('host')

    press(document.activeElement!, 'Home')
    await settle()
    expect(document.activeElement?.getAttribute('data-option-value')).toBe('time')

    press(document.activeElement!, 'ArrowDown')
    await settle()
    press(document.activeElement!, 'ArrowDown')
    await settle()
    expect(document.activeElement?.getAttribute('data-option-value')).toBe('upload')

    press(document.activeElement!, 'Enter')
    await settle()
    expect(wrapper.emitted('update:modelValue')).toEqual([['upload']])
    wrapper.unmount()
  })

  it('does not intercept Enter on the clear-search button in a searchable sheet', async () => {
    const wrapper = mount(SelectField, {
      attachTo: document.body,
      props: { modelValue: 'opt-1', options, label: '排序方式', sheet: true },
    })
    await wrapper.get('button.select-trigger').trigger('click')
    await settle()

    const search = document.body.querySelector<HTMLInputElement>('[data-testid="select-sheet-search"]')!
    search.value = 'opt-2'
    search.dispatchEvent(new Event('input', { bubbles: true }))
    await settle()

    const clearBtn = document.body.querySelector<HTMLButtonElement>('.select-sheet-body .search button.icon-btn')!
    expect(clearBtn).not.toBeNull()
    clearBtn.focus()
    const enterEvent = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
    clearBtn.dispatchEvent(enterEvent)
    await settle()

    // Enter is not prevented by onSheetKeydown and does not pick an option behind the user's back.
    expect(enterEvent.defaultPrevented).toBe(false)
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()
    expect(document.body.querySelector('[data-testid="select-sheet-search"]')).not.toBeNull()
    wrapper.unmount()
  })

  it('avoids auto-focusing the search input on coarse-pointer sheets', async () => {
    const origMatchMedia = window.matchMedia
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query === '(pointer: coarse)',
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }))
    try {
      const wrapper = mount(SelectField, {
        attachTo: document.body,
        props: { modelValue: 'opt-1', options, label: '排序方式', sheet: true },
      })
      await wrapper.get('button.select-trigger').trigger('click')
      await settle()

      const search = document.body.querySelector<HTMLInputElement>('[data-testid="select-sheet-search"]')!
      expect(document.activeElement).not.toBe(search)
      expect(document.activeElement?.classList.contains('modal')).toBe(true)
      wrapper.unmount()
    } finally {
      window.matchMedia = origMatchMedia
    }
  })
})
