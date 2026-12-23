import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { defineComponent, h, nextTick, ref } from 'vue'
import { applyLocale } from '../lib/i18n'
import ContextMenu from './ContextMenu.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'

const items: MenuItem[] = [
  { id: 'edit', label: '编辑信息', icon: 'edit' },
  { id: 'copy', label: '复制链接', icon: 'copy' },
  { id: 'test', label: '测试', icon: 'zap', disabled: true, reason: '连接后可测速' },
  { id: 'delete', label: '删除', icon: 'trash', danger: true },
]

async function settle() {
  await flushPromises()
  await nextTick()
  await flushPromises()
}

function press(target: EventTarget, key: string, shiftKey = false) {
  target.dispatchEvent(new KeyboardEvent('keydown', { key, shiftKey, bubbles: true, cancelable: true }))
}

function mountMenu() {
  const trigger = document.createElement('button')
  trigger.textContent = '更多操作'
  document.body.appendChild(trigger)
  trigger.focus()
  const wrapper = mount(Menu, { attachTo: document.body, props: { items, label: '配置操作' } })
  return { wrapper, trigger }
}

afterEach(() => {
  document.body.innerHTML = ''
  document.documentElement.classList.remove('compact')
  applyLocale('zh-CN')
})

describe('Menu', () => {
  it('renders menuitem roles with a single roving tab stop', async () => {
    const { wrapper } = mountMenu()
    await settle()
    const menu = document.body.querySelector('[role="menu"]')
    expect(menu?.getAttribute('aria-label')).toBe('配置操作')
    const entries = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'))
    expect(entries).toHaveLength(4)
    expect(entries.map((entry) => entry.getAttribute('tabindex'))).toEqual(['0', '-1', '-1', '-1'])
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    wrapper.unmount()
  })

  it('moves with ArrowUp/Down and Home/End', async () => {
    const { wrapper } = mountMenu()
    await settle()
    press(document.activeElement ?? document, 'ArrowDown')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('copy')
    press(document.activeElement ?? document, 'End')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('delete')
    press(document.activeElement ?? document, 'ArrowDown')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    press(document.activeElement ?? document, 'ArrowUp')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('delete')
    press(document.activeElement ?? document, 'Home')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    wrapper.unmount()
  })

  it('closes on Escape and returns focus to the trigger', async () => {
    const { wrapper, trigger } = mountMenu()
    await settle()
    press(document.activeElement ?? document, 'Escape')
    expect(wrapper.emitted('close')).toHaveLength(1)
    expect(document.activeElement).toBe(trigger)
    wrapper.unmount()
  })

  it('closes and returns focus to the trigger after selecting an item', async () => {
    const { wrapper, trigger } = mountMenu()
    await settle()
    document.body.querySelector<HTMLElement>('[data-menu-item="edit"]')?.click()
    expect(wrapper.emitted('select')?.[0]?.[0]).toMatchObject({ id: 'edit' })
    expect(wrapper.emitted('close')).toHaveLength(1)
    expect(document.activeElement).toBe(trigger)
    wrapper.unmount()
  })

  it('closes on an outside click but not on the trigger', async () => {
    const { wrapper, trigger } = mountMenu()
    await settle()
    trigger.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    expect(wrapper.emitted('close')).toBeUndefined()
    document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
  })

  it('shows a visible reason and ignores disabled items', async () => {
    const { wrapper } = mountMenu()
    await settle()
    const disabled = document.body.querySelector<HTMLElement>('[data-menu-item="test"]')
    expect(disabled?.getAttribute('aria-disabled')).toBe('true')
    expect(disabled?.textContent).toContain('连接后可测速')
    const describedBy = disabled?.getAttribute('aria-describedby')
    expect(document.getElementById(describedBy ?? '')?.textContent).toBe('连接后可测速')
    disabled?.click()
    expect(wrapper.emitted('select')).toBeUndefined()
    wrapper.unmount()
  })

  it('opens upward when a clipping scroll container would cut it off below', async () => {
    const rect = (top: number, height: number) =>
      ({ top, bottom: top + height, height, left: 0, right: 200, width: 200, x: 0, y: top, toJSON() {} }) as DOMRect
    const scroller = document.createElement('div')
    scroller.style.overflowY = 'auto'
    scroller.getBoundingClientRect = () => rect(100, 400)
    const anchor = document.createElement('div')
    anchor.className = 'menu-anchor'
    const trigger = document.createElement('button')
    trigger.getBoundingClientRect = () => rect(470, 24)
    anchor.appendChild(trigger)
    scroller.appendChild(anchor)
    document.body.appendChild(scroller)
    trigger.focus()
    const original = HTMLElement.prototype.getBoundingClientRect
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      return this.getAttribute('role') === 'menu' ? rect(498, 180) : original.call(this)
    }
    try {
      const wrapper = mount(Menu, { attachTo: anchor, props: { items, label: '行操作' } })
      await settle()
      // The viewport (768px) has room below, but the scroller ends at 500px.
      const menuEl = document.body.querySelector<HTMLElement>('[role="menu"]')
      expect(menuEl?.classList.contains('above')).toBe(true)
      expect(menuEl?.style.getPropertyValue('--menu-max-h')).toMatch(/^\d+px$/)
      wrapper.unmount()
    } finally {
      HTMLElement.prototype.getBoundingClientRect = original
    }
  })

  it('flips horizontal alignment when an end-aligned menu would clip past the left viewport edge', async () => {
    const rect = (left: number, width: number, top: number, height: number) =>
      ({ top, bottom: top + height, height, left, right: left + width, width, x: left, y: top, toJSON() {} }) as DOMRect
    const trigger = document.createElement('button')
    trigger.getBoundingClientRect = () => rect(12, 30, 100, 28)
    document.body.appendChild(trigger)
    trigger.focus()
    const original = HTMLElement.prototype.getBoundingClientRect
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      return this.getAttribute('role') === 'menu' ? rect(-120, 180, 134, 140) : original.call(this)
    }
    try {
      const wrapper = mount(Menu, { attachTo: document.body, props: { items, align: 'end' } })
      await settle()
      expect(document.body.querySelector('[role="menu"]')?.classList.contains('start')).toBe(true)
      wrapper.unmount()
    } finally {
      HTMLElement.prototype.getBoundingClientRect = original
    }
  })

  it('renders badge, warn, checked, divider, and custom testId while preserving data-menu-item', async () => {
    const richItems: MenuItem[] = [
      { id: 'overrides', label: '覆写库', icon: 'layers', badge: 2, warn: true, divider: true, testId: 'menu-overrides' },
      { id: 'rules', label: '分流规则', icon: 'route', badge: '3', checked: false },
      { id: 'wrap', label: '自动换行', icon: 'wrap-text', checked: true, testId: 'menu-wrap' },
      { id: 'zero', label: '未启用计数', badge: 0, warn: true },
      { id: 'qr', label: '扫码导入', icon: 'link', divider: true, testId: 'menu-qr' },
    ]
    const wrapper = mount(Menu, { attachTo: document.body, props: { items: richItems, label: '更多操作' } })
    await settle()

    const overrides = document.body.querySelector<HTMLElement>('[data-testid="menu-overrides"]')
    expect(overrides?.getAttribute('data-menu-item')).toBe('overrides')
    // divider on index 0 is ignored so the top item has no stray line above it.
    expect(overrides?.classList.contains('has-divider')).toBe(false)
    expect(overrides?.classList.contains('warn')).toBe(true)
    expect(overrides?.querySelector('.menu-warn-dot')).not.toBeNull()
    expect(overrides?.querySelector('.menu-badge.warn')?.textContent).toBe('2')
    expect(overrides?.getAttribute('aria-checked')).toBeNull()

    const rules = document.body.querySelector<HTMLElement>('[data-menu-item="rules"]')
    expect(rules?.getAttribute('data-testid')).toBeNull()
    expect(rules?.classList.contains('checked')).toBe(false)
    expect(rules?.getAttribute('aria-checked')).toBe('false')
    expect(rules?.querySelector('.menu-check')).toBeNull()
    expect(rules?.querySelector('.menu-badge')?.textContent).toBe('3')

    const wrap = document.body.querySelector<HTMLElement>('[data-testid="menu-wrap"]')
    expect(wrap?.getAttribute('data-menu-item')).toBe('wrap')
    expect(wrap?.classList.contains('checked')).toBe(true)
    expect(wrap?.getAttribute('aria-checked')).toBe('true')
    expect(wrap?.querySelector('.menu-check')).not.toBeNull()

    const zero = document.body.querySelector<HTMLElement>('[data-menu-item="zero"]')
    expect(zero?.querySelector('.menu-badge')?.textContent).toBe('0')
    expect(zero?.querySelector('.menu-warn-dot')).not.toBeNull()

    const qr = document.body.querySelector<HTMLElement>('[data-testid="menu-qr"]')
    expect(qr?.getAttribute('data-menu-item')).toBe('qr')
    expect(qr?.classList.contains('has-divider')).toBe(true)

    qr?.click()
    expect(wrapper.emitted('select')?.[0]?.[0]).toMatchObject({ id: 'qr', testId: 'menu-qr' })
    wrapper.unmount()
  })

  it('clamps horizontal offset and max-width on a 390px narrow viewport when neither side fits', async () => {
    const rect = (left: number, width: number, top: number, height: number) =>
      ({ top, bottom: top + height, height, left, right: left + width, width, x: left, y: top, toJSON() {} }) as DOMRect
    const originalWidth = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    const trigger = document.createElement('button')
    trigger.getBoundingClientRect = () => rect(160, 34, 60, 32)
    document.body.appendChild(trigger)
    trigger.focus()
    const originalRect = HTMLElement.prototype.getBoundingClientRect
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      return this.getAttribute('role') === 'menu' ? rect(-56, 250, 98, 160) : originalRect.call(this)
    }
    try {
      const longItems: MenuItem[] = [
        { id: 'retest', label: 'Retest Timed-Out Nodes Only', icon: 'zap', badge: 12 },
        { id: 'smart', label: 'Clear Smart Group Latency History', icon: 'trash', divider: true, danger: true },
      ]
      const wrapper = mount(Menu, { attachTo: document.body, props: { items: longItems, align: 'end' } })
      await settle()

      const menuEl = document.body.querySelector<HTMLElement>('[role="menu"]')
      // Flipping to start has less overflow (28px vs 64px) and shifts left by -28px to land inside [8, 382].
      expect(menuEl?.classList.contains('start')).toBe(true)
      expect(menuEl?.style.getPropertyValue('--menu-max-w')).toBe('260px')
      expect(menuEl?.style.getPropertyValue('--menu-shift-x')).toBe('-28px')
      wrapper.unmount()
    } finally {
      HTMLElement.prototype.getBoundingClientRect = originalRect
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: originalWidth })
    }
  })

  it('constrains width to viewport safe band and shifts right when long copy overflows the left edge', async () => {
    const rect = (left: number, width: number, top: number, height: number) =>
      ({ top, bottom: top + height, height, left, right: left + width, width, x: left, y: top, toJSON() {} }) as DOMRect
    const originalWidth = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    const trigger = document.createElement('button')
    trigger.getBoundingClientRect = () => rect(186, 34, 60, 32)
    document.body.appendChild(trigger)
    trigger.focus()
    const originalRect = HTMLElement.prototype.getBoundingClientRect
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      // Unconstrained mock width 340px > 260px max; right edge at 220 -> clamped left edge is -40 (< 8).
      return this.getAttribute('role') === 'menu' ? rect(-120, 340, 98, 140) : originalRect.call(this)
    }
    try {
      const wrapper = mount(Menu, { attachTo: document.body, props: { items, align: 'end' } })
      await settle()

      const menuEl = document.body.querySelector<HTMLElement>('[role="menu"]')
      expect(menuEl?.classList.contains('end')).toBe(true)
      expect(menuEl?.style.getPropertyValue('--menu-max-w')).toBe('260px')
      expect(menuEl?.style.getPropertyValue('--menu-shift-x')).toBe('48px')
      wrapper.unmount()
    } finally {
      HTMLElement.prototype.getBoundingClientRect = originalRect
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: originalWidth })
    }
  })

  it('caps --menu-max-w below 260px on ultra-narrow viewports and shifts within safe margins', async () => {
    const rect = (left: number, width: number, top: number, height: number) =>
      ({ top, bottom: top + height, height, left, right: left + width, width, x: left, y: top, toJSON() {} }) as DOMRect
    const originalWidth = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 220 })
    const trigger = document.createElement('button')
    trigger.getBoundingClientRect = () => rect(176, 34, 48, 28)
    document.body.appendChild(trigger)
    trigger.focus()
    const originalRect = HTMLElement.prototype.getBoundingClientRect
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      return this.getAttribute('role') === 'menu' ? rect(-30, 240, 82, 120) : originalRect.call(this)
    }
    try {
      const wrapper = mount(Menu, { attachTo: document.body, props: { items, align: 'end' } })
      await settle()

      const menuEl = document.body.querySelector<HTMLElement>('[role="menu"]')
      expect(menuEl?.style.getPropertyValue('--menu-max-w')).toBe('204px')
      expect(menuEl?.style.getPropertyValue('--menu-shift-x')).toBe('2px')
      wrapper.unmount()
    } finally {
      HTMLElement.prototype.getBoundingClientRect = originalRect
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: originalWidth })
    }
  })

  it('presents as a bottom action sheet on phones and keeps roles, keyboard and focus return', async () => {
    document.documentElement.classList.add('compact')
    const host = document.createElement('div')
    host.className = 'host'
    document.body.appendChild(host)
    const trigger = document.createElement('button')
    trigger.textContent = '更多操作'
    document.body.appendChild(trigger)
    trigger.focus()
    const wrapper = mount(Menu, { attachTo: host, props: { items, label: '配置操作' } })
    await settle()

    // Teleported out of clipping/transformed containers, with a backdrop and a cancel button.
    const menu = document.body.querySelector<HTMLElement>('[role="menu"]')
    expect(menu?.classList.contains('sheet')).toBe(true)
    expect(host.querySelector('[role="menu"]')).toBeNull()
    expect(menu?.style.getPropertyValue('--menu-max-w')).toBe('')
    expect(document.body.querySelector('[data-testid="menu-sheet-backdrop"]')).not.toBeNull()
    expect(document.body.querySelectorAll('[role="menuitem"]')).toHaveLength(4)
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    press(document.activeElement ?? document, 'ArrowDown')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('copy')

    // Tapping the backdrop dismisses it like any outside press.
    document.body.querySelector('[data-testid="menu-sheet-backdrop"]')!.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    await wrapper.setProps({ open: false })
    await settle()
    expect(document.body.querySelector('[data-testid="menu-sheet-backdrop"]')).toBeNull()

    // Cancel closes and returns focus to the trigger.
    trigger.focus()
    await wrapper.setProps({ open: true })
    await settle()
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    ;(document.body.querySelector('[data-testid="menu-sheet-cancel"]') as HTMLButtonElement).click()
    expect(wrapper.emitted('close')).toHaveLength(2)
    expect(document.activeElement).toBe(trigger)
    wrapper.unmount()
  })

  it('keeps keyboard focus in a phone action sheet opened inside a dialog', async () => {
    document.documentElement.classList.add('compact')
    const menuOpen = ref(false)
    const Host = defineComponent({
      setup() {
        return () =>
          h(Modal, { title: '快照', onClose: () => {} }, () => [
            h('button', { type: 'button', 'data-testid': 'more', onClick: () => (menuOpen.value = true) }, '更多'),
            h(Menu, { open: menuOpen.value, items, label: '快照操作', onClose: () => (menuOpen.value = false) }),
          ])
      },
    })
    const wrapper = mount(Host, { attachTo: document.body })
    await settle()
    const more = document.body.querySelector<HTMLButtonElement>('[data-testid="more"]')!
    more.focus()
    more.click()
    await settle()

    const menu = document.body.querySelector<HTMLElement>('[role="menu"]')!
    expect(menu.classList.contains('sheet')).toBe(true)
    // Rendered outside the dialog panel, so it must opt out of the dialog's focus trap.
    expect(menu.closest('[role="dialog"]')).toBeNull()
    expect(menu.hasAttribute('data-focus-portal')).toBe(true)
    expect(document.body.querySelector('[data-testid="menu-sheet-backdrop"]')?.hasAttribute('data-focus-portal')).toBe(true)
    expect(document.body.querySelector('[data-testid="menu-sheet-cancel"]')?.hasAttribute('data-focus-portal')).toBe(true)

    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    press(document.activeElement!, 'ArrowDown')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('copy')
    press(document.activeElement!, 'End')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('delete')
    press(document.activeElement!, 'Home')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')

    // Escape closes only the sheet and returns focus to its trigger inside the dialog.
    press(document.activeElement!, 'Escape')
    await settle()
    expect(menuOpen.value).toBe(false)
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull()
    expect(document.activeElement).toBe(more)
    wrapper.unmount()
  })

  it('keeps popover menus inside a dialog trapped with the dialog on wide screens', async () => {
    const wrapper = mount(Menu, { attachTo: document.body, props: { items } })
    await settle()
    expect(document.body.querySelector('[role="menu"]')?.hasAttribute('data-focus-portal')).toBe(false)
    wrapper.unmount()
  })

  it('provides global trigger indicator and enhanced menu item styles in src/styles/base.css', () => {
    const css = readFileSync(resolve(process.cwd(), 'src/styles/base.css'), 'utf8')
    expect(css).toContain('.menu-trigger-dot')
    expect(css).toContain('.menu-trigger-badge')
    expect(css).toContain('.menu-badge')
    expect(css).toContain('.menu-warn-dot')
    expect(css).toContain('.menu-check')
    expect(css).toContain('.menu-item.has-divider')
    expect(css).toContain('.menu-group-label')
    expect(css).toContain('.menu-submenu')
    expect(css).toContain('.menu-inline-row')
    expect(css).toMatch(/\.menu\s*\{[^}]*max-width:\s*var\(--menu-max-w,\s*min\(260px,\s*calc\(100vw - 16px\)\)\)/)
    expect(css).toMatch(/\.menu\s*\{[^}]*--menu-shift-x/)
    expect(css).toMatch(/\.menu\s*\{[^}]*gap:\s*2px/)
    expect(css).toMatch(/\.menu button\s*\{[^}]*flex:\s*0 0 auto;[^}]*min-height:\s*var\(--menu-item-h\)/)
    const tokens = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')
    expect([...tokens.matchAll(/--menu-item-h: (\d+)px/g)].map((match) => Number(match[1]))).toEqual([36, 34, 32])
    expect(css).toMatch(/\.menu-item\s*\{[^}]*flex:\s*0 0 auto/)
    expect(css).toMatch(/\.menu\[data-nav-mode='pointer'\]\s+\.menu-item:focus-visible\s*\{[^}]*outline:\s*none/)
    expect(css).toMatch(/\.menu\[data-nav-mode='keyboard'\]\s+\.menu-item:focus-visible\s*\{[^}]*box-shadow:\s*inset/)
  })

  it('distinguishes pointer open from keyboard navigation without breaking focus readiness or return', async () => {
    // Pointer open: mousedown before opening sets pointer nav mode
    document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    const { wrapper, trigger } = mountMenu()
    await settle()

    const menuEl = document.body.querySelector<HTMLElement>('[role="menu"]')!
    expect(menuEl.getAttribute('data-nav-mode')).toBe('pointer')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')

    // ArrowDown transitions into keyboard navigation mode
    press(document.activeElement!, 'ArrowDown')
    await settle()
    expect(menuEl.getAttribute('data-nav-mode')).toBe('keyboard')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('copy')

    // Moving pointer inside the menu transitions back to pointer mode
    menuEl.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
    await settle()
    expect(menuEl.getAttribute('data-nav-mode')).toBe('pointer')

    press(document.activeElement!, 'Escape')
    expect(wrapper.emitted('close')).toHaveLength(1)
    expect(document.activeElement).toBe(trigger)
    wrapper.unmount()

    // Keyboard open: keydown Enter before opening starts directly in keyboard nav mode
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    const kb = mountMenu()
    await settle()
    const kbMenuEl = document.body.querySelector<HTMLElement>('[role="menu"]')!
    expect(kbMenuEl.getAttribute('data-nav-mode')).toBe('keyboard')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('edit')
    kb.wrapper.unmount()
  })

  it('supports semantic group labels, expandable inline submenus, and compact inline rows with full keyboard navigation', async () => {
    const groupedItems: MenuItem[] = [
      { id: 'edit', label: '编辑信息', icon: 'edit', groupLabel: '编辑与配置' },
      {
        id: 'export-share',
        label: '导出与分享',
        icon: 'upload',
        groupLabel: '管理与分享',
        children: [
          { id: 'export-yaml', label: '导出 YAML', icon: 'download' },
          { id: 'duplicate', label: '复制配置副本', icon: 'copy' },
        ],
      },
      {
        id: 'reorder',
        label: '调整顺序',
        inlineItems: [
          { id: 'move-up', label: '上移', icon: 'up', disabled: true },
          { id: 'move-down', label: '下移', icon: 'down' },
        ],
      },
      { id: 'remove', label: '删除', icon: 'trash', danger: true, divider: true },
    ]

    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    const wrapper = mount(Menu, { attachTo: document.body, props: { items: groupedItems, label: '配置操作' } })
    await settle()

    const menuEl = document.body.querySelector<HTMLElement>('[role="menu"]')!
    const labels = Array.from(menuEl.querySelectorAll('.menu-group-label')).map((el) => el.textContent?.trim())
    expect(labels).toEqual(['编辑与配置', '管理与分享'])

    // Submenu starts collapsed
    const parentBtn = menuEl.querySelector<HTMLButtonElement>('[data-menu-item="export-share"]')!
    expect(parentBtn.getAttribute('aria-haspopup')).toBe('menu')
    expect(parentBtn.getAttribute('aria-expanded')).toBe('false')
    expect(menuEl.querySelector('[data-menu-item="export-yaml"]')).toBeNull()

    // Inline row renders both menuitem buttons cleanly
    expect(menuEl.querySelector('[data-menu-group="reorder"]')).not.toBeNull()
    expect(menuEl.querySelector('[data-menu-item="move-up"]')?.getAttribute('aria-disabled')).toBe('true')
    expect(menuEl.querySelector('[data-menu-item="move-down"]')).not.toBeNull()

    // Navigate to export-share and expand with ArrowRight
    press(document.activeElement!, 'ArrowDown')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('export-share')
    press(document.activeElement!, 'ArrowRight')
    await settle()
    expect(parentBtn.getAttribute('aria-expanded')).toBe('true')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('export-yaml')

    // ArrowDown moves within submenu, ArrowLeft collapses and returns focus to parent
    press(document.activeElement!, 'ArrowDown')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('duplicate')
    press(document.activeElement!, 'ArrowLeft')
    await settle()
    expect(parentBtn.getAttribute('aria-expanded')).toBe('false')
    expect(document.activeElement?.getAttribute('data-menu-item')).toBe('export-share')

    // Clicking parent toggles expansion and clicking child selects & closes
    parentBtn.click()
    await settle()
    const yamlBtn = menuEl.querySelector<HTMLButtonElement>('[data-menu-item="export-yaml"]')!
    expect(yamlBtn).not.toBeNull()
    yamlBtn.click()
    expect(wrapper.emitted('select')?.[0]?.[0]).toMatchObject({ id: 'export-yaml' })
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
  })
})

describe('ContextMenu', () => {
  it('restores focus on Escape, exposes aria-describedby for disabled items, and updates default label on locale switch', async () => {
    applyLocale('en')
    const trigger = document.createElement('button')
    trigger.textContent = 'Row'
    document.body.appendChild(trigger)
    trigger.focus()

    const wrapper = mount(ContextMenu, {
      attachTo: document.body,
      props: {
        x: 40,
        y: 60,
        items: [
          { id: 'copy', label: 'Copy' },
          { id: 'pin', label: 'Pin', disabled: true, reason: 'Offline' },
        ],
      },
    })
    await settle()

    const menu = document.body.querySelector<HTMLElement>('[data-testid="context-menu"]')
    expect(menu?.getAttribute('aria-label')).not.toBe('快捷操作')
    const disabled = menu?.querySelector<HTMLElement>('[data-menu-item="pin"]')
    expect(disabled?.getAttribute('aria-disabled')).toBe('true')
    const describedBy = disabled?.getAttribute('aria-describedby')
    expect(describedBy).toBeTruthy()
    expect(document.getElementById(describedBy!)?.textContent).toBe('Offline')

    press(document.activeElement ?? document, 'Escape')
    expect(wrapper.emitted('close')).toHaveLength(1)
    expect(document.activeElement).toBe(trigger)
    wrapper.unmount()
  })

  it('opens in pointer nav mode on right-click, switches to keyboard mode on ArrowDown, and supports grouped submenus with edge clamping', async () => {
    const rect = (left: number, width: number, top: number, height: number) =>
      ({ top, bottom: top + height, height, left, right: left + width, width, x: left, y: top, toJSON() {} }) as DOMRect
    const originalRect = HTMLElement.prototype.getBoundingClientRect
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      return this.getAttribute('data-testid') === 'context-menu' ? rect(900, 220, 720, 240) : originalRect.call(this)
    }

    document.body.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true }))
    const ctxItems: MenuItem[] = [
      { id: 'edit', label: '编辑信息', icon: 'edit', groupLabel: '编辑与配置' },
      {
        id: 'export-share',
        label: '导出与分享',
        icon: 'upload',
        children: [{ id: 'export-yaml', label: '导出 YAML', icon: 'download' }],
      },
      { id: 'remove', label: '删除', icon: 'trash', danger: true, divider: true },
    ]
    const wrapper = mount(ContextMenu, {
      attachTo: document.body,
      props: { x: 960, y: 740, items: ctxItems },
    })
    try {
      await settle()
      const menu = document.body.querySelector<HTMLElement>('[data-testid="context-menu"]')!
      expect(menu.getAttribute('data-nav-mode')).toBe('pointer')
      // Clamped inside the 1024x768 viewport
      expect(parseInt(menu.style.left, 10)).toBeLessThanOrEqual(1024 - 220 - 10)
      expect(parseInt(menu.style.top, 10)).toBeLessThan(740)
      expect(menu.style.getPropertyValue('--menu-max-h')).toMatch(/^\d+px$/)

      press(document.activeElement!, 'ArrowDown')
      await settle()
      expect(menu.getAttribute('data-nav-mode')).toBe('keyboard')
      expect(document.activeElement?.getAttribute('data-menu-item')).toBe('export-share')

      press(document.activeElement!, 'ArrowRight')
      await settle()
      expect(document.activeElement?.getAttribute('data-menu-item')).toBe('export-yaml')
      menu.querySelector<HTMLButtonElement>('[data-menu-item="export-yaml"]')!.click()
      expect(wrapper.emitted('select')?.[0]?.[0]).toMatchObject({ id: 'export-yaml' })
    } finally {
      HTMLElement.prototype.getBoundingClientRect = originalRect
      wrapper.unmount()
    }
  })

  it('reactively updates default aria-label on hot locale switch for both Menu and ContextMenu', async () => {
    applyLocale('zh-CN')
    const menuWrapper = mount(Menu, { attachTo: document.body, props: { items } })
    const ctxWrapper = mount(ContextMenu, {
      attachTo: document.body,
      props: { x: 20, y: 30, items },
    })
    await settle()

    const menuEl = document.body.querySelector<HTMLElement>('.menu:not(.context-menu)')
    const ctxEl = document.body.querySelector<HTMLElement>('[data-testid="context-menu"]')
    expect(menuEl?.getAttribute('aria-label')).toBe('操作')
    expect(ctxEl?.getAttribute('aria-label')).toBe('快捷操作')

    applyLocale('en')
    await nextTick()
    expect(menuEl?.getAttribute('aria-label')).not.toBe('操作')
    expect(ctxEl?.getAttribute('aria-label')).not.toBe('快捷操作')

    applyLocale('zh-CN')
    await nextTick()
    expect(menuEl?.getAttribute('aria-label')).toBe('操作')
    expect(ctxEl?.getAttribute('aria-label')).toBe('快捷操作')

    ctxWrapper.unmount()
    menuWrapper.unmount()
  })
})
