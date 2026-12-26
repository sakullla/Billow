import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import { createStore, STORE } from '../lib/store'
import { closeTopLayer } from '../lib/ui/focus'
import type { NodeGroup } from '../lib/types'
import ProxiesView from './ProxiesView.vue'

const cleanups: (() => void)[] = []
afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup())
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
})

function group(name: string, now: string, nodes: [string, number | null, boolean?][]): NodeGroup {
  return {
    name,
    kind: 'manual',
    group_type: 'select',
    now,
    sort: 'default',
    pinnable: false,
    fixed: null,
    hidden: false,
    icon: null,
    nodes: nodes.map(([node, delay, failed]) => ({
      name: node,
      node_type: 'vless',
      tags: ['UDP'],
      selected: node === now,
      delay_ms: delay,
      failed: Boolean(failed),
    })),
  }
}

async function mountProxies(compact = false) {
  const store = createStore(createDemoBackend())
  store.snapshot.value = {
    ...store.snapshot.value,
    connected: true,
    kernel_running: true,
    active_id: 'demo',
    node_catalog: [
      group('节点选择', '日本 01', [['香港 01', 120], ['日本 01', 450], ['美国 01', 900], ['新加坡 01', null, true], ['德国 01', null]]),
      group('流媒体', '香港 01', [['香港 01', 120], ['日本 01', 450]]),
      group('OpenAI', '美国 01', [['美国 01', 900]]),
    ],
  }
  const wrapper = mount(ProxiesView, {
    attachTo: document.body,
    props: { compact },
    global: { provide: { [STORE]: store } },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  await flushPromises()
  return { wrapper, store }
}

describe('ProxiesView native layout', () => {
  it('summarises each group in one header row: icon, name, current node · latency, test and expand', async () => {
    const { wrapper } = await mountProxies()
    const head = wrapper.get('[data-group-card="节点选择"] .group-head')
    const toggle = head.get('.group-toggle')
    expect(toggle.find('.group-head-icon .group-icon').exists()).toBe(true)
    expect(toggle.get('.group-name strong').text()).toBe('节点选择')
    expect(toggle.get('.group-now .group-now-name').text()).toContain('日本 01')
    const delay = toggle.get('.group-now .group-delay')
    expect(delay.text()).toBe('450 ms')
    expect(delay.classes()).toContain('fair')
    expect(head.find('[data-testid="test-group-节点选择"]').exists()).toBe(true)
    expect(head.find('.group-chevron').exists()).toBe(true)
    expect(toggle.attributes('aria-expanded')).toBe('true')

    await head.get('.group-chevron').trigger('click')
    expect(wrapper.get('[data-group-card="节点选择"]').classes()).not.toContain('open')
  })

  it('refreshes a chained group header when the nested group entry measurement arrives', async () => {
    const { wrapper, store } = await mountProxies()
    const available = group('Available', '自建落地', [['自建落地', null]])
    const landing = group('自建落地', '香港|nnr', [['香港|nnr', 305]])
    landing.nodes[0]!.dialer_proxy = '【KLM】 HK Hong Kong 01'
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: [available, landing],
    }
    await flushPromises()

    const delay = () => wrapper.get('[data-group-card="Available"] .group-head .group-delay')
    expect(delay().text()).toBe('305 ms')

    store.activeTest.value = { kind: 'node' }
    store.pendingTests.value = new Set(['自建落地'])
    store.testResults.value['自建落地'] = { delay: 48, failed: false }
    store.pendingTests.value.delete('自建落地')
    await flushPromises()
    expect(delay().text()).toBe('48 ms')

    store.activeTest.value = null
    store.testResults.value = {}
    const testedAvailable = {
      ...available,
      nodes: available.nodes.map((node) => ({ ...node, delay_ms: 48 })),
    }
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: [testedAvailable, landing],
    }
    await flushPromises()
    expect(delay().text()).toBe('48 ms')
  })

  it('floats the idle star and zap over the card on hover or keyboard focus, without taking room from the name', () => {
    const proxiesVue = readFileSync(resolve(process.cwd(), 'src/views/ProxiesView.vue'), 'utf8')
    const hover = proxiesVue.slice(proxiesVue.indexOf('@media (hover: hover) {\n  .page.proxies .node-select'))
    const block = hover.slice(0, hover.indexOf('\n}\n'))
    expect(block).toMatch(/\.node-fav:not\(\.active\),\s*\.page\.proxies \.node \.delay\.untested:not\(\.busy\)\s*\{[^}]*opacity:\s*0;/)
    expect(block).toMatch(/\.node:is\(:hover, :has\(:focus-visible\)\) \.delay\.untested:not\(\.busy\)\s*\{[^}]*opacity:\s*1;/)
    expect(block).toMatch(/\.node-fav:not\(\.active\)\s*\{\s*margin-left:\s*-32px;/)
    expect(block).toMatch(/\.delay\.untested:not\(\.busy\)\s*\{\s*margin-left:\s*-36px;/)
    // Only untested slots fade; measured tones (good/fair/poor/fail) are never hidden, and the button is never removed from the tab order.
    expect(block).not.toMatch(/\.delay(?!\.untested)[^{]*\{[^}]*opacity:\s*0;/)
    expect(block).not.toMatch(/visibility|display:\s*none|tabindex/)
  })

  it('splits a node name before its number and keeps it whole in its text, title, label and highlights', async () => {
    const { wrapper, store } = await mountProxies()
    const names = ['【KLM】🇭🇰 Hong Kong IEPL Line 01', '【KLM】🇭🇰 Hong Kong IEPL Line 02']
    const [group] = store.snapshot.value.node_catalog
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: [{ ...group!, nodes: names.map((name, index) => ({ ...group!.nodes[0]!, name, node_type: 'ss', tags: ['UDP'], selected: index === 0 })) }],
    }
    await flushPromises()
    const card = () => wrapper.get(`[data-node="${names[1]}"]`)
    expect(card().get('.node-name-tail').text()).toBe('Line 02')
    expect(card().get('.node-name').element.textContent).toBe(names[1])
    expect(card().get('.node-name').attributes('title')).toBe(names[1])
    expect(card().get('.node-select').attributes('aria-label')).toBe(`${names[1]}, SS · UDP`)

    // A match across the split stays one mark.
    await wrapper.get('[data-testid="node-search"]').setValue('iepl line')
    await flushPromises()
    expect(card().findAll('mark').map((mark) => mark.text())).toEqual(['IEPL Line'])
    expect(card().get('.node-name').element.textContent).toBe(names[1])
  })

  it('reads the visible state of smart groups and auto entries out with the node name', async () => {
    const { wrapper, store } = await mountProxies()
    const [group] = store.snapshot.value.node_catalog
    const node = { ...group!.nodes[0]!, node_type: 'ss', tags: ['UDP'], selected: false }
    const auto = (name: string, group_type: string, now: string) => ({
      ...group!, name, group_type, kind: 'auto' as const, now, nodes: [{ ...node, name: 'HK', selected: now === 'HK' }, { ...node, name: 'JP' }],
    })
    const show = async (kernel_running: boolean) => {
      store.snapshot.value = {
        ...store.snapshot.value,
        kernel_running,
        node_catalog: [
          { ...group!, nodes: ['Sites', 'Fast', 'Idle'].map((name) => ({ ...node, name })) },
          auto('Sites', 'smart', 'HK'),
          auto('Fast', 'url-test', 'HK'),
          auto('Idle', 'url-test', ''),
        ],
      }
      await flushPromises()
    }
    const entry = (name: string) => wrapper.get(`[data-group-card="${group!.name}"] [data-node="${name}"]`)
    const label = (name: string) => entry(name).get('.node-select').attributes('aria-label')
    await show(true)
    expect(label('Sites')).toContain('按站点选择出口')
    expect(label('Fast')).toContain('→ HK')
    expect(label('Idle')).toContain('→ 等待测速')
    for (const name of ['Sites', 'Fast', 'Idle']) expect(label(name)).toContain(entry(name).get('.node-via-target').text())
    await show(false)
    expect(label('Idle')).toContain('→ 连接后显示')

    store.snapshot.value = { ...store.snapshot.value, node_catalog: [{ ...group!, group_type: 'smart', kind: 'auto', now: 'HK', nodes: auto('', 'smart', 'HK').nodes }] }
    await flushPromises()
    expect(label('HK')).toBe('最近常用, HK, SS · UDP')
    expect(label('JP')).toBe('JP, SS · UDP')
  })

  it('tints node latency capsules by tone and keeps untested nodes as a one-tap test', async () => {
    const { wrapper, store } = await mountProxies()
    const card = wrapper.get('[data-group-card="节点选择"]')
    const tone = (name: string) => card.get(`[data-node="${name}"] .delay`).classes()
    expect(tone('香港 01')).toContain('good')
    expect(tone('日本 01')).toContain('fair')
    expect(tone('美国 01')).toContain('poor')
    expect(tone('新加坡 01')).toContain('fail')
    expect(tone('德国 01')).toContain('untested')

    const testNode = vi.spyOn(store, 'testNode').mockResolvedValue(undefined as never)
    await card.get('[data-testid="test-node-德国 01"]').trigger('click')
    expect(testNode).toHaveBeenCalledWith('德国 01')
  })

  it('highlights the current node and locates it with one tap, clearing filters that hide it', async () => {
    vi.useFakeTimers()
    try {
      const { wrapper } = await mountProxies()
      const selected = wrapper.get('[data-group-card="节点选择"] [data-node="日本 01"]')
      expect(selected.classes()).toContain('selected')
      expect(selected.get('[data-testid="node-select-日本 01"]').attributes('aria-pressed')).toBe('true')

      await wrapper.get('[data-testid="node-search"]').setValue('香港')
      expect(wrapper.find('[data-group-card="节点选择"] [data-node="日本 01"]').exists()).toBe(false)

      await wrapper.get('[data-testid="locate-active-node"]').trigger('click')
      await flushPromises()
      expect((wrapper.get('[data-testid="node-search"]').element as HTMLInputElement).value).toBe('')
      const located = wrapper.get('[data-group-card="节点选择"] [data-node="日本 01"]')
      expect(located.classes()).toContain('located')

      vi.advanceTimersByTime(1700)
      await flushPromises()
      expect(wrapper.get('[data-group-card="节点选择"] [data-node="日本 01"]').classes()).not.toContain('located')
    } finally {
      vi.useRealTimers()
    }
  })

  it('only offers disconnected speed tests when the backend can start a probe kernel', async () => {
    const { wrapper, store } = await mountProxies()
    store.snapshot.value = { ...store.snapshot.value, connected: false, kernel_running: false, offline_node_test: true }
    await flushPromises()
    expect(wrapper.get('[data-testid="test-all"]').classes()).toContain('ghost')
    expect(wrapper.get('[data-testid="proxies-connect-bar"]').text()).toContain('测速可用')
    expect(wrapper.get('[data-testid="test-group-节点选择"]').attributes('disabled')).toBeUndefined()
    expect(wrapper.get('[data-testid="test-node-香港 01"]').attributes('disabled')).toBeUndefined()

    store.snapshot.value = { ...store.snapshot.value, offline_node_test: false }
    await flushPromises()
    expect(wrapper.find('[data-testid="test-all"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="proxies-connect-bar"]').text()).toContain('连接后即可测速')
    expect(wrapper.get('[data-testid="test-group-节点选择"]').attributes('disabled')).toBeDefined()
    expect(wrapper.get('[data-testid="test-node-香港 01"]').attributes('disabled')).toBeDefined()
    expect(wrapper.get('[data-testid="test-node-香港 01"]').attributes('title')).toBe('连接后才能测速')
  })

  it('shows speed test progress in place and lets the user cancel it', async () => {
    const { wrapper, store } = await mountProxies()
    const testAll = vi.spyOn(store, 'testAll').mockResolvedValue(undefined as never)
    await wrapper.get('[data-testid="test-all"]').trigger('click')
    expect(testAll).toHaveBeenCalledTimes(1)

    store.activeTest.value = { kind: 'group', group: '节点选择' }
    store.busy.testAll = true
    store.testProgress.value = { tested: 2, total: 5 }
    await flushPromises()
    expect(wrapper.get('[data-testid="test-progress"]').text()).toContain('2/5')
    expect(wrapper.get('[data-group-card="节点选择"] [data-testid="group-test-progress"]').text()).toContain('2/5')
    const fill = wrapper.get('[data-testid="proxy-toolbar"] .test-progress-fill').element as HTMLElement
    expect(fill.style.width).toBe('40%')
    expect(wrapper.find('[data-testid="test-all"]').exists()).toBe(false)

    const cancel = vi.spyOn(store, 'cancelNodeTest').mockResolvedValue(true)
    await wrapper.get('[data-testid="cancel-node-test"]').trigger('click')
    expect(cancel).toHaveBeenCalledTimes(1)
  })

  it('keeps the desktop toolbar to search, filter and locate with an inline filter drawer', async () => {
    const { wrapper } = await mountProxies()
    const toolbar = wrapper.get('[data-testid="proxy-toolbar"]')
    expect(toolbar.find('[data-testid="node-search"]').exists()).toBe(true)
    expect(toolbar.find('[data-testid="toggle-proxy-filters"]').exists()).toBe(true)
    expect(toolbar.find('[data-testid="locate-active-node"]').exists()).toBe(true)
    expect(toolbar.find('[data-testid="group-jump-bar"]').exists()).toBe(true)

    await toolbar.get('[data-testid="toggle-proxy-filters"]').trigger('click')
    const drawer = toolbar.get('[data-testid="proxy-filter-drawer"]')
    expect(drawer.classes()).not.toContain('sheet')
    expect(document.querySelector('[role="dialog"][aria-modal="true"]')).toBeNull()
  })

  it('opens phone filters in the shared Modal sheet that closes from Done, the backdrop, Escape, a swipe down or system back', async () => {
    const { wrapper } = await mountProxies(true)
    const toolbar = wrapper.get('[data-testid="proxy-toolbar"]')
    const options = toolbar.get('[data-testid="toggle-options"]')
    expect(options.attributes('aria-expanded')).toBe('false')
    const body = () => new DOMWrapper(document.body)

    const open = async () => {
      await options.trigger('click')
      await flushPromises()
      const dialog = body().get('[role="dialog"][aria-modal="true"]')
      expect(dialog.attributes('data-detent')).toBe('medium')
      const sheet = dialog.get('[data-testid="proxy-filter-drawer"]')
      expect(sheet.classes()).toContain('sheet')
      // Rendered through the shared Modal, outside the sticky toolbar.
      expect(toolbar.find('[data-testid="proxy-filter-drawer"]').exists()).toBe(false)
      expect(dialog.get('.modal-head h2').text()).toBe('筛选')
      expect(sheet.find('[data-testid="proxy-sort"]').exists()).toBe(true)
      expect(sheet.find('[data-testid="proxy-region-filters"]').exists()).toBe(true)
      return dialog
    }
    const closed = async () => {
      await flushPromises()
      expect(document.querySelector('[data-testid="proxy-filter-drawer"]')).toBeNull()
      expect(options.attributes('aria-expanded')).toBe('false')
    }

    const dialog = await open()
    await dialog.get('[data-testid="close-proxy-filters"]').trigger('click')
    await closed()

    await open()
    await body().get('.overlay').trigger('mousedown')
    await closed()

    // Focus stays trapped inside the sheet: Tab from the last control wraps to the first.
    const trapped = await open()
    const focusable = trapped.element.querySelectorAll<HTMLElement>('button:not([disabled])')
    const last = focusable[focusable.length - 1]!
    last.focus()
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }))
    expect(document.activeElement).toBe(focusable[0])
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
    await closed()

    // Swipe down on the sheet header dismisses it like every other bottom sheet.
    document.documentElement.classList.add('compact')
    try {
      const swiped = await open()
      const head = swiped.get('.modal-head').element
      const touch = (type: string, y: number) => {
        const event = new Event(type, { bubbles: true, cancelable: true }) as Event & { touches: { clientX: number; clientY: number }[] }
        Object.defineProperty(event, 'touches', { value: type === 'touchend' ? [] : [{ clientX: 100, clientY: y }] })
        head.dispatchEvent(event)
      }
      touch('touchstart', 100)
      touch('touchmove', 140)
      touch('touchmove', 260)
      touch('touchend', 260)
      await closed()
    } finally {
      document.documentElement.classList.remove('compact')
    }

    await open()
    expect(closeTopLayer()).toBe(true)
    await closed()
    expect(closeTopLayer()).toBe(false)

    // A filter chosen in the sheet stays visible as a removable pill once it closes.
    const withFilter = await open()
    await withFilter.get('[data-testid="hide-failed-nodes"]').trigger('click')
    await withFilter.get('[data-testid="close-proxy-filters"]').trigger('click')
    await closed()
    expect(toolbar.find('[data-testid="active-hide-failed-pill"]').exists()).toBe(true)
  })

  it('never restores a phone filter sheet left open on a previous visit', async () => {
    localStorage.setItem('billow:proxy-options-open', 'true')
    const { wrapper } = await mountProxies(true)
    expect(wrapper.find('[data-testid="proxy-filter-drawer"]').exists()).toBe(false)
  })

  it('renders exit-first ChainPath headers with fold enabled and expandable relay details', async () => {
    const store = createStore(createDemoBackend())
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      active_id: 'demo',
      node_catalog: [
        {
          name: '节点选择',
          kind: 'manual',
          group_type: 'select',
          now: '落地 01',
          sort: 'default',
          pinnable: false,
          fixed: null,
          hidden: false,
          icon: null,
          nodes: [
            {
              name: '落地 01',
              node_type: 'vless',
              tags: ['UDP', 'chained'],
              dialer_proxy: '中转 01',
              selected: true,
              delay_ms: 95,
              failed: false,
            },
          ],
        },
      ],
    }
    const wrapper = mount(ProxiesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    const head = wrapper.get('[data-group-card="节点选择"] .group-head')
    // Exit-first fold container is active on both desktop and compact so @container rules govern legibility.
    expect(head.find('.group-now .chain-box').exists()).toBe(true)
    expect(head.get('.group-now .chain-exit').text()).toContain('落地 01')
    const relayBadge = head.get('[data-testid="chain-relay-badge"]')
    expect(relayBadge.text()).toBe('链式')

    await relayBadge.trigger('click')
    await flushPromises()
    const detail = document.body.querySelector<HTMLElement>('[data-testid="chain-detail"]')
    expect(detail).not.toBeNull()
    expect(detail!.textContent).toContain('中转 01')
    expect(detail!.textContent).toContain('落地 01')
    // Expanding chain details must not toggle the group card closed.
    expect(wrapper.get('[data-group-card="节点选择"]').classes()).toContain('open')
  })

  it('keeps proxies styling isolated from shared tokens, palettes, and base sheets', () => {
    const shared = ['src/styles/tokens.css', 'src/styles/palettes.css', 'src/styles/base.css']
      .map((file) => readFileSync(resolve(process.cwd(), file), 'utf8'))
      .join('\n')
    expect(shared).not.toMatch(/\.page\.proxies|\.proxies-toolbar|\.group-toggle|\.nodes[\s.:{]/)
  })

  it('keeps desktop auto/smart group cues flush beside ChainPath and strips box fill from chained node metadata', () => {
    const proxiesVue = readFileSync(resolve(process.cwd(), 'src/views/ProxiesView.vue'), 'utf8')
    const sharedCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')
    expect(proxiesVue).toMatch(/\.shell:not\(\.compact\)\s+\.page\.proxies\s+\.group-now\s*\{[^}]*container-type:\s*inline-size;/)
    expect(proxiesVue).toMatch(/\.shell:not\(\.compact\)\s+\.page\.proxies\s+\.group-now\s+\.chain-box\s*\{[^}]*flex:\s*0 1 auto;[^}]*container-type:\s*normal;/)
    expect(proxiesVue).toMatch(/\.page\.proxies\s+\.node-tag\.chained\s*\{[^}]*background:\s*transparent;/)
    expect(sharedCss).toMatch(/\.node-tag\.chained\s*\{[^}]*background:\s*transparent;/)
  })

  it('de-crowds group headers, upgrades selected node cues, and provides compliant mobile touch targets', () => {
    const proxiesVue = readFileSync(resolve(process.cwd(), 'src/views/ProxiesView.vue'), 'utf8')
    expect(proxiesVue).not.toContain('var(--hero-glow)')
    expect(proxiesVue).toMatch(/\.shell:not\(\.compact\)\s+\.page\.proxies\s+\.group-name\s*\{[^}]*max-width:\s*52%;/)
    expect(proxiesVue).toMatch(/\.page\.proxies\s+\.node\.selected::before\s*\{[^}]*width:\s*3px;/)
    // Compact interactive controls expand effective touch hit areas without breaking ProxyNodeGrid NODE_ROW height.
    expect(proxiesVue).toMatch(/\.compact\s+\.page\.proxies\s+\.node-fav::after\s*\{[^}]*position:\s*absolute;/)
    expect(proxiesVue).toMatch(/\.compact\s+\.page\.proxies\s+\.node-insecure::after\s*\{[^}]*position:\s*absolute;/)
    expect(proxiesVue).toMatch(/\.compact\s+\.page\.proxies\s+\.group-pin::after,\s*\.compact\s+\.page\.proxies\s+\.group-test::after\s*\{/)
    expect(proxiesVue).toMatch(/\.compact\s+\.page\.proxies\s+\.node\s+\.delay::after\s*\{[^}]*position:\s*absolute;/)
    // Compact group headers give row 2 full card width (no clipped chain badge/exit) and place bottom pills in a non-overlapping flex row.
    expect(proxiesVue).toMatch(/\.compact\s+\.page\.proxies\s+\.group-toggle\s*\{[^}]*width:\s*100%;/)
    expect(proxiesVue).toMatch(/\.compact\s+\.page\.proxies\s+\.group-pill-actions\s*\{[^}]*display:\s*flex;[^}]*flex-wrap:\s*wrap;[^}]*gap:\s*6px;/)
    expect(proxiesVue).not.toMatch(/\.compact\s+\.page\.proxies\s+\.group-head:has\(\.group-unfix\)\s+\.group-retest-failed/)
    expect(proxiesVue).not.toMatch(/\.compact\s+\.page\.proxies\s+\.group-head:has\(\.group-unfix\)\s+\.group-fastest/)
    expect(proxiesVue).toMatch(/\.page\.proxies\s+\.proxies-toolbar\s*\{[^}]*background:\s*var\(--bg\);/)
  })

  it('omits redundant total count badge on compact mobile once health stats are shown', async () => {
    const { wrapper } = await mountProxies(true)
    const card = wrapper.get('[data-group-card="节点选择"]')
    expect(card.find('.group-health').exists()).toBe(true)
    expect(card.find('.group-count').exists()).toBe(false)
  })
})

describe('ProxiesView pin to Home (R4)', () => {
  afterEach(() => applyLocale('zh-CN'))

  for (const compact of [false, true]) {
    it(`toggles the Home pin from each group header (${compact ? 'phone' : 'desktop'})`, async () => {
      const { wrapper, store } = await mountProxies(compact)
      const toggle = vi.spyOn(store, 'toggleHomePinnedGroup')
      const pin = () => wrapper.get('[data-group-card="流媒体"] .group-head [data-testid="proxies-pin-group-流媒体"]')
      expect(wrapper.find('[data-testid="proxies-pin-group-节点选择"]').exists()).toBe(true)
      expect(pin().attributes('aria-pressed')).toBe('false')
      expect(pin().attributes('aria-label')).toBe('在首页置顶 流媒体')

      await pin().trigger('click')
      await flushPromises()
      expect(toggle).toHaveBeenCalledWith('流媒体')
      expect(store.homePinnedGroups.value).toEqual(['流媒体'])
      expect(pin().attributes('aria-pressed')).toBe('true')
      expect(pin().classes()).toContain('active')
      expect(pin().attributes('aria-label')).toBe('取消在首页置顶 流媒体')

      // External changes (Home, sync) are reflected in the header.
      store.setHomePinnedGroups([])
      await flushPromises()
      expect(pin().attributes('aria-pressed')).toBe('false')
    })
  }

  it('labels the pin in English', async () => {
    applyLocale('en')
    const { wrapper } = await mountProxies()
    const pin = wrapper.get('[data-testid="proxies-pin-group-OpenAI"]')
    expect(pin.attributes('aria-label')).toBe('Pin OpenAI to Home')
    expect(pin.attributes('title')).toBe('Pin to Home')
    await pin.trigger('click')
    await flushPromises()
    expect(pin.attributes('aria-label')).toBe('Unpin OpenAI from Home')
  })
})

describe('ProxiesView competitive parity enhancements (R2)', () => {
  it('offers per-group retest failed button only on groups with failed nodes and calls store.retestFailedNodes(group)', async () => {
    const { wrapper, store } = await mountProxies()
    // 节点选择 has 新加坡 01 failed; 流媒体 has no failed nodes
    const retestBtn = wrapper.find('[data-testid="retest-failed-group-节点选择"]')
    expect(retestBtn.exists()).toBe(true)
    expect(retestBtn.text()).toContain('重测失败')
    expect(wrapper.find('[data-testid="retest-failed-group-流媒体"]').exists()).toBe(false)

    const spy = vi.spyOn(store, 'retestFailedNodes').mockResolvedValue(undefined as never)
    await retestBtn.trigger('click')
    expect(spy).toHaveBeenCalledWith('节点选择')
  })

  it('hides auto strategy groups by default and reveals them via the show-auto-groups toggle', async () => {
    const store = createStore(createDemoBackend())
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      active_id: 'demo',
      node_catalog: [
        group('节点选择', '香港 01', [['香港 01', 80]]),
        {
          name: '自动选择',
          kind: 'auto',
          group_type: 'url-test',
          now: '香港 01',
          sort: 'default',
          pinnable: true,
          fixed: null,
          hidden: false,
          icon: null,
          nodes: [
            { name: '香港 01', node_type: 'vless', tags: ['UDP'], selected: true, delay_ms: 80, failed: false },
            { name: '日本 01', node_type: 'trojan', tags: ['UDP'], selected: false, delay_ms: 120, failed: false },
          ],
        },
      ],
    }
    const wrapper = mount(ProxiesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // Default off: auto group is hidden
    expect(wrapper.find('[data-group-card="自动选择"]').exists()).toBe(false)

    // Open filter drawer and enable show auto groups
    await wrapper.get('[data-testid="toggle-proxy-filters"]').trigger('click')
    await flushPromises()
    const toggle = wrapper.get('[data-testid="toggle-show-auto-groups"]')
    expect(toggle.attributes('aria-pressed')).toBe('false')
    await toggle.trigger('click')
    await flushPromises()
    expect(toggle.attributes('aria-pressed')).toBe('true')
    expect(wrapper.find('[data-group-card="自动选择"]').exists()).toBe(true)

    // Turn off again -> hides auto group
    await toggle.trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-group-card="自动选择"]').exists()).toBe(false)
  })

  it('opens node detail/share modal and bandwidth test from desktop context menu', async () => {
    const { wrapper, store } = await mountProxies(false)
    vi.spyOn(store.backend, 'nodeDetail').mockResolvedValue({
      name: '香港 01',
      protocol: 'vless',
      source: 'profile',
      provider: null,
      server: 'hk.example.com',
      port: 443,
      transport: 'tcp',
      tls: true,
      sni: 'hk.example.com',
      udp: true,
      dialer_proxy: null,
      tags: ['UDP'],
      insecure: [],
      fields: [{ key: 'uuid', value: 'secret-uuid', sensitive: true }],
      share_uri: 'vless://secret-uuid@hk.example.com:443#HK',
      share_unsupported_reason: null,
      has_sensitive_fields: true,
      stripped_keys: [],
      raw_yaml: 'name: 香港 01\ntype: vless',
    })

    await wrapper.get('[data-group-card="节点选择"] [data-node="香港 01"]').trigger('contextmenu')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="bandwidth"]')!.click()
    await flushPromises()
    expect(store.bandwidthTestRequest.value).toMatchObject({ node: '香港 01', label: '香港 01' })

    await wrapper.get('[data-group-card="节点选择"] [data-node="香港 01"]').trigger('contextmenu')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="detail"]')!.click()
    await vi.dynamicImportSettled()
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-detail-basic"]')).not.toBeNull()
    })
    expect(document.querySelector('[data-testid="node-field-uuid"]')?.textContent?.trim()).toBe('••••••••')
  })

  it('supports mobile anti-misclick long press and node action drawer with test, probe, bandwidth, detail, favorite and pin', async () => {
    vi.useFakeTimers()
    try {
      const store = createStore(createDemoBackend())
      store.snapshot.value = {
        ...store.snapshot.value,
        connected: true,
        kernel_running: true,
        active_id: 'demo',
        settings: { ...store.snapshot.value.settings, node_probe: true },
        node_catalog: [
          {
            name: '自动选择',
            kind: 'auto',
            group_type: 'url-test',
            now: '香港 01',
            sort: 'default',
            pinnable: true,
            fixed: null,
            hidden: false,
            icon: null,
            nodes: [
              { name: '香港 01', node_type: 'vless', tags: ['UDP'], selected: true, delay_ms: 80, failed: false },
              { name: '日本 01', node_type: 'trojan', tags: ['UDP'], selected: false, delay_ms: 120, failed: false },
            ],
          },
        ],
      }
      const wrapper = mount(ProxiesView, {
        attachTo: document.body,
        props: { compact: true },
        global: { provide: { [STORE]: store } },
      })
      cleanups.push(() => {
        wrapper.unmount()
        store.stop()
      })
      await flushPromises()

      const nodeCard = wrapper.get('[data-group-card="自动选择"] [data-node="日本 01"]')

      // Dragging >10px cancels long press (anti-misclick while scrolling)
      await nodeCard.trigger('pointerdown', { button: 0, pointerType: 'touch', clientX: 50, clientY: 100 })
      await nodeCard.trigger('pointermove', { clientX: 50, clientY: 120 })
      await vi.advanceTimersByTimeAsync(600)
      expect(document.querySelector('[data-testid="mobile-node-sheet"]')).toBeNull()

      // Holding still for 480ms opens mobile node action sheet
      await nodeCard.trigger('pointerdown', { button: 0, pointerType: 'touch', clientX: 50, clientY: 100 })
      await vi.advanceTimersByTimeAsync(500)
      await flushPromises()
      expect(document.querySelector('[data-testid="mobile-node-sheet"]')).not.toBeNull()
      expect(document.querySelector('[data-testid="mobile-sheet-pin"]')).not.toBeNull()
      expect(document.querySelector('[data-testid="mobile-sheet-test"]')).not.toBeNull()
      expect(document.querySelector('[data-testid="mobile-sheet-probe"]')).not.toBeNull()
      expect(document.querySelector('[data-testid="mobile-sheet-bandwidth"]')).not.toBeNull()
      expect(document.querySelector('[data-testid="mobile-sheet-detail"]')).not.toBeNull()

      // Trigger probe from mobile action sheet
      document.querySelector<HTMLButtonElement>('[data-testid="mobile-sheet-probe"]')!.click()
      await flushPromises()
      expect(store.networkCheck.value).toMatchObject({ tab: 'services', nodes: ['日本 01'], label: '日本 01' })

      // Lightweight trigger button also opens mobile action sheet and supports favorite + pin
      await wrapper.get('[data-testid="node-actions-日本 01"]').trigger('click')
      await flushPromises()
      document.querySelector<HTMLButtonElement>('[data-testid="mobile-sheet-favorite"]')!.click()
      await flushPromises()
      expect(store.isFavoriteNode('自动选择', '日本 01')).toBe(true)

      const selectSpy = vi.spyOn(store, 'selectNode').mockResolvedValue(undefined as never)
      await wrapper.get('[data-testid="node-actions-日本 01"]').trigger('click')
      await flushPromises()
      document.querySelector<HTMLButtonElement>('[data-testid="mobile-sheet-pin"]')!.click()
      await flushPromises()
      expect(selectSpy).toHaveBeenCalledWith('自动选择', '日本 01')

      // Holding > 830ms before releasing still suppresses the trailing click (no accidental node switch)
      selectSpy.mockClear()
      await nodeCard.trigger('pointerdown', { button: 0, pointerType: 'touch', clientX: 50, clientY: 100 })
      await vi.advanceTimersByTimeAsync(1200)
      await flushPromises()
      expect(document.querySelector('[data-testid="mobile-node-sheet"]')).not.toBeNull()
      await nodeCard.trigger('pointerup')
      await wrapper.get('[data-testid="node-select-日本 01"]').trigger('click')
      await flushPromises()
      expect(selectSpy).not.toHaveBeenCalled()

      // After the post-release suppression window clears, a normal tap selects the node
      await vi.advanceTimersByTimeAsync(400)
      await wrapper.get('[data-testid="node-select-日本 01"]').trigger('click')
      await flushPromises()
      expect(selectSpy).toHaveBeenCalledWith('自动选择', '日本 01')
    } finally {
      vi.useRealTimers()
    }
  })

  it('keeps per-group retest-failed button visible with unfiltered count when hideFailed is enabled (R2)', async () => {
    const store = createStore(createDemoBackend())
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      active_id: 'demo',
      node_catalog: [
        group('节点选择', '日本 01', [
          ['香港 01', 80],
          ['日本 01', 120],
          ['新加坡 01', null, true],
          ['德国 01', null, true],
        ]),
      ],
    }
    const wrapper = mount(ProxiesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    expect(wrapper.get('[data-testid="retest-failed-group-节点选择"]').text()).toContain('2')

    // Enable hideFailed -> both failed nodes are filtered out of the visible list,
    // yet the group header retest-failed button must still show the full catalog failed count (2).
    await wrapper.get('[data-testid="toggle-proxy-filters"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="hide-failed-nodes"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-group-card="节点选择"] [data-node="新加坡 01"]').exists()).toBe(false)
    expect(wrapper.find('[data-group-card="节点选择"] [data-node="德国 01"]').exists()).toBe(false)
    const retestBtn = wrapper.find('[data-testid="retest-failed-group-节点选择"]')
    expect(retestBtn.exists()).toBe(true)
    expect(retestBtn.text()).toContain('2')

    const spy = vi.spyOn(store, 'retestFailedNodes').mockResolvedValue(undefined as never)
    await retestBtn.trigger('click')
    expect(spy).toHaveBeenCalledWith('节点选择')
  })

  it('renders compact group-head pill actions in a single non-overlapping flex container across ZH and EN (R2)', async () => {
    const store = createStore(createDemoBackend())
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      active_id: 'demo',
      node_catalog: [
        {
          name: '节点选择',
          kind: 'manual',
          group_type: 'select',
          now: '日本 01',
          sort: 'default',
          pinnable: false,
          fixed: '日本 01',
          hidden: false,
          icon: null,
          nodes: [
            { name: '香港 01', node_type: 'vless', tags: ['UDP'], selected: false, delay_ms: 45, failed: false },
            { name: '日本 01', node_type: 'trojan', tags: ['UDP'], selected: true, delay_ms: 190, failed: false },
            { name: '新加坡 01', node_type: 'vless', tags: ['UDP'], selected: false, delay_ms: null, failed: true },
          ],
        },
        {
          name: '自动选择',
          kind: 'auto',
          group_type: 'url-test',
          now: '日本 01',
          sort: 'default',
          pinnable: true,
          fixed: '日本 01',
          hidden: false,
          icon: null,
          nodes: [
            { name: '香港 01', node_type: 'vless', tags: ['UDP'], selected: false, delay_ms: 45, failed: false },
            { name: '日本 01', node_type: 'trojan', tags: ['UDP'], selected: true, delay_ms: 190, failed: false },
            { name: '新加坡 01', node_type: 'vless', tags: ['UDP'], selected: false, delay_ms: null, failed: true },
          ],
        },
      ],
    }
    const wrapper = mount(ProxiesView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
      applyLocale('zh-CN')
    })
    await flushPromises()

    // Reveal the auto group via the filter sheet so both manual (3-pill stress) and pinned auto group are mounted
    await wrapper.get('[data-testid="toggle-options"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="toggle-show-auto-groups"]')!.click()
    document.querySelector<HTMLButtonElement>('[data-testid="close-proxy-filters"]')!.click()
    await flushPromises()

    // Collapsed auto group stays a clean 2-row card without rendering group-pill-actions as a 3rd row.
    expect(wrapper.find('[data-testid="group-pill-actions-自动选择"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="retest-failed-group-自动选择"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="unfix-group-自动选择"]').exists()).toBe(false)

    // Expanding the group reveals its compact action bar cleanly.
    await wrapper.get('[data-testid="group-toggle-自动选择"]').trigger('click')
    await flushPromises()

    for (const locale of ['zh-CN', 'en'] as const) {
      applyLocale(locale)
      await flushPromises()

      // 3-pill combination on expanded card: retest-failed + fastest + unfix live in the flex container outside .group-toggle
      const manualHead = wrapper.get('[data-group-card="节点选择"] .group-head')
      const manualRow = manualHead.get('[data-testid="group-pill-actions-节点选择"]')
      expect(manualRow.classes()).toContain('group-pill-actions')
      expect(manualRow.find('[data-testid="retest-failed-group-节点选择"]').exists()).toBe(true)
      expect(manualRow.find('[data-testid="pick-fastest-节点选择"]').exists()).toBe(true)
      expect(manualRow.find('[data-testid="unfix-group-节点选择"]').exists()).toBe(true)
      expect(manualHead.get('.group-toggle').find('.group-pill-actions').exists()).toBe(false)

      // Expanded pinned auto group with failed nodes: retest-failed + unfix live together in the flex container
      const autoHead = wrapper.get('[data-group-card="自动选择"] .group-head')
      const autoRow = autoHead.get('[data-testid="group-pill-actions-自动选择"]')
      expect(autoRow.find('[data-testid="retest-failed-group-自动选择"]').exists()).toBe(true)
      expect(autoRow.find('[data-testid="unfix-group-自动选择"]').exists()).toBe(true)
      expect(autoHead.get('.group-toggle').find('.group-pill-actions').exists()).toBe(false)
    }

    // Collapsing a manual group hides its group-pill-actions row again.
    await wrapper.get('[data-testid="group-toggle-节点选择"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="group-pill-actions-节点选择"]').exists()).toBe(false)
  })

  it('hides group-pill-actions on collapsed desktop cards and keeps unpinned group-pin visually quieter (R5)', async () => {
    const { wrapper } = await mountProxies(false)
    // Open card (节点选择) shows its pill actions; collapsing it hides them cleanly.
    expect(wrapper.find('[data-testid="group-pill-actions-节点选择"]').exists()).toBe(true)
    await wrapper.get('[data-testid="group-toggle-节点选择"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="group-pill-actions-节点选择"]').exists()).toBe(false)

    // Re-expanding brings all pill actions back.
    await wrapper.get('[data-testid="group-toggle-节点选择"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="group-pill-actions-节点选择"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="retest-failed-group-节点选择"]').exists()).toBe(true)

    const proxiesVue = readFileSync(resolve(process.cwd(), 'src/views/ProxiesView.vue'), 'utf8')
    expect(proxiesVue).toMatch(/\.page\.proxies\s+\.group-pin\s*\{[^}]*opacity:\s*0\.45;/)
    expect(proxiesVue).toMatch(/\.page\.proxies\s+\.group-pin\.active\s*\{[^}]*opacity:\s*1;/)
  })
})
