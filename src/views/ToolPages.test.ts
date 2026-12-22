import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Component } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import AppsView from './AppsView.vue'
import ConnectionsView from './ConnectionsView.vue'
import LogsView from './LogsView.vue'
import ResourcesView from './ResourcesView.vue'
import RulesView from './RulesView.vue'
import ToolsView from './ToolsView.vue'

type Store = ReturnType<typeof createStore>

const settle = async (ms = 0) => {
  await new Promise((resolve) => setTimeout(resolve, ms))
  await flushPromises()
}

const mounted: { wrapper: VueWrapper; store: Store }[] = []

afterEach(() => {
  for (const { wrapper, store } of mounted.splice(0)) {
    wrapper.unmount()
    store.stop()
  }
  document.body.innerHTML = ''
  document.documentElement.classList.remove('compact')
  localStorage.clear()
})

async function mountPage(view: Component, options: { connected?: boolean; os?: string; compact?: boolean } = {}) {
  const backend = createDemoBackend(options.os ? { os: options.os } : {})
  const store = createStore(backend)
  store.start()
  await settle()
  if (options.connected) {
    await store.connect()
    await settle(50)
  }
  if (options.compact) document.documentElement.classList.add('compact')
  const wrapper = mount(view, {
    props: { compact: Boolean(options.compact) },
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  mounted.push({ wrapper, store })
  await settle(200)
  return { wrapper, store, backend }
}

const PAGES: { name: string; view: Component; title: string; os?: string; menu: boolean }[] = [
  { name: 'connections', view: ConnectionsView, title: '连接', menu: true },
  { name: 'rules', view: RulesView, title: '规则', menu: true },
  { name: 'resources', view: ResourcesView, title: '资源', menu: false },
  { name: 'logs', view: LogsView, title: '日志', menu: true },
  { name: 'apps', view: AppsView, title: '应用访问控制', os: 'android', menu: true },
]

describe('tool pages share one large title + PageToolbar structure (R6)', () => {
  for (const page of PAGES) {
    for (const compact of [false, true]) {
      it(`${page.name} (${compact ? 'phone' : 'desktop'}) renders the large title, shared toolbar and its ··· menu`, async () => {
        const { wrapper } = await mountPage(page.view, { connected: true, os: page.os, compact })
        expect(wrapper.get('.large-title-header h1').text()).toBe(page.title)
        const toolbar = wrapper.get('.page-toolbar')
        expect(toolbar.find('input[data-page-search]').exists()).toBe(true)
        // No page keeps its own copy of the search field or header "···" anchor.
        expect(wrapper.findAll('.page-toolbar').length).toBe(1)
        expect(wrapper.find('header .menu-anchor').exists()).toBe(false)
        expect(wrapper.find('.search-kbd').exists()).toBe(false)
        expect(toolbar.find('[data-testid="page-toolbar-more"]').exists()).toBe(page.menu)
        if (page.menu) {
          await toolbar.get('[data-testid="page-toolbar-more"]').trigger('click')
          await flushPromises()
          expect(document.body.querySelector('[role="menu"]')).not.toBeNull()
        }
      })
    }
  }

  it('highlights search hits with one shared <mark> renderer and shows the match count', async () => {
    const { wrapper } = await mountPage(RulesView, { connected: true })
    await settle(100)
    const input = wrapper.get('.page-toolbar input[type="search"]')
    await input.setValue('openai')
    await flushPromises()
    expect(wrapper.findAll('[data-testid="rule-row"] mark').some((mark) => mark.text().toLowerCase() === 'openai')).toBe(true)
    expect(wrapper.get('.page-toolbar-count').text()).toMatch(/^\d+ \/ \d+$/)
    await wrapper.get('.page-toolbar .search button.icon-btn').trigger('click')
    expect((input.element as HTMLInputElement).value).toBe('')
    expect(wrapper.find('[data-testid="rule-row"] mark').exists()).toBe(false)
  })

  it('keeps the connections scroll position and selected row while the list refreshes rapidly', async () => {
    const { wrapper, store } = await mountPage(ConnectionsView, { connected: true })
    await settle(100)
    const rows = wrapper.findAll('[data-testid="connection-row"]')
    expect(rows.length).toBeGreaterThan(2)
    const target = rows[1]!
    const id = target.attributes('data-connection-id')
    await target.trigger('click')
    await flushPromises()
    const scroller = wrapper.get('[data-testid="connection-scroll"]').element as HTMLElement
    scroller.scrollTop = 40
    for (let i = 0; i < 6; i += 1) {
      await store.refresh()
      await settle(5)
    }
    expect(scroller.scrollTop).toBe(40)
    // Demo connections churn: a still-open connection keeps its selection, a closed one keeps the detail open as "disconnected".
    if (store.snapshot.value.connections.some((row) => row.id === id)) {
      const selected = wrapper.get('[data-testid="connection-row"][aria-selected="true"]')
      expect(selected.attributes('data-connection-id')).toBe(id)
    } else {
      expect(document.body.querySelector('[data-testid="detail-disconnected"]')).not.toBeNull()
    }
  })

  it('asks for confirmation before closing every connection or clearing logs', async () => {
    const conn = await mountPage(ConnectionsView, { connected: true })
    await settle(100)
    const close = vi.spyOn(conn.backend, 'closeConnections')
    await conn.wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    ;(document.body.querySelector('[data-testid="disconnect-all"]') as HTMLElement).click()
    await flushPromises()
    expect(close).not.toHaveBeenCalled()
    expect(document.body.querySelector('[data-testid="confirm-disconnect-all"]')).not.toBeNull()

    const logs = await mountPage(LogsView, { connected: true })
    await settle(50)
    const clearLogs = vi.spyOn(logs.backend, 'clearLogs')
    await logs.wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    ;(document.body.querySelector('[data-testid="clear-logs"]') as HTMLElement).click()
    await flushPromises()
    expect(clearLogs).not.toHaveBeenCalled()
    expect(document.body.querySelector('[data-testid="confirm-clear-logs"]')).not.toBeNull()
  })

  it('keeps mobile ConnectionsView toolbar to one segmented bar + filter sheet and desktop table full-width fluid', async () => {
    const mobile = await mountPage(ConnectionsView, { connected: true, compact: true })
    const toolbar = mobile.wrapper.get('.page-toolbar')
    expect(toolbar.findAll('[role="radiogroup"]')).toHaveLength(1)
    expect(toolbar.find('[data-testid="connection-tab"]').exists()).toBe(true)
    expect(toolbar.find('[data-testid="connection-sort"]').exists()).toBe(true)
    expect(toolbar.find('[data-testid="toggle-conn-filters"]').exists()).toBe(true)
    await toolbar.get('[data-testid="toggle-conn-filters"]').trigger('click')
    await flushPromises()
    expect(document.body.querySelector('[data-testid="conn-filter-drawer"] [data-testid="connection-view-mode"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="conn-filter-drawer"] [data-testid="connection-route-filter"]')).not.toBeNull()

    const desktop = await mountPage(ConnectionsView, { connected: true, compact: false })
    expect(desktop.wrapper.find('.conn-table th.col-host').exists()).toBe(true)
    expect(desktop.wrapper.find('.conn-table colgroup col').attributes('style') ?? '').not.toContain('px')
    expect(desktop.wrapper.find('.conn-toolbar [data-testid="page-toolbar-more"]').exists()).toBe(true)
  })

  it('renders clean compact mobile log rows without inline menus while preserving desktop row actions', async () => {
    const mobile = await mountPage(LogsView, { connected: true, compact: true })
    await settle(80)
    expect(mobile.wrapper.findAll('.log-line').length).toBeGreaterThan(0)
    expect(mobile.wrapper.find('[data-testid="log-line-more"]').exists()).toBe(false)
    expect(mobile.wrapper.find('[data-testid="copy-log-line"]').exists()).toBe(false)
    expect(mobile.wrapper.find('.log-compact-chevron').exists()).toBe(true)

    await mobile.wrapper.get('.log-line').trigger('click')
    await flushPromises()
    expect(document.body.querySelector('[data-testid="log-detail-body"]')).not.toBeNull()

    const desktop = await mountPage(LogsView, { connected: true, compact: false })
    await settle(80)
    expect(desktop.wrapper.findAll('[data-testid="copy-log-line"]').length).toBeGreaterThan(0)
    expect(desktop.wrapper.findAll('[data-testid="log-line-more"]').length).toBeGreaterThan(0)
  })

  it('exposes on-demand bandwidth test entry in ToolsView and triggers store.openBandwidthTest (R8)', async () => {
    const { wrapper, store } = await mountPage(ToolsView, { connected: true, compact: true })
    const btn = wrapper.get('[data-testid="tool-bandwidth-test"]')
    expect(btn.text()).toContain('带宽测速')
    expect(store.bandwidthTestRequest.value).toBeNull()
    await btn.trigger('click')
    await flushPromises()
    expect(store.bandwidthTestRequest.value).toMatchObject({ node: null })
  })
})

describe('tool pages while disconnected and the logs toolbar (R5)', () => {
  const DISCONNECTED: { name: string; view: Component }[] = [
    { name: 'connections', view: ConnectionsView },
    { name: 'rules', view: RulesView },
    { name: 'resources', view: ResourcesView },
    { name: 'logs', view: LogsView },
  ]
  for (const page of DISCONNECTED) {
    for (const compact of [false, true]) {
      it(`${page.name} (${compact ? 'phone' : 'desktop'}) shows one solid primary (connect) in a compact empty state`, async () => {
        const { wrapper, store } = await mountPage(page.view, { compact })
        expect(store.snapshot.value.connected).toBe(false)
        const primaries = wrapper.findAll('.btn.primary').filter((button) => !button.element.closest('[hidden]'))
        expect(primaries.map((button) => button.attributes('data-testid'))).toEqual([
          page.name === 'logs' ? 'logs-empty-connect' : 'empty-connect',
        ])
        const empty = wrapper.get('.empty-state')
        expect(empty.classes()).toContain('compact')
        expect(empty.classes()).toContain('unavailable')
        // The logs card shrinks to the empty state instead of a full-height blank panel.
        if (page.name === 'logs') expect(wrapper.get('[data-testid="log-card"]').classes()).toContain('is-idle')
      })
    }
  }

  it('keeps 编辑分流规则 as a secondary action on the disconnected rules page', async () => {
    const { wrapper } = await mountPage(RulesView)
    const edit = wrapper.get('[data-testid="empty-open-visual-rules"]')
    expect(edit.text()).toContain('编辑分流规则')
    expect(edit.classes()).not.toContain('primary')
  })

  it('names the combined filter 警告与错误, sets it apart from single levels and calls the select 内核输出级别', async () => {
    const matchMedia = vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({
      matches: false, media: query, onchange: null,
      addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
    }) as MediaQueryList)
    const { wrapper } = await mountPage(LogsView, { connected: true })
    const segments = wrapper.findAll('.log-level-filter .segment')
    expect(segments.map((item) => item.attributes('data-value'))).toEqual(['all', 'issues', 'debug', 'info', 'warning', 'error'])
    expect(segments[1]!.text()).toContain('警告与错误')
    expect(wrapper.text()).not.toMatch(/异常 \d/)
    expect(wrapper.get('[data-testid="runtime-log-level-label"]').text()).toBe('内核输出级别')
    expect(wrapper.find('[data-testid="runtime-log-level-help"]').attributes('aria-label')).toContain('筛选只影响当前显示')
    expect(wrapper.find('[data-testid="runtime-log-level-select"]').exists()).toBe(true)
    await wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    expect(document.body.querySelector('[data-testid="runtime-log-level-menu"]')).toBeNull()
    matchMedia.mockRestore()
  })

  it.each([
    ['narrow desktop (≤1100px)', false, true],
    ['phone', true, false],
  ])('folds the kernel output level into ··· on %s and changes it from there', async (_label, compact, narrow) => {
    const matchMedia = vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({
      matches: narrow && query.includes('1100px'), media: query, onchange: null,
      addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
    }) as MediaQueryList)
    const { wrapper, store } = await mountPage(LogsView, { connected: true, compact })
    expect(wrapper.find('[data-testid="runtime-log-level-select"]').exists()).toBe(false)
    expect(wrapper.find('.log-runtime-level').exists()).toBe(false)
    const setLevel = vi.spyOn(store, 'setRuntimeLogLevel')
    await wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    const entry = document.body.querySelector<HTMLElement>('[data-testid="runtime-log-level-menu"]')!
    expect(entry.textContent).toContain('内核输出级别')
    entry.click()
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="runtime-log-level-option-warning"]')!.click()
    await settle(50)
    expect(setLevel).toHaveBeenCalledWith('warning')
    matchMedia.mockRestore()
  })

  it('trims zero warning/error subtitle noise in LogsView and flattens nested borders in tools.css (R5)', async () => {
    const { readFileSync } = await import('node:fs')
    const { resolve } = await import('node:path')
    const toolsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/tools.css'), 'utf8')
    expect(toolsCss).toMatch(/\.conn-filter-drawer\s*\{[^}]*box-shadow:\s*none;/)
    expect(toolsCss).toMatch(/\.conn-stat-item\s*\{[^}]*border:\s*0;/)
    expect(toolsCss).toMatch(/\.conn-rule-box\s*\{[^}]*border:\s*0;/)

    const { wrapper, store } = await mountPage(LogsView, { connected: true })
    store.snapshot.value = {
      ...store.snapshot.value,
      logs: [{ level: 'info', message: 'all clear', time_ms: Date.now() }],
    }
    await flushPromises()
    const subtitle = wrapper.get('.large-title-header').text()
    expect(subtitle).not.toContain('0 警告')
    expect(subtitle).not.toContain('0 错误')

    store.snapshot.value = {
      ...store.snapshot.value,
      logs: [
        { level: 'info', message: 'all clear', time_ms: Date.now() },
        { level: 'warning', message: 'dns slow', time_ms: Date.now() },
      ],
    }
    await flushPromises()
    expect(wrapper.get('.large-title-header').text()).toContain('1 警告')
  })
})
