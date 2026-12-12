import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import type { PageId, Store } from './lib/store'
import type { ConnectionRow, LogLine } from './lib/types'

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
  await nextTick()
}

const mounted: { unmount: () => void }[] = []

async function mountApp(options: Parameters<typeof createDemoBackend>[0] = {}, width = 1200) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const wrapper = mount(App, { props: { backend, width }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(50)
  return { wrapper, backend }
}

type Wrapper = Awaited<ReturnType<typeof mountApp>>['wrapper']

function storeOf(wrapper: Wrapper): Store {
  return (wrapper.vm as unknown as { store: Store }).store
}

function body() {
  return new DOMWrapper(document.body)
}

async function connect(wrapper: Wrapper) {
  await wrapper.find('[data-testid="power"]').trigger('click')
  await settle(1500)
}

async function openPage(wrapper: Wrapper, page: PageId) {
  storeOf(wrapper).go(page)
  await settle(150)
}

function makeConnection(overrides: Partial<ConnectionRow> = {}): ConnectionRow {
  return {
    id: overrides.id ?? 'c-1',
    host: overrides.host ?? 'api.github.com',
    destination: overrides.destination ?? 'api.github.com:443',
    network: overrides.network ?? 'tcp',
    conn_type: overrides.conn_type ?? 'HTTPS',
    rule: overrides.rule ?? 'DOMAIN-SUFFIX',
    rule_payload: overrides.rule_payload ?? 'github.com',
    outbound: overrides.outbound ?? '节点选择',
    chains: overrides.chains ?? ['香港 01', '节点选择'],
    process: overrides.process ?? '/usr/bin/curl',
    source: overrides.source ?? '127.0.0.1:51234',
    upload: overrides.upload ?? 1024,
    download: overrides.download ?? 4096,
    start: overrides.start ?? new Date().toISOString(),
  }
}

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  localStorage.clear()
  document.body.innerHTML = ''
  vi.restoreAllMocks()
  vi.useRealTimers()
})

vi.setConfig({ testTimeout: 40_000 })

describe('Diagnostic tools polish (R1–R5)', () => {
  describe('R1: Connections page single-row toolbar, reject filter, quick filters & mobile menu', () => {
    it('supports REJECT route filter, quick filters, localStorage persistence & fallback, and reset', async () => {
      const { wrapper, backend } = await mountApp()
      const origState = backend.state.bind(backend)
      const customConns: ConnectionRow[] = [
        makeConnection({
          id: 'c-proxy',
          host: 'api.github.com',
          network: 'tcp',
          process: '/usr/bin/curl',
          chains: ['香港 01', '节点选择'],
          outbound: '节点选择',
        }),
        makeConnection({
          id: 'c-direct',
          host: 'mirrors.tuna.tsinghua.edu.cn',
          network: 'udp',
          process: '/usr/bin/chrome',
          chains: ['COMPATIBLE'],
          outbound: 'COMPATIBLE',
          rule: 'DOMAIN-SUFFIX',
          rule_payload: 'tsinghua.edu.cn',
        }),
        makeConnection({
          id: 'c-reject',
          host: 'ads.tracker.example',
          network: 'tcp',
          process: '/usr/bin/chrome',
          chains: ['REJECT-DROP'],
          outbound: 'REJECT-DROP',
          rule: 'DOMAIN-KEYWORD',
          rule_payload: 'tracker',
        }),
        makeConnection({
          id: 'c-pass-rule',
          host: 'blocked.example',
          network: 'tcp',
          chains: ['PASS-RULE', '局部规则'],
          outbound: '局部规则',
        }),
      ]
      backend.state = async () => ({
        ...(await origState()),
        connections: customConns,
        connection_total: customConns.length,
      })

      await connect(wrapper)
      await openPage(wrapper, 'connections')
      await storeOf(wrapper).refresh()
      await settle(100)

      await wrapper.find('[data-testid="connection-route-filter"] [data-value="reject"]').trigger('click')
      await settle(40)
      expect(wrapper.find('.connections .page-toolbar-count').text()).toBe('2/4')
      const rejected = wrapper.findAll('[data-testid="connection-row"]')
      expect(rejected).toHaveLength(2)
      const rejectedRows = rejected.map((row) => row.text()).join(' ')
      expect(rejectedRows).toContain('ads.tracker.example')
      expect(rejectedRows).toContain('blocked.example')

      await wrapper.find('[data-testid="connection-route-filter"] [data-value="direct"]').trigger('click')
      await settle(40)
      expect(wrapper.find('.connections .page-toolbar-count').text()).toBe('1/4')
      expect(wrapper.find('[data-testid="connection-row"]').text()).toContain('mirrors.tuna.tsinghua.edu.cn')

      // Reset clears route filter.
      await wrapper.find('[data-testid="reset-connection-toolbar"]').trigger('click')
      await settle(40)
      expect(wrapper.findAll('[data-testid="connection-row"]')).toHaveLength(4)

      // Quick filter drawer opens and persists to localStorage.
      expect(wrapper.find('[data-testid="conn-filter-drawer"]').exists()).toBe(false)
      await wrapper.find('[data-testid="toggle-conn-filters"]').trigger('click')
      await settle(30)
      expect(wrapper.find('[data-testid="conn-filter-drawer"]').exists()).toBe(true)
      expect(localStorage.getItem('billow:conn-filters-open')).toBe('true')

      // Protocol UDP chip + Top process chip combine cleanly.
      await wrapper.find('[data-testid="conn-filter-udp"]').trigger('click')
      await settle(30)
      expect(wrapper.find('.connections .page-toolbar-count').text()).toBe('1/4')
      expect(wrapper.find('[data-testid="conn-quick-filter-badge"]').text()).toBe('1')

      // Active transfer chip only visible on active tab, hidden on closed tab.
      expect(wrapper.find('[data-testid="conn-filter-active"]').exists()).toBe(true)
      await wrapper.find('[data-testid="connection-tab"] [data-value="closed"]').trigger('click')
      await settle(30)
      expect(wrapper.find('[data-testid="conn-filter-active"]').exists()).toBe(false)

      // Storage write failure degrades gracefully without throwing.
      const setItemSpy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new Error('quota exceeded')
      })
      await wrapper.find('[data-testid="toggle-conn-filters"]').trigger('click')
      await settle(30)
      expect(wrapper.find('[data-testid="conn-filter-drawer"]').exists()).toBe(false)
      setItemSpy.mockRestore()
    })

    it('renders mobile connection rule summary and card quick menu to jump to rule match tester', async () => {
      const { wrapper, backend } = await mountApp({}, 390)
      const origState = backend.state.bind(backend)
      const conns: ConnectionRow[] = [
        makeConnection({
          id: 'm-1',
          host: 'api.github.com',
          destination: 'api.github.com:443',
          process: '/usr/bin/curl',
          rule: 'DOMAIN-SUFFIX',
          rule_payload: 'github.com',
        }),
      ]
      backend.state = async () => ({
        ...(await origState()),
        connections: conns,
        connection_total: conns.length,
      })

      await connect(wrapper)
      await openPage(wrapper, 'connections')
      await storeOf(wrapper).refresh()
      await settle(100)

      expect(wrapper.find('[data-testid="connection-card-rule"]').text()).toContain('DOMAIN-SUFFIX')
      expect(wrapper.find('[data-testid="connection-card-rule"]').text()).toContain('github.com')

      await wrapper.find('[data-testid="conn-card-actions"]').trigger('click')
      await settle(40)
      const menuButtons = body().findAll('.context-menu button, [role="menuitem"]')
      const testRuleBtn = menuButtons.find((btn) => btn.text().includes('前往规则页匹配核验'))
      expect(testRuleBtn, 'mobile card menu should have rule match check action').toBeTruthy()
      await testRuleBtn!.trigger('click')
      await settle(200)

      // Navigated to Rules page and auto-ran match tester for api.github.com.
      expect(storeOf(wrapper).page.value).toBe('rules')
      expect(wrapper.find('[data-testid="rule-matcher-panel"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="rule-match-result"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="rule-match-summary"]').text()).toContain('api.github.com')
    })

    it('de-stacks mobile ConnectionsView (single title, top-bar pause & more, 1 primary segmented bar, filter sheet & 3-line cards)', async () => {
      const { wrapper, backend } = await mountApp({}, 390)
      const origState = backend.state.bind(backend)
      const conns: ConnectionRow[] = [
        makeConnection({
          id: 'm-proxy',
          host: 'api.github.com',
          network: 'tcp',
          process: '/usr/bin/curl',
          rule: 'DOMAIN-SUFFIX',
          rule_payload: 'github.com',
          chains: ['nnc-repl-01', '节点选择'],
          outbound: '节点选择',
        }),
        makeConnection({
          id: 'm-reject',
          host: 'ads.tracker.example',
          network: 'udp',
          process: '/usr/bin/chrome',
          rule: 'DOMAIN-KEYWORD',
          rule_payload: 'tracker',
          chains: ['REJECT'],
          outbound: 'REJECT',
        }),
      ]
      backend.state = async () => ({
        ...(await origState()),
        connections: conns,
        connection_total: conns.length,
      })

      await connect(wrapper)
      await openPage(wrapper, 'connections')
      await storeOf(wrapper).refresh()
      await settle(100)

      // Single visible title in back-bar; LargeTitleHeader h1 collapses to sr-only.
      expect(wrapper.get('.back-bar-title').text()).toBe('连接')
      expect(wrapper.get('.large-title-header').classes()).toContain('is-compact-bar')
      expect(wrapper.get('.large-title-header h1').classes()).toContain('sr-only')

      // Pause & overflow more live inline in #mobile-back-actions with zero toolbar duplicate.
      const backActions = wrapper.get('#mobile-back-actions')
      expect(backActions.find('[data-testid="pause-connections"]').exists()).toBe(true)
      expect(backActions.find('[data-testid="page-toolbar-more"]').exists()).toBe(true)
      expect(wrapper.findAll('[data-testid="pause-connections"]')).toHaveLength(1)
      expect(wrapper.find('.conn-toolbar [data-testid="page-toolbar-more"]').exists()).toBe(false)

      // Toolbar has ONLY 1 segmented bar (active/closed) + sort; view-mode & route-filter are NOT stacked in toolbar.
      const toolbar = wrapper.get('[data-testid="connection-toolbar"]')
      expect(toolbar.findAll('[role="radiogroup"]')).toHaveLength(1)
      expect(toolbar.find('[data-testid="connection-tab"]').exists()).toBe(true)
      expect(toolbar.find('[data-testid="connection-sort"]').exists()).toBe(true)
      expect(toolbar.find('[data-testid="connection-view-mode"]').exists()).toBe(false)
      expect(toolbar.find('[data-testid="connection-route-filter"]').exists()).toBe(false)

      // Clean 3-line mobile cards without legacy rule tag pill soup.
      const firstCard = wrapper.get('[data-testid="connection-row"]')
      expect(firstCard.findAll(':scope > div')).toHaveLength(3)
      expect(firstCard.find('.conn-rule-kind').exists()).toBe(false)
      expect(firstCard.find('[data-testid="connection-card-rule"]').text()).toContain('DOMAIN-SUFFIX')
      expect(firstCard.find('[data-testid="connection-traffic"]').text()).toContain('curl')

      // Opening filter sheet reveals view-mode, route-filter, and quick filter chips.
      await wrapper.get('[data-testid="toggle-conn-filters"]').trigger('click')
      await settle(40)
      const sheet = body().get('[data-testid="conn-filter-drawer"]')
      expect(sheet.find('[data-testid="connection-view-mode"]').exists()).toBe(true)
      expect(sheet.find('[data-testid="connection-route-filter"]').exists()).toBe(true)

      await sheet.get('[data-testid="connection-route-filter"] [data-value="reject"]').trigger('click')
      await settle(40)
      await body().get('[data-testid="close-conn-filter-sheet"]').trigger('click')
      await settle(40)

      expect(wrapper.get('[data-testid="conn-quick-filter-badge"]').text()).toBe('1')
      expect(wrapper.findAll('[data-testid="connection-row"]')).toHaveLength(1)
      expect(wrapper.get('[data-testid="conn-active-chips"]').text()).toContain('拦截')

      // Clicking the active chip clears the route filter cleanly.
      await wrapper.get('[data-testid="conn-active-chip-route"]').trigger('click')
      await settle(40)
      expect(wrapper.find('[data-testid="conn-active-chips"]').exists()).toBe(false)
      expect(wrapper.findAll('[data-testid="connection-row"]')).toHaveLength(2)
    })

    it('unifies single-title mobile headers and back-bar actions across Logs, Rules, Resources, and Apps', async () => {
      const { wrapper } = await mountApp({ os: 'android' }, 390)
      await connect(wrapper)

      const checks: { page: PageId; title: string; backActionTestId?: string }[] = [
        { page: 'logs', title: '日志', backActionTestId: 'pause-logs' },
        { page: 'rules', title: '规则', backActionTestId: 'open-visual-rules' },
        { page: 'resources', title: '资源', backActionTestId: 'refresh-providers' },
        { page: 'apps', title: '应用访问控制' },
      ]

      for (const item of checks) {
        await openPage(wrapper, item.page)
        await settle(150)
        expect(wrapper.get('.back-bar-title').text()).toBe(item.title)
        expect(wrapper.get('.large-title-header').classes()).toContain('is-compact-bar')
        expect(wrapper.get('.large-title-header h1').classes()).toContain('sr-only')
        if (item.backActionTestId) {
          expect(wrapper.get('#mobile-back-actions').find(`[data-testid="${item.backActionTestId}"]`).exists()).toBe(true)
          expect(wrapper.findAll(`[data-testid="${item.backActionTestId}"]`)).toHaveLength(1)
        }
      }
    })
  })

  describe('R2: Rules match tester, RULE-SET penetration, skipped disabled, uncertain & locate highlight', () => {
    it('disables rule matcher when disconnected, validates input, penetrates RULE-SET, shows skipped/uncertain, and highlights located row', async () => {
      const { wrapper } = await mountApp()
      await openPage(wrapper, 'rules')

      // Disconnected: matcher item inside rules-more menu is disabled.
      await wrapper.find('.rules [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)
      const toggleBtn = wrapper.find('[data-testid="rule-match-toggle"]')
      expect(toggleBtn.attributes('aria-disabled')).toBe('true')
      await wrapper.find('.rules [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)

      await openPage(wrapper, 'home')
      await connect(wrapper)
      await openPage(wrapper, 'rules')
      await settle(150)

      await wrapper.find('.rules [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)
      await wrapper.find('[data-testid="rule-match-toggle"]').trigger('click')
      await settle(40)
      expect(wrapper.find('[data-testid="rule-matcher-panel"]').exists()).toBe(true)

      // Invalid port validation shows error without mutating rule list.
      const initialRowCount = wrapper.findAll('[data-testid="rule-row"]').length
      await wrapper.find('[data-testid="rule-match-target"]').setValue('api.github.com')
      await wrapper.find('[data-testid="rule-match-extra-toggle"]').trigger('click')
      await settle(20)
      await wrapper.find('[data-testid="rule-match-port"]').setValue('99999')
      await wrapper.find('[data-testid="rule-match-form"]').trigger('submit')
      await settle(40)
      expect(wrapper.find('[data-testid="rule-match-error"]').exists()).toBe(true)
      expect(wrapper.findAll('[data-testid="rule-row"]').length).toBe(initialRowCount)

      // Valid domain match.
      await wrapper.find('[data-testid="rule-match-port"]').setValue('443')
      await wrapper.find('[data-testid="rule-match-process"]').setValue('curl')
      await wrapper.find('[data-testid="rule-match-form"]').trigger('submit')
      await settle(120)
      expect(wrapper.find('[data-testid="rule-match-error"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="rule-match-hit"]').exists()).toBe(true)

      // Locate matched rule clears blocking search filter and highlights the row.
      await wrapper.find('[data-testid="rule-toolbar"] input[type="search"]').setValue('no-such-filter-xyz')
      await settle(40)
      expect(wrapper.findAll('[data-testid="rule-row"]')).toHaveLength(0)
      await wrapper.find('[data-testid="rule-match-locate"]').trigger('click')
      await settle(60)
      expect(wrapper.find('[data-rule-highlighted="true"]').exists()).toBe(true)

      // Temporarily disabling the matched rule causes the next match to record it in skipped_disabled.
      const firstHitToggle = wrapper.find('[data-rule-highlighted="true"] [data-testid="rule-toggle"]')
      expect(firstHitToggle.exists()).toBe(true)
      await firstHitToggle.trigger('click')
      await settle(120)
      await wrapper.find('[data-testid="rule-match-form"]').trigger('submit')
      await settle(120)
      expect(wrapper.find('[data-testid="rule-match-skipped"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="rule-match-skipped"]').text()).toContain('github.com')

      // RULE-SET penetration: site000001.cn penetrates cn-domains (sub_rule) with preceding uncertain (telegram IPCIDR).
      await wrapper.find('[data-testid="rule-match-port"]').setValue('')
      await wrapper.find('[data-testid="rule-match-process"]').setValue('')
      await wrapper.find('[data-testid="rule-match-target"]').setValue('site000001.cn')
      await wrapper.find('[data-testid="rule-match-form"]').trigger('submit')
      await settle(120)
      expect(wrapper.find('[data-testid="rule-match-hit"]').text()).toContain('cn-domains')
      const subRule = wrapper.find('[data-testid="rule-match-sub-rule"]')
      expect(subRule.exists()).toBe(true)
      expect(subRule.text()).toContain('site000001.cn')
      const uncertain = wrapper.find('[data-testid="rule-match-uncertain"]')
      expect(uncertain.exists()).toBe(true)
      expect(uncertain.text()).toContain('telegram')
    })

    it('provides mobile rule row action menu', async () => {
      const { wrapper } = await mountApp({}, 390)
      await connect(wrapper)
      await openPage(wrapper, 'rules')
      await settle(150)

      const menuBtn = wrapper.find('[data-testid="rule-row-menu"]')
      expect(menuBtn.exists()).toBe(true)
      await menuBtn.trigger('click')
      await settle(40)
      const items = body().findAll('.context-menu button, [role="menuitem"]')
      expect(items.some((btn) => btn.text().includes('复制规则'))).toBe(true)
    })
  })

  describe('R3: Logs dynamic virtualization, issues filter, filtered export/copy & row actions', () => {
    it('virtualizes 1000 log lines, preserves scroll when scrolled up, filters issues, and extracts row targets', async () => {
      const { wrapper, backend } = await mountApp()
      const origState = backend.state.bind(backend)
      const logs: LogLine[] = Array.from({ length: 1000 }, (_, i) => ({
        level: i === 995 ? 'error' : i === 996 ? 'warning' : 'info',
        message:
          i === 995
            ? '[TCP] 127.0.0.1:50000 --> api.openai.com:443 match DOMAIN-SUFFIX'
            : i === 996
              ? 'warning upstream slow for 1.1.1.1:53'
              : `normal-log-line-${i}`,
        time_ms: 1_700_000_000_000 + i * 100,
      }))
      backend.state = async () => ({
        ...(await origState()),
        logs: logs.map((l) => ({ ...l })),
      })

      await openPage(wrapper, 'logs')
      await storeOf(wrapper).refresh()
      await settle(80)

      // Virtualized: total count is 1000, mounted DOM nodes are far fewer than 1000.
      expect(wrapper.find('[data-testid="log-count"]').text()).toBe('1000 条')
      const mountedCount = wrapper.findAll('.log-line').length
      expect(mountedCount).toBeGreaterThan(0)
      expect(mountedCount).toBeLessThan(80)

      // Scrolling up disengages follow; appending logs, toggling wrap, or changing query must not jump back to bottom.
      const scroller = wrapper.find('[data-testid="log-scroll"]')
      const scrollerEl = scroller.element as HTMLElement
      let scrollHeightValue = 32000
      Object.defineProperty(scrollerEl, 'scrollHeight', {
        get: () => scrollHeightValue,
        configurable: true,
      })
      Object.defineProperty(scrollerEl, 'clientHeight', {
        value: 500,
        configurable: true,
      })
      scrollerEl.scrollTop = 1200
      await scroller.trigger('scroll')
      await settle(20)
      expect(wrapper.find('[data-testid="log-jump"]').exists()).toBe(true)

      logs.push({ level: 'info', message: 'appended-while-scrolled-up', time_ms: 1_700_000_200_000 })
      scrollHeightValue = 32032
      await storeOf(wrapper).refresh()
      await settle(40)
      expect(scrollerEl.scrollTop).toBe(1200)
      expect(wrapper.find('[data-testid="log-jump"]').exists()).toBe(true)

      await wrapper.find('.logs [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)
      await wrapper.find('[data-menu-item="wrap"]').trigger('click')
      await settle(40)
      expect(scrollerEl.scrollTop).toBe(1200)
      expect(wrapper.find('[data-testid="log-jump"]').exists()).toBe(true)

      await wrapper.find('.log-toolbar input[type="search"]').setValue('normal-log-line')
      await settle(40)
      expect(scrollerEl.scrollTop).toBe(1200)
      expect(wrapper.find('[data-testid="log-jump"]').exists()).toBe(true)

      await wrapper.find('.logs .page-toolbar .search button.icon-btn').trigger('click')
      await settle(40)

      // Filter by 'issues' (warning + error = 2 lines).
      await wrapper.find('.log-level-filter [data-value="issues"]').trigger('click')
      await settle(50)
      expect(wrapper.findAll('.log-line')).toHaveLength(2)
      await wrapper.find('.logs [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)
      expect(wrapper.find('[data-testid="copy-logs"]').text()).toContain('复制筛选 (2)')
      expect(wrapper.find('[data-testid="export-logs"]').text()).toContain('导出筛选 (2)')
      await wrapper.find('.logs [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)

      // Empty filter result disables copy & export with clear reason.
      await wrapper.find('.log-toolbar input[type="search"]').setValue('nonexistent-xyz-token')
      await settle(40)
      await wrapper.find('.logs [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)
      expect(wrapper.find('[data-testid="copy-logs"]').attributes('aria-disabled')).toBe('true')
      expect(wrapper.find('[data-testid="export-logs"]').attributes('aria-disabled')).toBe('true')
      await wrapper.find('.logs [data-testid="page-toolbar-more"]').trigger('click')
      await settle(20)
      await wrapper.find('[data-testid="clear-log-filter"]').trigger('click')
      await settle(40)

      // Filter to error row and use row menu to jump to Rules match tester with extracted host.
      await wrapper.find('.log-level-filter [data-value="error"]').trigger('click')
      await settle(40)
      expect(wrapper.findAll('.log-line')).toHaveLength(1)
      await wrapper.find('[data-testid="log-line-more"]').trigger('click')
      await settle(40)
      const menuButtons = wrapper.findAll('.log-row-menu [role="menuitem"], .log-row-menu button')
      const testRuleItem = menuButtons.find((btn) => btn.text().includes('api.openai.com') && btn.text().includes('规则页'))
      expect(testRuleItem, 'log row menu should offer testing extracted domain in Rules').toBeTruthy()
      await testRuleItem!.trigger('click')
      await settle(200)
      expect(storeOf(wrapper).page.value).toBe('rules')
      expect(wrapper.find('[data-testid="rule-matcher-panel"]').exists()).toBe(true)
    })
  })

  describe('R4: Resources permanent toolbar, batch healthcheck + retry, detail show-more & copy', () => {
    it('shows permanent toolbar below 8 items, runs batch healthcheck with failure retry, and expands detail modal with copy', async () => {
      const writeText = vi.fn().mockResolvedValue(undefined)
      Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })

      const { wrapper, backend } = await mountApp()
      await connect(wrapper)
      await openPage(wrapper, 'resources')
      await settle(300)

      // Permanent toolbar always rendered even with <= 8 providers.
      expect(wrapper.find('[data-testid="provider-toolbar"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="provider-search"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="provider-filter"]').exists()).toBe(true)

      // Category filter: rule only.
      await wrapper.find('[data-testid="provider-filter"] [data-value="rule"]').trigger('click')
      await settle(40)
      expect(wrapper.find('[data-section="proxy"]').exists()).toBe(false)
      expect(wrapper.find('[data-section="rule"]').exists()).toBe(true)
      // GEO data is not a rule set, so a category filter hides it.
      expect(wrapper.find('[data-testid="geo-card"]').exists()).toBe(false)
      await wrapper.find('[data-testid="reset-provider-filters"]').trigger('click')
      await settle(40)
      expect(wrapper.find('[data-testid="geo-card"]').exists()).toBe(true)
      // A search that names GEO data keeps the card; unrelated searches hide it.
      await wrapper.find('[data-testid="provider-search"]').setValue('geosite')
      await settle(40)
      expect(wrapper.find('[data-testid="geo-card"]').exists()).toBe(true)
      await wrapper.find('[data-testid="provider-search"]').setValue('zzz-no-such-provider')
      await settle(40)
      expect(wrapper.find('[data-testid="geo-card"]').exists()).toBe(false)
      await wrapper.find('[data-testid="provider-search"]').setValue('')
      await settle(40)

      // Proxy batch healthcheck with one injected failure -> retry failed reruns healthcheck.
      let failOnce = true
      const origAction = backend.providerAction.bind(backend)
      const actionSpy = vi.spyOn(backend, 'providerAction').mockImplementation(async (kind, name, action) => {
        if (kind === 'proxy' && action === 'healthcheck' && failOnce) {
          failOnce = false
          throw new Error('healthcheck timeout')
        }
        return origAction(kind, name, action)
      })

      await wrapper.find('[data-testid="healthcheck-all-proxy"]').trigger('click')
      await settle(1500)
      expect(actionSpy).toHaveBeenCalledWith('proxy', expect.any(String), 'healthcheck')
      const retryBtn = wrapper.find('[data-testid="retry-failed-proxy"]')
      expect(retryBtn.exists()).toBe(true)
      await retryBtn.trigger('click')
      await settle(1500)
      expect(wrapper.find('[data-testid="retry-failed-proxy"]').exists()).toBe(false)

      // Open the large MRS rule provider (cn-domains, > 400 rows) -> virtualized list & single-row copy.
      const largeRuleBtn = wrapper.find('[data-testid="open-provider-cn-domains"]')
      expect(largeRuleBtn.exists()).toBe(true)
      await largeRuleBtn.trigger('click')
      await settle(300)

      const list = body().find('[data-testid="detail-rules-list"]')
      expect(list.exists()).toBe(true)
      const initialDetailRows = body().findAll('.detail-rule-row').length
      expect(initialDetailRows).toBeGreaterThan(0)
      expect(initialDetailRows).toBeLessThan(400)
      expect(body().find('[data-testid="detail-show-more"]').exists()).toBe(false)

      // Scrolling the virtualized rule list advances the rendered row window.
      const listEl = list.element as HTMLElement
      listEl.scrollTop = 32 * 500
      await list.trigger('scroll')
      await settle(50)
      const firstVisibleIdx = Number(body().find('.detail-rule-row').attributes('data-rule-row'))
      expect(firstVisibleIdx).toBeGreaterThan(0)

      const copyRuleBtn = body().find('[data-testid="copy-detail-rule"]')
      expect(copyRuleBtn.exists()).toBe(true)
      await copyRuleBtn.trigger('click')
      await settle(40)
      expect(writeText).toHaveBeenCalled()
    })
  })

  describe('R5: Cross-page return stack, invalidation on disconnect & CSS/a11y invariants', () => {
    it('restores Rules context when returning from Resources and clears stale context on disconnect', async () => {
      const { wrapper } = await mountApp()
      await connect(wrapper)
      await openPage(wrapper, 'rules')
      await settle(150)

      // Open a RULE-SET from Rules page.
      const openProviderBtn = wrapper.find('[data-testid="rule-open-provider"]')
      expect(openProviderBtn.exists()).toBe(true)
      await openProviderBtn.trigger('click')
      await settle(300)
      expect(storeOf(wrapper).page.value).toBe('resources')
      expect(storeOf(wrapper).ruleReturn.value?.targetPage).toBe('resources')

      // Detail modal footer offers "返回规则".
      const backBtn = body().find('[data-testid="provider-return-rule"]')
      expect(backBtn.exists()).toBe(true)
      await backBtn.trigger('click')
      await settle(150)
      expect(storeOf(wrapper).page.value).toBe('rules')
      expect(storeOf(wrapper).ruleReturn.value).toBeNull()

      // Disconnecting clears any active ruleReturn context.
      storeOf(wrapper).ruleReturn.value = {
        sessionId: storeOf(wrapper).connectionSessionId.value,
        profileId: storeOf(wrapper).snapshot.value.active_id,
        targetPage: 'resources',
        query: 'github',
        kindFilter: 'all',
        proxyFilter: 'all',
        disabledOnly: false,
        listScrollTop: 0,
        limit: 300,
        matcherOpen: true,
        matchTarget: 'api.github.com',
        matchPort: '',
        matchProcess: '',
        matchResult: null,
      }
      await openPage(wrapper, 'home')
      await wrapper.find('[data-testid="power"]').trigger('click')
      await settle(500)
      expect(storeOf(wrapper).ruleReturn.value).toBeNull()
    })

    it('guards CSS invariants for virtualized logs, desktop full-width connections table, reduced-motion highlight, and focus rings', () => {
      const toolsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/tools.css'), 'utf8')

      // .log-line must not have content-visibility: auto (conflicts with dynamicVirtual).
      const logLineStart = toolsCss.indexOf('.log-line {')
      expect(logLineStart).toBeGreaterThan(-1)
      const logLineBlock = toolsCss.slice(logLineStart, toolsCss.indexOf('}', logLineStart))
      expect(logLineBlock).not.toContain('content-visibility')

      // Desktop connections table fills 100% card width with a generous fluid Host column.
      expect(toolsCss).toContain('.table:not(.custom-cols) th.col-host')
      expect(toolsCss).toContain('min-width: 240px')
      expect(toolsCss).toContain('.resizable-table.custom-cols')
      expect(toolsCss).toContain('width: max(100%, var(--conn-table-w, 100%))')

      // Rule highlight animation respects prefers-reduced-motion.
      expect(toolsCss).toContain('rule-highlight-pulse')
      expect(toolsCss).toContain('prefers-reduced-motion: reduce')
      expect(toolsCss).toContain('.rule-row.highlighted')

      // Diagnostic interactive controls carry unified :focus-visible rings.
      for (const selector of [
        '.rule-matcher-toggle:focus-visible',
        '.conn-quick-chip:focus-visible',
        '.conn-filter-toggle:focus-visible',
        '.log-more-btn:focus-visible',
        '.detail-copy-btn:focus-visible',
      ]) {
        expect(toolsCss).toContain(selector)
      }
    })
  })
})

describe('Smart connection diagnostics', () => {
  it('shows a failed Smart selection separately when the kernel has no open connections', async () => {
    const { wrapper } = await mountApp({ smart: true })
    const store = storeOf(wrapper)
    await openPage(wrapper, 'connections')
    store.snapshot.value = {
      ...store.snapshot.value,
      connections: [],
      smart_events: [{ group: 'Daily', member: '', reason: 'exhausted', phase: 'selection', time_ms: 9000, count: 3 }],
    }
    await wrapper.vm.$nextTick()
    const event = wrapper.get('[data-testid="smart-route-events"]')
    expect(event.text()).toContain('没有可用出口')
    expect(event.text()).toContain('Daily')
    expect(event.text()).toContain('× 3')
    expect(wrapper.find('[data-testid="connection-row"]').exists()).toBe(false)
  })

  it.each([
    { name: 'only Smart hidden', hiddenGroups: ['Smart'] },
    { name: 'all groups hidden', hiddenGroups: ['GLOBAL', '节点选择', '自动选择', '故障转移', '流媒体', 'OpenAI', '国内网站', '漏网之鱼', 'Smart'] },
  ])('clears active history with $name', async ({ hiddenGroups }) => {
    const { wrapper, backend } = await mountApp({ smart: true, stableConnections: 1, hiddenGroups })
    await connect(wrapper)
    await openPage(wrapper, 'proxies')
    expect(wrapper.find('[data-testid="group-toggle-Smart"]').exists()).toBe(false)
    const smart = () => storeOf(wrapper).snapshot.value.node_catalog.find((group) => group.name === 'Smart')
    expect(smart()?.hidden).toBe(true)
    expect(smart()?.now).toBeTruthy()
    const flush = vi.spyOn(backend, 'flushCache')
    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await settle(20)
    await wrapper.get('[data-testid="clear-smart-history"]').trigger('click')
    await settle(500)
    expect(flush).toHaveBeenCalledWith('smart', 'p1')
    expect(smart()?.now).toBe('')
  })

  it('shows the actual decision and clears only the active profile after a failed attempt', async () => {
    const { wrapper, backend } = await mountApp({ smart: true, stableConnections: 2 })
    await connect(wrapper)
    await openPage(wrapper, 'connections')
    await wrapper.find('[data-testid="connection-row"]').trigger('click')
    expect(body().get('.modal').text()).toContain('首次选择')
    expect(body().get('.modal').text()).toContain('正在传输')
    expect(body().get('[data-testid="detail-chain"]').text()).toContain('Smart')

    await openPage(wrapper, 'proxies')
    await wrapper.get('[data-testid="open-auto-Smart"]').trigger('click')
    await settle(40)
    const groupHeader = () => wrapper.get('[data-testid="group-toggle-Smart"]').text()
    expect(groupHeader()).toContain('最近常用')
    const store = storeOf(wrapper)
    expect(store.snapshot.value.node_catalog.find((g) => g.name === 'Smart')?.now).toBeTruthy()
    const flush = vi.spyOn(backend, 'flushCache')
    flush.mockResolvedValueOnce({ ...store.snapshot.value, notice: 'Smart 历史清除失败' })
    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await settle(20)
    await wrapper.get('[data-testid="clear-smart-history"]').trigger('click')
    await settle(50)
    expect(flush).toHaveBeenCalledWith('smart', 'p1')
    expect(body().text()).toContain('Smart 历史清除失败')
    expect(body().text()).not.toContain('当前配置的 Smart 历史已清除')
    expect(store.snapshot.value.node_catalog.find((g) => g.name === 'Smart')?.now).toBeTruthy()

    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await settle(20)
    await wrapper.get('[data-testid="clear-smart-history"]').trigger('click')
    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="clear-smart-history"]').attributes('aria-disabled')).toBe('true')
    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await settle(500)
    expect(body().text()).toContain('当前配置的 Smart 历史已清除')
    expect(store.snapshot.value.node_catalog.find((g) => g.name === 'Smart')?.now).toBe('')
    expect(groupHeader()).toContain('尚无使用记录')
    expect(store.snapshot.value.connections[0]?.smartDecision?.member).toBeTruthy()
  })

  it('keeps the familiar connection fields and hides the reset action on the Mihomo edition', async () => {
    const { wrapper } = await mountApp({ stableConnections: 1 })
    await connect(wrapper)
    await openPage(wrapper, 'connections')
    await wrapper.find('[data-testid="connection-row"]').trigger('click')
    expect(body().find('[data-testid="detail-chain"]').exists()).toBe(true)
    expect(body().get('.modal').text()).not.toContain('Smart 选路')
    await openPage(wrapper, 'proxies')
    expect(wrapper.find('[data-testid="clear-smart-history"]').exists()).toBe(false)
  })

  it('R5/R7: prefills DNS query across pages from Connections detail and switches kernel log level from Logs DBG nudge', async () => {
    const { wrapper, backend } = await mountApp({ stableConnections: 1 })
    await connect(wrapper)
    await openPage(wrapper, 'connections')
    await settle(80)

    // Click first connection row to open desktop non-blocking side inspector and trigger DNS lookup for its host.
    const row = wrapper.get('[data-testid="connection-row"]')
    await row.trigger('click')
    await flushPromises()
    const dnsBtn = body().find('[data-testid="dns-query-conn"]')
    expect(dnsBtn.exists()).toBe(true)
    await dnsBtn.trigger('click')
    await vi.dynamicImportSettled()
    await flushPromises()

    const dnsInput = body().find('[data-testid="dns-query-name"]')
    expect(dnsInput.exists()).toBe(true)
    expect((dnsInput.element as HTMLInputElement).value.trim().length).toBeGreaterThan(0)
    await body().find('.modal-head .icon-btn').trigger('click')
    await flushPromises()

    // Switch to Logs, filter DBG while kernel level is info -> DBG nudge banner appears and one-click switches to debug.
    const setLogLevelSpy = vi.spyOn(backend, 'setRuntimeLogLevel')
    await openPage(wrapper, 'logs')
    await settle(100)
    await wrapper.get('.page-toolbar [data-value="debug"]').trigger('click')
    await flushPromises()
    const enableDebugBtn = wrapper.find('[data-testid="logs-enable-debug"]')
    expect(enableDebugBtn.exists()).toBe(true)
    await enableDebugBtn.trigger('click')
    await settle(200)
    expect(setLogLevelSpy).toHaveBeenCalledWith('debug')
  })

  it('T10: opens single-instance TrafficStatsDialog from Connections & Logs menus and hands off stacked focus from Logs detail', async () => {
    const { wrapper, backend } = await mountApp({ stableConnections: 1 })
    const origState = backend.state.bind(backend)
    const sampleLogs: LogLine[] = [
      { level: 'info', message: 'kernel started cleanly without host target', time_ms: 1_700_000_000_000 },
      { level: 'error', message: '[TCP] 127.0.0.1:50000 --> api.openai.com:443 match DOMAIN-SUFFIX', time_ms: 1_700_000_001_000 },
    ]
    backend.state = async () => ({
      ...(await origState()),
      logs: sampleLogs.map((l) => ({ ...l })),
    })

    await connect(wrapper)
    await openPage(wrapper, 'connections')
    await settle(100)

    // 1. Connections desktop context menu opens a single global TrafficStatsDialog.
    await wrapper.get('[data-testid="connection-row"]').trigger('contextmenu', { clientX: 120, clientY: 160 })
    await settle(40)
    const connTrafficItem = body()
      .findAll('[role="menuitem"]')
      .find((item) => item.text().includes('查看流量统计'))
    expect(connTrafficItem, 'connections context menu should include 查看流量统计').toBeTruthy()
    await connTrafficItem!.trigger('click')
    await vi.dynamicImportSettled()
    await settle(60)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(1)

    await body().find('.modal-head .icon-btn').trigger('click')
    await settle(40)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(0)

    // 2. Logs desktop row menu opens TrafficStatsDialog even on lines without an extracted domain/IP.
    await openPage(wrapper, 'logs')
    await storeOf(wrapper).refresh()
    await settle(80)

    const firstMoreBtn = wrapper.findAll('[data-testid="log-line-more"]')[0]!
    ;(firstMoreBtn.element as HTMLButtonElement).focus()
    await firstMoreBtn.trigger('click')
    await settle(40)
    const logTrafficItem = wrapper
      .findAll('.log-row-menu [role="menuitem"]')
      .find((item) => item.text().includes('查看流量统计'))
    expect(logTrafficItem, 'log row menu should include 查看流量统计').toBeTruthy()
    await logTrafficItem!.trigger('click')
    await settle(60)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(1)

    await body().find('.modal-head .icon-btn').trigger('click')
    await settle(40)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(0)

    // 3. Stacked modal transition: Logs detail modal -> TrafficStatsDialog closes detail, keeps shell inert, then restores focus on close.
    ;(firstMoreBtn.element as HTMLButtonElement).focus()
    await firstMoreBtn.trigger('click')
    await settle(40)
    const detailItem = wrapper
      .findAll('.log-row-menu [role="menuitem"]')
      .find((item) => item.text().includes('查看详情'))
    expect(detailItem).toBeTruthy()
    await detailItem!.trigger('click')
    await settle(40)
    expect(body().find('[data-testid="log-detail-body"]').exists()).toBe(true)

    const detailTrafficBtn = body().find('[data-testid="log-detail-traffic-stats"]')
    expect(detailTrafficBtn.exists()).toBe(true)
    await detailTrafficBtn.trigger('click')
    await settle(60)

    expect(body().find('[data-testid="log-detail-body"]').exists()).toBe(false)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(1)
    expect(wrapper.find('.shell').attributes('inert')).toBeDefined()

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
    await settle(60)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(0)
    expect(wrapper.find('.shell').attributes('inert')).toBeUndefined()
    expect(document.activeElement).toBe(firstMoreBtn.element)
  })

  it('T10: opens TrafficStatsDialog from mobile Logs detail sheet cleanly', async () => {
    const { wrapper, backend } = await mountApp({}, 390)
    const origState = backend.state.bind(backend)
    backend.state = async () => ({
      ...(await origState()),
      logs: [{ level: 'info', message: 'mobile log entry', time_ms: 1_700_000_002_000 }],
    })

    await openPage(wrapper, 'logs')
    await storeOf(wrapper).refresh()
    await settle(80)

    await wrapper.get('.log-line').trigger('click')
    await settle(40)
    expect(body().find('[data-testid="log-detail-body"]').exists()).toBe(true)

    await body().get('[data-testid="log-detail-traffic-stats"]').trigger('click')
    await settle(60)
    expect(body().find('[data-testid="log-detail-body"]').exists()).toBe(false)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(1)
    expect(wrapper.find('.shell').attributes('inert')).toBeDefined()

    await body().find('.modal-head .icon-btn').trigger('click')
    await settle(40)
    expect(body().findAll('[data-testid="traffic-stats"]')).toHaveLength(0)
    expect(wrapper.find('.shell').attributes('inert')).toBeUndefined()
  })
})
