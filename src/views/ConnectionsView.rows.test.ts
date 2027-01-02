import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { inReturnTarget } from '../lib/navigation'
import { createStore, STORE } from '../lib/store'
import type { ConnectionRow, RuleRow, VisualRule } from '../lib/types'
import ConnectionsView from './ConnectionsView.vue'
import RulesView from './RulesView.vue'

const cleanups: (() => void)[] = []

/** Pick one of the ready-made rules, one level down in the row menu. */
async function pickQuickRule(id: string) {
  const item = (name: string) => document.querySelector<HTMLElement>(`[data-testid="context-menu"] [data-menu-item="${name}"]`)
  item('quick-rules')?.click()
  await flushPromises()
  item(id)!.click()
}

afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
})

/**
 * `store.start()` polls the demo backend a second later. On a busy machine that lands
 * mid-test and replaces the fixture with the demo's own connections, so polls must
 * return the snapshot the test set up.
 */
function pollFixture(backend: ReturnType<typeof createDemoBackend>, store: ReturnType<typeof createStore>) {
  vi.spyOn(backend, 'state').mockImplementation(async () => store.snapshot.value)
}

/** One start for every row: read per row, two of them can straddle a millisecond and swap places in the time order. */
const STARTED = Date.now() - 10_000

function makeConn(id: string, host: string, process = 'curl'): ConnectionRow {
  return {
    id,
    host,
    destination: '93.184.215.14:443',
    source: '127.0.0.1:54321',
    network: 'tcp',
    conn_type: 'HTTP Connect',
    process,
    rule: 'Match',
    rule_payload: '',
    chains: ['香港 01', '节点选择'],
    outbound: '香港 01',
    upload: 1200,
    download: 34000,
    start: new Date(STARTED).toISOString(),
  }
}

describe('Connection summaries and folded paths', () => {
  async function mountRows(connections: ConnectionRow[], total = connections.length) {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      connections,
      connection_total: total,
    }
    pollFixture(backend, store)
    const wrapper = mount(ConnectionsView, {
      attachTo: document.body,
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()
    return { wrapper, store }
  }

  it('names only the exit in a row, and the whole path, app and rule in the details', async () => {
    const { wrapper, store } = await mountRows([
      { ...makeConn('a', 'api.example.com', 'C:\\Apps\\chrome.exe'), rule: 'DomainSuffix', rule_payload: 'example.com' },
    ])
    const chain = wrapper.get('[data-testid="chain-path"]')
    expect(chain.text()).toBe('香港 01')
    expect(chain.attributes('aria-expanded')).toBeUndefined()

    await wrapper.get('[data-connection-id="a"]').trigger('keydown', { key: 'Enter' })
    await flushPromises()
    const inspector = document.querySelector('[data-testid="connection-inspector"]')!
    const steps = [...inspector.querySelectorAll('.detail-step-value')].map((step) => step.textContent!.replace(/\s+/g, ' ').trim())
    expect(steps[0]).toBe('chrome.exe')
    expect(steps[1]).toBe('域名属于 example.com')
    expect([...inspector.querySelectorAll('[data-testid="detail-chain"] .chain-step-name')].map((hop) => hop.textContent)).toEqual(['节点选择', '香港 01'])

    // The second click from the list opens the new-rule form, filled in from this connection.
    document.querySelector<HTMLElement>('[data-testid="new-conn-rule"]')!.click()
    await flushPromises()
    expect(store.page.value).toBe('rules')
    expect(store.tabs.rules).toBe('custom')
    expect(store.rulesActionRequest.value).toMatchObject({ prefill: { rule_type: 'DOMAIN-SUFFIX', value: 'api.example.com', policy: 'DIRECT' } })
  })

  describe('a connection that matched a custom rule (R10)', () => {
    const saved = {
      id: 'vr7', enabled: true, scope: { kind: 'global' as const }, rule_type: 'DOMAIN-SUFFIX' as const,
      value: 'example.com', policy: '节点选择', no_resolve: false, note: '', position: 'prepend' as const,
    }
    const open = async (rules = [saved]) => {
      const mounted = await mountRows([
        { ...makeConn('a', 'api.example.com'), rule: 'DomainSuffix', rule_payload: 'example.com' },
        makeConn('b', 'other.test'),
      ])
      const { wrapper, store } = mounted
      store.snapshot.value = { ...store.snapshot.value, visual_rules: { next_id: 8, rules } }
      const match = vi.spyOn(store.backend, 'matchCustomRule').mockImplementation(async (hit) => (hit.rule_payload === 'example.com' ? 'vr7' : null))
      await wrapper.get('[data-connection-id="a"]').trigger('click')
      await flushPromises()
      return { ...mounted, match }
    }
    const main = () => document.querySelector<HTMLElement>('[data-testid="connection-inspector"] .btn.primary, .modal .btn.primary, .detail-panel .btn.primary')!

    it('edits that rule with the main button, while other connections still start a new one', async () => {
      const { wrapper, store, match } = await open()
      expect(match).toHaveBeenCalledWith({ rule: 'DomainSuffix', rule_payload: 'example.com', policy: '节点选择' })
      expect(main().textContent).toBe('编辑规则')
      // Another rule for the same site is still one menu away.
      document.querySelector<HTMLElement>('[data-testid="conn-detail-actions"]')!.click()
      await flushPromises()
      expect(document.querySelector('[data-testid="context-menu"] [data-menu-item="new-rule"]')).not.toBeNull()
      document.querySelector<HTMLElement>('[data-testid="conn-detail-actions"]')!.click()

      await wrapper.get('[data-connection-id="b"]').trigger('click')
      await flushPromises()
      expect(main().textContent).toBe('新建规则')
      await wrapper.get('[data-connection-id="a"]').trigger('click')
      await flushPromises()
      main().click()
      await flushPromises()
      expect(store.isAt('rules')).toBe(false)
      expect(store.tabs.rules).toBe('custom')
      expect(store.rulesActionRequest.value).toMatchObject({ tab: 'custom', editRuleId: 'vr7' })
    })
  })

  it('stays windowed, searchable and sortable with 10,000 connections', async () => {
    const rows = Array.from({ length: 10_000 }, (_, i) => ({ ...makeConn(`n${i}`, `host-${i}.example.com`), download: i }))
    const { wrapper } = await mountRows(rows)
    const shown = () => wrapper.findAll('[data-testid="connection-row"]')
    expect(shown().length).toBeGreaterThan(5)
    expect(shown().length).toBeLessThan(80)
    expect(shown()[0]!.findAll('td')).toHaveLength(wrapper.findAll('.conn-table th').length)
    // Narrow tables hide columns in CSS; a spacer spanning all of them takes that width from the name again.
    expect(wrapper.findAll('.conn-table .v-spacer td').map((cell) => cell.attributes('colspan'))).toEqual([undefined])
    await wrapper.get('[data-testid="connection-search"]').setValue('host-9876.')
    await flushPromises()
    expect(shown().map((row) => row.attributes('data-connection-id'))).toEqual(['n9876'])
    await wrapper.get('[data-testid="connection-search"]').setValue('')
    await wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await wrapper.get('[data-testid="connection-sort-menu"]').trigger('click')
    await wrapper.get('[data-testid="connection-sort-option-download"]').trigger('click')
    await flushPromises()
    expect(shown()[0]!.attributes('data-connection-id')).toBe('n9999')
  })
})

describe('ConnectionsView quick-add rules, >500 search & export (R1)', () => {

  it('supports mobile row & aggregate card menus, >500 tail search, and CSV/JSON export', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()

    const bigList: ConnectionRow[] = Array.from({ length: 600 }, (_, i) =>
      makeConn(`c-${i}`, i === 599 ? 'tail-599.example.com' : `host-${i}.example.com`, i === 599 ? 'TailApp' : 'Safari'),
    )
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      active_id: 'p1',
      connections: bigList,
      connection_total: 600,
    }
    pollFixture(backend, store)

    const exportSpy = vi.spyOn(backend, 'exportConnections').mockResolvedValue('/tmp/exported.csv')
    const wrapper = mount(ConnectionsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // Search tail item past 500
    await wrapper.get('[data-testid="connection-search"]').setValue('tail-599.example.com')
    await flushPromises()
    expect(wrapper.get('[data-testid="connection-summary"]').text()).toContain('当前筛选 1 / 共 600 条活动连接')
    expect(wrapper.findAll('[data-testid="connection-row"]').length).toBe(1)

    // Export CSV & JSON for filtered view
    await wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="export-connections-csv"]')!.click()
    await flushPromises()
    expect(exportSpy).toHaveBeenCalledTimes(1)
    const [csvName, csvBody] = exportSpy.mock.calls[0]!
    expect(csvName).toMatch(/^billow-connections-active-\d{8}-\d{6}\.csv$/)
    expect(csvBody.startsWith('\uFEFFid,status,host,')).toBe(true)
    expect(csvBody).toContain('tail-599.example.com')
    expect(csvBody).toContain('TailApp')

    await wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    // Closing the save window is not an export: nothing is announced.
    exportSpy.mockResolvedValueOnce('')
    const announced = store.toasts.value.length
    document.querySelector<HTMLElement>('[data-testid="export-connections-json"]')!.click()
    await flushPromises()
    expect(store.toasts.value).toHaveLength(announced)
    expect(exportSpy).toHaveBeenCalledTimes(2)
    const [jsonName, jsonBody] = exportSpy.mock.calls[1]!
    expect(jsonName).toMatch(/^billow-connections-active-\d{8}-\d{6}\.json$/)
    const parsed = JSON.parse(jsonBody) as Array<{ host: string; process: string; chains: string[] }>
    expect(parsed).toHaveLength(1)
    expect(parsed[0]!.host).toBe('tail-599.example.com')
    expect(parsed[0]!.process).toBe('TailApp')
    expect(parsed[0]!.chains).toEqual(['节点选择', '香港 01'])

    // Mobile aggregate view has action button for quick-add rules and explicit disconnect group button
    await wrapper.get('[data-testid="toggle-conn-filters"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="connection-view-mode"] [data-value="app"]')!.click()
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="close-conn-filter-sheet"]')!.click()
    await flushPromises()
    expect(wrapper.find('[data-testid="agg-disconnect-group"]').exists()).toBe(true)
    await wrapper.get('[data-testid="agg-card-actions"]').trigger('click')
    await flushPromises()
    await pickQuickRule('quick-rule-reject')
    await vi.waitFor(() => {
      expect(
        store.visualRules.value.rules.some((r) => r.rule_type === 'PROCESS-NAME' && r.value === 'TailApp' && r.policy === 'REJECT'),
      ).toBe(true)
    })
  })
})

describe('RulesView enhanced matcher & dual-edition hit counts (R4, R5)', () => {
  it('supports src_ip, network, optional DNS assist with resolution basis, rulesMatcherRequest, and hit sorting', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    await store.connect()
    store.snapshot.value = {
      ...store.snapshot.value,
      running_engine: 'rust',
    }
    pollFixture(backend, store)
    const matchSpy = vi.spyOn(backend, 'matchRule')

    store.openRulesMatcher({ target: 'site.fakeip.test', srcIp: '192.168.1.9', network: 'udp' })
    const wrapper = mount(RulesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // Consumes rulesMatcherRequest and defaults resolve_dns to false
    expect(wrapper.find('[data-testid="rule-matcher-panel"]').exists()).toBe(true)
    expect(matchSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        target: 'site.fakeip.test',
        src_ip: '192.168.1.9',
        network: 'udp',
        resolve_dns: false,
      }),
    )

    // Enable optional DNS assist and submit -> renders DNS resolution basis and FakeIP fallback tag
    await wrapper.get('[data-testid="rule-match-resolve-dns"]').setValue(true)
    await wrapper.get('[data-testid="rule-match-form"]').trigger('submit')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="rule-match-dns-basis"]').exists()).toBe(true)
    })
    expect(matchSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({
        target: 'site.fakeip.test',
        resolve_dns: true,
      }),
    )
    expect(wrapper.find('[data-testid="rule-match-fake-ip"]').exists()).toBe(true)

    // Hit count sorting works on Rust edition too
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="rule-sort-hits"]').exists()).toBe(true)
    })
    await wrapper.get('[data-testid="rule-sort-hits"]').trigger('click')
    await flushPromises()
    const hits = wrapper.findAll('[data-rule-hit]').map((el) => Number(el.text().replace(/,/g, '')))
    expect(hits.length).toBeGreaterThan(2)
    expect(hits[0]!).toBeGreaterThanOrEqual(hits[1]!)
  })
})

describe('RulesView & ConnectionsView linkage, overview bar & batch disconnect (R9)', () => {
  const customVr: VisualRule = {
    id: 'vr-custom-1',
    enabled: true,
    scope: { kind: 'global' },
    rule_type: 'DOMAIN-SUFFIX',
    value: 'example.com',
    policy: '节点选择',
    no_resolve: false,
    note: '',
    position: 'prepend',
  }

  const sampleRules: RuleRow[] = [
    { kind: 'DomainSuffix', payload: 'example.com', proxy: '节点选择', hit_count: 5, last_hit: new Date().toISOString(), key: 'r1', disabled: false },
    { kind: 'RuleSet', payload: 'proxy', proxy: '节点选择', hit_count: 2, last_hit: new Date().toISOString(), key: 'r2', disabled: false },
    { kind: 'GeoIP', payload: 'CN', proxy: 'DIRECT', hit_count: 0, last_hit: null, key: 'r3', disabled: false },
    { kind: 'Match', payload: '', proxy: '节点选择', hit_count: 1, last_hit: new Date().toISOString(), key: 'r4', disabled: false },
  ]

  it('labels rule sources, supports inline custom rule toggle/edit, and jumps from hit rules to filtered connections with return context', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    await store.connect()
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      visual_rules: { next_id: 2, rules: [customVr] },
    }
    pollFixture(backend, store)
    const rulesSpy = vi.spyOn(backend, 'rules').mockResolvedValue({ rules: sampleRules, error: null, disabled: [] })
    const saveSpy = vi.spyOn(backend, 'saveVisualRules').mockImplementation(async (nextRules) => {
      store.snapshot.value = {
        ...store.snapshot.value,
        visual_rules: { next_id: 2, rules: nextRules },
      }
      return store.snapshot.value
    })

    const rulesWrapper = mount(RulesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      rulesWrapper.unmount()
      store.stop()
    })
    await flushPromises()

    const rows = rulesWrapper.findAll('[data-testid="rule-row"]')
    expect(rows).toHaveLength(4)
    expect(rows.map((r) => r.attributes('data-rule-source'))).toEqual(['custom', 'ruleset', 'subscription', 'subscription'])
    expect(rows.map((r) => r.get('[data-testid="rule-source-tag"]').text())).toEqual(['自定义', '规则集', '订阅', '订阅'])

    // Only the matched custom rule exposes inline edit & custom toggle buttons; subscription rows keep temporary toggle.
    expect(rows[0]!.find('[data-testid="rule-edit-custom"]').exists()).toBe(true)
    expect(rows[0]!.find('[data-testid="rule-custom-toggle"]').exists()).toBe(true)
    expect(rows[0]!.find('[data-testid="rule-toggle"]').exists()).toBe(false)
    expect(rows[2]!.find('[data-testid="rule-edit-custom"]').exists()).toBe(false)
    expect(rows[2]!.find('[data-testid="rule-custom-toggle"]').exists()).toBe(false)
    expect(rows[2]!.find('[data-testid="rule-toggle"]').exists()).toBe(true)

    // Rules with hits > 0 offer one-click jump to hit connections; 0-hit rules stay static text.
    expect(rows[0]!.find('[data-testid="rule-view-hits"]').exists()).toBe(true)
    expect(rows[2]!.find('[data-testid="rule-view-hits"]').exists()).toBe(false)

    // Clicking "查看命中连接" jumps to Connections with prefilled rule filter and keeps ruleReturn for the return bar.
    await rulesWrapper.get('input[data-page-search]').setValue('example')
    await flushPromises()
    await rulesWrapper.get('[data-testid="rule-view-hits"]').trigger('click')
    await flushPromises()
    expect(store.isAt('connections')).toBe(true)
    expect(store.ruleReturn.value).toMatchObject({ targetPage: 'connections', query: 'example' })
    expect(inReturnTarget(store.ruleReturn.value!.targetPage, store.place.value)).toBe(true)
    expect(store.diagnosticTarget.value).toEqual({
      kind: 'connection-search',
      query: '',
      rule: 'DOMAIN-SUFFIX (example.com)',
    })

    // Mounting ConnectionsView applies the prefilled rule filter immediately.
    store.snapshot.value = {
      ...store.snapshot.value,
      connections: [
        { ...makeConn('hit-1', 'api.example.com', 'Chrome'), rule: 'DomainSuffix', rule_payload: 'example.com' },
        { ...makeConn('other-1', 'other.test', 'curl'), rule: 'Match', rule_payload: '' },
      ],
      connection_total: 2,
    }
    const connWrapper = mount(ConnectionsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => connWrapper.unmount())
    await flushPromises()

    expect(connWrapper.get('[data-testid="conn-active-chip-rule"]').text()).toContain('DOMAIN-SUFFIX (example.com)')
    expect(connWrapper.findAll('[data-testid="connection-row"]').map((r) => r.attributes('data-connection-id'))).toEqual(['hit-1'])

    // Return to RulesView while custom rule is still enabled: restored filter + inline edit opens Custom Rules tab.
    rulesWrapper.unmount()
    store.go('rules')
    const rulesWrapper2 = mount(RulesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => rulesWrapper2.unmount())
    await flushPromises()
    // Saved search filter was restored from ruleReturn!
    expect((rulesWrapper2.get('input[data-page-search]').element as HTMLInputElement).value).toBe('example')
    await rulesWrapper2.get('[data-testid="rule-edit-custom"]').trigger('click')
    await flushPromises()
    expect(store.tabs.rules).toBe('custom')

    // Switch back to effective rules and inline-toggle disables the custom rule and refreshes effective rules.
    store.tabs.rules = 'running'
    await flushPromises()
    const rulesCallsBefore = rulesSpy.mock.calls.length
    await rulesWrapper2.get('[data-testid="rule-custom-toggle"]').trigger('click')
    await flushPromises()
    expect(saveSpy).toHaveBeenCalledTimes(1)
    expect(saveSpy.mock.calls[0]![0]).toEqual([expect.objectContaining({ id: 'vr-custom-1', enabled: false })])
    expect(rulesSpy.mock.calls.length).toBeGreaterThan(rulesCallsBefore)
  })

  it('ignores disabled custom rules when matching subscription or ruleset effective rows', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    await store.connect()
    const disabledOverlap: VisualRule = {
      id: 'vr-disabled-geoip',
      enabled: false,
      scope: { kind: 'global' },
      rule_type: 'GEOIP',
      value: 'CN',
      policy: 'DIRECT',
      no_resolve: false,
      note: '',
      position: 'prepend',
    }
    const disabledRulesetOverlap: VisualRule = {
      id: 'vr-disabled-domain',
      enabled: false,
      scope: { kind: 'global' },
      rule_type: 'DOMAIN-SUFFIX',
      value: 'example.com',
      policy: '节点选择',
      no_resolve: false,
      note: '',
      position: 'prepend',
    }
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      visual_rules: { next_id: 3, rules: [disabledOverlap, disabledRulesetOverlap] },
    }
    pollFixture(backend, store)
    vi.spyOn(backend, 'rules').mockResolvedValue({ rules: sampleRules, error: null, disabled: [] })

    const desktopWrapper = mount(RulesView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      desktopWrapper.unmount()
      store.stop()
    })
    await flushPromises()

    const desktopRows = desktopWrapper.findAll('[data-testid="rule-row"]')
    expect(desktopRows).toHaveLength(4)
    expect(desktopRows.map((r) => r.attributes('data-rule-source'))).toEqual(['subscription', 'ruleset', 'subscription', 'subscription'])
    expect(desktopRows.map((r) => r.get('[data-testid="rule-source-tag"]').text())).toEqual(['订阅', '规则集', '订阅', '订阅'])
    for (const row of desktopRows) {
      expect(row.find('[data-testid="rule-edit-custom"]').exists()).toBe(false)
      expect(row.find('[data-testid="rule-custom-toggle"]').exists()).toBe(false)
      expect(row.find('[data-testid="rule-toggle"]').exists()).toBe(true)
    }

    // Compact/mobile view also must not render custom rule action bar for disabled custom rules.
    const mobileWrapper = mount(RulesView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => mobileWrapper.unmount())
    await flushPromises()

    const mobileRows = mobileWrapper.findAll('[data-testid="rule-row"]')
    expect(mobileRows).toHaveLength(4)
    expect(mobileRows.map((r) => r.attributes('data-rule-source'))).toEqual(['subscription', 'ruleset', 'subscription', 'subscription'])
    expect(mobileWrapper.find('[data-testid="rule-edit-custom"]').exists()).toBe(false)
    expect(mobileWrapper.find('[data-testid="rule-custom-toggle"]').exists()).toBe(false)
  })

  it('shows real-time routing overview bar with clickable route/top chips and hides when empty', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    const rows: ConnectionRow[] = [
      { ...makeConn('p1', 'a.example.com', 'Chrome'), chains: ['香港 01', '节点选择'], outbound: '香港 01', download: 50_000 },
      { ...makeConn('p2', 'b.example.com', 'Chrome'), chains: ['香港 01', '节点选择'], outbound: '香港 01', download: 40_000 },
      { ...makeConn('p3', 'c.example.com', 'Safari'), chains: ['日本 02', '节点选择'], outbound: '日本 02', download: 30_000 },
      { ...makeConn('d1', 'cn.local', 'curl'), chains: ['DIRECT'], outbound: 'DIRECT', download: 20_000 },
    ]
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      connections: rows,
      connection_total: rows.length,
    }
    pollFixture(backend, store)

    const wrapper = mount(ConnectionsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="conn-route-overview"]').exists()).toBe(true)
    expect(wrapper.get('[data-testid="conn-overview-route-proxy"]').attributes('data-share')).toBe('75')
    expect(wrapper.get('[data-testid="conn-overview-route-direct"]').attributes('data-share')).toBe('25')
    expect(wrapper.get('[data-testid="conn-overview-bar-proxy"]').attributes('style')).toContain('width: 75%')
    expect(wrapper.get('[data-testid="conn-overview-bar-direct"]').attributes('style')).toContain('width: 25%')

    // Click direct segment -> filters to only direct connection; click again -> restores all 4.
    await wrapper.get('[data-testid="conn-overview-route-direct"]').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('[data-testid="connection-row"]').map((r) => r.attributes('data-connection-id'))).toEqual(['d1'])
    await wrapper.get('[data-testid="conn-overview-route-direct"]').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('[data-testid="connection-row"]')).toHaveLength(4)

    // Click top active node chip -> filters to that node; click again -> restores all 4.
    await wrapper.get('[data-testid="conn-overview-chip-node-香港 01"]').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('[data-testid="connection-row"]').map((r) => r.attributes('data-connection-id'))).toEqual(['p1', 'p2'])
    await wrapper.get('[data-testid="conn-overview-chip-node-香港 01"]').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('[data-testid="connection-row"]')).toHaveLength(4)

    // Hides automatically when there are no active connections.
    store.snapshot.value = { ...store.snapshot.value, connections: [], connection_total: 0 }
    await flushPromises()
    expect(wrapper.find('[data-testid="conn-route-overview"]').exists()).toBe(false)
  })

  it('disconnects aggregate groups and filtered connections with >1 confirmation and syncs paused cache', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    const initial: ConnectionRow[] = [
      { ...makeConn('c1', 'a.example.com', 'Chrome'), chains: ['香港 01', '节点选择'], outbound: '香港 01' },
      { ...makeConn('c2', 'b.example.com', 'Chrome'), chains: ['香港 01', '节点选择'], outbound: '香港 01' },
      { ...makeConn('c3', 'c.example.com', 'curl'), chains: ['DIRECT'], outbound: 'DIRECT' },
    ]
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      connections: initial,
      connection_total: initial.length,
    }
    pollFixture(backend, store)
    const closeSpy = vi.spyOn(backend, 'closeConnections').mockImplementation(async (ids) => {
      const drop = ids ? new Set(ids) : null
      const remaining = drop
        ? store.snapshot.value.connections.filter((row) => !drop.has(row.id))
        : []
      store.snapshot.value = {
        ...store.snapshot.value,
        connections: remaining,
        connection_total: remaining.length,
      }
      return store.snapshot.value
    })

    const wrapper = mount(ConnectionsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // Switch to App aggregate view.
    await wrapper.get('[data-testid="toggle-conn-filters"]').trigger('click')
    await wrapper.get('[data-testid="connection-view-mode"] [data-value="app"]').trigger('click')
    await flushPromises()

    const aggRows = wrapper.findAll('[data-testid="connection-aggregate-row"]')
    expect(aggRows).toHaveLength(2)

    // Single-connection group (curl) disconnects directly without confirmation modal.
    const curlRow = aggRows.find((r) => r.attributes('data-aggregate-key') === 'curl')!
    await curlRow.get('[data-testid="agg-disconnect-group"]').trigger('click')
    await flushPromises()
    expect(closeSpy).toHaveBeenCalledWith(['c3'])
    expect(document.querySelector('[data-testid="confirm-disconnect-all"]')).toBeNull()

    // Multi-connection group (Chrome, 2 connections) opens lightweight count confirmation first.
    const chromeRow = wrapper.findAll('[data-testid="connection-aggregate-row"]').find((r) => r.attributes('data-aggregate-key') === 'Chrome')!
    await chromeRow.get('[data-testid="agg-disconnect-group"]').trigger('click')
    await flushPromises()
    expect(closeSpy).toHaveBeenCalledTimes(1)
    expect(document.querySelector('[data-testid="close-connections-count"]')!.textContent).toContain('2')
    document.querySelector<HTMLElement>('[data-testid="cancel-disconnect-all"]')!.click()
    await flushPromises()

    // Return to details, pause, filter to Chrome's 2 connections, and disconnect via explicit filtered button.
    await wrapper.get('[data-testid="connection-view-mode"] [data-value="details"]').trigger('click')
    await flushPromises()
    // Add one direct row back so we verify only filtered rows are dropped from paused cache.
    store.snapshot.value = {
      ...store.snapshot.value,
      connections: [...store.snapshot.value.connections, { ...makeConn('c4', 'keep.local', 'Safari'), chains: ['DIRECT'], outbound: 'DIRECT' }],
      connection_total: 3,
    }
    await flushPromises()
    await wrapper.get('[data-testid="pause-connections"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="conn-overview-route-proxy"]').trigger('click')
    await flushPromises()

    const filteredBtn = wrapper.get('[data-testid="disconnect-filtered-connections"]')
    expect(filteredBtn.text()).toContain('2')
    await filteredBtn.trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="confirm-disconnect-all"]')).not.toBeNull()
    document.querySelector<HTMLElement>('[data-testid="confirm-disconnect-all"]')!.click()
    await flushPromises()

    expect(closeSpy).toHaveBeenLastCalledWith(['c1', 'c2'])
    // Clear route filter while still paused -> paused cache synced: only c4 remains!
    await wrapper.get('[data-testid="conn-overview-route-proxy"]').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('[data-testid="connection-row"]').map((r) => r.attributes('data-connection-id'))).toEqual(['c4'])
  })

  it('uses selected-connections copy for batch close confirmation and resets batch flag on cancel', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    const initial: ConnectionRow[] = [
      { ...makeConn('b1', 'a.example.com', 'Chrome'), chains: ['香港 01', '节点选择'], outbound: '香港 01' },
      { ...makeConn('b2', 'b.example.com', 'Chrome'), chains: ['香港 01', '节点选择'], outbound: '香港 01' },
      { ...makeConn('b3', 'c.local', 'curl'), chains: ['DIRECT'], outbound: 'DIRECT' },
    ]
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      connections: initial,
      connection_total: initial.length,
    }
    pollFixture(backend, store)
    const closeSpy = vi.spyOn(backend, 'closeConnections').mockImplementation(async (ids) => {
      const drop = ids ? new Set(ids) : null
      const remaining = drop ? store.snapshot.value.connections.filter((row) => !drop.has(row.id)) : []
      store.snapshot.value = {
        ...store.snapshot.value,
        connections: remaining,
        connection_total: remaining.length,
      }
      return store.snapshot.value
    })

    const wrapper = mount(ConnectionsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // Open toolbar overflow menu and enter batch multi-select mode with NO active filters.
    await wrapper.get('[data-testid="page-toolbar-more"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="toggle-conn-batch"]')!.click()
    await flushPromises()

    const checkboxes = wrapper.findAll('[data-testid="connection-row"] input[type="checkbox"]')
    expect(checkboxes).toHaveLength(3)
    await checkboxes[0]!.setValue(true)
    await checkboxes[1]!.setValue(true)
    await flushPromises()

    await wrapper.get('[data-testid="conn-batch-close"]').trigger('click')
    await flushPromises()

    // Title and body reflect batch selection rather than filter results.
    expect(document.querySelector('.modal-head h2')!.textContent).toBe('关闭已选')
    const batchBody = document.querySelector('[data-testid="close-connections-count"]')!.textContent!
    expect(batchBody).toContain('2')
    expect(batchBody).not.toContain('仅当前筛选结果')

    // Cancelling resets confirmFromBatch so a subsequent filtered disconnect displays filter-results copy.
    document.querySelector<HTMLElement>('[data-testid="cancel-disconnect-all"]')!.click()
    await flushPromises()
    expect(closeSpy).not.toHaveBeenCalled()

    await wrapper.get('[data-testid="conn-overview-route-proxy"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="disconnect-filtered-connections"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('.modal-head h2')!.textContent).toBe('关闭筛选结果')
    expect(document.querySelector('[data-testid="close-connections-count"]')!.textContent).toContain('仅当前筛选结果')
    document.querySelector<HTMLElement>('[data-testid="cancel-disconnect-all"]')!.click()
    await flushPromises()

    // Clear filter and confirm batch close -> closes only the 2 selected connections.
    await wrapper.get('[data-testid="conn-overview-route-proxy"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="conn-batch-close"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('.modal-head h2')!.textContent).toBe('关闭已选')
    document.querySelector<HTMLElement>('[data-testid="confirm-disconnect-all"]')!.click()
    await flushPromises()

    expect(closeSpy).toHaveBeenCalledWith(['b1', 'b2'])
    expect(wrapper.findAll('[data-testid="connection-row"]').map((r) => r.attributes('data-connection-id'))).toEqual(['b3'])
  })

  it('renders process-tree view on Billow Rust and shows graceful degradation notice on Mihomo (R10)', async () => {
    const rustBackend = createDemoBackend({ os: 'windows', smart: true })
    const rustStore = createStore(rustBackend)
    await rustStore.start()
    await rustStore.connect()
    rustStore.snapshot.value = {
      ...rustStore.snapshot.value,
      connected: true,
      kernel_running: true,
      engine: 'rust',
      connections: [makeConn('p1', 'api.openai.com', 'cursor.exe')],
      connection_total: 1,
    }
    pollFixture(rustBackend, rustStore)
    const rustWrapper = mount(ConnectionsView, {
      attachTo: document.body,
      global: { provide: { [STORE]: rustStore } },
    })
    cleanups.push(() => {
      rustWrapper.unmount()
      rustStore.stop()
    })
    await flushPromises()

    // Diagnostics summary bar shows only recent actionable anomalies (filtering routine
    // quic_fallback / unmatched_direct / ipv6_blocked / rule_blocked), expands on click,
    // and disappears immediately when cleared.
    await vi.waitFor(() => {
      expect(rustWrapper.find('[data-testid="conn-diagnostics-panel"]').exists()).toBe(true)
    })
    expect(rustWrapper.find('[data-testid="conn-diag-drawer"]').exists()).toBe(false)
    await rustWrapper.get('[data-testid="conn-diag-toggle"]').trigger('click')
    await flushPromises()
    expect(rustWrapper.find('[data-testid="conn-diag-drawer"]').exists()).toBe(true)
    expect(rustWrapper.find('[data-testid="conn-diag-event-2"]').exists()).toBe(true)
    expect(rustWrapper.find('[data-testid="conn-diag-event-1"]').exists()).toBe(false)

    // Clearing anomalies dismisses the banner immediately and clears backend buffer.
    await rustWrapper.get('[data-testid="conn-diag-clear"]').trigger('click')
    await flushPromises()
    expect(rustWrapper.find('[data-testid="conn-diagnostics-panel"]').exists()).toBe(false)

    // Open filter drawer and switch to Process Tree view: verify true tree expand/collapse, natural-language labels & ··· menu.
    await rustWrapper.get('[data-testid="toggle-conn-filters"]').trigger('click')
    await flushPromises()
    await rustWrapper.get('[data-testid="connection-view-mode"] [data-value="process-tree"]').trigger('click')
    await flushPromises()
    const tree = rustWrapper.get('[data-testid="connection-process-tree"]')
    expect(tree.find('[data-testid="pt-filter-segmented"]').exists()).toBe(true)
    expect(tree.find('[data-testid="pt-only-conns"]').attributes('role')).toBe('switch')
    expect(tree.text()).not.toContain('墓碑')
    expect(tree.text()).not.toContain('已退出桥接')

    // Collapse & expand a parent node if present and verify ··· row menu opens.
    const toggleBtn = tree.find('[data-testid^="pt-toggle-"]')
    if (toggleBtn.exists()) {
      const beforeCount = tree.findAll('[data-testid^="pt-node-"]').length
      await toggleBtn.trigger('click')
      await flushPromises()
      const collapsedCount = tree.findAll('[data-testid^="pt-node-"]').length
      expect(collapsedCount).toBeLessThan(beforeCount)
      await toggleBtn.trigger('click')
      await flushPromises()
      expect(tree.findAll('[data-testid^="pt-node-"]').length).toBe(beforeCount)
    }
    const moreBtn = tree.find('[data-testid^="pt-more-"]')
    if (moreBtn.exists()) {
      await moreBtn.trigger('click')
      await flushPromises()
      expect(document.body.querySelectorAll('[role="menuitem"]').length).toBeGreaterThanOrEqual(1)
    }

    // Mihomo edition degrades gracefully without crashing.
    localStorage.clear()
    const mihomoBackend = createDemoBackend({ os: 'windows' })
    const mihomoStore = createStore(mihomoBackend)
    await mihomoStore.start()
    await mihomoStore.connect()
    mihomoStore.snapshot.value = {
      ...mihomoStore.snapshot.value,
      connected: true,
      kernel_running: true,
      engine: 'mihomo',
      connections: [makeConn('m1', 'example.com', 'curl.exe')],
      connection_total: 1,
    }
    pollFixture(mihomoBackend, mihomoStore)
    const mihomoWrapper = mount(ConnectionsView, {
      attachTo: document.body,
      global: { provide: { [STORE]: mihomoStore } },
    })
    cleanups.push(() => {
      mihomoWrapper.unmount()
      mihomoStore.stop()
    })
    await flushPromises()
    await mihomoWrapper.get('[data-testid="toggle-conn-filters"]').trigger('click')
    await flushPromises()
    await mihomoWrapper.get('[data-testid="connection-view-mode"] [data-value="process-tree"]').trigger('click')
    await flushPromises()
    await vi.waitFor(() => {
      expect(mihomoWrapper.get('[data-testid="connection-process-tree"]').text()).toContain('Billow Rust')
    })
  })
})
