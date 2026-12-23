import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import { DENSITY_ROWS } from '../lib/ui/density'
import type { ConnectionRow, FullOverridePreview } from '../lib/types'
import OverrideLibraryModal from '../components/OverrideLibraryModal.vue'
import VisualRulesModal from '../components/VisualRulesModal.vue'
import ConnectionsView from './ConnectionsView.vue'
import RulesView from './RulesView.vue'

const cleanups: (() => void)[] = []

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

// The desktop connection tables are virtualized at a fixed pitch. If live content
// (stacked ↓/↑ speeds) can grow a row past it, scrollHeight changes on every poll
// and the list jumps while the user scrolls.
describe('ConnectionsView desktop row pitch', () => {
  const source = readFileSync(join(__dirname, 'ConnectionsView.vue'), 'utf8')

  it('pins every data row and cell to the density row height the script uses', () => {
    const row = /\.conn-table tbody tr:not\(\.v-spacer\) \{([^}]*)\}/.exec(source)?.[1] ?? ''
    const cell = /\.conn-table tbody tr:not\(\.v-spacer\) > td \{([^}]*)\}/.exec(source)?.[1] ?? ''
    expect(source).toContain('const tableRow = () => densityRows.value.connection')
    expect(row).toContain('height: var(--conn-row-h)')
    expect(cell).toContain('height: var(--conn-row-h)')
    expect(cell).toContain('max-height: var(--conn-row-h)')
    expect(cell).toMatch(/padding-top: 0/)
    expect(cell).toMatch(/padding-bottom: 0/)
  })

  it('keeps the stacked dual speed within the tightest row, at the low-DPI minimum size', () => {
    const dual = /\.conn-speed-dual \{([^}]*)\}/.exec(source)?.[1] ?? ''
    expect(dual).toContain('font-size: max(var(--font-min), 11px)')
    const lineHeight = Number(/line-height: ([\d.]+);/.exec(dual)?.[1])
    expect(12 * lineHeight * 2).toBeLessThan(DENSITY_ROWS.compact.connection - 8)
  })

  it('pins aggregate cards to the virtual AGG_CARD_ROW height', () => {
    const aggPitch = Number(/const AGG_CARD_ROW = (\d+)/.exec(source)?.[1])
    expect(aggPitch).toBe(84)
    const card = /\.conn-list \.conn\.conn-agg-card \{([^}]*)\}/.exec(source)?.[1] ?? ''
    expect(card).toContain(`height: ${aggPitch}px`)
    expect(card).toContain(`min-height: ${aggPitch}px`)
    expect(card).toContain('overflow: hidden')
  })
})

describe('tool view virtualization pitch & layout alignment', () => {
  const toolsCss = readFileSync(join(__dirname, '../styles/views/tools.css'), 'utf8')
  const rulesSource = readFileSync(join(__dirname, 'RulesView.vue'), 'utf8')
  const appsSource = readFileSync(join(__dirname, 'AppsView.vue'), 'utf8')
  const resourcesSource = readFileSync(join(__dirname, 'ResourcesView.vue'), 'utf8')
  const overrideSource = readFileSync(join(__dirname, '../components/OverrideLibraryModal.vue'), 'utf8')

  it('aligns RulesView desktop ROW_HEIGHT (density) and AppsView APP_ROW (72px) with tools.css', () => {
    expect(rulesSource).toContain('const ROW_HEIGHT = computed(() => (props.compact ? 92 : densityRows.value.rule))')
    expect(toolsCss).toMatch(/\.rule-row\s*\{[^}]*height:\s*var\(--rule-row-h\);/)
    expect(appsSource).toMatch(/const APP_ROW = 72\b/)
    expect(toolsCss).toMatch(/\.app-row\s*\{[^}]*height:\s*72px;/)
  })

  it('removes the artificial 52vh nested scroll box from ResourcesView & tools.css and unifies .diff-line grid layout', () => {
    expect(toolsCss).not.toContain('52vh')
    expect(resourcesSource).not.toContain('52vh')
    expect(overrideSource).toMatch(/\.diff-line\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*18px minmax\(0, 1fr\);/)
  })
})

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
    start: new Date(Date.now() - 10_000).toISOString(),
  }
}

describe('ConnectionsView quick-add rules, >500 search & export (R1)', () => {
  it('supports quick-add rules from desktop/mobile rows and aggregate views with duplicate protection', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    const customConnections = [
      makeConn('c1', 'api.openai.com', 'Cursor'),
      makeConn('c2', 'cdn.example.net', 'Chrome'),
    ]
    const origAddVisualRule = backend.addVisualRule.bind(backend)
    vi.spyOn(backend, 'addVisualRule').mockImplementation(async (rule, prepend) => {
      const next = await origAddVisualRule(rule, prepend)
      return {
        ...next,
        connected: true,
        kernel_running: true,
        active_id: 'p1',
        connections: customConnections,
        connection_total: customConnections.length,
      }
    })
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      active_id: 'p1',
      node_catalog: [
        {
          name: '节点选择',
          kind: 'manual',
          group_type: 'select',
          now: '香港 01',
          sort: 'default',
          icon: null,
          nodes: [{ name: '香港 01', delay_ms: 40, failed: false, selected: true, node_type: 'vless', tags: [] }],
        },
        {
          name: '流媒体',
          kind: 'manual',
          group_type: 'select',
          now: '香港 01',
          sort: 'default',
          icon: null,
          nodes: [{ name: '香港 01', delay_ms: 40, failed: false, selected: true, node_type: 'vless', tags: [] }],
        },
      ],
      connections: customConnections,
      connection_total: customConnections.length,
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

    // Desktop row right-click -> quick-add REJECT writes visual rule in place
    await wrapper.findAll('[data-testid="connection-row"]')[0]!.trigger('contextmenu')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="quick-rule-reject"]')!.click()
    await vi.waitFor(() => {
      expect(store.visualRules.value.rules.some((r) => r.value === 'openai.com' && r.policy === 'REJECT')).toBe(true)
    })

    // Duplicate rule shows clear feedback without creating a duplicate entry
    const countAfterFirst = store.visualRules.value.rules.length
    await wrapper.findAll('[data-testid="connection-row"]')[0]!.trigger('contextmenu')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="quick-rule-reject"]')!.click()
    await flushPromises()
    expect(store.visualRules.value.rules.length).toBe(countAfterFirst)
    expect(store.toasts.value.some((t) => t.text.includes('规则已存在，未重复添加'))).toBe(true)

    // Desktop row right-click -> quick-add via proxy group opens picker when multiple groups exist
    await wrapper.findAll('[data-testid="connection-row"]')[1]!.trigger('contextmenu')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="quick-rule-proxy"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="quick-rule-group-modal"]')).not.toBeNull()
    document.querySelector<HTMLButtonElement>('[data-testid="quick-rule-pick-流媒体"]')!.click()
    await vi.waitFor(() => {
      expect(store.visualRules.value.rules.some((r) => r.value === 'example.net' && r.policy === '流媒体')).toBe(true)
    })

    // Switch to 按应用 aggregate view and quick-add PROCESS-NAME DIRECT via context menu
    await wrapper.get('[data-testid="connection-view-mode"] [data-value="app"]').trigger('click')
    await flushPromises()
    await wrapper.findAll('[data-testid="connection-aggregate-row"]')[0]!.trigger('contextmenu')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="quick-rule-direct"]')!.click()
    await vi.waitFor(() => {
      expect(
        store.visualRules.value.rules.some((r) => r.rule_type === 'PROCESS-NAME' && r.policy === 'DIRECT'),
      ).toBe(true)
    })
  })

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
    document.querySelector<HTMLElement>('[data-testid="export-connections-json"]')!.click()
    await flushPromises()
    expect(exportSpy).toHaveBeenCalledTimes(2)
    const [jsonName, jsonBody] = exportSpy.mock.calls[1]!
    expect(jsonName).toMatch(/^billow-connections-active-\d{8}-\d{6}\.json$/)
    const parsed = JSON.parse(jsonBody) as Array<{ host: string; process: string; chains: string[] }>
    expect(parsed).toHaveLength(1)
    expect(parsed[0]!.host).toBe('tail-599.example.com')
    expect(parsed[0]!.process).toBe('TailApp')
    expect(parsed[0]!.chains).toEqual(['节点选择', '香港 01'])

    // Mobile aggregate view has action button for quick-add rules
    await wrapper.get('[data-testid="toggle-conn-filters"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="connection-view-mode"] [data-value="app"]')!.click()
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="close-conn-filter-sheet"]')!.click()
    await flushPromises()
    await wrapper.get('[data-testid="agg-card-actions"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLElement>('[data-testid="context-menu"] [data-menu-item="quick-rule-reject"]')!.click()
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

describe('VisualRulesModal R4 extensions (no-resolve, 6 new types, position & validation)', () => {
  it('supports RULE-SET no-resolve, validates new rule types inline, and persists before_match position', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()
    const saveSpy = vi.spyOn(store, 'saveVisualRules')

    const wrapper = mount(VisualRulesModal, {
      attachTo: document.body,
      props: { open: true, profileId: 'p1', compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    document.querySelector<HTMLButtonElement>('[data-testid="visual-rules-add-toggle"]')!.click()
    await flushPromises()

    // Select RULE-SET -> expand advanced options -> no-resolve toggle is available
    const typeTrigger = document.querySelector<HTMLButtonElement>('[data-testid="visual-rule-type"]')!
    typeTrigger.click()
    await flushPromises()
    const pickOption = async (type: string) => {
      const opt = document.querySelector<HTMLElement>(`[role="option"][data-option-value="${type}"]`)
      if (!opt) throw new Error(`missing option ${type}`)
      opt.click()
      await flushPromises()
    }
    await pickOption('RULE-SET')
    document.querySelector<HTMLButtonElement>('[data-testid="visual-rule-advanced-toggle"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="visual-rule-no-resolve"]')).not.toBeNull()

    // Switch to DOMAIN-REGEX and test invalid regex rejection
    document.querySelector<HTMLButtonElement>('[data-testid="visual-rule-type"]')!.click()
    await flushPromises()
    await pickOption('DOMAIN-REGEX')
    const valInput = document.querySelector<HTMLInputElement>('[data-testid="visual-rule-value"]')!
    valInput.value = '[unclosed'
    valInput.dispatchEvent(new Event('input', { bubbles: true }))
    document.querySelector<HTMLButtonElement>('[data-testid="visual-rule-add"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="visual-rule-error"]')?.textContent).toContain('无效的正则表达式')

    // Valid DOMAIN-REGEX + before_match position
    valInput.value = '^api\\.example\\.com$'
    valInput.dispatchEvent(new Event('input', { bubbles: true }))
    document.querySelector<HTMLButtonElement>('[data-testid="visual-rule-position"] [data-value="before_match"]')!.click()
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="visual-rule-add"]')!.click()
    await flushPromises()

    expect(document.querySelector('[data-testid="visual-rule-position-tag"]')).not.toBeNull()
    document.querySelector<HTMLButtonElement>('[data-testid="visual-rules-save"]')!.click()
    await flushPromises()
    expect(saveSpy).toHaveBeenCalledWith(
      expect.arrayContaining([
        expect.objectContaining({
          rule_type: 'DOMAIN-REGEX',
          value: '^api\\.example\\.com$',
          position: 'before_match',
        }),
      ]),
    )
  })
})

describe('OverrideLibraryModal full pipeline preview (R4)', () => {
  it('renders stage-by-stage diff preview, truncation notice, and stage errors', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await store.start()

    const mockPreview: FullOverridePreview = {
      profile_id: 'p1',
      profile_name: '星河云',
      stages: [
        {
          stage: 'raw',
          label: '原始订阅',
          steps: [],
          counts: { proxies: 10, proxy_groups: 3, rules: 50, lines: 25000 },
          changed_keys: [],
          added_lines: 0,
          removed_lines: 0,
          yaml_preview: 'mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n',
          truncated: true,
          total_lines: 25000,
          error: null,
        },
        {
          stage: 'visual_rules',
          label: '可视化分流规则',
          steps: [
            {
              source_id: 'vr',
              name: '可视化分流规则',
              kind: 'visual_rules',
              logs: ['injected 1 rule'],
              error: null,
              skipped_reason: null,
            },
          ],
          counts: { proxies: 10, proxy_groups: 3, rules: 51, lines: 25001 },
          changed_keys: ['rules'],
          added_lines: 1,
          removed_lines: 0,
          yaml_preview: 'mixed-port: 7890\nrules:\n  - DOMAIN-SUFFIX,openai.com,DIRECT\n  - MATCH,DIRECT\n',
          truncated: true,
          total_lines: 25001,
          error: null,
        },
      ],
      final_yaml: 'mixed-port: 7890\nrules:\n  - DOMAIN-SUFFIX,openai.com,DIRECT\n  - MATCH,DIRECT\n',
      final_truncated: true,
      final_total_lines: 25001,
      logs: ['injected 1 rule'],
      visual_rule_warnings: [],
      error_stage: null,
      error: null,
    }
    vi.spyOn(backend, 'previewFullOverridePipeline').mockResolvedValue(mockPreview)

    const wrapper = mount(OverrideLibraryModal, {
      attachTo: document.body,
      props: { open: true, profileId: 'p1', compact: false },
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    document.querySelector<HTMLButtonElement>('[data-testid="open-full-pipeline-preview"]')!.click()
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="full-pipeline-preview-panel"]')).not.toBeNull()
    })

    expect(document.querySelector('[data-testid="full-pipeline-truncated"]')?.textContent).toContain('25001')
    expect(document.querySelector('[data-testid="full-pipeline-diff"]')?.textContent).toContain('openai.com')
    expect(document.querySelector('[data-testid="full-pipeline-steps"]')?.textContent).toContain('injected 1 rule')

    // Switch stage to raw
    document.querySelector<HTMLButtonElement>('[data-testid="pipeline-stage-raw"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="full-pipeline-truncated"]')?.textContent).toContain('25000')
  })
})
