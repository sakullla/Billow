import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import type { Backend } from '../lib/backend'
import { normalizeTrafficHistory, type TrafficHistoryEntry, type TrafficHistoryView } from '../lib/types'
import TrafficStatsDialog from './TrafficStatsDialog.vue'

const cleanups: (() => void)[] = []
afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  vi.useRealTimers()
})

const ENTRIES: TrafficHistoryEntry[] = [
  { date: '2026-11-20', profile: '配置 A', group: '节点选择', node: '香港 01', direct: false, upload: 10, download: 100 },
  { date: '2026-11-20', profile: '配置 B', group: '自动选择', node: '日本 02', direct: false, upload: 20, download: 200 },
  { date: '2026-11-20', profile: '配置 A', group: '', node: '', direct: true, upload: 5, download: 50 },
]

function view(overrides: Partial<TrafficHistoryView> = {}): TrafficHistoryView {
  return {
    enabled: true,
    retention_days: 90,
    today: '2026-11-20',
    from: '2026-11-20',
    to: '2026-11-20',
    entries: ENTRIES,
    ...overrides,
  }
}

async function setup(
  initial: TrafficHistoryView,
  overrides: Partial<Pick<Backend, 'exportTrafficStats'>> = {},
) {
  const demo = createDemoBackend()
  let current = initial
  const calls: { range: string; from?: string | null; to?: string | null }[] = []
  const cleared = vi.fn()
  const backend: Backend = {
    ...demo,
    async trafficHistory(range, from, to) {
      calls.push({ range, from, to })
      const start = from ?? current.from
      const end = to ?? current.to
      return { ...current, from: start, to: end }
    },
    async setTrafficRecording(enabled) {
      current = { ...current, enabled }
      const info = await demo.appInfo()
      return { ...info, traffic_history: enabled }
    },
    async clearTrafficHistory() {
      cleared()
      current = { ...current, entries: [] }
    },
    ...overrides,
  }
  const store = createStore(backend)
  store.openTrafficStats()
  const Harness = defineComponent({
    setup() {
      provide(STORE, store)
      return () => h(TrafficStatsDialog, { onClose: () => undefined })
    },
  })
  const wrapper = mount(Harness, { attachTo: document.body })
  await flushPromises()
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  return { wrapper, store, calls, cleared, backend }
}

function find<T extends HTMLElement = HTMLElement>(selector: string): T {
  const element = document.querySelector<T>(selector)
  if (!element) throw new Error(`missing ${selector}`)
  return element
}

async function click(testid: string) {
  find(`[data-testid="${testid}"]`).click()
  await flushPromises()
}

/** Export and clearing sit in the ··· menu (R7). */
async function menu(testid: string) {
  await click('traffic-more')
  await click(testid)
}

describe('TrafficStatsDialog (R43)', () => {
  it('windows a large node breakdown and keeps the last row and full totals accessible', async () => {
    const entries = Array.from({ length: 5000 }, (_, i) => ({
      ...ENTRIES[0]!, node: `Node ${i}`, upload: i + 1, download: i + 1,
    }))
    await setup(view({ entries }))
    const total = find('[data-testid="traffic-total-all"]').textContent
    find('[data-testid="traffic-grouping"] [data-value="node"]').click()
    await flushPromises()

    const rendered = () => [...document.querySelectorAll<HTMLElement>('[data-testid="traffic-row"]')]
    expect(rendered().length).toBeLessThan(80)
    expect(rendered()[0]!.dataset.key).toBe('node:Node 4999')
    expect(find('.traffic-table').getAttribute('aria-rowcount')).toBe('5001')
    const scroller = find('.modal-body')
    scroller.scrollTop = 5000 * 44
    scroller.dispatchEvent(new Event('scroll'))
    await flushPromises()
    expect(rendered().at(-1)?.dataset.key).toBe('node:Node 0')
    expect(rendered().at(-1)?.getAttribute('aria-rowindex')).toBe('5001')
    expect(find('[data-testid="traffic-total-all"]').textContent).toBe(total)
    find('[data-testid="traffic-grouping"] [data-value="profile"]').click()
    await flushPromises()
    expect(rendered().map(row => row.dataset.key)).toEqual(['profile:配置 A'])
  })

  it('says recording is off and turns it on from the empty state', async () => {
    const { store } = await setup(view({ enabled: false, entries: [] }))
    expect(find('[data-testid="traffic-off"]').textContent).toContain('未开启流量记录')
    expect(document.querySelector('[data-testid="traffic-row"]')).toBeNull()
    expect(document.querySelector('[data-testid="traffic-daily-bars"]')).toBeNull()

    await click('traffic-enable')
    expect(store.app.value?.traffic_history).toBe(true)
    // Once the switch is on the controls appear, with an empty state instead of zero totals.
    expect(document.querySelector('[data-testid="traffic-off"]')).toBeNull()
    expect(find('[data-testid="traffic-range"]')).toBeTruthy()
    expect(document.querySelector('[data-testid="traffic-totals"]')).toBeNull()
    expect(find('[data-testid="traffic-empty"]').textContent).toContain('没有记录')
  })

  it('keeps earlier rows readable and clearable after recording is turned off', async () => {
    const { cleared } = await setup(view({ enabled: false, from: '2026-11-14' }))
    // The off banner names the switch, but the rows are still there (R43).
    expect(find('[data-testid="traffic-off"]').textContent).toContain('未开启流量记录')
    expect(document.querySelectorAll('[data-testid="traffic-row"]').length).toBe(3)
    expect(find('[data-testid="traffic-total-download"]').textContent).toContain('350 B')
    expect(find('[data-testid="traffic-daily-bars"]')).toBeTruthy()

    await menu('traffic-clear')
    await click('traffic-clear-confirm')
    expect(cleared).toHaveBeenCalledTimes(1)
    // With no rows left the dialog falls back to the on-switch empty state.
    expect(find('[data-testid="traffic-off"]').textContent).toContain('未开启流量记录')
    expect(document.querySelector('[data-testid="traffic-row"]')).toBeNull()
    expect(document.querySelector('[data-testid="traffic-enable"]')).not.toBeNull()
  })

  it('distinguishes same-name profiles and keeps the totals in each grouping', async () => {
    const entries = [
      { ...ENTRIES[0]!, profile_id: 'p1' },
      { ...ENTRIES[0]!, profile_id: 'p2', upload: 20, download: 200 },
      { ...ENTRIES[2]!, direct: false, upload: 3, download: 30 },
      { ...ENTRIES[1]!, profile: 'direct', group: 'direct', node: 'direct' },
      ENTRIES[2]!,
    ]
    await setup(normalizeTrafficHistory(view({ from: '2026-11-14', entries })))
    const profileRows = () => [...document.querySelectorAll<HTMLTableRowElement>('[data-testid="traffic-row"]')]
    expect(profileRows()).toHaveLength(5)
    for (const [label, download] of [
      ['配置 A (p1)', '100 B'],
      ['配置 A (p2)', '200 B'],
      ['配置 A (旧记录)', '30 B'],
      ['direct', '200 B'],
      ['直连', '50 B'],
    ]) {
      expect(profileRows().find((row) => row.querySelector('.traffic-label-text')?.textContent?.trim() === label)?.cells[1]?.textContent).toContain(download)
    }
    expect(find('[data-testid="traffic-total-download"]').textContent).toContain('580 B')
    expect(find('[data-testid="traffic-total-upload"]').textContent).toContain('58 B')
    expect(find('[data-testid="traffic-total-all"]').textContent).toContain('638 B')
    expect(find('[data-testid="traffic-daily-bars"]')).toBeTruthy()

    // Grouping by node keeps DIRECT/REJECT in one "Direct" row.
    find('[data-testid="traffic-grouping"] [data-value="node"]').click()
    await flushPromises()
    const nodeKeys = profileRows().map((row) => row.dataset.key)
    expect(nodeKeys).toContain('direct')
    expect(nodeKeys).toContain('node:direct')
    expect(nodeKeys).toContain('node:香港 01')
    expect(find('[data-key="node:香港 01"]').textContent).toContain('300 B')
    expect(find('[data-key="node:"]').textContent).toContain('未知')
    const direct = find('[data-key="direct"]')
    expect(direct.textContent).toContain('直连')
    expect(direct.textContent).toContain('55 B')

    // Grouping by proxy group is the third view over the same numbers.
    find('[data-testid="traffic-grouping"] [data-value="group"]').click()
    await flushPromises()
    expect(profileRows().map((row) => row.dataset.key)).toContain('group:节点选择')
    expect(profileRows().map((row) => row.dataset.key)).toContain('group:direct')
    expect(find('[data-key="group:direct"]').textContent).toContain('200 B')
    expect(find('[data-testid="traffic-total-all"]').textContent).toContain('638 B')
  })

  it('skips the daily chart for a one-day range, where there is nothing to compare', async () => {
    await setup(view())
    expect(document.querySelectorAll('[data-testid="traffic-row"]').length).toBe(3)
    expect(document.querySelector('[data-testid="traffic-daily-bars"]')).toBeNull()
  })

  it('switches ranges, keeps custom inside the retention window and clears everything', async () => {
    const { calls, cleared } = await setup(view())

    find('[data-testid="traffic-range"] [data-value="7d"]').click()
    await flushPromises()
    expect(calls.at(-1)?.range).toBe('7d')

    find('[data-testid="traffic-range"] [data-value="custom"]').click()
    await flushPromises()
    const from = find<HTMLInputElement>('[data-testid="traffic-from"]')
    const to = find<HTMLInputElement>('[data-testid="traffic-to"]')
    // The pickers cannot reach past the 90-day retention window.
    expect(from.min).toBe('2026-08-23')
    expect(from.max).toBe('2026-11-20')
    expect(to.max).toBe('2026-11-20')
    from.value = '2026-11-01'
    from.dispatchEvent(new Event('input', { bubbles: true }))
    from.dispatchEvent(new Event('change', { bubbles: true }))
    await flushPromises()
    expect(calls.at(-1)).toMatchObject({ range: 'custom', from: '2026-11-01' })

    // Clear-all asks first, then empties the view.
    expect(document.querySelector('[data-testid="traffic-clear-confirm"]')).toBeNull()
    await menu('traffic-clear')
    expect(document.querySelector('[data-testid="traffic-clear-confirm"]')).not.toBeNull()
    await click('traffic-clear-cancel')
    expect(cleared).not.toHaveBeenCalled()
    await menu('traffic-clear')
    await click('traffic-clear-confirm')
    expect(cleared).toHaveBeenCalledTimes(1)
    expect(document.querySelector('[data-testid="traffic-row"]')).toBeNull()
    expect(find('[data-testid="traffic-empty"]')).toBeTruthy()
  })

  it('exports CSV with formula and comma escaping and JSON via browser fallback with deferred revoke', async () => {
    vi.useFakeTimers()
    const entries: TrafficHistoryEntry[] = [
      { date: '2026-11-20', profile: '=CMD("calc")', group: '节点,选择', node: '香港 "01"', direct: false, upload: 12, download: 120 },
      { date: '2026-11-20', profile: '+SUM(A1)', group: '-bad', node: '@evil', direct: false, upload: 5, download: 50 },
    ]
    const { wrapper } = await setup(view({ entries }))

    const blobs: Blob[] = []
    const downloads: string[] = []
    const createSpy = vi.spyOn(URL, 'createObjectURL').mockImplementation((blob: Blob | MediaSource) => {
      blobs.push(blob as Blob)
      return `blob:mock-${blobs.length}`
    })
    const revokeSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download)
    })

    try {
      await menu('traffic-export-csv')
      expect(blobs).toHaveLength(1)
      expect(downloads[0]).toBe('billow-traffic-2026-11-20.csv')
      // Revocation is deferred so browser downloads do not race the blob URL.
      expect(revokeSpy).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(1000)
      expect(revokeSpy).toHaveBeenCalledWith('blob:mock-1')
      const csvText = await blobs[0]!.text()
      expect(csvText.startsWith('\uFEFFdate,profile,group,node,direct,download,upload,total')).toBe(true)
      // Formula prefixes and CSV delimiters/quotes must be safely escaped.
      expect(csvText).toContain('"\'=CMD(""calc"")","节点,选择","香港 ""01""",false,120,12,132')
      expect(csvText).toContain("'+SUM(A1),'-bad,'@evil,false,50,5,55")

      await menu('traffic-export-json')
      expect(blobs).toHaveLength(2)
      expect(downloads[1]).toBe('billow-traffic-2026-11-20.json')
      expect(revokeSpy).not.toHaveBeenCalledWith('blob:mock-2')
      // Unmounting flushes pending deferred revocations immediately without leaking timers.
      wrapper.unmount()
      expect(revokeSpy).toHaveBeenCalledWith('blob:mock-2')
      const parsed = JSON.parse(await blobs[1]!.text())
      expect(parsed.from).toBe('2026-11-20')
      expect(parsed.to).toBe('2026-11-20')
      expect(parsed.totals).toEqual({ download: 170, upload: 17, total: 187 })
      expect(parsed.entries).toHaveLength(2)
    } finally {
      createSpy.mockRestore()
      revokeSpy.mockRestore()
      clickSpy.mockRestore()
    }
  })

  it('uses native Tauri file export when the backend returns a saved path and skips browser blob download', async () => {
    const exported: { filename: string; content: string }[] = []
    const { store } = await setup(view(), {
      async exportTrafficStats(filename, content) {
        exported.push({ filename, content })
        return `/Users/demo/Downloads/${filename}`
      },
    })
    const createSpy = vi.spyOn(URL, 'createObjectURL')

    try {
      await menu('traffic-export-csv')
      expect(exported).toHaveLength(1)
      expect(exported[0]!.filename).toBe('billow-traffic-2026-11-20.csv')
      expect(exported[0]!.content).toContain('date,profile,group,node,direct,download,upload,total')
      expect(createSpy).not.toHaveBeenCalled()
      expect(store.toasts.value.at(-1)?.text).toContain('/Users/demo/Downloads/billow-traffic-2026-11-20.csv')

      await menu('traffic-export-json')
      expect(exported).toHaveLength(2)
      expect(exported[1]!.filename).toBe('billow-traffic-2026-11-20.json')
      expect(JSON.parse(exported[1]!.content).entries).toHaveLength(3)
      expect(createSpy).not.toHaveBeenCalled()
      expect(store.toasts.value.at(-1)?.text).toContain('/Users/demo/Downloads/billow-traffic-2026-11-20.json')
    } finally {
      createSpy.mockRestore()
    }
  })

  it('disables export and clearing when no traffic records exist', async () => {
    await setup(view({ enabled: true, entries: [] }))
    expect(document.querySelector('[data-testid="traffic-export-csv"]')).toBeNull()
    await click('traffic-more')
    for (const id of ['traffic-export-csv', 'traffic-export-json', 'traffic-clear']) {
      expect(find(`[data-testid="${id}"]`).getAttribute('aria-disabled'), id).toBe('true')
    }
  })

  it('keeps every range and grouping reachable at 390px and puts export/clear behind ··· with a confirmation (R7)', async () => {
    const { cleared } = await setup(view())
    // Range is one full-width segmented row; the groupings scroll sideways in their own row.
    expect(find('[data-testid="traffic-range"]').classList).toContain('block')
    const grouping = find('[data-testid="traffic-grouping"]')
    expect(grouping.classList).toContain('scrollable')
    expect([...grouping.querySelectorAll('[data-value]')].map((el) => el.getAttribute('data-value'))).toEqual(['profile', 'group', 'node'])
    // The selected grouping is scrolled into view inside its row.
    Object.defineProperty(grouping, 'clientWidth', { configurable: true, value: 120 })
    const node = grouping.querySelector<HTMLElement>('[data-value="node"]')!
    Object.defineProperty(node, 'offsetLeft', { configurable: true, value: 200 })
    Object.defineProperty(node, 'offsetWidth', { configurable: true, value: 60 })
    node.click()
    await flushPromises()
    expect(grouping.scrollLeft).toBeGreaterThan(0)

    // No visible export or clear buttons until ··· is opened.
    expect(document.querySelector('[data-testid="traffic-clear"]')).toBeNull()
    await click('traffic-more')
    expect([...document.querySelectorAll('.menu [data-menu-item]')].map((el) => el.getAttribute('data-menu-item'))).toEqual([
      'export-csv', 'export-json', 'clear',
    ])
    await click('traffic-clear')
    // Clearing asks in its own dialog first.
    expect(find('[data-testid="traffic-clear-confirm-box"]').textContent).toBeTruthy()
    expect(cleared).not.toHaveBeenCalled()
    await click('traffic-clear-confirm')
    expect(cleared).toHaveBeenCalledTimes(1)

    // Retention is a footnote, and each row shows its share of the total.
    expect(find('[data-testid="traffic-retention"]').textContent).toContain('90')
  })

  it('shows each row share of the total', async () => {
    await setup(view())
    const percents = [...document.querySelectorAll('[data-testid="traffic-row-percent"]')].map((el) => el.textContent)
    // 220 + 110 + 55 of 385 bytes.
    expect(percents).toEqual(['57%', '29%', '14%'])
  })

  it('explains an empty range and offers to turn insights on (R7)', async () => {
    const { store } = await setup(view({ entries: [] }))
    const info = await createDemoBackend().appInfo()
    store.app.value = { ...info, traffic_history: true, traffic_insights: false }
    await flushPromises()
    expect(find('[data-testid="traffic-empty"]').textContent).toContain('没有记录')
    await click('traffic-enable-insights')
    expect(store.app.value?.traffic_insights).toBe(true)
  })

  it('exposes data-label metadata on numeric cells for narrow 375px compact stacked layout', async () => {
    const hugeEntries: TrafficHistoryEntry[] = [
      {
        date: '2026-11-20',
        profile: '主力高速订阅超长名称测试',
        group: '节点选择',
        node: '香港 01',
        direct: false,
        upload: 128 * 1024 ** 3,
        download: 896 * 1024 ** 3,
      },
    ]
    await setup(view({ entries: hugeEntries }))
    const row = find<HTMLTableRowElement>('[data-testid="traffic-row"]')
    expect(row.cells[1]?.getAttribute('data-label')).toBe('下载')
    expect(row.cells[2]?.getAttribute('data-label')).toBe('上传')
    expect(row.cells[3]?.getAttribute('data-label')).toBe('合计')
    expect(row.cells[1]?.textContent).toContain('896')
    expect(row.cells[2]?.textContent).toContain('128')
    expect(row.cells[3]?.textContent).toContain('1.00 TB')
  })
})

describe('demo traffic history (R43)', () => {
  const sum = (recorded: TrafficHistoryView) =>
    recorded.entries.reduce((total, entry) => total + entry.upload + entry.download, 0)

  it('records only while enabled and resumes without counting old bytes twice', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend()
    const connected = backend.connect()
    await vi.advanceTimersByTimeAsync(700)
    await connected
    await backend.state()
    await backend.state()
    expect((await backend.trafficHistory('today')).entries).toHaveLength(0)
    expect((await backend.appInfo()).traffic_history).toBe(false)

    await backend.setTrafficRecording(true)
    // The first poll after enabling only adopts the open connections.
    await backend.state()
    const seeded = await backend.trafficHistory('today')
    expect(seeded.enabled).toBe(true)
    expect(seeded.entries).toHaveLength(0)
    await backend.state()
    const recorded = await backend.trafficHistory('today')
    expect(recorded.entries.length).toBeGreaterThan(0)
    const before = sum(recorded)

    await backend.setTrafficRecording(false)
    await backend.state()
    await backend.state()
    expect(sum(await backend.trafficHistory('today'))).toBe(before)

    // Enabling again adopts the still-open connections: no bytes come back.
    await backend.setTrafficRecording(true)
    await backend.state()
    expect(sum(await backend.trafficHistory('today'))).toBe(before)
    // Only traffic after the switch is added.
    await backend.state()
    expect(sum(await backend.trafficHistory('today'))).toBeGreaterThan(before)
  })
})

describe('TrafficStatsDialog traffic insights (R7, R9)', () => {
  const INSIGHTS = {
    apps: [
      { name: 'Google Chrome', upload: 30, download: 300, proxy: 300, direct: 30 },
      { name: '*unknown*', upload: 2, download: 20, proxy: 11, direct: 11 },
    ],
    domains: [
      { name: 'youtube.com', upload: 10, download: 200, proxy: 210, direct: 0 },
      { name: '*other*', upload: 1, download: 9, proxy: 5, direct: 5 },
    ],
    proxy: 311,
    direct: 41,
  }

  async function setupInsights(insightsOn: boolean) {
    const ctx = await setup(view())
    const insightCalls = vi.fn()
    const clearedInsights = vi.fn()
    ctx.backend.trafficInsights = async () => {
      insightCalls()
      return INSIGHTS
    }
    ctx.backend.clearTrafficInsights = async () => {
      clearedInsights()
    }
    const info = await createDemoBackend().appInfo()
    ctx.store.app.value = { ...info, traffic_history: true, traffic_insights: insightsOn, home_today_usage: false }
    await flushPromises()
    return { ...ctx, insightCalls, clearedInsights }
  }

  it('keeps the dialog unchanged and reads no insights while insights are off', async () => {
    const { insightCalls } = await setupInsights(false)
    const options = [...document.querySelectorAll('[data-testid="traffic-grouping"] [data-value]')].map((el) => el.getAttribute('data-value'))
    expect(options).toEqual(['profile', 'group', 'node'])
    expect(document.querySelector('[data-testid="traffic-proxy-share"]')).toBeNull()
    expect(document.querySelector('[data-testid="traffic-clear-insights"]')).toBeNull()
    expect(document.querySelector('[data-testid="traffic-home-usage-row"]')).toBeNull()
    expect(insightCalls).not.toHaveBeenCalled()
  })

  it('ranks apps and domains, shows the proxy share and clears only the insight rows', async () => {
    const { insightCalls, clearedInsights, cleared, store } = await setupInsights(true)
    expect(insightCalls).toHaveBeenCalled()
    const options = [...document.querySelectorAll('[data-testid="traffic-grouping"] [data-value]')].map((el) => el.getAttribute('data-value'))
    expect(options).toEqual(['profile', 'group', 'node', 'app', 'domain'])
    expect(find('[data-testid="traffic-proxy-share"]').textContent).toContain('代理 88%')
    expect(find('[data-testid="traffic-proxy-share"]').textContent).toContain('直连 12%')

    find('[data-testid="traffic-grouping"] [data-value="app"]').click()
    await flushPromises()
    const appRows = [...document.querySelectorAll('[data-testid="traffic-row"] .traffic-label-text')].map((el) => el.textContent)
    expect(appRows).toEqual(['Google Chrome', '未知应用'])
    expect(document.querySelector('[data-testid="traffic-unknown-app-note"]')).not.toBeNull()

    find('[data-testid="traffic-grouping"] [data-value="domain"]').click()
    await flushPromises()
    const domainRows = [...document.querySelectorAll('[data-testid="traffic-row"] .traffic-label-text')].map((el) => el.textContent)
    expect(domainRows).toEqual(['youtube.com', '其他'])
    expect(document.querySelector('[data-testid="traffic-unknown-app-note"]')).toBeNull()

    await menu('traffic-clear-insights')
    await click('traffic-clear-insights-confirm')
    expect(clearedInsights).toHaveBeenCalledTimes(1)
    expect(cleared).not.toHaveBeenCalled()
    expect(document.querySelectorAll('[data-testid="traffic-row"]')).toHaveLength(0)

    // Turning insights off falls back to a history grouping.
    store.app.value = { ...store.app.value!, traffic_insights: false }
    await flushPromises()
    expect(document.querySelector('[data-testid="traffic-grouping"] [data-value="domain"]')).toBeNull()
    expect(document.querySelectorAll('[data-testid="traffic-row"]').length).toBeGreaterThan(0)
  })

  it('offers the Home today-usage switch beside the insights', async () => {
    const { store } = await setupInsights(true)
    const toggle = find('[data-testid="traffic-home-usage-toggle"]')
    expect(toggle.getAttribute('aria-checked')).toBe('false')
    toggle.click()
    await flushPromises()
    expect(store.app.value?.home_today_usage).toBe(true)
  })

  it('shows 24-hour hourly bars on Today view and includes Insights apps & domains in CSV/JSON export (R8)', async () => {
    const hourly = Array.from({ length: 24 }, (_, hour) => ({
      hour,
      upload: hour === 14 ? 500 : 0,
      download: hour === 14 ? 5000 : hour === 9 ? 1200 : 0,
    }))
    const exported: { filename: string; content: string }[] = []
    const ctx = await setup(view({ hourly_today: hourly }), {
      async exportTrafficStats(filename, content) {
        exported.push({ filename, content })
        return `/tmp/${filename}`
      },
    })
    ctx.backend.trafficInsights = async () => INSIGHTS
    const info = await createDemoBackend().appInfo()
    ctx.store.app.value = { ...info, traffic_history: true, traffic_insights: true }
    await flushPromises()

    // Today view renders 24 hourly bars and no multi-day daily chart.
    expect(document.querySelector('[data-testid="traffic-daily-bars"]')).toBeNull()
    expect(document.querySelector('[data-testid="traffic-hourly-bars"]')).not.toBeNull()
    expect(document.querySelectorAll('[data-testid="traffic-hourly-bar"]')).toHaveLength(24)

    await menu('traffic-export-csv')
    expect(exported).toHaveLength(1)
    expect(exported[0]!.content).toContain('insight_kind,name,download,upload,total,proxy,direct')
    expect(exported[0]!.content).toContain('app,Google Chrome,300,30,330,300,30')
    expect(exported[0]!.content).toContain('domain,youtube.com,200,10,210,210,0')

    await menu('traffic-export-json')
    expect(exported).toHaveLength(2)
    const parsed = JSON.parse(exported[1]!.content)
    expect(parsed.hourly_today).toHaveLength(24)
    expect(parsed.insights.apps.map((a: { name: string }) => a.name)).toContain('Google Chrome')
    expect(parsed.insights.domains.map((d: { name: string }) => d.name)).toContain('youtube.com')
  })
})
