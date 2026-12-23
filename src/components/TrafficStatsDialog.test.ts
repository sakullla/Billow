import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { trafficPreferences } from '../lib/toolResults'
import { closeTopLayer } from '../lib/ui/focus'
import { createStore, STORE } from '../lib/store'
import type { Backend } from '../lib/backend'
import { normalizeTrafficHistory, type TrafficHistoryEntry, type TrafficHistoryView } from '../lib/types'
import TrafficStatsDialog from './TrafficStatsDialog.vue'
import rankingSource from './traffic/TrafficRanking.vue?raw'

const cleanups: (() => void)[] = []
beforeEach(() => {
  localStorage.clear()
  trafficPreferences.clear()
  // The day the fixtures call today. Only the date is fixed; timers stay real.
  vi.useFakeTimers({ toFake: ['Date'], now: new Date(2026, 10, 20, 15, 30) })
})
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

async function choose(testid: string, value: string) {
  find(`[data-testid="${testid}"] [data-value="${value}"]`).click()
  await flushPromises()
}

describe('TrafficStatsDialog (R43)', () => {
  it('windows a large node breakdown and keeps the last row and full totals accessible', async () => {
    const entries = Array.from({ length: 5000 }, (_, i) => ({
      ...ENTRIES[0]!, node: `Node ${i}`, upload: i + 1, download: i + 1,
    }))
    await setup(view({ entries }))
    const total = find('[data-testid="traffic-total-all"]').textContent
    await choose('traffic-grouping', 'node')

    const rendered = () => [...document.querySelectorAll<HTMLElement>('[data-testid="traffic-row"]')]
    // The first rows only, until the rest is asked for.
    expect(rendered()).toHaveLength(10)
    await click('traffic-show-all')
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
    const { cleared } = await setup(view({ enabled: false }))
    await choose('traffic-range', 'week')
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
    await setup(normalizeTrafficHistory(view({ entries })))
    await choose('traffic-range', 'week')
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

  it('says when a single day has no hourly data instead of drawing zeros', async () => {
    await setup(view())
    expect(document.querySelectorAll('[data-testid="traffic-row"]').length).toBe(3)
    expect(document.querySelector('[data-testid="traffic-daily-bars"]')).toBeNull()
    expect(document.querySelector('[data-testid="traffic-hourly-bars"]')).toBeNull()
    expect(find('[data-testid="traffic-no-hours"]').textContent).toContain('没有小时数据')
  })

  it('switches ranges, keeps custom inside the retention window and clears everything', async () => {
    const { calls, cleared } = await setup(view())

    expect(calls[0]).toEqual({ range: 'today', from: null, to: null })
    await choose('traffic-range', 'week')
    expect(calls).toContainEqual({ range: 'custom', from: '2026-11-16', to: '2026-11-20' })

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
    expect(calls).toContainEqual({ range: 'custom', from: '2026-11-01', to: '2026-11-20' })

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
    expect([...grouping.querySelectorAll('[data-value]')].map((el) => el.getAttribute('data-value'))).toEqual(['profile', 'group', 'node', 'app', 'domain'])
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
      'export-csv', 'export-json', 'clear-insights', 'clear',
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

  it('keeps app and domain visible while insights are off, explains them and turns them on (R2)', async () => {
    const { store } = await setup(view())
    const info = await createDemoBackend().appInfo()
    store.app.value = { ...info, traffic_history: true, traffic_insights: false }
    await choose('traffic-grouping', 'app')
    const text = find('[data-testid="traffic-insights-off"]').textContent
    for (const part of ['应用、域名和节点', '关联', '仅存于本机', '30 天', '不进入备份与同步']) expect(text).toContain(part)
    await click('traffic-enable-insights')
    expect(store.app.value?.traffic_insights).toBe(true)
    expect(document.querySelector('[data-testid="traffic-insights-off"]')).toBeNull()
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

  it('reads no insights while they are off, but still offers to clear earlier ones', async () => {
    const { insightCalls } = await setupInsights(false)
    const options = [...document.querySelectorAll('[data-testid="traffic-grouping"] [data-value]')].map((el) => el.getAttribute('data-value'))
    expect(options).toEqual(['profile', 'group', 'node', 'app', 'domain'])
    // The share comes from the history itself, so it needs no insights.
    expect(find('[data-testid="traffic-proxy-share"]').textContent).toContain('代理 86%')
    await click('traffic-more')
    expect(find('[data-testid="traffic-clear-insights"]').getAttribute('aria-disabled')).not.toBe('true')
    expect(document.querySelector('[data-testid="traffic-home-usage-row"]')).toBeNull()
    expect(insightCalls).not.toHaveBeenCalled()
  })

  it('ranks apps and domains, shows the proxy share and clears only the insight rows', async () => {
    const { insightCalls, clearedInsights, cleared, store } = await setupInsights(true)
    expect(insightCalls).toHaveBeenCalled()
    const options = [...document.querySelectorAll('[data-testid="traffic-grouping"] [data-value]')].map((el) => el.getAttribute('data-value'))
    expect(options).toEqual(['profile', 'group', 'node', 'app', 'domain'])
    expect(find('[data-testid="traffic-proxy-share"]').textContent).toContain('代理 86%')
    expect(find('[data-testid="traffic-proxy-share"]').textContent).toContain('直连 14%')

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

    // Turning insights off explains the grouping instead of leaving it.
    store.app.value = { ...store.app.value!, traffic_insights: false }
    await flushPromises()
    expect(find('[data-testid="traffic-insights-off"]')).toBeTruthy()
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

describe('TrafficStatsDialog browsing and drill-down (R1-R3)', () => {
  async function setupDemo(traffic: 'history' | 'busy' = 'history', change: (backend: Backend) => void = () => undefined) {
    const backend = createDemoBackend({ traffic })
    change(backend)
    const store = createStore(backend)
    store.app.value = await backend.appInfo()
    const close = vi.fn(() => {
      store.trafficStatsOpen.value = false
    })
    store.openTrafficStats()
    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => (store.trafficStatsOpen.value ? h(TrafficStatsDialog, { onClose: close }) : null)
      },
    })
    const wrapper = mount(Harness, { attachTo: document.body })
    await flushPromises()
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    return { store, backend, close }
  }
  const text = (testid: string) => find(`[data-testid="${testid}"]`).textContent!.trim()
  const has = (testid: string) => document.querySelector(`[data-testid="${testid}"]`) !== null
  const rows = () => [...document.querySelectorAll<HTMLElement>('[data-level="root"] [data-testid="traffic-row"]')]
  const bar = (key: string) => find<HTMLButtonElement>(`[data-slot="${key}"]`)
  const press = async (key: string, target: EventTarget = document.activeElement ?? document) => {
    target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }))
    await flushPromises()
  }
  const openRow = async (key: string) => {
    const pages = [...document.querySelectorAll<HTMLElement>('[data-level]')]
    const row = [...pages.at(-1)!.querySelectorAll<HTMLElement>('[data-testid="traffic-row"]')].find((item) => item.dataset.key === key)
    if (!row) throw new Error(`missing row ${key}`)
    row.querySelector('button')!.click()
    await flushPromises()
  }
  const search = async (value: string) => {
    const input = find<HTMLInputElement>('[data-level="root"] [data-testid="traffic-search"]')
    input.value = value
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
  }

  it('pages between periods, keeps title and totals together and stops at both ends', async () => {
    await setupDemo()
    await choose('traffic-range', 'week')
    expect(text('traffic-period-title')).toBe('本周')
    expect(find<HTMLButtonElement>('[data-testid="traffic-next"]').disabled).toBe(true)
    const thisWeek = text('traffic-total-all')
    await click('traffic-prev')
    expect(text('traffic-period-title')).toBe('上周')
    expect(text('traffic-total-all')).not.toBe(thisWeek)
    expect(document.querySelectorAll('[data-testid="traffic-daily-bar"]')).toHaveLength(7)
    await click('traffic-next')
    expect(text('traffic-total-all')).toBe(thisWeek)

    await choose('traffic-range', 'month')
    // 2026-08-23 is the oldest of the 90 days, so August is the last page.
    for (let page = 0; page < 3; page += 1) await click('traffic-prev')
    expect(text('traffic-period-title')).toBe('8 月')
    expect(find<HTMLButtonElement>('[data-testid="traffic-prev"]').disabled).toBe(true)
    await click('traffic-current')
    expect(text('traffic-period-title')).toBe('本月')
  })

  it('states what a running period is compared with, and why nothing is shown otherwise', async () => {
    const { backend } = await setupDemo()
    const hours = async (day: string) => (await backend.trafficHistory('custom', day, day)).hourly!
      .filter((point) => point.hour < 15).reduce((sum, point) => sum + point.upload + point.download, 0)
    const ratio = Math.round(Math.abs((await hours('2026-11-20')) / (await hours('2026-11-19')) - 1) * 100)
    expect(text('traffic-change')).toContain('较昨天同一时段')
    expect(text('traffic-change')).toContain('截至 15:00')
    expect(text('traffic-change-value')).toContain(`${ratio}%`)

    await choose('traffic-range', 'week')
    expect(text('traffic-change')).toContain('较上周同期')
    expect(text('traffic-change')).toContain('截至昨日')
    expect(text('traffic-change')).toContain('11月9日 – 11月12日')

    // October has 31 days and September 30.
    await choose('traffic-range', 'month')
    await click('traffic-prev')
    expect(has('traffic-change-value')).toBe(false)
    expect(text('traffic-change')).toContain('天数不同')
  })

  it('narrows totals and rankings to a chosen day and back', async () => {
    const { backend } = await setupDemo()
    await choose('traffic-range', 'week')
    const week = text('traffic-total-all')
    bar('2026-11-18').click()
    await flushPromises()
    const day = await backend.trafficHistory('custom', '2026-11-18', '2026-11-18')
    const bytes = day.entries.reduce((sum, entry) => sum + entry.upload + entry.download, 0)
    const { formatBytes } = await import('../lib/format')
    expect(text('traffic-total-all')).toBe(formatBytes(bytes))
    expect(bar('2026-11-18').getAttribute('aria-pressed')).toBe('true')
    expect(text('traffic-scope')).toContain('11月18日')
    // Shares of the ranking refer to the day as well.
    expect(rows().map((row) => Number.parseInt(row.querySelector('[data-testid="traffic-row-percent"]')!.textContent!)).reduce((a, b) => a + b)).toBe(100)
    await choose('traffic-grouping', 'app')
    const insights = await backend.trafficInsights('custom', '2026-11-18', '2026-11-18')
    expect(rows()[0]!.textContent).toContain(formatBytes(insights.apps[0]!.upload + insights.apps[0]!.download))

    await click('traffic-scope-reset')
    expect(text('traffic-total-all')).toBe(week)
    bar('2026-11-18').click()
    await flushPromises()
    bar('2026-11-18').click()
    await flushPromises()
    expect(text('traffic-total-all')).toBe(week)

    // The same day as a period of its own shows its hours.
    bar('2026-11-18').click()
    await flushPromises()
    await click('traffic-open-day')
    expect(document.querySelectorAll('[data-testid="traffic-hourly-bar"]')).toHaveLength(24)
    // Getting there this way counts as choosing the day view (R2).
    expect(trafficPreferences.read().period).toBe('day')
  })

  it('names the period once, and the selection in the summary', async () => {
    await setupDemo()
    await choose('traffic-range', 'week')
    expect(text('traffic-period-title')).toBe('本周')
    expect(text('traffic-scope')).toBe('合计')
    bar('2026-11-18').click()
    await flushPromises()
    expect(text('traffic-scope')).toContain('11月18日')
  })

  it('narrows only the totals to a chosen hour and says the ranking stays', async () => {
    await setupDemo()
    const before = rows().map((row) => row.textContent)
    const total = text('traffic-total-all')
    bar('9').click()
    await flushPromises()
    expect(text('traffic-scope')).toBe('09:00 – 10:00')
    expect(text('traffic-total-all')).not.toBe(total)
    expect(text('traffic-hour-note')).toContain('仍为全天')
    expect(rows().map((row) => row.textContent)).toEqual(before)
    await click('traffic-scope-reset')
    expect(text('traffic-total-all')).toBe(total)
  })

  it('searches, sorts and filters by route without changing the totals', async () => {
    await setupDemo()
    await choose('traffic-range', 'week')
    await choose('traffic-grouping', 'app')
    const total = text('traffic-total-all')
    const cell = (row: HTMLElement, index: number) => (row as HTMLTableRowElement).cells[index]!.textContent!
    const { formatBytes } = await import('../lib/format')
    const view = await createDemoBackend({ traffic: 'history' }).trafficInsights('custom', '2026-11-16', '2026-11-20')
    await choose('traffic-sort', 'upload')
    expect(rows().map((row) => cell(row, 2))).toEqual(
      [...view.apps].sort((a, b) => b.upload - a.upload).map((item) => formatBytes(item.upload)).slice(0, rows().length),
    )
    await choose('traffic-route', 'direct')
    expect(rows().map((row) => row.dataset.key)).not.toContain('app:Telegram')
    expect(rows().map((row) => row.dataset.key)).toContain('app:微信')
    // Down and up are not recorded per route.
    expect(has('traffic-sort')).toBe(false)
    await choose('traffic-route', 'all')

    await search('chrome')
    expect(text('traffic-match-count')).toBe('匹配 1 项')
    await search('nothing like it')
    expect(has('traffic-no-match')).toBe(true)
    await click('traffic-no-match-clear')
    expect(rows().length).toBeGreaterThan(5)
    expect(text('traffic-total-all')).toBe(total)
  })

  it('restores the period kind and grouping, but not the date', async () => {
    const { store } = await setupDemo()
    await choose('traffic-range', 'week')
    await choose('traffic-grouping', 'node')
    await click('traffic-prev')
    store.trafficStatsOpen.value = false
    await flushPromises()
    store.openTrafficStats()
    await flushPromises()
    expect(text('traffic-period-title')).toBe('本周')
    expect(find('[data-testid="traffic-grouping"] [data-value="node"]').getAttribute('aria-checked')).toBe('true')
  })

  it('drills from app to domain and returns one level at a time with search, scroll and focus', async () => {
    const { close, backend } = await setupDemo()
    await choose('traffic-range', 'month')
    await choose('traffic-grouping', 'app')
    await search('o')
    const scroller = find('.modal-body')
    scroller.scrollTop = 180
    await openRow('app:Google Chrome')
    expect(scroller.scrollTop).toBe(0)
    expect(text('traffic-detail-title')).toBe('Google Chrome')
    expect(document.activeElement).toBe(find('[data-testid="traffic-back"]'))
    // Links began on 2026-10-31, so the whole month has them; the domains add up to the app.
    const detail = await backend.trafficDetail('app', 'Google Chrome', '2026-11-01', '2026-11-20')
    expect(detail.domains.reduce((sum, row) => sum + row.upload + row.download, 0)).toBe(detail.upload + detail.download)
    expect(has('traffic-links-note')).toBe(false)

    await openRow('domain:youtube.com')
    const titles = () => [...document.querySelectorAll('[data-testid="traffic-detail-title"]')].map((item) => item.textContent)
    expect(titles()).toEqual(['Google Chrome', 'youtube.com'])
    await press('Escape')
    expect(titles()).toEqual(['Google Chrome'])
    expect((document.activeElement?.closest('tr') as HTMLElement).dataset.key).toBe('domain:youtube.com')
    // The system back gesture closes the top layer.
    expect(closeTopLayer()).toBe(true)
    await flushPromises()
    expect(titles()).toEqual([])
    expect(scroller.scrollTop).toBe(180)
    expect(find<HTMLInputElement>('[data-testid="traffic-search"]').value).toBe('o')
    expect((document.activeElement?.closest('tr') as HTMLElement).dataset.key).toBe('app:Google Chrome')
    expect(close).not.toHaveBeenCalled()
    await press('Escape')
    expect(close).toHaveBeenCalledTimes(1)
  })

  it('lists groups and nodes of a profile and explains dates without links', async () => {
    await setupDemo()
    await choose('traffic-range', 'month')
    await click('traffic-prev')
    await openRow('profile:星河云')
    expect(has('traffic-related-group')).toBe(true)
    expect(has('traffic-related-node')).toBe(true)
    const node = find('[data-testid="traffic-related-node"] [data-testid="traffic-row"]').dataset.key!
    await openRow(node)
    // Usage comes from the history, while the links only start on the last day of October.
    const top = [...document.querySelectorAll<HTMLElement>('[data-testid="traffic-detail"]')].at(-1)!
    expect(top.querySelector('[data-testid="traffic-detail-total"]')!.textContent).toMatch(/GB|MB/)
    expect(top.querySelector('[data-testid="traffic-links-note"]')!.textContent).toContain('10月31日之前没有关联数据')
  })

  it('says when details were folded into 其他 instead of showing zero', async () => {
    await setupDemo('busy')
    await choose('traffic-grouping', 'domain')
    await search('site-290')
    await openRow('domain:site-290.example')
    expect(text('traffic-folded-note')).toContain('不代表没有流量')
    expect(text('traffic-detail-total')).not.toBe('0 B')
    await press('Escape')
    // Direct traffic is never folded away.
    await choose('traffic-grouping', 'node')
    await openRow('direct')
    expect(has('traffic-folded-note')).toBe(false)
  })

  it('leaves for connections and rule matching from a domain', async () => {
    const { store, close } = await setupDemo()
    await choose('traffic-grouping', 'domain')
    await openRow('domain:youtube.com')
    await click('traffic-detail-rules')
    expect(store.page.value).toBe('rules')
    expect(store.diagnosticTarget.value).toMatchObject({ kind: 'rule-match', target: 'youtube.com' })
    expect(close).toHaveBeenCalledTimes(1)
  })

  it('keeps the old period on screen when the next one fails, and retries', async () => {
    let failing = false
    await setupDemo('history', (backend) => {
      const read = backend.trafficHistory
      backend.trafficHistory = async (...args) => {
        if (failing) throw new Error('磁盘忙')
        return read(...args)
      }
    })
    const total = text('traffic-total-all')
    failing = true
    await click('traffic-prev')
    expect(text('traffic-error')).toContain('磁盘忙')
    expect(text('traffic-error')).toContain('仍显示今天的内容')
    expect(text('traffic-total-all')).toBe(total)
    failing = false
    await click('traffic-retry')
    expect(has('traffic-error')).toBe(false)
    expect(text('traffic-period-title')).toBe('昨天')
    expect(text('traffic-total-all')).not.toBe(total)
  })

  it('says which range the apps belong to when insights fail, exports the history alone, and retries', async () => {
    let failing = false
    const exported: { filename: string; content: string }[] = []
    const { backend } = await setupDemo('history', (backend) => {
      const read = backend.trafficInsights
      backend.trafficInsights = async (...args) => {
        if (failing) throw new Error('磁盘忙')
        return read(...args)
      }
      backend.exportTrafficStats = async (filename, content) => {
        exported.push({ filename, content })
        return `/tmp/${filename}`
      }
    })
    await choose('traffic-range', 'week')
    await click('traffic-prev')
    await choose('traffic-grouping', 'app')
    const week = rows().map((row) => row.dataset.key + row.textContent!)
    failing = true
    bar('2026-11-11').click()
    await flushPromises()
    expect(text('traffic-insights-error')).toContain('磁盘忙')
    expect(text('traffic-insights-error')).toContain('仍显示11月9日 – 11月15日的内容')
    expect(rows()).toHaveLength(week.length)

    const day = await backend.trafficHistory('custom', '2026-11-11', '2026-11-11')
    const profiles = new Set(day.entries.filter((entry) => !entry.direct).map((entry) => entry.profile))
    for (const grouping of ['app', 'profile']) {
      if (grouping === 'profile') await choose('traffic-grouping', 'profile')
      await click('traffic-more')
      expect(find('.menu').textContent).toContain('不含应用与域名')
      await click('traffic-export-json')
      const file = JSON.parse(exported.at(-1)!.content)
      expect(file).toMatchObject({ from: '2026-11-11', to: '2026-11-11', grouping: 'profile' })
      expect(file.insights).toBeUndefined()
      expect(file.entries).toHaveLength(day.entries.length)
      const labels = file.grouped.map((row: { label: string }) => row.label)
      for (const profile of profiles) expect(labels).toContain(profile)
      expect(labels).not.toContain('Google Chrome')
      await menu('traffic-export-csv')
      expect(exported.at(-1)!.content).not.toContain('insight_kind')
    }

    failing = false
    await choose('traffic-grouping', 'app')
    await click('traffic-insights-retry')
    expect(has('traffic-insights-error')).toBe(false)
    const { formatBytes } = await import('../lib/format')
    const insights = await backend.trafficInsights('custom', '2026-11-11', '2026-11-11')
    expect(rows()[0]!.textContent).toContain(formatBytes(insights.apps[0]!.upload + insights.apps[0]!.download))
    await menu('traffic-export-json')
    expect(JSON.parse(exported.at(-1)!.content).insights.apps).toHaveLength(insights.apps.length)
  })

  it('offers a retry when insights have never been read, without claiming there is nothing', async () => {
    await setupDemo('history', (backend) => {
      backend.trafficInsights = async () => {
        throw new Error('磁盘忙')
      }
    })
    await choose('traffic-grouping', 'app')
    expect(text('traffic-insights-error')).not.toContain('仍显示')
    expect(has('traffic-insights-retry')).toBe(true)
    expect(has('traffic-rank-empty')).toBe(false)
    await click('traffic-more')
    expect(find('[data-testid="traffic-export-csv"]').getAttribute('aria-disabled')).not.toBe('true')
  })

  /** A backend whose calendar day is not this clock's: a server in another time zone. */
  function serverDay(day: () => string, reads: (string | null | undefined)[][]) {
    return (backend: Backend) => {
      const read = backend.trafficHistory
      backend.trafficHistory = async (range, from, to) => {
        reads.push([range, from, to])
        const today = day()
        const end = range === 'today' || !to || to > today ? today : to
        const start = range === 'today' || !from ? today : from < end ? from : end
        const result = await read('custom', start, end)
        return { ...result, today, from: start, to: end }
      }
    }
  }

  it.each([
    ['week', '2026-11-21', '2026-11-16'],
    ['month', '2026-11-21', '2026-11-01'],
    ['week', '2026-11-19', '2026-11-16'],
    ['month', '2026-11-19', '2026-11-01'],
  ] as const)('opens the running %s at once when the server is on %s', async (period, today, from) => {
    trafficPreferences.write({ period, grouping: 'profile' })
    const reads: (string | null | undefined)[][] = []
    await setupDemo('history', serverDay(() => today, reads))
    // A server that is behind cuts the range itself, so its first answer already fits.
    const asked = reads.filter(([, start]) => start === from).map(([, , end]) => end)
    expect(asked).toEqual(today > '2026-11-20' ? ['2026-11-20', today] : ['2026-11-20'])
    expect(has('traffic-loading')).toBe(false)
    expect(rows().length).toBeGreaterThan(0)
    expect(find('.traffic-content').classList).not.toContain('stale')
    expect(text('traffic-period-title')).toBe(period === 'week' ? '本周' : '本月')
  })

  it('moves to the week of a server that is already on Monday', async () => {
    vi.setSystemTime(new Date(2026, 10, 22, 20, 0))
    trafficPreferences.write({ period: 'week', grouping: 'profile' })
    const reads: (string | null | undefined)[][] = []
    await setupDemo('history', serverDay(() => '2026-11-23', reads))
    expect(reads.at(-1)).toEqual(['today', null, null])
    expect(text('traffic-period-title')).toBe('本周')
    expect(document.querySelector('.traffic-period')!.textContent).toContain('11月23日 – 11月29日')
    expect(has('traffic-loading')).toBe(false)
  })

  it.each([
    ['week', new Date(2026, 10, 20, 23, 59, 55), '11月16日 – 11月22日', ['2026-11-16', '2026-11-21']],
    ['week', new Date(2026, 10, 22, 23, 59, 55), '11月23日 – 11月29日', null],
    ['month', new Date(2026, 10, 20, 23, 59, 55), '11月1日 – 11月30日', ['2026-11-01', '2026-11-21']],
    ['month', new Date(2026, 10, 30, 23, 59, 55), '12月1日 – 12月31日', null],
  ] as const)('carries the running %s over midnight in one refresh (%s)', async (period, now, label, span) => {
    vi.useFakeTimers({ now })
    trafficPreferences.write({ period, grouping: 'profile' })
    const reads: (string | null | undefined)[][] = []
    const { store } = await setupDemo('history', (backend) => {
      const read = backend.trafficHistory
      backend.trafficHistory = async (...args) => {
        reads.push(args)
        return read(...args)
      }
    })
    reads.length = 0
    // One tick of the refresh, no second one needed.
    await vi.advanceTimersByTimeAsync(10_000)
    expect(document.querySelector('.traffic-period')!.textContent).toContain(label)
    expect(find('.traffic-content').classList).not.toContain('stale')
    expect(store.trafficStatsBusy.value).toBe(false)
    // The old range, then the one of the new day; the period it is compared with may follow.
    expect(reads[1]).toEqual(span ? ['custom', ...span] : ['today', null, null])
  })

  it('refreshes the running period without losing the selection, and rolls over at midnight', async () => {
    vi.useFakeTimers({ now: new Date(2026, 10, 20, 23, 59, 30) })
    const reads = vi.fn()
    const { store } = await setupDemo('history', (backend) => {
      const read = backend.trafficHistory
      backend.trafficHistory = async (...args) => {
        reads(...args)
        return read(...args)
      }
    })
    const scroller = find('.modal-body')
    scroller.scrollTop = 120
    bar('9').click()
    await flushPromises()
    reads.mockClear()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(reads).toHaveBeenCalledWith('today', null, null)
    expect(text('traffic-scope')).toBe('09:00 – 10:00')
    expect(scroller.scrollTop).toBe(120)

    await vi.advanceTimersByTimeAsync(30_000)
    expect(store.trafficStats.value?.today).toBe('2026-11-21')
    expect(text('traffic-period-title')).toBe('今天')
    expect(document.querySelector('.traffic-period')!.textContent).toContain('11月21日')
    expect(has('traffic-empty')).toBe(true)

    // A finished period is left alone.
    await click('traffic-prev')
    reads.mockClear()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(reads).not.toHaveBeenCalled()
  })

  it('exports exactly the chosen day and names the range in the menu', async () => {
    const exported: { filename: string; content: string }[] = []
    await setupDemo('history', (backend) => {
      backend.exportTrafficStats = async (filename, content) => {
        exported.push({ filename, content })
        return `/tmp/${filename}`
      }
    })
    await choose('traffic-range', 'week')
    bar('2026-11-18').click()
    await flushPromises()
    await click('traffic-more')
    expect(find('.menu').textContent).toContain('导出范围：11月18日')
    await click('traffic-export-json')
    expect(exported[0]!.filename).toBe('billow-traffic-2026-11-18.json')
    const parsed = JSON.parse(exported[0]!.content)
    expect(new Set(parsed.entries.map((entry: { date: string }) => entry.date))).toEqual(new Set(['2026-11-18']))
    expect(parsed.daily.map((day: { date: string }) => day.date)).toEqual(['2026-11-18'])
  })

  // Only a real browser anchors scrolling, so the rule itself is all that can be checked here.
  it('keeps windowed rows out of scroll anchoring, and all of them equally high', () => {
    expect(rankingSource).toMatch(/\.traffic-table \{\s*overflow-anchor: none;/)
    expect(rankingSource).not.toContain('border-collapse: collapse')
  })

  it('windows 300 domains once expanded', async () => {
    await setupDemo('busy')
    await choose('traffic-range', 'month')
    await choose('traffic-grouping', 'domain')
    expect(rows()).toHaveLength(10)
    await click('traffic-show-all')
    expect(rows().length).toBeLessThan(60)
    expect(Number(find('.traffic-table').getAttribute('aria-rowcount'))).toBeGreaterThan(290)
  })
})
