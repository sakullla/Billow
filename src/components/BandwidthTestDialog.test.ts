import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { locale } from '../lib/i18n'
import { createStore, STORE, type Store } from '../lib/store'
import { addBandwidthResult, bandwidthHistory, bandwidthUnit } from '../lib/toolResults'
import { normalizeBandwidthTestResult, type BandwidthTestResult } from '../lib/types'
import { closeTopLayer, layerDepth } from '../lib/ui/focus'
import BandwidthTestDialog from './BandwidthTestDialog.vue'

const MB = 1024 * 1024
const mounted: { unmount: () => void }[] = []
const stores: Store[] = []

beforeEach(() => localStorage.clear())
afterEach(() => {
  mounted.splice(0).forEach((w) => w.unmount())
  stores.splice(0).forEach((s) => s.stop())
  document.body.innerHTML = ''
  locale.value = 'zh-CN'
  vi.useRealTimers()
})

async function settle(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function setup(connect = true, options: Parameters<typeof createDemoBackend>[0] = {}) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const store = createStore(backend)
  stores.push(store)
  void store.start()
  await settle(50)
  if (connect) {
    void store.connect()
    await settle(800)
  }
  return { backend, store }
}

async function openDialog(store: Store, target?: Parameters<Store['openBandwidthTest']>[0]) {
  store.openBandwidthTest(target)
  const wrapper = mount(BandwidthTestDialog, {
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  mounted.push(wrapper)
  await settle(50)
  return wrapper
}

const el = <T extends HTMLElement = HTMLElement>(id: string) => document.body.querySelector<T>(`[data-testid="${id}"]`)
const text = (id: string) => el(id)?.textContent?.replace(/\s+/g, ' ').trim() ?? null
async function click(id: string, value?: string) {
  const target = value ? el(id)?.querySelector<HTMLElement>(`[data-value="${value}"]`) : el(id)
  expect(target, id).toBeTruthy()
  target!.click()
  await settle(20)
}
async function escape() {
  ;(document.activeElement ?? document.body).dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
  await settle(20)
}

function save(result: Partial<BandwidthTestResult> = {}, plan: Record<string, unknown> = {}, at = Date.now() - 60_000) {
  return addBandwidthResult({
    node: null, label: null, source_id: 'cloudflare', download_only: false, max_bytes: 25 * MB, max_duration_ms: 10_000, ...plan,
    result: {
      ...normalizeBandwidthTestResult({
        url: 'https://speed.cloudflare.com/__down', bytes_received: MB, elapsed_ms: 1000, avg_bps: 12_500_000, peak_bps: 12_500_000,
        stop_reason: 'max_bytes', download_stop_reason: 'max_bytes', idle_latency_ms: 40, jitter_ms: 2, download_latency_ms: 50, upload_latency_ms: 60,
        upload: { bytes_sent: MB, elapsed_ms: 1000, avg_bps: 2_500_000, peak_bps: 2_500_000, stop_reason: 'max_bytes' }, total_bytes: 2 * MB,
      }),
      ...result,
    },
  }, at)!
}

describe('BandwidthTestDialog', () => {
  it('sends nothing before the click and states the cost next to the start button', async () => {
    const { backend, store } = await setup()
    const run = vi.spyOn(backend, 'bandwidthTest')
    await openDialog(store)
    await settle(500)

    expect(run).not.toHaveBeenCalled()
    expect(text('bandwidth-cost')).toBe('最多消耗 25 MB，下载与上传合计')
    expect(el('bandwidth-options')).toBeNull()
    expect(text('bandwidth-options-summary')).toBe('Cloudflare · 下载与上传 · 25 MB · 10 秒')

    await click('bandwidth-options-toggle')
    await click('bandwidth-source', 'hetzner')
    expect(text('bandwidth-cost')).toContain('这个测速源只测下载')
    expect(el('bandwidth-items')).toBeNull()
  })

  it('runs all phases, shows every figure and keeps the result', async () => {
    const { backend, store } = await setup()
    const run = vi.spyOn(backend, 'bandwidthTest')
    await openDialog(store)
    const start = el('bandwidth-start')!
    start.focus()
    await click('bandwidth-start')
    // The same button now stops the run, so the focus never drops.
    expect(document.activeElement).toBe(el('bandwidth-stop'))
    expect(text('bandwidth-phase')).toContain('正在测延迟')
    await settle(150)
    expect(text('bandwidth-phase')).toContain('正在测下载 · 2/3')
    expect(text('bandwidth-announcement')).toBe('正在测下载 · 2/3')
    expect(text('bandwidth-download-note')).toBe('实时速率')
    expect(el('bandwidth-curve')).not.toBeNull()

    await settle(600)
    expect(run).toHaveBeenCalledWith(expect.objectContaining({ node: null, sourceId: 'cloudflare', downloadOnly: false }))
    expect(el('bandwidth-status')!.dataset.state).toBe('complete')
    expect(el('bandwidth-status')!.classList).toContain('ok')
    for (const id of ['bandwidth-download-rate', 'bandwidth-upload-rate']) expect(text(id)).toMatch(/^[\d.,]+$/)
    expect(text('bandwidth-download-note')).toContain('峰值')
    expect(text('bandwidth-idle')).toBe('46 ms')
    expect(text('bandwidth-jitter')).toBe('3.4 ms')
    expect(text('bandwidth-download-latency')).toBe('89 ms')
    expect(text('bandwidth-upload-latency')).toBe('133 ms')
    expect(text('bandwidth-bytes')).toContain('MB')
    expect(text('bandwidth-finding')).toContain('传输时延迟明显升高')
    expect(text('bandwidth-basis')).toContain('达到流量上限')
    expect(bandwidthHistory.read()).toHaveLength(1)
  })

  it('switches the unit of the same result and remembers it', async () => {
    const { store } = await setup()
    save()
    const wrapper = await openDialog(store)
    expect(text('bandwidth-download-rate')).toBe('100')
    await click('bandwidth-unit', 'mbytes')
    expect(text('bandwidth-download-rate')).toBe('12.5')
    expect(bandwidthUnit.read()).toBe('mbytes')
    wrapper.unmount()
    mounted.pop()
    await openDialog(store)
    expect(text('bandwidth-download-rate')).toBe('12.5')
    expect(text('bandwidth-result-meta')).toMatch(/上次结果 · \d{2}:\d{2}:\d{2} · 当前出口/)
  })

  it('keeps the download and names the reason when the upload fails', async () => {
    const { store } = await setup(true, { bandwidth: 'upload-fail' })
    await openDialog(store)
    await click('bandwidth-start')
    await settle(800)
    expect(el('bandwidth-status')!.dataset.state).toBe('partial')
    expect(text('bandwidth-download-rate')).toMatch(/\d/)
    expect(text('bandwidth-upload-note')).toBe('失败：测速服务器返回 HTTP 503')
    // Only the download was measured, so only that is judged.
    expect(text('bandwidth-finding')).toBe('下载时延迟没有明显升高')
    expect(bandwidthHistory.read()).toHaveLength(1)
  })

  it('shows a failed run with its reason and retries with another source', async () => {
    const { backend, store } = await setup(true, { bandwidth: 'fail' })
    const run = vi.spyOn(backend, 'bandwidthTest')
    await openDialog(store)
    await click('bandwidth-start')
    await settle(800)
    expect(el('bandwidth-status')!.dataset.state).toBe('failed')
    expect(text('bandwidth-error')).toBe('测速失败：请求超时')
    expect(text('bandwidth-start')).toBe('重试')
    expect(bandwidthHistory.read()).toHaveLength(0)
    await click('bandwidth-switch-source')
    expect(run).toHaveBeenLastCalledWith(expect.objectContaining({ sourceId: 'hetzner', downloadOnly: true }))
  })

  it('treats a result whose transfers all failed as a failure', async () => {
    const { backend, store } = await setup()
    vi.spyOn(backend, 'bandwidthTest').mockResolvedValue(normalizeBandwidthTestResult({
      url: 'https://speed.cloudflare.com/__down', stop_reason: 'completed', download_error: 'timeout', upload_error: 'connection_closed', idle_latency_ms: 40, total_bytes: 9000,
    }))
    await openDialog(store)
    await click('bandwidth-start')
    expect(el('bandwidth-status')!.dataset.state).toBe('failed')
    expect(text('bandwidth-download-note')).toBe('失败：请求超时')
    expect(text('bandwidth-upload-note')).toBe('失败：连接被提前关闭')
    expect(el('bandwidth-switch-source')).not.toBeNull()
    expect(bandwidthHistory.read()).toHaveLength(0)
  })

  it('shows a cancelled run in neutral style, as unfinished and outside the history', async () => {
    const { backend, store } = await setup()
    const cancel = vi.spyOn(backend, 'cancelBandwidthTest')
    await openDialog(store)
    await click('bandwidth-start')
    await settle(150)
    await click('bandwidth-stop')
    await settle(100)
    expect(cancel).toHaveBeenCalledTimes(1)
    expect(text('bandwidth-status')).toBe('已取消，未完成')
    expect(el('bandwidth-status')!.className).not.toMatch(/ok|danger|warn/)
    expect(text('bandwidth-download-note')).toContain('未完成')
    expect(el('bandwidth-finding')).toBeNull()
    expect(bandwidthHistory.read()).toHaveLength(0)
  })

  it('stops when closed and says so on the next opening', async () => {
    const { backend, store } = await setup()
    const cancel = vi.spyOn(backend, 'cancelBandwidthTest')
    const wrapper = await openDialog(store)
    await click('bandwidth-start')
    wrapper.unmount()
    mounted.pop()
    await settle(300)
    expect(cancel).toHaveBeenCalled()
    expect(bandwidthHistory.read()).toHaveLength(0)
    const again = await openDialog(store)
    expect(text('bandwidth-closed-early')).toContain('已取消')
    again.unmount()
    mounted.pop()
    await openDialog(store)
    expect(el('bandwidth-closed-early')).toBeNull()
  })

  /** The backend knows nothing of a run for its first 500 ms, so a cancel in that time hits nothing. */
  function registerLate(backend: ReturnType<typeof createDemoBackend>) {
    const run = backend.bandwidthTest.bind(backend)
    return {
      run: vi.spyOn(backend, 'bandwidthTest').mockImplementation(async (options) => {
        await new Promise((resolve) => setTimeout(resolve, 500))
        return run(options)
      }),
      cancel: vi.spyOn(backend, 'cancelBandwidthTest'),
    }
  }

  it('cancels a run that the backend registers only after the cancel', async () => {
    const { backend, store } = await setup(true, { bandwidth: 'slow' })
    const { cancel } = registerLate(backend)
    await openDialog(store)
    await click('bandwidth-start')
    await settle(80)
    await click('bandwidth-stop')
    expect(text('bandwidth-stop')).toBe('正在取消…')
    expect(await cancel.mock.results[0]!.value).toBe(false)
    await settle(800)
    expect(el('bandwidth-status')!.dataset.state).toBe('cancelled')
    expect(el<HTMLButtonElement>('bandwidth-start')!.disabled).toBe(false)
    expect(bandwidthHistory.read()).toHaveLength(0)
    // One cancel is enough: the backend remembers it until the run arrives.
    await settle(2000)
    expect(cancel).toHaveBeenCalledTimes(1)
  })

  it('cancels a late registered run after closing without holding up or hitting the next run', async () => {
    const { backend, store } = await setup(true)
    const { run, cancel } = registerLate(backend)
    const wrapper = await openDialog(store)
    await click('bandwidth-start')
    wrapper.unmount()
    mounted.pop()
    await openDialog(store)
    await click('bandwidth-start')
    expect(run).toHaveBeenCalledTimes(2)
    await settle(2000)
    expect(cancel).toHaveBeenCalledTimes(1)
    expect(await run.mock.results[0]!.value).toMatchObject({ stop_reason: 'cancelled', total_bytes: 0 })
    expect(el('bandwidth-status')!.dataset.state).toBe('complete')
    expect(bandwidthHistory.read()).toHaveLength(1)
  })

  it('keeps a run that finished before the cancel out of the history', async () => {
    const { backend, store } = await setup()
    vi.spyOn(backend, 'cancelBandwidthTest').mockResolvedValue(false)
    await openDialog(store)
    await click('bandwidth-start')
    await click('bandwidth-stop')
    await settle(1500)
    expect(el('bandwidth-status')!.dataset.state).toBe('cancelled')
    expect(bandwidthHistory.read()).toHaveLength(0)
  })

  it('starts by itself only when asked to, and marks a saved result of another exit', async () => {
    const { backend, store } = await setup()
    const run = vi.spyOn(backend, 'bandwidthTest')
    const first = await openDialog(store, { start: true })
    await settle(800)
    expect(run).toHaveBeenCalledTimes(1)
    first.unmount()
    mounted.pop()
    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    await openDialog(store)
    expect(text('bandwidth-stale')).toContain('出口已变化')
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('opens the service check for the same target', async () => {
    const { store } = await setup()
    await openDialog(store, { node: '日本 01', label: '日本 01' })
    await click('bandwidth-open-check')
    expect(store.networkCheck.value).toMatchObject({ tab: 'services', nodes: ['日本 01'], label: '日本 01' })
  })

  it('explains the missing connection, keeps the last result and offers to connect', async () => {
    const { backend, store } = await setup(false)
    const run = vi.spyOn(backend, 'bandwidthTest')
    save()
    await openDialog(store)
    expect(el('bandwidth-offline')).not.toBeNull()
    expect(el('bandwidth-start')).toBeNull()
    expect(text('bandwidth-download-rate')).toBe('100')
    await click('bandwidth-resolve')
    await settle(800)
    expect(el('bandwidth-start')).not.toBeNull()
    expect(run).not.toHaveBeenCalled()
  })

  it('stops when the connection drops and keeps what was measured', async () => {
    const { store } = await setup(true, { bandwidth: 'slow' })
    await openDialog(store)
    await click('bandwidth-start')
    await settle(1500)
    void store.disconnect()
    await settle(1500)
    expect(text('bandwidth-disconnected')).toContain('连接已断开')
    expect(el('bandwidth-status')!.dataset.state).toBe('cancelled')
    expect(text('bandwidth-download-rate')).toMatch(/\d/)
    expect(el('bandwidth-offline')).not.toBeNull()
    expect(bandwidthHistory.read()).toHaveLength(0)
  })

  it('switches the target without touching the selected node', async () => {
    const { backend, store } = await setup()
    void store.saveSettings({ node_probe: true })
    await settle(500)
    const run = vi.spyOn(backend, 'bandwidthTest')
    const select = vi.spyOn(backend, 'selectNode')
    await openDialog(store)
    await click('bandwidth-target-select')
    const search = el<HTMLInputElement>('select-search')!
    search.value = '日本 01'
    search.dispatchEvent(new Event('input', { bubbles: true }))
    await settle(20)
    document.body.querySelector<HTMLElement>('[data-option-value="日本 01"]')!.click()
    await settle(20)
    await click('bandwidth-start')
    await settle(800)
    expect(run).toHaveBeenCalledWith(expect.objectContaining({ node: '日本 01' }))
    expect(select).not.toHaveBeenCalled()
    expect(bandwidthHistory.read()[0]).toMatchObject({ node: '日本 01', label: '日本 01' })
  })

  it('explains node checks being off and leads to the setting', async () => {
    const { store } = await setup()
    const wrapper = await openDialog(store, { node: '日本 01', label: '日本 01' })
    expect(text('bandwidth-target')).toContain('日本 01')
    expect(text('bandwidth-probe')).toContain('允许按节点检测')
    expect(el('bandwidth-start')).toBeNull()
    await click('bandwidth-resolve')
    expect(store.settingsFocus.value).toBe('node-probe')
    expect(wrapper.emitted('close')).toBeTruthy()
  })

  it('checks a custom address before anything is sent', async () => {
    const { backend, store } = await setup()
    const run = vi.spyOn(backend, 'bandwidthTest')
    await openDialog(store)
    await click('bandwidth-options-toggle')
    await click('bandwidth-source', 'custom')
    for (const url of ['http://127.0.0.1/test.bin', 'https://[::1]/test.bin']) {
      const input = el<HTMLInputElement>('bandwidth-custom-url')!
      input.value = url
      input.dispatchEvent(new Event('input', { bubbles: true }))
      await click('bandwidth-start')
      expect(text('bandwidth-url-error')).toContain('HTTPS')
    }
    expect(run).not.toHaveBeenCalled()
    const input = el<HTMLInputElement>('bandwidth-custom-url')!
    input.value = 'https://speed.example.com/10mb.bin?token=secret'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await click('bandwidth-start')
    await settle(800)
    expect(run).toHaveBeenCalledWith(expect.objectContaining({ customUrl: 'https://speed.example.com/10mb.bin?token=secret', sourceId: null, downloadOnly: true }))
    expect(JSON.stringify(localStorage)).not.toContain('secret')

    // The query is gone, so repeating it only fills in the rest.
    run.mockClear()
    await click('bandwidth-open-history')
    await click('bandwidth-history-row')
    expect(text('bandwidth-retest-note')).toContain('不能直接重测')
    await click('bandwidth-retest')
    expect(run).not.toHaveBeenCalled()
    expect(el<HTMLInputElement>('bandwidth-custom-url')!.value).toBe('https://speed.example.com/10mb.bin')
  })

  it('leaves history pages one at a time and puts the focus back', async () => {
    const { store } = await setup()
    const entry = save()
    const wrapper = await openDialog(store)
    expect(text('bandwidth-open-history')).toContain('1 条')
    const base = layerDepth()
    await click('bandwidth-open-history')
    await click('bandwidth-history-row')
    expect(el('bandwidth-entry')).not.toBeNull()
    expect(layerDepth()).toBe(base + 2)
    await escape()
    expect(el('bandwidth-history')).not.toBeNull()
    expect((document.activeElement as HTMLElement).dataset.pageLink).toBe(entry.id)
    // The system back gesture goes through the same layers.
    closeTopLayer()
    await settle(20)
    expect(el('bandwidth-history')).toBeNull()
    expect((document.activeElement as HTMLElement).dataset.testid).toBe('bandwidth-open-history')
    expect(wrapper.emitted('close')).toBeFalsy()
    await escape()
    expect(wrapper.emitted('close')).toBeTruthy()
  })

  it('compares two saved runs, older first', async () => {
    const { store } = await setup()
    save({}, {}, Date.now() - 120_000)
    save({ avg_bps: 25_000_000 }, { max_bytes: 50 * MB })
    await openDialog(store)
    await click('bandwidth-open-history')
    await click('bandwidth-compare')
    const rows = () => [...document.body.querySelectorAll<HTMLElement>('[data-testid="bandwidth-history-row"]')]
    rows()[0]!.click()
    await settle(20)
    expect(rows()[0]!.getAttribute('aria-pressed')).toBe('true')
    // Back leaves the picking first.
    await escape()
    expect(el('bandwidth-compare-hint')).toBeNull()
    await click('bandwidth-compare')
    rows()[0]!.click()
    await settle(20)
    rows()[1]!.click()
    await settle(20)
    expect(text('bandwidth-compare-download')).toBe('下载Mbps100200+100更快')
    expect(text('bandwidth-compare-idle')).toContain('相近')
    expect(el('bandwidth-compare-note')).not.toBeNull()
  })

  it('repeats a saved run with its own target and limits', async () => {
    const { backend, store } = await setup()
    const run = vi.spyOn(backend, 'bandwidthTest')
    save({}, { max_bytes: 50 * MB, max_duration_ms: 20_000, download_only: true })
    await openDialog(store)
    await click('bandwidth-open-history')
    await click('bandwidth-history-row')
    await click('bandwidth-retest')
    expect(run).toHaveBeenCalledWith(expect.objectContaining({ node: null, maxBytes: 50 * MB, maxDurationMs: 20_000, downloadOnly: true }))
    expect(el('bandwidth-stop')).not.toBeNull()
  })

  it('shows runs of a node that is gone, but does not repeat them', async () => {
    const { store } = await setup()
    save({}, { node: '已下线节点', label: '已下线节点' })
    await openDialog(store)
    await click('bandwidth-open-history')
    await click('bandwidth-history-row')
    expect(text('bandwidth-entry')).toContain('已下线节点')
    expect(el<HTMLButtonElement>('bandwidth-retest')!.disabled).toBe(true)
    expect(text('bandwidth-retest-note')).toContain('没有这个节点')
  })

  it('copies, deletes and clears saved runs', async () => {
    const { store } = await setup()
    const copy = vi.spyOn(store, 'copyText').mockResolvedValue(undefined as never)
    save({}, {}, Date.now() - 180_000)
    save({}, {}, Date.now() - 120_000)
    save()
    await openDialog(store)
    await click('bandwidth-open-history')
    await click('bandwidth-history-row')
    await click('bandwidth-entry-copy')
    expect(copy.mock.calls[0]![0]).toContain('下载: 100 Mbps')
    await click('bandwidth-entry-delete')
    expect(bandwidthHistory.read()).toHaveLength(2)
    expect(el('bandwidth-history')).not.toBeNull()
    await click('bandwidth-clear')
    expect(bandwidthHistory.read()).toHaveLength(2)
    await click('bandwidth-clear-confirm')
    expect(bandwidthHistory.read()).toHaveLength(0)
    expect(el('bandwidth-history')).toBeNull()
    expect(el('bandwidth-empty')).not.toBeNull()
  })

  it('says next to the upload that high latency can make it read low', async () => {
    const { store } = await setup()
    save({ idle_latency_ms: 260, download_latency_ms: 280, upload_latency_ms: null })
    await openDialog(store)
    expect(text('bandwidth-upload-caveat')).toBe('延迟较高，上传结果可能偏低；提高流量上限会更准确')
    expect(text('bandwidth-upload-latency')).toBe('数据不足')
    expect(text('bandwidth-finding')).toContain('无法判断')
    expect(text('bandwidth-upload-rate')).toBe('20.0')
  })

  it('has no Chinese left in English', async () => {
    const { store } = await setup(true, { systemLocale: 'en' })
    expect(locale.value).toBe('en')
    save({ idle_latency_ms: 260 })
    save({ upload: null, upload_error: 'http_503' })
    await openDialog(store)
    const clean = () => expect(document.body.querySelector('.modal')!.textContent).not.toMatch(/[\u3400-\u9fff]/)
    await click('bandwidth-options-toggle')
    await click('bandwidth-source', 'custom')
    clean()
    await click('bandwidth-open-history')
    clean()
    await click('bandwidth-history-row')
    clean()
    await escape()
    await click('bandwidth-compare')
    for (const row of [...document.body.querySelectorAll<HTMLElement>('[data-testid="bandwidth-history-row"]')]) {
      row.click()
      await settle(20)
    }
    expect(el('bandwidth-comparison')).not.toBeNull()
    clean()
  })
})
