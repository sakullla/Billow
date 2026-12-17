import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createBackend } from '../lib/backend'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import type { ServiceProbeResult } from '../lib/types'
import ToolsView from '../views/ToolsView.vue'

const cleanups: (() => void)[] = []
const body = () => new DOMWrapper(document.body)
const click = async (id: string) => {
  await body().get(`[data-testid="${id}"]`).trigger('click')
  await flushPromises()
}

function setup() {
  const backend = createDemoBackend()
  const store = createStore(backend)
  cleanups.push(() => store.stop())
  store.snapshot.value = {
    ...store.snapshot.value, kernel_running: true, connected: true, connection_total: 7, system_proxy: true,
    logs: [{ message: '/home/secret/client', time_ms: 0, level: 'error' }],
  }
  const mountTools = () => {
    const wrapper = mount(ToolsView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => wrapper.unmount())
    return wrapper
  }
  return { backend, store, mountTools }
}

afterEach(() => {
  cleanups.splice(0).reverse().forEach((cleanup) => cleanup())
  document.body.innerHTML = ''
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('guided connection checks', () => {
  it('sends cancellation for the exact exit lookup and keeps ordinary lookups untracked', async () => {
    let resolve!: (answer: unknown) => void
    const invoke = vi.fn().mockReturnValueOnce(new Promise((done) => { resolve = done }))
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ ip: '192.0.2.55', service: 'sample' })
    vi.stubGlobal('__TAURI_INTERNALS__', { invoke })
    const backend = createBackend()
    const controller = new AbortController()
    const pending = backend.exitIp(controller.signal)
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce())
    expect(invoke.mock.calls[0]![0]).toBe('exit_ip')
    const runId = invoke.mock.calls[0]![1].runId
    expect(runId).toEqual(expect.any(Number))
    controller.abort()
    await vi.waitFor(() => expect(invoke.mock.calls[1]?.[1]).toEqual({ cancelRunId: runId }))
    resolve(null)
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' })
    expect((await backend.exitIp()).ip).toBe('192.0.2.55')
    expect(invoke.mock.calls[2]?.[1]).toEqual({})
  })

  it('uses the iOS app platform for both the available action and VPN evidence', async () => {
    const { store, backend, mountTools } = setup()
    store.app.value = { ...await backend.appInfo(), platform: 'ios' }
    store.snapshot.value = { ...store.snapshot.value, platform: 'desktop', system_proxy: false }
    mountTools()
    await click('tool-troubleshoot')
    const panel = body().get('[data-testid="troubleshooting"]')
    expect(panel.text()).toContain('VPN 已连接')
    expect(panel.text()).not.toContain('系统代理和 TUN')
    expect(panel.find('[data-testid="trouble-tun"]').exists()).toBe(false)
  })

  it('propagates cancellation to the exit-IP lookup and ignores a late result', async () => {
    const { backend, mountTools } = setup()
    let resolve!: (value: Awaited<ReturnType<typeof backend.exitIp>>) => void
    const lookup = vi.spyOn(backend, 'exitIp').mockReturnValue(new Promise((done) => { resolve = done }))
    mountTools()
    await click('tool-troubleshoot')
    await click('trouble-step')
    await click('trouble-exit')
    const signal = lookup.mock.calls[0]![0]!
    expect(signal.aborted).toBe(false)
    await click('trouble-cancel')
    expect(signal.aborted).toBe(true)
    resolve({ ip: '192.0.2.25', region: '', isp: '', service: '', time_ms: 0 })
    await flushPromises()
    expect(body().text()).toContain('已取消')
    expect(body().text()).not.toContain('192.0.2.25')
  })

  it('does not probe on open, identifies hidden records and clears the search for Connections', async () => {
    const { store, backend, mountTools } = setup()
    const dns = vi.spyOn(backend, 'dnsQuery')
    const service = vi.spyOn(backend, 'serviceProbe')
    const exit = vi.spyOn(backend, 'exitIp')
    store.diagnosticTarget.value = { kind: 'connection-search', query: 'private.test' }
    mountTools()
    await click('tool-troubleshoot')
    expect(body().get('[data-testid="troubleshooting"]').text()).toContain('无法判断，筛选')
    expect([dns, service, exit].every((spy) => !spy.mock.calls.length)).toBe(true)
    await click('trouble-connections')
    expect(store.diagnosticTarget.value).toBeNull()
    expect(store.page.value).toBe('connections')
  })

  it('checks DNS and individual services on demand without copying domain, IP, logs or errors', async () => {
    const { store, backend, mountTools } = setup()
    const copy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    vi.spyOn(backend, 'dnsQuery').mockRejectedValue(new Error('https://secret.test/?token=private'))
    vi.spyOn(backend, 'exitIp').mockResolvedValue({ ip: '192.0.2.7', region: '', isp: '', service: '', time_ms: 0 })
    const service = vi.spyOn(backend, 'serviceProbe').mockResolvedValue([
      { id: 'a', name: 'A', status: 'available', reason: null, region: null, elapsed_ms: 3 },
      { id: 'b', name: 'B', status: 'restricted', reason: 'secret', region: null, elapsed_ms: 5 },
    ])
    const before = store.snapshot.value
    const tools = mountTools()
    await click('tool-troubleshoot')
    await click('trouble-step')
    await body().get('[data-testid="trouble-domain"]').setValue('private.test')
    await body().get('.checks form').trigger('submit')
    await flushPromises()
    expect(body().text()).toContain('DNS 查询失败')
    await click('trouble-exit')
    expect(body().text()).toContain('192.0.2.7')
    await click('trouble-services')
    expect(service).toHaveBeenCalledWith(null, null, expect.any(Number))
    expect(body().text()).toContain('B · 受限')
    await click('trouble-copy')
    const summary = copy.mock.calls[0]![0]
    expect(summary).toContain('7 个活动连接')
    expect(summary).toContain('DNS 查询失败')
    expect(summary).not.toMatch(/secret|192\.0|private|token|\/home/)
    expect(store.snapshot.value).toBe(before)
    await click('trouble-rule')
    expect(store.page.value).toBe('rules')
    expect(store.diagnosticTarget.value).toMatchObject({ kind: 'rule-match', target: 'private.test' })
    tools.unmount()
    cleanups.pop()
    mountTools()
    await click('tool-troubleshoot')
    expect(body().text()).toContain('B · 受限')
    expect(body().text()).toContain('DNS 查询失败')
  })

  it('cancels the service scan and drops late results', async () => {
    const { backend, mountTools } = setup()
    let finish!: (rows: ServiceProbeResult[]) => void
    vi.spyOn(backend, 'serviceProbe').mockReturnValue(new Promise((resolve) => { finish = resolve }))
    const cancel = vi.spyOn(backend, 'cancelServiceProbe').mockResolvedValue(true)
    mountTools()
    await click('tool-troubleshoot')
    await click('trouble-step')
    await click('trouble-services')
    await click('trouble-cancel')
    expect(cancel).toHaveBeenCalledOnce()
    finish([{ id: 'late', name: 'Late', status: 'available', reason: null, region: null, elapsed_ms: 8 }])
    await flushPromises()
    expect(body().text()).toContain('已取消')
    expect(body().text()).not.toContain('Late')
  })
})
