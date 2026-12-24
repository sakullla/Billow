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

const check = (id: string) => body().get(`[data-check="${id}"]`)

function fastDns(backend: ReturnType<typeof createDemoBackend>) {
  vi.spyOn(backend, 'dnsQuery').mockImplementation(async (name, qtype) => ({
    name, qtype, status: 0, answers: [{ type: qtype, value: '192.0.2.1', ttl: 60 }], error: null, elapsed_ms: 4,
  }))
}

function setup() {
  const backend = createDemoBackend()
  const store = createStore(backend)
  cleanups.push(() => store.stop())
  store.snapshot.value = {
    ...store.snapshot.value, kernel_running: true, connected: true, connection_total: 7, system_proxy: true, mode: 'rule',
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

  it('propagates cancellation to the exit-IP lookup, ignores a late result and keeps what was done', async () => {
    const { backend, mountTools } = setup()
    fastDns(backend)
    let resolve!: (value: Awaited<ReturnType<typeof backend.exitIp>>) => void
    const lookup = vi.spyOn(backend, 'exitIp').mockReturnValue(new Promise((done) => { resolve = done }))
    const service = vi.spyOn(backend, 'serviceProbe')
    mountTools()
    await click('tool-troubleshoot')
    await click('trouble-start')
    const signal = lookup.mock.calls[0]![0]!
    expect(signal.aborted).toBe(false)
    await click('trouble-cancel')
    expect(signal.aborted).toBe(true)
    resolve({ ip: '192.0.2.25', region: '', isp: '', service: '', time_ms: 0 })
    await flushPromises()
    expect(check('exit').text()).toContain('已取消')
    expect(check('dns').attributes('data-status')).toBe('ok')
    expect(body().text()).not.toContain('192.0.2.25')
    expect(service).not.toHaveBeenCalled()
    expect(body().get('[data-testid="trouble-conclusion"]').attributes('data-status')).toBe('cancelled')
    expect(body().get('[data-testid="trouble-conclusion"]').text()).toContain('已取消，未完成')
  })

  it('does not probe on open, identifies hidden records and clears the search for Connections', async () => {
    const { store, backend, mountTools } = setup()
    const dns = vi.spyOn(backend, 'dnsQuery')
    const service = vi.spyOn(backend, 'serviceProbe')
    const exit = vi.spyOn(backend, 'exitIp')
    store.diagnosticTarget.value = { kind: 'connection-search', query: 'private.test' }
    mountTools()
    await click('tool-troubleshoot')
    expect(check('records').text()).toContain('筛选或暂停')
    expect(check('kernel').attributes('data-status')).toBe('ok')
    expect([dns, service, exit].every((spy) => !spy.mock.calls.length)).toBe(true)
    await click('trouble-connections')
    expect(store.diagnosticTarget.value).toBeNull()
    expect(store.page.value).toBe('connections')
  })

  it('finishes every check with one click, summarizes it, copies no details and keeps it across a page jump', async () => {
    const { store, backend, mountTools } = setup()
    const copy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    const dns = vi.spyOn(backend, 'dnsQuery').mockRejectedValue(new Error('https://secret.test/?token=private'))
    vi.spyOn(backend, 'exitIp').mockResolvedValue({ ip: '192.0.2.7', region: '', isp: '', service: '', time_ms: 0 })
    const service = vi.spyOn(backend, 'serviceProbe').mockResolvedValue([
      { id: 'a', name: 'A', status: 'available', reason: null, region: null, elapsed_ms: 3 },
      { id: 'b', name: 'B', status: 'restricted', reason: 'secret', region: null, elapsed_ms: 5 },
    ])
    const before = store.snapshot.value
    const tools = mountTools()
    await click('tool-troubleshoot')
    await click('trouble-start')
    expect(dns).toHaveBeenCalledWith('example.com', 'A')
    expect(service).toHaveBeenCalledWith(null, null, expect.any(Number))
    expect(check('dns').attributes('data-status')).toBe('fail')
    expect(check('exit').text()).toContain('192.0.2.7')
    expect(check('services').text()).toContain('1/2 项受限或不可用：B')
    expect(body().get('[data-testid="trouble-conclusion"]').text()).toContain('DNS 设置')
    // Problems come first and each row has at most one action.
    const rows = body().findAll('[data-check]')
    expect(rows.slice(0, 2).map((row) => row.attributes('data-status'))).toEqual(['fail', 'warn'])
    expect(rows.every((row) => row.findAll('button').length <= 1)).toBe(true)

    await click('trouble-copy')
    const summary = copy.mock.calls[0]![0]
    expect(summary).toContain('7 个活动连接')
    expect(summary).toContain('DNS 查询失败')
    expect(summary).not.toMatch(/secret|192\.0|private|token|\/home/)
    expect(store.snapshot.value).toBe(before)

    await click('trouble-dns')
    expect(store.page.value).toBe('settings')
    tools.unmount()
    cleanups.pop()
    mountTools()
    await click('tool-troubleshoot')
    expect(check('services').text()).toContain('B')
    expect(check('dns').text()).toContain('DNS 查询失败')
  })

  it('reads the connection rows for a pasted address and shows the rule and the real exit', async () => {
    const { store, backend, mountTools } = setup()
    fastDns(backend)
    vi.spyOn(backend, 'exitIp').mockResolvedValue({ ip: '192.0.2.7', region: '', isp: '', service: '', time_ms: 0 })
    vi.spyOn(backend, 'serviceProbe').mockResolvedValue([])
    // The polled snapshot only has the count; the rows have to be asked for.
    expect(store.snapshot.value.connections).toEqual([])
    const read = vi.spyOn(backend, 'state').mockResolvedValue({
      ...store.snapshot.value,
      connections: [{
        id: '1', host: 'www.private.test:443', outbound: '', network: 'tcp', conn_type: '', destination: '', source: '', process: '',
        rule: 'DomainSuffix', rule_payload: 'private.test', chains: ['Tokyo', 'Proxy'], upload: 0, download: 0, start: '',
      }],
    })
    const copy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    mountTools()
    await click('tool-troubleshoot')
    await body().get('[data-testid="trouble-domain"]').setValue('https://private.test/path')
    await click('trouble-start')
    expect(read).toHaveBeenCalledWith(true)
    expect(check('route').text()).toContain('DOMAIN-SUFFIX,private.test')
    expect(check('route').text()).toContain('Proxy → Tokyo')
    expect(check('records').text()).toContain('1 个活动连接')
    await click('trouble-copy')
    expect(copy.mock.calls[0]![0]).not.toMatch(/private|Tokyo|Proxy|192\.0/)
    await click('trouble-connections')
    expect(store.diagnosticTarget.value).toEqual({ kind: 'connection-search', query: 'private.test' })
  })

  it('sends nothing while the kernel is down or the input is an address', async () => {
    const { store, backend, mountTools } = setup()
    const dns = vi.spyOn(backend, 'dnsQuery')
    mountTools()
    await click('tool-troubleshoot')
    await body().get('[data-testid="trouble-domain"]').setValue('192.0.2.1')
    await click('trouble-start')
    expect(body().get('[data-testid="trouble-domain-error"]').text()).toContain('IP 地址')

    store.snapshot.value = { ...store.snapshot.value, kernel_running: false, connected: false }
    await flushPromises()
    expect(check('kernel').attributes('data-status')).toBe('fail')
    expect(check('exit').text()).toContain('需要先连接')
    // Without a connection the way out takes the place of the start button.
    expect(body().find('[data-testid="trouble-start"]').exists()).toBe(false)
    expect(body().get('[data-testid="trouble-connect"]').text()).toBe('添加配置')
    await body().get('.checks form').trigger('submit')
    await flushPromises()
    expect(dns).not.toHaveBeenCalled()
  })

  it('stops when the connection drops midway and says why', async () => {
    const { store, backend, mountTools } = setup()
    fastDns(backend)
    vi.spyOn(backend, 'exitIp').mockReturnValue(new Promise(() => {}))
    mountTools()
    await click('tool-troubleshoot')
    await click('trouble-start')
    store.snapshot.value = { ...store.snapshot.value, kernel_running: false, connected: false }
    await flushPromises()
    expect(body().find('[data-testid="trouble-cancel"]').exists()).toBe(false)
    expect(body().get('[data-testid="trouble-interrupted"]').text()).toContain('连接中途断开')
    expect(check('dns').attributes('data-status')).toBe('ok')
  })

  it('reads lookups the backend cancelled on its own as cancelled, not as a broken exit', async () => {
    const { store, backend, mountTools } = setup()
    fastDns(backend)
    // The exit lookup answers `null` once cancelled, the service check marks every row.
    vi.stubGlobal('__TAURI_INTERNALS__', { invoke: vi.fn().mockResolvedValue(null) })
    const real = createBackend()
    vi.spyOn(backend, 'exitIp').mockImplementation((signal) => real.exitIp(signal))
    vi.spyOn(backend, 'serviceProbe').mockResolvedValue([
      { id: 'a', name: 'A', status: 'failed', reason: 'cancelled', region: null, elapsed_ms: 0 },
    ])
    mountTools()
    await click('tool-troubleshoot')
    await click('trouble-start')
    expect(check('exit').attributes('data-status')).toBe('cancelled')
    expect(check('services').attributes('data-status')).toBe('cancelled')
    expect(body().get('[data-testid="trouble-conclusion"]').attributes('data-status')).toBe('cancelled')

    await store.queryExitIp({ manual: true })
    expect(store.exitIpError.value).toBeNull()
    expect(store.exitIpBusy.value).toBe(false)
  })

  it('cancels the service scan and drops late results', async () => {
    const { backend, mountTools } = setup()
    fastDns(backend)
    vi.spyOn(backend, 'exitIp').mockResolvedValue({ ip: '192.0.2.7', region: '', isp: '', service: '', time_ms: 0 })
    let finish!: (rows: ServiceProbeResult[]) => void
    vi.spyOn(backend, 'serviceProbe').mockReturnValue(new Promise((resolve) => { finish = resolve }))
    const cancel = vi.spyOn(backend, 'cancelServiceProbe').mockResolvedValue(true)
    mountTools()
    await click('tool-troubleshoot')
    await click('trouble-start')
    await click('trouble-cancel')
    expect(cancel).toHaveBeenCalledOnce()
    finish([{ id: 'late', name: 'Late', status: 'restricted', reason: null, region: null, elapsed_ms: 8 }])
    await flushPromises()
    expect(check('services').text()).toContain('已取消')
    expect(body().text()).not.toContain('Late')
  })
})
