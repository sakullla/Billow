import { afterEach, describe, expect, it, vi } from 'vitest'
import { demoOptionsFromUrl } from './backend'
import { createDemoBackend } from './demo'

afterEach(() => vi.useRealTimers())

describe('demo diagnostics that all fail', () => {
  it('is picked by ?demo=diagnostics-fail only', () => {
    expect(demoOptionsFromUrl('?demo=traffic,diagnostics-fail')).toMatchObject({ diagnostics: 'fail', traffic: 'history' })
    expect(demoOptionsFromUrl('?demo=traffic').diagnostics).toBeUndefined()
  })

  it('answers nothing over DNS, exit, services and leak checks while staying connected', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend({ diagnostics: 'fail' })
    const run = async <T>(task: Promise<T>) => {
      const settled = task.catch((error: Error) => error)
      await vi.advanceTimersByTimeAsync(4000)
      return settled
    }
    await run(backend.connect())
    expect((await backend.state(true)).connected).toBe(true)
    expect(await run(backend.dnsQuery('example.com', 'A'))).toMatchObject({ answers: [], status: null, error: expect.stringContaining('DNS 查询失败') })
    expect(await run(backend.dnsCompareQuery('example.com', 'A'))).toMatchObject({ direct: { status: null }, proxy: { status: null } })
    expect(await run(backend.exitIp())).toBeInstanceOf(Error)
    const services = await run(backend.serviceProbe(null, null))
    expect(services).toHaveLength(9)
    expect(services).toEqual(expect.not.arrayContaining([expect.not.objectContaining({ status: 'failed' })]))
    const leak = await run(backend.leakTest(null))
    expect(leak).toMatchObject({ dns: { status: 'incomplete' }, ipv6: { status: 'incomplete' }, webrtc: { status: 'incomplete' } })
  })
})
