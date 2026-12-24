import { afterEach, describe, expect, it, vi } from 'vitest'
import { computed } from 'vue'
import {
  addBandwidthResult,
  BANDWIDTH_HISTORY_LIMIT,
  bandwidthHistory,
  bandwidthUnit,
  checkedServices,
  createToolSlot,
  findServiceCheck,
  lastLeakCheck,
  removeBandwidthResult,
  saveServiceCheck,
  serviceChecks,
  trafficPreferences,
} from './toolResults'
import { PROBE_SERVICES, normalizeBandwidthTestResult, type BandwidthStopReason } from './types'

const KEY = 'billow:tool-results:traffic-preferences'
const DEFAULTS = { period: 'day', grouping: 'profile' }

afterEach(() => {
  vi.unstubAllGlobals()
  trafficPreferences.clear()
  bandwidthHistory.clear()
  bandwidthUnit.clear()
  serviceChecks.clear()
  checkedServices.clear()
  lastLeakCheck.clear()
  localStorage.clear()
})

describe('tool result storage', () => {
  it('remembers the traffic period kind and grouping with a version', () => {
    expect(trafficPreferences.read()).toEqual(DEFAULTS)
    expect(trafficPreferences.write({ period: 'month', grouping: 'domain' })).toBe(true)
    expect(JSON.parse(localStorage.getItem(KEY)!)).toEqual({
      version: 1,
      data: { period: 'month', grouping: 'domain' },
    })
    expect(trafficPreferences.read()).toEqual({ period: 'month', grouping: 'domain' })
  })

  it('falls back on damaged, foreign and newer entries, field by field where possible', () => {
    for (const text of ['{broken', 'null', '[]', '{"data":{"period":"week"}}', '{"version":2,"data":{"period":"week"}}']) {
      localStorage.setItem(KEY, text)
      expect(trafficPreferences.read(), text).toEqual(DEFAULTS)
    }
    localStorage.setItem(KEY, '{"version":1,"data":{"period":"week","grouping":"toString","from":"2020-01-01"}}')
    expect(trafficPreferences.read()).toEqual({ period: 'week', grouping: 'profile' })
  })

  it('keeps working from memory when storage is full or blocked, and recovers', () => {
    trafficPreferences.write({ period: 'week', grouping: 'node' })
    const stored = localStorage.getItem(KEY)
    vi.stubGlobal('localStorage', {
      getItem: () => stored,
      setItem: () => {
        throw new DOMException('full', 'QuotaExceededError')
      },
    })
    expect(trafficPreferences.write({ period: 'month', grouping: 'app' })).toBe(false)
    expect(trafficPreferences.read()).toEqual({ period: 'month', grouping: 'app' })

    vi.unstubAllGlobals()
    expect(trafficPreferences.write({ period: 'day', grouping: 'app' })).toBe(true)
    expect(trafficPreferences.read()).toEqual({ period: 'day', grouping: 'app' })

    vi.stubGlobal('localStorage', {
      getItem: () => {
        throw new DOMException('blocked', 'SecurityError')
      },
    })
    expect(trafficPreferences.read()).toEqual(DEFAULTS)
  })

  it('updates computed readers after a write and a clear', () => {
    const slot = createToolSlot('test', 3, (raw) => (typeof raw === 'number' ? raw : 0))
    const doubled = computed(() => slot.read() * 2)
    expect(doubled.value).toBe(0)
    slot.write(21)
    expect(doubled.value).toBe(42)
    slot.clear()
    expect(doubled.value).toBe(0)
  })
})

describe('speed test history', () => {
  const run = (url = 'https://speed.cloudflare.com/__down?bytes=1', stop: BandwidthStopReason = 'max_bytes') => ({
    node: '日本 01',
    label: '日本 01',
    source_id: 'cloudflare',
    download_only: false,
    max_bytes: 1024,
    max_duration_ms: 10_000,
    result: normalizeBandwidthTestResult({
      url,
      bytes_received: 700,
      avg_bps: 1000,
      stop_reason: stop,
      upload: { bytes_sent: 300, avg_bps: 500 },
      idle_latency_ms: 12.5,
    }),
  })

  it('defaults to Mbps and remembers the unit', () => {
    expect(bandwidthUnit.read()).toBe('mbps')
    bandwidthUnit.write('mbytes')
    expect(bandwidthUnit.read()).toBe('mbytes')
  })

  it('keeps the newest 50 runs with distinct ids, and removes or clears them', () => {
    for (let at = 1; at <= BANDWIDTH_HISTORY_LIMIT + 5; at += 1) addBandwidthResult(run(), at)
    const again = addBandwidthResult(run(), 55)!
    const history = bandwidthHistory.read()
    expect(history).toHaveLength(50)
    expect(history[0]).toEqual(again)
    expect(new Set(history.map((entry) => entry.id)).size).toBe(50)
    expect(history.at(-1)!.at).toBe(7)
    expect(history[0]!.result).toMatchObject({ avg_bps: 1000, upload: { avg_bps: 500 }, idle_latency_ms: 12.5, jitter_ms: null })

    removeBandwidthResult(again.id)
    expect(bandwidthHistory.read().map((entry) => entry.id)).not.toContain(again.id)
    bandwidthHistory.clear()
    expect(bandwidthHistory.read()).toEqual([])
  })

  it('never stores the query, fragment or credentials of an address', () => {
    addBandwidthResult(run('https://user:pw@files.example.com:8443/a.bin?token=secret#part'), 1)
    expect(bandwidthHistory.read()[0]!.result.url).toBe('https://files.example.com:8443/a.bin')
    expect(JSON.stringify({ ...localStorage })).not.toMatch(/secret|part|user|pw/)
  })

  it('leaves cancelled runs out and drops damaged entries', () => {
    expect(addBandwidthResult(run(undefined, 'cancelled'), 1)).toBeNull()
    expect(bandwidthHistory.read()).toEqual([])
    const good = addBandwidthResult(run(), 2)
    const data = [null, 'x', { id: '1', at: 1 }, { ...good, id: '' }, good, good]
    localStorage.setItem('billow:tool-results:bandwidth-history', JSON.stringify({ version: 1, data }))
    expect(bandwidthHistory.read()).toEqual([good])
  })
})

describe('network check results', () => {
  const item = (id: string, at = 5) => ({ id, name: id, status: 'available' as const, region: 'HK', reason: null, elapsed_ms: 9, at, signature: 's', exit: { name: 'Proxy', ip: null } })
  const record = (at: number, nodes: (string | null)[]) => ({
    at, label: null, exit: { name: 'Proxy', ip: null }, runs: nodes.map((node) => ({ node, services: ['steam'], items: [item('steam', at)], error: null })),
  })

  it('remembers the chosen services and falls back to all of them', () => {
    const all = PROBE_SERVICES.map((service) => service.id)
    expect(checkedServices.read()).toEqual(all)
    checkedServices.write(['steam', 'chatgpt', 'gone'])
    expect(checkedServices.read()).toEqual(['chatgpt', 'steam'])
    checkedServices.write([])
    expect(checkedServices.read()).toEqual(all)
  })

  it('keeps one record per target, whatever the node order, and only the last few', () => {
    saveServiceCheck(record(1, [null]))
    saveServiceCheck(record(2, ['a', 'b']))
    saveServiceCheck(record(3, ['b', 'a']))
    expect(serviceChecks.read().map((row) => row.at)).toEqual([3, 1])
    expect(findServiceCheck([])?.at).toBe(1)
    expect(findServiceCheck(['a', 'b'])?.at).toBe(3)
    expect(findServiceCheck(['a'])).toBeNull()
    for (let at = 10; at < 20; at += 1) saveServiceCheck(record(at, [`n${at}`]))
    expect(serviceChecks.read()).toHaveLength(5)
  })

  it('takes the time and exit of a record from its newest result, not from the last request', () => {
    const run = { node: null, services: ['steam', 'claude'], items: [item('steam', 5), { ...item('claude', 9), exit: { name: 'Auto', ip: '192.0.2.1' } }], error: 'boom' }
    saveServiceCheck({ at: 500, label: null, runs: [run] })
    expect(findServiceCheck([])).toMatchObject({ at: 9, exit: { name: 'Auto', ip: '192.0.2.1' } })
    saveServiceCheck({ at: 600, label: null, runs: [{ ...run, items: [] }] })
    expect(findServiceCheck([])).toMatchObject({ at: 600, exit: null, runs: [{ error: 'boom' }] })
  })

  it('reads the first format, giving its exit only to results of that request', () => {
    const hour = 3_600_000
    const old = (id: string, at: number, signature: string) => {
      const { exit: _exit, ...rest } = item(id, at)
      return { ...rest, signature }
    }
    const read = (at: number, items: unknown[], error: string | null = null) => {
      const data = [{ at, label: null, exit: { name: 'Auto', ip: null }, runs: [{ node: null, services: ['steam', 'claude'], items, error }] }]
      localStorage.setItem('billow:tool-results:service-checks', JSON.stringify({ version: 1, data }))
      const record = findServiceCheck([])!
      return { at: record.at, exits: record.runs[0]!.items.map((row) => row.exit?.name ?? null) }
    }
    const t = 10 * hour
    expect(read(t + 5, [old('steam', t, 'a'), old('claude', t + 1, 'a')])).toEqual({ at: t + 1, exits: ['Auto', 'Auto'] })
    // One service was checked again later on another exit: the first exit is lost, not replaced.
    expect(read(t + 5, [old('steam', t - hour, 'a'), old('claude', t, 'b')])).toEqual({ at: t, exits: [null, 'Auto'] })
    expect(read(t + 5, [old('steam', t, 'a'), old('claude', t, 'a')], 'boom').exits).toEqual([null, null])
    expect(read(t + hour, [old('steam', t, 'a'), old('claude', t, 'a')])).toEqual({ at: t, exits: [null, null] })
  })

  it('reads the cancelled error of an earlier version as cancelled services', () => {
    const runs = [
      { node: 'a', services: ['steam', 'claude'], items: [item('steam', 4)], error: 'cancelled' },
      { node: 'b', services: ['steam'], items: [], error: 'cancelled' },
      { node: 'c', services: ['steam'], items: [], error: 'network down' },
    ]
    localStorage.setItem('billow:tool-results:service-checks', JSON.stringify({ version: 1, data: [{ at: 6, label: null, exit: null, runs }] }))
    const read = serviceChecks.read()[0]!
    expect(read.at).toBe(4)
    expect(read.runs.map((run) => [run.error, run.items.map((row) => [row.id, row.reason])])).toEqual([
      [null, [['steam', null], ['claude', 'cancelled']]],
      [null, [['steam', 'cancelled']]],
      ['network down', []],
    ])
  })

  it('drops damaged rows and entries', () => {
    const write = (name: string, data: unknown) => localStorage.setItem(`billow:tool-results:${name}`, JSON.stringify({ version: 1, data }))
    write('service-checks', [null, { at: 1 }, { ...record(4, [null]), runs: [{ node: null, services: ['steam', 3], items: [item('steam', 4), { id: 'x' }, 'y'] }] }])
    expect(serviceChecks.read()).toEqual([{ ...record(4, [null]) }])
    write('leak-check', { at: 0, checks: [] })
    expect(lastLeakCheck.read()).toBeNull()
    write('leak-check', { at: 7, signature: 's', checks: [{ id: 'dns', status: 'safe', reason: 'dns_exit_side' }, { id: 'other' }] })
    expect(lastLeakCheck.read()).toMatchObject({ at: 7, exit: null, checks: [{ id: 'dns', status: 'safe' }] })
  })
})
