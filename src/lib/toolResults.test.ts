import { afterEach, describe, expect, it, vi } from 'vitest'
import { computed } from 'vue'
import {
  addBandwidthResult,
  BANDWIDTH_HISTORY_LIMIT,
  bandwidthHistory,
  bandwidthUnit,
  createToolSlot,
  removeBandwidthResult,
  trafficPreferences,
} from './toolResults'
import { normalizeBandwidthTestResult, type BandwidthStopReason } from './types'

const KEY = 'billow:tool-results:traffic-preferences'
const DEFAULTS = { period: 'day', grouping: 'profile' }

afterEach(() => {
  vi.unstubAllGlobals()
  trafficPreferences.clear()
  bandwidthHistory.clear()
  bandwidthUnit.clear()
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
