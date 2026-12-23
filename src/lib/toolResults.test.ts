import { afterEach, describe, expect, it, vi } from 'vitest'
import { computed } from 'vue'
import { createToolSlot, trafficPreferences } from './toolResults'

const KEY = 'billow:tool-results:traffic-preferences'
const DEFAULTS = { period: 'day', grouping: 'profile' }

afterEach(() => {
  vi.unstubAllGlobals()
  trafficPreferences.clear()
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
