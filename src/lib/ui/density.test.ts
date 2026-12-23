import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  DENSITIES,
  DENSITY_ROWS,
  DENSITY_STORAGE_KEY,
  density,
  densityPreference,
  densityRows,
  installDensity,
  resolveAutoDensity,
  setDensityPreference,
  windowDensity,
} from './density'

interface Env {
  screen: [number, number]
  window: [number, number]
  scale?: number
}

const root = document.documentElement
const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
let release: (() => void) | null = null

function setEnv({ screen, window: size, scale = 1 }: Env) {
  vi.stubGlobal('screen', { width: screen[0], height: screen[1] })
  vi.stubGlobal('innerWidth', size[0])
  vi.stubGlobal('innerHeight', size[1])
  vi.stubGlobal('devicePixelRatio', scale)
}

function setUserAgent(userAgent: string) {
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(userAgent)
}

function resizeTo(width: number, height: number) {
  vi.stubGlobal('innerWidth', width)
  vi.stubGlobal('innerHeight', height)
  window.dispatchEvent(new Event('resize'))
}

function auto(screen: [number, number], size: [number, number]) {
  return resolveAutoDensity({
    screenWidth: screen[0],
    screenHeight: screen[1],
    windowWidth: size[0],
    windowHeight: size[1],
  })
}

beforeEach(() => {
  localStorage.clear()
  setUserAgent(DESKTOP_UA)
})

afterEach(() => {
  release?.()
  release = null
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  localStorage.clear()
  root.removeAttribute('data-density')
  root.removeAttribute('data-low-dpi')
})

describe('automatic density', () => {
  it('follows the logical screen size for large windows', () => {
    expect(auto([1920, 1080], [1920, 1032])).toBe('compact')
    expect(auto([2560, 1440], [2560, 1392])).toBe('comfortable')
    // 4K at 150% and 200%.
    expect(auto([3840 / 1.5, 2160 / 1.5], [2560, 1392])).toBe('comfortable')
    expect(auto([3840 / 2, 2160 / 2], [1920, 1032])).toBe('compact')
    expect(auto([1920, 1200], [1920, 1152])).toBe('standard')
    // Portrait screens use the short side.
    expect(auto([1440, 2560], [1440, 2512])).toBe('standard')
  })

  it('is compact for a 960x680 window on every screen', () => {
    for (const screen of [[1920, 1080], [1920, 1200], [2560, 1440], [3840, 2160]] as [number, number][]) {
      expect(auto(screen, [960, 680])).toBe('compact')
    }
  })

  it('does not flip back and forth within 40px of a threshold', () => {
    for (const [below, above, tight, loose] of [
      [[1190, 1300], [1230, 1300], 'compact', 'standard'],
      [[1590, 1300], [1630, 1300], 'standard', 'comfortable'],
      [[2000, 750], [2000, 790], 'compact', 'standard'],
      [[2000, 950], [2000, 990], 'standard', 'comfortable'],
    ] as const) {
      expect(windowDensity(above[0], above[1], loose)).toBe(loose)
      let tier = windowDensity(below[0], below[1], loose)
      expect(tier).toBe(tight)
      for (const size of [above, below, above, below, above]) {
        tier = windowDensity(size[0], size[1], tier)
        expect(tier).toBe(tight)
      }
    }
    expect(windowDensity(1240, 1300, 'compact')).toBe('standard')
    expect(windowDensity(1640, 1300, 'compact')).toBe('comfortable')
    expect(windowDensity(1610, 1300, 'compact')).toBe('standard')
  })
})

describe('installDensity', () => {
  it('applies the tier synchronously and follows window, screen and scale changes until released', () => {
    setEnv({ screen: [2560, 1440], window: [2560, 1392] })
    release = installDensity()
    expect(root.getAttribute('data-density')).toBe('comfortable')
    expect(root.hasAttribute('data-low-dpi')).toBe(true)

    resizeTo(1210, 900)
    expect(root.getAttribute('data-density')).toBe('standard')
    resizeTo(1190, 900)
    resizeTo(1210, 900)
    expect(root.getAttribute('data-density')).toBe('compact')
    expect(densityRows.value).toEqual(DENSITY_ROWS.compact)

    // Another screen at the same window size starts a fresh decision.
    setEnv({ screen: [2560, 1600], window: [1210, 900], scale: 1.5 })
    window.dispatchEvent(new Event('focus'))
    expect(root.getAttribute('data-density')).toBe('standard')
    expect(root.hasAttribute('data-low-dpi')).toBe(false)

    release()
    release = null
    resizeTo(960, 680)
    expect(root.getAttribute('data-density')).toBe('standard')
  })

  it('re-arms media listeners after a scale change and removes them on release', () => {
    const live = new Set<{ query: string; listener: () => void }>()
    vi.stubGlobal('matchMedia', (query: string) => ({
      addEventListener: (_: string, listener: () => void) => live.add({ query, listener }),
      removeEventListener: (_: string, listener: () => void) => {
        for (const item of live) if (item.query === query && item.listener === listener) live.delete(item)
      },
    }))
    setEnv({ screen: [3840, 2160], window: [1920, 1032] })
    release = installDensity()
    expect(density.value).toBe('comfortable')

    setEnv({ screen: [1920, 1080], window: [1920, 1032], scale: 2 })
    ;[...live].find((item) => item.query === '(resolution: 1dppx)')!.listener()
    expect(density.value).toBe('compact')
    expect([...live].map((item) => item.query)).toContain('(resolution: 2dppx)')
    expect([...live].map((item) => item.query)).not.toContain('(resolution: 1dppx)')

    release()
    release = null
    expect(live.size).toBe(0)
  })

  it('leaves phone and touch layouts without density attributes', () => {
    localStorage.setItem(DENSITY_STORAGE_KEY, 'compact')
    setEnv({ screen: [1920, 1080], window: [1000, 800] })
    release = installDensity()
    expect(root.getAttribute('data-density')).toBe('compact')
    resizeTo(759, 800)
    expect(root.hasAttribute('data-density')).toBe(false)
    expect(root.hasAttribute('data-low-dpi')).toBe(false)
    expect(density.value).toBe('comfortable')

    setUserAgent('Mozilla/5.0 (Linux; Android 14; Pixel Tablet)')
    resizeTo(1280, 800)
    expect(root.hasAttribute('data-density')).toBe(false)
  })
})

describe('density preference', () => {
  beforeEach(() => setEnv({ screen: [1920, 1080], window: [1920, 1032] }))

  it('applies a fixed tier at once, stores it and restores it on the next start', () => {
    release = installDensity()
    expect(densityPreference.value).toBe('auto')
    setDensityPreference('comfortable')
    expect(root.getAttribute('data-density')).toBe('comfortable')
    expect(localStorage.getItem(DENSITY_STORAGE_KEY)).toBe('comfortable')
    resizeTo(960, 680)
    expect(density.value).toBe('comfortable')

    release()
    release = installDensity()
    expect(densityPreference.value).toBe('comfortable')
    setDensityPreference('auto')
    expect(density.value).toBe('compact')
  })

  it('falls back to auto for invalid values and unavailable storage', () => {
    localStorage.setItem(DENSITY_STORAGE_KEY, 'huge')
    release = installDensity()
    expect(densityPreference.value).toBe('auto')
    release()

    vi.stubGlobal('localStorage', {
      getItem: () => {
        throw new Error('blocked')
      },
      setItem: () => {
        throw new Error('blocked')
      },
      clear: () => {},
    })
    release = installDensity()
    expect(densityPreference.value).toBe('auto')
    setDensityPreference('standard')
    expect(root.getAttribute('data-density')).toBe('standard')
  })
})

describe('density tokens', () => {
  const css = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')
  function block(selector: string): Record<string, number> {
    const start = css.indexOf(`\n${selector} {`)
    expect(start, selector).toBeGreaterThan(-1)
    const body = css.slice(start, css.indexOf('\n}', start))
    return Object.fromEntries([...body.matchAll(/^\s*--([a-z0-9-]+):\s*([\d.]+)px;/gm)].map((m) => [m[1], Number(m[2])]))
  }
  const base = block(':root')
  const tiers = {
    compact: { ...base, ...block(":root[data-density='compact']") },
    standard: { ...base, ...block(":root[data-density='standard']") },
    comfortable: base,
  }

  it('matches the ADR-4 sizes and the row heights used by scripts', () => {
    for (const [token, ...sizes] of [
      ['control-h', 32, 34, 36],
      ['control-h-sm', 28, 30, 32],
      ['input-h', 32, 35, 38],
      ['nav-item-h', 32, 34, 35],
      ['toggle-w', 36, 40, 44],
      ['toggle-h', 20, 22, 24],
      ['row-min-h', 42, 45, 48],
      ['rule-row-h', 40, 45, 50],
      ['conn-row-h', 36, 38, 40],
      ['text-base', 13, 13.5, 14],
    ] as [string, number, number, number][]) {
      expect(DENSITIES.map((tier) => tiers[tier][token]), token).toEqual(sizes)
    }
    for (const tier of DENSITIES) {
      expect(DENSITY_ROWS[tier]).toEqual({
        rule: tiers[tier]['rule-row-h'],
        connection: tiers[tier]['conn-row-h'],
        setting: tiers[tier]['row-min-h'],
      })
    }
    for (const token of ['card-pad', 'row-gap', 'page-pad', 'search-h', 'segment-h']) {
      expect(tiers.compact[token]!, token).toBeLessThan(tiers.standard[token]!)
      expect(tiers.standard[token]!, token).toBeLessThan(tiers.comfortable[token]!)
    }
  })

  it('uses whole pixels and at least 12px type on low-DPI screens', () => {
    const low = block(':root[data-density][data-low-dpi]')
    for (const tier of DENSITIES) {
      const tokens: Record<string, number> = { ...tiers[tier], ...low, ...block(`:root[data-density='${tier}'][data-low-dpi]`) }
      for (const [name, value] of Object.entries(tokens)) {
        expect(Number.isInteger(value), `${tier} --${name}: ${value}`).toBe(true)
        if (/^(text|type)-/.test(name)) expect(value, `${tier} --${name}`).toBeGreaterThanOrEqual(12)
      }
      expect(tokens['font-min']).toBe(12)
    }
  })
})
