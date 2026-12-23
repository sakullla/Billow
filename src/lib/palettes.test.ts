import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  getPaletteMeta,
  getPlatformSurfaceBg,
  NEUTRAL_DARK,
  NEUTRAL_LIGHT,
  PALETTE_LIST,
  PALETTE_META,
  PLATFORM_SURFACES,
  paletteFaviconDataUrl,
  type PaletteToneMeta,
} from './palettes'
import { PALETTES, type PalettePreference } from './types'
import { UI_PLATFORMS } from './ui/platform'

const HEX_COLOR = /^#[0-9a-f]{6}$/i

function relativeLuminance(hex: string): number {
  const channels = hex
    .slice(1)
    .match(/.{2}/g)!
    .map((pair) => parseInt(pair, 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
  return 0.2126 * channels[0]! + 0.7152 * channels[1]! + 0.0722 * channels[2]!
}

function contrastRatio(a: string, b: string): number {
  const la = relativeLuminance(a)
  const lb = relativeLuminance(b)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

function extractBlockTokens(css: string, selector: string): Record<string, string> {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const match = css.match(new RegExp(`${escaped}\\s*\\{([^}]+)\\}`))
  if (!match) {
    throw new Error(`Missing CSS selector block: ${selector}`)
  }
  const tokens: Record<string, string> = {}
  for (const line of match[1]!.split('\n')) {
    const tokenMatch = line.match(/^\s*(--[a-z0-9-]+)\s*:\s*([^;]+);/i)
    if (tokenMatch) {
      tokens[tokenMatch[1]!] = tokenMatch[2]!.trim().toLowerCase()
    }
  }
  return tokens
}

function extractBrandTileStops(brandTileValue: string | undefined, label: string): string[] {
  expect(brandTileValue, `${label} --brand-tile`).toBeTruthy()
  const stops = brandTileValue!.match(/#[0-9a-f]{6}/gi) ?? []
  expect(stops, `${label} --brand-tile stops`).toHaveLength(3)
  return stops.map((hex) => hex.toLowerCase())
}

function assertTokensMatchMeta(tokens: Record<string, string>, meta: PaletteToneMeta, label: string) {
  expect(tokens['--bg'], `${label} --bg`).toBe(meta.bg.toLowerCase())
  expect(tokens['--chrome'], `${label} --chrome`).toBe(meta.chrome.toLowerCase())
  expect(tokens['--surface'], `${label} --surface`).toBe(meta.surface.toLowerCase())
  expect(tokens['--accent'], `${label} --accent`).toBe(meta.accent.toLowerCase())
  expect(tokens['--on-accent'], `${label} --on-accent`).toBe(meta.onAccent.toLowerCase())
  expect(tokens['--text'], `${label} --text`).toBe(meta.text.toLowerCase())
  expect(extractBrandTileStops(tokens['--brand-tile'], label), `${label} brandTile stops`).toEqual(
    meta.brandTile.map((hex) => hex.toLowerCase()),
  )
  assertGradMatchesMeta(tokens, meta, label)
}

function assertGradMatchesMeta(tokens: Record<string, string>, meta: PaletteToneMeta, label: string) {
  expect(tokens['--grad-a'], `${label} --grad-a`).toBe(meta.grad[0].toLowerCase())
  expect(tokens['--grad-b'], `${label} --grad-b`).toBe(meta.grad[1].toLowerCase())
}

describe('palette metadata single source of truth', () => {
  it('defines complete light and dark metadata for all 6 palettes in canonical order', () => {
    expect(Object.keys(PALETTE_META)).toEqual([...PALETTES])
    expect(PALETTE_LIST.map((item) => item.id)).toEqual([...PALETTES])

    for (const id of PALETTES) {
      const meta = PALETTE_META[id]
      expect(meta.id).toBe(id)
      expect(meta.name.trim().length).toBeGreaterThan(0)
      for (const mode of ['light', 'dark'] as const) {
        const tone = meta[mode]
        for (const key of ['bg', 'chrome', 'surface', 'accent', 'onAccent', 'text'] as const) {
          expect(tone[key], `${id}.${mode}.${key}`).toMatch(HEX_COLOR)
        }
        expect(tone.brandTile, `${id}.${mode}.brandTile`).toHaveLength(3)
        for (const stop of tone.brandTile) {
          expect(stop, `${id}.${mode}.brandTile stop`).toMatch(HEX_COLOR)
        }
        expect(tone.grad, `${id}.${mode}.grad`).toHaveLength(2)
        for (const stop of tone.grad) {
          expect(stop, `${id}.${mode}.grad stop`).toMatch(HEX_COLOR)
        }
        expect(tone.grad[0], `${id}.${mode}.grad distinct stops`).not.toBe(tone.grad[1])
      }
    }

    // Default sapphire gradient stays within a crisp cobalt-sky blue family.
    expect(PALETTE_META.sapphire.light.grad).toEqual(['#3b82f6', '#2563eb'])
    expect(getPaletteMeta('indigo')).toBe(PALETTE_META.indigo)
    expect(getPaletteMeta('unknown')).toBe(PALETTE_META.sapphire)
    expect(getPaletteMeta(null)).toBe(PALETTE_META.sapphire)
  })

  it('satisfies contrast and surface luminance hierarchy constraints across all 12 light/dark combinations', () => {
    for (const id of PALETTES) {
      const meta = PALETTE_META[id]

      // Light mode (crisp porcelain & cool slate): chrome < bg < surface
      const lightChrome = relativeLuminance(meta.light.chrome)
      const lightBg = relativeLuminance(meta.light.bg)
      const lightSurface = relativeLuminance(meta.light.surface)
      expect(lightChrome, `${id}.light chrome < bg`).toBeLessThan(lightBg)
      expect(lightBg, `${id}.light bg < surface`).toBeLessThan(lightSurface)
      expect(lightBg, `${id}.light bg luminance`).toBeGreaterThan(0.94)

      // Dark mode (deep cool obsidian): bg <= chrome < surface, grouped cards lift off the canvas
      const darkChrome = relativeLuminance(meta.dark.chrome)
      const darkBg = relativeLuminance(meta.dark.bg)
      const darkSurface = relativeLuminance(meta.dark.surface)
      expect(darkBg, `${id}.dark bg <= chrome`).toBeLessThanOrEqual(darkChrome)
      expect(darkChrome, `${id}.dark chrome < surface`).toBeLessThan(darkSurface)
      expect(darkBg, `${id}.dark bg luminance`).toBeLessThan(0.01)
      expect(darkSurface, `${id}.dark surface luminance`).toBeLessThan(0.05)

      // Neutral surfaces: palettes never tint the canvas or cards (cool slate-charcoal stays neutral across all palettes)
      for (const mode of ['light', 'dark'] as const) {
        const tone = meta[mode]
        const neutral = mode === 'light' ? NEUTRAL_LIGHT : NEUTRAL_DARK
        for (const surfaceKey of ['bg', 'chrome', 'surface'] as const) {
          const rgb = tone[surfaceKey]
            .slice(1)
            .match(/.{2}/g)!
            .map((pair) => parseInt(pair, 16))
          const spread = Math.max(...rgb) - Math.min(...rgb)
          expect(spread, `${id}.${mode}.${surfaceKey} RGB cast spread`).toBeLessThanOrEqual(14)
          if (mode === 'light') {
            expect(rgb[2]!, `${id}.light.${surfaceKey} avoids warm-yellow cast`).toBeGreaterThanOrEqual(
              Math.max(rgb[0]!, rgb[1]!),
            )
          }
          expect(tone[surfaceKey], `${id}.${mode} shares neutral ${surfaceKey}`).toBe(neutral[surfaceKey])
        }
        expect(contrastRatio(tone.accent, tone.onAccent), `${id}.${mode} accent/onAccent`).toBeGreaterThanOrEqual(4.5)
        expect(contrastRatio(tone.accent, tone.surface), `${id}.${mode} accent/surface`).toBeGreaterThanOrEqual(3.0)
        expect(contrastRatio(tone.text, tone.bg), `${id}.${mode} text/bg`).toBeGreaterThanOrEqual(10.0)
        expect(contrastRatio(tone.text, tone.surface), `${id}.${mode} text/surface`).toBeGreaterThanOrEqual(10.0)
      }
    }
  })

  it('stays strictly synchronized with tokens.css (neutral + sapphire) and palettes.css (accents only)', () => {
    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')
    const palettesCss = readFileSync(resolve(process.cwd(), 'src/styles/palettes.css'), 'utf8')

    // Default palette (sapphire) and neutral surfaces live in tokens.css
    assertTokensMatchMeta(extractBlockTokens(tokensCss, ':root'), PALETTE_META.sapphire.light, 'sapphire.light')
    assertTokensMatchMeta(extractBlockTokens(tokensCss, ":root:not([data-theme='light'])"), PALETTE_META.sapphire.dark, 'sapphire.dark (media)')
    assertTokensMatchMeta(extractBlockTokens(tokensCss, ":root[data-theme='dark']"), PALETTE_META.sapphire.dark, 'sapphire.dark (explicit)')

    // Alternate 5 palettes only override accent/tint tokens in palettes.css
    const alternatePalettes: Exclude<PalettePreference, 'sapphire'>[] = ['teal', 'indigo', 'terracotta', 'berry', 'graphite']
    const assertAccentOnly = (tokens: Record<string, string>, meta: PaletteToneMeta, label: string) => {
      expect(tokens['--accent'], `${label} --accent`).toBe(meta.accent.toLowerCase())
      expect(tokens['--on-accent'], `${label} --on-accent`).toBe(meta.onAccent.toLowerCase())
      expect(extractBrandTileStops(tokens['--brand-tile'], label), `${label} brandTile stops`).toEqual(
        meta.brandTile.map((hex) => hex.toLowerCase()),
      )
      assertGradMatchesMeta(tokens, meta, label)
      for (const name of Object.keys(tokens)) {
        expect(name, `${label} overrides only accent/tint tokens`).toMatch(/^--(accent|on-accent|brand-tile|grad-[ab]$|data-up|data-down|tint-)/)
      }
    }
    for (const id of alternatePalettes) {
      assertAccentOnly(extractBlockTokens(palettesCss, `:root[data-palette='${id}']`), PALETTE_META[id].light, `${id}.light`)
      assertAccentOnly(
        extractBlockTokens(palettesCss, `:root:not([data-theme='light'])[data-palette='${id}']`),
        PALETTE_META[id].dark,
        `${id}.dark (media)`,
      )
      assertAccentOnly(
        extractBlockTokens(palettesCss, `:root[data-theme='dark'][data-palette='${id}']`),
        PALETTE_META[id].dark,
        `${id}.dark (explicit)`,
      )
    }
  })

  it('keeps tokens.css the only token source and meets WCAG AA for --text-3 and danger buttons', () => {
    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')
    const palettesCss = readFileSync(resolve(process.cwd(), 'src/styles/palettes.css'), 'utf8')
    const baseCss = readFileSync(resolve(process.cwd(), 'src/styles/base.css'), 'utf8')
    const viewsCss = readFileSync(resolve(process.cwd(), 'src/styles/views.css'), 'utf8')
    const homeCss = readFileSync(resolve(process.cwd(), 'src/styles/views/home.css'), 'utf8')
    const proxiesProfilesCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')
    const toolsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/tools.css'), 'utf8')
    const settingsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/settings.css'), 'utf8')
    const diagnosticsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/diagnostics.css'), 'utf8')

    // No other stylesheet redefines the base tokens.
    const baseTokens = /^\s*--(bg|chrome|surface|surface-2|sunken|text|text-2|text-3|border|font|mono|radius-[a-z]+|space-\d|text-(xs|sm|md|base|lg|xl|2xl|3xl)|control-h(-sm)?|input-h(-sm)?|toggle-[whk][a-z]*|rule-row-h|conn-row-h|menu-item-h|tab-h|group-gap|tighten|node-min|profile-min|content-max|font-min|dur-[a-z]+|ease|shadow-(sm|md|lg)|good|fair|poor)\s*:/m
    for (const [label, css] of [
      ['palettes.css', palettesCss],
      ['base.css', baseCss],
      ['views.css', viewsCss],
      ['views/home.css', homeCss],
      ['views/proxies-profiles.css', proxiesProfilesCss],
      ['views/tools.css', toolsCss],
      ['views/settings.css', settingsCss],
      ['views/diagnostics.css', diagnosticsCss],
    ] as const) {
      expect(css, `${label} must not define base tokens`).not.toMatch(baseTokens)
    }

    const blocks: Array<{ label: string; tokens: Record<string, string> }> = [
      { label: 'light', tokens: extractBlockTokens(tokensCss, ':root') },
      { label: 'dark (media)', tokens: extractBlockTokens(tokensCss, ":root:not([data-theme='light'])") },
      { label: 'dark (explicit)', tokens: extractBlockTokens(tokensCss, ":root[data-theme='dark']") },
    ]
    for (const { label, tokens } of blocks) {
      const text3 = tokens['--text-3']!
      expect(text3, `${label} --text-3`).toMatch(HEX_COLOR)
      expect(contrastRatio(text3, tokens['--bg']!), `${label} text-3/bg`).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(text3, tokens['--surface']!), `${label} text-3/surface`).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(text3, tokens['--surface-2']!), `${label} text-3/surface-2`).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(tokens['--danger-bg']!, '#ffffff'), `${label} danger contrast`).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(tokens['--danger-hover']!, '#ffffff'), `${label} danger-hover contrast`).toBeGreaterThanOrEqual(4.5)
    }

    // Dead 2.0 and removed mobile-soft tokens are absent from every stylesheet.
    const allViewSheets = [
      ['tokens.css', tokensCss],
      ['palettes.css', palettesCss],
      ['base.css', baseCss],
      ['views.css', viewsCss],
      ['views/home.css', homeCss],
      ['views/proxies-profiles.css', proxiesProfilesCss],
      ['views/tools.css', toolsCss],
      ['views/settings.css', settingsCss],
      ['views/diagnostics.css', diagnosticsCss],
    ] as const
    for (const token of [
      '--brand-gradient',
      '--orb-fill-off',
      '--orb-shadow-off',
      '--hero-stage-off',
      '--radius-dock',
      '--bg-glow',
      '--soft-card',
      '--soft-blur',
      '--bad-soft',
      '--bad-ink',
    ]) {
      for (const [label, css] of allViewSheets) {
        expect(css, `${label} ${token}`).not.toContain(token)
      }
    }

    // Contrast, focus, reduced-motion, and layout invariants.
    expect(baseCss).toMatch(/\.toggle\.on \.toggle-knob\s*\{[^}]*background:\s*var\(--on-accent\)/)
    expect(baseCss).toContain('@keyframes reduced-pulse')
    expect(proxiesProfilesCss).not.toMatch(/\.profile:focus\s*\{/)
    expect(proxiesProfilesCss).toContain('.profile:focus-visible')
    expect(toolsCss).not.toMatch(/\.conn-list \.conn\s*\{[^}]*(?<!min-)height:\s*92px/)
    // Home card order comes from the template; wide windows span the dashboard row over groups + info.
    expect(homeCss.replace(/@container main[^{]*\{(?:[^{}]|\{[^{}]*\})*\}/g, '')).not.toMatch(/display:\s*contents/)
    expect(homeCss).not.toMatch(/(^|[;{\s])order:/m)
    expect(homeCss).toMatch(/grid-template-areas:\s*'connect connect'\s*'groups info'/)
  })

  it('keeps unified translucent glass secondary text AA-readable and feeds palette gradients to appearance previews', () => {
    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')
    const palettesCss = readFileSync(resolve(process.cwd(), 'src/styles/palettes.css'), 'utf8')
    const light = extractBlockTokens(tokensCss, ':root')
    const dark = extractBlockTokens(tokensCss, ":root[data-theme='dark']")
    const darkMedia = extractBlockTokens(tokensCss, ":root:not([data-theme='light'])")
    expect(darkMedia['--text-3']).toBe(dark['--text-3'])
    // Crisp porcelain light & obsidian dark neutral ladders + subtle top ambient accent glow.
    expect(light['--surface-2']).toBe('#f4f5f8')
    expect(light['--sunken']).toBe('#e9ebf0')
    expect(dark['--surface-2']).toBe('#22252d')
    expect(dark['--sunken']).toBe('#2b2f39')
    for (const [label, block] of [
      ['light', light],
      ['dark', dark],
      ['dark(media)', darkMedia],
    ] as const) {
      expect(block['--ambient-canvas'], `${label} --ambient-canvas radial glow`).toContain('radial-gradient(')
      expect(block['--ambient-canvas'], `${label} --ambient-canvas uses var(--accent)`).toContain('var(--accent)')
    }

    // Worst-case composited ambient canvas & frosted card colors (light and dark).
    for (const bg of ['#ffffff', '#edf3fa', '#eceef8']) {
      expect(contrastRatio(light['--text-3']!, bg), `light text-3 on ${bg}`).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(light['--text-2']!, bg), `light text-2 on ${bg}`).toBeGreaterThanOrEqual(7)
    }
    // Light & dark semantic status pills and tinted icon pills stay AA-readable over composited soft fills on --surface and --bg.
    const compositeRgba = (rgba: string, bgHex: string) => {
      const match = rgba.match(/rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9.]+)\s*\)/i)
      expect(match, `valid rgba ${rgba}`).not.toBeNull()
      const fg = [Number(match![1]), Number(match![2]), Number(match![3])]
      const alpha = Number(match![4])
      const bg = bgHex.slice(1).match(/.{2}/g)!.map((p) => parseInt(p, 16))
      return `#${[0, 1, 2].map((i) => Math.round(fg[i]! * alpha + bg[i]! * (1 - alpha)).toString(16).padStart(2, '0')).join('')}`
    }
    const semanticPairs = [
      ['--good-ink', '--good-soft'],
      ['--fair-ink', '--fair-soft'],
      ['--poor-ink', '--poor-soft'],
      ['--tint-violet-ink', '--tint-violet'],
      ['--tint-amber-ink', '--tint-amber'],
      ['--tint-cyan-ink', '--tint-cyan'],
      ['--tint-blue-ink', '--tint-blue'],
      ['--tint-pink-ink', '--tint-pink'],
    ] as const
    for (const [modeLabel, toneTokens] of [
      ['light', light],
      ['dark', dark],
    ] as const) {
      for (const [inkKey, softKey] of semanticPairs) {
        for (const baseHex of [toneTokens['--surface']!, toneTokens['--bg']!]) {
          const surface = compositeRgba(toneTokens[softKey]!, baseHex)
          expect(
            contrastRatio(toneTokens[inkKey]!, surface),
            `${modeLabel} ${inkKey} on ${softKey} over ${baseHex}`,
          ).toBeGreaterThanOrEqual(4.5)
        }
      }
    }

    // All 6 palettes' --accent-ink meets WCAG AA on composited --accent-soft and directly over --surface/--bg in light & dark.
    for (const id of PALETTES) {
      const lightPalette = id === 'sapphire' ? light : { ...light, ...extractBlockTokens(palettesCss, `:root[data-palette='${id}']`) }
      const darkPalette =
        id === 'sapphire' ? dark : { ...dark, ...extractBlockTokens(palettesCss, `:root[data-theme='dark'][data-palette='${id}']`) }
      for (const [modeLabel, toneTokens] of [
        ['light', lightPalette],
        ['dark', darkPalette],
      ] as const) {
        for (const baseHex of [toneTokens['--surface']!, toneTokens['--bg']!]) {
          const softSurface = compositeRgba(toneTokens['--accent-soft']!, baseHex)
          expect(
            contrastRatio(toneTokens['--accent-ink']!, softSurface),
            `${id}.${modeLabel} --accent-ink on --accent-soft over ${baseHex}`,
          ).toBeGreaterThanOrEqual(4.5)
          expect(
            contrastRatio(toneTokens['--accent-ink']!, baseHex),
            `${id}.${modeLabel} --accent-ink on ${baseHex}`,
          ).toBeGreaterThanOrEqual(4.5)
        }
      }
    }

    for (const bg of ['#161b24', '#1e2430', '#202738']) {
      expect(contrastRatio(dark['--text-3']!, bg), `dark text-3 on ${bg}`).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(dark['--text-2']!, bg), `dark text-2 on ${bg}`).toBeGreaterThanOrEqual(7)
    }

    // System dark (@media prefers-color-scheme: dark) and explicit dark ([data-theme='dark']) stay in exact token parity.
    expect(darkMedia, 'tokens.css root dark media vs explicit').toEqual(dark)
    for (const platform of UI_PLATFORMS) {
      expect(
        extractBlockTokens(tokensCss, `:root:not([data-theme='light'])[data-platform='${platform}']`),
        `tokens.css ${platform} dark media vs explicit`,
      ).toEqual(extractBlockTokens(tokensCss, `:root[data-theme='dark'][data-platform='${platform}']`))
    }
    for (const id of ['teal', 'indigo', 'terracotta', 'berry', 'graphite'] as const) {
      expect(
        extractBlockTokens(palettesCss, `:root:not([data-theme='light'])[data-palette='${id}']`),
        `palettes.css ${id} dark media vs explicit`,
      ).toEqual(extractBlockTokens(palettesCss, `:root[data-theme='dark'][data-palette='${id}']`))
    }

    // The appearance preview feeds each palette's light/dark gradient & brand stops to unified desktop + mobile previews.
    const appearancePane = readFileSync(resolve(process.cwd(), 'src/views/settings/AppearancePane.vue'), 'utf8')
    const settingsCss = readFileSync(resolve(process.cwd(), 'src/styles/views/settings.css'), 'utf8')
    for (const binding of [
      "'--pv-grad-a': item.grad[0]",
      "'--pv-grad-b': item.grad[1]",
      "'--pv-dark-grad-a': item.darkGrad[0]",
      "'--pv-dark-grad-b': item.darkGrad[1]",
      "'--pv-brand-a': item.brandTile[0]",
      "'--pv-brand-c': item.brandTile[2]",
      "'--pv-dark-brand-a': item.darkBrandTile[0]",
      "'--pv-dark-brand-c': item.darkBrandTile[2]",
    ]) {
      expect(appearancePane, binding).toContain(binding)
    }
    expect(palettesCss).toContain('var(--pv-grad-a)')
    expect(palettesCss).toContain('var(--pv-grad-b)')
    expect(palettesCss).toContain('var(--pv-dark-grad-a)')
    expect(palettesCss).toContain('var(--pv-dark-grad-b)')
    expect(settingsCss).toContain('var(--pv-brand-a')
    expect(settingsCss).toContain('var(--pv-dark-brand-a')
  })

  it('generates distinct theme-aware SVG favicon data URLs matching each palette brandTile stops', () => {
    for (const mode of ['light', 'dark'] as const) {
      const dark = mode === 'dark'
      const seen = new Set<string>()
      for (const id of PALETTES) {
        const uri = paletteFaviconDataUrl(id, dark)
        expect(uri, `${id}.${mode} prefix`).toMatch(/^data:image\/svg\+xml,/)
        const decoded = decodeURIComponent(uri.slice('data:image/svg+xml,'.length))
        expect(decoded).toContain('viewBox="0 0 64 64"')
        expect(decoded).toContain('rx="14"')
        expect(decoded).toContain('fill="#FFFFFF"')
        for (const stop of PALETTE_META[id][mode].brandTile) {
          expect(decoded.toLowerCase(), `${id}.${mode} stop ${stop}`).toContain(stop.toLowerCase())
        }
        seen.add(uri)
      }
      expect(seen.size, `${mode} distinct favicons across 6 palettes`).toBe(PALETTES.length)
    }
    // Light and dark favicons differ for the same palette; unknown falls back to sapphire.
    expect(paletteFaviconDataUrl('sapphire', false)).not.toBe(paletteFaviconDataUrl('sapphire', true))
    expect(paletteFaviconDataUrl('unknown', false)).toBe(paletteFaviconDataUrl('sapphire', false))
  })

  it('defines synchronized per-OS native surfaces in tokens.css and abolishes --hero-glow washes', () => {
    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')

    // Wispy ambient glows are abolished across base light/dark blocks.
    for (const selector of [':root', ":root:not([data-theme='light'])", ":root[data-theme='dark']"]) {
      const tokens = extractBlockTokens(tokensCss, selector)
      expect(tokens['--hero-glow'], `${selector} --hero-glow`).toBe('none')
      expect(tokens['--hero-wash'], `${selector} --hero-wash`).toBe('none')
    }

    // Platform surface helper resolves exact OS light/dark backgrounds and falls back safely.
    expect(getPlatformSurfaceBg('ios', false)).toBe('#f2f2f7')
    expect(getPlatformSurfaceBg('ios', true)).toBe('#000000')
    expect(getPlatformSurfaceBg('android', false)).toBe('#f2f2f7')
    expect(getPlatformSurfaceBg('android', true)).toBe('#000000')
    expect(getPlatformSurfaceBg('macos', false)).toBe('#f8f9fb')
    expect(getPlatformSurfaceBg('macos', true)).toBe('#0d0e12')
    expect(getPlatformSurfaceBg('windows', false)).toBe('#f8f9fb')
    expect(getPlatformSurfaceBg('windows', true)).toBe('#0d0e12')
    expect(getPlatformSurfaceBg('linux', false)).toBe('#f8f9fb')
    expect(getPlatformSurfaceBg('linux', true)).toBe('#0d0e12')
    expect(getPlatformSurfaceBg('unknown', false)).toBe(NEUTRAL_LIGHT.bg)
    expect(getPlatformSurfaceBg(null, true)).toBe(NEUTRAL_DARK.bg)

    // Every platform's light & dark blocks in tokens.css match PLATFORM_SURFACES and satisfy contrast/luminance rules.
    for (const platform of UI_PLATFORMS) {
      const meta = PLATFORM_SURFACES[platform]
      const lightTokens = extractBlockTokens(tokensCss, `:root[data-platform='${platform}']`)
      const darkMediaTokens = extractBlockTokens(tokensCss, `:root:not([data-theme='light'])[data-platform='${platform}']`)
      const darkExplicitTokens = extractBlockTokens(tokensCss, `:root[data-theme='dark'][data-platform='${platform}']`)

      for (const [label, tokens, expected] of [
        [`${platform}.light`, lightTokens, meta.light],
        [`${platform}.dark(media)`, darkMediaTokens, meta.dark],
        [`${platform}.dark(explicit)`, darkExplicitTokens, meta.dark],
      ] as const) {
        expect(tokens['--bg'], `${label} --bg`).toBe(expected.bg)
        expect(tokens['--chrome'], `${label} --chrome`).toBe(expected.chrome)
        expect(tokens['--surface'], `${label} --surface`).toBe(expected.surface)
        expect(tokens['--text'], `${label} --text`).toBe(expected.text)
        expect(contrastRatio(expected.text, expected.bg), `${label} text/bg`).toBeGreaterThanOrEqual(10.0)
        expect(contrastRatio(expected.text, expected.surface), `${label} text/surface`).toBeGreaterThanOrEqual(10.0)
        const text3 = tokens['--text-3']!
        expect(text3, `${label} --text-3`).toMatch(HEX_COLOR)
        expect(contrastRatio(text3, expected.bg), `${label} text-3/bg`).toBeGreaterThanOrEqual(4.5)
        expect(contrastRatio(text3, expected.surface), `${label} text-3/surface`).toBeGreaterThanOrEqual(4.5)
        expect(contrastRatio(text3, tokens['--surface-2']!), `${label} text-3/surface-2`).toBeGreaterThanOrEqual(4.5)
      }

      // Light luminance hierarchy: chrome < bg < surface
      expect(relativeLuminance(meta.light.chrome), `${platform}.light chrome < bg`).toBeLessThan(relativeLuminance(meta.light.bg))
      expect(relativeLuminance(meta.light.bg), `${platform}.light bg < surface`).toBeLessThan(relativeLuminance(meta.light.surface))
      // Dark luminance hierarchy: bg <= chrome < surface
      expect(relativeLuminance(meta.dark.bg), `${platform}.dark bg <= chrome`).toBeLessThanOrEqual(relativeLuminance(meta.dark.chrome))
      expect(relativeLuminance(meta.dark.chrome), `${platform}.dark chrome < surface`).toBeLessThan(relativeLuminance(meta.dark.surface))
    }
  })

  it('keeps Rust palette_tile_stops in src-tauri/src/lib.rs strictly synchronized with PALETTE_META brandTile stops', () => {
    const rustSource = readFileSync(resolve(process.cwd(), 'src-tauri/src/lib.rs'), 'utf8')
    const fnMatch = rustSource.match(/fn palette_tile_stops\([^)]*\)[^{]*\{([\s\S]*?)\n\}/)
    expect(fnMatch, 'palette_tile_stops function in src-tauri/src/lib.rs').toBeTruthy()
    const body = fnMatch![1]!

    const hexToRgbTuple = (hex: string) => {
      const [r, g, b] = hex
        .slice(1)
        .match(/.{2}/g)!
        .map((pair) => parseInt(pair, 16))
      return `[${r}.0, ${g}.0, ${b}.0]`
    }

    for (const id of PALETTES) {
      const rustKey = id === 'sapphire' ? '_' : `"${id}"`
      for (const dark of [false, true]) {
        const stops = PALETTE_META[id][dark ? 'dark' : 'light'].brandTile
        const expectedArray = `[${stops.map(hexToRgbTuple).join(', ')}]`
        const expectedArm = `(${rustKey}, ${dark}) => ${expectedArray},`
        expect(body, `${id}.${dark ? 'dark' : 'light'} Rust tile stops`).toContain(expectedArm)
      }
    }
  })
})
