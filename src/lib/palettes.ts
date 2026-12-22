import { PALETTES, normalizePalette, type PalettePreference } from './types'
import { normalizePlatform, type UiPlatform } from './ui/platform'

export interface PaletteToneMeta {
  /** Page canvas background (`--bg`), fallback for `<meta name="theme-color">`. */
  bg: string
  /** Outer shell / sidebar frame (`--chrome`). */
  chrome: string
  /** Primary card surface (`--surface`). */
  surface: string
  /** Primary brand accent (`--accent`). */
  accent: string
  /** Foreground text/icon color rendered on top of `--accent` (`--on-accent`). */
  onAccent: string
  /** Primary ink color (`--text`). */
  text: string
  /** 145-degree linear-gradient `[top, mid, bottom]` hex stops mirroring `--brand-tile`. */
  brandTile: readonly [string, string, string]
  /**
   * Unified flagship gradient pair `[--grad-a, --grad-b]` driving the subtle
   * ambient canvas wash, primary button sheen, active dock pill, and appearance
   * palette previews across desktop and mobile.
   */
  grad: readonly [string, string]
}

export interface PaletteMeta {
  id: PalettePreference
  /** Simplified Chinese display name passed through `tr()` in the UI. */
  name: string
  light: PaletteToneMeta
  dark: PaletteToneMeta
}

export interface PlatformSurfaceTone {
  bg: string
  chrome: string
  surface: string
  text: string
}

/**
 * Unified modern flagship neutral surfaces shared across desktop and mobile.
 * Values mirror `--bg`, `--chrome`, `--surface` and `--text` in
 * `src/styles/tokens.css` (the sole token source); palettes only change accent
 * and ambient gradient hues.
 */
export const NEUTRAL_LIGHT = {
  bg: '#f8f9fb',
  chrome: '#eef0f4',
  surface: '#ffffff',
  text: '#14171f',
} as const

export const NEUTRAL_DARK = {
  bg: '#0d0e12',
  chrome: '#131519',
  surface: '#1a1c22',
  text: '#f0f1f4',
} as const

/**
 * Per-OS surface tones mirroring `:root[data-platform='...']` in
 * `src/styles/tokens.css`. Consumed by `App.vue` to keep `<meta name="theme-color">`
 * and native system bars (`syncSystemBars`) seamlessly matched to each OS while
 * all 5 platforms share the unified modern flagship visual language.
 */
export const PLATFORM_SURFACES: Record<UiPlatform, { light: PlatformSurfaceTone; dark: PlatformSurfaceTone }> = {
  ios: {
    light: { ...NEUTRAL_LIGHT, bg: '#f2f2f7', chrome: '#e9eaf0' },
    dark: { ...NEUTRAL_DARK, bg: '#000000' },
  },
  macos: {
    light: { ...NEUTRAL_LIGHT },
    dark: { ...NEUTRAL_DARK },
  },
  android: {
    light: { ...NEUTRAL_LIGHT, bg: '#f2f2f7', chrome: '#e9eaf0' },
    dark: { ...NEUTRAL_DARK, bg: '#000000' },
  },
  windows: {
    light: { ...NEUTRAL_LIGHT },
    dark: { ...NEUTRAL_DARK },
  },
  linux: {
    light: { ...NEUTRAL_LIGHT },
    dark: { ...NEUTRAL_DARK },
  },
}

/**
 * Resolve the platform-native page canvas background color (`--bg`) for
 * `<meta name="theme-color">` and native OS status/navigation bar sync.
 */
export function getPlatformSurfaceBg(platform: unknown, dark: boolean): string {
  const normalized = normalizePlatform(platform)
  if (normalized) {
    const entry = PLATFORM_SURFACES[normalized]
    return dark ? entry.dark.bg : entry.light.bg
  }
  return dark ? NEUTRAL_DARK.bg : NEUTRAL_LIGHT.bg
}

/**
 * Single source of truth for all 6 Billow palettes across light and dark modes.
 * High-clarity WCAG-compliant accents, 3-stop `brandTile` gradients and the
 * mobile `grad` pair mirror
 * `src/styles/tokens.css` (sapphire, default), `src/styles/palettes.css` (alternates),
 * and `src-tauri/src/lib.rs` `palette_tile_stops()`.
 */
export const PALETTE_META: Record<PalettePreference, PaletteMeta> = {
  sapphire: {
    id: 'sapphire',
    name: '晴空蓝',
    light: { ...NEUTRAL_LIGHT, accent: '#2563eb', onAccent: '#ffffff', brandTile: ['#3b82f6', '#2563eb', '#1d4ed8'], grad: ['#3b82f6', '#2563eb'] },
    dark: { ...NEUTRAL_DARK, accent: '#60a5fa', onAccent: '#061830', brandTile: ['#60a5fa', '#3b82f6', '#1d4ed8'], grad: ['#60a5fa', '#3b82f6'] },
  },
  teal: {
    id: 'teal',
    name: '碧潮',
    light: { ...NEUTRAL_LIGHT, accent: '#0f766e', onAccent: '#ffffff', brandTile: ['#14b8a6', '#0f766e', '#115e59'], grad: ['#14b8a6', '#0f766e'] },
    dark: { ...NEUTRAL_DARK, accent: '#2dd4bf', onAccent: '#042420', brandTile: ['#5eead4', '#14b8a6', '#0f766e'], grad: ['#2dd4bf', '#06b6d4'] },
  },
  indigo: {
    id: 'indigo',
    name: '星夜靛',
    light: { ...NEUTRAL_LIGHT, accent: '#4f46e5', onAccent: '#ffffff', brandTile: ['#6366f1', '#4f46e5', '#3730a3'], grad: ['#6366f1', '#4f46e5'] },
    dark: { ...NEUTRAL_DARK, accent: '#818cf8', onAccent: '#11133c', brandTile: ['#818cf8', '#6366f1', '#4338ca'], grad: ['#818cf8', '#6366f1'] },
  },
  terracotta: {
    id: 'terracotta',
    name: '暖砂陶',
    light: { ...NEUTRAL_LIGHT, accent: '#c2410c', onAccent: '#ffffff', brandTile: ['#ea580c', '#c2410c', '#9a3412'], grad: ['#ea580c', '#c2410c'] },
    dark: { ...NEUTRAL_DARK, accent: '#fb923c', onAccent: '#2b1002', brandTile: ['#fb923c', '#ea580c', '#9a3412'], grad: ['#fb923c', '#ea580c'] },
  },
  berry: {
    id: 'berry',
    name: '绯莓',
    light: { ...NEUTRAL_LIGHT, accent: '#be123c', onAccent: '#ffffff', brandTile: ['#e11d48', '#be123c', '#881337'], grad: ['#e11d48', '#be123c'] },
    dark: { ...NEUTRAL_DARK, accent: '#fb7185', onAccent: '#310613', brandTile: ['#fb7185', '#e11d48', '#9f1239'], grad: ['#fb7185', '#e11d48'] },
  },
  graphite: {
    id: 'graphite',
    name: '墨韵',
    light: { ...NEUTRAL_LIGHT, accent: '#1e293b', onAccent: '#ffffff', brandTile: ['#475569', '#1e293b', '#0f172a'], grad: ['#475569', '#1e293b'] },
    dark: { ...NEUTRAL_DARK, accent: '#e2e8f0', onAccent: '#0f172a', brandTile: ['#64748b', '#334155', '#1e293b'], grad: ['#94a3b8', '#64748b'] },
  },
}

export const PALETTE_LIST: readonly PaletteMeta[] = PALETTES.map((id) => PALETTE_META[id])

export function getPaletteMeta(palette: unknown): PaletteMeta {
  return PALETTE_META[normalizePalette(palette)]
}

/** Exact Billow wave mark paths from `public/brand-mark.svg` (64x64 viewBox). */
const BRAND_WAVE_PRIMARY =
  'M32.17,5.50 L29.17,5.80 L25.67,6.60 L22.00,7.97 L18.00,10.08 L14.33,12.62 L11.07,15.50 L8.15,18.67 L5.78,21.83 L3.94,24.83 L2.97,26.67 L1.81,29.33 L0.78,32.50 L0.11,36.17 L-0.06,39.33 L-0.00,40.83 L0.29,42.83 L0.80,44.83 L1.28,46.17 L2.77,49.00 L4.00,50.76 L5.83,52.90 L7.67,54.56 L9.67,55.90 L11.67,56.90 L14.17,57.70 L15.83,58.05 L19.00,58.31 L26.50,58.30 L35.33,58.07 L39.50,57.75 L42.67,57.38 L45.83,56.87 L50.67,55.72 L53.17,54.86 L54.67,54.20 L56.17,53.39 L57.83,52.21 L59.83,50.16 L61.19,48.33 L62.55,45.83 L63.19,44.33 L63.72,42.67 L63.86,41.67 L63.67,41.46 L60.00,43.91 L57.50,45.38 L53.83,47.03 L50.83,47.85 L49.50,48.04 L47.50,48.16 L45.00,48.06 L42.17,47.54 L40.00,46.88 L37.50,45.74 L36.00,44.88 L33.50,43.02 L32.24,41.83 L30.93,40.33 L29.79,38.67 L28.63,36.17 L28.12,34.17 L27.96,32.00 L28.26,29.50 L28.92,27.50 L29.96,25.50 L30.76,24.33 L32.00,22.91 L33.50,21.62 L35.50,20.45 L37.17,19.80 L39.50,19.28 L41.33,19.14 L43.33,19.27 L44.50,19.49 L45.67,19.79 L47.67,20.61 L49.64,22.00 L51.50,24.06 L51.95,24.00 L52.39,23.50 L52.73,22.50 L52.81,21.67 L52.72,20.00 L52.36,18.33 L51.89,17.00 L51.02,15.17 L49.73,13.17 L49.05,12.33 L47.80,11.00 L46.28,9.67 L44.50,8.43 L43.33,7.77 L40.00,6.44 L36.17,5.63 L34.50,5.50 Z'
const BRAND_WAVE_CREST =
  'M37.50,16.99 L35.50,17.33 L32.67,18.30 L30.50,19.45 L28.23,21.17 L26.15,23.33 L25.28,24.50 L24.32,26.17 L23.79,27.33 L23.13,29.33 L22.77,31.50 L22.83,32.12 L23.27,30.83 L23.99,29.33 L25.45,27.17 L27.67,24.96 L29.50,23.65 L30.83,22.88 L33.33,21.73 L35.50,20.44 L37.17,19.80 L39.33,19.30 L41.33,19.14 L44.17,19.41 L45.67,19.78 L47.00,20.30 L48.00,20.80 L49.17,21.61 L50.67,23.08 L50.76,23.00 L49.89,21.50 L48.83,20.33 L47.50,19.26 L45.83,18.31 L43.50,17.43 L42.17,17.12 L39.83,16.89 Z'

/**
 * Generates an SVG data URL matching `BrandMark.vue` (145° `--brand-tile` gradient
 * rounded tile + 68% centered Billow wave mark) so the browser/WebView favicon
 * tracks the active palette and light/dark theme dynamically.
 */
export function paletteFaviconDataUrl(palette: unknown, dark: boolean): string {
  const [top, mid, bottom] = (dark ? getPaletteMeta(palette).dark : getPaletteMeta(palette).light).brandTile
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">` +
    `<defs><linearGradient id="g" x1="21%" y1="9%" x2="79%" y2="91%">` +
    `<stop offset="0%" stop-color="${top}"/>` +
    `<stop offset="54%" stop-color="${mid}"/>` +
    `<stop offset="100%" stop-color="${bottom}"/>` +
    `</linearGradient></defs>` +
    `<rect width="64" height="64" rx="14" fill="url(#g)"/>` +
    `<g transform="translate(10.24 10.24) scale(0.68)">` +
    `<path fill="#FFFFFF" fill-rule="evenodd" d="${BRAND_WAVE_PRIMARY}"/>` +
    `<path fill="#FFFFFF" fill-opacity="0.72" fill-rule="evenodd" d="${BRAND_WAVE_CREST}"/>` +
    `</g></svg>`
  return `data:image/svg+xml,${encodeURIComponent(svg)}`
}
