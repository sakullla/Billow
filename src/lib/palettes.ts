import { PALETTES, normalizePalette, type PalettePreference } from './types'

export interface PaletteToneMeta {
  /** Page canvas background (`--bg`), also used for `<meta name="theme-color">`. */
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
}

export interface PaletteMeta {
  id: PalettePreference
  /** Simplified Chinese display name passed through `tr()` in the UI. */
  name: string
  light: PaletteToneMeta
  dark: PaletteToneMeta
}

/**
 * Neutral system surfaces shared by every palette. Values mirror `--bg`,
 * `--chrome`, `--surface` and `--text` in `src/styles/tokens.css` (the single
 * token source); palettes only change the accent. Chromatic accents are
 * desaturated ~10% (HSL) from the original palette for a calmer, system-native
 * tint; graphite stays neutral.
 */
export const NEUTRAL_LIGHT = {
  bg: '#f2f2f7',
  chrome: '#e8e8ed',
  surface: '#ffffff',
  text: '#111114',
} as const

export const NEUTRAL_DARK = {
  bg: '#000000',
  chrome: '#161618',
  surface: '#1c1c1e',
  text: '#f5f5f7',
} as const

/**
 * Single source of truth for all 6 Billow palettes across light and dark modes.
 * Accent values mirror `--accent` / `--on-accent` in `src/styles/tokens.css`
 * (teal, the default) and `src/styles/palettes.css` (the alternates).
 */
export const PALETTE_META: Record<PalettePreference, PaletteMeta> = {
  teal: {
    id: 'teal',
    name: '碧潮',
    light: { ...NEUTRAL_LIGHT, accent: '#24756f', onAccent: '#ffffff' },
    dark: { ...NEUTRAL_DARK, accent: '#54aea5', onAccent: '#0c2220' },
  },
  sapphire: {
    id: 'sapphire',
    name: '晴空蓝',
    light: { ...NEUTRAL_LIGHT, accent: '#3564c0', onAccent: '#ffffff' },
    dark: { ...NEUTRAL_DARK, accent: '#739cda', onAccent: '#0d1a2e' },
  },
  indigo: {
    id: 'indigo',
    name: '星夜靛',
    light: { ...NEUTRAL_LIGHT, accent: '#575cb3', onAccent: '#ffffff' },
    dark: { ...NEUTRAL_DARK, accent: '#9096d2', onAccent: '#13152b' },
  },
  terracotta: {
    id: 'terracotta',
    name: '暖砂陶',
    light: { ...NEUTRAL_LIGHT, accent: '#a2593a', onAccent: '#ffffff' },
    dark: { ...NEUTRAL_DARK, accent: '#cf8e6f', onAccent: '#24130b' },
  },
  berry: {
    id: 'berry',
    name: '绯莓',
    light: { ...NEUTRAL_LIGHT, accent: '#9e4065', onAccent: '#ffffff' },
    dark: { ...NEUTRAL_DARK, accent: '#cd86a2', onAccent: '#260f19' },
  },
  graphite: {
    id: 'graphite',
    name: '墨韵',
    light: { ...NEUTRAL_LIGHT, accent: '#2f3137', onAccent: '#ffffff' },
    dark: { ...NEUTRAL_DARK, accent: '#c8cbd2', onAccent: '#141518' },
  },
}

export const PALETTE_LIST: readonly PaletteMeta[] = PALETTES.map((id) => PALETTE_META[id])

export function getPaletteMeta(palette: unknown): PaletteMeta {
  return PALETTE_META[normalizePalette(palette)]
}
