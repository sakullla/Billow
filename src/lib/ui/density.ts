import { computed, readonly, ref } from 'vue'
import { detectPlatform } from './platform'

/**
 * Desktop UI density. `<html data-density>` selects the size tier in tokens.css;
 * `data-low-dpi` additionally rounds type to whole pixels with a 12px minimum.
 * Phone and touch layouts carry neither attribute and keep their touch sizes.
 * The preference depends on the local screen, so it stays in localStorage and
 * never travels with backups.
 */
export const DENSITIES = ['compact', 'standard', 'comfortable'] as const
export type Density = (typeof DENSITIES)[number]
export const DENSITY_PREFERENCES = ['auto', ...DENSITIES] as const
export type DensityPreference = (typeof DENSITY_PREFERENCES)[number]

export const DENSITY_STORAGE_KEY = 'billow.density'

/** Pixel row heights for virtual lists; mirrors --rule-row-h, --conn-row-h and --row-min-h in tokens.css. */
export const DENSITY_ROWS: Readonly<Record<Density, { rule: number; connection: number; setting: number }>> = {
  compact: { rule: 40, connection: 36, setting: 42 },
  standard: { rule: 45, connection: 38, setting: 45 },
  comfortable: { rule: 50, connection: 40, setting: 48 },
}

/** Extra room a growing window needs beyond a threshold before the tier loosens. */
export const DENSITY_HYSTERESIS = 40
const LOW_DPI_SCALE = 1.25
/** Same breakpoint as the phone shell in App.vue. */
const PHONE_WIDTH = 760

export interface DensityEnv {
  /** Logical (CSS pixel) screen size, i.e. physical resolution divided by the scale factor. */
  screenWidth: number
  screenHeight: number
  windowWidth: number
  windowHeight: number
}

function tighter(a: Density, b: Density): Density {
  return DENSITIES.indexOf(a) <= DENSITIES.indexOf(b) ? a : b
}

function screenDensity(width: number, height: number): Density {
  const short = Math.min(width, height)
  // An unreported screen leaves the decision to the window size.
  if (!(short > 0)) return 'comfortable'
  if (short <= 1080) return 'compact'
  return short < 1440 ? 'standard' : 'comfortable'
}

/** Loosest tier the window size allows. `previous` is the last result, for hysteresis. */
export function windowDensity(width: number, height: number, previous: Density | null = null): Density {
  const at = (margin: number): Density => {
    if (width < 1200 + margin || height < 760 + margin) return 'compact'
    return width < 1600 + margin || height < 960 + margin ? 'standard' : 'comfortable'
  }
  const next = at(0)
  if (!previous || tighter(next, previous) === next) return next
  // Growing: loosen only as far as the padded thresholds allow, never below the current tier.
  const padded = at(DENSITY_HYSTERESIS)
  return tighter(padded, previous) === padded ? previous : padded
}

/** Automatic tier: the tighter of what the screen and the window suggest. */
export function resolveAutoDensity(env: DensityEnv, previousWindow: Density | null = null): Density {
  return tighter(
    screenDensity(env.screenWidth, env.screenHeight),
    windowDensity(env.windowWidth, env.windowHeight, previousWindow),
  )
}

export function normalizeDensityPreference(value: unknown): DensityPreference {
  return DENSITY_PREFERENCES.find((item) => item === value) ?? 'auto'
}

export function readDensityPreference(): DensityPreference {
  try {
    return normalizeDensityPreference(localStorage.getItem(DENSITY_STORAGE_KEY))
  } catch {
    return 'auto'
  }
}

const preferenceRef = ref<DensityPreference>(readDensityPreference())
const densityRef = ref<Density>('comfortable')

export const densityPreference = readonly(preferenceRef)
/** Tier in effect; `comfortable` on touch layouts, which have no data-density. */
export const density = readonly(densityRef)
export const densityRows = computed(() => DENSITY_ROWS[densityRef.value])

let windowTier: Density | null = null
let screenKey = ''

/** Re-evaluate the environment and sync `<html>`. */
export function refreshDensity() {
  if (typeof window === 'undefined') return
  const root = document.documentElement
  const platform = detectPlatform()
  if (window.innerWidth < PHONE_WIDTH || platform === 'ios' || platform === 'android') {
    windowTier = null
    densityRef.value = 'comfortable'
    root.removeAttribute('data-density')
    root.removeAttribute('data-low-dpi')
    return
  }

  const scale = window.devicePixelRatio || 1
  const env: DensityEnv = {
    screenWidth: window.screen?.width ?? 0,
    screenHeight: window.screen?.height ?? 0,
    windowWidth: window.innerWidth,
    windowHeight: window.innerHeight,
  }
  // Another screen or scale is a fresh decision, not a resize near a threshold.
  const nextScreenKey = `${env.screenWidth}x${env.screenHeight}@${scale}`
  if (nextScreenKey !== screenKey) windowTier = null
  screenKey = nextScreenKey
  const auto = resolveAutoDensity(env, windowTier)
  windowTier = windowDensity(env.windowWidth, env.windowHeight, windowTier)

  const next = preferenceRef.value === 'auto' ? auto : preferenceRef.value
  densityRef.value = next
  if (root.getAttribute('data-density') !== next) root.setAttribute('data-density', next)
  root.toggleAttribute('data-low-dpi', scale < LOW_DPI_SCALE)
}

/** Apply immediately and remember on this device. */
export function setDensityPreference(value: DensityPreference) {
  preferenceRef.value = normalizeDensityPreference(value)
  try {
    localStorage.setItem(DENSITY_STORAGE_KEY, preferenceRef.value)
  } catch {
    /* the choice still applies until restart */
  }
  refreshDensity()
}

/** Apply the density before mount and follow window, screen and scale changes. Returns a cleanup. */
export function installDensity(): () => void {
  let disarm = () => {}

  // Media queries pinned to the current values fire once when the scale or screen changes.
  function arm() {
    disarm()
    const scale = window.devicePixelRatio || 1
    const lists = [
      `(resolution: ${scale}dppx)`,
      `(-webkit-device-pixel-ratio: ${scale})`,
      `(device-width: ${window.screen?.width ?? 0}px) and (device-height: ${window.screen?.height ?? 0}px)`,
    ].flatMap((query) => window.matchMedia?.(query) ?? [])
    for (const list of lists) list.addEventListener?.('change', update)
    disarm = () => {
      for (const list of lists) list.removeEventListener?.('change', update)
    }
  }

  function update() {
    const before = screenKey
    refreshDensity()
    if (screenKey !== before) arm()
  }

  preferenceRef.value = readDensityPreference()
  refreshDensity()
  arm()
  window.addEventListener('resize', update)
  // Some webviews report no event when a window moves to a same-scale screen.
  window.addEventListener('focus', update)
  document.documentElement.addEventListener('pointerenter', update)
  return () => {
    disarm()
    window.removeEventListener('resize', update)
    window.removeEventListener('focus', update)
    document.documentElement.removeEventListener('pointerenter', update)
  }
}
