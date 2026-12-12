/**
 * Runtime UI platform detection (`macos | ios | android | windows | linux`).
 *
 * Resolves synchronously on frame 1 from URL override (`?platform=...` /
 * `?demo=ios|android`), native WebView bridge markers, and `navigator.userAgent`
 * before `store.start()` finishes `appInfo()`, then reacts to authoritative
 * backend store flags once loaded.
 */
export const UI_PLATFORMS = ['macos', 'ios', 'android', 'windows', 'linux'] as const
export type UiPlatform = (typeof UI_PLATFORMS)[number]

export interface PlatformStoreFlags {
  isIos?: boolean
  isAndroid?: boolean
  isMac?: boolean
  isWindows?: boolean
  isLinux?: boolean
}

export interface PlatformEnv {
  location?: { search?: string }
  navigator?: { userAgent?: string; platform?: string; maxTouchPoints?: number }
  BillowInsets?: unknown
  webkit?: { messageHandlers?: { billowNative?: unknown } }
}

export function normalizePlatform(value: unknown): UiPlatform | null {
  if (typeof value !== 'string') return null
  const normalized = value.trim().toLowerCase()
  switch (normalized) {
    case 'macos':
    case 'mac':
    case 'darwin':
      return 'macos'
    case 'ios':
    case 'ipados':
      return 'ios'
    case 'android':
      return 'android'
    case 'windows':
    case 'win':
    case 'win32':
      return 'windows'
    case 'linux':
      return 'linux'
    default:
      return null
  }
}

/** Explicit `?platform=macos|ios|android|windows|linux` preview override. */
export function platformFromUrl(search?: string): UiPlatform | null {
  const raw = search ?? (typeof window !== 'undefined' ? window.location?.search ?? '' : '')
  if (!raw) return null
  const params = new URLSearchParams(raw)
  return normalizePlatform(params.get('platform'))
}

/** Legacy `?demo=ios|android` flag resolution for browser previews. */
export function demoPlatformFromUrl(search?: string): UiPlatform | null {
  const raw = search ?? (typeof window !== 'undefined' ? window.location?.search ?? '' : '')
  if (!raw) return null
  const flags = new URLSearchParams(raw)
    .getAll('demo')
    .join(',')
    .split(',')
    .map((item) => item.trim().toLowerCase())
  if (flags.includes('ios')) return 'ios'
  if (flags.includes('android')) return 'android'
  return null
}

function detectPlatformFromStore(flags?: PlatformStoreFlags): UiPlatform | null {
  if (!flags) return null
  if (flags.isIos) return 'ios'
  if (flags.isAndroid) return 'android'
  if (flags.isWindows) return 'windows'
  if (flags.isMac) return 'macos'
  if (flags.isLinux) return 'linux'
  return null
}

function detectPlatformFromNavigator(env?: PlatformEnv): UiPlatform | null {
  if (!env) return null
  if (env.BillowInsets) return 'android'
  if (env.webkit?.messageHandlers?.billowNative) return 'ios'
  const ua = env.navigator?.userAgent ?? ''
  const navPlatform = env.navigator?.platform ?? ''
  const maxTouchPoints = env.navigator?.maxTouchPoints ?? 0
  if (/Android/i.test(ua)) return 'android'
  if (/iPhone|iPad|iPod/i.test(ua)) return 'ios'
  if ((/Macintosh|Mac OS X/i.test(ua) || /Mac/i.test(navPlatform)) && maxTouchPoints > 1) {
    return 'ios'
  }
  if (/Windows/i.test(ua) || /Win/i.test(navPlatform)) return 'windows'
  if (/Macintosh|Mac OS X/i.test(ua) || /Mac/i.test(navPlatform)) return 'macos'
  if (/Linux|X11|CrOS/i.test(ua) || /Linux/i.test(navPlatform)) return 'linux'
  return null
}

/**
 * Determine the active native UI platform synchronously and reactively.
 *
 * Precedence:
 * 1. Explicit `?platform=...` URL query override (demo & visual verification).
 * 2. Authoritative runtime store flags (`isIos`, `isAndroid`, `isWindows`, `isMac`, `isLinux`).
 * 3. Legacy `?demo=ios|android` preview flags (before `appInfo()` resolves).
 * 4. Native WebView bridges & `navigator.userAgent` fallback (frame-1 zero-flash).
 * 5. Clean `'linux'` desktop fallback.
 */
export function detectPlatform(
  storeFlags?: PlatformStoreFlags,
  env: PlatformEnv | undefined = typeof window === 'undefined' ? undefined : (window as unknown as PlatformEnv),
): UiPlatform {
  const search = env?.location?.search ?? ''
  const forced = platformFromUrl(search)
  if (forced) return forced

  const fromStore = detectPlatformFromStore(storeFlags)
  if (fromStore) return fromStore

  const fromDemo = demoPlatformFromUrl(search)
  if (fromDemo) return fromDemo

  return detectPlatformFromNavigator(env) ?? 'linux'
}
