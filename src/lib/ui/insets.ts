import { postIosNativeMessage } from './haptics'

/**
 * Mobile edge-to-edge & system bar bridge.
 * - Android (`MainActivity`): exposes `window.BillowInsets.get()`, `setLightBars(light)`,
 *   and pushes updates through `window.__billowInsets`.
 * - iOS (`BillowIOSWebShell`): exposes `window.webkit.messageHandlers.billowNative`
 *   for theme/status-bar sync and inset requests, and pushes safe-area + keyboard
 *   metrics through the same `window.__billowInsets` callback.
 * Values land as CSS custom properties consumed by `--safe-*` and `--native-ime` in styles.css;
 * browsers and desktop shells never define either bridge and keep `env()`.
 */
export interface Insets {
  top: number
  right: number
  bottom: number
  left: number
  /** Keyboard height above the navigation bar, in CSS pixels; 0 when hidden. */
  ime: number
}

interface InsetsBridge {
  get(): string
  setLightBars?(light: boolean): void
}

declare global {
  interface Window {
    BillowInsets?: InsetsBridge
    __billowInsets?: (insets: Partial<Insets>) => void
  }
}

const SIDES = ['top', 'right', 'bottom', 'left'] as const

function px(value: unknown): number {
  const number = Number(value)
  return Number.isFinite(number) && number > 0 ? Math.round(number) : 0
}

export function applyInsets(insets: Partial<Insets>, root: HTMLElement = document.documentElement): void {
  for (const side of SIDES) root.style.setProperty(`--native-${side}`, `${px(insets[side])}px`)
  const ime = px(insets.ime)
  root.style.setProperty('--native-ime', `${ime}px`)
  if (ime > 0) root.setAttribute('data-keyboard', '')
  else root.removeAttribute('data-keyboard')
}

function bridge(): InsetsBridge | null {
  return typeof window !== 'undefined' && window.BillowInsets ? window.BillowInsets : null
}

/** Read the current insets once and subscribe to native pushes. Returns a disposer. */
export function installInsets(): () => void {
  if (typeof window === 'undefined') return () => {}
  let nativePushed = false
  window.__billowInsets = (insets) => {
    nativePushed = true
    applyInsets(insets)
  }
  const native = bridge()
  if (native) {
    try {
      applyInsets(JSON.parse(native.get()) as Partial<Insets>)
      nativePushed = true
    } catch {
      /* bridge not ready; the next native push fills the values */
    }
  } else {
    postIosNativeMessage({ type: 'requestInsets' })
  }

  // Fallback for iOS/mobile web environments without native keyboard notifications.
  const vv = window.visualViewport
  const onViewportResize = () => {
    if (nativePushed || !vv) return
    const delta = Math.round(window.innerHeight - vv.height - vv.offsetTop)
    const ime = delta > 100 ? delta : 0
    const root = document.documentElement
    root.style.setProperty('--native-ime', `${ime}px`)
    if (ime > 0) root.setAttribute('data-keyboard', '')
    else root.removeAttribute('data-keyboard')
  }
  vv?.addEventListener('resize', onViewportResize)

  return () => {
    vv?.removeEventListener('resize', onViewportResize)
    if (window.__billowInsets) delete window.__billowInsets
  }
}

/** Keep the system bar icons and native backdrop readable against the app's own background. */
export function syncSystemBars(dark: boolean, background?: string): void {
  try {
    bridge()?.setLightBars?.(!dark)
  } catch {
    /* older shells have no bar control */
  }
  postIosNativeMessage({
    type: 'theme',
    dark,
    ...(background ? { background } : {}),
  })
}
