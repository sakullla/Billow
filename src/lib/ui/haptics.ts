/**
 * Native iOS haptic feedback bridge. Posts to `window.webkit.messageHandlers.billowNative`
 * when running inside the iOS WKWebView shell; safely no-ops on desktop, web, and Android.
 */
export type HapticStyle =
  | 'light'
  | 'medium'
  | 'heavy'
  | 'soft'
  | 'rigid'
  | 'selection'
  | 'success'
  | 'warning'
  | 'error'

interface NativeMessageHandler {
  postMessage(message: Record<string, unknown>): void
}

declare global {
  interface Window {
    webkit?: {
      messageHandlers?: {
        billowNative?: NativeMessageHandler
      }
    }
  }
}

export function postIosNativeMessage(message: Record<string, unknown>): boolean {
  if (typeof window === 'undefined') return false
  const handler = window.webkit?.messageHandlers?.billowNative
  if (!handler || typeof handler.postMessage !== 'function') return false
  try {
    handler.postMessage(message)
    return true
  } catch {
    return false
  }
}

export function haptic(style: HapticStyle = 'light'): void {
  postIosNativeMessage({ type: 'haptic', style })
}
