import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { haptic, postIosNativeMessage } from './haptics'
import { applyTheme, setNativeSystemDark } from '../store'
import { applyInsets, installInsets, onNativeSystemDark, readNativeSystemDark, syncSystemBars } from './insets'

const root = () => document.documentElement

afterEach(() => {
  delete window.BillowInsets
  delete window.__billowInsets
  delete window.__billowSystemDark
  delete window.webkit
  setNativeSystemDark(null)
  root().removeAttribute('data-theme')
  root().removeAttribute('style')
  root().removeAttribute('data-keyboard')
})

describe('insets bridge', () => {
  it('writes native insets as CSS pixels and flags an open keyboard', () => {
    applyInsets({ top: 32.4, right: 0, bottom: 24, left: -3, ime: 280 })
    expect(root().style.getPropertyValue('--native-top')).toBe('32px')
    expect(root().style.getPropertyValue('--native-bottom')).toBe('24px')
    expect(root().style.getPropertyValue('--native-left')).toBe('0px')
    expect(root().style.getPropertyValue('--native-ime')).toBe('280px')
    expect(root().style.getPropertyValue('--ime-lift')).toBe('280px')
    expect(root().hasAttribute('data-keyboard')).toBe(true)

    applyInsets({ top: 32, bottom: 24, ime: 0 })
    expect(root().style.getPropertyValue('--ime-lift')).toBe('0px')
    expect(root().hasAttribute('data-keyboard')).toBe(false)
  })

  it('reads the current insets on install and follows native pushes', () => {
    window.BillowInsets = { get: () => JSON.stringify({ top: 40, right: 0, bottom: 16, left: 0, ime: 0 }) }
    const dispose = installInsets()
    expect(root().style.getPropertyValue('--native-top')).toBe('40px')

    window.__billowInsets?.({ top: 40, bottom: 0, ime: 300 })
    expect(root().style.getPropertyValue('--native-bottom')).toBe('0px')
    expect(root().style.getPropertyValue('--native-ime')).toBe('300px')
    expect(root().style.getPropertyValue('--ime-lift')).toBe('0px')
    expect(root().hasAttribute('data-keyboard')).toBe(true)

    dispose()
    expect(window.__billowInsets).toBeUndefined()
  })

  it('sets --ime-lift to 0px on Android while keeping --native-ime and data-keyboard, and lifts on iOS and mobile web', () => {
    // Android: native WebView already shrinks for IME, so --ime-lift stays 0px.
    window.BillowInsets = { get: () => JSON.stringify({ top: 32, right: 0, bottom: 16, left: 0, ime: 0 }) }
    let dispose = installInsets()
    window.__billowInsets?.({ top: 32, bottom: 0, ime: 312 })
    expect(root().style.getPropertyValue('--native-ime')).toBe('312px')
    expect(root().style.getPropertyValue('--ime-lift')).toBe('0px')
    expect(root().hasAttribute('data-keyboard')).toBe(true)

    window.__billowInsets?.({ top: 32, bottom: 16, ime: 0 })
    expect(root().style.getPropertyValue('--native-ime')).toBe('0px')
    expect(root().style.getPropertyValue('--ime-lift')).toBe('0px')
    expect(root().hasAttribute('data-keyboard')).toBe(false)
    dispose()
    delete window.BillowInsets

    // iOS: WebView does not shrink natively, so --ime-lift matches --native-ime.
    const postMessage = vi.fn()
    window.webkit = { messageHandlers: { billowNative: { postMessage } } }
    dispose = installInsets()
    window.__billowInsets?.({ top: 47, bottom: 34, ime: 290 })
    expect(root().style.getPropertyValue('--native-ime')).toBe('290px')
    expect(root().style.getPropertyValue('--ime-lift')).toBe('290px')
    expect(root().hasAttribute('data-keyboard')).toBe(true)
    dispose()
    delete window.webkit

    // Mobile web fallback via visualViewport resize also sets --ime-lift equal to --native-ime.
    const listeners = new Map<string, Set<EventListener>>()
    const fakeVv = {
      height: 500,
      offsetTop: 0,
      addEventListener: (type: string, fn: EventListener) => {
        if (!listeners.has(type)) listeners.set(type, new Set())
        listeners.get(type)!.add(fn)
      },
      removeEventListener: (type: string, fn: EventListener) => {
        listeners.get(type)?.delete(fn)
      },
    }
    const origInnerHeight = window.innerHeight
    const origVv = window.visualViewport
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 800 })
    Object.defineProperty(window, 'visualViewport', { configurable: true, value: fakeVv })
    try {
      dispose = installInsets()
      listeners.get('resize')?.forEach((fn) => fn(new Event('resize')))
      expect(root().style.getPropertyValue('--native-ime')).toBe('300px')
      expect(root().style.getPropertyValue('--ime-lift')).toBe('300px')
      expect(root().hasAttribute('data-keyboard')).toBe(true)

      fakeVv.height = 800
      listeners.get('resize')?.forEach((fn) => fn(new Event('resize')))
      expect(root().style.getPropertyValue('--native-ime')).toBe('0px')
      expect(root().style.getPropertyValue('--ime-lift')).toBe('0px')
      expect(root().hasAttribute('data-keyboard')).toBe(false)
      dispose()
    } finally {
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: origInnerHeight })
      Object.defineProperty(window, 'visualViewport', { configurable: true, value: origVv })
    }

    // Redesign stylesheet consumes --ime-lift instead of --native-ime so Android never double-lifts sheets.
    const redesignCss = readFileSync(join(__dirname, '../../styles/redesign.css'), 'utf8')
    expect(redesignCss).toContain('var(--ime-lift, 0px)')
    expect(redesignCss).not.toContain('var(--native-ime, 0px)')
  })

  it('ignores a broken bridge payload and works without a native shell', () => {
    window.BillowInsets = { get: () => 'not json' }
    expect(() => installInsets()).not.toThrow()
    delete window.BillowInsets
    expect(() => syncSystemBars(true)).not.toThrow()
  })

  it('follows Android night-mode switches while the theme is automatic', () => {
    let dark = false
    window.BillowInsets = { get: () => '{}', isSystemDark: () => dark }
    expect(readNativeSystemDark()).toBe(false)

    const seen: boolean[] = []
    const dispose = onNativeSystemDark((value) => {
      seen.push(value)
      setNativeSystemDark(value)
    })
    applyTheme('system')
    setNativeSystemDark(readNativeSystemDark())
    expect(root().getAttribute('data-theme')).toBe('light')

    dark = true
    window.__billowSystemDark?.(true)
    expect(seen).toEqual([true])
    expect(root().getAttribute('data-theme')).toBe('dark')

    // An explicit choice still wins over the OS mode.
    applyTheme('light')
    expect(root().getAttribute('data-theme')).toBe('light')
    applyTheme('system')
    expect(root().getAttribute('data-theme')).toBe('dark')

    dispose()
    expect(window.__billowSystemDark).toBeUndefined()
    setNativeSystemDark(null)
    expect(root().hasAttribute('data-theme')).toBe(false)
  })

  it('reports no native night mode without an Android shell', () => {
    expect(readNativeSystemDark()).toBeNull()
    window.BillowInsets = { get: () => '{}', isSystemDark: () => { throw new Error('gone') } }
    expect(readNativeSystemDark()).toBeNull()
  })

  it('asks for dark system bar icons on a light page', () => {
    const setLightBars = vi.fn()
    window.BillowInsets = { get: () => '{}', setLightBars }
    syncSystemBars(false)
    expect(setLightBars).toHaveBeenLastCalledWith(true)
    syncSystemBars(true)
    expect(setLightBars).toHaveBeenLastCalledWith(false)
  })

  it('forwards iOS theme, insets request, and haptics to webkit.messageHandlers.billowNative', () => {
    const postMessage = vi.fn()
    window.webkit = { messageHandlers: { billowNative: { postMessage } } }

    const dispose = installInsets()
    expect(postMessage).toHaveBeenCalledWith({ type: 'requestInsets' })

    syncSystemBars(true, '#0b1113')
    expect(postMessage).toHaveBeenLastCalledWith({ type: 'theme', dark: true, system: false, background: '#0b1113' })

    // The automatic theme asks the shell to drop its style override and keep following iOS.
    syncSystemBars(false, '#f4f6f7', true)
    expect(postMessage).toHaveBeenLastCalledWith({ type: 'theme', dark: false, system: true, background: '#f4f6f7' })

    haptic('selection')
    expect(postMessage).toHaveBeenLastCalledWith({ type: 'haptic', style: 'selection' })
    expect(postIosNativeMessage({ type: 'haptic', style: 'success' })).toBe(true)

    dispose()
    delete window.webkit
    expect(postIosNativeMessage({ type: 'haptic', style: 'light' })).toBe(false)
  })
})
