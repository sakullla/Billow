import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../../App.vue'
import { demoOptionsFromUrl } from '../backend'
import { createDemoBackend } from '../demo'
import { getPlatformSurfaceBg } from '../palettes'
import {
  demoPlatformFromUrl,
  detectPlatform,
  normalizePlatform,
  platformFromUrl,
  UI_PLATFORMS,
} from './platform'

describe('runtime platform detection', () => {
  it('normalizes canonical platforms, aliases, and rejects unknown values', () => {
    expect(UI_PLATFORMS).toEqual(['macos', 'ios', 'android', 'windows', 'linux'])
    expect(normalizePlatform('macos')).toBe('macos')
    expect(normalizePlatform('MAC')).toBe('macos')
    expect(normalizePlatform('darwin')).toBe('macos')
    expect(normalizePlatform('ios')).toBe('ios')
    expect(normalizePlatform('iPadOS')).toBe('ios')
    expect(normalizePlatform('android')).toBe('android')
    expect(normalizePlatform('windows')).toBe('windows')
    expect(normalizePlatform('win32')).toBe('windows')
    expect(normalizePlatform('linux')).toBe('linux')
    expect(normalizePlatform('unknown')).toBeNull()
    expect(normalizePlatform('')).toBeNull()
    expect(normalizePlatform(null)).toBeNull()
  })

  it('parses ?platform= and ?demo= preview overrides', () => {
    expect(platformFromUrl('?platform=windows')).toBe('windows')
    expect(platformFromUrl('?demo=android&platform=ios')).toBe('ios')
    expect(platformFromUrl('?platform=unknown')).toBeNull()

    expect(demoPlatformFromUrl('?demo=android')).toBe('android')
    expect(demoPlatformFromUrl('?demo=empty,ios')).toBe('ios')
    expect(demoPlatformFromUrl('?demo=empty')).toBeNull()
  })

  it('resolves platform with strict precedence: ?platform= > store > ?demo= > native bridges > UA > linux', () => {
    // 1. Explicit ?platform= wins over everything
    expect(
      detectPlatform(
        { isAndroid: true },
        { location: { search: '?platform=windows' }, navigator: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)' } },
      ),
    ).toBe('windows')

    // 2. Store flags win over ?demo= and UA
    expect(
      detectPlatform(
        { isIos: true },
        { location: { search: '?demo=android' }, navigator: { userAgent: 'Mozilla/5.0 (Windows NT 10.0)' } },
      ),
    ).toBe('ios')
    expect(detectPlatform({ isAndroid: true }, { navigator: { userAgent: 'Linux' } })).toBe('android')
    expect(detectPlatform({ isWindows: true }, { navigator: { userAgent: 'Linux' } })).toBe('windows')
    expect(detectPlatform({ isMac: true }, { navigator: { userAgent: 'Linux' } })).toBe('macos')
    expect(detectPlatform({ isLinux: true }, { navigator: { userAgent: 'Windows NT 10.0' } })).toBe('linux')

    // 3. ?demo= wins over UA before store flags resolve
    expect(
      detectPlatform({}, { location: { search: '?demo=ios' }, navigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64)' } }),
    ).toBe('ios')
    expect(
      detectPlatform({}, { location: { search: '?demo=android' }, navigator: { userAgent: 'Mozilla/5.0 (Macintosh)' } }),
    ).toBe('android')

    // 4. Native WebView bridges win synchronously on frame 1
    expect(detectPlatform({}, { BillowInsets: {}, navigator: { userAgent: 'Linux' } })).toBe('android')
    expect(
      detectPlatform({}, { webkit: { messageHandlers: { billowNative: {} } }, navigator: { userAgent: 'Linux' } }),
    ).toBe('ios')

    // 5. Navigator UA fallbacks including iPadOS desktop-mode UA
    expect(detectPlatform({}, { navigator: { userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8)' } })).toBe('android')
    expect(detectPlatform({}, { navigator: { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4)' } })).toBe('ios')
    expect(
      detectPlatform({}, { navigator: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', maxTouchPoints: 5 } }),
    ).toBe('ios')
    expect(
      detectPlatform({}, { navigator: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4)', maxTouchPoints: 0 } }),
    ).toBe('macos')
    expect(detectPlatform({}, { navigator: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' } })).toBe('windows')
    expect(detectPlatform({}, { navigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64)' } })).toBe('linux')

    // 6. Fallback when environment has no hints
    expect(detectPlatform({}, {})).toBe('linux')
  })

  it('wires ?platform= into demoOptionsFromUrl for browser previews', () => {
    expect(demoOptionsFromUrl('?platform=windows')).toMatchObject({ platform: 'desktop', os: 'windows' })
    expect(demoOptionsFromUrl('?platform=macos')).toMatchObject({ platform: 'desktop', os: 'macos' })
    expect(demoOptionsFromUrl('?platform=linux')).toMatchObject({ platform: 'desktop', os: 'linux' })
    expect(demoOptionsFromUrl('?platform=ios')).toMatchObject({ platform: 'desktop', os: 'ios' })
    expect(demoOptionsFromUrl('?platform=android')).toMatchObject({ platform: 'android', os: undefined })
    expect(demoOptionsFromUrl('?demo=ios&platform=android')).toMatchObject({ platform: 'android', os: undefined })
    expect(demoOptionsFromUrl('?demo=ios')).toMatchObject({ platform: 'desktop', os: 'ios' })
    expect(demoOptionsFromUrl('?demo=android')).toMatchObject({ platform: 'android', os: undefined })
  })
})

describe('App.vue data-platform & platform-aware system bar sync', () => {
  let themeMeta: HTMLMetaElement

  beforeEach(() => {
    themeMeta = document.createElement('meta')
    themeMeta.setAttribute('name', 'theme-color')
    themeMeta.setAttribute('content', '')
    document.head.appendChild(themeMeta)
  })

  afterEach(() => {
    themeMeta.remove()
    document.documentElement.removeAttribute('data-platform')
    document.documentElement.removeAttribute('data-theme')
    delete (window as unknown as { webkit?: unknown }).webkit
    window.history.replaceState(null, '', '/')
  })

  it('sets data-platform synchronously on frame 1 from ?platform= and syncs theme-color', async () => {
    window.history.replaceState(null, '', '/?platform=windows')
    const wrapper = mount(App, { props: { backend: createDemoBackend({ os: 'windows' }), width: 1280 } })
    // Frame 1 synchronous check before flushPromises()
    expect(document.documentElement.getAttribute('data-platform')).toBe('windows')
    expect(themeMeta.getAttribute('content')).toBe(getPlatformSurfaceBg('windows', false))

    await flushPromises()
    await (wrapper.vm as unknown as { store: { setTheme: (t: 'dark') => Promise<void> } }).store.setTheme('dark')
    await flushPromises()
    expect(themeMeta.getAttribute('content')).toBe(getPlatformSurfaceBg('windows', true))

    wrapper.unmount()
    expect(document.documentElement.hasAttribute('data-platform')).toBe(false)
  })

  it('reactively updates data-platform and syncSystemBars when backend reports iOS OLED light/dark', async () => {
    const postMessage = vi.fn()
    ;(window as unknown as { webkit?: { messageHandlers?: { billowNative?: { postMessage: typeof postMessage } } } }).webkit = {
      messageHandlers: { billowNative: { postMessage } },
    }
    const wrapper = mount(App, { props: { backend: createDemoBackend({ os: 'ios' }), width: 390 } })
    await flushPromises()

    expect(document.documentElement.getAttribute('data-platform')).toBe('ios')
    expect(themeMeta.getAttribute('content')).toBe('#f2f2f7')
    expect(postMessage).toHaveBeenCalledWith(expect.objectContaining({ type: 'theme', dark: false, background: '#f2f2f7' }))

    await (wrapper.vm as unknown as { store: { setTheme: (t: 'dark') => Promise<void> } }).store.setTheme('dark')
    await flushPromises()

    expect(themeMeta.getAttribute('content')).toBe('#000000')
    expect(postMessage).toHaveBeenCalledWith(expect.objectContaining({ type: 'theme', dark: true, background: '#000000' }))

    wrapper.unmount()
  })

  it('reactively updates data-platform and theme-color for Android iOS-aligned modern light/dark', async () => {
    const wrapper = mount(App, { props: { backend: createDemoBackend({ platform: 'android' }), width: 390 } })
    await flushPromises()

    expect(document.documentElement.getAttribute('data-platform')).toBe('android')
    expect(themeMeta.getAttribute('content')).toBe('#f2f2f7')

    await (wrapper.vm as unknown as { store: { setTheme: (t: 'dark') => Promise<void> } }).store.setTheme('dark')
    await flushPromises()

    expect(themeMeta.getAttribute('content')).toBe('#000000')
    wrapper.unmount()
  })
})
