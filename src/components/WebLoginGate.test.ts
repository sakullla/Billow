import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../App.vue'
import WebLoginGate from './WebLoginGate.vue'
import { WebAuthError } from '../lib/backend'
import { applyLocale } from '../lib/i18n'
import type { WebServerStatus } from '../lib/types'

const mounted: { unmount: () => void }[] = []
const originalFetch = globalThis.fetch
const originalEventSource = globalThis.EventSource

class StubEventSource {
  closed = false
  addEventListener() {}
  removeEventListener() {}
  close() {
    this.closed = true
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  const text = JSON.stringify(body)
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => text,
    json: async () => body,
  } as unknown as Response
}

const sampleStatus: WebServerStatus = {
  mode: 'server',
  auth_required: true,
  authenticated: false,
  version: '1.2.3',
  edition: 'rust',
  host_os: 'linux',
  host_arch: 'aarch64',
}

afterEach(() => {
  mounted.splice(0).forEach((item) => item.unmount())
  applyLocale('zh-CN')
  window.history.replaceState({}, '', '/')
  vi.stubGlobal('fetch', originalFetch)
  vi.stubGlobal('EventSource', originalEventSource)
  vi.restoreAllMocks()
})

describe('WebLoginGate', () => {
  it('renders server version/edition badges and validates empty submission', async () => {
    const submit = vi.fn(async () => undefined)
    const wrapper = mount(WebLoginGate, {
      props: { serverStatus: sampleStatus, submit },
      attachTo: document.body,
    })
    mounted.push(wrapper)

    expect(wrapper.find('[data-testid="web-login-version"]').text()).toBe('v1.2.3 · Rust')
    expect(wrapper.find('[data-testid="web-login-host"]').text()).toBe('linux / aarch64')

    await wrapper.find('form').trigger('submit')
    expect(submit).not.toHaveBeenCalled()
    expect(wrapper.find('[data-testid="web-login-error"]').text()).toContain('请输入访问密码')
  })

  it('toggles password visibility between password and text', async () => {
    const wrapper = mount(WebLoginGate, {
      props: { serverStatus: sampleStatus, submit: vi.fn(async () => undefined) },
    })
    mounted.push(wrapper)

    const input = wrapper.find('[data-testid="web-login-secret"]')
    const toggle = wrapper.find('[data-testid="web-login-toggle-secret"]')
    expect(input.attributes('type')).toBe('password')
    expect(toggle.attributes('aria-pressed')).toBe('false')

    await toggle.trigger('click')
    expect(input.attributes('type')).toBe('text')
    expect(toggle.attributes('aria-pressed')).toBe('true')

    await toggle.trigger('click')
    expect(input.attributes('type')).toBe('password')
    expect(toggle.attributes('aria-pressed')).toBe('false')
  })

  it('shows loading state during submit and emits authenticated on success', async () => {
    let resolveSubmit!: () => void
    const submit = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveSubmit = resolve
        }),
    )
    const wrapper = mount(WebLoginGate, {
      props: { serverStatus: sampleStatus, submit },
    })
    mounted.push(wrapper)

    await wrapper.find('[data-testid="web-login-secret"]').setValue('  my-secret  ')
    const submitPromise = wrapper.find('form').trigger('submit')
    await flushPromises()

    const btn = wrapper.find('[data-testid="web-login-submit"]')
    expect(btn.attributes('disabled')).toBeDefined()
    expect(btn.find('.spinner').exists()).toBe(true)
    expect(submit).toHaveBeenCalledWith('my-secret')

    resolveSubmit()
    await submitPromise
    await flushPromises()

    expect(wrapper.emitted('authenticated')).toHaveLength(1)
    expect(btn.attributes('disabled')).toBeUndefined()
  })

  it('renders localized errors for 401, 429, and network failures in ZH and EN', async () => {
    const submit = vi
      .fn<(_: string) => Promise<void>>()
      .mockRejectedValueOnce(new WebAuthError('unauthorized', 401))
      .mockRejectedValueOnce(new WebAuthError('rate limited', 429))
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))

    const wrapper = mount(WebLoginGate, {
      props: { serverStatus: sampleStatus, submit },
    })
    mounted.push(wrapper)

    await wrapper.find('[data-testid="web-login-secret"]').setValue('bad')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="web-login-error"]').text()).toContain('密码错误，请重试')

    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="web-login-error"]').text()).toContain('尝试次数过多，请稍后再试')

    // Switch to English via the built-in language toggle button.
    await wrapper.find('[data-testid="web-login-lang"]').trigger('click')
    expect(wrapper.find('.web-login-subtitle').text()).toBe('Web Panel')
    expect(wrapper.find('[data-testid="web-login-submit"]').text()).toContain('Sign in')

    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="web-login-error"]').text()).toContain(
      'Unable to reach the server. Check your network or server status',
    )
  })
})

describe('App.vue standalone billow-server integration', () => {
  it('gates unauthenticated sessions behind WebLoginGate, authenticates, and supports logout', async () => {
    vi.stubGlobal('EventSource', StubEventSource as unknown as typeof EventSource)

    let rpcCount = 0
    const fetchMock = vi.fn(async (url: string) => {
      if (url === '/api/auth/status') {
        return jsonResponse(sampleStatus)
      }
      if (url === '/api/auth/login') {
        return jsonResponse({ authenticated: true })
      }
      if (url === '/api/auth/logout') {
        return jsonResponse({ authenticated: false })
      }
      if (url.startsWith('/api/rpc/')) {
        rpcCount += 1
        if (url === '/api/rpc/shell_state') {
          return jsonResponse({
            theme: 'light',
            palette: 'sapphire',
            last_entry: 'home',
            language: 'zh-CN',
            locale: 'zh-CN',
            favorite_nodes: {},
            home_pinned_groups: [],
            server_mode: true,
          })
        }
        if (url === '/api/rpc/profile_state') {
          return jsonResponse({ mode: 'rule', connected: false, profiles: [] })
        }
        if (url === '/api/rpc/app_info') {
          return jsonResponse({ version: '1.2.3', platform: 'linux', edition: 'rust' })
        }
        return jsonResponse({})
      }
      return jsonResponse({}, 404)
    })
    vi.stubGlobal('fetch', fetchMock)

    const wrapper = mount(App, { props: { width: 1200 }, attachTo: document.body })
    mounted.push(wrapper)
    await flushPromises()

    // Gate renders before any RPC is issued.
    expect(wrapper.find('[data-testid="web-login-gate"]').exists()).toBe(true)
    expect(rpcCount).toBe(0)

    // Submit login secret -> transitions to authenticated app shell with sidebar logout.
    await wrapper.find('[data-testid="web-login-secret"]').setValue('router-secret')
    await wrapper.find('[data-testid="web-login-gate"] form').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="web-login-gate"]').exists()).toBe(false)
    expect(rpcCount).toBeGreaterThan(0)
    expect(wrapper.find('[data-testid="sidebar-web-logout"]').exists()).toBe(true)

    // Click logout -> calls /api/auth/logout and returns to WebLoginGate.
    await wrapper.find('[data-testid="sidebar-web-logout"]').trigger('click')
    await flushPromises()

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/logout',
      expect.objectContaining({ method: 'POST', credentials: 'same-origin' }),
    )
    expect(wrapper.find('[data-testid="web-login-gate"]').exists()).toBe(true)
  })

  it('returns to WebLoginGate with expiry notice on 401 and shows mobile logout in Settings header', async () => {
    vi.stubGlobal('EventSource', StubEventSource as unknown as typeof EventSource)

    let expireNext = false
    const fetchMock = vi.fn(async (url: string) => {
      if (url === '/api/auth/status') {
        return jsonResponse({ ...sampleStatus, authenticated: true })
      }
      if (url.startsWith('/api/rpc/')) {
        if (expireNext) return jsonResponse({ error: 'unauthorized' }, 401)
        if (url === '/api/rpc/shell_state') {
          return jsonResponse({
            theme: 'light',
            palette: 'sapphire',
            last_entry: 'settings',
            language: 'zh-CN',
            locale: 'zh-CN',
            favorite_nodes: {},
            home_pinned_groups: [],
            server_mode: true,
          })
        }
        if (url === '/api/rpc/profile_state') {
          return jsonResponse({ mode: 'rule', connected: false, profiles: [] })
        }
        if (url === '/api/rpc/app_info') {
          return jsonResponse({ version: '1.2.3', platform: 'linux', edition: 'rust' })
        }
        return jsonResponse({})
      }
      return jsonResponse({}, 404)
    })
    vi.stubGlobal('fetch', fetchMock)

    const wrapper = mount(App, { props: { width: 420 }, attachTo: document.body })
    mounted.push(wrapper)
    await flushPromises()

    expect(wrapper.find('[data-testid="web-login-gate"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="mobile-web-logout"]').exists()).toBe(true)

    expireNext = true
    const store = (wrapper.vm as unknown as { store: { setMode: (mode: 'global') => Promise<unknown> } }).store
    await store.setMode('global')
    await flushPromises()

    expect(wrapper.find('[data-testid="web-login-gate"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="web-login-error"]').text()).toContain('登录状态已失效，请重新登录')
  })
})
