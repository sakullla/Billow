import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import { SETTINGS_CATEGORIES, SETTINGS_INDEX, SETTINGS_PANES } from './lib/settings/catalog'
import type { Store } from './lib/store'
import { defaultDns, defaultSystemProxy, defaultTun } from './lib/types'

// Settings 3.0: categories by task, a searchable index, and rows that apply at once.

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

const mounted: { unmount: () => void }[] = []

async function mountApp(options: Parameters<typeof createDemoBackend>[0] = {}, width = 1200) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const wrapper = mount(App, { props: { backend, width }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(50)
  return { wrapper, backend }
}

type Wrapper = Awaited<ReturnType<typeof mountApp>>['wrapper']
const storeOf = (wrapper: Wrapper) => (wrapper.vm as unknown as { store: Store }).store

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  localStorage.clear()
  document.documentElement.removeAttribute('data-theme')
  document.documentElement.removeAttribute('data-palette')
  document.body.innerHTML = ''
  vi.useRealTimers()
})

describe('settings catalog', () => {

  it('indexes every row under a pane that exists, and shows every pane on some page', () => {
    const ids = new Set(SETTINGS_PANES.map((pane) => pane.id))
    expect(SETTINGS_CATEGORIES.map((category) => category.id)).toEqual([
      'general', 'appearance', 'proxy', 'tun', 'network', 'dns', 'nodes', 'tailscale', 'developer', 'kernel', 'backup', 'about',
    ])
    expect(new Set(SETTINGS_CATEGORIES.flatMap((category) => category.panes))).toEqual(ids)
    for (const entry of SETTINGS_INDEX) expect(ids.has(entry.tab)).toBe(true)
    expect(new Set(SETTINGS_INDEX.map((entry) => entry.id)).size).toBe(SETTINGS_INDEX.length)
  })
})

describe('settings page', () => {

  it('places each restore button after the groups it resets, lists the scope and saves the same defaults', async () => {
    const { wrapper, backend } = await mountApp({ os: 'macos' })
    const store = storeOf(wrapper)
    const save = vi.spyOn(backend, 'saveSettings')
    const before = (a: string, b: string) =>
      Boolean(wrapper.get(a).element.compareDocumentPosition(wrapper.get(b).element) & Node.DOCUMENT_POSITION_FOLLOWING)
    const scope = async (name: string) => {
      await wrapper.get(`[data-testid="reset-${name}"]`).trigger('click')
      await flushPromises()
      const box = document.body.querySelector(`[data-testid="reset-${name}-scope"]`)!
      return ['resets', 'keeps'].map((kind) => box.querySelector(`[data-scope="${kind}"]`)!.textContent!)
    }
    const confirm = async (name: string) => {
      document.body.querySelector<HTMLElement>(`[data-testid="confirm-reset-${name}"]`)!.click()
      await settle(500)
      return save.mock.calls.at(-1)![0]
    }

    store.openSettings('tun')
    await settle(100)
    expect(wrapper.get('[data-testid="reset-tun"]').text()).toBe('恢复默认')
    // It is the last row of the group whose options it resets.
    expect(before('[data-testid="tun-advanced"]', '[data-testid="reset-tun"]')).toBe(true)
    expect(before('[data-setting="kill-switch"]', '[data-setting="app-routing-entry"]')).toBe(true)
    let [resets, keeps] = await scope('tun')
    expect(resets).toContain('网卡名称')
    expect(resets).toContain('协议栈')
    expect(keeps).toContain('Kill Switch')
    expect(keeps).toContain('应用分流')
    expect((await confirm('tun')).tun).toEqual(defaultTun())

    store.openSettings('proxy')
    await settle(100)
    expect(before('[data-testid="proxy-advanced"]', '[data-testid="reset-proxy"]')).toBe(true)
    ;[resets, keeps] = await scope('proxy')
    expect(resets).toContain('系统代理守卫')
    expect(keeps).toContain('系统代理开关')
    expect((await confirm('proxy')).system_proxy).toEqual(defaultSystemProxy())

    store.openSettings('dns')
    await settle(100)
    expect(before('[data-testid="dns-advanced"]', '[data-testid="reset-dns"]')).toBe(true)
    expect(before('[data-setting="sniffer"]', '[data-testid="reset-dns"]')).toBe(true)
    ;[resets, keeps] = await scope('dns')
    expect(resets).toContain('Hosts')
    expect(keeps).toContain('域名嗅探')
    expect((await confirm('dns')).dns).toEqual(defaultDns())
  })
})
