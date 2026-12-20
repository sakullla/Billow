import { flushPromises, mount } from '@vue/test-utils'
import { computed, ref } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../../lib/demo'
import { looksLikeCustomNodeInput } from '../../lib/links'
import { searchSettings } from '../../lib/settings/catalog'
import { createStore, STORE } from '../../lib/store'
import { normalizeParseNodesResult, normalizeSnapshot } from '../../lib/types'
import { WEB_SESSION } from '../../lib/webSession'
import TailscaleGuide from './TailscaleGuide.vue'

const cleanups: Array<() => void> = []
afterEach(() => {
  cleanups.splice(0).forEach(stop => stop())
  document.body.innerHTML = ''
  localStorage.clear()
})

async function setup(os: string, server = false) {
  const backend = createDemoBackend({ os, platform: os === 'android' ? 'android' : 'desktop' })
  const store = createStore(backend)
  await store.start()
  const save = vi.spyOn(backend, 'saveSettings')
  const wrapper = mount(TailscaleGuide, {
    attachTo: document.body,
    global: {
      provide: {
        [STORE]: store,
        [WEB_SESSION]: { isServerMode: computed(() => server), loggingOut: ref(false) },
      },
      stubs: { teleport: true },
    },
  })
  cleanups.push(() => { wrapper.unmount(); store.stop() })
  await wrapper.get('[data-setting="tailscale"]').trigger('click')
  return { store, save, wrapper }
}

describe('Tailscale', () => {
  it('previews and removes one peer without changing the original lists', async () => {
    const { store, save, wrapper } = await setup('macos')
    const original = store.snapshot.value.settings
    const peer = wrapper.get('[data-testid="tailscale-peer"]')
    const apply = wrapper.get('[data-testid="tailscale-apply"]')
    for (const invalid of ['100.63.0.1', '100.128.0.1', '100.64.0.256', '100.64.0.01', '100.64.0.0/10', '100.64.0.1;*']) {
      await peer.setValue(invalid)
      expect(apply.attributes('disabled')).toBeDefined()
    }
    await peer.setValue('100.80.0.1')
    expect(wrapper.text()).toContain('100.80.0.1/32')
    expect(save).not.toHaveBeenCalled()
    await apply.trigger('click')
    await vi.waitFor(() => expect(wrapper.find('[data-testid="tailscale-remove"]').exists()).toBe(true))
    expect(save.mock.calls[0]![0].tun).toEqual(original.tun)
    expect(save.mock.calls[0]![0].system_proxy).toEqual({ ...original.system_proxy, tailscale_bypass: '100.80.0.1' })
    expect(normalizeSnapshot(store.snapshot.value).settings.system_proxy.tailscale_bypass).toBe('100.80.0.1')
    await wrapper.get('[data-testid="tailscale-remove"]').trigger('click')
    await vi.waitFor(() => expect(store.snapshot.value.settings.system_proxy.tailscale_bypass || '').toBe(''))
    expect(store.snapshot.value.settings.system_proxy.bypass).toEqual(original.system_proxy.bypass)
  })

  it('shows the server TUN target and leaves the browser proxy alone', async () => {
    const { wrapper } = await setup('linux', true)
    await wrapper.get('[data-value="network"]').trigger('click')
    expect(wrapper.text()).toContain('fd7a:115c:a1e0::/48')
    expect(wrapper.text()).toContain('100.64.0.0/10')
    expect(wrapper.text()).not.toContain('系统代理')
  })

  it.each(['android', 'ios'])('shows VPN handoff instructions on %s', async os => {
    const { wrapper, save } = await setup(os)
    await flushPromises()
    expect(wrapper.text()).toContain('一个 VPN')
    expect(wrapper.find('[data-testid="tailscale-apply"]').exists()).toBe(false)
    expect(save).not.toHaveBeenCalled()
  })

  it('recognizes a serverless outbound and keeps other endpoint validation', () => {
    const yaml = 'type: tailscale\nhostname: office'
    expect(looksLikeCustomNodeInput(yaml)).toBe(true)
    const item = { name: 'Office', protocol: 'tailscale', raw_yaml: yaml }
    expect(normalizeParseNodesResult({ parsed: [item, { ...item, protocol: 'http' }] }).parsed).toMatchObject([item])
    for (const term of ['Tailscale', 'MagicDNS', 'tailnet']) {
      expect(searchSettings(term, { android: false, mac: true, windows: false, linux: false }).some(entry => entry.id === 'tailscale')).toBe(true)
    }
  })
})
