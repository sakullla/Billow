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
  vi.restoreAllMocks()
  localStorage.clear()
})

async function setup(os: string, server = false, client = true) {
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
  if (client) await wrapper.get('[data-value="client"]').trigger('click')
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

  it('offers a key-free outbound template on mobile', async () => {
    const { store, wrapper } = await setup('ios', false, false)
    const copy = vi.spyOn(store, 'copyText')
    await wrapper.get('[data-testid="tailscale-copy-template"]').trigger('click')
    const yaml = copy.mock.calls[0]![0]
    expect(yaml).toContain('auth-key: ""')
    expect(yaml).toContain('type: tailscale')
    expect(wrapper.get('.tail-template').text()).toBe(yaml)
    expect(wrapper.find('[data-testid="tailscale-apply"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('MagicDNS')
  })

  it('adds a keyless Rust node once without changing the overlay or starting a login', async () => {
    const { store, wrapper } = await setup('macos', false, false)
    await store.setEngine('rust')
    await flushPromises()
    const login = vi.spyOn(store, 'tailscaleLogin')
    const overlay = store.customNodes.value.overlay_enabled
    const button = wrapper.get('[data-testid="tailscale-add"]')
    await button.trigger('click')
    await button.trigger('click')
    await vi.waitFor(() => expect(store.customNodes.value.nodes.filter(node => node.protocol === 'tailscale')).toHaveLength(1))
    expect(wrapper.find('[data-testid="tailscale-add"]').exists()).toBe(false)
    expect(store.customNodes.value.overlay_enabled).toBe(overlay)
    expect(login).not.toHaveBeenCalled()
  })

  async function loginGuide(server = false) {
    const { store, wrapper } = await setup('macos', server, false)
    store.snapshot.value = {
      ...store.snapshot.value, running_engine: 'rust', kernel_running: true,
      node_catalog: [{
        name: 'Group', kind: 'manual', now: 'Office', sort: '', group_type: 'select', icon: null,
        nodes: [{ name: 'Office', node_type: 'Tailscale', selected: true, delay_ms: null, failed: false, tags: [] }],
      }],
    }
    await flushPromises()
    return { store, wrapper, request: vi.spyOn(store, 'tailscaleLogin') }
  }

  it('requires a user gesture for each native login step and clears state on profile changes', async () => {
    const { wrapper, store, request } = await loginGuide()
    const origin = 'https://login.tailscale.com'
    expect(request).not.toHaveBeenCalled()
    await wrapper.get('[data-testid="tailscale-start"]').trigger('click')
    await flushPromises()
    expect(request).toHaveBeenCalledWith('Office', false, undefined)
    expect(wrapper.text()).toContain(origin)
    await wrapper.get('[data-testid="tailscale-open"]').trigger('click')
    await flushPromises()
    expect(request).toHaveBeenLastCalledWith('Office', false, origin)
    await wrapper.get('[data-testid="tailscale-check"]').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('设备已获授权')
    expect(wrapper.text()).not.toContain(origin)
    store.snapshot.value = { ...store.snapshot.value, active_id: 'another-profile' }
    await flushPromises()
    expect(wrapper.find('[data-testid="tailscale-start"]').exists()).toBe(true)
  })

  it('opens the confirmed HTTPS URL only on click in the router panel', async () => {
    const { wrapper, request } = await loginGuide(true)
    const open = vi.spyOn(window, 'open').mockReturnValue(null)
    const origin = 'https://control.example.org'
    const link = origin + '/register/private'
    request.mockResolvedValueOnce({ status: 'pending', origin, auth_url: 'javascript:alert(1)' })
      .mockResolvedValueOnce({ status: 'pending', origin, auth_url: link })
    await wrapper.get('[data-testid="tailscale-start"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="tailscale-open"]').exists()).toBe(false)
    await wrapper.get('[data-testid="tailscale-start"]').trigger('click')
    await flushPromises()
    expect(wrapper.html()).not.toContain('/register/private')
    expect(open).not.toHaveBeenCalled()
    await wrapper.get('[data-testid="tailscale-open"]').trigger('click')
    expect(open).toHaveBeenCalledWith(link, '_blank', 'noopener,noreferrer')
  })

  it('ignores a late response after leaving the node guide', async () => {
    const { wrapper, request } = await loginGuide()
    let resolve!: () => void
    request.mockImplementationOnce(() => new Promise(done => {
      resolve = () => done({ status: 'pending', origin: 'https://stale.example.org' })
    }))
    await wrapper.get('[data-testid="tailscale-start"]').trigger('click')
    await wrapper.get('[data-value="client"]').trigger('click')
    resolve()
    await flushPromises()
    await wrapper.get('[data-value="outbound"]').trigger('click')
    expect(wrapper.text()).not.toContain('stale.example.org')
    expect(wrapper.get('[data-testid="tailscale-start"]').attributes('disabled')).toBeUndefined()
  })

  it('imports the same Tailscale YAML after switching to the Rust engine', async () => {
    const backend = createDemoBackend({ os: 'macos', platform: 'desktop' })
    const yaml = 'name: Office\ntype: tailscale\nhostname: billow\nauth-key: tskey-test\nudp: true'
    const expected = await backend.previewCustomNodesImport(yaml)
    await backend.setEngine('rust')
    const preview = await backend.previewCustomNodesImport(yaml)
    expect(preview).toEqual(expected)
    expect(preview.parsed[0]?.protocol).toBe('tailscale')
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
