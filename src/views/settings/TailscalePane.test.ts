import { flushPromises, mount } from '@vue/test-utils'
import { computed, ref } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../../lib/demo'
import { looksLikeCustomNodeInput } from '../../lib/links'
import { searchSettings } from '../../lib/settings/catalog'
import { createStore, STORE } from '../../lib/store'
import { normalizeParseNodesResult, normalizeSnapshot } from '../../lib/types'
import { WEB_SESSION } from '../../lib/webSession'
import TailscalePane from './TailscalePane.vue'

const cleanups: Array<() => void> = []
afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  vi.restoreAllMocks()
  localStorage.clear()
})

async function setup(os = 'macos', server = false, mode: 'outbound' | 'client' = 'outbound') {
  const backend = createDemoBackend({ os, platform: os === 'android' ? 'android' : 'desktop' })
  const store = createStore(backend)
  await store.start()
  const save = vi.spyOn(backend, 'saveSettings')
  const wrapper = mount(TailscalePane, {
    attachTo: document.body,
    global: {
      provide: {
        [STORE]: store,
        [WEB_SESSION]: { isServerMode: computed(() => server), loggingOut: ref(false) },
      },
      stubs: { teleport: true },
    },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  if (mode === 'client') {
    await wrapper.get('[data-testid="tailscale-mode-switch"] [data-value="client"]').trigger('click')
    await flushPromises()
  }
  return { backend, store, save, wrapper }
}

describe('TailscalePane workspace (R1, R3, R4)', () => {
  it('previews, applies and removes one coexistence peer without altering original bypass or tun lists', async () => {
    const { store, save, wrapper } = await setup('macos', false, 'client')
    const original = store.snapshot.value.settings
    const peer = wrapper.get('[data-testid="tailscale-peer"]')
    const apply = wrapper.get('[data-testid="tailscale-apply"]')
    for (const invalid of ['100.63.0.1', '100.128.0.1', '100.64.0.256', '100.64.0.01', '100.64.0.0/10', '100.64.0.1;*']) {
      await peer.setValue(invalid)
      expect(apply.attributes('disabled')).toBeDefined()
    }
    await peer.setValue('100.80.0.1')
    expect(wrapper.get('[data-testid="tailscale-bypass-preview"]').text()).toContain('100.80.0.1/32')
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

  it('shows server TUN coexistence target and hides system proxy details in router panel mode', async () => {
    const { wrapper } = await setup('linux', true, 'client')
    await wrapper.get('[data-testid="tailscale-bypass-scope"] [data-value="network"]').trigger('click')
    const preview = wrapper.get('[data-testid="tailscale-bypass-preview"]').text()
    expect(preview).toContain('fd7a:115c:a1e0::/48')
    expect(preview).toContain('100.64.0.0/10')
    expect(preview).not.toContain('系统代理')
  })

  it.each(['android', 'ios'])('shows single-VPN platform guidance without submit buttons on %s', async (os) => {
    const { wrapper, save } = await setup(os, false, 'client')
    await flushPromises()
    expect(wrapper.get('[data-testid="tailscale-platform-guide"]').text()).toContain('一个 VPN')
    expect(wrapper.find('[data-testid="tailscale-apply"]').exists()).toBe(false)
    expect(save).not.toHaveBeenCalled()
  })

  it('shows macOS Packet Tunnel guidance without coexistence submit controls', async () => {
    const { store, wrapper } = await setup('macos', false, 'client')
    store.snapshot.value = { ...store.snapshot.value, packet_tunnel: true }
    await flushPromises()
    expect(wrapper.get('[data-testid="tailscale-platform-guide"]').text()).toContain('macOS 系统 VPN')
    expect(wrapper.find('[data-testid="tailscale-apply"]').exists()).toBe(false)
  })

  it('copies a key-free template on mobile and adds a keyless Rust node once without changing overlay or starting login', async () => {
    const { store, wrapper } = await setup('ios', false, 'outbound')
    const copy = vi.spyOn(store, 'copyText')
    await wrapper.get('[data-testid="tailscale-copy-template"]').trigger('click')
    const yaml = copy.mock.calls[0]![0]
    expect(yaml).toContain('auth-key: ""')
    expect(yaml).toContain('type: tailscale')

    await store.setEngine('rust')
    await flushPromises()
    const login = vi.spyOn(store, 'tailscaleLogin')
    const overlay = store.customNodes.value.overlay_enabled
    const button = wrapper.get('[data-testid="tailscale-add"]')
    await button.trigger('click')
    await button.trigger('click')
    await vi.waitFor(() =>
      expect(store.customNodes.value.nodes.filter((node) => node.protocol === 'tailscale')).toHaveLength(1),
    )
    expect(wrapper.find('[data-testid="tailscale-add"]').exists()).toBe(false)
    expect(store.customNodes.value.overlay_enabled).toBe(overlay)
    expect(login).not.toHaveBeenCalled()
  })

  it('detects overlap between built-in Tailscale node and coexistence bypass and clears bypass in one click', async () => {
    const { store, wrapper } = await setup('macos', false, 'outbound')
    const originalBypass = [...store.snapshot.value.settings.system_proxy.bypass]
    await store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: 'network' },
    })
    await store.importCustomNodes('name: Office\ntype: tailscale\nhostname: billow\nudp: true')
    await flushPromises()

    expect(wrapper.find('[data-testid="tailscale-conflict-banner"]').exists()).toBe(true)
    await wrapper.get('[data-testid="tailscale-clear-conflict"]').trigger('click')
    await vi.waitFor(() => expect(store.snapshot.value.settings.system_proxy.tailscale_bypass || '').toBe(''))
    expect(wrapper.find('[data-testid="tailscale-conflict-banner"]').exists()).toBe(false)
    expect(store.snapshot.value.settings.system_proxy.bypass).toEqual(originalBypass)
  })

  async function setupRustOnline(server = false, withAuthKey = true) {
    const ctx = await setup('macos', server, 'outbound')
    await ctx.store.setEngine('rust')
    const yaml = withAuthKey
      ? 'name: Office\ntype: tailscale\nhostname: billow-dev\nauth-key: tskey-auth-demo\nudp: true\naccept-routes: true'
      : 'name: Office\ntype: tailscale\nhostname: billow-dev\nudp: true'
    await ctx.store.importCustomNodes(yaml)
    await ctx.store.setCustomNodesOverlay(true)
    await ctx.store.connect()
    await flushPromises()
    return ctx
  }

  it('requires a user gesture for each native login step, validates HTTPS origin, and clears state on profile changes', async () => {
    const { wrapper, store } = await setupRustOnline(false, false)
    const request = vi.spyOn(store, 'tailscaleLogin')
    const origin = 'https://login.tailscale.com'
    expect(request).not.toHaveBeenCalled()

    await wrapper.get('[data-testid="tailscale-start"]').trigger('click')
    await flushPromises()
    expect(request).toHaveBeenCalledWith('Office', false, undefined)
    expect(wrapper.get('[data-testid="tailscale-login-origin"]').text()).toBe(origin)

    await wrapper.get('[data-testid="tailscale-open"]').trigger('click')
    await flushPromises()
    expect(request).toHaveBeenLastCalledWith('Office', false, origin)

    await wrapper.get('[data-testid="tailscale-check"]').trigger('click')
    await vi.waitFor(() => expect(wrapper.get('[data-testid="tailscale-overview-badge"]').text()).toBe('已在线'))

    store.snapshot.value = { ...store.snapshot.value, active_id: 'another-profile' }
    await flushPromises()
    expect(wrapper.find('[data-testid="tailscale-login-origin"]').exists()).toBe(false)
  })

  it('opens confirmed HTTPS auth_url only on click in router mode and rejects javascript: URLs without leaking tokens', async () => {
    const { wrapper, store } = await setupRustOnline(true, false)
    const request = vi.spyOn(store, 'tailscaleLogin')
    const open = vi.spyOn(window, 'open').mockReturnValue(null)
    const origin = 'https://control.example.org'
    const link = `${origin}/register/private`
    request
      .mockResolvedValueOnce({ status: 'pending', origin, auth_url: 'javascript:alert(1)' })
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

  it('ignores a late login response after switching away to coexistence mode', async () => {
    const { wrapper, store } = await setupRustOnline(false, false)
    const request = vi.spyOn(store, 'tailscaleLogin')
    let resolve!: () => void
    request.mockImplementationOnce(
      () =>
        new Promise((done) => {
          resolve = () => done({ status: 'pending', origin: 'https://stale.example.org' })
        }),
    )
    await wrapper.get('[data-testid="tailscale-start"]').trigger('click')
    await wrapper.get('[data-testid="tailscale-mode-switch"] [data-value="client"]').trigger('click')
    resolve()
    await flushPromises()
    await wrapper.get('[data-testid="tailscale-mode-switch"] [data-value="outbound"]').trigger('click')
    await flushPromises()
    expect(wrapper.text()).not.toContain('stale.example.org')
    expect(wrapper.get('[data-testid="tailscale-start"]').attributes('disabled')).toBeUndefined()
  })

  it('displays live Rust self status, filters peers, copies IPs, toggles exit node, runs in-place ping, and resets identity after secondary confirmation', async () => {
    const { wrapper, store } = await setupRustOnline(false, true)
    await vi.waitFor(() => expect(wrapper.get('[data-testid="tailscale-phase"]').text()).toBe('已在线'))

    // Self status details
    const selfSection = wrapper.get('[data-testid="tailscale-self-status"]')
    expect(selfSection.text()).toContain('100.64.0.10')
    expect(selfSection.text()).toContain('billow-dev.taildemo.ts.net')
    expect(selfSection.text()).toContain('Hong Kong')

    // Copy self IP
    const copySpy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    await wrapper.get('[data-testid="tailscale-self-ip"]').trigger('click')
    expect(copySpy).toHaveBeenCalledWith('100.64.0.10', expect.any(String))

    // Peer list & path badges
    expect(wrapper.findAll('[data-testid="tailscale-peer-row"]')).toHaveLength(4)
    expect(wrapper.get('[data-peer="office-nas"] [data-testid="tailscale-peer-path"]').text()).toBe('局域网直连')
    expect(wrapper.get('[data-peer="tokyo-exit"] [data-testid="tailscale-peer-path"]').text()).toBe('P2P 直连')
    expect(wrapper.get('[data-peer="home-mac"] [data-testid="tailscale-peer-path"]').text()).toBe('DERP 中继')

    // Filter by exit nodes & search
    await wrapper.get('[data-testid="tailscale-peer-filter"] [data-value="exit"]').trigger('click')
    expect(wrapper.findAll('[data-testid="tailscale-peer-row"]')).toHaveLength(1)
    expect(wrapper.get('[data-testid="tailscale-peer-row"]').attributes('data-peer')).toBe('tokyo-exit')

    // Set tokyo-exit as active exit node in place
    await wrapper.get('[data-peer-exit="tokyo-exit"]').trigger('click')
    await vi.waitFor(() => expect(wrapper.get('[data-peer-exit="tokyo-exit"]').text()).toBe('取消出口'))
    expect(wrapper.get('[data-testid="tailscale-self-status"]').text()).toContain('tokyo-exit')

    // Clear filter and search for office-nas
    await wrapper.get('[data-testid="tailscale-peer-filter"] [data-value="all"]').trigger('click')
    await wrapper.get('[data-testid="tailscale-peer-search"]').setValue('10.10.0.0/24')
    expect(wrapper.findAll('[data-testid="tailscale-peer-row"]')).toHaveLength(1)
    expect(wrapper.get('[data-testid="tailscale-peer-row"]').attributes('data-peer')).toBe('office-nas')

    // In-place ping: reachable peer
    await wrapper.get('[data-peer-ping="office-nas"]').trigger('click')
    await vi.waitFor(() => expect(wrapper.find('[data-testid="tailscale-ping-result"]').exists()).toBe(true))
    expect(wrapper.get('[data-testid="tailscale-ping-result"]').text()).toContain('100.64.0.21')
    expect(wrapper.get('[data-testid="tailscale-ping-result"]').text()).toContain('局域网直连')

    // Manual ping: offline peer -> clear failure message
    await wrapper.get('[data-testid="tailscale-ping-input"]').setValue('backup-box')
    await wrapper.get('[data-testid="tailscale-ping-submit"]').trigger('submit')
    await vi.waitFor(() => expect(wrapper.find('[data-testid="tailscale-ping-error"]').exists()).toBe(true))
    expect(wrapper.get('[data-testid="tailscale-ping-error"]').text()).toContain('离线')

    // Logout & reset identity requires secondary confirmation
    const logoutSpy = vi.spyOn(store, 'tailscaleLogout')
    await wrapper.get('[data-testid="tailscale-logout-open"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="tailscale-logout-modal"]').exists()).toBe(true)
    expect(logoutSpy).not.toHaveBeenCalled()

    await wrapper.get('[data-testid="tailscale-logout-confirm"]').trigger('click')
    await vi.waitFor(() => expect(logoutSpy).toHaveBeenCalledWith('Office'))
    await vi.waitFor(() => expect(wrapper.get('[data-testid="tailscale-phase"]').text()).toBe('未授权'))
  })

  it('orchestrates managed Tailnet routing & MagicDNS with approved subnet quick-select, rule preview and one-click fix', async () => {
    const { wrapper, store } = await setupRustOnline(false, true)
    await vi.waitFor(() => expect(wrapper.get('[data-testid="tailscale-phase"]').text()).toBe('已在线'))

    // Enable managed routing
    await wrapper.get('[data-testid="tailscale-routing-toggle"]').trigger('click')
    await vi.waitFor(() => expect(store.snapshot.value.settings.tailscale_routing.enabled).toBe(true))
    expect(wrapper.get('[data-testid="tailscale-routing-status"]').text()).toContain('托管分流已生效')
    expect(wrapper.get('[data-testid="tailscale-routing-preview"]').text()).toContain('IP-CIDR,100.64.0.0/10,Office,no-resolve')
    expect(wrapper.get('[data-testid="tailscale-routing-preview"]').text()).toContain('+.ts.net -> tailscale://Office')

    // Quick-toggle peer-advertised approved subnet route
    const subnetChip = wrapper.get('[data-subnet="10.10.0.0/24"]')
    await subnetChip.trigger('click')
    await vi.waitFor(() => expect(store.snapshot.value.settings.tailscale_routing.routes).toContain('10.10.0.0/24'))
    expect(wrapper.get('[data-testid="tailscale-routing-preview"]').text()).toContain('IP-CIDR,10.10.0.0/24,Office,no-resolve')

    // Fill detected Tailnet domain in one click
    await wrapper.get('[data-testid="tailscale-fill-domain"]').trigger('click')
    await vi.waitFor(() => expect(store.snapshot.value.settings.tailscale_routing.tailnet_domain).toBe('taildemo.ts.net'))
    expect(wrapper.get('[data-testid="tailscale-routing-preview"]').text()).toContain('+.taildemo.ts.net -> tailscale://Office')

    // Disable overlay -> routing state reports inactive_node_missing with one-click overlay fix
    await store.setCustomNodesOverlay(false)
    await flushPromises()
    expect(wrapper.get('[data-testid="tailscale-routing-status"]').text()).toContain('自建节点叠加')
    await wrapper.get('[data-testid="tailscale-routing-fix"]').trigger('click')
    await vi.waitFor(() => expect(store.snapshot.value.custom_nodes.overlay_enabled).toBe(true))
    expect(wrapper.get('[data-testid="tailscale-routing-status"]').text()).toContain('托管分流已生效')
  })

  it('shows clear Mihomo differences while keeping node editing, managed routing and coexistence available', async () => {
    const { wrapper, store } = await setup('macos', false, 'outbound')
    await store.setEngine('mihomo')
    await store.importCustomNodes('name: Office\ntype: tailscale\nhostname: billow\nauth-key: tskey-secret\nudp: true')
    await store.setCustomNodesOverlay(true)
    await flushPromises()

    expect(wrapper.find('[data-testid="tailscale-mihomo-notice"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="tailscale-login"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="tailscale-peers-section"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="tailscale-routing-section"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="tailscale-edit-node"]').exists()).toBe(true)

    // Opening in-place visual editor works directly from TailscalePane
    await wrapper.get('[data-testid="tailscale-edit-node"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="custom-node-simple-form"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="custom-node-ts-hostname"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="custom-node-ts-auth-key"]').exists()).toBe(true)
  })

  it('recognizes serverless outbound YAML and indexes Tailscale keywords in settings search', () => {
    const yaml = 'type: tailscale\nhostname: office'
    expect(looksLikeCustomNodeInput(yaml)).toBe(true)
    const item = { name: 'Office', protocol: 'tailscale', raw_yaml: yaml }
    expect(normalizeParseNodesResult({ parsed: [item, { ...item, protocol: 'http' }] }).parsed).toMatchObject([item])
    for (const term of ['Tailscale', 'MagicDNS', 'tailnet']) {
      expect(
        searchSettings(term, { android: false, mac: true, windows: false, linux: false }).some(
          (entry) => entry.id === 'tailscale',
        ),
      ).toBe(true)
    }
  })
})
