import { flushPromises, mount } from '@vue/test-utils'
import { computed, ref } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../../lib/demo'
import { createStore, STORE } from '../../lib/store'
import { WEB_SESSION } from '../../lib/webSession'
import TailscaleGuide from './TailscaleGuide.vue'

const cleanups: Array<() => void> = []
afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  vi.restoreAllMocks()
  localStorage.clear()
})

async function setup(os = 'macos', server = false) {
  const backend = createDemoBackend({ os, platform: os === 'android' ? 'android' : 'desktop' })
  const store = createStore(backend)
  await store.start()
  const wrapper = mount(TailscaleGuide, {
    attachTo: document.body,
    global: {
      provide: {
        [STORE]: store,
        [WEB_SESSION]: { isServerMode: computed(() => server), loggingOut: ref(false) },
      },
    },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  return { store, wrapper }
}

describe('TailscaleGuide lightweight NetworkPane entry (R1)', () => {
  it('renders a lightweight jump row without any legacy modal and navigates to the Tailscale sub-tab when enabled', async () => {
    const { store, wrapper } = await setup('macos')
    const row = wrapper.get('[data-testid="open-tailscale-pane"]')
    expect(row.text()).toContain('Tailscale')
    expect(row.text()).toContain('未配置')
    expect(wrapper.find('[data-testid="tailscale-guide"]').exists()).toBe(false)

    // Default-off (R8): clicking redirects to General -> tailscale-feature toggle
    await row.trigger('click')
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('general')
    expect(store.settingsFocus.value).toBe('tailscale-feature')

    // When Tailscale feature is enabled, clicking navigates directly to the Tailscale workspace
    await store.setTailscaleFeatureEnabled(true, { silent: true })
    await flushPromises()
    await row.trigger('click')
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('tailscale')
  })

  it('reflects live status for coexistence rules and online Rust nodes', async () => {
    const { store, wrapper } = await setup('macos')
    await store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '100.80.12.34' },
    })
    await flushPromises()
    expect(wrapper.get('[data-testid="open-tailscale-pane"]').text()).toContain('共存中 · 100.80.12.34')

    // A rule conflict outranks other states, so clear the bypass before checking the live node stage.
    await store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '' },
    })
    await store.importCustomNodes('name: Office\ntype: tailscale\nhostname: billow\nudp: true')
    await store.setEngine('rust')
    store.snapshot.value = { ...store.snapshot.value, running_engine: 'rust', kernel_running: true }
    // Status cache empty right after a kernel start: unknown, never a false 未授权.
    store.tailscaleStatuses.value = {}
    await flushPromises()
    expect(wrapper.get('[data-testid="open-tailscale-pane"]').text()).toContain('待检查')
    expect(wrapper.get('[data-testid="open-tailscale-pane"]').text()).not.toContain('未授权')
    store.tailscaleStatuses.value = {
      Office: {
        phase: 'online',
        self_node: {
          hostname: 'billow',
          dns_name: 'billow.taildemo.ts.net.',
          tailnet: 'taildemo.ts.net',
          ips: ['100.64.0.10'],
          home_derp_id: 20,
          home_derp_code: 'hkg',
          home_derp_name: 'Hong Kong',
          key_expiry: null,
          via_dialer_proxy: false,
        },
        exit_node: { configured: null, active_peer_name: null, active_peer_ip: null, allow_lan_access: false },
        peers: [],
        last_error: null,
      },
    }
    await flushPromises()
    expect(wrapper.get('[data-testid="open-tailscale-pane"]').text()).toContain('已在线')
  })
})
