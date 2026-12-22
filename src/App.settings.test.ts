import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import { SETTINGS_CATEGORIES, SETTINGS_INDEX, SETTINGS_PANES, searchSettings } from './lib/settings/catalog'
import type { Store } from './lib/store'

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
  const desktop = { android: false, windows: true, linux: false, mac: false }
  const android = { android: true, windows: false, linux: false, mac: false }

  it('indexes every row under a pane that exists, and shows every pane on some page', () => {
    const ids = new Set(SETTINGS_PANES.map((pane) => pane.id))
    expect(SETTINGS_CATEGORIES.map((category) => category.id)).toEqual([
      'general', 'proxy', 'network', 'tailscale', 'kernel',
    ])
    expect(new Set(SETTINGS_CATEGORIES.flatMap((category) => category.panes))).toEqual(ids)
    for (const entry of SETTINGS_INDEX) expect(ids.has(entry.tab)).toBe(true)
    expect(new Set(SETTINGS_INDEX.map((entry) => entry.id)).size).toBe(SETTINGS_INDEX.length)
  })

  it('matches titles, mihomo keys and English words, and hides rows the platform lacks', () => {
    expect(searchSettings('mtu', desktop).map((entry) => entry.id)).toContain('tun-mtu')
    expect(searchSettings('enhanced-mode', desktop).map((entry) => entry.id)).toEqual(['dns-mode'])
    expect(searchSettings('端口', desktop).map((entry) => entry.id)).toContain('mixed-port')
    expect(searchSettings('配色', desktop).map((entry) => entry.id)).toContain('palette')
    expect(searchSettings('bypass', android)).toEqual([])
    expect(searchSettings('uwp', { ...desktop, windows: false })).toEqual([])
    expect(searchSettings('服务模式', desktop).map((entry) => entry.id)).toContain('win-service')
    expect(searchSettings('服务模式', { ...desktop, windows: false }).map((entry) => entry.id)).not.toContain('win-service')
    expect(searchSettings('wifi', desktop).map((entry) => entry.id)).toContain('wifi-scene')
    expect(searchSettings('webdav', desktop).map((entry) => entry.id)).toContain('webdav-auto-sync')
    expect(searchSettings('数据目录', desktop).map((entry) => entry.id)).toContain('data-dir')
  })
})

describe('settings page', () => {
  it('uses single-color icons for desktop navigation and power while retaining accessible labels', async () => {
    const { wrapper } = await mountApp()
    expect(wrapper.findAll('.sidebar .nav-item .nav-icon')).toHaveLength(8)
    expect(wrapper.get('.sidebar [aria-current="page"]').text()).toContain('首页')
    expect(wrapper.get('[data-testid="side-power"]').attributes('aria-label')).toBe('连接')
    for (const action of ['side-power', 'power']) {
      const icon = wrapper.get(`[data-testid="${action}"] .icon`)
      expect(icon.attributes('aria-hidden')).toBe('true')
      expect(icon.attributes('stroke')).toBe('currentColor')
      expect(icon.find('path[stroke]').exists()).toBe(false)
      expect(icon.findAll('path')).toHaveLength(2)
    }
  })

  it('shows the active connection count and About license on iOS without Android app controls', async () => {
    const { wrapper } = await mountApp({ os: 'ios' }, 390)
    const store = storeOf(wrapper)
    store.snapshot.value = { ...store.snapshot.value, packet_session_state: 'connected', connected: true, connection_total: 12 }
    store.go('settings')
    await flushPromises()
    expect(wrapper.find('[data-testid="open-apps"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="open-tools"] .srow-value').text()).toBe('12 个活动连接')
    await wrapper.get('[data-testid="open-kernel"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="subtab-about"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="settings-about"]').text()).toContain('GPL-3.0')
  })

  it('keeps desktop window controls when the system login item status is unavailable', async () => {
    const { wrapper } = await mountApp({ os: 'macos' })
    const store = storeOf(wrapper)
    store.app.value = { ...store.app.value!, autostart: null }
    store.go('settings')
    await flushPromises()
    expect(wrapper.find('[data-setting="autostart"]').exists()).toBe(false)
    expect(wrapper.find('[data-setting="close-to-tray"]').exists()).toBe(true)
  })

  it('opens on 通用 with a 4-tab default single-row category bar, and switches consolidated multi-pane categories cleanly', async () => {
    const { wrapper } = await mountApp()
    storeOf(wrapper).go('settings')
    await flushPromises()
    expect(wrapper.find('.settings-source-list').exists()).toBe(false)
    expect(wrapper.find('.settings-category-head').exists()).toBe(false)
    const tabs = wrapper.find('[data-testid="settings-tabs"]')
    expect(tabs.classes()).toContain('settings-nav-bar')
    expect(tabs.findAll('.settings-tab').map((item) => item.text())).toEqual([
      '通用', '代理与接管', '网络与节点', '系统与关于',
    ])
    expect(tabs.find('[aria-current="page"]').attributes('data-value')).toBe('general')
    expect(wrapper.find('[data-testid="subtab-general"]').attributes('aria-selected')).toBe('true')
    await wrapper.find('[data-testid="subtab-appearance"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-pane="appearance"]').exists()).toBe(true)
    await wrapper.find('[data-testid="subtab-stats"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-pane="stats"]').exists()).toBe(true)
    await tabs.find('[data-value="proxy"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-proxy"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-testid="proxy-settings"]').exists()).toBe(true)
    await wrapper.find('[data-testid="subtab-tun"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-tun"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-testid="tun-settings"]').exists()).toBe(true)
    await tabs.find('[data-value="network"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-network"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-pane="network"] [data-testid="mixed-port-input"]').exists()).toBe(true)
    await wrapper.find('[data-testid="subtab-dns"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-dns"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-pane="dns"] [data-testid="dns-settings"]').exists()).toBe(true)
    await wrapper.find('[data-testid="subtab-nodes"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-nodes"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-pane="nodes"] [data-setting="test-url"]').exists()).toBe(true)
    await tabs.find('[data-value="kernel"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-kernel"]').attributes('aria-selected')).toBe('true')
    await wrapper.find('[data-testid="subtab-backup"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-backup"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-pane="backup"]').exists()).toBe(true)
    await wrapper.find('[data-testid="subtab-about"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="subtab-about"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-pane="about"]').exists()).toBe(true)
  })

  it('redirects palette Tailscale jump to the feature toggle when off, and reaches Tailscale in two levels once enabled (R6, R8)', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)
    // Default off: palette jump lands on General -> Features and highlights tailscale-feature.
    await wrapper.get('[data-testid="open-palette"]').trigger('click')
    await settle(100)
    const item = document.body.querySelector<HTMLElement>('[data-command="setting:tailscale"]')
    expect(item).not.toBeNull()
    item!.click()
    await settle(100)
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('general')
    expect(wrapper.find('[data-testid="open-tailscale"]').exists()).toBe(false)
    expect(wrapper.get('[data-setting="tailscale-feature"]').classes()).toContain('srow-flash')

    // Enable Tailscale toggle -> 5th desktop tab appears and palette opens Tailscale workspace in two levels.
    await wrapper.get('[data-testid="tailscale-feature-toggle"]').trigger('click')
    await settle(100)
    expect(wrapper.find('[data-testid="open-tailscale"]').exists()).toBe(true)
    await wrapper.get('[data-testid="open-palette"]').trigger('click')
    await settle(100)
    document.body.querySelector<HTMLElement>('[data-command="setting:tailscale"]')!.click()
    await settle(100)
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('tailscale')
    expect(wrapper.get('[data-testid="open-tailscale"]').attributes('aria-current')).toBe('page')
    expect(wrapper.find('[data-testid="settings-subtabs"]').exists()).toBe(false)
    expect(wrapper.find('[data-pane="tailscale"] [data-testid="tailscale-workspace"]').exists()).toBe(true)
  })

  it('hides Tailscale on the phone settings root by default and shows its stage label once enabled', async () => {
    const { wrapper } = await mountApp({ platform: 'android' }, 390)
    const store = storeOf(wrapper)
    store.go('settings')
    await flushPromises()
    expect(wrapper.find('[data-testid="open-tailscale"]').exists()).toBe(false)

    await store.setTailscaleFeatureEnabled(true, { silent: true })
    await flushPromises()
    const row = wrapper.get('[data-testid="open-tailscale"]')
    expect(row.find('.srow-value').text()).toBe('未配置')
    await row.trigger('click')
    await flushPromises()
    expect(wrapper.get('.settings-subhead h1').text()).toBe('Tailscale')
    expect(wrapper.find('[data-testid="settings-subtabs"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="tailscale-workspace"]').exists()).toBe(true)
  })

  it('finds a folded row by search and opens its group to show it', async () => {
    const { wrapper } = await mountApp()
    storeOf(wrapper).go('settings')
    await flushPromises()
    const search = wrapper.find('[data-testid="settings-search"]')
    await search.setValue('mtu')
    expect(wrapper.find('[data-testid="settings-results"] [data-result="tun-mtu"]').exists()).toBe(true)

    await search.trigger('keydown', { key: 'Enter' })
    await settle(100)
    const store = storeOf(wrapper)
    expect(store.settingsTab.value).toBe('tun')
    expect((search.element as HTMLInputElement).value).toBe('')
    const row = wrapper.find('[data-setting="tun-mtu"]')
    expect(row.classes()).toContain('srow-flash')
    expect((row.element.closest('details') as HTMLDetailsElement).open).toBe(true)
    expect(store.settingsFocus.value).toBeNull()
  })

  it('says so when nothing matches, and Escape clears the query', async () => {
    const { wrapper } = await mountApp()
    storeOf(wrapper).go('settings')
    await flushPromises()
    const search = wrapper.find('[data-testid="settings-search"]')
    await search.setValue('zzzz')
    expect(wrapper.find('.settings-pane-head').text()).toContain('没有找到“zzzz”相关的设置')
    expect(wrapper.find('[data-testid="clear-settings-search"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="reset-settings-search"]').exists()).toBe(true)
    await search.trigger('keydown', { key: 'Escape' })
    expect((search.element as HTMLInputElement).value).toBe('')
    expect(wrapper.find('[data-testid="settings-results"]').exists()).toBe(false)
  })

  it('highlights search matches and shows live status badges on System Proxy / TUN sub-tabs', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)
    store.go('settings')
    await flushPromises()

    const search = wrapper.find('[data-testid="settings-search"]')
    await search.setValue('端口')
    await flushPromises()
    expect(wrapper.find('[data-testid="settings-results"] mark').text()).toBe('端口')
    await wrapper.find('[data-testid="clear-settings-search"]').trigger('click')
    await flushPromises()
    expect((search.element as HTMLInputElement).value).toBe('')

    await wrapper.find('[data-value="proxy"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="pane-status-proxy"]').text()).toBe('已关闭')
    expect(wrapper.find('[data-testid="pane-status-tun"]').text()).toBe('已关闭')
  })

  it('keeps proxy and TUN out of the Android list, with single per-app access and Tools & Diagnostics drill-down', async () => {
    const { wrapper } = await mountApp({ platform: 'android' }, 390)
    storeOf(wrapper).go('settings')
    await flushPromises()
    expect(wrapper.find('[data-testid="settings-overview"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="settings-tool-grid"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="settings-hub-switch"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="open-proxy"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="open-tun"]').exists()).toBe(false)
    expect(wrapper.findAll('[data-testid="open-apps"]')).toHaveLength(1)
    expect(wrapper.find('[data-testid="open-network"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="open-tools"]').exists()).toBe(true)
    expect(wrapper.findAll('.settings-root .nav-icon')).toHaveLength(5)
    expect(wrapper.findAll('.tabbar .nav-icon')).toHaveLength(4)
    expect(wrapper.find('[data-group="system"] [data-testid="open-tools"]').exists()).toBe(true)
    expect(wrapper.find('.settings-root').text().match(/工具与诊断/g)).toHaveLength(1)
    expect(wrapper.find('.settings-foot').exists()).toBe(false)
    // Three default mobile categories (Tailscale off) + per-app access row + Tools & Diagnostics entry, all clean single-line rows.
    expect(wrapper.findAll('.srow-cat')).toHaveLength(5)
    expect(wrapper.findAll('.settings-root .srow-cat .srow-desc')).toHaveLength(0)
    await wrapper.find('[data-testid="open-tools"]').trigger('click')
    await flushPromises()
    expect(wrapper.findAll('.settings-phone h1')).toHaveLength(1)
    expect(wrapper.find('.settings-subhead h1').text()).toBe('工具与诊断')
    expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="tool-grid"] [data-tool="apps"]').exists()).toBe(false)
    await wrapper.find('[data-testid="settings-back"]').trigger('click')
    await settle(50)
    expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(false)
    await wrapper.find('[data-testid="open-network"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-pane="network"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="subtab-dns"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="subtab-nodes"]').exists()).toBe(true)
  })

  it('switches color palettes immediately, persists them across restarts, and resets to default sapphire', async () => {
    const { wrapper, backend } = await mountApp()
    storeOf(wrapper).openSettings('appearance')
    storeOf(wrapper).go('settings')
    await flushPromises()

    const picker = wrapper.find('[data-testid="palette-picker"]')
    expect(picker.exists()).toBe(true)
    expect(picker.findAll('.palette-chip').map((chip) => chip.attributes('data-value'))).toEqual([
      'sapphire',
      'teal',
      'indigo',
      'terracotta',
      'berry',
      'graphite',
    ])
    expect(document.documentElement.getAttribute('data-palette')).toBeNull()

    await picker.find('[data-value="indigo"]').trigger('click')
    await flushPromises()
    expect(document.documentElement.getAttribute('data-palette')).toBe('indigo')
    expect(picker.find('[data-value="indigo"]').attributes('aria-checked')).toBe('true')

    // Persists through backend shell state on restart
    wrapper.unmount()
    mounted.splice(0, mounted.length)
    document.documentElement.removeAttribute('data-palette')
    const restarted = mount(App, { props: { backend, width: 1200 }, attachTo: document.body })
    mounted.push(restarted)
    await settle(50)
    expect(document.documentElement.getAttribute('data-palette')).toBe('indigo')

    // Cycling palettes via store helper advances through the list and back to default sapphire
    const store = storeOf(restarted)
    expect(store.cyclePalette()).toBe('terracotta')
    expect(document.documentElement.getAttribute('data-palette')).toBe('terracotta')
    store.setPalette('sapphire')
    expect(document.documentElement.getAttribute('data-palette')).toBeNull()
  })

  it('moves through the horizontal settings category bar with arrow keys', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)
    store.go('settings')
    await flushPromises()

    const nav = wrapper.find('[data-testid="settings-tabs"]')
    const first = nav.find('[data-value="general"]').element as HTMLButtonElement
    first.focus()
    await nav.trigger('keydown', { key: 'ArrowRight' })
    expect(document.activeElement).toBe(nav.find('[data-value="proxy"]').element)
    await nav.trigger('keydown', { key: 'End' })
    expect(document.activeElement).toBe(nav.find('[data-value="kernel"]').element)
    // Focus alone does not switch the page; a click does.
    expect(store.settingsTab.value).not.toBe('kernel')
    await nav.find('[data-value="kernel"]').trigger('click')
    await flushPromises()
    expect(store.settingsTab.value).toBe('kernel')
  })

  it('R7: routes legacy openSettings("behavior", ...) into 网络与节点 -> 节点与测速 and expands collapsed advanced sections on search', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)

    // Legacy tab id 'behavior' resolves to the nodes sub-tab under network
    store.openSettings('behavior', 'test-url')
    await settle(100)
    expect(wrapper.find('[data-testid="settings-tabs"] [aria-current="page"]').attributes('data-value')).toBe('network')
    expect(wrapper.find('[data-testid="subtab-nodes"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.find('[data-pane="nodes"]').exists()).toBe(true)
    expect(wrapper.find('[data-setting="test-url"]').classes()).toContain('srow-flash')

    // Searching an advanced setting inside a collapsible SettingsSection auto-expands its ancestor <details>
    const search = wrapper.find('[data-testid="settings-search"]')
    await search.setValue('ipv6')
    await flushPromises()
    expect(wrapper.find('[data-testid="settings-results"] [data-result="ipv6"]').exists()).toBe(true)
    await search.trigger('keydown', { key: 'Enter' })
    await settle(100)
    const ipv6Row = wrapper.find('[data-setting="ipv6"]')
    expect(ipv6Row.classes()).toContain('srow-flash')
    expect((ipv6Row.element.closest('details') as HTMLDetailsElement).open).toBe(true)
  })
})
