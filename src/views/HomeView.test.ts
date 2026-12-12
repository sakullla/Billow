import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import { createStore, STORE } from '../lib/store'
import HomeView from './HomeView.vue'

const cleanups: (() => void)[] = []

async function settle(ms = 800) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function mountHome(options: Parameters<typeof createDemoBackend>[0] = {}, compact = false) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const store = createStore(backend)
  const wrapper = mount(HomeView, {
    props: { compact },
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  store.start()
  await settle(80)
  return { wrapper, store, backend }
}

afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup())
  applyLocale('zh-CN')
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

describe('HomeView switch-gated Exit IP & Traffic Stats entries (R4, T9)', () => {
  it('hides traffic stats entries while traffic_history is off and shows a single non-duplicated entry when enabled', async () => {
    const { wrapper, store } = await mountHome()

    expect(store.connected.value).toBe(false)
    expect(store.app.value?.traffic_history).toBe(false)

    // Recording off + disconnected: no Home traffic stats entry.
    expect(wrapper.find('[data-testid="home-traffic-stats"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="open-traffic-stats"]').exists()).toBe(false)

    // Recording off + connected: still no topbar or chart-header stats entry.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    expect(wrapper.find('[data-testid="home-traffic-stats"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="open-traffic-stats"]').exists()).toBe(false)

    // Recording on + connected: only the chart header entry renders (no topbar duplicate).
    await store.setTrafficRecording(true)
    await flushPromises()
    expect(wrapper.find('[data-testid="home-traffic-stats"]').exists()).toBe(false)
    const chartBtn = wrapper.find('[data-testid="open-traffic-stats"]')
    expect(chartBtn.exists()).toBe(true)
    await chartBtn.trigger('click')
    await flushPromises()
    expect(store.trafficStatsOpen.value).toBe(true)
    store.trafficStatsOpen.value = false
    await flushPromises()

    // Recording on + disconnected: topbar entry appears and opens the dialog.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(800)
    expect(store.connected.value).toBe(false)
    const topBtn = wrapper.find('[data-testid="home-traffic-stats"]')
    expect(topBtn.exists()).toBe(true)
    expect(topBtn.text()).toContain('流量统计')
    expect(wrapper.find('[data-testid="open-traffic-stats"]').exists()).toBe(false)
    await topBtn.trigger('click')
    await flushPromises()
    expect(store.trafficStatsOpen.value).toBe(true)
  })

  it('hides the Exit IP card when auto_exit_ip is off and shows/auto-queries it only when enabled', async () => {
    const { wrapper, store, backend } = await mountHome()
    const exitSpy = vi.spyOn(backend, 'exitIp')

    // Offline + auto-query off -> card stays hidden and makes no request.
    expect(store.autoExitIp.value).toBe(false)
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)
    expect(exitSpy).not.toHaveBeenCalled()

    // Connect with auto-query off -> card stays hidden with zero background requests.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)
    expect(exitSpy).not.toHaveBeenCalled()

    // Enabling auto_exit_ip reveals the card and triggers lookup while connected.
    await store.setAutoExitIp(true)
    await settle(600)
    const card = () => wrapper.find('[data-testid="exit-ip-card"]')
    expect(card().exists()).toBe(true)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(card().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(card().find('[data-testid="exit-ip-stale"]').exists()).toBe(false)

    // Manual refresh handles failure by keeping previous IP, then recovers on retry.
    exitSpy.mockRejectedValueOnce(new Error('出口 IP 查询超时'))
    await card().find('[data-testid="exit-ip-refresh"]').trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(2)
    expect(card().find('[data-testid="exit-ip-error"]').text()).toContain('出口 IP 查询超时')
    expect(card().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')

    await card().find('[data-testid="exit-ip-refresh"]').trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(3)
    expect(card().find('[data-testid="exit-ip-error"]').exists()).toBe(false)

    // Disconnecting keeps the card visible with an offline note while auto_exit_ip stays enabled.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(800)
    expect(store.connected.value).toBe(false)
    expect(card().exists()).toBe(true)
    expect(card().find('[data-testid="exit-ip-offline"]').exists()).toBe(true)

    // Turning auto_exit_ip off hides the card again.
    await store.setAutoExitIp(false)
    await flushPromises()
    expect(card().exists()).toBe(false)
  })

  it('renders localized English labels for Exit IP and Traffic Stats when enabled', async () => {
    const { wrapper, store } = await mountHome({ systemLocale: 'en' })
    await store.setTrafficRecording(true)
    await store.setAutoExitIp(true)
    await flushPromises()

    expect(wrapper.find('[data-testid="home-traffic-stats"]').text()).toContain('Traffic stats')
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(true)

    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(wrapper.find('[data-testid="home-traffic-stats"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="open-traffic-stats"]').exists()).toBe(true)
    const card = wrapper.find('[data-testid="exit-ip-card"]')
    expect(card.exists()).toBe(true)
    expect(card.find('[data-testid="exit-ip-refresh"]').exists()).toBe(true)
  })
})

describe('HomeView T4 refinements (R1, R3, R4)', () => {
  it('shows standalone custom profile summary instead of empty profile warning in custom-only mode', async () => {
    const { wrapper, store } = await mountHome()
    store.snapshot.value = {
      ...store.snapshot.value,
      active_id: null,
      profiles: [],
      custom_profile_active: true,
      custom_nodes: {
        ...store.snapshot.value.custom_nodes,
        nodes: [
          {
            id: 'c1',
            name: 'HK-Custom',
            enabled: true,
            note: '',
            protocol: 'vless',
            raw_yaml: 'name: HK-Custom',
            dialer: { kind: 'direct' },
          },
        ],
      },
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="home-custom-profile-summary"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="profile-card"]').text()).not.toContain('还没有启用配置')
  })

  it('distinguishes bare-kernel state cleanly and avoids duplicating desktop takeover buttons', async () => {
    const { wrapper, store } = await mountHome()
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      system_proxy: false,
      tun: false,
      packet_tunnel: false,
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="status"]').text()).toBe('仅内核运行')
    expect(wrapper.find('[data-testid="takeover-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="hero-enable-proxy"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="hero-enable-tun"]').exists()).toBe(false)

    // Android has no desktop takeover card, so Hero retains the VPN action.
    const android = await mountHome({ platform: 'android' }, true)
    android.store.snapshot.value = {
      ...android.store.snapshot.value,
      connected: false,
      kernel_running: true,
      vpn: false,
    }
    await flushPromises()
    expect(android.wrapper.find('[data-testid="status"]').text()).toBe('仅内核运行')
    expect(android.wrapper.find('[data-testid="hero-enable-vpn"]').exists()).toBe(true)
  })

  it('respects pinned pickable groups in Hero primaryGroup, prioritizes GLOBAL in global mode, and uses pin icon', async () => {
    const { wrapper, store } = await mountHome()
    await wrapper.find('[data-testid="pin-group-自动选择"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="hero-node-pill"]').text()).toContain('自动选择')
    expect(wrapper.find('[data-testid="pin-group-自动选择"] svg path').attributes('d')).toContain('M12 17v5')
    expect(store.snapshot.value.node_catalog.some((g) => g.name === '自动选择')).toBe(true)

    // In global mode, GLOBAL takes priority over a pinned rule-mode group.
    store.snapshot.value = {
      ...store.snapshot.value,
      mode: 'global',
      node_catalog: [
        ...store.snapshot.value.node_catalog.filter((g) => g.name !== 'GLOBAL'),
        {
          name: 'GLOBAL',
          kind: 'manual',
          group_type: 'select',
          now: '香港 01',
          sort: 'default',
          pinnable: false,
          fixed: null,
          hidden: false,
          icon: null,
          nodes: [
            { name: '香港 01', node_type: 'ss', tags: [], selected: true, delay_ms: 42, failed: false },
          ],
        },
      ],
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="hero-node-pill"]').text()).toContain('GLOBAL')

    // If GLOBAL is absent in global mode, falls back cleanly to the first pickable (pinned) group.
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: store.snapshot.value.node_catalog.filter((g) => g.name !== 'GLOBAL'),
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="hero-node-pill"]').text()).toContain('自动选择')
  })

  it('falls back to info-node parsed quota when subscription headers omit usage/expire', async () => {
    const { wrapper, store } = await mountHome()
    const active = store.snapshot.value.profiles.find((p) => p.current)!
    store.snapshot.value = {
      ...store.snapshot.value,
      profiles: store.snapshot.value.profiles.map((p) =>
        p.id === active.id ? { ...p, used: null, total: null, expire: null } : p,
      ),
      node_catalog: [
        {
          ...store.snapshot.value.node_catalog[0]!,
          nodes: [
            ...store.snapshot.value.node_catalog[0]!.nodes,
            { name: '剩余流量：88 GB', node_type: 'ss', tags: [], selected: false, delay_ms: null, failed: false },
            { name: '套餐到期：2027-06-01', node_type: 'ss', tags: [], selected: false, delay_ms: null, failed: false },
          ],
        },
      ],
    }
    await flushPromises()
    const quota = wrapper.find('[data-testid="home-info-quota"]')
    expect(quota.exists()).toBe(true)
    expect(quota.text()).toContain('88 GB')
    expect(quota.text()).toContain('2027-06-01')
  })

  it('hides desktop drag copy on compact welcome, guards desktop dragleave on children, and gates failure stop button on kernel_running', async () => {
    const mobile = await mountHome({}, true)
    mobile.store.snapshot.value = {
      ...mobile.store.snapshot.value,
      profiles: [],
      active_id: null,
      custom_profile_active: false,
      custom_nodes: { ...mobile.store.snapshot.value.custom_nodes, nodes: [] },
    }
    await flushPromises()
    expect(mobile.wrapper.find('[data-testid="import-hint"]').text()).not.toContain('拖入')

    const desktop = await mountHome({}, false)
    desktop.store.snapshot.value = {
      ...desktop.store.snapshot.value,
      profiles: [],
      active_id: null,
      custom_profile_active: false,
      custom_nodes: { ...desktop.store.snapshot.value.custom_nodes, nodes: [] },
    }
    await flushPromises()
    const welcome = desktop.wrapper.find('[data-testid="welcome"]')
    expect(desktop.wrapper.find('[data-testid="import-hint"]').text()).toContain('拖入')
    await welcome.trigger('dragover')
    expect(welcome.classes()).toContain('over')
    // Leaving into a child node keeps the drag highlight active.
    const child = welcome.find('[data-testid="status"]').element
    await welcome.trigger('dragleave', { relatedTarget: child })
    expect(welcome.classes()).toContain('over')
    await welcome.trigger('dragleave', { relatedTarget: null })
    expect(welcome.classes()).not.toContain('over')

    // Failure banner stop button only renders when kernel_running is true.
    const { wrapper, store } = await mountHome()
    store.lastActionError.value = '端口占用'
    store.snapshot.value = { ...store.snapshot.value, connected: false, kernel_running: false }
    await flushPromises()
    expect(wrapper.find('[data-testid="home-failure"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="stop-failed-session"]').exists()).toBe(false)

    store.snapshot.value = { ...store.snapshot.value, kernel_running: true }
    await flushPromises()
    expect(wrapper.find('[data-testid="stop-failed-session"]').exists()).toBe(true)
  })

  it('shows spinner during iOS checkingVpn, toggles exit IP auto-query, and supports TrafficChart pointerdown', async () => {
    const ios = await mountHome({}, true)
    ios.store.snapshot.value = {
      ...ios.store.snapshot.value,
      platform: 'ios',
      connected: false,
      packet_session_state: 'unknown',
    }
    await flushPromises()
    expect(ios.wrapper.find('[data-testid="connect-spinner"]').exists()).toBe(true)

    const { wrapper, store } = await mountHome()
    await store.setAutoExitIp(true)
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)

    const autoToggle = wrapper.find('[data-testid="exit-ip-auto-toggle"]')
    expect(autoToggle.exists()).toBe(true)
    expect(autoToggle.attributes('aria-pressed')).toBe('true')
    await autoToggle.trigger('click')
    await settle(300)
    expect(store.autoExitIp.value).toBe(false)
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)

    // TrafficChart supports pointerdown for touch inspection.
    store.trafficSamples.value = 10
    store.traffic.value = {
      up: [100, 200, 300, 400, 500, 600],
      down: [1000, 2000, 3000, 4000, 5000, 6000],
    }
    await flushPromises()
    const chart = wrapper.find('.chart')
    vi.spyOn(chart.element, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      width: 200,
      top: 0,
      height: 80,
      right: 200,
      bottom: 80,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect)
    await chart.trigger('pointerdown', { clientX: 100, pointerType: 'touch' })
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(true)

    // Lifting the finger (touch pointerleave) keeps the readout visible until tapping outside or pointercancel.
    await chart.trigger('pointerleave', { pointerType: 'touch' })
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(true)

    document.body.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, pointerType: 'touch' }))
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(false)

    // Touch pointercancel clears readout immediately, as does mouse pointerleave.
    await chart.trigger('pointerdown', { clientX: 100, pointerType: 'touch' })
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(true)
    await chart.trigger('pointercancel', { pointerType: 'touch' })
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(false)

    await chart.trigger('pointermove', { clientX: 100, pointerType: 'mouse' })
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(true)
    await chart.trigger('pointerleave', { pointerType: 'mouse' })
    await flushPromises()
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(false)
  })
})

describe('HomeView competitive parity upgrades (R5, R6, R7)', () => {
  it('offers an on-demand Exit IP trigger when auto_exit_ip is off, with dismiss and enable-auto controls', async () => {
    const { wrapper, store, backend } = await mountHome()
    const exitSpy = vi.spyOn(backend, 'exitIp')

    // Disconnected + auto_exit_ip off: neither trigger nor card renders.
    expect(wrapper.find('[data-testid="home-exit-ip-trigger"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)

    // Connected + auto_exit_ip off: trigger renders, zero background requests.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(exitSpy).not.toHaveBeenCalled()
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)
    const trigger = wrapper.find('[data-testid="home-exit-ip-trigger"]')
    expect(trigger.exists()).toBe(true)

    // Clicking trigger runs a single manual query and shows the temporary card with dismiss & auto-enable.
    await trigger.trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="home-exit-ip-trigger"]').exists()).toBe(false)
    const card = wrapper.find('[data-testid="exit-ip-card"]')
    expect(card.exists()).toBe(true)
    expect(card.find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(card.find('[data-testid="exit-ip-auto-toggle"]').attributes('aria-pressed')).toBe('false')
    expect(card.find('[data-testid="exit-ip-dismiss"]').exists()).toBe(true)

    // Dismissing hides the temporary card and restores the lightweight trigger without extra requests.
    await card.find('[data-testid="exit-ip-dismiss"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="home-exit-ip-trigger"]').exists()).toBe(true)
    expect(exitSpy).toHaveBeenCalledTimes(1)

    // Trigger again, then turn on auto_exit_ip directly from the card.
    await wrapper.find('[data-testid="home-exit-ip-trigger"]').trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(2)
    await wrapper.find('[data-testid="exit-ip-auto-toggle"]').trigger('click')
    await flushPromises()
    expect(store.autoExitIp.value).toBe(true)
    expect(wrapper.find('[data-testid="exit-ip-dismiss"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="exit-ip-auto-toggle"]').attributes('aria-pressed')).toBe('true')
  })

  it('persists pinned groups through the store backend and reacts to store updates', async () => {
    const { wrapper, store, backend } = await mountHome()
    const persistSpy = vi.spyOn(backend, 'setHomePinnedGroups')

    await wrapper.find('[data-testid="pin-group-自动选择"]').trigger('click')
    await flushPromises()
    expect(store.homePinnedGroups.value).toEqual(['自动选择'])
    expect(persistSpy).toHaveBeenCalledWith(['自动选择'])

    // External state update (e.g. backup restore / sync) updates HomeView immediately.
    store.setHomePinnedGroups(['流媒体'])
    await flushPromises()
    expect(wrapper.find('[data-testid="pin-group-自动选择"]').attributes('aria-pressed')).toBe('false')
    expect(wrapper.find('[data-testid="pin-group-流媒体"]').attributes('aria-pressed')).toBe('true')
  })

  it('renders Wi-Fi scene active badge and WebDAV sync conflict banner with deep-link actions', async () => {
    const { wrapper, store } = await mountHome()

    expect(wrapper.find('[data-testid="home-wifi-scene-badge"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="home-sync-conflict"]').exists()).toBe(false)

    // Activate Wi-Fi scene status.
    store.wifiScene.value = {
      ...store.wifiScene.value,
      enabled: true,
      active: true,
      active_ssid: 'HomeRouter-5G',
      action: 'direct',
    }
    await flushPromises()
    const badge = wrapper.find('[data-testid="home-wifi-scene-badge"]')
    expect(badge.exists()).toBe(true)
    expect(badge.text()).toContain('Wi-Fi 场景已生效')
    expect(badge.text()).toContain('HomeRouter-5G')
    await badge.trigger('click')
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('network')
    expect(store.settingsFocus.value).toBe('wifi-scene')

    // Trigger WebDAV sync conflict.
    store.go('home')
    store.syncStatus.value = {
      ...store.syncStatus.value,
      enabled: true,
      phase: 'conflict',
      conflict: {
        detected_ms: Date.now(),
        local_hash: 'aaa',
        remote_rev: 4,
        remote_file: 'billow-sync-r000004.json',
        remote_device: 'MacBook-Pro',
        remote_updated_ms: Date.now(),
        remote_encrypted: true,
        remote_hash: 'bbb',
      },
    }
    await flushPromises()
    const conflict = wrapper.find('[data-testid="home-sync-conflict"]')
    expect(conflict.exists()).toBe(true)
    expect(conflict.text()).toContain('MacBook-Pro')
    await conflict.find('[data-testid="home-sync-conflict-open"]').trigger('click')
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('backup')
    expect(store.settingsFocus.value).toBe('webdav-auto-sync')
  })
})

describe('HomeView visual decluttering & Hero focus (R4)', () => {
  it('surfaces active outbound mode in the Hero headline alongside status, node and live traffic while decluttering auxiliary cards', async () => {
    const { wrapper, store, backend } = await mountHome()

    // Hero surfaces status + outbound mode badge + active node pill.
    expect(wrapper.find('[data-testid="status"]').text()).toBe('未连接')
    expect(wrapper.find('[data-testid="hero-mode-badge"]').text()).toBe('规则')
    expect(wrapper.find('[data-testid="hero-node-pill"]').exists()).toBe(true)

    // Secondary topbar utilities are styled as quiet inline actions while profile selector remains reachable.
    expect(wrapper.find('[data-testid="copy-proxy-cmd"]').classes()).toContain('hero-util-btn')
    expect(wrapper.find('[data-testid="mobile-profile-trigger"]').exists()).toBe(true)

    // Auxiliary cards adopt the calmer secondary tier while preserving all core actions.
    for (const id of ['control-card', 'profile-card', 'groups-card']) {
      expect(wrapper.find(`[data-testid="${id}"]`).classes()).toContain('home-aux-card')
    }

    // Switching mode updates the Hero mode badge immediately and preserves direct-mode shortcut.
    await wrapper.find('[data-testid="mode-segmented"] [data-value="global"]').trigger('click')
    await settle(300)
    expect(wrapper.find('[data-testid="hero-mode-badge"]').text()).toBe('全局')

    await wrapper.find('[data-testid="mode-segmented"] [data-value="direct"]').trigger('click')
    await settle(300)
    expect(wrapper.find('[data-testid="hero-mode-badge"]').text()).toBe('直连')
    expect(wrapper.find('[data-testid="home-switch-rule"]').exists()).toBe(true)

    await wrapper.find('[data-testid="home-switch-rule"]').trigger('click')
    await settle(300)
    expect(wrapper.find('[data-testid="hero-mode-badge"]').text()).toBe('规则')

    // Connecting activates live traffic, runtime strip, and quiet on-demand Exit IP utility without background queries.
    const exitSpy = vi.spyOn(backend, 'exitIp')
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    expect(wrapper.find('[data-testid="rates"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="traffic-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="runtime"]').exists()).toBe(true)
    expect(exitSpy).not.toHaveBeenCalled()

    const exitTrigger = wrapper.find('[data-testid="home-exit-ip-trigger"]')
    expect(exitTrigger.exists()).toBe(true)
    expect(exitTrigger.classes()).toContain('hero-util-btn')
    await exitTrigger.trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="exit-ip-card"]').classes()).toContain('home-aux-card')
  })
})

describe('HomeView exit IP details and today usage (R3, R7, R9)', () => {
  it('keeps the basic exit IP card while details are off and adds organisation, type, risk and flag when on', async () => {
    const { wrapper, store } = await mountHome()
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    await store.setAutoExitIp(true)
    await settle(600)
    const card = () => wrapper.find('[data-testid="exit-ip-card"]')
    expect(card().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(card().find('[data-testid="exit-ip-details"]').exists()).toBe(false)
    expect(card().find('[data-testid="exit-ip-flag"]').exists()).toBe(false)

    await store.setExitIpDetails(true)
    await settle(600)
    expect(card().find('[data-testid="exit-ip-org"]').text()).toBe('Google LLC')
    expect(card().find('[data-testid="exit-ip-type"]').text()).toBe('数据中心')
    expect(card().find('[data-testid="exit-ip-risk"]').text()).toBe('低风险')
    expect(card().find('[data-testid="exit-ip-flag"]').text()).toMatch(/^[\u{1F1E6}-\u{1F1FF}]{2}$/u)

    // Missing fields leave only the basic lines.
    store.exitIp.value = { ...store.exitIp.value!, asn_org: undefined, ip_type: undefined, risk: undefined, country_code: undefined }
    await flushPromises()
    expect(card().find('[data-testid="exit-ip-details"]').exists()).toBe(false)
    expect(card().find('[data-testid="exit-ip-flag"]').exists()).toBe(false)

    await store.setExitIpDetails(false)
    await settle(100)
    expect(card().find('[data-testid="exit-ip-details"]').exists()).toBe(false)
  })

  it('renders no today usage card and reads nothing until the Home card is turned on', async () => {
    const { wrapper, store, backend } = await mountHome()
    const history = vi.spyOn(backend, 'trafficHistory')
    await settle(100)
    expect(wrapper.find('[data-testid="today-usage-card"]').exists()).toBe(false)
    expect(history).not.toHaveBeenCalled()

    // History off: the card explains where its numbers come from.
    await store.setHomeTodayUsage(true)
    await settle(100)
    expect(history).toHaveBeenCalledWith('today', null, null)
    expect(wrapper.find('[data-testid="today-usage-off"]').exists()).toBe(true)

    history.mockResolvedValue({
      enabled: true,
      retention_days: 90,
      today: '2026-12-12',
      from: '2026-12-12',
      to: '2026-12-12',
      entries: [
        { date: '2026-12-12', profile: 'A', group: 'G', node: 'N', direct: false, upload: 100, download: 650 },
        { date: '2026-12-12', profile: 'A', group: '', node: '', direct: true, upload: 50, download: 200 },
      ],
    })
    await store.setTrafficRecording(true)
    await settle(100)
    const card = wrapper.find('[data-testid="today-usage-card"]')
    expect(card.find('[data-testid="today-usage-download"]').text()).toBe('850 B')
    expect(card.find('[data-testid="today-usage-upload"]').text()).toBe('150 B')
    expect(card.find('[data-testid="today-usage-share"]').text()).toContain('代理 75% · 直连 25%')
    await card.find('[data-testid="today-usage-open"]').trigger('click')
    expect(store.trafficStatsOpen.value).toBe(true)

    await store.setHomeTodayUsage(false)
    await settle(100)
    expect(wrapper.find('[data-testid="today-usage-card"]').exists()).toBe(false)
  })
})
