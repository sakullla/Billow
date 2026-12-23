import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import { createStore, STORE } from '../lib/store'
import BandwidthTestDialog from '../components/BandwidthTestDialog.vue'
import HomeView from './HomeView.vue'
import ProfilesView from './ProfilesView.vue'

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

describe('Home troubleshooting and subscription recovery', () => {
  it('opens the same checks after a failure and routes to TUN settings without switching it on', async () => {
    const { wrapper, store } = await mountHome()
    expect(wrapper.find('[data-testid="home-troubleshoot"]').exists()).toBe(true)
    store.lastActionError.value = '启动失败'
    await flushPromises()
    await wrapper.get('[data-testid="failure-troubleshoot"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="troubleshooting"]')?.textContent).toContain('均未开启')
    document.querySelector<HTMLButtonElement>('[data-testid="trouble-tun"]')!.click()
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('tun')
    expect(store.snapshot.value.tun).toBe(false)
  })

  it('keeps the selected profile and opens its credentials from an HTTP 401 failure', async () => {
    const { wrapper, store } = await mountHome()
    const profile = store.current.value!
    store.profileUpdates[profile.id] = { state: 'failure', attemptedMs: Date.now() - 1000, reason: '断网' }
    store.snapshot.value = {
      ...store.snapshot.value,
      profiles: store.snapshot.value.profiles.map((item) => item.id === profile.id
        ? { ...item, updated_ms: Date.now(), failure: 'HTTP 401' } : item),
    }
    await flushPromises()
    const card = wrapper.get('[data-testid="profile-card"]')
    expect(card.text()).toContain('上次成功')
    expect(card.text()).toContain('最近尝试')
    expect(card.text()).toContain('仍在使用')
    expect(card.text()).toContain('HTTP 401')
    expect(card.text()).not.toContain('断网')
    await card.get('[data-testid="home-profile-edit"]').trigger('click')
    expect(store.page.value).toBe('profiles')
    const editor = mount(ProfilesView, { global: { provide: { [STORE]: store } } })
    cleanups.push(() => editor.unmount())
    await flushPromises()
    expect(document.querySelector<HTMLInputElement>('[data-testid="profile-edit-url"]')?.value).toBe(profile.source)
    expect(store.current.value?.id).toBe(profile.id)
  })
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

  it('keeps the Exit IP row request-free while auto_exit_ip is off and auto-queries only when enabled', async () => {
    const { wrapper, store, backend } = await mountHome()
    const exitSpy = vi.spyOn(backend, 'exitIp')
    const row = () => wrapper.find('[data-testid="exit-ip-row"]')

    // Offline + auto-query off -> row stays hidden and makes no request.
    expect(store.autoExitIp.value).toBe(false)
    expect(row().exists()).toBe(false)
    expect(exitSpy).not.toHaveBeenCalled()

    // Connect with auto-query off -> the row offers a lookup but sends zero background requests.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    expect(row().find('[data-testid="exit-ip-query"]').exists()).toBe(true)
    await settle(800)
    expect(exitSpy).not.toHaveBeenCalled()

    // Enabling auto_exit_ip triggers the lookup while connected.
    await store.setAutoExitIp(true)
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(row().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(row().find('[data-testid="exit-ip-stale"]').exists()).toBe(false)

    // A failed refresh keeps the previous IP and shows the reason, then recovers.
    exitSpy.mockRejectedValueOnce(new Error('出口 IP 查询超时'))
    void store.queryExitIp({ manual: false })
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(2)
    expect(row().find('[data-testid="exit-ip-error"]').text()).toContain('出口 IP 查询超时')
    expect(row().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    void store.queryExitIp({ manual: false })
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(3)
    expect(row().find('[data-testid="exit-ip-error"]').exists()).toBe(false)

    // Disconnecting keeps the row with an offline note while auto_exit_ip stays enabled.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(800)
    expect(store.connected.value).toBe(false)
    expect(row().find('[data-testid="exit-ip-offline"]').exists()).toBe(true)

    // Turning auto_exit_ip off hides the row again.
    await store.setAutoExitIp(false)
    await flushPromises()
    expect(row().exists()).toBe(false)
  })

  it('renders localized English labels for Exit IP and Traffic Stats when enabled', async () => {
    const { wrapper, store } = await mountHome({ systemLocale: 'en' })
    await store.setTrafficRecording(true)
    await store.setAutoExitIp(true)
    await flushPromises()

    expect(wrapper.find('[data-testid="home-traffic-stats"]').text()).toContain('Traffic stats')
    expect(wrapper.find('[data-testid="exit-ip-row"]').text()).toContain('Exit IP')

    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(wrapper.find('[data-testid="home-traffic-stats"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="open-traffic-stats"]').exists()).toBe(true)
    const row = wrapper.find('[data-testid="exit-ip-row"]')
    expect(row.exists()).toBe(true)
    expect(row.find('[data-testid="exit-ip-value"]').exists()).toBe(true)
  })
})

describe('HomeView outbound mode labels follow the language (T9)', () => {
  it('relabels the mode segmented control when the language switches', async () => {
    const { wrapper, store } = await mountHome()
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)

    const labels = () =>
      wrapper.findAll('[role="radiogroup"][aria-label] [role="radio"]').map((radio) => radio.text())
    const modeLabels = () => labels().filter((text) => ['规则', '全局', '直连', 'Rules', 'Global', 'Direct'].includes(text))
    expect(modeLabels()).toEqual(['规则', '全局', '直连'])

    applyLocale('en')
    await flushPromises()
    expect(modeLabels()).toEqual(['Rules', 'Global', 'Direct'])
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
    expect(wrapper.findAll('[data-testid="home-custom-profile-summary"] .home-row-sub')).toHaveLength(1)
    expect(wrapper.find('[data-testid="profile-card"]').text()).not.toContain('还没有启用配置')

    const { readFileSync } = await import('node:fs')
    const homeCss = readFileSync(`${process.cwd()}/src/styles/views/home.css`, 'utf8')
    expect(homeCss).toMatch(/\.home-chart\s*\{[^}]*border:\s*0;/)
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

  it('shows spinner during iOS checkingVpn, opens the exit IP sheet in place, and supports TrafficChart pointerdown', async () => {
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

    // The row opens the sheet over Home; a fresh answer is shown without asking again.
    const exitSpy = vi.spyOn(store.backend, 'exitIp')
    await wrapper.find('[data-testid="exit-ip-row"]').trigger('click')
    await settle(300)
    expect(store.exitIpSheetOpen.value).toBe(true)
    expect(store.page.value).toBe('home')
    expect(exitSpy).not.toHaveBeenCalled()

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
  it('looks up the exit IP on demand from the row when auto_exit_ip is off', async () => {
    const { wrapper, store, backend } = await mountHome()
    const exitSpy = vi.spyOn(backend, 'exitIp')

    // Disconnected + auto_exit_ip off: no row.
    expect(wrapper.find('[data-testid="exit-ip-row"]').exists()).toBe(false)

    // Connected + auto_exit_ip off: row offers the lookup, zero background requests.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(exitSpy).not.toHaveBeenCalled()
    const row = () => wrapper.find('[data-testid="exit-ip-row"]')
    expect(row().find('[data-testid="exit-ip-query"]').exists()).toBe(true)

    // One tap opens the sheet and runs a single manual query; the row shows the answer.
    await row().trigger('click')
    await settle(600)
    expect(store.exitIpSheetOpen.value).toBe(true)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(row().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(row().find('[data-testid="exit-ip-query"]').exists()).toBe(false)

    // Reopening with a current answer does not ask again.
    store.closeExitIpSheet()
    await row().trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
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
    // The focused row decides the settings tab (catalog-owned), so only page and focus are asserted here.
    expect(store.page.value).toBe('settings')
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

describe('HomeView one-screen layout (R3)', () => {
  it('keeps status, power, node, mode and live rates in the connect card with two-step switching', async () => {
    const { wrapper, store, backend } = await mountHome()
    const card = () => wrapper.find('[data-testid="home-status"]')

    expect(card().find('[data-testid="status"]').text()).toBe('未连接')
    for (const id of ['power', 'hero-node-pill', 'mode-segmented']) {
      expect(card().find(`[data-testid="${id}"]`).exists()).toBe(true)
    }
    expect(wrapper.find('[data-testid="mobile-profile-trigger"]').exists()).toBe(true)
    // The sidebar already carries the brand on desktop, so the page is titled by its place.
    expect(wrapper.find('.large-title-header h1').text()).toBe('首页')

    // Mode: one tap on a segment; direct mode keeps the one-tap return to rule mode.
    const segment = (id: string) => card().find(`[data-testid="mode-segmented"] [data-value="${id}"]`)
    expect(segment('rule').attributes('aria-checked')).toBe('true')
    await segment('global').trigger('click')
    await settle(300)
    expect(store.snapshot.value.mode).toBe('global')
    await segment('direct').trigger('click')
    await settle(300)
    expect(store.snapshot.value.mode).toBe('direct')
    await wrapper.find('[data-testid="home-switch-rule"]').trigger('click')
    await settle(300)
    expect(store.snapshot.value.mode).toBe('rule')

    // Node: tap the node row, then a node in the picker.
    await card().find('[data-testid="hero-node-pill"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="home-node-picker"]')).not.toBeNull()

    // Connecting shows rates and this session's usage at once, with no "collecting" placeholder.
    const exitSpy = vi.spyOn(backend, 'exitIp')
    store.trafficSamples.value = 0
    await card().find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    const rates = card().find('[data-testid="rates"]')
    expect(rates.exists()).toBe(true)
    expect(rates.text()).toContain('本次')
    expect(card().find('[data-testid="traffic-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="chart-collecting"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('正在采集流量')
    expect(wrapper.find('[data-testid="runtime"]').exists()).toBe(true)
    expect(exitSpy).not.toHaveBeenCalled()

    // Disconnect is the same single control.
    await card().find('[data-testid="power"]').trigger('click')
    await settle(800)
    expect(store.connected.value).toBe(false)
  })

  it('orders cards by template: connect stack, proxy groups, then info rows; fixes desktop blank-hole rows with no reordering hooks', async () => {
    const { wrapper } = await mountHome({}, true)
    const grid = wrapper.find('.home-grid')
    const order = grid.findAll(':scope > *').map((el) => el.attributes('data-testid') ?? (el.classes().includes('home-info') ? 'home-info' : el.classes()[0]))
    expect(order).toEqual(['home-status', 'groups-card', 'home-info'])
    const { readFileSync } = await import('node:fs')
    const css = readFileSync(`${process.cwd()}/src/styles/views/home.css`, 'utf8')
    // Only the wide panel layouts may lift cards out of their wrappers; elsewhere the template order is the layout.
    const narrow = css.replace(/@container main[^{]*\{(?:[^{}]|\{[^{}]*\})*\}/g, '')
    expect(narrow).not.toMatch(/display:\s*contents/)
    expect(css).not.toMatch(/(^|[;{\s])order:/m)
    expect(css).toMatch(/@container main \(min-width: 900px\) \{\s*\.shell:not\(\.compact\) \.home-grid/)
    expect(css).toMatch(/@container main \(min-width: 1400px\) \{[^@]*'control telemetry groups'\s*'tools info groups'/)
    // Desktop grid prevents giant vertical blank hole under connect when proxy groups expand.
    expect(css).toMatch(/\.shell:not\(\.compact\)\s+\.home-grid\s*\{[^}]*grid-template-areas:\s*'connect connect'\s*'groups info'/s)
    expect(css).toMatch(/\n\.home-grid\s*\{[^}]*align-items:\s*start/s)
  })

  it('lists at most five groups on Home and expands the rest in place', async () => {
    const { wrapper, store } = await mountHome()
    const base = store.snapshot.value.node_catalog.find((group) => group.kind === 'manual' && !group.hidden)!
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: Array.from({ length: 7 }, (_, index) => ({ ...base, name: `组 ${index + 1}` })),
    }
    await flushPromises()
    const rows = () => wrapper.findAll('[data-testid="groups-card"] .group-row')
    expect(rows()).toHaveLength(5)
    const expand = wrapper.find('[data-testid="home-groups-expand"]')
    expect(expand.text()).toContain('2')
    await expand.trigger('click')
    expect(rows()).toHaveLength(7)
  })
})

describe('HomeView exit IP details and today usage (R3, R7, R9)', () => {
  it('keeps the exit IP row to region and carrier, adding the flag only while details are on', async () => {
    const { wrapper, store } = await mountHome()
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    await store.setAutoExitIp(true)
    await settle(600)
    const row = () => wrapper.find('[data-testid="exit-ip-row"]')
    expect(row().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(row().find('[data-testid="exit-ip-region"]').exists()).toBe(true)
    expect(row().find('[data-testid="exit-ip-flag"]').exists()).toBe(false)

    await store.setExitIpDetails(true)
    await settle(600)
    expect(row().find('[data-testid="exit-ip-flag"]').text()).toMatch(/^[\u{1F1E6}-\u{1F1FF}]{2}$/u)

    // A missing country code leaves only the basic line.
    store.exitIp.value = { ...store.exitIp.value!, country_code: undefined }
    await flushPromises()
    expect(row().find('[data-testid="exit-ip-flag"]').exists()).toBe(false)

    await store.setExitIpDetails(false)
    await settle(100)
    expect(row().find('[data-testid="exit-ip-flag"]').exists()).toBe(false)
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

describe('HomeView Native Control Center & strict deduplication (R3, R6)', () => {
  it('unifies hero status, power, mode and desktop takeover into one Control Center panel, pairs node+live traffic in one telemetry card, and strictly deduplicates Exit IP and runtime', async () => {
    const { wrapper, store, backend } = await mountHome({}, false)
    const exitSpy = vi.spyOn(backend, 'exitIp')

    // 1. Unified Control Center houses status, power, mode selector, and desktop System Proxy/TUN switches in one panel.
    const statusStack = wrapper.find('[data-testid="home-status"]')
    const controlCenter = statusStack.find('[data-testid="home-hero"]')
    expect(controlCenter.classes()).toContain('home-control-center')
    expect(controlCenter.find('[data-testid="status"]').exists()).toBe(true)
    expect(controlCenter.find('[data-testid="power"]').exists()).toBe(true)
    expect(controlCenter.find('[data-testid="control-card"]').exists()).toBe(true)
    expect(controlCenter.find('[data-testid="mode-card"]').exists()).toBe(true)
    expect(controlCenter.find('[data-testid="takeover-card"]').exists()).toBe(true)

    // 2. Unified Node & Live Telemetry card houses exit-first ChainPath node picker and live rates/chart together.
    const telemetry = statusStack.find('[data-testid="home-telemetry"]')
    expect(telemetry.exists()).toBe(true)
    expect(telemetry.find('[data-testid="hero-node-pill"] .chain-box').exists()).toBe(true)

    // 3. Quick Action Strip: desktop adds bandwidth and DNS tools to Connections+Runtime and Network Check (no duplicate Exit IP tile).
    const strip = statusStack.find('[data-testid="home-quick-tools"]')
    expect(strip.exists()).toBe(true)
    expect(strip.findAll('.home-tool-tile')).toHaveLength(4)
    expect(telemetry.find('[data-testid="telemetry-idle"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="home-tool-exit-ip"]').exists()).toBe(false)

    const connTile = strip.find('[data-testid="home-tool-connections"]')
    const checkTile = strip.find('[data-testid="home-tool-network-check"]')
    expect(connTile.text()).toContain('活动连接')
    expect(connTile.text()).toContain('未连接')
    expect(checkTile.text()).toContain('网络检测')
    expect(wrapper.find('[data-testid="runtime"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="exit-ip-row"]').exists()).toBe(false)
    expect(exitSpy).not.toHaveBeenCalled()

    // Connect: rates + chart appear inside the unified telemetry card; runtime appears strictly once inside connTile; Exit IP appears strictly once in home-info with zero background calls.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    expect(telemetry.find('[data-testid="rates"]').exists()).toBe(true)
    expect(telemetry.find('[data-testid="telemetry-idle"]').exists()).toBe(false)
    expect(telemetry.find('[data-testid="traffic-card"]').exists()).toBe(true)
    expect(wrapper.findAll('[data-testid="runtime"]')).toHaveLength(1)
    expect(connTile.find('[data-testid="runtime"]').exists()).toBe(true)
    expect(wrapper.find('.home-info [data-testid="runtime"]').exists()).toBe(false)
    expect(connTile.find('[data-testid="runtime-connections"]').text()).toBe(String(store.snapshot.value.connection_total))
    expect(connTile.find('[data-testid="runtime-memory"]').exists()).toBe(true)
    expect(connTile.find('[data-testid="runtime-kernel"]').exists()).toBe(true)
    expect(wrapper.findAll('[data-testid="exit-ip-row"]')).toHaveLength(1)
    expect(exitSpy).not.toHaveBeenCalled()

    // Tile 1 opens Connections view.
    await connTile.trigger('click')
    await flushPromises()
    expect(store.page.value).toBe('connections')
    store.go('home')
    await flushPromises()

    // Tile 2 opens Network Check diagnostics center on the services tab.
    await checkTile.trigger('click')
    await flushPromises()
    expect(store.networkCheck.value?.tab).toBe('services')

    // Tiles 3 and 4 open their dialogs in place.
    store.closeNetworkCheck()
    await strip.find('[data-testid="home-tool-dns"]').trigger('click')
    expect(store.dnsQueryOpen.value).toBe(true)
    await strip.find('[data-testid="home-tool-bandwidth"]').trigger('click')
    expect(store.bandwidthTestRequest.value).not.toBeNull()
    expect(store.page.value).toBe('home')

    // home.css abolishes wispy --hero-glow washes and scrolling backdrop-filter overhead,
    // honors >=44pt mobile touch targets, allows full-width wrapping Quick Action titles,
    // and scopes the telemetry live divider strictly when a preceding node row exists.
    const { readFileSync } = await import('node:fs')
    const css = readFileSync(`${process.cwd()}/src/styles/views/home.css`, 'utf8')
    expect(css).not.toContain('var(--hero-glow)')
    expect(css).not.toContain('backdrop-filter')
    expect(css).toMatch(/\.compact \.home-power\s*\{[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(css).toMatch(/:root\[data-platform='ios'\] \.home-power\s*\{[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(css).toMatch(/:root\[data-platform='android'\] \.home-power\s*\{[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(css).toMatch(/\.compact \.home-tool-title\s*\{[^}]*white-space:\s*normal/s)
    expect(css).toMatch(/\.home-telemetry > \* \+ \.home-telemetry-live\s*\{[^}]*border-top:/s)
    expect(css).not.toMatch(/^\.home-telemetry-live\s*\{[^}]*border-top:/ms)
    expect(connTile.find('.home-tool-top .home-tool-title').exists()).toBe(false)
    expect(connTile.find('.home-tool-inner > .home-tool-title').exists()).toBe(true)
    expect(controlCenter.find('.home-takeover-cell > .home-takeover-head').exists()).toBe(true)
    expect(controlCenter.find('.home-takeover-cell > .home-takeover-sub').exists()).toBe(true)
  })

  it('shows the speed test that just finished on its card, and what the card is for before that (R10)', async () => {
    const { wrapper, store, backend } = await mountHome()
    void store.connect()
    await settle(1500)
    const requests = (['bandwidthTest', 'serviceProbe', 'exitIp'] as const).map((name) => vi.spyOn(backend, name))
    const card = (id: string) => wrapper.get(`[data-testid="home-${id}-recent"]`).text().replace(/\u00a0/g, ' ')
    expect(card('bandwidth')).toBe('下载与上传速度')
    expect(card('service')).toBe('服务可用性')
    await settle(1000)
    for (const request of requests) expect(request).not.toHaveBeenCalled()

    store.openBandwidthTest({ start: true })
    const dialog = mount(BandwidthTestDialog, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => dialog.unmount())
    await settle(1500)
    expect(card('bandwidth')).toMatch(/^↓ [\d.,]+ ↑ [\d.,]+ Mbps · 刚刚$/)
    // The card keeps up with the clock by itself.
    await settle(3 * 60_000)
    expect(card('bandwidth')).toContain('3 分钟前')
    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    expect(wrapper.get('[data-testid="home-bandwidth-tag"]').text()).toBe('可能已过期')
  })

  it('localizes the 2-tile Quick Action strip cleanly in English across disconnected and connected states', async () => {
    const { wrapper } = await mountHome({ systemLocale: 'en' }, true)
    const strip = wrapper.find('[data-testid="home-quick-tools"]')
    expect(strip.findAll('.home-tool-tile')).toHaveLength(2)
    expect(strip.find('[data-testid="home-tool-exit-ip"]').exists()).toBe(false)
    expect(strip.find('[data-testid="home-tool-connections"]').text()).toContain('Active connections')
    expect(strip.find('[data-testid="home-tool-connections"]').text()).toContain('Disconnected')
    expect(strip.find('[data-testid="home-tool-network-check"]').text()).toContain('Network check')
    expect(strip.find('[data-testid="home-tool-network-check"]').text()).toContain('Service availability')
    expect(strip.text()).not.toMatch(/[\u4e00-\u9fff]/)

    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(strip.find('[data-testid="runtime"]').exists()).toBe(true)
    expect(strip.text()).not.toMatch(/[\u4e00-\u9fff]/)
  })

  it('makes today-usage-card a full-row non-nested button when stats are available', async () => {
    const { wrapper, store, backend } = await mountHome()
    vi.spyOn(backend, 'trafficHistory').mockResolvedValue({
      enabled: true,
      retention_days: 90,
      today: '2026-12-12',
      from: '2026-12-12',
      to: '2026-12-12',
      entries: [
        { date: '2026-12-12', profile: 'A', group: 'G', node: 'N', direct: false, upload: 120, download: 480 },
      ],
    })
    await store.setTrafficRecording(true)
    await store.setHomeTodayUsage(true)
    await settle(100)

    const card = wrapper.find('[data-testid="today-usage-card"]')
    expect(card.element.tagName).toBe('BUTTON')
    expect(card.findAll('button')).toHaveLength(0)

    // Clicking the title text inside the row body (not just the chevron) opens TrafficStatsDialog.
    await card.find('.home-row-title').trigger('click')
    await flushPromises()
    expect(store.trafficStatsOpen.value).toBe(true)
  })

  it('makes profile-card body navigate to profiles while keeping nested update action isolated', async () => {
    const { wrapper, store, backend } = await mountHome()
    const updateSpy = vi.spyOn(backend, 'update')
    const activeId = store.current.value!.id

    // Clicking nested update-subscription runs update without navigating away to profiles.
    const profileCard = wrapper.find('[data-testid="profile-card"]')
    await profileCard.find('[data-testid="update-subscription"]').trigger('click')
    await settle(300)
    expect(updateSpy).toHaveBeenCalledWith(activeId)
    expect(store.page.value).toBe('home')

    // Clicking the profile-card row body / title navigates to profiles.
    await profileCard.find('.home-row-title').trigger('click')
    await flushPromises()
    expect(store.page.value).toBe('profiles')

    // Standalone custom profile branch renders as a full-row <button> navigating to profiles.
    store.go('home')
    store.snapshot.value = {
      ...store.snapshot.value,
      active_id: null,
      profiles: [],
      custom_profile_active: true,
    }
    await flushPromises()
    const customCard = wrapper.find('[data-testid="profile-card"]')
    expect(customCard.element.tagName).toBe('BUTTON')
    expect(customCard.findAll('button')).toHaveLength(0)
    await customCard.trigger('click')
    await flushPromises()
    expect(store.page.value).toBe('profiles')
  })
})

describe('HomeView unified modern flagship layout across desktop and mobile (R3, R9)', () => {
  function sevenGroups(store: Awaited<ReturnType<typeof mountHome>>['store']) {
    const base = store.snapshot.value.node_catalog.find((group) => group.kind === 'manual' && !group.hidden)!
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: Array.from({ length: 7 }, (_, index) => ({ ...base, name: `组 ${index + 1}` })),
    }
  }

  it('renders the unified focal control center and adjacent telemetry card on Android and iOS without home-soft split', async () => {
    for (const platform of ['android', 'ios'] as const) {
      const { wrapper, store } = await mountHome(platform === 'android' ? { platform: 'android' } : {}, true)
      if (platform === 'ios') {
        store.snapshot.value = {
          ...store.snapshot.value,
          platform: 'ios',
          packet_tunnel: true,
        }
        await flushPromises()
      }
      expect(wrapper.find('.page.home').classes()).not.toContain('home-soft')
      expect(wrapper.find('[data-testid="home-soft-node"]').exists()).toBe(false)

      const hero = wrapper.find('[data-testid="home-hero"]')
      const power = hero.find('[data-testid="power"]')
      expect(hero.classes()).toContain('home-control-center')
      expect(power.exists()).toBe(true)
      expect(power.classes()).toContain('off')
      expect(hero.find('[data-testid="status"]').text()).toBe('未连接')
      expect(hero.find('[data-testid="mode-segmented"]').exists()).toBe(true)

      // Unified telemetry card sits adjacent to control center and owns the single hero-node-pill before & after connect.
      const telemetry = wrapper.find('[data-testid="home-telemetry"]')
      expect(telemetry.exists()).toBe(true)
      expect(telemetry.find('[data-testid="hero-node-pill"]').exists()).toBe(true)
      expect(wrapper.findAll('[data-testid="hero-node-pill"]')).toHaveLength(1)
      expect(telemetry.find('[data-testid="rates"]').exists()).toBe(false)

      // One tap connects and reveals live rates + smooth sqrt chart inside the same telemetry card.
      await power.trigger('click')
      await settle(1500)
      expect(store.connected.value).toBe(true)
      expect(wrapper.find('[data-testid="power"]').classes()).toContain('on')
      expect(wrapper.find('[data-testid="runtime-uptime"]').exists()).toBe(true)
      expect(telemetry.find('[data-testid="hero-node-pill"]').exists()).toBe(true)
      expect(telemetry.find('[data-testid="rates"]').exists()).toBe(true)
      expect(telemetry.find('[data-testid="traffic-card"] .chart-wrap').attributes('data-scale')).toBe('sqrt')

      // Quick tools keep semantic tinted icon tones and navigation.
      const connTile = wrapper.find('[data-testid="home-tool-connections"]')
      expect(connTile.find('.home-tool-icon').attributes('data-tone')).toBe('cyan')
      expect(wrapper.find('[data-testid="home-tool-network-check"] .home-tool-icon').attributes('data-tone')).toBe('violet')
      await connTile.trigger('click')
      expect(store.page.value).toBe('connections')
    }
  })

  it('plots post-connect samples on the unified smooth sqrt scale across both desktop and mobile', async () => {
    for (const [opts, compact] of [
      [{}, false],
      [{ platform: 'android' as const }, true],
    ] as const) {
      const { wrapper, store } = await mountHome(opts, compact)
      await wrapper.find('[data-testid="power"]').trigger('click')
      await settle(1500)
      store.traffic.value = {
        up: [...Array(56).fill(0), 10, 20, 30, 40],
        down: [...Array(56).fill(0), 100, 200, 300, 400],
      }
      store.trafficSamples.value = 4
      await flushPromises()
      const chart = wrapper.find('[data-testid="traffic-card"] .chart-wrap')
      expect(chart.attributes('data-scale')).toBe('sqrt')
      expect(chart.classes()).toContain('soft')
      const d = wrapper.find('[data-testid="traffic-card"] .chart-line.down').attributes('d')!
      // Fixed 60-slot axis; the 4 samples sit at the right edge, the rest on the lifted baseline.
      const ys = (d.match(/[MC][^MC]*/g) ?? []).map((segment) => Number(segment.trim().split(/[\s,]+/).pop()))
      expect(ys).toHaveLength(60)
      expect(new Set(ys.slice(0, 54).map((y) => y.toFixed(1))).size).toBe(1)
      expect(ys[59]!).toBeLessThan(ys[0]!)
      expect(wrapper.find('[data-testid="traffic-card"] .chart-peak-float').exists()).toBe(true)
    }
  })

  it('draws the live rate right after connecting and shows the lifted idle note when truly idle on both desktop and mobile', async () => {
    for (const [opts, compact] of [
      [{}, false],
      [{ platform: 'android' as const }, true],
    ] as const) {
      const { wrapper, store } = await mountHome(opts, compact)
      await wrapper.find('[data-testid="power"]').trigger('click')
      await settle(1500)
      store.snapshot.value = { ...store.snapshot.value, download: 432_000, upload: 41_000 }
      store.traffic.value = { up: Array(60).fill(0), down: Array(60).fill(0) }
      store.trafficSamples.value = 0
      await flushPromises()
      const chart = wrapper.find('[data-testid="traffic-card"] .chart-wrap')
      expect(chart.classes()).not.toContain('idle')
      expect(chart.find('[data-testid="chart-peak"]').exists()).toBe(true)
      expect(chart.find('[data-testid="chart-idle"]').exists()).toBe(false)

      // Real idle: 0 B/s now and nothing collected; a lifted baseline with an idle note.
      store.snapshot.value = { ...store.snapshot.value, download: 0, upload: 0 }
      await flushPromises()
      expect(wrapper.find('[data-testid="traffic-card"] [data-testid="chart-idle"]').exists()).toBe(true)
    }
  })

  it('keeps 18 groups focused to three clean unified rows on compact mobile, truncates long names and preserves config icons', async () => {
    const { wrapper, store } = await mountHome({ platform: 'android' }, true)
    const base = store.snapshot.value.node_catalog.find((group) => group.kind === 'manual' && !group.hidden)!
    const longNode = '🇭🇰 香港|kxy9929->nnc 专线节点名称特别长的一个节点 01'
    const longGroup = 'klm 一个特别特别长的代理组名称用于测试截断'
    const icon = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: Array.from({ length: 18 }, (_, index) => ({
        ...base,
        name: index === 0 ? longGroup : `组 ${index + 1}`,
        now: index === 0 ? longNode : base.now,
        nodes: index === 0 ? [...base.nodes, { ...base.nodes[0]!, name: longNode }] : base.nodes,
        icon: index < 2 ? icon : null,
      })),
    }
    await flushPromises()

    expect(wrapper.find('[data-testid="home-group-list"]').classes()).not.toContain('home-group-rail')
    const rows = wrapper.findAll('[data-testid="groups-card"] .group-row')
    expect(rows).toHaveLength(3)
    // Config icons render their own image on a clean plate; built-in glyphs stay styled cleanly.
    expect(rows[0]!.find('.group-row-icon').classes()).toContain('has-icon')
    expect(rows[0]!.find('.group-row-icon img.group-icon-img').attributes('src')).toBe(icon)
    expect(rows[2]!.find('.group-row-icon').classes()).not.toContain('has-icon')
    expect(rows[2]!.find('.group-row-icon img').exists()).toBe(false)
    // Long names stay whole in the DOM (title for the full text) and are cut by CSS ellipsis.
    expect(rows[0]!.find('.group-row-name').attributes('title')).toBe(longGroup)
    expect(rows[0]!.find('[data-testid="home-group-now"] .chain-exit').text()).toContain('kxy9929->nnc')
    const pill = wrapper.find('[data-testid="hero-node-pill"]')
    expect(pill.find('.home-node-name .chain-exit').text()).toContain('kxy9929->nnc')
    expect(pill.find('.home-node-badge').text()).toBe('🇭🇰')

    const { readFileSync } = await import('node:fs')
    const css = readFileSync(`${process.cwd()}/src/styles/views/home.css`, 'utf8')
    expect(css).toMatch(/\.group-row-name\s*\{[^}]*text-overflow:\s*ellipsis;[^}]*white-space:\s*nowrap;/s)
    expect(css).toMatch(/\.home-groups \.group-row-now \.chain-exit\s*\{[^}]*text-overflow:\s*ellipsis;/s)
    expect(css).toMatch(/\.home-node-name \.chain-exit\s*\{[^}]*text-overflow:\s*ellipsis;/s)
    expect(css).toMatch(/\.home-node-text\s*\{[^}]*min-width:\s*0;/s)
    expect(css).toMatch(/\.home-groups \.group-row-icon\.has-icon\s*\{[^}]*background:\s*var\(--surface-solid\)/s)
  })

  it('keeps compact mobile proxy groups clean (pinned first, max 3, no pin/type/empty-delay clutter) and opens NodePickerModal', async () => {
    const { wrapper, store } = await mountHome({ platform: 'android' }, true)
    store.setHomePinnedGroups(['组 6'])
    sevenGroups(store)
    await flushPromises()

    const card = wrapper.find('[data-testid="groups-card"]')
    expect(card.find('[data-testid="home-group-list"]').classes()).not.toContain('home-group-rail')
    const rows = card.findAll('.group-row')
    expect(rows).toHaveLength(3)
    // Pinned groups lead the list.
    expect(rows.map((row) => row.attributes('data-group'))).toEqual(['组 6', '组 1', '组 2'])
    for (const row of rows) {
      expect(row.find('[data-testid="home-group-now"]').exists()).toBe(true)
      expect(row.find('.group-pin-btn').exists()).toBe(false)
      expect(row.find('[data-testid="home-group-type"]').exists()).toBe(false)
    }
    // Disconnected: no "—" placeholder delay.
    expect(card.findAll('[data-testid="home-group-delay"]')).toHaveLength(0)
    expect(card.text()).not.toContain('—')
    expect(wrapper.find('[data-testid="home-groups-expand"]').exists()).toBe(false)
    expect(card.text()).toContain('查看全部')

    // Fixed groups keep their hook; tapping a row opens the node picker.
    store.snapshot.value = {
      ...store.snapshot.value,
      node_catalog: store.snapshot.value.node_catalog.map((group) =>
        group.name === '组 1' ? { ...group, fixed: group.now } : group,
      ),
    }
    await flushPromises()
    expect(card.find('[data-group="组 1"] [data-testid="home-group-fixed"]').exists()).toBe(true)

    await card.find('[data-group="组 2"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="home-node-picker"]')).not.toBeNull()

    // Connected: 测速 stays in the section header; compact keeps at most three focused groups.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(card.find('[data-testid="home-test-all"]').text()).toContain('测速')
    expect(card.findAll('.group-row').length).toBeLessThanOrEqual(3)
    expect(card.findAll('[data-testid="home-group-delay"]').every((delay) => delay.text() !== '—')).toBe(true)
  })

  it('keeps desktop 5-group list, pins, and expand row alongside the unified smooth sqrt TrafficChart', async () => {
    const { wrapper, store } = await mountHome()
    expect(wrapper.find('.page.home').classes()).not.toContain('home-soft')
    sevenGroups(store)
    await flushPromises()
    expect(wrapper.findAll('[data-testid="groups-card"] .group-row')).toHaveLength(5)
    expect(wrapper.find('[data-testid="home-group-list"]').classes()).not.toContain('home-group-rail')
    expect(wrapper.find('[data-testid="pin-group-组 1"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="home-groups-expand"]').exists()).toBe(true)
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(wrapper.find('[data-testid="traffic-card"] .chart-wrap').attributes('data-scale')).toBe('sqrt')
    expect(wrapper.find('[data-testid="home-soft-node"]').exists()).toBe(false)
  })

  it('does not repeat group.name underneath .group-row-name on compact Home when an auto group has empty now', async () => {
    const { wrapper, store } = await mountHome({ platform: 'android' }, true)
    const base = store.snapshot.value.node_catalog.find((group) => group.kind === 'manual' && !group.hidden)!
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: false,
      node_catalog: [
        { ...base, name: '节点选择', now: '香港 01' },
        {
          ...base,
          name: '自动选择',
          kind: 'auto',
          group_type: 'url-test',
          pinnable: true,
          now: '',
        },
        {
          ...base,
          name: '故障转移',
          kind: 'auto',
          group_type: 'fallback',
          pinnable: true,
          now: '',
        },
      ],
    }
    await flushPromises()

    const card = wrapper.find('[data-testid="groups-card"]')
    const manualRow = card.find('[data-group="节点选择"]')
    expect(manualRow.find('.group-row-name').text()).toBe('节点选择')
    expect(manualRow.find('[data-testid="home-group-now"]').text()).toContain('香港 01')

    for (const emptyName of ['自动选择', '故障转移']) {
      const row = card.find(`[data-group="${emptyName}"]`)
      expect(row.find('.group-row-name').text()).toBe(emptyName)
      expect(row.find('.group-row-now').exists()).toBe(false)
      expect(row.find('[data-testid="home-group-now"]').exists()).toBe(false)
      expect(row.text().split(emptyName).length - 1).toBe(1)
      expect(row.text()).not.toContain('—')
    }
  })

  it('omits the empty current node (no "—" placeholder) on desktop Home while disconnected (R2)', async () => {
    const { wrapper, store } = await mountHome()
    const base = store.snapshot.value.node_catalog.find((group) => group.kind === 'manual' && !group.hidden)!
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: false,
      node_catalog: [
        { ...base, name: '节点选择', now: '香港 01' },
        {
          ...base,
          name: '自动选择',
          kind: 'auto',
          group_type: 'url-test',
          pinnable: true,
          now: '',
        },
        {
          ...base,
          name: '故障转移',
          kind: 'auto',
          group_type: 'fallback',
          pinnable: true,
          now: '',
        },
      ],
    }
    await flushPromises()

    const card = wrapper.find('[data-testid="groups-card"]')
    const manualRow = card.find('[data-group="节点选择"]')
    expect(manualRow.find('.group-row-name').text()).toBe('节点选择')
    expect(manualRow.find('[data-testid="home-group-now"]').text()).toContain('香港 01')

    for (const emptyName of ['自动选择', '故障转移']) {
      const row = card.find(`[data-group="${emptyName}"]`)
      expect(row.find('.group-row-name').text()).toBe(emptyName)
      expect(row.find('.group-row-now').exists()).toBe(false)
      expect(row.find('[data-testid="home-group-now"]').exists()).toBe(false)
      expect(row.text()).not.toContain('—')
    }
  })

  it('removes home-mobile-soft.css and mobileSoft branches while enforcing unified flagship home.css and >=44px compact touch-target invariants', async () => {
    const { existsSync, readFileSync } = await import('node:fs')
    expect(existsSync(`${process.cwd()}/src/styles/views/home-mobile-soft.css`)).toBe(false)

    const vue = readFileSync(`${process.cwd()}/src/views/HomeView.vue`, 'utf8')
    expect(vue).not.toContain('home-mobile-soft.css')
    expect(vue).not.toContain('mobileSoft')
    expect(vue).not.toContain('home-soft')

    const homeCss = readFileSync(`${process.cwd()}/src/styles/views/home.css`, 'utf8')
    expect(homeCss).not.toContain('var(--hero-glow)')
    expect(homeCss).not.toContain('backdrop-filter')
    expect(homeCss).not.toContain('148px')
    expect(homeCss).toMatch(/\.home-power\s*\{[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(homeCss).toMatch(/\.home-control-center\.on:not\(\.bare\)\s+\.home-hero-band::before/s)
    expect(homeCss).toMatch(/@media \(prefers-reduced-motion: reduce\)/)

    // Compact mobile interactive controls meet >=44pt (var(--touch-min)) hit targets.
    expect(homeCss).toMatch(/\.compact \.home-pill\s*\{[^}]*min-width:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(homeCss).toMatch(/\.compact \.home-scene-badge\s*\{[^}]*min-width:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(homeCss).toMatch(/\.compact \.home-section-actions \.link-btn\s*\{[^}]*min-width:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(homeCss).toMatch(/\.compact \.home-update[^{]*\{[^}]*min-width:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\)/s)
    expect(homeCss).toMatch(/\.compact \.home-profile \.home-row-trailing \.icon-btn\s*\{[^}]*width:\s*var\(--touch-min\);[^}]*height:\s*var\(--touch-min\)/s)
    expect(homeCss).toMatch(/\.compact \.home-node-note \.link-btn\s*\{[^}]*min-width:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\)/s)
  })
})

describe('HomeView restrained Tailscale linkage (R7)', () => {
  it('renders nothing and never polls tailscaleStatus when Tailscale is unconfigured', async () => {
    const { wrapper, backend } = await mountHome()
    const statusSpy = vi.spyOn(backend, 'tailscaleStatus')
    await settle(200)
    expect(wrapper.find('[data-testid="home-tailscale-row"]').exists()).toBe(false)
    expect(statusSpy).not.toHaveBeenCalled()
  })

  it('shows lightweight status entry for enabled built-in node or coexistence bypass and opens Tailscale workspace on click', async () => {
    const { wrapper, store, backend } = await mountHome()
    const statusSpy = vi.spyOn(backend, 'tailscaleStatus')

    // Official coexistence rule active -> shows 共存中 entry.
    const saveCoexist = store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '100.80.12.34' },
    })
    await settle(600)
    await saveCoexist
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').text()).toBe('共存中')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).toContain('100.80.12.34')

    // Click navigates straight to Settings -> Tailscale sub-tab.
    await wrapper.get('[data-testid="home-tailscale-row"]').trigger('click')
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('tailscale')
    store.go('home')

    // Clear bypass and add enabled Tailscale built-in node with cached online Rust status.
    const clearCoexist = store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '' },
    })
    await settle(600)
    await clearCoexist
    const setRust = store.setEngine('rust')
    await settle(600)
    await setRust
    const importNode = store.importCustomNodes('name: Office\ntype: tailscale\nhostname: billow\nudp: true')
    await settle(600)
    await importNode
    store.snapshot.value = { ...store.snapshot.value, running_engine: 'rust', kernel_running: true }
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
        peers: [
          {
            name: 'office-nas',
            dns_name: 'office-nas.taildemo.ts.net.',
            ips: ['100.64.0.21'],
            online: true,
            path: 'lan',
            active_endpoint: '192.168.1.20:41641',
            rtt_ms: 4,
            derp_region: 20,
            advertised_routes: [],
            is_exit_node: false,
            is_active_exit: false,
          },
        ],
        last_error: null,
      },
    }
    await settle(100)
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').text()).toBe('已在线')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).toContain('100.64.0.10')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).toContain('1/1 台设备在线')
    // Zero background polling from HomeView.
    expect(statusSpy).not.toHaveBeenCalled()
  })

  it('trusts conflict_with_bypass and deduplicates suffixed custom Tailscale nodes in Home summary', async () => {
    const { wrapper, store } = await mountHome()

    // Set single-device bypass + enabled custom node without overlay (conflict_with_bypass = false).
    const saveCoexist = store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '100.80.12.34' },
    })
    await settle(600)
    await saveCoexist
    const importNode = store.importCustomNodes('name: Office\ntype: tailscale\nhostname: billow\nudp: true')
    await settle(600)
    await importNode

    // Suffixed runtime catalog entry for the same custom node must not double-count as "+1".
    const baseGroup = store.snapshot.value.node_catalog[0]!
    store.snapshot.value = {
      ...store.snapshot.value,
      kernel_running: false,
      tailscale_routing_state: {
        ...store.snapshot.value.tailscale_routing_state,
        conflict_with_bypass: false,
      },
      node_catalog: [
        {
          ...baseGroup,
          nodes: [
            ...baseGroup.nodes,
            { name: 'Office · 自建', node_type: 'tailscale', tags: [], selected: false, delay_ms: null, failed: false },
          ],
        },
      ],
    }
    await settle(100)

    expect(wrapper.get('[data-testid="home-tailscale-badge"]').text()).not.toBe('规则冲突')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).toContain('Office')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).not.toContain('+1')

    // When backend marks conflict_with_bypass=true alongside bypass, HomeView surfaces 规则冲突.
    store.snapshot.value = {
      ...store.snapshot.value,
      tailscale_routing_state: {
        ...store.snapshot.value.tailscale_routing_state,
        conflict_with_bypass: true,
      },
    }
    await settle(100)
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').text()).toBe('规则冲突')
  })

  it('follows the shared stage model: never 已配置 while the kernel is stopped, 已接入 once Mihomo runs (ADR-1)', async () => {
    const { wrapper, store } = await mountHome()
    const importNode = store.importCustomNodes(
      'name: Office\ntype: tailscale\nhostname: billow\nauth-key: tskey-auth-demo\nudp: true',
    )
    await settle(600)
    await importNode
    const baseGroup = store.snapshot.value.node_catalog[0]!
    store.snapshot.value = {
      ...store.snapshot.value,
      running_engine: null,
      kernel_running: false,
      node_catalog: [
        {
          ...baseGroup,
          nodes: [
            ...baseGroup.nodes,
            { name: 'Office · 自建', node_type: 'tailscale', tags: [], selected: false, delay_ms: null, failed: false },
          ],
        },
      ],
    }
    await settle(100)

    const badge = wrapper.get('[data-testid="home-tailscale-badge"]')
    expect(badge.text()).toBe('内核未运行')
    expect(badge.text()).not.toBe('已配置')
    expect(badge.classes()).not.toContain('ok')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).toBe('Office · 启动内核')

    store.snapshot.value = { ...store.snapshot.value, kernel_running: true }
    await settle(100)
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').text()).toBe('已接入')
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').classes()).toContain('ok')
    expect(wrapper.text()).not.toContain('已配置')
  })

  it('names the missing auth key for a Mihomo node saved with browser auth instead of claiming it is configured', async () => {
    const { wrapper, store } = await mountHome()
    const importNode = store.importCustomNodes('name: Lab\ntype: tailscale\nhostname: lab\nudp: true')
    await settle(600)
    await importNode
    const baseGroup = store.snapshot.value.node_catalog[0]!
    store.snapshot.value = {
      ...store.snapshot.value,
      running_engine: null,
      kernel_running: true,
      node_catalog: [
        {
          ...baseGroup,
          nodes: [
            ...baseGroup.nodes,
            { name: 'Lab', node_type: 'tailscale', tags: [], selected: false, delay_ms: null, failed: false },
          ],
        },
      ],
    }
    await settle(100)
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').text()).toBe('待填写密钥')
    expect(wrapper.get('[data-testid="home-tailscale-badge"]').classes()).toContain('warn')
    expect(wrapper.get('[data-testid="home-tailscale-summary"]').text()).toBe('Lab · 填写入网密钥')
  })

  it('hides home-tailscale-row when the Tailscale feature toggle is disabled (R8)', async () => {
    const { wrapper, store } = await mountHome()
    const saveBypass = store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '100.80.12.34' },
    })
    await settle(600)
    await saveBypass
    expect(wrapper.find('[data-testid="home-tailscale-row"]').exists()).toBe(true)

    const disableP = store.setTailscaleFeatureEnabled(false, { silent: true })
    await settle(600)
    await disableP
    expect(wrapper.find('[data-testid="home-tailscale-row"]').exists()).toBe(false)
  })
})
