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

describe('HomeView on-demand Exit IP (R5) & explicit Traffic Stats entry (R8)', () => {
  it('shows an explicit traffic stats button even when disconnected with recording off and opens the dialog', async () => {
    const { wrapper, store } = await mountHome()

    expect(store.connected.value).toBe(false)
    expect(store.app.value?.traffic_history).toBe(false)

    const statsBtn = wrapper.find('[data-testid="home-traffic-stats"]')
    expect(statsBtn.exists()).toBe(true)
    expect(statsBtn.text()).toContain('流量统计')

    await statsBtn.trigger('click')
    await flushPromises()
    expect(store.trafficStatsOpen.value).toBe(true)
    expect(document.querySelector('[data-testid="traffic-off"]')).not.toBeNull()

    // Also keeps the chart-level entry visible once connected even while recording is off.
    store.trafficStatsOpen.value = false
    await flushPromises()
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(store.connected.value).toBe(true)
    expect(wrapper.find('[data-testid="home-traffic-stats"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="open-traffic-stats"]').exists()).toBe(true)
  })

  it('always renders the Exit IP card when connected with auto-query off, checks manually on click, and marks stale on switches without background requests', async () => {
    const { wrapper, store, backend } = await mountHome()
    const exitSpy = vi.spyOn(backend, 'exitIp')

    // Offline + auto-query off -> card stays hidden and makes no request.
    expect(store.autoExitIp.value).toBe(false)
    expect(wrapper.find('[data-testid="exit-ip-card"]').exists()).toBe(false)
    expect(exitSpy).not.toHaveBeenCalled()

    // Connect -> card appears in on-demand state with zero background requests.
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    expect(exitSpy).not.toHaveBeenCalled()

    const card = () => wrapper.find('[data-testid="exit-ip-card"]')
    expect(card().exists()).toBe(true)
    expect(card().classes()).toContain('on-demand')
    expect(card().find('[data-testid="exit-ip-on-demand-hint"]').exists()).toBe(true)
    const detectBtn = card().find('[data-testid="exit-ip-query"]')
    expect(detectBtn.exists()).toBe(true)
    expect(detectBtn.text()).toContain('检测出口 IP')
    expect(detectBtn.attributes('disabled')).toBeUndefined()

    // Manual click performs a single check and renders the exit IP result.
    await detectBtn.trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(card().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(card().find('[data-testid="exit-ip-stale"]').exists()).toBe(false)

    // Switching node or mode marks the result stale without firing any automatic request.
    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(card().find('[data-testid="exit-ip-stale"]').exists()).toBe(true)
    expect(card().find('[data-testid="exit-ip-stale"]').text()).toContain('可能已变化')

    // Manual refresh re-checks and clears the stale marker; failure retains the previous IP.
    exitSpy.mockRejectedValueOnce(new Error('出口 IP 查询超时'))
    await card().find('[data-testid="exit-ip-refresh"]').trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(2)
    expect(card().find('[data-testid="exit-ip-error"]').text()).toContain('出口 IP 查询超时')
    expect(card().find('[data-testid="exit-ip-value"]').text()).toBe('203.0.113.42')
    expect(card().find('[data-testid="exit-ip-stale"]').exists()).toBe(true)

    await card().find('[data-testid="exit-ip-refresh"]').trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(3)
    expect(card().find('[data-testid="exit-ip-error"]').exists()).toBe(false)
    expect(card().find('[data-testid="exit-ip-stale"]').exists()).toBe(false)
  })

  it('renders localized English labels for on-demand Exit IP and Traffic Stats', async () => {
    const { wrapper } = await mountHome({ systemLocale: 'en' })
    expect(wrapper.find('[data-testid="home-traffic-stats"]').text()).toContain('Traffic stats')

    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)
    const card = wrapper.find('[data-testid="exit-ip-card"]')
    expect(card.exists()).toBe(true)
    expect(card.find('[data-testid="exit-ip-query"]').text()).toContain('Detect exit IP')
    expect(card.find('[data-testid="exit-ip-on-demand-hint"]').text()).toContain('no background requests')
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
    await wrapper.find('[data-testid="power"]').trigger('click')
    await settle(1500)

    const autoToggle = wrapper.find('[data-testid="exit-ip-auto-toggle"]')
    expect(autoToggle.exists()).toBe(true)
    expect(autoToggle.attributes('aria-pressed')).toBe('false')
    await autoToggle.trigger('click')
    await settle(300)
    expect(store.autoExitIp.value).toBe(true)
    expect(autoToggle.attributes('aria-pressed')).toBe('true')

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
