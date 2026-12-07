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
