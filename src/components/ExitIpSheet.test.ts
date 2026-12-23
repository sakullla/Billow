import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../App.vue'
import { createDemoBackend } from '../lib/demo'
import type { Store } from '../lib/store'

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await vi.dynamicImportSettled()
  await flushPromises()
}

const mounted: { unmount: () => void }[] = []

async function mountApp(width = 1200) {
  vi.useFakeTimers()
  const backend = createDemoBackend({})
  const wrapper = mount(App, { props: { backend, width }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(80)
  const store = (wrapper.vm as unknown as { store: Store }).store
  return { wrapper, backend, store }
}

function body() {
  return new DOMWrapper(document.body)
}

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  document.body.innerHTML = ''
  localStorage.clear()
  vi.useRealTimers()
})

describe('ExitIpSheet (R7)', () => {
  it('explains the offline state in place and offers to connect without any lookup', async () => {
    const { store, backend } = await mountApp()
    const exitSpy = vi.spyOn(backend, 'exitIp')
    store.go('proxies')
    await settle(40)

    store.openExitIpSheet()
    await settle(40)

    expect(store.page.value).toBe('proxies')
    expect(body().find('[data-testid="exit-ip-sheet"]').exists()).toBe(true)
    expect(body().get('[data-testid="exit-ip-sheet-offline"]').text()).toContain('连接后才能查询')
    expect(exitSpy).not.toHaveBeenCalled()

    await body().get('[data-testid="exit-ip-sheet-connect"]').trigger('click')
    await settle(1500)
    expect(store.snapshot.value.connected).toBe(true)
    // Connecting from the sheet does not jump pages either.
    expect(store.page.value).toBe('proxies')
    // The sheet asked for the exit IP, so connecting answers it once even with
    // the automatic lookup off, instead of leaving an empty sheet.
    expect(store.app.value?.auto_exit_ip).toBeFalsy()
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(body().get('[data-testid="exit-ip-sheet-ip"]').text()).toContain('203.0.113.42')
    expect(body().find('[data-testid="exit-ip-sheet-empty"]').exists()).toBe(false)
  })

  it('does not look up the exit IP on connect while the sheet is closed and auto lookup is off', async () => {
    const { wrapper, store, backend } = await mountApp()
    const exitSpy = vi.spyOn(backend, 'exitIp')
    await wrapper.get('[data-testid="power"]').trigger('click')
    await settle(2000)
    expect(store.snapshot.value.connected).toBe(true)
    expect(exitSpy).not.toHaveBeenCalled()
  })

  it('shows an on-demand hint instead of an empty body when connected without an answer', async () => {
    const { wrapper, store } = await mountApp()
    await wrapper.get('[data-testid="power"]').trigger('click')
    await settle(1500)
    store.openExitIpSheet()
    await settle(600)
    expect(body().find('[data-testid="exit-ip-sheet-ip"]').exists()).toBe(true)
    // An answer can be dropped (e.g. a lookup outlived its session); the sheet
    // then explains how to query rather than rendering nothing.
    store.exitIp.value = null
    await settle(40)
    expect(body().get('[data-testid="exit-ip-sheet-empty"]').text()).toContain('点击检测当前代理出口 IP')
    expect(body().get('[data-testid="exit-ip-sheet-refresh"]').attributes('disabled')).toBeUndefined()
  })

  it('queries once on open, shows IP, region, carrier, details, source and timing, and copies on tap', async () => {
    const { wrapper, store, backend } = await mountApp()
    await wrapper.get('[data-testid="power"]').trigger('click')
    await settle(1500)
    await store.setExitIpDetails(true)
    await settle(600)
    const exitSpy = vi.spyOn(backend, 'exitIp')
    store.go('profiles')
    await settle(40)

    store.openExitIpSheet()
    await settle(600)

    expect(store.page.value).toBe('profiles')
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(body().get('[data-testid="exit-ip-sheet-ip"]').text()).toContain('203.0.113.42')
    expect(body().get('[data-testid="exit-ip-sheet-region"]').text()).toContain('Hong Kong')
    expect(body().get('[data-testid="exit-ip-sheet-isp"]').text()).toContain('Google')
    expect(body().find('[data-testid="exit-ip-sheet-details"]').exists()).toBe(true)
    const meta = body().get('[data-testid="exit-ip-sheet-meta"]').text()
    expect(meta).toContain('ip.sb')
    expect(meta).toMatch(/\d{2}:\d{2}:\d{2}/)
    expect(meta).toMatch(/耗时 \d+ ms/)

    const copy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    await body().get('[data-testid="exit-ip-sheet-ip"]').trigger('click')
    expect(copy).toHaveBeenCalledWith('203.0.113.42', expect.any(String))

    // Reopening with a current answer shows it without another request.
    store.closeExitIpSheet()
    await settle(40)
    expect(body().find('[data-testid="exit-ip-sheet"]').exists()).toBe(false)
    store.openExitIpSheet()
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)

    // A node switch marks it stale; the sheet says so and re-query refreshes it.
    void store.selectNode('节点选择', '日本 01')
    await settle(800)
    expect(body().find('[data-testid="exit-ip-sheet-stale"]').exists()).toBe(true)
    await body().get('[data-testid="exit-ip-sheet-refresh"]').trigger('click')
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(2)
    expect(body().find('[data-testid="exit-ip-sheet-stale"]').exists()).toBe(false)
  })

  it('hands the current exit to the network check and the speed test', async () => {
    const { wrapper, store } = await mountApp()
    await wrapper.get('[data-testid="power"]').trigger('click')
    await settle(1500)
    store.openExitIpSheet()
    await settle(600)
    await body().get('[data-testid="exit-ip-sheet-check"]').trigger('click')
    await settle(40)
    expect(store.exitIpSheetOpen.value).toBe(false)
    expect(store.networkCheck.value).toMatchObject({ tab: 'services', nodes: [] })
    store.closeNetworkCheck()
    store.openExitIpSheet()
    await settle(600)
    await body().get('[data-testid="exit-ip-sheet-bandwidth"]').trigger('click')
    await settle(0)
    expect(store.exitIpSheetOpen.value).toBe(false)
    expect(store.bandwidthTestRequest.value).toMatchObject({ node: null })
  })
})
