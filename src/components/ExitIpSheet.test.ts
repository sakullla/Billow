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
})
