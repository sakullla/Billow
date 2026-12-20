import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE, type Store } from '../lib/store'
import BandwidthTestDialog from './BandwidthTestDialog.vue'

const mounted: { unmount: () => void }[] = []
const stores: Store[] = []

afterEach(() => {
  mounted.splice(0).forEach((w) => w.unmount())
  stores.splice(0).forEach((s) => s.stop())
  document.body.innerHTML = ''
  vi.useRealTimers()
})

async function settle(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function setup(connect = true) {
  vi.useFakeTimers()
  const backend = createDemoBackend()
  const store = createStore(backend)
  stores.push(store)
  void store.start()
  await settle(50)
  if (connect) {
    void store.connect()
    await settle(800)
  }
  return { backend, store }
}

function openDialog(store: Store) {
  const wrapper = mount(BandwidthTestDialog, {
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  mounted.push(wrapper)
  return wrapper
}

describe('BandwidthTestDialog (R8)', () => {
  it('never starts automatically on mount (zero background requests) and shows data consumption notice', async () => {
    const { backend, store } = await setup(true)
    const testSpy = vi.spyOn(backend, 'bandwidthTest')
    store.openBandwidthTest()
    openDialog(store)
    await settle(500)

    expect(testSpy).not.toHaveBeenCalled()
    expect(document.body.querySelector('[data-testid="bandwidth-data-notice"]')?.textContent).toContain('移动网络')
    expect(document.body.querySelector('[data-testid="bandwidth-start"]')).not.toBeNull()
  })

  it('shows offline state when disconnected and blocks testing until connected', async () => {
    const { backend, store } = await setup(false)
    const testSpy = vi.spyOn(backend, 'bandwidthTest')
    store.openBandwidthTest()
    openDialog(store)
    await settle(100)

    expect(document.body.querySelector('[data-testid="bandwidth-offline"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="bandwidth-start"]')).toBeNull()
    expect(testSpy).not.toHaveBeenCalled()
  })

  it('runs bounded download test on manual click, streams live speeds, and displays stop reason', async () => {
    const { backend, store } = await setup(true)
    const testSpy = vi.spyOn(backend, 'bandwidthTest')
    store.openBandwidthTest()
    openDialog(store)
    await settle(50)

    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-start"]')!.click()
    await settle(100)
    expect(document.body.querySelector('[data-testid="bandwidth-stop"]')).not.toBeNull()
    expect(document.body.querySelector('[data-testid="bandwidth-metrics"]')).not.toBeNull()

    await settle(500)
    expect(testSpy).toHaveBeenCalledTimes(1)
    expect(document.body.querySelector('[data-testid="bandwidth-stop-reason"]')?.textContent).toContain('字节上限')
    expect(document.body.querySelector('[data-testid="bandwidth-avg-speed"]')?.textContent).toMatch(/\/s/)
    expect(document.body.querySelector('[data-testid="bandwidth-peak-speed"]')?.textContent).toMatch(/\/s/)
    expect(document.body.querySelector('[data-testid="bandwidth-bytes"]')?.textContent).toContain('MB')
  })

  it('cancels an active test immediately when Stop is clicked', async () => {
    const { backend, store } = await setup(true)
    const cancelSpy = vi.spyOn(backend, 'cancelBandwidthTest')
    store.openBandwidthTest()
    openDialog(store)
    await settle(50)

    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-start"]')!.click()
    await settle(70)
    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-stop"]')!.click()
    await settle(200)

    expect(cancelSpy).toHaveBeenCalled()
    expect(document.body.querySelector('[data-testid="bandwidth-stop-reason"]')?.textContent).toContain('取消')
  })

  it('validates custom HTTPS URLs and rejects private/non-HTTPS endpoints without calling backend', async () => {
    const { backend, store } = await setup(true)
    const testSpy = vi.spyOn(backend, 'bandwidthTest')
    store.openBandwidthTest({ node: '日本 01', label: '日本 01' })
    openDialog(store)
    await settle(50)

    expect(document.body.querySelector('[data-testid="bandwidth-target"]')?.textContent).toContain('日本 01')

    // Switch to custom source
    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-source"] [data-value="custom"]')!.click()
    await settle(20)

    const input = document.body.querySelector<HTMLInputElement>('[data-testid="bandwidth-custom-url"]')!
    input.value = 'http://127.0.0.1/test.bin'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await settle(20)
    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-start"]')!.click()
    await settle(20)

    expect(document.body.querySelector('[data-testid="bandwidth-url-error"]')?.textContent).toContain('HTTPS')
    expect(testSpy).not.toHaveBeenCalled()

    // IPv6 loopback URL with bracketed hostname is rejected client-side before calling backend
    input.value = 'https://[::1]/test.bin'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await settle(20)
    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-start"]')!.click()
    await settle(20)

    expect(document.body.querySelector('[data-testid="bandwidth-url-error"]')?.textContent).toContain('HTTPS')
    expect(testSpy).not.toHaveBeenCalled()

    // Valid public HTTPS URL succeeds (for node probe, enable node_probe first)
    void store.saveSettings({ node_probe: true })
    await settle(400)
    input.value = 'https://speed.example.com/10mb.bin'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await settle(20)
    document.body.querySelector<HTMLButtonElement>('[data-testid="bandwidth-start"]')!.click()
    await settle(500)

    expect(testSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        node: '日本 01',
        customUrl: 'https://speed.example.com/10mb.bin',
      }),
    )
  })
})
