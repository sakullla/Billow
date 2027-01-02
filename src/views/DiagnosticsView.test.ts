import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import { createStore, STORE } from '../lib/store'
import DiagnosticsView from './DiagnosticsView.vue'

const cleanups: (() => void)[] = []

async function settle(ms = 50) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function mountPage() {
  vi.useFakeTimers()
  const backend = createDemoBackend()
  const store = createStore(backend)
  store.start()
  await settle()
  const wrapper = mount(DiagnosticsView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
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

describe('Diagnostics page on desktop (R2, R7)', () => {

  it('opens the tool a link names and leaves the page on troubleshooting', async () => {
    const { store } = await mountPage()
    store.setTab('diagnostics', 'dns-query')
    await flushPromises()
    expect(store.dnsQueryOpen.value).toBe(true)
    expect(store.tabs.diagnostics).toBe('troubleshooting')
  })

  it('keeps one main button: connecting while offline, then the check, then the way out of a found cause', async () => {
    const { wrapper, store, backend } = await mountPage()
    await vi.dynamicImportSettled()
    await flushPromises()
    const main = () => wrapper.findAll('.btn.primary').map((button) => button.attributes('data-testid'))
    expect(main()).toEqual(['trouble-connect'])
    void store.connect()
    await settle(1500)
    expect(main()).toEqual(['trouble-start'])
    vi.spyOn(backend, 'dnsQuery').mockRejectedValue(new Error('timeout'))
    vi.spyOn(backend, 'exitIp').mockResolvedValue({ ip: '192.0.2.7', region: '', isp: '', service: '', time_ms: 0 })
    vi.spyOn(backend, 'serviceProbe').mockResolvedValue([])
    await wrapper.get('[data-testid="trouble-start"]').trigger('click')
    await settle(500)
    expect(wrapper.get('[data-testid="trouble-conclusion"]').text()).toContain('连接有问题')
    expect((wrapper.get('[data-testid="trouble-details"]').element as HTMLDetailsElement).open).toBe(false)
    expect(main()).toEqual(['trouble-dns'])
  })

  it('keeps ExitGuardPanel quiet when off, creates rules via scenario presets & region chips with native controls, and exposes ··· row menu (R5)', async () => {
    const { wrapper, store, backend } = await mountPage()
    await vi.dynamicImportSettled()
    await flushPromises()
    const notifSpy = vi.spyOn(backend, 'testDesktopNotification')
    const checkSpy = vi.spyOn(backend, 'exitGuardCheckNow')

    // Default off & empty: quiet compact single row without notification test or add-rule clutter.
    expect(wrapper.find('[data-testid="exit-guard-panel"]').exists()).toBe(true)
    expect(store.exitGuard.value.config.enabled).toBe(false)
    expect(wrapper.find('[data-testid="exit-guard-test-notif"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="exit-guard-add-rule"]').exists()).toBe(false)

    // Enable Exit Guard -> reveals controls & notification test.
    await wrapper.get('[data-testid="exit-guard-master-toggle"]').trigger('click')
    await settle(100)
    expect(store.exitGuard.value.config.enabled).toBe(true)
    await wrapper.get('[data-testid="exit-guard-test-notif"]').trigger('click')
    await flushPromises()
    expect(notifSpy).toHaveBeenCalledTimes(1)

    // Open New Rule modal: verify zero native <select> or <input type="checkbox">.
    await wrapper.get('[data-testid="exit-guard-add-rule"]').trigger('click')
    await flushPromises()
    const modal = document.body.querySelector('.modal')!
    expect(modal).not.toBeNull()
    expect(modal.querySelector('[data-testid="exit-guard-preset"]')).not.toBeNull()
    expect(modal.querySelectorAll('select, input[type="checkbox"]')).toHaveLength(0)

    // Pick AI account stability preset (pre-fills JP/US/SG + ChatGPT/Claude), add TW region chip, and save.
    modal.querySelector<HTMLElement>('[data-testid="exit-guard-preset"] [data-value="ai_guard"]')!.click()
    await flushPromises()
    modal.querySelector<HTMLElement>('[data-testid="exit-guard-country-TW"]')!.click()
    await flushPromises()
    modal.querySelector<HTMLButtonElement>('[data-testid="exit-guard-save-rule"]')!.click()
    await settle(120)

    expect(store.exitGuard.value.config.rules.length).toBe(1)
    const rule = store.exitGuard.value.config.rules[0]!
    expect(rule.allowedCountries).toEqual(expect.arrayContaining(['JP', 'US', 'SG', 'TW']))
    expect(rule.requiredAiServices).toContain('chatgpt')
    expect(rule.requiredAiServices).toContain('claude')

    // Rule row converges actions into Toggle + ··· overflow menu.
    const row = wrapper.get(`[data-testid="exit-guard-rule-${rule.id}"]`)
    expect(row.find(`[data-testid="exit-guard-rule-toggle-${rule.id}"]`).exists()).toBe(true)
    await row.get(`[data-testid="exit-guard-rule-more-${rule.id}"]`).trigger('click')
    await flushPromises()
    const menuItems = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'))
    const checkItem = menuItems.find((el) => el.textContent?.includes('立即巡检'))
    expect(checkItem).toBeTruthy()
    checkItem!.click()
    await settle(120)
    expect(checkSpy).toHaveBeenCalledWith(rule.id)
  })
})
