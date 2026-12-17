import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import { normalizeSnapshot, type KernelSettings } from '../lib/types'
import DnsPane from '../views/settings/DnsPane.vue'
import DnsImpactNotice from './DnsImpactNotice.vue'

const impact = (char: string) => ({
  dns_fields: 2, nameserver_count: 3, policy_entries: 1, host_entries: 1, fingerprint: char.repeat(64), invalid: false,
})
const cleanups: (() => void)[] = []

function setup(char: string, on = false) {
  const store = createStore(createDemoBackend())
  const state = store.snapshot.value
  state.config_values.dns_impact = char ? impact(char) : undefined
  state.settings.dns_override = on
  const save = vi.spyOn(store, 'saveSettings').mockImplementation(async (patch: Partial<KernelSettings>) => {
    Object.assign(state.settings, patch)
    store.snapshot.value = { ...state }
    return state
  })
  const global = { provide: { [STORE]: store } }
  const pane = mount(DnsPane, { global, attachTo: document.body })
  const notice = mount(DnsImpactNotice, { global, attachTo: document.body })
  cleanups.push(() => {
    pane.unmount()
    notice.unmount()
  })
  function refresh(next: string) {
    state.config_values = { ...state.config_values, dns_impact: impact(next) }
    store.snapshot.value = { ...state }
  }
  return { state, save, pane, notice, refresh }
}

async function click(id: string) {
  const button = document.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`)
  expect(button).toBeTruthy()
  button!.click()
  await flushPromises()
}

afterEach(() => {
  cleanups.splice(0).forEach(cleanup => cleanup())
  localStorage.clear()
  document.body.innerHTML = ''
})

describe('DNS override conflicts', () => {
  it('keeps the existing toggle path for a profile without DNS or hosts', async () => {
    const { save, state, notice, refresh } = setup('')
    state.config_values.dns_impact = { dns_fields: 0, host_entries: 0, fingerprint: '', invalid: false }
    await click('dns-override')
    expect(save).toHaveBeenCalledOnce()
    expect(save.mock.calls[0]?.[0]).toEqual({ dns_override: true, dns_impact_guard: '' })
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(false)
    state.active_id = 'with-dns'
    refresh('9')
    await flushPromises()
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(true)
    expect(state.settings.dns_override).toBe(true)
    expect(save).toHaveBeenCalledOnce()
  })

  it('previews conflicts, supports cancel and remembers only the accepted fingerprint', async () => {
    const { save, notice, state, refresh } = setup('a')
    await click('dns-override')
    expect(save).not.toHaveBeenCalled()
    expect(document.querySelector('[data-testid="dns-impact-details"]')?.textContent).toContain('2 个字段')
    expect(document.querySelector('[data-testid="dns-impact-details"]')?.textContent).toContain('3 个主 DNS 服务器 · 1 条解析策略')
    document.querySelector<HTMLButtonElement>('.modal .btn.ghost')!.click()
    await flushPromises()
    expect(state.settings.dns_override).toBe(false)
    await click('dns-override')
    await click('dns-impact-accept')
    expect(state.settings.dns_override).toBe(true)
    expect(save.mock.calls[0]?.[0]).toEqual({ dns_override: true, dns_impact_guard: 'a'.repeat(64) })
    expect(localStorage.getItem('billow.dnsOverride.acknowledged')).toBe('a'.repeat(64))
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(false)
    refresh('b')
    await flushPromises()
    await click('dns-impact-view')
    await click('dns-impact-accept')
    expect(save).toHaveBeenCalledOnce()
    state.active_id = 'different'
    refresh('b')
    await flushPromises()
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(false)
    refresh('c')
    await flushPromises()
    await click('dns-impact-view')
    await click('dns-impact-restore')
    expect(state.settings.dns_override).toBe(false)
    expect(save.mock.calls.at(-1)?.[0]).toEqual({ dns_override: false, dns_impact_guard: 'c'.repeat(64) })
  })

  it('reads the remembered decision on restart and prompts for changed contents only', async () => {
    const { save } = setup('d', true)
    await click('dns-impact-view')
    await click('dns-impact-accept')
    expect(save).not.toHaveBeenCalled()
    vi.resetModules()
    const { hasAcknowledgedDns } = await import('../lib/dnsImpact')
    expect(hasAcknowledgedDns(impact('d'))).toBe(true)
    expect(hasAcknowledgedDns(impact('e'))).toBe(false)
  })

  it('ignores an old confirmation button even before the modal unmounts', async () => {
    const { refresh, notice } = setup('1', true)
    await click('dns-impact-view')
    const accept = document.querySelector<HTMLButtonElement>('[data-testid="dns-impact-accept"]')!
    refresh('2')
    accept.click()
    await flushPromises()
    expect(localStorage.getItem('billow.dnsOverride.acknowledged')).toBeNull()
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(true)
  })

  it('does not acknowledge a new profile when a save finishes after refresh', async () => {
    const { save, state, refresh, notice } = setup('3')
    await click('dns-override')
    save.mockImplementationOnce(async () => {
      state.settings.dns_override = true
      refresh('4')
      return state
    })
    await click('dns-impact-accept')
    expect(localStorage.getItem('billow.dnsOverride.acknowledged')).toBeNull()
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(true)
  })

  it('keeps the override and the reminder after a failed restore', async () => {
    const { save, state, notice } = setup('5', true)
    await click('dns-impact-view')
    save.mockResolvedValueOnce(undefined)
    await click('dns-impact-restore')
    expect(state.settings.dns_override).toBe(true)
    expect(notice.find('[data-testid="dns-impact-notice"]').exists()).toBe(true)
    expect(document.querySelector('[data-testid="dns-impact-details"]')?.textContent).toContain('未保存')
    await click('dns-impact-restore')
    expect(state.settings.dns_override).toBe(false)
  })

  it('treats malformed counts as unreadable even when their sum looks valid', () => {
    const raw = { ...impact('6'), dns_fields: 1.5, host_entries: 0.5 }
    expect(normalizeSnapshot({ config_values: { dns_impact: raw } }).config_values.dns_impact?.invalid).toBe(true)
  })

  it('never applies a stale confirmation and keeps failed saves retryable', async () => {
    const { save, state, refresh } = setup('e')
    await click('dns-override')
    refresh('f')
    await flushPromises()
    expect(document.querySelector('[data-testid="dns-impact-accept"]')).toBeNull()
    await click('dns-override')
    save.mockResolvedValueOnce(undefined)
    await click('dns-impact-accept')
    expect(state.settings.dns_override).toBe(false)
    expect(document.querySelector('[data-testid="dns-impact-details"]')?.textContent).toContain('未保存')
    expect(document.querySelector('[data-testid="dns-impact-accept"]')).toBeTruthy()
  })

  it('rejects unreadable metadata and never renders a raw resolver URL', async () => {
    const { save, state } = setup('')
    state.config_values = normalizeSnapshot({
      config_values: { dns_impact: { ...impact('a'), fingerprint: 'https://private.test/' } },
    }).config_values
    await click('dns-override')
    expect(document.body.textContent).toContain('无法读取配置')
    expect(document.body.textContent).not.toContain('private.test')
    expect(document.querySelector('[data-testid="dns-impact-accept"]')).toBeNull()
    expect(save).not.toHaveBeenCalled()
  })
})
