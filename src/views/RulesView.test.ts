import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import RulesView from './RulesView.vue'

const cleanups: (() => void)[] = []

afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
})

async function mountRules(options: Parameters<typeof createDemoBackend>[0] = {}) {
  const backend = createDemoBackend(options)
  const store = createStore(backend)
  await store.start()
  store.go({ page: 'rules', tab: 'apps' })
  const wrapper = mount(RulesView, {
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  await flushPromises()
  return { wrapper, store, backend }
}

describe('RulesView › Apps tab (R3)', () => {
  it('renders AppRulesPanel under Rules › Apps, toggles routing, and enforces CWD traversal & DNS 53/853 LAN whitelist red lines', async () => {
    const { wrapper, store } = await mountRules({ os: 'windows', smart: true })

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="app-rules-panel"]').exists()).toBe(true)
    })

    // Default OFF: hides policy rows, rules list, and toolbar until enabled.
    expect(store.appRouting.value.enabled).toBe(false)
    expect(wrapper.find('[data-testid="app-rules-default-policy"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="app-rules-add"]').exists()).toBe(false)

    // Enable per-app routing and switch default policy.
    await wrapper.get('[data-testid="app-rules-master-toggle"]').trigger('click')
    await vi.waitFor(() => {
      expect(store.appRouting.value.enabled).toBe(true)
    })
    await wrapper.get('[data-testid="app-rules-default-policy"]').setValue('proxy')
    await vi.waitFor(() => {
      expect(store.appRouting.value.default_policy).toBe('proxy')
    })

    // Expand advanced policy disclosure and verify LAN/NAS whitelist rejects DNS ports 53 / 853.
    await wrapper.get('[data-testid="app-rules-advanced-toggle"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="app-rules-lan-whitelist-btn"]').trigger('click')
    await flushPromises()
    const modal = document.body.querySelector('.modal')!
    expect(modal).not.toBeNull()
    const inputs = modal.querySelectorAll<HTMLInputElement>('input')
    inputs[0]!.value = '192.168.1.0/24'
    inputs[0]!.dispatchEvent(new Event('input', { bubbles: true }))
    inputs[1]!.value = '53'
    inputs[1]!.dispatchEvent(new Event('input', { bubbles: true }))
    const addBtn = [...modal.querySelectorAll('button')].find((b) => b.textContent?.includes('添加条目'))!
    addBtn.click()
    await flushPromises()
    expect(modal.textContent).toContain('53 / 853')

    // Close whitelist modal, open new app rule editor, expand advanced matching, verify CWD `..` traversal is rejected.
    document.body.querySelector<HTMLElement>('.modal-head .icon-btn')?.click()
    await flushPromises()
    await wrapper.get('[data-testid="app-rules-add"]').trigger('click')
    await flushPromises()
    const editor = document.body.querySelector('.modal')!
    expect(editor).not.toBeNull()
    document.body.querySelector<HTMLElement>('[data-testid="app-rule-advanced-toggle"]')!.click()
    await flushPromises()
    const textareas = editor.querySelectorAll<HTMLTextAreaElement>('textarea')
    // Process name
    textareas[0]!.value = 'node.exe'
    textareas[0]!.dispatchEvent(new Event('input', { bubbles: true }))
    // CWD prefix containing `..`
    const cwdArea = [...textareas].find((el) => el.closest('label')?.textContent?.includes('CWD'))!
    cwdArea.value = 'C:\\work\\..\\secret'
    cwdArea.dispatchEvent(new Event('input', { bubbles: true }))
    document.body.querySelector<HTMLElement>('[data-testid="app-rule-save"]')!.click()
    await flushPromises()
    expect(editor.textContent).toContain('..')

    // Fix CWD and add split-lane preset -> saves rule cleanly.
    cwdArea.value = 'C:\\work\\ai'
    cwdArea.dispatchEvent(new Event('input', { bubbles: true }))
    document.body.querySelector<HTMLElement>('[data-testid="app-rule-add-split-lane"]')!.click()
    await flushPromises()
    expect(document.body.querySelector('[data-testid="split-lane-editor"]')).not.toBeNull()
    const presetCheckbox = document.body.querySelector<HTMLInputElement>(
      '[data-testid="split-lane-editor"] input[type="checkbox"]',
    )
    if (presetCheckbox) {
      presetCheckbox.click()
      await flushPromises()
    }
    document.body.querySelector<HTMLElement>('[data-testid="split-lane-commit"]')!.click()
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="app-rule-save"]')!.click()
    await vi.waitFor(() => {
      expect(store.appRouting.value.rules.length).toBeGreaterThanOrEqual(1)
    })
  })

  it('shows Mihomo degradation notices when rules use Rust-native features', async () => {
    const { wrapper, store } = await mountRules({ os: 'windows' })
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="app-rules-panel"]').exists()).toBe(true)
    })
    store.snapshot.value = {
      ...store.snapshot.value,
      engine: 'mihomo',
      app_rule_degradations: [
        { rule_id: 'r1', feature: 'shared_runtime_filter', message: '共享运行时命令行/CWD 过滤仅 Billow Rust 版支持' },
      ],
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="app-rules-degradations"]').exists()).toBe(true)
    expect(wrapper.get('[data-testid="app-rules-degradations"]').text()).toContain('Billow Rust')
  })
})
