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

async function pickSelectOption(trigger: HTMLElement | { trigger: (ev: string) => Promise<void> }, text: string) {
  if ('trigger' in trigger) await trigger.trigger('click')
  else trigger.click()
  await flushPromises()
  const option = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
    el.textContent?.includes(text),
  )
  expect(option, `option containing "${text}"`).toBeTruthy()
  option!.click()
  await flushPromises()
}

describe('RulesView › Apps tab (R3)', () => {
  it('renders AppRulesPanel under Rules › Apps, toggles routing, and enforces CWD traversal & DNS 53/853 LAN whitelist red lines with native controls', async () => {
    const { wrapper, store } = await mountRules({ os: 'windows', smart: true })

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="app-rules-panel"]').exists()).toBe(true)
    })

    // Default OFF: compact status bar hides default policy and toolbar actions until enabled.
    expect(store.appRouting.value.enabled).toBe(false)
    expect(wrapper.find('[data-testid="app-rules-default-policy"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="app-rules-pick-app"]').exists()).toBe(false)

    // Enable per-app routing and switch default policy via native SelectField (no raw <select>).
    await wrapper.get('[data-testid="app-rules-master-toggle"]').trigger('click')
    await vi.waitFor(() => {
      expect(store.appRouting.value.enabled).toBe(true)
      expect(wrapper.find('[data-testid="app-rules-default-policy"]').exists()).toBe(true)
    })
    expect(wrapper.findAll('select')).toHaveLength(0)
    await pickSelectOption(wrapper.get('[data-testid="app-rules-default-policy"]'), '默认代理')
    await vi.waitFor(() => {
      expect(store.appRouting.value.default_policy).toBe('proxy')
    })

    // Open global ··· menu -> LAN/NAS whitelist modal and verify DNS ports 53 / 853 are rejected.
    await wrapper.get('[data-testid="app-rules-global-menu-btn"]').trigger('click')
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="app-rules-lan-whitelist-btn"]')!.click()
    await flushPromises()
    const modal = document.body.querySelector('[data-testid="lan-whitelist-modal"]')!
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

    // Close whitelist modal, open custom rule editor via global menu, verify zero native select/checkbox and CWD `..` rejection.
    document.body.querySelector<HTMLElement>('.modal-head .icon-btn')?.click()
    await flushPromises()
    await wrapper.get('[data-testid="app-rules-global-menu-btn"]').trigger('click')
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="app-rules-add"]')!.click()
    await flushPromises()
    const editor = document.body.querySelector('[data-testid="app-rule-editor-modal"]')!
    expect(editor).not.toBeNull()
    expect(editor.querySelectorAll('select, input[type="checkbox"]')).toHaveLength(0)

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

    // Fix CWD and add split-lane preset using native Toggle -> saves rule cleanly.
    cwdArea.value = 'C:\\work\\ai'
    cwdArea.dispatchEvent(new Event('input', { bubbles: true }))
    document.body.querySelector<HTMLElement>('[data-testid="app-rule-add-split-lane"]')!.click()
    await flushPromises()
    const laneEditor = document.body.querySelector('[data-testid="split-lane-editor"]')!
    expect(laneEditor).not.toBeNull()
    expect(laneEditor.querySelectorAll('select, input[type="checkbox"]')).toHaveLength(0)
    const presetToggle = laneEditor.querySelector<HTMLButtonElement>('[data-testid^="split-lane-preset-"]')!
    presetToggle.click()
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="split-lane-commit"]')!.click()
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="app-rule-save"]')!.click()
    await vi.waitFor(() => {
      expect(store.appRouting.value.rules.length).toBeGreaterThanOrEqual(1)
    })
  })

  it('supports batch multi-select adding with real icons, inline quick switching, and one-click static proxy pinning (R3)', async () => {
    const { wrapper, store, backend } = await mountRules({ os: 'windows', smart: true })
    const pinSpy = vi.spyOn(backend, 'snapshotStaticAppProxy')

    await wrapper.get('[data-testid="app-rules-master-toggle"]').trigger('click')
    await vi.waitFor(() => {
      expect(store.appRouting.value.enabled).toBe(true)
    })

    // Open app picker, multi-select 3 installed apps, choose unified action, and batch-add.
    await wrapper.get('[data-testid="app-rules-pick-app"]').trigger('click')
    await vi.waitFor(() => {
      const picker = document.body.querySelector('[data-testid="app-rule-picker-modal"]')
      expect(picker).not.toBeNull()
      expect(picker!.querySelectorAll('[data-testid^="picker-app-"]').length).toBeGreaterThanOrEqual(3)
    })
    const appCards = Array.from(
      document.body.querySelectorAll<HTMLButtonElement>('[data-testid^="picker-app-"]:not(:disabled)'),
    ).slice(0, 3)
    expect(appCards).toHaveLength(3)
    for (const card of appCards) {
      card.click()
      await flushPromises()
    }
    const batchCommit = document.body.querySelector<HTMLButtonElement>('[data-testid="picker-batch-commit"]')!
    expect(batchCommit.textContent).toContain('3')
    batchCommit.click()
    await vi.waitFor(() => {
      expect(store.appRouting.value.rules).toHaveLength(3)
    })

    // Inline quick switch: switch the first rule's action from proxy to direct in one step without opening modal.
    const firstRule = store.appRouting.value.rules[0]!
    expect(wrapper.find(`[data-testid="app-rule-row-${firstRule.id}"]`).exists()).toBe(true)
    await pickSelectOption(wrapper.get(`[data-testid="app-rule-inline-action-${firstRule.id}"]`), '直连')
    await vi.waitFor(() => {
      expect(store.appRouting.value.rules.find((r) => r.id === firstRule.id)?.action).toBe('direct')
    })

    // Switch back to proxy and pick an inline target group.
    await pickSelectOption(wrapper.get(`[data-testid="app-rule-inline-action-${firstRule.id}"]`), '代理')
    await vi.waitFor(() => {
      expect(store.appRouting.value.rules.find((r) => r.id === firstRule.id)?.action).toBe('proxy')
    })
    await pickSelectOption(wrapper.get(`[data-testid="app-rule-inline-target-${firstRule.id}"]`), '流媒体')
    await vi.waitFor(() => {
      expect(store.appRouting.value.rules.find((r) => r.id === firstRule.id)?.target).toBe('流媒体')
    })

    // Static cross-subscription proxy: one-click pin from active subscription nodes without hand-writing YAML.
    await wrapper.get('[data-testid="app-rules-global-menu-btn"]').trigger('click')
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="app-rules-static-proxies-btn"]')!.click()
    await flushPromises()
    const staticModal = document.body.querySelector('[data-testid="static-proxies-modal"]')!
    expect(staticModal).not.toBeNull()
    expect(staticModal.querySelector('[data-testid="static-proxy-pin-section"]')).not.toBeNull()

    const aliasInput = staticModal.querySelector<HTMLInputElement>('[data-testid="static-proxy-pin-alias"]')!
    aliasInput.value = 'Pinned-JP'
    aliasInput.dispatchEvent(new Event('input', { bubbles: true }))
    staticModal.querySelector<HTMLButtonElement>('[data-testid="static-proxy-pin-btn"]')!.click()
    await vi.waitFor(() => {
      expect(pinSpy).toHaveBeenCalledTimes(1)
      expect((store.appRouting.value.static_proxies ?? []).some((p) => p.name === 'Pinned-JP')).toBe(true)
    })
    expect(staticModal.textContent).toContain('Pinned-JP')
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
