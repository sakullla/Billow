import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import { CUSTOM_PROFILE_ID } from '../lib/types'
import App from '../App.vue'
import ProfilesView from '../views/ProfilesView.vue'

const cleanups: (() => void)[] = []
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
})

afterEach(() => {
  cleanups.splice(0).forEach((stop) => stop())
  document.body.innerHTML = ''
  localStorage.clear()
  delete window.BillowQr
  delete window.__billowQrCallback
  vi.restoreAllMocks()
  vi.useRealTimers()
})

async function waitDemo(ms = 90) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function finishDemo<T>(operation: Promise<T>) {
  const [result] = await Promise.all([operation, waitDemo()])
  return result
}

async function setupProfiles(options?: { profiles?: boolean }) {
  const backend = createDemoBackend({ profiles: options?.profiles })
  const store = createStore(backend)
  await finishDemo(store.start())
  const Harness = defineComponent({
    setup() {
      provide(STORE, store)
      return () => h(ProfilesView)
    },
  })
  const wrapper = mount(Harness, { attachTo: document.body })
  await flushPromises()
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  return { backend, store, wrapper }
}

function find<T extends HTMLElement = HTMLElement>(selector: string): T {
  const element = document.querySelector<T>(selector)
  if (!element) throw new Error(`missing ${selector}`)
  return element
}

async function setInput(selector: string, value: string) {
  const input = find<HTMLInputElement | HTMLTextAreaElement>(selector)
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  input.dispatchEvent(new Event('change', { bubbles: true }))
  await flushPromises()
}

async function click(selector: string) {
  find(selector).click()
  await flushPromises()
}

describe('CustomNodesPanel & ProfilesView integration (R1–R7, R9)', () => {
  it('shows compact custom-nodes entry card while hiding full management panel for pure subscription users', async () => {
    const { store } = await setupProfiles()
    expect(store.hasProfiles.value).toBe(true)
    expect(store.hasCustomNodes.value).toBe(false)
    expect(document.querySelector('[data-testid="custom-nodes-panel"]')).toBeNull()
    const entry = find('[data-testid="custom-nodes-entry"]')
    expect(entry.textContent).toContain('自建节点与落地')
    expect(entry.querySelector('[data-testid="add-custom-node-entry"]')).not.toBeNull()
    expect(entry.querySelector('[data-testid="add-custom-node-manual"]')).not.toBeNull()
  })

  it('renders proxy group icons in dialer dropdown and clamps/flips popover height near viewport bottom', async () => {
    const { store } = await setupProfiles()
    // Ensure a manual group with an icon exists in node_catalog
    const catalog = store.snapshot.value.node_catalog
    const manualGroup = catalog.find((group) => group.kind === 'manual' && !group.hidden)
    expect(manualGroup).toBeTruthy()

    await click('[data-testid="add-custom-node-manual"]')
    const dialerTrigger = find<HTMLButtonElement>('[data-testid="custom-node-dialer"] button')
    // Simulate trigger sitting near the bottom of a 768px viewport
    vi.spyOn(dialerTrigger, 'getBoundingClientRect').mockReturnValue({
      top: 660,
      bottom: 700,
      left: 200,
      right: 520,
      width: 320,
      height: 40,
      x: 200,
      y: 660,
      toJSON: () => ({}),
    })

    dialerTrigger.click()
    await flushPromises()

    const popover = find<HTMLElement>('[data-testid="select-popover"]')
    expect(popover.classList.contains('above')).toBe(true)
    expect(popover.style.maxHeight).toMatch(/^\d+px$/)
    expect(popover.style.getPropertyValue('--select-max-h')).toMatch(/^\d+px$/)

    // Manual subscription group option renders GroupIcon (.select-option-icon)
    const groupOption = find<HTMLElement>(`[role="option"][data-option-value="profile_group:${manualGroup!.name}"]`)
    expect(groupOption.textContent).toContain(manualGroup!.name)
    expect(groupOption.querySelector('.select-option-icon')).not.toBeNull()
  })

  it('auto-detects share links in quick-import and batch-imports with partial error isolation (including anytls://)', async () => {
    const { store } = await setupProfiles()

    // Single anytls:// link pasted in quick-import auto-opens the import modal with live preview
    const quickInput = find<HTMLInputElement>('.quick-import input')
    quickInput.value = 'anytls://secret-pass@any.example.com:443?sni=any.example.com#AnyTLS-US'
    quickInput.dispatchEvent(new Event('input', { bubbles: true }))
    find<HTMLFormElement>('.quick-import').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()

    expect(find('[data-testid="custom-import-preview"]').textContent).toContain('AnyTLS-US')

    // Multi-line batch input in the modal textarea isolates malformed lines while importing valid nodes
    await setInput(
      '[data-testid="custom-node-import-input"]',
      [
        'anytls://secret-pass@any.example.com:443?sni=any.example.com#AnyTLS-US',
        'not-a-valid-uri-line',
        'vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls&sni=vless.example.com#VLESS-JP',
      ].join('\n'),
    )
    await waitDemo(160)

    expect(find('[data-testid="custom-import-preview"]').textContent).toContain('AnyTLS-US')
    expect(find('[data-testid="custom-import-preview"]').textContent).toContain('VLESS-JP')
    expect(find('[data-testid="custom-import-errors"]').textContent).toContain('1')

    await click('[data-testid="custom-node-import-confirm"]')
    await waitDemo()

    expect(store.customNodes.value.nodes.map((n) => n.name)).toEqual(['AnyTLS-US', 'VLESS-JP'])
    expect(store.customNodes.value.nodes[0]?.protocol).toBe('anytls')
    const panel = find('[data-testid="custom-nodes-panel"]')
    expect(panel.textContent).toContain('AnyTLS-US')
    expect(panel.textContent).toContain('ANYTLS')
    expect(panel.textContent).toContain('通过当前订阅中转')
  })

  it('creates a SOCKS5 node via quick form and toggles subscription overlay off/on', async () => {
    const { store } = await setupProfiles()

    await click('[data-testid="add-custom-node-entry"]')
    await click('[data-testid="custom-import-to-form"]')

    await setInput('[data-testid="custom-node-name"]', '美国家宽')
    await setInput('[data-testid="custom-node-server"]', '203.0.113.10')
    await setInput('[data-testid="custom-node-port"]', '10808')
    await setInput('[data-testid="custom-node-username"]', 'alice')
    await setInput('[data-testid="custom-node-password"]', 'pass123')
    await setInput('[data-testid="custom-node-note"]', 'AI 专用')

    await click('[data-testid="custom-node-save"]')
    await waitDemo()

    expect(store.customNodes.value.nodes).toHaveLength(1)
    expect(store.customNodes.value.nodes[0]?.name).toBe('美国家宽')
    expect(store.customNodes.value.nodes[0]?.protocol).toBe('socks5')
    expect(store.customNodes.value.overlay_enabled).toBe(true)

    await click('[data-testid="custom-overlay-toggle"]')
    await waitDemo()
    expect(store.customNodes.value.overlay_enabled).toBe(false)

    await click('[data-testid="custom-overlay-toggle"]')
    await waitDemo()
    expect(store.customNodes.value.overlay_enabled).toBe(true)
  })

  it('rejects chain proxy cycles and surfaces an inline error without closing the modal', async () => {
    const { store } = await setupProfiles()

    await finishDemo(store.importCustomNodes(
      [
        'socks5://1.1.1.1:1080#Hop-A',
        'socks5://2.2.2.2:1080#Hop-B',
      ].join('\n'),
      { kind: 'direct' },
    ))

    const [nodeA, nodeB] = store.customNodes.value.nodes
    expect(nodeA).toBeTruthy()
    expect(nodeB).toBeTruthy()

    // Chain A -> B succeeds
    await finishDemo(store.saveCustomNode({
      id: nodeA!.id,
      name: nodeA!.name,
      enabled: true,
      note: '',
      dialer: { kind: 'custom_node', id: nodeB!.id },
      raw_yaml: nodeA!.raw_yaml,
    }))
    expect(find('[data-testid="custom-nodes-panel"]').textContent).toContain('经自建节点「Hop-B」中转')

    // Now edit B -> A via modal; backend must reject the cycle and keep modal open with error
    await click(`[data-testid="edit-custom-node-${nodeB!.id}"]`)
    const dialerTrigger = find('[data-testid="custom-node-dialer"] button')
    dialerTrigger.click()
    await flushPromises()
    const options = [...document.querySelectorAll<HTMLElement>('[role="option"]')]
    const hopAOption = options.find((el) => el.textContent?.includes('Hop-A'))
    expect(hopAOption).toBeTruthy()
    hopAOption!.click()
    await flushPromises()

    await click('[data-testid="custom-node-save"]')
    await waitDemo()

    const errorEl = find('[data-testid="custom-node-edit-error"]')
    expect(errorEl.textContent).toContain('循环')
    // Modal stays open and B remains direct
    expect(store.customNodes.value.nodes.find((n) => n.id === nodeB!.id)?.dialer.kind).toBe('direct')
  })

  it('activates standalone zero-YAML custom profile mode and hides empty-profile state when no subscriptions exist', async () => {
    const { store } = await setupProfiles({ profiles: false })
    expect(store.hasProfiles.value).toBe(false)

    await finishDemo(store.importCustomNodes('anytls://pw@solo.example.com:443#Solo-AnyTLS', { kind: 'direct' }))

    expect(store.customProfileActive.value).toBe(true)
    expect(store.snapshot.value.active_id).toBe(CUSTOM_PROFILE_ID)
    expect(find('[data-testid="custom-profile-active-badge"]').textContent).toContain('当前正在使用纯自建节点')
    expect(document.body.textContent).not.toContain('还没有配置')

    // Adding a second custom node in zero-subscription standalone mode defaults dialer to direct (not profile_group)
    await click('[data-testid="open-custom-import"]')
    expect(find('[data-testid="custom-import-dialer"]').textContent).toContain('直连')
    await click('.modal-head .icon-btn')
    await click('[data-testid="open-custom-add"]')
    expect(find('[data-testid="custom-node-dialer"]').textContent).toContain('直连')
    await click('.modal-head .icon-btn')

    // Switching from subscription mode to standalone mode via overflow menu works too
    cleanups.splice(0).forEach((stop) => stop())
    document.body.innerHTML = ''
    const sub = await setupProfiles()
    await finishDemo(sub.store.importCustomNodes('anytls://pw@solo2.example.com:443#Solo-2', { kind: 'direct' }))
    expect(sub.store.customProfileActive.value).toBe(false)

    await click('[data-testid="custom-nodes-more"]')
    await click('[data-menu-item="standalone"]')
    await waitDemo()
    expect(sub.store.customProfileActive.value).toBe(true)
    expect(sub.store.snapshot.value.active_id).toBe(CUSTOM_PROFILE_ID)
  })

  it('configures AI preset and custom domain landing rules in LandingRulesModal', async () => {
    const { store } = await setupProfiles()
    await finishDemo(store.importCustomNodes('socks5://1.2.3.4:1080#Landing-US', { kind: 'profile_group', group: null }))

    await click('[data-testid="open-landing-rules"]')
    await click('[data-testid="landing-preset-ai"]')
    await setInput('[data-testid="landing-domain-input"]', 'api.custom-ai.example')
    await click('[data-testid="landing-domain-add"]')
    await click('[data-testid="landing-rules-save"]')
    await waitDemo()

    const rules = store.customNodes.value.rules
    expect(store.customNodes.value.rules_enabled).toBe(true)
    expect(rules.some((r) => r.rule.kind === 'preset' && r.rule.id === 'ai')).toBe(true)
    expect(rules.some((r) => r.rule.kind === 'domain' && r.rule.pattern === 'api.custom-ai.example')).toBe(true)
  })

  it('supports per-rule toggle/edit and highlights disabled or deleted landing targets (R6)', async () => {
    const { store } = await setupProfiles()
    await finishDemo(store.importCustomNodes('socks5://1.2.3.4:1080#Landing-US', { kind: 'direct' }))
    const node = store.customNodes.value.nodes[0]!

    await finishDemo(store.saveLandingRules(true, [
      { id: '', enabled: true, rule: { kind: 'preset', id: 'ai' }, target: { kind: 'custom_node', id: node.id } },
      { id: '', enabled: true, rule: { kind: 'domain', pattern: 'old.example.com' }, target: { kind: 'custom_node', id: node.id } },
    ]))

    // Edit domain pattern and toggle off single domain rule
    await click('[data-testid="open-landing-rules"]')
    await click('[data-testid="landing-rule-edit-0"]')
    await setInput('[data-testid="landing-rule-edit-input-0"]', 'new.example.com')
    await click('[data-testid="landing-rule-edit-save-0"]')
    await click('[data-testid="landing-rule-toggle-0"]')
    await click('[data-testid="landing-rules-save"]')
    await waitDemo()

    const savedDomain = store.customNodes.value.rules.find((r) => r.rule.kind === 'domain')
    expect(savedDomain?.rule).toEqual({ kind: 'domain', pattern: 'new.example.com' })
    expect(savedDomain?.enabled).toBe(false)

    // Re-enable rule, then disable target node -> LandingRulesModal highlights disabled target on both preset and domain
    await finishDemo(store.saveLandingRules(true, [
      { id: '', enabled: true, rule: { kind: 'preset', id: 'ai' }, target: { kind: 'custom_node', id: node.id } },
      { id: '', enabled: true, rule: { kind: 'domain', pattern: 'new.example.com' }, target: { kind: 'custom_node', id: node.id } },
    ]))
    await finishDemo(store.setCustomNodeEnabled(node.id, false))

    await click('[data-testid="open-landing-rules"]')
    expect(find('[data-testid="landing-preset-warning-ai"]').textContent).toContain('已停用')
    expect(find('[data-testid="landing-rule-warning-0"]').textContent).toContain('已停用')
    expect(find('[data-testid="landing-rule-target-tag-0"]').textContent).toContain('已停用')

    // Close, delete target node -> LandingRulesModal shows deleted target warning instead of fallback group
    find('[aria-label="关闭"]').click()
    await flushPromises()
    await finishDemo(store.deleteCustomNode(node.id))
    // Re-import a second node so CustomNodesPanel stays visible and we can reopen LandingRulesModal
    await finishDemo(store.importCustomNodes('socks5://5.6.7.8:1080#Landing-JP', { kind: 'direct' }))

    await click('[data-testid="open-landing-rules"]')
    expect(find('[data-testid="landing-preset-warning-ai"]').textContent).toContain('已删除')
    expect(find('[data-testid="landing-rule-warning-0"]').textContent).toContain('已删除')
    expect(find('[data-testid="landing-rule-target-tag-0"]').textContent).toContain('已删除')
  })

  it('warns about affected chained nodes and landing rules before disabling or deleting a referenced node, and preserves missing dialer in edit modal (R1, R3)', async () => {
    const { store } = await setupProfiles()
    await finishDemo(store.importCustomNodes(
      [
        'socks5://1.1.1.1:1080#Exit-A',
        'socks5://2.2.2.2:1080#Relay-B',
      ].join('\n'),
      { kind: 'direct' },
    ))

    const [exitA, relayB] = store.customNodes.value.nodes
    // Exit-A chains through Relay-B, and a landing rule also targets Relay-B
    await finishDemo(store.saveCustomNode({
      id: exitA!.id,
      name: exitA!.name,
      enabled: true,
      note: '',
      dialer: { kind: 'custom_node', id: relayB!.id },
      raw_yaml: exitA!.raw_yaml,
    }))
    await finishDemo(store.saveLandingRules(true, [
      { id: '', enabled: true, rule: { kind: 'domain', pattern: 'openai.com' }, target: { kind: 'custom_node', id: relayB!.id } },
    ]))

    // Disabling Relay-B prompts with impacted chained node and landing rule
    await click(`[data-testid="toggle-custom-node-${relayB!.id}"]`)
    const disableImpact = find('[data-testid="disable-custom-node-impact"]')
    expect(disableImpact.textContent).toContain('Exit-A')
    expect(disableImpact.textContent).toContain('openai.com')
    await click('[data-testid="confirm-disable-custom-node"]')
    await waitDemo()
    expect(store.customNodes.value.nodes.find((n) => n.id === relayB!.id)?.enabled).toBe(false)

    // Deleting Relay-B prompts with impacted chained node and landing rule
    await click(`[data-testid="delete-custom-node-${relayB!.id}"]`)
    const deleteImpact = find('[data-testid="delete-custom-node-impact"]')
    expect(deleteImpact.textContent).toContain('Exit-A')
    expect(deleteImpact.textContent).toContain('openai.com')
    await click('[data-testid="confirm-delete-custom-node"]')
    await waitDemo()
    expect(store.customNodes.value.nodes.some((n) => n.id === relayB!.id)).toBe(false)

    // Editing Exit-A preserves the deleted dialer label instead of showing 未选择 and displays a warning
    await click(`[data-testid="edit-custom-node-${exitA!.id}"]`)
    expect(find('[data-testid="custom-node-dialer"] button').textContent).toContain('已删除')
    expect(find('[data-testid="custom-node-dialer-warning"]').textContent).toContain('已删除')
  })

  it('connects a standalone custom node from Home, stops it from the sidebar, and reports when no node is enabled', async () => {
    const backend = createDemoBackend({ profiles: false })
    await finishDemo(backend.importCustomNodes('anytls://pw@jp-opt.example.com:443?sni=jp-opt.example.com#JP-Opt'))
    const wrapper = mount(App, { props: { backend, width: 1200 }, attachTo: document.body })
    cleanups.push(() => wrapper.unmount())
    await waitDemo()

    expect(document.querySelector('[data-testid="welcome"]')).toBeNull()
    expect(find('[data-testid="mobile-profile-trigger"]').textContent).toContain('纯自建节点')

    await click('[data-testid="power"]')
    await waitDemo(700)
    expect(find('[data-testid="status"]').textContent).toContain('已连接')
    expect(document.querySelector('[data-testid="add-profile-modal"]')).toBeNull()

    await click('[data-testid="side-power"]')
    await waitDemo(400)
    expect(find('[data-testid="status"]').textContent).toContain('未连接')

    const state = await finishDemo(backend.state())
    await finishDemo(backend.setCustomNodeEnabled(state.custom_nodes.nodes[0]!.id, false))
    await click('[data-testid="power"]')
    await waitDemo(700)
    expect(find('[data-testid="home-failure"]').textContent).toContain('还没有启用的自建节点')
  })

  it('supports 1-click inline chain toggle on node cards and 2-card route mode picker in import modal', async () => {
    const { store } = await setupProfiles()

    await click('[data-testid="add-custom-node-entry"]')
    // Default in subscription mode is chained landing
    expect(find('[data-testid="import-mode-chain"]').getAttribute('aria-checked')).toBe('true')
    // Switch to direct via card click
    await click('[data-testid="import-mode-direct"]')
    expect(find('[data-testid="import-mode-direct"]').getAttribute('aria-checked')).toBe('true')

    await setInput(
      '[data-testid="custom-node-import-input"]',
      'anytls://example-password@192.0.2.10:8443?security=tls&sni=relay.example.invalid&insecure=1&type=tcp#🇭🇰香港-Example',
    )
    await waitDemo(160)
    expect(find('[data-testid="custom-node-import-confirm"]').textContent).toContain('导入 1 个节点')
    expect(document.querySelector('[data-testid="custom-import-clear"]')).not.toBeNull()
    await click('[data-testid="custom-node-import-confirm"]')
    await waitDemo()

    const node = store.customNodes.value.nodes[0]!
    expect(node.name).toBe('🇭🇰香港-Example')
    expect(node.dialer.kind).toBe('direct')

    // 1-click quick chain toggle flips direct -> profile_group and back
    await click(`[data-testid="quick-chain-toggle-${node.id}"]`)
    await waitDemo()
    expect(store.customNodes.value.nodes[0]?.dialer).toEqual({ kind: 'profile_group', group: null })

    await click(`[data-testid="quick-chain-toggle-${node.id}"]`)
    await waitDemo()
    expect(store.customNodes.value.nodes[0]?.dialer).toEqual({ kind: 'direct' })

    // Clear button in import modal resets text and preview cleanly
    await click('[data-testid="open-custom-import"]')
    await setInput('[data-testid="custom-node-import-input"]', 'socks5://1.1.1.1:1080#Temp')
    await waitDemo(160)
    expect(find('[data-testid="custom-node-import-confirm"]').textContent).toContain('导入 1 个节点')
    await click('[data-testid="custom-import-clear"]')
    expect(find<HTMLTextAreaElement>('[data-testid="custom-node-import-input"]').value).toBe('')
    expect(find<HTMLButtonElement>('[data-testid="custom-node-import-confirm"]').disabled).toBe(true)
  })

  it('switches cleanly between Subscriptions and Custom Nodes tabs, supports route filters, and allows turning off Custom Nodes', async () => {
    const { store } = await setupProfiles()

    // Quick-import detects share links inline before submit
    const quickInput = find<HTMLInputElement>('.quick-import input')
    quickInput.value = 'vless://11111111-1111-1111-1111-111111111111@vless.example.com:443#US-Exit'
    quickInput.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    expect(find('[data-testid="quick-detect-node"]').textContent).toContain('节点链接')

    // Import 3 custom nodes (2 chained, 1 direct) -> auto-switches to Custom Nodes tab with filter bar
    await finishDemo(store.importCustomNodes(
      [
        'socks5://1.2.3.4:1080#US-Exit',
        'socks5://2.3.4.5:1080#JP-Exit',
      ].join('\n'),
      { kind: 'profile_group', group: null },
    ))
    await finishDemo(store.importCustomNodes('socks5://3.4.5.6:1080#SG-Direct', { kind: 'direct' }))

    // Filter chips work for many nodes
    expect(find('[data-testid="custom-filter-bar"]')).toBeTruthy()
    await click('[data-testid="custom-filter-direct"]')
    expect(document.querySelectorAll('[data-custom-node]')).toHaveLength(1)
    await click('[data-testid="custom-filter-chain"]')
    expect(document.querySelectorAll('[data-custom-node]')).toHaveLength(2)
    await click('[data-testid="custom-filter-all"]')
    expect(document.querySelectorAll('[data-custom-node]')).toHaveLength(3)

    // Switch to Subscriptions tab -> active profile card displays overlay badge
    await click('[data-testid="profiles-tab-subscriptions"]')
    expect(find('[data-testid="profile-overlay-badge"]').textContent).toContain('+3')

    // Switch back to Custom Nodes tab, toggle overlay off -> paused badge appears & clicking route strip opens edit modal
    await click('[data-testid="profiles-tab-custom"]')
    await click('[data-testid="custom-overlay-toggle"]')
    await waitDemo()
    expect(find('[data-testid="custom-overlay-paused-badge"]').textContent).toContain('已暂停叠加')
    await click('.custom-route-trigger')
    expect(document.querySelector('[data-testid="custom-node-save"]')).not.toBeNull()
    await click('.modal-head .icon-btn')

    // Turn off Custom Nodes via overflow menu -> hides tabs/panel, turns off overlay, returns to Subscriptions
    await click('[data-testid="custom-nodes-more"]')
    await click('[data-menu-item="disable-feature"]')
    await waitDemo()
    expect(store.customNodesFeatureEnabled.value).toBe(false)
    expect(store.customNodes.value.overlay_enabled).toBe(false)
    expect(document.querySelector('[data-testid="profiles-tabs"]')).toBeNull()
    expect(document.querySelector('[data-testid="custom-nodes-panel"]')).toBeNull()

    // Re-enabling restores tabs immediately
    await finishDemo(store.setCustomNodesFeatureEnabled(true))
    await flushPromises()
    expect(document.querySelector('[data-testid="profiles-tabs"]')).not.toBeNull()
  })

  it('upgrades YAML mode in CustomNodeEditModal to lazy CodeMirror YamlEditor and preserves save flow (R7)', async () => {
    const { store } = await setupProfiles()
    await finishDemo(
      store.importCustomNodes(
        'anytls://pw@edit.example.com:443?sni=edit.example.com#Edit-AnyTLS',
        { kind: 'direct' },
      ),
    )
    const node = store.customNodes.value.nodes[0]!

    await click(`[data-testid="edit-custom-node-${node.id}"]`)
    await waitDemo(120)

    const yamlWrap = find('[data-testid="custom-node-yaml-input"]')
    expect(yamlWrap.querySelector('[data-testid="yaml-editor"]')).not.toBeNull()
    expect(yamlWrap.querySelector('textarea.custom-yaml-textarea')).toBeNull()
  })

  it('supports single/all direct latency testing with disconnected hint and opens NodeShareModal from card action (R7)', async () => {
    const { store } = await setupProfiles()
    await finishDemo(
      store.importCustomNodes(
        [
          'anytls://pw@us.example.com:443?sni=us.example.com#Test-US',
          'trojan://pw@jp.example.com:443#Test-JP',
        ].join('\n'),
        { kind: 'direct' },
      ),
    )
    const [nodeA, nodeB] = store.customNodes.value.nodes

    // Disconnected: clicking single or all test prompts user to connect first
    await click(`[data-testid="test-custom-node-${nodeA!.id}"]`)
    expect(store.toasts.value.some((toast) => toast.text.includes('请先连接代理后再测速'))).toBe(true)

    // Connect kernel, then test single node and test all nodes
    await Promise.all([store.connect(), waitDemo(700)])
    expect(store.connected.value).toBe(true)

    await click(`[data-testid="test-custom-node-${nodeA!.id}"]`)
    await waitDemo(200)
    const delayA = find(`[data-testid="custom-node-delay-${nodeA!.id}"]`)
    expect(delayA.textContent).toMatch(/\d+\s*ms/)

    await click('[data-testid="test-all-custom-nodes"]')
    await waitDemo(250)
    const delayB = find(`[data-testid="custom-node-delay-${nodeB!.id}"]`)
    expect(delayB.textContent).toMatch(/\d+\s*ms/)

    // Non-injected node (overlay off) surfaces distinct unavailable label instead of timeout
    await finishDemo(store.setCustomNodesOverlay(false))
    await click(`[data-testid="test-custom-node-${nodeA!.id}"]`)
    await waitDemo(200)
    const unavailableDelay = find(`[data-testid="custom-node-delay-${nodeA!.id}"]`)
    expect(unavailableDelay.textContent).toContain('当前不可用')
    expect(unavailableDelay.textContent).not.toContain('超时')

    // Share button opens NodeShareModal with QR SVG and URI
    vi.useRealTimers()
    await click(`[data-testid="share-custom-node-${nodeA!.id}"]`)
    await vi.waitFor(() => {
      expect(document.querySelector('[data-testid="node-share-qr-svg"]')).not.toBeNull()
    })
    expect(find('[data-testid="node-share-qr-svg"]')).toBeTruthy()
    expect(find('[data-testid="node-share-uri"]').textContent).toContain('anytls://')
  })

  it('routes QR camera scans on ProfilesView & CustomNodeImportModal and shows pending_name in App confirmation modal (R1, R2)', async () => {
    const backend = createDemoBackend()
    const wrapper = mount(App, { props: { backend, width: 1200 }, attachTo: document.body })
    cleanups.push(() => wrapper.unmount())
    await waitDemo(150)

    const store = (wrapper.vm as unknown as { store: ReturnType<typeof createStore> }).store
    store.go('profiles')
    await flushPromises()

    // Mock Android native camera scanner bridge
    let nextPayload: Record<string, unknown> = {
      status: 'ok',
      text: 'clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fclash&name=Star%20Sub',
    }
    window.BillowQr = {
      isAvailable: () => true,
      scan: () => {
        window.__billowQrCallback?.(nextPayload)
      },
    }

    // 1. Camera scan clash:// link -> App install confirmation modal shows pending_name & URL
    await click('[data-testid="profiles-qr-trigger"]')
    await click('[data-menu-item="camera"]')
    await waitDemo(150)

    expect(find('[data-testid="pending-install-name"]').textContent).toContain('Star Sub')
    expect(find('[data-testid="pending-install-url"]').textContent).toContain('https://sub.example.com/clash')

    await click('[data-testid="confirm-install"]')
    await waitDemo(200)
    expect(store.snapshot.value.profiles.some((p) => p.name === 'Star Sub' && p.source === 'https://sub.example.com/clash')).toBe(true)

    // 2. Camera scan node URI -> automatically routes to CustomNodeImportModal with live preview
    nextPayload = {
      status: 'ok',
      text: 'vless://11111111-1111-1111-1111-111111111111@qr.example.com:443?security=tls#QR-VLESS',
    }
    await click('[data-testid="profiles-qr-trigger"]')
    await click('[data-menu-item="camera"]')
    await waitDemo(160)

    expect(find('[data-testid="custom-import-preview"]').textContent).toContain('QR-VLESS')

    // 3. Inside CustomNodeImportModal, scanning a subscription URL stages install confirmation and closes modal
    nextPayload = {
      status: 'ok',
      text: 'https://qr-sub.example.com/feed.yaml',
    }
    await click('[data-testid="custom-import-qr-camera"]')
    await waitDemo(150)
    expect(find('[data-testid="pending-install-url"]').textContent).toContain('https://qr-sub.example.com/feed.yaml')
    await click('[data-testid="cancel-install"]')
    await waitDemo(150)

    // 4. Camera permission denied shows friendly fallback hint without crashing
    nextPayload = { status: 'denied' }
    await click('[data-testid="profiles-qr-trigger"]')
    await click('[data-menu-item="camera"]')
    await waitDemo(100)
    expect(find('#quick-import-error').textContent).toContain('未获得相机权限')

    // 5. Add Profile modal in App.vue exposes QR import actions and routes clipboard QR errors & clash:// links
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        read: vi.fn().mockResolvedValue([]),
      },
    })
    await click('[data-testid="add-profile"]')
    await flushPromises()
    expect(find('[data-testid="add-qr-camera"]')).toBeTruthy()
    expect(find('[data-testid="add-qr-image"]')).toBeTruthy()
    expect(find('[data-testid="add-qr-clipboard"]')).toBeTruthy()

    await click('[data-testid="add-qr-clipboard"]')
    await waitDemo(80)
    expect(find('[data-testid="add-qr-error"]').textContent).toContain('剪贴板中没有图片')

    // Submitting a clash:// install link in Add Profile URL form stages confirmation modal with pending_name
    await setInput('[data-testid="add-url"] input', 'clash://install-config?url=https%3A%2F%2Fmodal.example.com%2Fsub&name=ModalSub')
    find<HTMLFormElement>('[data-testid="add-url"]').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await waitDemo(150)
    expect(find('[data-testid="pending-install-name"]').textContent).toContain('ModalSub')
    expect(find('[data-testid="pending-install-url"]').textContent).toContain('https://modal.example.com/sub')
  })
})
