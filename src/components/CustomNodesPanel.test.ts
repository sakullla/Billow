import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, nextTick, provide } from 'vue'
import { createDemoBackend } from '../lib/demo'
import * as qrImport from '../lib/qrImport'
import { createStore, STORE } from '../lib/store'
import { CUSTOM_PROFILE_ID } from '../lib/types'
import App from '../App.vue'
import AppsView from '../views/AppsView.vue'
import ConnectionsView from '../views/ConnectionsView.vue'
import ProfilesView from '../views/ProfilesView.vue'
import ProxiesView from '../views/ProxiesView.vue'
import ResourcesView from '../views/ResourcesView.vue'
import RulesView from '../views/RulesView.vue'
import CustomNodesPanel from './CustomNodesPanel.vue'
import ConfigViewer from './ConfigViewer.vue'
import YamlEditor from './YamlEditor.vue'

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

async function openCustomNodesMoreItem(testId: string) {
  await click('[data-testid="custom-nodes-more"]')
  await click(`[data-testid="${testId}"]`)
}

async function openCustomNodeMenuItem(nodeId: string, testId: string) {
  await click(`[data-testid="custom-node-more-${nodeId}"]`)
  await click(`[data-testid="${testId}"]`)
}

it('windows custom cards and keeps the original node identity after scrolling and searching', async () => {
  const store = createStore(createDemoBackend())
  const nodes = Array.from({ length: 1000 }, (_, i) => ({
    id: String(i), name: `Node ${i}`, protocol: 'ss', enabled: true, note: '', raw_yaml: '',
    dialer: { kind: 'direct' as const },
  }))
  store.snapshot.value = { ...store.snapshot.value, custom_nodes: { ...store.customNodes.value, nodes } }
  const main = document.createElement('main')
  main.className = 'main'
  document.body.appendChild(main)
  const view = mount(CustomNodesPanel, { attachTo: main, global: { provide: { [STORE]: store } } })
  cleanups.push(() => { view.unmount(); store.stop() })
  await flushPromises()
  expect(view.findAll('[data-custom-node]').length).toBeLessThan(40)
  main.scrollTop = 139500
  main.dispatchEvent(new Event('scroll'))
  await flushPromises()
  expect(view.find('[data-custom-node="999"]').exists()).toBe(true)
  await view.get('[data-testid="custom-node-search"]').setValue('Node 121')
  expect(view.findAll('[data-custom-node]')).toHaveLength(1)
  await view.get('.custom-route-trigger').trigger('click')
  expect(view.emitted('openEdit')?.[0]?.[0]).toEqual(nodes[121])
})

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

  it('removes persistent quick-import bar and batch-imports share links with partial error isolation (including anytls://)', async () => {
    const { store } = await setupProfiles()

    // Persistent quick-import bar is removed in favor of unified Add modal & drag-and-drop
    expect(document.querySelector('form.quick-import')).toBeNull()

    // Staged custom-node import request auto-opens the import modal with live preview
    store.customNodeImportRequest.value = 'anytls://secret-pass@any.example.com:443?sni=any.example.com#AnyTLS-US'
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

    // Now edit B -> A via card overflow menu & modal; backend must reject the cycle and keep modal open with error
    await openCustomNodeMenuItem(nodeB!.id, `edit-custom-node-${nodeB!.id}`)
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
    await openCustomNodesMoreItem('open-custom-add')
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

    await openCustomNodesMoreItem('open-landing-rules')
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
    await openCustomNodesMoreItem('open-landing-rules')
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

    await openCustomNodesMoreItem('open-landing-rules')
    expect(find('[data-testid="landing-preset-warning-ai"]').textContent).toContain('已停用')
    expect(find('[data-testid="landing-rule-warning-0"]').textContent).toContain('已停用')
    expect(find('[data-testid="landing-rule-target-tag-0"]').textContent).toContain('已停用')

    // Close, delete target node -> LandingRulesModal shows deleted target warning instead of fallback group
    find('[aria-label="关闭"]').click()
    await flushPromises()
    await finishDemo(store.deleteCustomNode(node.id))
    // Re-import a second node so CustomNodesPanel stays visible and we can reopen LandingRulesModal
    await finishDemo(store.importCustomNodes('socks5://5.6.7.8:1080#Landing-JP', { kind: 'direct' }))

    await openCustomNodesMoreItem('open-landing-rules')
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

    // Deleting Relay-B via card overflow menu prompts with impacted chained node and landing rule
    await openCustomNodeMenuItem(relayB!.id, `delete-custom-node-${relayB!.id}`)
    const deleteImpact = find('[data-testid="delete-custom-node-impact"]')
    expect(deleteImpact.textContent).toContain('Exit-A')
    expect(deleteImpact.textContent).toContain('openai.com')
    await click('[data-testid="confirm-delete-custom-node"]')
    await waitDemo()
    expect(store.customNodes.value.nodes.some((n) => n.id === relayB!.id)).toBe(false)

    // Editing Exit-A preserves the deleted dialer label instead of showing 未选择 and displays a warning
    await openCustomNodeMenuItem(exitA!.id, `edit-custom-node-${exitA!.id}`)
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

    // 1-click quick chain toggle flips direct -> profile_group immediately, and chained -> direct asks confirmation
    await click(`[data-testid="quick-chain-toggle-${node.id}"]`)
    await waitDemo()
    expect(store.customNodes.value.nodes[0]?.dialer).toEqual({ kind: 'profile_group', group: null })

    await click(`[data-testid="quick-chain-toggle-${node.id}"]`)
    await click('[data-testid="confirm-quick-direct"]')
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

    expect(document.querySelector('form.quick-import')).toBeNull()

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

    // Turn off Custom Nodes via overflow menu -> asks confirmation, then hides tabs/panel & turns off overlay
    await click('[data-testid="custom-nodes-more"]')
    await click('[data-menu-item="disable-feature"]')
    await click('[data-testid="confirm-disable-custom-feature"]')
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

    await openCustomNodeMenuItem(node.id, `edit-custom-node-${node.id}`)
    await waitDemo(120)

    // AnyTLS now opens in the 9-protocol visual form and switches cleanly to CodeMirror YamlEditor
    expect(find<HTMLInputElement>('[data-testid="custom-node-sni"]').value).toBe('edit.example.com')
    await click('[data-testid="custom-node-edit-mode"] [data-value="yaml"]')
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

    // Share action in card overflow menu opens NodeShareModal with QR SVG and URI
    vi.useRealTimers()
    await openCustomNodeMenuItem(nodeA!.id, `share-custom-node-${nodeA!.id}`)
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
    await click('[data-testid="profiles-more-trigger"]')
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
    await click('[data-testid="profiles-more-trigger"]')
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

    // 4. Camera permission denied shows standalone QR error banner without crashing
    nextPayload = { status: 'denied' }
    await click('[data-testid="profiles-more-trigger"]')
    await click('[data-menu-item="camera"]')
    await waitDemo(100)
    expect(find('[data-testid="profiles-qr-error"]').textContent).toContain('未获得相机权限')
    await click('[data-testid="profiles-qr-error-dismiss"]')
    expect(document.querySelector('[data-testid="profiles-qr-error"]')).toBeNull()

    // 5. Add Profile modal in App.vue exposes QR import actions and routes clipboard QR errors & clash:// links
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        read: vi.fn().mockResolvedValue([]),
      },
    })
    await click('[data-testid="add-profile"]')
    await flushPromises()
    // QR import lives in the dialog's 扫码 section.
    await click('[data-testid="add-profile-kind"] [data-value="qr"]')
    expect(find('[data-testid="add-qr-camera"]')).toBeTruthy()
    expect(find('[data-testid="add-qr-image"]')).toBeTruthy()
    expect(find('[data-testid="add-qr-clipboard"]')).toBeTruthy()

    await click('[data-testid="add-qr-clipboard"]')
    await waitDemo(80)
    expect(find('[data-testid="add-qr-error"]').textContent).toContain('剪贴板中没有图片')

    // Submitting a clash:// install link in Add Profile URL form stages confirmation modal with pending_name
    await click('[data-testid="add-profile-kind"] [data-value="url"]')
    await setInput('[data-testid="add-url"] input', 'clash://install-config?url=https%3A%2F%2Fmodal.example.com%2Fsub&name=ModalSub')
    find<HTMLFormElement>('[data-testid="add-url"]').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await waitDemo(150)
    expect(find('[data-testid="pending-install-name"]').textContent).toContain('ModalSub')
    expect(find('[data-testid="pending-install-url"]').textContent).toContain('https://modal.example.com/sub')
  })

  it('T6: preserves fields across simple/YAML switch, keeps extra SOCKS5 YAML keys, provides fixed_proxy select, Enter submit, and unsaved leave guards', async () => {
    const { store } = await setupProfiles()

    // 1. CustomNodeEditModal: mode switch preserves typed fields & unsaved leave guard intercepts cancel
    await click('[data-testid="add-custom-node-manual"]')
    await setInput('[data-testid="custom-node-name"]', 'Keep-Fields')
    await setInput('[data-testid="custom-node-server"]', '198.51.100.5')
    await setInput('[data-testid="custom-node-port"]', '10809')

    // Switch simple -> YAML preserves fields
    await click('[data-testid="custom-node-edit-mode"] [data-value="yaml"]')
    await waitDemo(80)
    expect(find<HTMLInputElement>('[data-testid="custom-node-yaml-name"]').value).toBe('Keep-Fields')

    // Attempting to close with unsaved edits triggers leave guard
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="discard-custom-node-edit"]')).not.toBeNull()
    await click('[data-testid="discard-custom-node-edit"]')
    expect(document.querySelector('[data-testid="custom-node-save"]')).toBeNull()

    // 2. Existing SOCKS5 node with extra YAML keys preserves those keys when saved in quick form
    const extraSocksYaml = [
      'name: Extra-Socks',
      'type: socks5',
      'server: 198.51.100.20',
      'port: 1080',
      'ip-version: ipv4',
      'interface-name: eth0',
    ].join('\n')
    await finishDemo(store.saveCustomNode({
      name: 'Extra-Socks',
      enabled: true,
      note: '',
      dialer: { kind: 'direct' },
      raw_yaml: extraSocksYaml,
    }))
    const socksNode = store.customNodes.value.nodes[0]!
    await openCustomNodeMenuItem(socksNode.id, `edit-custom-node-${socksNode.id}`)
    expect(find('[data-testid="custom-node-extra-keys-hint"]').textContent).toContain('2')

    // Fixed proxy uses SelectField dropdown when catalog has nodes
    const dialerTrigger = find('[data-testid="custom-node-dialer"] button')
    dialerTrigger.click()
    await flushPromises()
    find<HTMLElement>('[role="option"][data-option-value="fixed_proxy"]').click()
    await flushPromises()
    const fixedProxyTrigger = find<HTMLButtonElement>('[data-testid="custom-node-fixed-proxy"]')
    expect(fixedProxyTrigger.getAttribute('role')).toBe('combobox')
    fixedProxyTrigger.click()
    await flushPromises()
    const firstProxyOpt = document.querySelector<HTMLElement>('[data-testid="select-popover"] [role="option"]')
    expect(firstProxyOpt).not.toBeNull()
    firstProxyOpt!.click()
    await flushPromises()

    await setInput('[data-testid="custom-node-port"]', '1081')
    // Submit via Enter on form
    find<HTMLFormElement>('#custom-node-edit-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await waitDemo()
    const updatedSocks = store.customNodes.value.nodes.find((n) => n.id === socksNode.id)!
    expect(updatedSocks.raw_yaml).toContain('port: 1081')
    expect(updatedSocks.raw_yaml).toContain('ip-version: ipv4')
    expect(updatedSocks.raw_yaml).toContain('interface-name: eth0')
    expect(updatedSocks.dialer.kind).toBe('fixed_proxy')

    // 2b. List-item SOCKS5 YAML with extra keys & nested block dedents cleanly to valid root YAML
    const listItemSocksYaml = [
      '- name: List-Socks',
      '  type: socks5',
      '  server: 198.51.100.30',
      '  port: 1080',
      '  ip-version: ipv4',
      '  ws-opts:',
      '    path: /ws',
    ].join('\n')
    await finishDemo(store.saveCustomNode({
      name: 'List-Socks',
      enabled: true,
      note: '',
      dialer: { kind: 'direct' },
      raw_yaml: listItemSocksYaml,
    }))
    // Preserve exact list-item YAML indentation on the node (matching Rust backend output)
    store.snapshot.value = {
      ...store.snapshot.value,
      custom_nodes: {
        ...store.snapshot.value.custom_nodes,
        nodes: store.snapshot.value.custom_nodes.nodes.map((n) =>
          n.name === 'List-Socks' ? { ...n, raw_yaml: listItemSocksYaml } : n,
        ),
      },
    }
    await flushPromises()
    const listSocksNode = store.customNodes.value.nodes.find((n) => n.name === 'List-Socks')!
    const saveSpy = vi.spyOn(store, 'saveCustomNode')
    await openCustomNodeMenuItem(listSocksNode.id, `edit-custom-node-${listSocksNode.id}`)
    await setInput('[data-testid="custom-node-port"]', '1082')
    await click('[data-testid="custom-node-save"]')
    await waitDemo()
    const submittedYaml = saveSpy.mock.calls.at(-1)?.[0]?.raw_yaml ?? ''
    const submittedLines = submittedYaml.split('\n')
    expect(submittedLines).toContain('port: 1082')
    expect(submittedLines).toContain('ip-version: ipv4')
    expect(submittedLines).toContain('ws-opts:')
    expect(submittedLines).toContain('  path: /ws')
    expect(submittedLines.some((line) => line.startsWith('  ip-version:'))).toBe(false)
    saveSpy.mockRestore()

    // 3. Unsupported protocol (e.g. wireguard) hides visual form switcher; AnyTLS supports visual form
    await finishDemo(store.saveCustomNode({
      name: 'WG-Tunnel',
      enabled: true,
      note: '',
      dialer: { kind: 'direct' },
      raw_yaml: 'name: WG-Tunnel\ntype: wireguard\nserver: 198.51.100.9\nport: 51820\nip: 10.0.0.2/32\nprivate-key: abc\npublic-key: def',
    }))
    const wgNode = store.customNodes.value.nodes.find((n) => n.name === 'WG-Tunnel')!
    await openCustomNodeMenuItem(wgNode.id, `edit-custom-node-${wgNode.id}`)
    expect(document.querySelector('[data-testid="custom-node-edit-mode"]')).toBeNull()
    await click('.modal-head .icon-btn')

    // 4. LandingRulesModal unsaved leave guard
    await openCustomNodesMoreItem('open-landing-rules')
    await click('[data-testid="landing-preset-ai"]')
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="discard-landing-rules"]')).not.toBeNull()
    await click('[data-testid="discard-landing-rules"]')
    expect(document.querySelector('[data-testid="landing-rules-save"]')).toBeNull()
  })

  it('T6: appends on paste in CustomNodeImportModal, shows failed source lines, and supports latency sort, batch actions & auto-reset disabled filter in CustomNodesPanel', async () => {
    const readText = vi.fn().mockResolvedValue('socks5://2.2.2.2:1080#Node-B')
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { readText },
    })
    const { store } = await setupProfiles()

    // Import modal: paste appends instead of overwriting, and shows failed source line
    await click('[data-testid="add-custom-node-entry"]')
    await setInput('[data-testid="custom-node-import-input"]', 'socks5://1.1.1.1:1080#Node-A\nbad-link-source')
    await waitDemo(160)
    expect(find('[data-testid="custom-import-errors"]').textContent).toContain('bad-link-source')

    await click('[data-testid="custom-import-paste"]')
    await waitDemo(160)
    const textareaVal = find<HTMLTextAreaElement>('[data-testid="custom-node-import-input"]').value
    expect(textareaVal).toContain('Node-A')
    expect(textareaVal).toContain('Node-B')

    await click('[data-testid="custom-node-import-confirm"]')
    await waitDemo()
    expect(store.customNodes.value.nodes).toHaveLength(2)

    // Auto-reset disabled filter when last disabled node is re-enabled
    const [nodeA, nodeB] = store.customNodes.value.nodes
    await finishDemo(store.setCustomNodeEnabled(nodeA!.id, false))
    await click('[data-testid="custom-filter-disabled"]')
    expect(document.querySelectorAll('[data-custom-node]')).toHaveLength(1)
    await click(`[data-testid="toggle-custom-node-${nodeA!.id}"]`)
    await waitDemo()
    expect(document.querySelectorAll('[data-custom-node]')).toHaveLength(2)

    // Latency sort orders faster tested node first
    store.customNodeDelays.value = {
      [nodeA!.id]: { id: nodeA!.id, name: nodeA!.name, runtime_name: null, delay_ms: 220, failed: false, error: null },
      [nodeB!.id]: { id: nodeB!.id, name: nodeB!.name, runtime_name: null, delay_ms: 45, failed: false, error: null },
    }
    await flushPromises()
    await click('[data-testid="custom-nodes-sort"]')
    const sortedIds = [...document.querySelectorAll<HTMLElement>('[data-custom-node]')].map((el) => el.dataset.customNode)
    expect(sortedIds).toEqual([nodeB!.id, nodeA!.id])

    // Filter bar no longer repeats the batch toggle; batch mode is entered via header overflow menu
    expect(document.querySelector('[data-testid="custom-filter-bar"] [data-testid="custom-batch-toggle"]')).toBeNull()
    await openCustomNodesMoreItem('custom-batch-toggle')
    await click('[data-testid="custom-batch-select-all"]')
    await click('[data-testid="custom-batch-disable"]')
    await waitDemo(200)
    expect(store.customNodes.value.nodes.every((n) => !n.enabled)).toBe(true)
  })

  it('T6: ProfilesView keeps override editor open on apply failure, renders diff/stale preview, saves+updates URL, ignores selection click, and watches overrideRequest reactively', async () => {
    const { store } = await setupProfiles()
    const active = store.current.value!

    // Reactive overrideRequest works when ProfilesView is already mounted
    store.overrideRequest.value = { id: active.id, append: '+rules:\n  - DOMAIN,diff.example.com,DIRECT' }
    await waitDemo(120)
    expect(document.querySelector('[data-testid="override-preview"]')).not.toBeNull()

    // Preview shows line diff, supports copy, and marks stale on subsequent edit
    await click('[data-testid="override-preview"]')
    await waitDemo(300)
    expect(find('[data-testid="override-preview-diff"]').textContent).toContain('diff.example.com')
    expect(document.querySelector('[data-testid="override-preview-copy"]')).not.toBeNull()

    // Active override apply failure keeps editor open (undo stack intact) and surfaces error
    const origApply = store.backend.enable.bind(store.backend)
    vi.spyOn(store.backend, 'enable').mockImplementationOnce(async () => {
      throw new Error('kernel rejected override')
    })
    const saveOverrideBtn = [...document.querySelectorAll<HTMLButtonElement>('.modal-foot .btn.primary')].at(-1)!
    saveOverrideBtn.click()
    await waitDemo(150)
    expect(document.querySelector('[data-testid="override-preview"]')).not.toBeNull()
    expect(find('.editor-error').textContent).toContain('kernel rejected override')

    // Restoring enable closes cleanly
    vi.spyOn(store.backend, 'enable').mockImplementationOnce(origApply)
    saveOverrideBtn.click()
    await waitDemo(1000)
    expect(document.querySelector('[data-testid="override-preview"]')).toBeNull()

    // Edit profile: changing URL reveals "保存并更新" and triggers unsaved leave guard
    const updateSpy = vi.spyOn(store, 'update')
    await click(`[data-menu-trigger="${active.id}"]`)
    const editItem = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find((el) => el.textContent?.includes('编辑信息'))!
    editItem.click()
    await flushPromises()
    await setInput('[data-testid="profile-edit-url"]', 'https://updated-sub.example.com/feed.yaml')
    expect(document.querySelector('[data-testid="save-and-update-profile"]')).not.toBeNull()
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="discard-profile-edit"]')).not.toBeNull()
    find<HTMLButtonElement>('[data-testid="discard-profile-edit"]').previousElementSibling?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await flushPromises()
    await click('[data-testid="save-and-update-profile"]')
    await waitDemo(200)
    expect(updateSpy).toHaveBeenCalledWith(active.id)

    // Delete active/override profile shows impact warning
    await click(`[data-menu-trigger="${active.id}"]`)
    const removeItem = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find((el) => el.textContent?.includes('删除'))!
    removeItem.click()
    await flushPromises()
    expect(find('[data-testid="remove-profile-impact"]').textContent).toContain('正在使用中')
  })

  it('T6: ResourcesView renders GEO errors in-modal, decouples single-row updates, hides false geo no-match, virtualizes large rule-set details, and shows 0-rule empty state', async () => {
    const backend = createDemoBackend({ manyProviders: true })
    const store = createStore(backend)
    await finishDemo(store.start())
    await Promise.all([store.connect(), waitDemo(700)])

    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(ResourcesView)
      },
    })
    const wrapper = mount(Harness, { attachTo: document.body })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await waitDemo(200)

    // Searching "geo" must NOT show false provider-no-match banner
    await setInput('[data-testid="provider-search"]', 'geo')
    expect(document.querySelector('[data-testid="geo-card"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="provider-no-match"]')).toBeNull()
    await setInput('[data-testid="provider-search"]', '')

    // GEO modal surfaces download error in-place with retry button
    vi.spyOn(backend, 'upgradeGeo').mockRejectedValueOnce(new Error('geo download timeout'))
    await click('[data-testid="open-geo-settings"]')
    await click('[data-testid="upgrade-geo-geoip"]')
    await waitDemo(100)
    expect(find('[data-testid="geo-modal-error"]').textContent).toContain('失败')
    expect(document.querySelector('[data-testid="geo-modal-retry"]')).not.toBeNull()
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()

    // Updating one slow rule provider must NOT disable sibling rule providers
    let releaseSlow!: () => void
    const slowPromise = new Promise<void>((resolve) => {
      releaseSlow = resolve
    })
    const origAction = backend.providerAction.bind(backend)
    vi.spyOn(backend, 'providerAction').mockImplementation(async (kind, name, action) => {
      if (kind === 'rule' && name === 'Google') await slowPromise
      return origAction(kind, name, action)
    })
    const googleUpdateBtn = find<HTMLButtonElement>('[data-provider="Google"] .provider-actions button')
    const siblingUpdateBtn = find<HTMLButtonElement>('[data-provider="Apple"] .provider-actions button')
    googleUpdateBtn.click()
    await flushPromises()
    expect(googleUpdateBtn.disabled).toBe(true)
    expect(siblingUpdateBtn.disabled).toBe(false)
    releaseSlow()
    await waitDemo(200)

    // Proxy provider detail includes Update button
    const firstProxy = store.snapshot.value.profiles.length ? document.querySelector<HTMLButtonElement>('[data-section="proxy"] .provider-open') : null
    if (firstProxy) {
      firstProxy.click()
      await waitDemo(150)
      expect(document.querySelector('[data-testid="detail-update-proxy"]')).not.toBeNull()
      await click('[data-testid="close-provider-detail"]')
    }

    // 0-rule rule-set renders EmptyState instead of blank space
    vi.spyOn(backend, 'providerDetail').mockResolvedValueOnce({
      kind: 'rule',
      name: 'Google',
      total: 0,
      source: 'https://example.com/empty.yaml',
      notice: null,
      proxies: [],
      rules: [],
    })
    await click('[data-testid="open-provider-Google"]')
    await waitDemo(100)
    expect(document.querySelector('[data-testid="detail-rules-empty"]')).not.toBeNull()
    await click('[data-testid="close-provider-detail"]')

    // Large rule-set detail uses virtual scrolling without manual detail-show-more
    const bigRules = Array.from({ length: 1200 }, (_, i) => `DOMAIN-SUFFIX,site${i}.example.com`)
    vi.spyOn(backend, 'providerDetail').mockResolvedValueOnce({
      kind: 'rule',
      name: 'Google',
      total: 1200,
      source: 'https://example.com/big.mrs',
      notice: null,
      proxies: [],
      rules: bigRules,
    })
    await click('[data-testid="open-provider-Google"]')
    await waitDemo(100)
    expect(document.querySelector('[data-testid="detail-show-more"]')).toBeNull()
    const renderedDetailRows = document.querySelectorAll('[data-testid="detail-rules-list"] .detail-rule-row')
    expect(renderedDetailRows.length).toBeGreaterThan(10)
    expect(renderedDetailRows.length).toBeLessThan(80)
  })

  it('T6: RulesView removes 300-row manual cap, preserves filter on profile refresh, prefills DNS query, and restores all disabled rules; AppsView supports selected filter, rollback on failure & bulk confirm; ConfigViewer exposes touch YAML toolbar', async () => {
    const backend = createDemoBackend({ platform: 'android' })
    const disabledKeys = new Set<string>()
    const buildBigRules = () =>
      Array.from({ length: 420 }, (_, idx) => {
        const key = `big-rule-${idx}`
        return {
          key,
          kind: 'DOMAIN-SUFFIX',
          payload: idx === 0 ? 'google.com' : `host${idx}.example.com`,
          proxy: idx % 2 === 0 ? 'DIRECT' : '节点选择',
          disabled: disabledKeys.has(key),
          hit_count: 420 - idx,
          last_hit: null,
        }
      })
    vi.spyOn(backend, 'rules').mockImplementation(async () => ({
      rules: buildBigRules(),
      disabled: [...disabledKeys],
      error: null,
    }))
    vi.spyOn(backend, 'setRuleDisabled').mockImplementation(async (key, disabled) => {
      if (disabled) disabledKeys.add(key)
      else disabledKeys.delete(key)
      return { rules: buildBigRules(), disabled: [...disabledKeys], error: null }
    })

    const store = createStore(backend)
    await finishDemo(store.start())
    await Promise.all([store.connect(), waitDemo(700)])

    // 1. RulesView
    const RulesHarness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(RulesView)
      },
    })
    const rulesWrap = mount(RulesHarness, { attachTo: document.body })
    cleanups.push(() => {
      rulesWrap.unmount()
      store.stop()
    })
    await waitDemo(200)

    // No 300-row manual "show-more-rules" button even with >300 rules, and scrolling past row 300 renders directly
    expect(document.querySelector('[data-testid="show-more-rules"]')).toBeNull()
    const ruleScrollerEl = find<HTMLElement>('[data-testid="rule-scroll"]')
    ruleScrollerEl.scrollTop = 18000
    ruleScrollerEl.dispatchEvent(new Event('scroll'))
    await flushPromises()
    expect(Number(find('[data-testid="rule-row"]').getAttribute('data-row-index'))).toBeGreaterThan(300)
    ruleScrollerEl.scrollTop = 0
    ruleScrollerEl.dispatchEvent(new Event('scroll'))
    await flushPromises()

    // Disable a rule, then restore all disabled rules in one click
    await click('[data-testid="rule-toggle"]')
    await waitDemo(200)
    expect(document.querySelector('[data-testid="rule-restore-all-disabled"]')).not.toBeNull()
    await click('[data-testid="rule-restore-all-disabled"]')
    await waitDemo(250)
    expect(document.querySelector('[data-testid="rule-restore-all-disabled"]')).toBeNull()

    // Filter survives background profile updated_ms refresh
    await setInput('.rule-toolbar input[type="search"]', 'google')
    await flushPromises()
    const active = store.snapshot.value.profiles.find((p) => p.current)!
    store.snapshot.value = {
      ...store.snapshot.value,
      profiles: store.snapshot.value.profiles.map((p) =>
        p.id === active.id ? { ...p, updated_ms: Date.now() + 5000 } : p,
      ),
    }
    await waitDemo(120)
    expect(find<HTMLInputElement>('.rule-toolbar input[type="search"]').value).toBe('google')

    // Matcher DNS query button prefills domain via store.openDnsQuery
    const dnsSpy = vi.spyOn(store, 'openDnsQuery')
    vi.spyOn(store, 'matchRule').mockResolvedValueOnce({
      normalized_host: 'probe.example.com',
      normalized_ip: null,
      effective_port: 443,
      effective_process: null,
      matched: null,
      skipped_disabled: [],
      preceding_uncertain: [
        {
          row_index: 0,
          rule_key: 'r0',
          kind: 'GEOIP',
          payload: 'CN',
          proxy: 'DIRECT',
          reason: '需要 DNS 解析',
          needs_dns: true,
          provider_name: null,
        },
      ],
    })
    await click('.rules [data-testid="page-toolbar-more"]')
    await click('[data-testid="rule-match-toggle"]')
    await setInput('[data-testid="rule-match-target"]', 'probe.example.com')
    find<HTMLFormElement>('[data-testid="rule-match-form"]').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await waitDemo(100)
    await click('[data-testid="rule-match-uncertain-dns"]')
    expect(dnsSpy).toHaveBeenCalledWith('probe.example.com')
    rulesWrap.unmount()

    // 2. AppsView: selected filter, system tag sibling, rollback on failure, bulk confirm
    const AppsHarness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(AppsView)
      },
    })
    const appsWrap = mount(AppsHarness, { attachTo: document.body })
    cleanups.push(() => appsWrap.unmount())
    await flushPromises()

    // Select an app, filter by "已选"
    const initialExcluded = new Set(store.snapshot.value.excluded)
    const firstUnchecked = [...document.querySelectorAll<HTMLElement>('.app-row')].find(
      (el) => el.getAttribute('aria-checked') === 'false',
    )!
    const pkg = firstUnchecked.dataset.app!
    // Rollback on failure
    vi.spyOn(store, 'setAppRules').mockResolvedValueOnce(undefined)
    firstUnchecked.click()
    await waitDemo(750)
    expect(
      find(`.app-row[data-app="${pkg}"]`).getAttribute('aria-checked'),
    ).toBe(String(initialExcluded.has(pkg)))

    // Selected filter chip filters to checked apps
    if (store.snapshot.value.excluded.length > 0) {
      await click('[data-testid="apps-selected-filter"]')
      const visibleApps = [...document.querySelectorAll<HTMLElement>('.app-row')]
      expect(visibleApps.every((el) => el.getAttribute('aria-checked') === 'true')).toBe(true)
      await click('[data-testid="apps-selected-filter"]')
    }

    // Bulk action requires confirmation modal
    await click('.apps [data-testid="page-toolbar-more"]')
    const clearItem = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find((el) => el.textContent?.includes('清空'))
    if (clearItem && !clearItem.hasAttribute('disabled')) {
      clearItem.click()
      await flushPromises()
      expect(document.querySelector('[data-testid="confirm-apps-bulk"]')).not.toBeNull()
    }
    appsWrap.unmount()

    // 3. ConfigViewer YAML tab exposes touch-friendly YamlEditor toolbar
    store.configView.value = 'yaml'
    const CfgHarness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(ConfigViewer)
      },
    })
    const cfgWrap = mount(CfgHarness, { attachTo: document.body })
    cleanups.push(() => cfgWrap.unmount())
    await waitDemo(150)
    expect(document.querySelector('[data-testid="yaml-editor-toolbar"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="yaml-toolbar-search"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="yaml-toolbar-wrap"]')).not.toBeNull()
    // Readonly YAML viewer hides undo/redo
    expect(document.querySelector('[data-testid="yaml-toolbar-undo"]')).toBeNull()
    await click('[data-testid="yaml-toolbar-wrap"]')
    expect(find('[data-testid="yaml-toolbar-wrap"]').getAttribute('aria-pressed')).toBe('true')
  })

  it('T6: restores focus to trigger element in LIFO order after confirming discard in stacked modals (CustomNodeEdit, CustomNodeImport, LandingRules, ProfilesView edit)', async () => {
    const { store } = await setupProfiles()
    const active = store.current.value!

    // 1. CustomNodeEditModal: discard closes child modal before parent modal and restores focus to trigger
    const manualTrigger = find<HTMLButtonElement>('[data-testid="add-custom-node-manual"]')
    manualTrigger.focus()
    expect(document.activeElement).toBe(manualTrigger)
    manualTrigger.click()
    await flushPromises()
    await setInput('[data-testid="custom-node-name"]', 'Unsaved Node')
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    const discardEditBtn = find<HTMLButtonElement>('[data-testid="discard-custom-node-edit"]')
    discardEditBtn.click()
    await nextTick()
    expect(document.querySelector('[data-testid="discard-custom-node-edit"]')).toBeNull()
    expect(document.querySelector('[data-testid="custom-node-save"]')).not.toBeNull()
    await flushPromises()
    expect(document.querySelector('[data-testid="custom-node-save"]')).toBeNull()
    expect(document.activeElement).toBe(manualTrigger)

    // 2. CustomNodeImportModal: discard closes child modal before parent modal and restores focus to trigger
    const importTrigger = find<HTMLButtonElement>('[data-testid="add-custom-node-entry"]')
    importTrigger.focus()
    expect(document.activeElement).toBe(importTrigger)
    importTrigger.click()
    await flushPromises()
    await setInput('[data-testid="custom-node-import-input"]', 'socks5://1.1.1.1:1080#Temp')
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    const discardImportBtn = find<HTMLButtonElement>('[data-testid="discard-custom-import"]')
    discardImportBtn.click()
    await nextTick()
    expect(document.querySelector('[data-testid="discard-custom-import"]')).toBeNull()
    expect(document.querySelector('[data-testid="custom-node-import-confirm"]')).not.toBeNull()
    await flushPromises()
    expect(document.querySelector('[data-testid="custom-node-import-confirm"]')).toBeNull()
    expect(document.activeElement).toBe(importTrigger)

    // 3. ProfilesView profile-info edit modal: discard closes child modal before parent modal and restores focus to menu trigger
    const menuTrigger = find<HTMLButtonElement>(`[data-menu-trigger="${active.id}"]`)
    menuTrigger.focus()
    expect(document.activeElement).toBe(menuTrigger)
    menuTrigger.click()
    await flushPromises()
    const editItem = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find((el) =>
      el.textContent?.includes('编辑信息'),
    )!
    editItem.click()
    await flushPromises()
    await setInput('[data-testid="profile-edit-url"]', 'https://unsaved-change.example.com/sub.yaml')
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    const discardProfileEditBtn = find<HTMLButtonElement>('[data-testid="discard-profile-edit"]')
    discardProfileEditBtn.click()
    await nextTick()
    expect(document.querySelector('[data-testid="discard-profile-edit"]')).toBeNull()
    expect(document.querySelector('[data-testid="profile-edit-url"]')).not.toBeNull()
    await flushPromises()
    expect(document.querySelector('[data-testid="profile-edit-url"]')).toBeNull()
    expect(document.activeElement).toBe(menuTrigger)

    // 4. LandingRulesModal: add a custom node so the panel & overflow menu render, then verify discard focus return
    await finishDemo(store.importCustomNodes('socks5://1.1.1.1:1080#Rule-Node', { kind: 'direct' }))
    await flushPromises()
    const rulesMoreTrigger = find<HTMLButtonElement>('[data-testid="custom-nodes-more"]')
    rulesMoreTrigger.focus()
    expect(document.activeElement).toBe(rulesMoreTrigger)
    rulesMoreTrigger.click()
    await flushPromises()
    await click('[data-testid="open-landing-rules"]')
    await click('[data-testid="landing-preset-ai"]')
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()
    const discardRulesBtn = find<HTMLButtonElement>('[data-testid="discard-landing-rules"]')
    discardRulesBtn.click()
    await nextTick()
    expect(document.querySelector('[data-testid="discard-landing-rules"]')).toBeNull()
    expect(document.querySelector('[data-testid="landing-rules-save"]')).not.toBeNull()
    await flushPromises()
    expect(document.querySelector('[data-testid="landing-rules-save"]')).toBeNull()
    expect(document.activeElement).toBe(rulesMoreTrigger)
  })

  it('T6: preserves clean root indentation when switching a 2-space-indented Clash list snippet from YAML to Quick Form and back', async () => {
    const { store, wrapper } = await setupProfiles()
    await click('[data-testid="add-custom-node-manual"]')
    await click('[data-testid="custom-node-edit-mode"] [data-value="yaml"]')
    await waitDemo(120)

    const indentedSnippet = [
      '  - name: Indented-Socks',
      '    type: socks5',
      '    server: 198.51.100.40',
      '    port: 1080',
      '    ip-version: ipv4',
      '    ws-opts:',
      '      path: /ws',
    ].join('\n')

    const editor = wrapper.findComponent(YamlEditor)
    expect(editor.exists()).toBe(true)
    editor.vm.$emit('update:modelValue', indentedSnippet)
    await flushPromises()

    const saveSpy = vi.spyOn(store, 'saveCustomNode')
    await click('[data-testid="custom-node-edit-mode"] [data-value="simple"]')
    expect(find<HTMLInputElement>('[data-testid="custom-node-server"]').value).toBe('198.51.100.40')
    await click('[data-testid="custom-node-save"]')
    await waitDemo()
    const submittedYaml = saveSpy.mock.calls.at(-1)?.[0]?.raw_yaml ?? ''
    const submittedLines = submittedYaml.split('\n')
    expect(submittedLines).toContain('ip-version: ipv4')
    expect(submittedLines).toContain('ws-opts:')
    expect(submittedLines).toContain('  path: /ws')
    expect(submittedLines.some((line) => line.startsWith('  ip-version:'))).toBe(false)
    saveSpy.mockRestore()
  })

  it('T7: edits VLESS Reality node via 9-protocol visual form while losslessly preserving extension YAML keys', async () => {
    const { store } = await setupProfiles()
    const vlessYaml = [
      'name: VLESS-Reality-JP',
      'type: vless',
      'server: jp.example.com',
      'port: 443',
      'uuid: 11111111-1111-1111-1111-111111111111',
      'flow: xtls-rprx-vision',
      'tls: true',
      'servername: www.microsoft.com',
      'client-fingerprint: chrome',
      'reality-opts:',
      '  public-key: pubkey123',
      '  short-id: abcd',
      '  support-x25519mlkem768: true',
      'tfo: true',
      'smux:',
      '  enabled: true',
    ].join('\n')

    await finishDemo(store.saveCustomNode({
      name: 'VLESS-Reality-JP',
      enabled: true,
      note: '',
      dialer: { kind: 'direct' },
      raw_yaml: vlessYaml,
    }))
    // Preserve exact indented YAML (matching Rust backend output; demo stripDialerFromYaml trims indentation)
    store.snapshot.value = {
      ...store.snapshot.value,
      custom_nodes: {
        ...store.snapshot.value.custom_nodes,
        nodes: store.snapshot.value.custom_nodes.nodes.map((n) =>
          n.name === 'VLESS-Reality-JP' ? { ...n, raw_yaml: vlessYaml } : n,
        ),
      },
    }
    await flushPromises()
    const node = store.customNodes.value.nodes[0]!
    const saveSpy = vi.spyOn(store, 'saveCustomNode')
    await openCustomNodeMenuItem(node.id, `edit-custom-node-${node.id}`)

    expect(find<HTMLInputElement>('[data-testid="custom-node-uuid"]').value).toBe('11111111-1111-1111-1111-111111111111')
    expect(find<HTMLInputElement>('[data-testid="custom-node-sni"]').value).toBe('www.microsoft.com')
    expect(find<HTMLInputElement>('[data-testid="custom-node-reality-public-key"]').value).toBe('pubkey123')
    expect(find('[data-testid="custom-node-extra-keys-hint"]').textContent).toContain('3')

    await setInput('[data-testid="custom-node-sni"]', 'cdn.microsoft.com')
    await click('[data-testid="custom-node-save"]')
    await waitDemo()

    const submittedYaml = saveSpy.mock.calls.at(-1)?.[0]?.raw_yaml ?? ''
    expect(submittedYaml).toContain('servername: cdn.microsoft.com')
    expect(submittedYaml).toContain('public-key: pubkey123')
    expect(submittedYaml).toContain('support-x25519mlkem768: true')
    expect(submittedYaml).toContain('tfo: true')
    expect(submittedYaml).toContain('smux:')
    saveSpy.mockRestore()
  })

  it('T7: supports drag-and-drop & keyboard button reordering for Profiles and CustomNodes isolated from file drop', async () => {
    const { store } = await setupProfiles()
    expect(store.snapshot.value.profiles.map((p) => p.id)).toEqual(['p1', 'p2', 'p3'])

    // Reorder buttons are tucked inside the card overflow menu instead of cluttering the header
    expect(document.querySelector('[data-testid="move-profile-down-p1"]')).toBeNull()
    await click('[data-menu-trigger="p1"]')
    await click('[data-testid="move-profile-down-p1"]')
    await waitDemo()
    expect(store.snapshot.value.profiles.map((p) => p.id)).toEqual(['p2', 'p1', 'p3'])
    const cardsAfterMove = [...document.querySelectorAll<HTMLElement>('[data-profile]')].map((el) => el.dataset.profile)
    expect(cardsAfterMove).toEqual(['p2', 'p1', 'p3'])

    // Internal reorder drag on ProfilesView must NOT trigger file-drop banner
    const pageEl = find('.page.profiles')
    const p1Card = find('[data-profile="p1"]')
    const dataStore: Record<string, string> = {}
    const dt = {
      types: ['application/x-billow-reorder'],
      effectAllowed: 'move',
      files: [],
      setData: (k: string, v: string) => { dataStore[k] = v },
      getData: (k: string) => dataStore[k] ?? '',
    }
    const dragStart = new Event('dragstart', { bubbles: true })
    Object.defineProperty(dragStart, 'dataTransfer', { value: dt })
    p1Card.dispatchEvent(dragStart)
    const dragOver = new Event('dragover', { bubbles: true, cancelable: true })
    Object.defineProperty(dragOver, 'dataTransfer', { value: dt })
    pageEl.dispatchEvent(dragOver)
    await flushPromises()
    expect(document.querySelector('.drop-banner')).toBeNull()

    // Drop p1 onto p2 restores [p1, p2, p3]
    const p2Card = find('[data-profile="p2"]')
    const dropEvt = new Event('drop', { bubbles: true, cancelable: true })
    Object.defineProperty(dropEvt, 'dataTransfer', { value: dt })
    p2Card.dispatchEvent(dropEvt)
    await waitDemo()
    expect(store.snapshot.value.profiles.map((p) => p.id)).toEqual(['p1', 'p2', 'p3'])

    // Custom nodes Up/Down reordering via node card overflow menu
    await finishDemo(store.importCustomNodes(
      ['socks5://1.1.1.1:1080#Node-1', 'socks5://2.2.2.2:1080#Node-2'].join('\n'),
      { kind: 'direct' },
    ))
    const [n1, n2] = store.customNodes.value.nodes
    expect(document.querySelector(`[data-testid="move-custom-node-down-${n1!.id}"]`)).toBeNull()
    await openCustomNodeMenuItem(n1!.id, `move-custom-node-down-${n1!.id}`)
    await waitDemo()
    expect(store.customNodes.value.nodes.map((n) => n.id)).toEqual([n2!.id, n1!.id])
  })

  it('shows a domain-named override target once and keeps distinct source hints', async () => {
    const { store } = await setupProfiles()
    const current = store.current.value!
    store.snapshot.value = {
      ...store.snapshot.value,
      profiles: store.snapshot.value.profiles.map((p) => p.id === current.id
        ? { ...p, name: 'Sub.example.net', source: 'https://sub.example.net/path?token=private' }
        : p),
    }
    await click('[data-testid="profiles-tool-override-library"]')
    await vi.dynamicImportSettled()
    await waitDemo(100)
    const picker = find('[data-testid="override-target-profile"]')
    expect(picker.textContent).toBe('Sub.example.net（使用中）')
    expect(picker.querySelector('.select-trigger-hint')).toBeNull()
    await click('[data-testid="override-target-profile"]')
    const selected = find('.select-option.selected')
    expect(selected.querySelector('.select-option-hint')).toBeNull()
    expect(find('.select-options').textContent).not.toContain('private')
    expect(find('.select-option:not(.selected) .select-option-hint').textContent).toBe('backup.example.net')
  })

  it('T7: manages OverrideLibraryModal local/remote overrides, remote JS SHA-256 confirmation, and profile binding', async () => {
    const { store } = await setupProfiles()

    await click('[data-testid="profiles-tool-override-library"]')
    await vi.dynamicImportSettled()
    await waitDemo(100)
    expect(find('[data-testid="override-library-modal"]')).toBeTruthy()

    // Create a local global YAML override
    await click('[data-testid="add-local-override"]')
    await setInput('[data-testid="override-item-name"]', 'Global DNS')
    await click('[data-testid="override-item-save"]')
    await waitDemo(100)
    expect(store.overrideLibrary.value.some((o) => o.name === 'Global DNS' && o.global)).toBe(true)

    // Create a remote JS override (non-global), fetch & confirm SHA-256 via preview
    await click('[data-testid="add-remote-override"]')
    await setInput('[data-testid="override-item-name"]', 'Remote Script')
    await click('[data-testid="override-item-global"]')
    await setInput('[data-testid="override-item-url"]', 'https://example.com/override-script.js')
    await click('[data-testid="override-item-save"]')
    await waitDemo(250)

    const remoteItem = store.overrideLibrary.value.find((o) => o.name === 'Remote Script')!
    expect(remoteItem).toBeTruthy()
    expect(remoteItem.kind).toBe('script')
    expect(remoteItem.needs_script_confirmation).toBe(true)

    // Bind to current profile
    await click(`[data-testid="override-bind-${remoteItem.id}"]`)
    await waitDemo(100)
    expect(store.snapshot.value.profiles[0]?.override_ids).toContain(remoteItem.id)

    // Review & confirm remote JS script
    await click(`[data-testid="override-review-script-${remoteItem.id}"]`)
    await waitDemo(200)
    expect(find('[data-testid="override-script-confirm-banner"]')).toBeTruthy()
    expect(find('[data-testid="override-step-traces"]')).toBeTruthy()

    await click('[data-testid="override-confirm-script-btn"]')
    await waitDemo(250)
    const confirmed = store.overrideLibrary.value.find((o) => o.id === remoteItem.id)!
    expect(confirmed.needs_script_confirmation).toBe(false)
  })

  it('T7: supports VisualRulesModal offline in RulesView, validates CIDR, warns missing policy, and links from ConnectionsView', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await finishDemo(store.start())
    expect(store.connected.value).toBe(false)

    // Mount RulesView while disconnected -> VisualRulesModal must still be usable
    const RulesHarness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(RulesView)
      },
    })
    const rulesWrapper = mount(RulesHarness, { attachTo: document.body })
    cleanups.push(() => {
      rulesWrapper.unmount()
      store.stop()
    })
    await flushPromises()

    await click('[data-testid="open-visual-rules"]')
    await vi.dynamicImportSettled()
    await waitDemo(100)
    expect(find('[data-testid="visual-rules-modal"]')).toBeTruthy()

    // Apply LAN preset template (on-demand presets panel)
    await click('[data-testid="visual-rules-presets-toggle"]')
    await click('[data-testid="visual-rule-preset-lan-direct"]')
    expect(document.querySelectorAll('[data-testid^="visual-rule-row-"]').length).toBe(3)

    // Invalid CIDR is rejected inline without closing modal
    await click('[data-testid="visual-rules-add-toggle"]')
    await click('[data-testid="visual-rule-type"]')
    find<HTMLElement>('[role="option"][data-option-value="IP-CIDR"]').click()
    await flushPromises()
    await setInput('[data-testid="visual-rule-value"]', 'not-a-cidr')
    await click('[data-testid="visual-rule-add"]')
    expect(find('[data-testid="visual-rule-error"]').textContent).toContain('IP-CIDR')

    // Valid DOMAIN-SUFFIX rule with missing policy target triggers warning
    await click('[data-testid="visual-rule-type"]')
    find<HTMLElement>('[role="option"][data-option-value="DOMAIN-SUFFIX"]').click()
    await flushPromises()
    await setInput('[data-testid="visual-rule-value"]', 'missing-target.example')
    await click('[data-testid="visual-rule-policy"]')
    find<HTMLElement>('[role="option"][data-option-value="__manual__"]').click()
    await flushPromises()
    await setInput('[data-testid="visual-rule-policy-manual"]', 'NonExistentGroup')
    await click('[data-testid="visual-rule-add"]')
    expect(find('[data-testid="visual-rules-missing-warning"]')).toBeTruthy()

    // Save rules
    await click('[data-testid="visual-rules-save"]')
    await waitDemo(120)
    expect(store.visualRules.value.rules.some((r) => r.value === 'missing-target.example')).toBe(true)

    // ConnectionsView one-click add to visual rules
    await Promise.all([store.connect(), waitDemo(700)])
    await finishDemo(backend.state(true))
    const ConnHarness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(ConnectionsView)
      },
    })
    const connWrapper = mount(ConnHarness, { attachTo: document.body })
    cleanups.push(() => connWrapper.unmount())
    await waitDemo(200)

    const firstRow = document.querySelector<HTMLElement>('[data-testid="connection-row"]')
    expect(firstRow).not.toBeNull()
    firstRow!.click()
    await flushPromises()
    const addVisualBtn = document.querySelector<HTMLButtonElement>('[data-testid^="add-visual-rule-"]')
    expect(addVisualBtn).not.toBeNull()
    const beforeCount = store.visualRules.value.rules.length
    addVisualBtn!.click()
    await waitDemo(120)
    expect(store.visualRules.value.rules.length).toBe(beforeCount + 1)
  })

  it('T7: lists auto snapshots, renders line diff, and performs reversible rollback in SnapshotsModal', async () => {
    const { store } = await setupProfiles()

    // Trigger an automatic snapshot via saving visual rules
    await finishDemo(store.addVisualRule({
      id: '',
      enabled: true,
      scope: { kind: 'global' },
      rule_type: 'DOMAIN-SUFFIX',
      value: 'snap-test.example',
      policy: 'DIRECT',
      no_resolve: false,
      note: '',
    }))
    expect(store.visualRules.value.rules.some((r) => r.value === 'snap-test.example')).toBe(true)

    await click('[data-testid="profiles-tool-snapshots"]')
    await vi.dynamicImportSettled()
    await waitDemo(120)
    expect(find('[data-testid="snapshots-modal"]')).toBeTruthy()

    const firstSnap = document.querySelector<HTMLElement>('[data-snapshot-id]')
    expect(firstSnap).not.toBeNull()
    const snapId = firstSnap!.dataset.snapshotId!

    // View diff against current state
    await click(`[data-testid="snapshot-diff-${snapId}"]`)
    await waitDemo(100)
    expect(find('[data-testid="snapshot-diff-view"]').textContent).toContain('snap-test.example')
    // The panel opens directly under its own row, and the same button closes it again.
    expect(find(`[data-snapshot-id="${snapId}"]`).nextElementSibling?.querySelector('[data-testid="snapshot-diff-panel"]')).toBeTruthy()
    await click(`[data-testid="snapshot-diff-${snapId}"]`)
    expect(document.querySelector('[data-testid="snapshot-diff-panel"]')).toBeNull()

    // Reversible rollback restores state before the rule was added and records a manual_rollback snapshot
    const countBeforeRollback = document.querySelectorAll('[data-snapshot-id]').length
    await click(`[data-testid="snapshot-rollback-${snapId}"]`)
    await click('[data-testid="confirm-rollback-snapshot"]')
    await waitDemo(150)

    expect(store.visualRules.value.rules.some((r) => r.value === 'snap-test.example')).toBe(false)
    expect(document.querySelectorAll('[data-snapshot-id]').length).toBeGreaterThanOrEqual(countBeforeRollback)
  })

  it('T7-A2: preserves cross-profile rule scope & editing target across reorder, allows non-country GEOIP, avoids inactive-profile false warnings, isolates custom-node file drops, and avoids duplicate snapshot loads', async () => {
    const { store, backend } = await setupProfiles()

    // Seed two rules: Rule A (global) and Rule B (scoped to inactive profile p2 with p2-only group)
    await finishDemo(store.saveVisualRules([
      {
        id: '',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'rule-a.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: 'Rule A',
      },
      {
        id: '',
        enabled: true,
        scope: { kind: 'profile', profile_id: 'p2' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'rule-b.example',
        policy: 'P2OnlyGroup',
        no_resolve: false,
        note: 'Rule B',
      },
    ]))

    // Open VisualRulesModal while p1 is active
    await click('[data-testid="profiles-tool-visual-rules"]')
    await vi.dynamicImportSettled()
    await waitDemo(100)

    // Inactive profile p2 rule must NOT trigger false missing-policy warning against active p1 catalog
    expect(document.querySelector('[data-testid="visual-rule-warning-1"]')).toBeNull()

    // Start editing Rule B (index 1, scoped to p2), then move Rule A (index 0) down past Rule B via row menu
    await click('[data-testid="visual-rule-edit-1"]')
    await click('[data-testid="visual-rule-more-0"]')
    await click('[data-testid="visual-rule-down-0"]')
    await setInput('[data-testid="visual-rule-note"]', 'Rule B Updated')
    await click('[data-testid="visual-rule-add"]')

    // Also add a non-country GEOIP rule like CLOUDFLARE & CATEGORY-ADS
    await click('[data-testid="visual-rules-add-toggle"]')
    await click('[data-testid="visual-rule-type"]')
    find<HTMLElement>('[role="option"][data-option-value="GEOIP"]').click()
    await flushPromises()
    await setInput('[data-testid="visual-rule-value"]', 'CLOUDFLARE')
    await click('[data-testid="visual-rule-add"]')
    expect(document.querySelector('[data-testid="visual-rule-error"]')).toBeNull()

    await click('[data-testid="visual-rules-save"]')
    await waitDemo(120)

    const savedA = store.visualRules.value.rules.find((r) => r.value === 'rule-a.example')!
    const savedB = store.visualRules.value.rules.find((r) => r.value === 'rule-b.example')!
    const savedGeo = store.visualRules.value.rules.find((r) => r.value === 'CLOUDFLARE')!
    expect(savedA.note).toBe('Rule A')
    expect(savedA.scope).toEqual({ kind: 'global' })
    expect(savedB.note).toBe('Rule B Updated')
    expect(savedB.scope).toEqual({ kind: 'profile', profile_id: 'p2' })
    expect(savedGeo.rule_type).toBe('GEOIP')

    // External file drop onto a CustomNodesPanel card must NOT be swallowed by onNodeDrop
    await finishDemo(store.importCustomNodes(
      ['socks5://1.1.1.1:1080#Drop-Node-1', 'socks5://2.2.2.2:1080#Drop-Node-2'].join('\n'),
      { kind: 'direct' },
    ))
    const pageEl = find('.page.profiles')
    const nodeCard = find('[data-custom-node]')
    const file = new File(['proxies: []\nrules: []\n'], 'dropped-from-node.yaml', { type: 'text/yaml' })
    const fileDt = {
      types: ['Files'],
      files: [file],
      getData: () => '',
    }
    const dragOver = new Event('dragover', { bubbles: true, cancelable: true })
    Object.defineProperty(dragOver, 'dataTransfer', { value: fileDt })
    pageEl.dispatchEvent(dragOver)
    await flushPromises()
    expect(document.querySelector('.drop-banner')).not.toBeNull()

    const beforeProfiles = store.snapshot.value.profiles.length
    const dropEvt = new Event('drop', { bubbles: true, cancelable: true })
    Object.defineProperty(dropEvt, 'dataTransfer', { value: fileDt })
    nodeCard.dispatchEvent(dropEvt)
    await waitDemo(200)
    expect(document.querySelector('.drop-banner')).toBeNull()
    expect(store.snapshot.value.profiles.length).toBe(beforeProfiles + 1)

    // SnapshotsModal opened with profileId via profile card menu calls listSnapshots only once,
    // and the user's very first scope filter switch immediately reloads snapshots
    await click('[data-testid="profiles-tab-subscriptions"]')
    const listSpy = vi.spyOn(backend, 'listSnapshots')
    await click('[data-menu-trigger="p1"]')
    await click('[data-menu-item="snapshots"]')
    await vi.dynamicImportSettled()
    await waitDemo(120)
    expect(listSpy).toHaveBeenCalledTimes(1)
    expect(listSpy).toHaveBeenLastCalledWith('p1')

    await click('[data-testid="snapshots-scope-filter"]')
    find<HTMLElement>('[role="option"][data-option-value="all"]').click()
    await waitDemo(120)
    expect(listSpy).toHaveBeenCalledTimes(2)
    expect(listSpy).toHaveBeenLastCalledWith(null)
    listSpy.mockRestore()
    find<HTMLButtonElement>('.modal-head .icon-btn').click()
    await flushPromises()

    // Editing a rule whose stored warning referenced a missing policy clears the warning immediately upon fixing to DIRECT
    await finishDemo(store.saveVisualRules([
      {
        id: '',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'fix-warn.example',
        policy: 'MissingPolicyX',
        no_resolve: false,
        note: '',
      },
    ]))
    await click('[data-testid="profiles-tool-visual-rules"]')
    await vi.dynamicImportSettled()
    await waitDemo(100)
    expect(document.querySelector('[data-testid="visual-rule-warning-0"]')).not.toBeNull()
    await click('[data-testid="visual-rule-edit-0"]')
    await click('[data-testid="visual-rule-policy"]')
    find<HTMLElement>('[role="option"][data-option-value="DIRECT"]').click()
    await flushPromises()
    await click('[data-testid="visual-rule-add"]')
    expect(document.querySelector('[data-testid="visual-rule-warning-0"]')).toBeNull()
  })

  it('T3: streamlines ProfilesView and CustomNodesPanel headers/cards without duplicating desktop tool badges on overflow triggers', async () => {
    const { store } = await setupProfiles()

    // Desktop ProfilesView exposes the 3 named tools once in profiles-tools plus update-all, ··· and add-profile.
    const headActions = find('.page-head .head-actions')
    expect(headActions.querySelector('[data-testid="profiles-tools"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="profiles-tool-override-library"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="profiles-tool-visual-rules"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="profiles-tool-snapshots"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="update-all-profiles"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="profiles-more-trigger"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="add-profile"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="profiles-qr-trigger"]')).toBeNull()
    expect(document.querySelector('form.quick-import')).toBeNull()

    // Enabling a visual rule with missing policy surfaces count & warning ONLY on profiles-tool-visual-rules (not duplicated on ···).
    await finishDemo(store.saveVisualRules([
      {
        id: '',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'warn-badge.example',
        policy: 'MissingGroupWarn',
        no_resolve: false,
        note: '',
      },
    ]))
    const visualTool = find('[data-testid="profiles-tool-visual-rules"]')
    expect(visualTool.classList.contains('warn')).toBe(true)
    expect(visualTool.querySelector('.profiles-tool-count')?.textContent?.trim()).toBe('1')
    expect(document.querySelector('[data-testid="profiles-more-badge"]')).toBeNull()
    expect(document.querySelector('[data-testid="profiles-more-warn-dot"]')).toBeNull()

    await click('[data-testid="profiles-more-trigger"]')
    expect(document.querySelector('[data-testid="open-visual-rules"]')).toBeNull()
    expect(document.querySelector('[data-testid="open-override-library"]')).toBeNull()
    expect(document.querySelector('[data-testid="open-snapshots"]')).toBeNull()
    expect(document.querySelector('[data-testid="open-create-composite"]')).not.toBeNull()
    expect(document.querySelector('[data-menu-item="image"]')).not.toBeNull()
    // Close menu
    await click('[data-testid="profiles-more-trigger"]')

    // Whole-page YAML file drop still imports a local profile cleanly without form.quick-import
    const beforeCount = store.snapshot.value.profiles.length
    const yamlFile = new File(['proxies: []\nrules: []\n'], 'dropped-direct.yaml', { type: 'text/yaml' })
    const dropEvt = new Event('drop', { bubbles: true, cancelable: true })
    Object.defineProperty(dropEvt, 'dataTransfer', {
      value: { types: ['Files'], files: [yamlFile], getData: () => '' },
    })
    find('.page.profiles').dispatchEvent(dropEvt)
    await waitDemo(200)
    expect(store.snapshot.value.profiles.length).toBe(beforeCount + 1)

    // CustomNodesPanel header & card convergence with active landing rules badge on overflow trigger
    await finishDemo(store.importCustomNodes('socks5://1.2.3.4:1080#Compact-Node', { kind: 'direct' }))
    const node = store.customNodes.value.nodes[0]!
    await finishDemo(store.saveLandingRules(true, [
      { id: '', enabled: true, rule: { kind: 'domain', pattern: 'ai.example' }, target: { kind: 'custom_node', id: node.id } },
    ]))

    const customHero = find('.custom-hero-actions')
    expect(customHero.querySelector('[data-testid="test-all-custom-nodes"]')).not.toBeNull()
    expect(customHero.querySelector('[data-testid="open-custom-import"]')).not.toBeNull()
    expect(customHero.querySelector('[data-testid="custom-nodes-more"]')).not.toBeNull()
    expect(customHero.querySelector('[data-testid="open-custom-add"]')).toBeNull()
    expect(customHero.querySelector('[data-testid="open-landing-rules"]')).toBeNull()
    expect(find('[data-testid="custom-nodes-more-badge"]').textContent?.trim()).toBe('1')

    const cardActions = find(`[data-custom-node="${node.id}"] .custom-node-actions`)
    expect(cardActions.querySelector(`[data-testid="toggle-custom-node-${node.id}"]`)).not.toBeNull()
    expect(cardActions.querySelector(`[data-testid="test-custom-node-${node.id}"]`)).not.toBeNull()
    expect(cardActions.querySelector(`[data-testid="custom-node-more-${node.id}"]`)).not.toBeNull()
    expect(cardActions.querySelector(`[data-testid="edit-custom-node-${node.id}"]`)).toBeNull()
    expect(cardActions.querySelector(`[data-testid="share-custom-node-${node.id}"]`)).toBeNull()
    expect(cardActions.querySelector(`[data-testid="delete-custom-node-${node.id}"]`)).toBeNull()
  })

  it('T3: streamlines ProxiesView desktop & compact headers/toolbar and routes view/retest/expand/smart actions through proxies-more-trigger', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    await finishDemo(store.start())
    await Promise.all([store.connect(), waitDemo(700)])

    const mountProxies = async (compact = false) => {
      const Harness = defineComponent({
        setup() {
          provide(STORE, store)
          return () => h(ProxiesView, { compact })
        },
      })
      const wrapper = mount(Harness, { attachTo: document.body })
      await flushPromises()
      return wrapper
    }

    // Seed a timed-out proxy node (excluding nested group names and built-in policies) so retest-failed & hide-failed appear
    const groupNames = new Set(store.snapshot.value.node_catalog.map((g) => g.name))
    const firstManual = store.snapshot.value.node_catalog.find((g) => g.kind === 'manual' && !g.hidden)!
    const failedNodeName = firstManual.nodes.find(
      (n) => !n.selected && !groupNames.has(n.name) && n.name !== 'DIRECT' && n.name !== 'REJECT',
    )!.name
    store.testResults.value = {
      ...store.testResults.value,
      [failedNodeName]: { delay: null, failed: true },
    }

    const desktopWrap = await mountProxies(false)
    cleanups.push(() => {
      desktopWrap.unmount()
      store.stop()
    })

    // Desktop header has mode segmented + test-all + proxies-more-trigger (no flat retest-failed or view buttons)
    const headActions = find('.page.proxies .head-actions')
    expect(headActions.querySelector('[data-testid="test-all"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="proxies-more-trigger"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="retest-failed"]')).toBeNull()
    expect(find('[data-testid="proxies-more-failed-badge"]').textContent?.trim()).toBe('1')

    // Toolbar stays compact single-row with search + filter drawer toggle + locate button; sort & hide-failed fold into drawer
    const toolbar = find('[data-testid="proxy-toolbar"]')
    expect(toolbar.querySelector('[data-testid="node-search"]')).not.toBeNull()
    expect(toolbar.querySelector('[data-testid="toggle-proxy-filters"]')).not.toBeNull()
    expect(toolbar.querySelector('[data-testid="locate-active-node"]')).not.toBeNull()
    expect(toolbar.querySelector('[data-testid="node-view"]')).toBeNull()
    expect(toolbar.querySelector('[data-testid="toggle-all"]')).toBeNull()
    expect(toolbar.querySelector('[data-testid="hide-failed-nodes"]')).toBeNull()

    // Open desktop filter drawer -> sort segmented and hide-failed live inside; toggling hide-failed shows summary pill when closed
    await click('[data-testid="toggle-proxy-filters"]')
    expect(find('[data-testid="proxy-sort"]')).toBeTruthy()
    await click('[data-testid="hide-failed-nodes"]')
    await click('[data-testid="close-proxy-filters"]')
    expect(find('[data-testid="active-hide-failed-pill"]')).toBeTruthy()
    await click('[data-testid="active-hide-failed-pill"]')
    expect(document.querySelector('[data-testid="active-hide-failed-pill"]')).toBeNull()

    // Open proxies-more-trigger menu -> view switch, expand/collapse all, and retest-failed all work
    const retestSpy = vi.spyOn(store, 'retestFailedNodes').mockResolvedValue(undefined)
    await click('[data-testid="proxies-more-trigger"]')
    expect(find('[data-testid="node-view-card"]').getAttribute('aria-checked')).toBe('true')
    await click('[data-testid="node-view-list"]')
    await click('[data-testid="proxies-more-trigger"]')
    expect(find('[data-testid="node-view-list"]').getAttribute('aria-checked')).toBe('true')
    await click('[data-testid="toggle-all"]')
    await click('[data-testid="proxies-more-trigger"]')
    await click('[data-testid="retest-failed"]')
    expect(retestSpy).toHaveBeenCalledTimes(1)
    retestSpy.mockRestore()

    // While testing is active, test-all switches to cancel-node-test in the header
    store.activeTest.value = { kind: 'all' }
    await flushPromises()
    expect(headActions.querySelector('[data-testid="cancel-node-test"]')).not.toBeNull()
    expect(headActions.querySelector('[data-testid="test-all"]')).toBeNull()
    store.activeTest.value = null
    await flushPromises()
    expect(headActions.querySelector('[data-testid="test-all"]')).not.toBeNull()

    // With a Rust Smart group, clear-smart-history lives inside proxies-more-trigger instead of cluttering the header
    const clearSmartSpy = vi.spyOn(store, 'clearSmartHistory').mockResolvedValue(undefined)
    store.snapshot.value = {
      ...store.snapshot.value,
      running_engine: 'rust',
      node_catalog: [
        ...store.snapshot.value.node_catalog,
        {
          name: '智能选路',
          kind: 'auto',
          group_type: 'smart',
          now: failedNodeName,
          fixed: null,
          pinnable: false,
          sort: 'default',
          icon: null,
          hidden: false,
          nodes: [{ name: failedNodeName, node_type: 'trojan', delay_ms: 42, failed: false, selected: true, tags: [] }],
        },
      ],
    }
    await flushPromises()
    expect(headActions.querySelector('[data-testid="clear-smart-history"]')).toBeNull()
    await click('[data-testid="proxies-more-trigger"]')
    await click('[data-testid="clear-smart-history"]')
    expect(clearSmartSpy).toHaveBeenCalledTimes(1)
    clearSmartSpy.mockRestore()
    desktopWrap.unmount()

    // Compact mode: proxies-more-trigger exposes toggle-dense & toggle-all; toolbar exposes toggle-options & locate-active-node
    const compactWrap = await mountProxies(true)
    cleanups.push(() => compactWrap.unmount())
    expect(find('[data-testid="toggle-options"]')).toBeTruthy()
    expect(find('[data-testid="locate-active-node"]')).toBeTruthy()
    await click('[data-testid="proxies-more-trigger"]')
    expect(find('[data-testid="toggle-dense"]')).toBeTruthy()
    expect(find('[data-testid="toggle-all"]')).toBeTruthy()
    await click('[data-testid="toggle-dense"]')
    await click('[data-testid="proxies-more-trigger"]')
    expect(find('[data-testid="toggle-dense"]').getAttribute('aria-checked')).toBe('true')
  })

  it('T3-A2: supports image-only clipboard QR paste on ProfilesView without blocking text paste or modals, and prevents card menu clipping in CustomNodesPanel', async () => {
    // 1. Verify CustomNodesPanel card menu CSS avoids overflow: hidden clipping and disabled opacity dimming
    const panelSource = readFileSync(resolve(process.cwd(), 'src/components/CustomNodesPanel.vue'), 'utf8')
    expect(panelSource).toMatch(/\.custom-node-card:has\(\.menu\)[\s\S]*overflow:\s*visible/)
    expect(panelSource).toMatch(/\.custom-node-card\.disabled:has\(\.menu\)[\s\S]*opacity:\s*1/)

    const { store } = await setupProfiles()

    const makePasteEvent = (clipboardData: unknown) => {
      const event = new Event('paste', { bubbles: true, cancelable: true })
      Object.defineProperty(event, 'clipboardData', { value: clipboardData })
      return event
    }
    const fakePng = new File(['png-bytes'], 'qr.png', { type: 'image/png' })
    const imageClipboard = {
      items: [{ type: 'image/png', getAsFile: () => fakePng }],
      files: [fakePng],
    }

    const decodeSpy = vi.spyOn(qrImport, 'importQrFromClipboardEvent')

    // 2. Plain text paste in profile-search must NOT be prevented or trigger QR decoding
    const searchInput = find<HTMLInputElement>('[data-testid="profile-search"]')
    const textPaste = makePasteEvent({
      items: [{ type: 'text/plain', getAsFile: () => null }],
      files: [],
    })
    searchInput.dispatchEvent(textPaste)
    await flushPromises()
    expect(textPaste.defaultPrevented).toBe(false)
    expect(decodeSpy).not.toHaveBeenCalled()

    // 3. Image paste on .page.profiles prevents default and routes decoded subscription QR once (window listener ignores defaultPrevented)
    decodeSpy.mockResolvedValueOnce({
      status: 'ok',
      source: 'clipboard',
      raw: 'https://pasted-qr.example.com/sub.yaml',
      route: { kind: 'subscription', raw: 'https://pasted-qr.example.com/sub.yaml', url: 'https://pasted-qr.example.com/sub.yaml' },
    })
    const stageSpy = vi.spyOn(store, 'stageInstallLink')
    const rootPaste = makePasteEvent(imageClipboard)
    find('.page.profiles').dispatchEvent(rootPaste)
    await waitDemo(120)
    expect(rootPaste.defaultPrevented).toBe(true)
    expect(decodeSpy).toHaveBeenCalledTimes(1)
    expect(stageSpy).toHaveBeenCalledWith(
      `billow://install-config?url=${encodeURIComponent('https://pasted-qr.example.com/sub.yaml')}`,
    )

    // 4. Image paste while a modal is open (e.g. Add Profile modal) is NOT intercepted by ProfilesView
    store.adding.value = true
    await flushPromises()
    const modalPaste = makePasteEvent(imageClipboard)
    window.dispatchEvent(modalPaste)
    await flushPromises()
    expect(modalPaste.defaultPrevented).toBe(false)
    expect(decodeSpy).toHaveBeenCalledTimes(1)
    store.adding.value = false
    await flushPromises()

    // 5. Window-level image paste when Profiles tab is active routes node QR links to CustomNodeImportModal
    decodeSpy.mockResolvedValueOnce({
      status: 'ok',
      source: 'clipboard',
      raw: 'vless://11111111-1111-1111-1111-111111111111@paste.example.com:443?security=tls#Pasted-QR',
      route: {
        kind: 'nodes',
        raw: 'vless://11111111-1111-1111-1111-111111111111@paste.example.com:443?security=tls#Pasted-QR',
      },
    })
    const winPaste = makePasteEvent(imageClipboard)
    window.dispatchEvent(winPaste)
    await waitDemo(160)
    expect(winPaste.defaultPrevented).toBe(true)
    expect(decodeSpy).toHaveBeenCalledTimes(2)
    expect(find('[data-testid="custom-import-preview"]').textContent).toContain('Pasted-QR')
    await click('.modal-head .icon-btn')

    // 6. Opening card overflow menu on a disabled custom node marks .menu-open so menu renders unclipped & opaque
    await finishDemo(store.importCustomNodes('socks5://1.2.3.4:1080#Disabled-Menu-Node', { kind: 'direct' }))
    const node = store.customNodes.value.nodes[0]!
    await finishDemo(store.setCustomNodeEnabled(node.id, false))
    const card = find(`[data-custom-node="${node.id}"]`)
    expect(card.classList.contains('disabled')).toBe(true)
    expect(card.classList.contains('menu-open')).toBe(false)
    await click(`[data-testid="custom-node-more-${node.id}"]`)
    expect(card.classList.contains('menu-open')).toBe(true)
    expect(card.querySelector('[role="menu"]')).not.toBeNull()
  })

  it('T3: resolves compact .custom-hero-actions layout conflict and separates custom node title from secondary meta row', async () => {
    const sharedCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')
    const panelSource = readFileSync(resolve(process.cwd(), 'src/components/CustomNodesPanel.vue'), 'utf8')

    // Stale 4-column grid conflict is removed in favor of unified flex-wrap layout across stylesheet and SFC.
    expect(sharedCss).not.toMatch(/grid-template-columns:\s*1fr 1fr 1fr auto/)
    expect(sharedCss).toMatch(/\.compact\s+\.custom-hero-actions\s*\{[^}]*display:\s*flex;[^}]*flex-wrap:\s*wrap;/)
    expect(panelSource).toMatch(/\.custom-node-title-wrap\s*\{[^}]*flex-wrap:\s*nowrap;/)

    const { store } = await setupProfiles()
    await finishDemo(store.importCustomNodes('vless://11111111-1111-1111-1111-111111111111@node.example.com:443?security=tls#Very-Long-Custom-Landing-Node', { kind: 'direct' }))
    const node = store.customNodes.value.nodes[0]!
    const card = find(`[data-custom-node="${node.id}"]`)
    const titleWrap = card.querySelector('.custom-node-title-wrap')!
    const metaRow = card.querySelector('.custom-node-meta-row')!
    expect(titleWrap.textContent).toContain('VLESS')
    expect(titleWrap.textContent).toContain('Very-Long-Custom-Landing-Node')
    expect(titleWrap.querySelector('.custom-node-endpoint')).toBeNull()
    expect(metaRow.querySelector('.custom-node-endpoint')?.textContent).toContain('node.example.com:443')
  })

  it('T5 (R2, R7): supports zero-YAML Tailscale visual form, inline validation, auth-key mask toggle, dialer hint, card summary, workspace jump & Demo state machine', async () => {
    const { store } = await setupProfiles()

    // 1. Open manual add modal and switch protocol to Tailscale
    await click('[data-testid="add-custom-node-manual"]')
    find<HTMLButtonElement>('[data-testid="custom-node-protocol"]').click()
    await flushPromises()
    find<HTMLElement>('[role="option"][data-option-value="tailscale"]').click()
    await flushPromises()

    // Server & port are hidden; under Mihomo the auth mode defaults to auth-key
    expect(document.querySelector('[data-testid="custom-node-server"]')).toBeNull()
    expect(document.querySelector('[data-testid="custom-node-port"]')).toBeNull()
    expect(find('[data-testid="custom-node-ts-auth-mode"] [data-value="key"]').getAttribute('aria-checked')).toBe('true')
    expect(document.querySelector('[data-testid="custom-node-ts-auth-key"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="custom-node-ts-auth-mode-error"]')).toBeNull()

    // Mihomo + browser auth: inline reason next to the field and save is blocked
    await click('[data-testid="custom-node-ts-auth-mode"] [data-value="browser"]')
    const authReason = find('[data-testid="custom-node-ts-auth-mode-error"]').textContent ?? ''
    expect(authReason).toContain('Mihomo')
    expect(authReason).toContain('Billow Rust')
    const nodesBefore = store.customNodes.value.nodes.length
    await click('[data-testid="custom-node-save"]')
    await waitDemo()
    expect(find('[data-testid="custom-node-edit-error"]').textContent).toContain('Mihomo')
    expect(store.customNodes.value.nodes.length).toBe(nodesBefore)
    await click('[data-testid="custom-node-ts-use-auth-key"]')
    expect(find('[data-testid="custom-node-ts-auth-mode"] [data-value="key"]').getAttribute('aria-checked')).toBe('true')
    expect(document.querySelector('[data-testid="custom-node-ts-auth-mode-error"]')).toBeNull()
    await setInput('[data-testid="custom-node-ts-auth-key"]', 'tskey-auth-visual-123')

    // Progressive disclosure: advanced options are collapsed for a new node; toggles use a grid
    const advanced = find<HTMLDetailsElement>('[data-testid="custom-node-ts-advanced"]')
    expect(advanced.tagName).toBe('DETAILS')
    expect(advanced.open).toBe(false)
    for (const id of ['custom-node-ts-control-url', 'custom-node-ts-state-dir', 'custom-node-ts-ephemeral', 'edit-mode-chain']) {
      expect(advanced.querySelector(`[data-testid="${id}"]`), id).not.toBeNull()
    }
    const toggles = find('[data-testid="custom-node-ts-toggles"]')
    expect(toggles.classList.contains('custom-toggle-grid')).toBe(true)
    for (const id of ['custom-node-ts-accept-routes', 'custom-node-ts-exit-lan', 'custom-node-udp']) {
      expect(toggles.querySelector(`[data-testid="${id}"]`), id).not.toBeNull()
    }
    expect(toggles.querySelector('[data-testid="custom-node-ts-ephemeral"]')).toBeNull()
    const exitField = find('[data-testid="custom-node-ts-exit-field"]')
    expect(exitField.querySelector('[data-testid="custom-node-ts-exit-node"]')).not.toBeNull()
    expect(exitField.querySelector('[data-testid="custom-node-ts-exit-auto"]')).not.toBeNull()
    advanced.open = true
    await flushPromises()

    // Invalid HTTPS control-url shows inline error and blocks save
    await setInput('[data-testid="custom-node-name"]', 'Office Tailnet')
    await setInput('[data-testid="custom-node-ts-hostname"]', 'work-mac')
    await setInput('[data-testid="custom-node-ts-control-url"]', 'http://headscale.example.com')
    expect(find('[data-testid="custom-node-ts-control-url-error"]').textContent).toContain('HTTPS')
    await click('[data-testid="custom-node-save"]')
    await flushPromises()
    expect(find('[data-testid="custom-node-edit-error"]').textContent).toContain('HTTPS')

    // Fix control-url to valid HTTPS, switch to auth-key mode, verify password mask & reveal toggle
    await setInput('[data-testid="custom-node-ts-control-url"]', 'https://headscale.example.com')
    expect(document.querySelector('[data-testid="custom-node-ts-control-url-error"]')).toBeNull()

    await click('[data-testid="custom-node-ts-auth-mode"] [data-value="key"]')
    const authKeyInput = find<HTMLInputElement>('[data-testid="custom-node-ts-auth-key"]')
    expect(authKeyInput.type).toBe('password')
    await setInput('[data-testid="custom-node-ts-auth-key"]', 'tskey-auth-visual-123')
    await click('[data-testid="custom-node-ts-auth-key-toggle"]')
    expect(authKeyInput.type).toBe('text')
    await click('[data-testid="custom-node-ts-auth-key-toggle"]')
    expect(authKeyInput.type).toBe('password')

    // Configure accept-routes, auto:any exit-node, allow-lan, ephemeral, state-dir, and chained dialer
    await click('[data-testid="custom-node-ts-accept-routes"]')
    await click('[data-testid="custom-node-ts-exit-auto"]')
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-exit-node"]').value).toBe('auto:any')
    await click('[data-testid="custom-node-ts-exit-lan"]')
    await click('[data-testid="custom-node-ts-ephemeral"]')
    await setInput('[data-testid="custom-node-ts-state-dir"]', 'ts-office')

    // Enable dialer-proxy chain and confirm Tailscale dialer privacy hint renders
    await click('[data-testid="edit-mode-chain"]')
    expect(find('[data-testid="custom-node-ts-dialer-hint"]').textContent).toContain('前置代理')

    // Round-trip Form -> YAML -> Form before saving
    await click('[data-testid="custom-node-edit-mode"] [data-value="yaml"]')
    await waitDemo(80)
    await click('[data-testid="custom-node-edit-mode"] [data-value="simple"]')
    await flushPromises()
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-hostname"]').value).toBe('work-mac')
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-control-url"]').value).toBe('https://headscale.example.com')
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-exit-node"]').value).toBe('auto:any')

    // Save node
    await click('[data-testid="custom-node-save"]')
    await waitDemo()

    const savedNode = store.customNodes.value.nodes.find((n) => n.name === 'Office Tailnet')
    expect(savedNode).toBeTruthy()
    expect(savedNode?.protocol).toBe('tailscale')
    expect(savedNode?.raw_yaml).toContain('hostname: work-mac')
    expect(savedNode?.raw_yaml).toContain('control-url: "https://headscale.example.com"')
    expect(savedNode?.raw_yaml).toContain('accept-routes: true')
    expect(savedNode?.raw_yaml).toContain('exit-node: "auto:any"')
    expect(savedNode?.raw_yaml).toContain('exit-node-allow-lan-access: true')
    expect(savedNode?.raw_yaml).toContain('ephemeral: true')
    expect(savedNode?.raw_yaml).toContain('state-dir: ts-office')
    expect(savedNode?.dialer.kind).toBe('profile_group')

    // 2. Card displays Tailscale protocol summary, auth badge, and clicking Edit opens visual form directly
    expect(find(`[data-testid="custom-node-ts-summary-${savedNode!.id}"]`).textContent).toContain('work-mac')
    expect(find(`[data-testid="custom-node-ts-summary-${savedNode!.id}"]`).textContent).toContain('headscale.example.com')
    expect(find(`[data-testid="custom-node-ts-status-${savedNode!.id}"]`).textContent).toContain('密钥认证')

    await openCustomNodeMenuItem(savedNode!.id, `edit-custom-node-${savedNode!.id}`)
    expect(document.querySelector('[data-testid="custom-node-simple-form"]')).not.toBeNull()
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-hostname"]').value).toBe('work-mac')
    // Saved non-default control-url / state-dir / dialer auto-expand the advanced section
    expect(find<HTMLDetailsElement>('[data-testid="custom-node-ts-advanced"]').open).toBe(true)
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-control-url"]').value).toBe('https://headscale.example.com')
    expect(find('[data-testid="custom-node-ts-auth-mode"] [data-value="key"]').getAttribute('aria-checked')).toBe('true')
    await click('.modal-head .icon-btn')

    // 3. One-click Tailscale workspace button routes to Settings -> Tailscale
    const openSettingsSpy = vi.spyOn(store, 'openSettings')
    await click(`[data-testid="open-tailscale-workspace-${savedNode!.id}"]`)
    expect(openSettingsSpy).toHaveBeenCalledWith('tailscale', 'tailscale')

    // 4. Demo Rust Tailscale state machine: status -> online peers -> ping -> logout -> login -> online
    await Promise.all([store.setEngine('rust'), waitDemo(800)])
    await Promise.all([store.connect(), waitDemo(800)])
    await flushPromises()

    const initialStatus = await store.tailscaleStatus('Office Tailnet')
    expect(initialStatus.phase).toBe('online')
    expect(initialStatus.self_node.hostname).toBe('work-mac')
    expect(initialStatus.self_node.via_dialer_proxy).toBe(true)
    expect(initialStatus.exit_node.active_peer_name).toBe('tokyo-exit')
    expect(initialStatus.peers.length).toBeGreaterThanOrEqual(3)
    expect(find(`[data-testid="custom-node-ts-status-${savedNode!.id}"]`).textContent).toContain('已在线')

    const pingOk = await store.tailscalePing('Office Tailnet', 'office-nas')
    expect(pingOk.ok).toBe(true)
    expect(pingOk.resolved_ip).toBe('100.64.0.21')

    const pingOffline = await store.tailscalePing('Office Tailnet', 'backup-box')
    expect(pingOffline.ok).toBe(false)
    expect(pingOffline.error).toBe('peer_offline')

    const logoutRes = await store.tailscaleLogout('Office Tailnet')
    expect(logoutRes.status).toBe('logged_out')
    const afterLogout = await store.tailscaleStatus('Office Tailnet')
    expect(afterLogout.phase).toBe('unregistered')
    expect(afterLogout.peers).toEqual([])

    const loginPending = await store.tailscaleLogin('Office Tailnet', false)
    expect(loginPending).toEqual({ status: 'pending', origin: 'https://headscale.example.com' })
    const pendingStatus = await store.tailscaleStatus('Office Tailnet')
    expect(pendingStatus.phase).toBe('pending_auth')

    const loginDone = await store.tailscaleLogin('Office Tailnet', true)
    expect(loginDone).toEqual({ status: 'authorized' })
    const backOnline = await store.tailscaleStatus('Office Tailnet')
    expect(backOnline.phase).toBe('online')

    // 4b. Editing an online Rust Tailscale node from CustomNodesPanel falls back to store.tailscaleStatuses exit peers
    await openCustomNodeMenuItem(savedNode!.id, `edit-custom-node-${savedNode!.id}`)
    const exitPeerChip = find<HTMLButtonElement>('[data-testid="custom-node-ts-exit-peer-tokyo-exit"]')
    expect(exitPeerChip.textContent).toContain('tokyo-exit')
    exitPeerChip.click()
    await flushPromises()
    expect(find<HTMLInputElement>('[data-testid="custom-node-ts-exit-node"]').value).toBe('100.64.0.32')
    expect(exitPeerChip.classList.contains('active')).toBe(true)
    await click('[data-testid="custom-node-save"]')
    await waitDemo()
    expect(store.customNodes.value.nodes.find((n) => n.id === savedNode!.id)?.raw_yaml).toContain('exit-node: 100.64.0.32')

    // 5. Managed Tailnet routing state & bypass conflict parity in Demo backend
    // 5a. Disabled managed routing still reports conflict_with_bypass when a Tailscale node and tailscale_bypass coexist
    await Promise.all([
      store.saveSettings({
        system_proxy: {
          ...store.snapshot.value.settings.system_proxy,
          tailscale_bypass: '100.64.0.0/10',
        },
        tailscale_routing: {
          enabled: false,
          node_name: '',
          scope: 'network',
          routes: [],
          magic_dns: true,
          tailnet_domain: '',
        },
      }),
      waitDemo(500),
    ])
    expect(store.snapshot.value.tailscale_routing_state.status).toBe('disabled')
    expect(store.snapshot.value.tailscale_routing_state.conflict_with_bypass).toBe(true)

    // 5b. inactive_node_missing also reports conflict_with_bypass when another active Tailscale node coexists with bypass
    await Promise.all([
      store.saveSettings({
        tailscale_routing: {
          enabled: true,
          node_name: 'Missing Tailnet',
          scope: 'network',
          routes: [],
          magic_dns: true,
          tailnet_domain: '',
        },
      }),
      waitDemo(500),
    ])
    expect(store.snapshot.value.tailscale_routing_state.status).toBe('inactive_node_missing')
    expect(store.snapshot.value.tailscale_routing_state.conflict_with_bypass).toBe(true)

    // Clear bypass and activate managed routing for Office Tailnet
    await Promise.all([
      store.saveSettings({
        system_proxy: {
          ...store.snapshot.value.settings.system_proxy,
          tailscale_bypass: '',
        },
        tailscale_routing: {
          enabled: true,
          node_name: 'Office Tailnet',
          scope: 'network',
          routes: ['10.10.0.0/24'],
          magic_dns: true,
          tailnet_domain: 'taildemo.ts.net',
        },
      }),
      waitDemo(500),
    ])
    expect(store.snapshot.value.tailscale_routing_state.status).toBe('active')
    expect(store.snapshot.value.tailscale_routing_state.conflict_with_bypass).toBe(false)
    expect(store.snapshot.value.tailscale_routing_state.injected_rules).toContain('IP-CIDR,100.64.0.0/10,Office Tailnet,no-resolve')
    expect(store.snapshot.value.tailscale_routing_state.injected_dns_policies).toContain('+.ts.net -> tailscale://Office Tailnet')

    await finishDemo(store.setCustomNodesOverlay(false))
    expect(store.snapshot.value.tailscale_routing_state.status).toBe('inactive_node_missing')
    expect(store.snapshot.value.tailscale_routing_state.missing_reason).toBe('overlay_disabled')
    expect(store.snapshot.value.tailscale_routing_state.conflict_with_bypass).toBe(false)

    // 6. Demo parseCustomNodesInput redacts auth-key / tskey- in errors[].source for both YAML and URI lines
    const yamlParseErr = await store.previewCustomNodesImport(
      'auth-key: tskey-auth-leak-yaml\ntype: socks5\nserver: 1.2.3.4\nport: invalid',
    )
    expect(yamlParseErr.errors).toHaveLength(1)
    expect(yamlParseErr.errors[0]?.source).not.toContain('tskey-auth-leak-yaml')
    expect(yamlParseErr.errors[0]?.source).toContain('••••')

    const uriParseErr = await store.previewCustomNodesImport(
      'badproto://host?auth-key=tskey-auth-leak-uri-999',
    )
    expect(uriParseErr.errors).toHaveLength(1)
    expect(uriParseErr.errors[0]?.source).not.toContain('tskey-auth-leak-uri-999')
    expect(uriParseErr.errors[0]?.source).toContain('••••')
  })

  it('R8: Tailscale form defaults to browser auth on Rust, saves directly, and names blank nodes without collisions', async () => {
    const { store } = await setupProfiles()
    await finishDemo(store.importCustomNodes('name: Tailscale\ntype: tailscale\nauth-key: tskey-existing\nudp: true', { kind: 'direct' }))
    expect(store.customNodes.value.nodes.some((n) => n.name === 'Tailscale')).toBe(true)

    // Mihomo: blank name with auth-key saves as "Tailscale 2"
    await openCustomNodesMoreItem('open-custom-add')
    find<HTMLButtonElement>('[data-testid="custom-node-protocol"]').click()
    await flushPromises()
    find<HTMLElement>('[role="option"][data-option-value="tailscale"]').click()
    await flushPromises()
    expect(find<HTMLInputElement>('[data-testid="custom-node-name"]').placeholder).toContain('Tailscale 2')
    await setInput('[data-testid="custom-node-ts-auth-key"]', 'tskey-auth-second')
    await click('[data-testid="custom-node-save"]')
    await waitDemo()
    expect(store.customNodes.value.nodes.map((n) => n.name)).toContain('Tailscale 2')

    // Rust: browser auth is the default and saves without an auth-key
    await Promise.all([store.setEngine('rust'), waitDemo(800)])
    await flushPromises()
    await openCustomNodesMoreItem('open-custom-add')
    find<HTMLButtonElement>('[data-testid="custom-node-protocol"]').click()
    await flushPromises()
    find<HTMLElement>('[role="option"][data-option-value="tailscale"]').click()
    await flushPromises()
    expect(find('[data-testid="custom-node-ts-auth-mode"] [data-value="browser"]').getAttribute('aria-checked')).toBe('true')
    expect(document.querySelector('[data-testid="custom-node-ts-auth-mode-error"]')).toBeNull()
    expect(document.querySelector('[data-testid="custom-node-ts-auth-key"]')).toBeNull()
    await click('[data-testid="custom-node-save"]')
    await waitDemo()
    expect(document.querySelector('[data-testid="custom-node-edit-error"]')).toBeNull()
    const third = store.customNodes.value.nodes.find((n) => n.name === 'Tailscale 3')
    expect(third?.protocol).toBe('tailscale')
    expect(third?.raw_yaml).not.toContain('auth-key')

    // Editing an existing browser-auth node keeps its saved auth mode
    await openCustomNodeMenuItem(third!.id, `edit-custom-node-${third!.id}`)
    expect(find('[data-testid="custom-node-ts-auth-mode"] [data-value="browser"]').getAttribute('aria-checked')).toBe('true')
    expect(find<HTMLDetailsElement>('[data-testid="custom-node-ts-advanced"]').open).toBe(false)
  })

  it('distinguishes Tailscale live phases (authorized, idle, connecting, etc.) on custom node cards (R4, R7)', async () => {
    const { store } = await setupProfiles()
    await finishDemo(
      store.saveCustomNode({
        name: 'Office TS',
        enabled: true,
        note: '',
        dialer: { kind: 'direct' },
        raw_yaml: [
          'name: Office TS',
          'type: tailscale',
          'hostname: work-mac',
          'auth-key: tskey-auth-phase-test',
        ].join('\n'),
      }),
    )
    const node = store.customNodes.value.nodes.find((n) => n.name === 'Office TS')!
    expect(node).toBeTruthy()

    await Promise.all([store.setEngine('rust'), waitDemo(800)])
    await Promise.all([store.connect(), waitDemo(800)])
    await flushPromises()

    const baseStatus = await store.tailscaleStatus('Office TS')
    const setPhase = async (phase: typeof baseStatus.phase) => {
      store.tailscaleStatuses.value = {
        ...store.tailscaleStatuses.value,
        'Office TS': {
          ...baseStatus,
          phase,
        },
      }
      await nextTick()
      return find(`[data-testid="custom-node-ts-status-${node.id}"]`)
    }

    const authorizedBadge = await setPhase('authorized')
    expect(authorizedBadge.textContent?.trim()).toBe('已授权待连接')
    expect(authorizedBadge.textContent).not.toContain('连接中')
    expect(authorizedBadge.classList.contains('info')).toBe(true)

    const idleBadge = await setPhase('idle')
    expect(idleBadge.textContent?.trim()).toBe('待连接')
    expect(idleBadge.textContent).not.toContain('连接中')
    expect(idleBadge.textContent).not.toContain('未授权')
    expect(idleBadge.classList.contains('neutral')).toBe(true)

    const connectingBadge = await setPhase('connecting')
    expect(connectingBadge.textContent?.trim()).toBe('连接中')
    expect(connectingBadge.classList.contains('info')).toBe(true)

    const unregisteredBadge = await setPhase('unregistered')
    expect(unregisteredBadge.textContent?.trim()).toBe('未授权')
    expect(unregisteredBadge.classList.contains('fair')).toBe(true)

    const pendingBadge = await setPhase('pending_auth')
    expect(pendingBadge.textContent?.trim()).toBe('待授权')
    expect(pendingBadge.classList.contains('fair')).toBe(true)

    const onlineBadge = await setPhase('online')
    expect(onlineBadge.textContent?.trim()).toBe('已在线')
    expect(onlineBadge.classList.contains('good')).toBe(true)

    const expiredBadge = await setPhase('key_expired')
    expect(expiredBadge.textContent?.trim()).toBe('密钥过期')
    expect(expiredBadge.classList.contains('poor')).toBe(true)

    const errorBadge = await setPhase('error')
    expect(errorBadge.textContent?.trim()).toBe('状态异常')
    expect(errorBadge.classList.contains('poor')).toBe(true)
  })
})
