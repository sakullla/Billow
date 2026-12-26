import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import App from '../App.vue'
import { createDemoBackend } from '../lib/demo'
import { applyLocale } from '../lib/i18n'
import { getShortcut, shortcutKeyLabel } from '../lib/ui/shortcuts'
import CommandPalette from './CommandPalette.vue'

async function settle() {
  await flushPromises()
  await nextTick()
  await flushPromises()
}

function press(target: EventTarget, key: string) {
  target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }))
}

function mountPalette(props: Record<string, unknown> = {}) {
  const trigger = document.createElement('button')
  trigger.textContent = '命令'
  document.body.appendChild(trigger)
  trigger.focus()
  const wrapper = mount(CommandPalette, { attachTo: document.body, props })
  return { wrapper, trigger }
}

function option(key: string) {
  return document.body.querySelector<HTMLElement>(`[data-command="${key}"]`)
}

function search(value: string) {
  const input = document.body.querySelector<HTMLInputElement>('.palette-search input')
  if (!input) throw new Error('palette input missing')
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  return input
}

afterEach(() => {
  document.body.innerHTML = ''
  localStorage.removeItem('billow:palette-recent')
  vi.restoreAllMocks()
})

describe('CommandPalette', () => {
  it('is a labelled dialog that focuses the search field and lists pages, settings and actions', async () => {
    const { wrapper } = mountPalette()
    await settle()
    const dialog = document.body.querySelector<HTMLElement>('[role="dialog"]')
    const labelledBy = dialog?.getAttribute('aria-labelledby')
    expect(document.getElementById(labelledBy ?? '')?.textContent).toBe('命令面板')
    expect(document.activeElement).toBe(document.body.querySelector('.palette-search input'))
    expect(option('page:home')).not.toBeNull()
    expect(option('setting:dns')).not.toBeNull()
    expect(option('action:test-all')).not.toBeNull()
    expect(document.body.querySelector('.palette-kbd')?.textContent).toBe(
      shortcutKeyLabel(getShortcut('palette').combo),
    )
    expect(document.body.textContent).not.toContain('删除配置')
    expect(option('action:remove')).toBeNull()
    wrapper.unmount()
  })

  it('skips the TUN settings category on Android', async () => {
    const android = mountPalette({ platform: 'android' })
    await settle()
    expect(option('setting:tun')).toBeNull()
    expect(option('setting:dns')).not.toBeNull()
    android.wrapper.unmount()

    const desktop = mountPalette({ platform: 'desktop' })
    await settle()
    expect(option('setting:tun')).not.toBeNull()
    desktop.wrapper.unmount()
  })

  it('never lists irreversible actions, even when a caller supplies one', async () => {
    const { wrapper } = mountPalette({
      actions: [
        { id: 'refresh', label: '刷新订阅', icon: 'refresh' },
        { id: 'remove', label: '删除配置', icon: 'trash' },
        { id: 'clear-logs', label: '清空日志', icon: 'trash' },
      ],
    })
    await settle()
    expect(option('action:refresh')).not.toBeNull()
    expect(option('action:remove')).toBeNull()
    expect(option('action:clear-logs')).toBeNull()
    expect(document.body.textContent).not.toContain('删除配置')
    expect(document.body.textContent).not.toContain('清空日志')
    wrapper.unmount()
  })

  it('filters, moves with arrows and executes the active command with Enter', async () => {
    const { wrapper } = mountPalette()
    await settle()
    const input = search('代理')
    await nextTick()
    expect(option('page:proxies')).not.toBeNull()
    expect(option('page:home')).toBeNull()
    expect(input.getAttribute('aria-activedescendant')).toBe('page:proxies')

    search('')
    await nextTick()
    expect(input.getAttribute('aria-activedescendant')).toBe('page:home')
    press(input, 'ArrowDown')
    await nextTick()
    expect(input.getAttribute('aria-activedescendant')).toBe('page:proxies')
    press(input, 'ArrowUp')
    await nextTick()
    expect(input.getAttribute('aria-activedescendant')).toBe('page:home')

    search('代理')
    await nextTick()
    press(input, 'Enter')
    expect(wrapper.emitted('navigate')).toEqual([['proxies']])
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
  })

  it('shows why an action cannot run and does not execute it', async () => {
    const { wrapper } = mountPalette({ connected: false, platform: 'ios' })
    await settle()
    const disabled = option('action:test-all')
    expect(disabled?.getAttribute('aria-disabled')).toBe('true')
    expect(disabled?.textContent).toContain('连接后可测速')
    const describedBy = disabled?.getAttribute('aria-describedby')
    expect(document.getElementById(describedBy ?? '')?.textContent).toContain('连接后可测速')
    disabled?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    expect(wrapper.emitted('action')).toBeUndefined()
    wrapper.unmount()
  })

  it('offers DNS 查询 while disconnected so the dialog can explain itself', async () => {
    const { wrapper } = mountPalette({ connected: false })
    await settle()
    const input = search('DNS 查询')
    await settle()
    const action = option('action:dns-query')
    expect(action?.textContent).toContain('DNS 查询')
    expect(action?.getAttribute('aria-disabled')).not.toBe('true')
    press(input, 'Enter')
    expect(wrapper.emitted('action')).toEqual([['dns-query']])
    wrapper.unmount()
  })

  it('exposes traffic-stats and query-exit-ip as direct actions; offline the exit IP action explains itself', async () => {
    const offline = mountPalette({ connected: false })
    await settle()
    expect(option('setting:traffic-stats')).toBeNull()
    const statsAction = option('action:traffic-stats')
    expect(statsAction).not.toBeNull()
    expect(statsAction?.getAttribute('aria-disabled')).not.toBe('true')
    statsAction?.click()
    expect(offline.wrapper.emitted('action')).toEqual([['traffic-stats']])

    // Offline it still opens the in-place sheet, which explains and offers to connect (R7).
    const offlineExit = option('action:query-exit-ip')
    expect(offlineExit).not.toBeNull()
    expect(offlineExit?.getAttribute('aria-disabled')).not.toBe('true')
    expect(offlineExit?.textContent).toContain('连接后才能查询出口 IP')
    offlineExit?.click()
    expect(offline.wrapper.emitted('action')).toEqual([['traffic-stats'], ['query-exit-ip']])
    offline.wrapper.unmount()

    const online = mountPalette({ connected: true })
    await settle()
    const onlineExit = option('action:query-exit-ip')
    expect(onlineExit).not.toBeNull()
    expect(onlineExit?.getAttribute('aria-disabled')).not.toBe('true')
    onlineExit?.click()
    expect(online.wrapper.emitted('action')).toEqual([['query-exit-ip']])
    online.wrapper.unmount()
  })

  it('offers the service and leak checks while disconnected so the dialog can explain itself (R1, R2)', async () => {
    const { wrapper } = mountPalette({ connected: false })
    await settle()
    const service = option('action:service-check')
    const leak = option('action:leak-test')
    expect(service?.textContent).toContain('服务可用性检测')
    expect(leak?.textContent).toContain('泄漏检测')
    expect(service?.getAttribute('aria-disabled')).not.toBe('true')
    expect(leak?.getAttribute('aria-disabled')).not.toBe('true')
    service?.click()
    expect(wrapper.emitted('action')).toEqual([['service-check']])
    wrapper.unmount()
  })

  it('opens the lazily loaded network check dialog on the requested tab from the palette', async () => {
    vi.useFakeTimers()
    const wrapper = mount(App, { props: { backend: createDemoBackend(), width: 1200 }, attachTo: document.body })
    try {
      await vi.advanceTimersByTimeAsync(50)
      await flushPromises()
      // Nothing of the dialog exists before it is asked for (R9).
      expect(document.body.querySelector('[data-testid="network-check"]')).toBeNull()
      const store = (wrapper.vm as unknown as { store: { networkCheck: { value: unknown } } }).store
      expect(store.networkCheck.value).toBeNull()

      await wrapper.find('[data-testid="open-palette"]').trigger('click')
      await flushPromises()
      option('action:leak-test')?.click()
      await nextTick()
      await vi.dynamicImportSettled()
      await vi.advanceTimersByTimeAsync(50)
      await flushPromises()
      expect(document.body.querySelector('[data-testid="network-check"]')).not.toBeNull()
      expect(
        document.body.querySelector('[data-testid="network-check-tabs"] [data-value="leak"]')?.getAttribute('aria-checked'),
      ).toBe('true')
      expect(document.body.querySelector('[data-testid="network-check-run-leak"]')).not.toBeNull()
      expect(document.body.querySelector('[data-testid="network-check-offline"]')?.textContent).toContain('连接后才能检测')

      press(document, 'Escape')
      await vi.advanceTimersByTimeAsync(400)
      await flushPromises()
      expect(document.body.querySelector('[data-testid="network-check"]')).toBeNull()
      expect(store.networkCheck.value).toBeNull()
    } finally {
      wrapper.unmount()
      vi.useRealTimers()
    }
  })

  it('closes with Escape and returns focus to the previous element on unmount', async () => {
    const { wrapper, trigger } = mountPalette()
    await settle()
    press(document.activeElement ?? document, 'Escape')
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
    expect(document.activeElement).toBe(trigger)
  })

  it('lists Tailscale and opens its workspace category directly (R6)', async () => {
    const { wrapper } = mountPalette()
    await settle()
    expect(option('setting:tailscale')).not.toBeNull()
    search('Tailscale')
    await nextTick()
    expect(option('setting:tailscale')).not.toBeNull()
    option('setting:tailscale')!.click()
    expect(wrapper.emitted('open-settings')).toEqual([['tailscale']])
    wrapper.unmount()
  })

  it('names routing rules and snapshots the same as the Profiles entries, in both languages (R1)', async () => {
    const { wrapper } = mountPalette()
    await settle()
    const label = (key: string) => option(key)?.querySelector('.palette-label')?.textContent?.trim() ?? ''
    expect(label('action:visual-rules')).toContain('分流规则')
    expect(label('action:visual-rules')).not.toContain('可视化规则')
    expect(label('action:snapshots')).toContain('快照')
    expect(label('action:snapshots')).not.toContain('配置快照与回滚')
    // Old wording stays searchable through the hint.
    search('可视化')
    await nextTick()
    expect(option('action:visual-rules')).not.toBeNull()
    search('回滚')
    await nextTick()
    expect(option('action:snapshots')).not.toBeNull()
    wrapper.unmount()

    applyLocale('en')
    try {
      const { wrapper: en } = mountPalette()
      await settle()
      expect(label('action:visual-rules')).toContain('Routing rules')
      expect(label('action:snapshots')).toContain('Snapshots')
      expect(label('action:snapshots')).not.toContain('Rollback')
      en.unmount()
    } finally {
      applyLocale('zh-CN')
    }
  })

  it('opens a settings category through its own event', async () => {
    const { wrapper } = mountPalette()
    await settle()
    search('Fake-IP')
    await nextTick()
    press(document.body.querySelector('.palette-search input') ?? document, 'Enter')
    expect(wrapper.emitted('open-settings')).toEqual([['dns']])
    wrapper.unmount()
  })

  it('marks the current page, clears search inline and lists desktop-aware quick actions', async () => {
    const { wrapper } = mountPalette({
      platform: 'desktop',
      currentPage: 'proxies',
      mode: 'rule',
    })
    await settle()
    expect(option('page:proxies')?.textContent).toContain('当前')
    expect(option('action:mode-rule')?.textContent).toContain('当前')
    expect(option('action:mode-global')?.textContent).toContain('Global')
    expect(option('action:copy-proxy-env')).not.toBeNull()
    expect(option('action:open-shortcuts')).not.toBeNull()

    const input = search('全局')
    await nextTick()
    const clearBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="palette-clear"]')
    expect(clearBtn).not.toBeNull()
    clearBtn?.click()
    await nextTick()
    expect(input.value).toBe('')
    expect(document.activeElement).toBe(input)
    wrapper.unmount()

    const android = mountPalette({ platform: 'android' })
    await settle()
    expect(option('action:copy-proxy-env')).toBeNull()
    expect(option('action:open-shortcuts')).toBeNull()
    expect(option('action:toggle-system-proxy')).toBeNull()
    expect(option('action:toggle-tun')).toBeNull()
    android.wrapper.unmount()
  })

  it('searches profiles, proxy groups and manual nodes only when a query is entered', async () => {
    const { wrapper } = mountPalette({
      platform: 'desktop',
      connected: true,
      systemProxy: true,
      tun: false,
      profiles: [
        {
          id: 'p1',
          name: '星河云',
          kind: 'subscription',
          source: 'https://example.com',
          current: true,
          failure: null,
          override_text: '',
          override_error: null,
          used: null,
          total: null,
          expire: null,
          last_success_ms: null,
          interval_hours: 0,
          updated_ms: null,
          proxy_count: 10,
          age_recipients: [],
          user_agent: '',
        },
        {
          id: 'p2',
          name: '备用机场',
          kind: 'subscription',
          source: 'https://backup.example.com',
          current: false,
          failure: null,
          override_text: '',
          override_error: null,
          used: null,
          total: null,
          expire: null,
          last_success_ms: null,
          interval_hours: 0,
          updated_ms: null,
          proxy_count: 8,
          age_recipients: [],
          user_agent: '',
        },
      ],
      nodeCatalog: [
        {
          name: '节点选择',
          kind: 'manual',
          now: '香港 01',
          sort: 'default',
          group_type: 'select',
          icon: null,
          nodes: [
            { name: '香港 01', delay_ms: 42, failed: false, selected: true, node_type: 'vless', tags: ['UDP', 'Reality'] },
            { name: '日本 02', delay_ms: 68, failed: false, selected: false, node_type: 'trojan', tags: ['UDP'] },
          ],
        },
      ],
    })
    await settle()
    // Empty query stays concise: no profile or node spam.
    expect(option('profile:p2')).toBeNull()
    expect(option('node:节点选择:日本 02')).toBeNull()
    expect(option('action:toggle-system-proxy')?.textContent).toContain('关闭系统代理')
    expect(option('action:toggle-tun')?.textContent).toContain('开启 TUN 模式')

    const input = search('备用')
    await nextTick()
    expect(option('profile:p2')).not.toBeNull()
    press(input, 'Enter')
    expect(wrapper.emitted('select-profile')).toEqual([['p2']])

    search('日本 02')
    await nextTick()
    const nodeOpt = option('node:节点选择:日本 02')
    expect(nodeOpt).not.toBeNull()
    expect(nodeOpt?.textContent).toContain('68 ms')
    nodeOpt?.click()
    expect(wrapper.emitted('select-node')).toEqual([['节点选择', '日本 02']])
    wrapper.unmount()
  })

  it('skips hidden groups and offers url-test nodes for fixing, but not load-balance ones', async () => {
    const node = (name: string, selected = false) => ({ name, delay_ms: null, failed: false, selected, node_type: 'vless', tags: [] })
    const catalog = [
      { name: '隐藏组', kind: 'manual', now: '香港 01', sort: 'default', group_type: 'select', icon: null, hidden: true, nodes: [node('香港 01', true), node('隐藏节点')] },
      { name: '节点选择', kind: 'manual', now: '香港 01', sort: 'default', group_type: 'select', icon: null, nodes: [node('香港 01', true)] },
      { name: '自动选择', kind: 'auto', now: '日本 01', sort: 'default', group_type: 'url-test', icon: null, pinnable: true, fixed: '日本 01', nodes: [node('日本 01', true), node('日本 02')] },
      { name: '负载均衡', kind: 'auto', now: '日本 01', sort: 'default', group_type: 'load-balance', icon: null, pinnable: false, fixed: null, nodes: [node('日本 01', true), node('日本 02')] },
    ]
    // Kernel running without takeover: pinning still works, it only needs the controller.
    const { wrapper } = mountPalette({ connected: false, kernelRunning: true, nodeCatalog: catalog })
    await settle()
    search('隐藏')
    await nextTick()
    expect(option('group:隐藏组')).toBeNull()
    expect(option('node:隐藏组:隐藏节点')).toBeNull()

    search('自动选择')
    await nextTick()
    expect(option('group:自动选择')?.textContent).toContain('已固定')
    expect(option('group:自动选择')?.textContent).toContain('url-test')

    // Config spelling and the former Chinese names both find a group by type.
    for (const query of ['load-balance', '负载']) {
      search(query)
      await nextTick()
      expect(option('group:负载均衡')?.textContent).toContain('load-balance')
    }
    search('手选')
    await nextTick()
    expect(option('group:节点选择')).not.toBeNull()

    search('日本')
    await nextTick()
    expect(option('node:自动选择:日本 01')?.textContent).toContain('已固定')
    expect(option('node:负载均衡:日本 02')).toBeNull()
    option('node:自动选择:日本 02')?.click()
    expect(wrapper.emitted('select-node')).toEqual([['自动选择', '日本 02']])
    wrapper.unmount()

    const offline = mountPalette({ connected: false, kernelRunning: false, nodeCatalog: catalog })
    await settle()
    search('日本 02')
    await nextTick()
    const pin = option('node:自动选择:日本 02')
    expect(pin?.getAttribute('aria-disabled')).toBe('true')
    expect(pin?.textContent).toContain('内核没有运行')
    pin?.click()
    expect(offline.wrapper.emitted('select-node')).toBeUndefined()
    offline.wrapper.unmount()
  })

  it('shows quick access and persisted recent commands on empty query with live disabled reasons', async () => {
    const profiles = [
      {
        id: 'p1',
        name: '星河云',
        kind: 'subscription' as const,
        source: 'https://example.com',
        current: true,
        failure: null,
        override_text: '',
        override_error: null,
        used: null,
        total: null,
        expire: null,
        last_success_ms: null,
        interval_hours: 0,
        updated_ms: null,
        proxy_count: 10,
        age_recipients: [],
        user_agent: '',
      },
    ]
    const nodeCatalog = [
      {
        name: '节点选择',
        kind: 'manual' as const,
        now: '香港 01',
        sort: 'default' as const,
        group_type: 'select',
        icon: null,
        nodes: [{ name: '香港 01', delay_ms: 42, failed: false, selected: true, node_type: 'vless', tags: [] }],
      },
    ]

    const first = mountPalette({ connected: true, profiles, nodeCatalog })
    await settle()
    // Empty query shows current profile and primary manual group under 快捷访问.
    expect(option('profile:p1')?.textContent).toContain('星河云')
    expect(option('group:节点选择')?.textContent).toContain('香港 01')

    option('action:test-all')?.click()
    expect(first.wrapper.emitted('action')).toEqual([['test-all']])
    first.wrapper.unmount()

    // Reopen while disconnected on iOS (no offline probe): recent entry reflects live disabled state & reason.
    const second = mountPalette({ connected: false, profiles, nodeCatalog, platform: 'ios' })
    await settle()
    const recentTestAll = option('recent:action:test-all')
    expect(recentTestAll).not.toBeNull()
    expect(recentTestAll?.getAttribute('aria-disabled')).toBe('true')
    expect(recentTestAll?.textContent).toContain('连接后可测速')
    second.wrapper.unmount()

    // Destructive actions injected into storage are still excluded.
    localStorage.setItem(
      'billow:palette-recent',
      JSON.stringify([
        { kind: 'action', id: 'remove' },
        { kind: 'page', id: 'logs' },
      ]),
    )
    const third = mountPalette({ connected: false, profiles, nodeCatalog })
    await settle()
    expect(option('recent:action:remove')).toBeNull()
    expect(option('recent:page:logs')).not.toBeNull()
    third.wrapper.unmount()
  })

  it('degrades gracefully when localStorage is corrupted or throws', async () => {
    localStorage.setItem('billow:palette-recent', '{bad-json')
    const corrupted = mountPalette()
    await settle()
    expect(option('page:home')).not.toBeNull()
    corrupted.wrapper.unmount()

    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('storage blocked')
    })
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('storage blocked')
    })
    const blocked = mountPalette()
    await settle()
    option('page:logs')?.click()
    await settle()
    expect(option('recent:page:logs')).not.toBeNull()
    blocked.wrapper.unmount()
  })

  it('filters out the Android-only apps page on desktop and iOS, and hides toggle-sidebar in compact mode', async () => {
    localStorage.setItem('billow:palette-recent', JSON.stringify([{ kind: 'page', id: 'apps' }]))

    const desktop = mountPalette({ platform: 'desktop', compact: false })
    await settle()
    expect(option('page:apps')).toBeNull()
    expect(option('recent:page:apps')).toBeNull()
    expect(option('action:toggle-sidebar')).not.toBeNull()
    desktop.wrapper.unmount()

    const narrowDesktop = mountPalette({ platform: 'desktop', compact: true })
    await settle()
    expect(option('page:apps')).toBeNull()
    expect(option('action:toggle-sidebar')).toBeNull()
    narrowDesktop.wrapper.unmount()

    const ios = mountPalette({ platform: 'ios', compact: true })
    await settle()
    expect(option('page:apps')).toBeNull()
    ios.wrapper.unmount()

    const android = mountPalette({ platform: 'android', compact: true })
    await settle()
    expect(option('page:apps')).not.toBeNull()
    android.wrapper.unmount()
  })

  it('leaves Home and End to text cursor editing when focus is in the search input', async () => {
    const { wrapper } = mountPalette()
    await settle()
    const input = document.body.querySelector<HTMLInputElement>('.palette-search input')!
    expect(input.getAttribute('aria-activedescendant')).toBe('page:home')

    press(input, 'ArrowDown')
    await nextTick()
    expect(input.getAttribute('aria-activedescendant')).toBe('page:proxies')

    const homeEvent = new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true })
    input.dispatchEvent(homeEvent)
    await nextTick()
    expect(homeEvent.defaultPrevented).toBe(false)
    expect(input.getAttribute('aria-activedescendant')).toBe('page:proxies')

    const endEvent = new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true })
    input.dispatchEvent(endEvent)
    await nextTick()
    expect(endEvent.defaultPrevented).toBe(false)
    expect(input.getAttribute('aria-activedescendant')).toBe('page:proxies')
    wrapper.unmount()
  })

  it('exposes competitive parity quick actions and raises node search limit to 30 with overflow hint (R3)', async () => {
    const nodes = Array.from({ length: 35 }, (_, idx) => ({
      name: `Tokyo-${String(idx + 1).padStart(2, '0')}`,
      delay_ms: 40 + idx,
      failed: false,
      selected: idx === 0,
      node_type: 'vless',
      tags: ['UDP'],
    }))
    const catalog = [
      {
        name: '节点选择',
        kind: 'manual' as const,
        now: 'Tokyo-01',
        sort: 'default' as const,
        group_type: 'select',
        icon: null,
        nodes,
      },
    ]

    const { wrapper } = mountPalette({ connected: true, nodeCatalog: catalog })
    await settle()

    const expectedActions = [
      'visual-rules',
      'override-library',
      'snapshots',
      'custom-nodes',
      'rule-matcher',
      'test-active-group',
      'bandwidth-test',
      'bandwidth-start',
      'troubleshooting',
      'traffic-day',
      'traffic-week',
      'traffic-month',
    ]
    for (const actionId of expectedActions) {
      const opt = option(`action:${actionId}`)
      expect(opt, `expected action:${actionId}`).not.toBeNull()
      expect(opt?.getAttribute('aria-disabled')).not.toBe('true')
    }

    option('action:test-active-group')?.click()
    expect(wrapper.emitted('action')).toEqual([['test-active-group']])

    // Node search returns up to 30 results and shows overflow hint for the remaining 5
    search('Tokyo')
    await nextTick()
    const nodeOptions = document.body.querySelectorAll('[data-command^="node:节点选择:Tokyo-"]')
    expect(nodeOptions.length).toBe(30)
    const overflow = document.body.querySelector('[data-testid="palette-node-overflow"]')
    expect(overflow).not.toBeNull()
    expect(overflow?.textContent).toContain('还有 5 个匹配节点')
    wrapper.unmount()

    // iOS cannot start a local probe kernel, so disconnected keeps the clear reason.
    const offlineIos = mountPalette({ connected: false, nodeCatalog: catalog, platform: 'ios' })
    await settle()
    const offlineTestGroup = option('action:test-active-group')
    expect(offlineTestGroup?.getAttribute('aria-disabled')).toBe('true')
    expect(offlineTestGroup?.textContent).toContain('连接后可测速')
    expect(option('action:bandwidth-start')?.getAttribute('aria-disabled')).toBe('true')
    expect(option('action:troubleshooting')?.getAttribute('aria-disabled')).not.toBe('true')
    offlineIos.wrapper.unmount()

    // Desktop/Android probe offline, so the action stays available.
    const offline = mountPalette({ connected: false, nodeCatalog: catalog })
    await settle()
    expect(option('action:test-active-group')?.getAttribute('aria-disabled')).not.toBe('true')
    offline.wrapper.unmount()
  })

  it('gates disconnected speed tests on the backend offline-probe capability, including macOS Packet Tunnel', async () => {
    const macPacketTunnel = mountPalette({
      connected: false,
      platform: 'desktop',
      packetTunnel: true,
      offlineNodeTest: false,
    })
    await settle()
    expect(option('action:test-all')?.getAttribute('aria-disabled')).toBe('true')
    expect(option('action:test-all')?.textContent).toContain('连接后可测速')
    macPacketTunnel.wrapper.unmount()

    const capable = mountPalette({ connected: false, platform: 'desktop', packetTunnel: true, offlineNodeTest: true })
    await settle()
    expect(option('action:test-all')?.getAttribute('aria-disabled')).not.toBe('true')
    capable.wrapper.unmount()
  })
})

describe('App command palette Ctrl+K toggle', () => {
  it('opens on Ctrl+K and closes on a second Ctrl+K while focused in the palette input', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend()
    const wrapper = mount(App, { props: { backend }, attachTo: document.body })
    try {
      await vi.advanceTimersByTimeAsync(50)
      await settle()

      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))
      await settle()
      const input = document.body.querySelector<HTMLInputElement>('.palette-search input')
      expect(input).not.toBeNull()
      expect(document.activeElement).toBe(input)

      input!.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))
      await settle()
      expect(document.body.querySelector('.palette')).toBeNull()
    } finally {
      wrapper.unmount()
      vi.useRealTimers()
    }
  })

  it('starts a speed test, the whole troubleshooting and a traffic period from the palette (R10)', async () => {
    vi.useFakeTimers()
    localStorage.clear()
    const backend = createDemoBackend({ traffic: 'history' })
    const wrapper = mount(App, { props: { backend }, attachTo: document.body })
    const run = async (id: string, ms = 100) => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))
      await settle()
      option(`action:${id}`)!.click()
      await vi.advanceTimersByTimeAsync(ms)
      await vi.dynamicImportSettled()
      await vi.advanceTimersByTimeAsync(ms)
      await settle()
    }
    const find = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)
    const escape = async () => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
      await vi.advanceTimersByTimeAsync(400)
      await settle()
    }
    try {
      await vi.advanceTimersByTimeAsync(100)
      await settle()
      await wrapper.find('[data-testid="power"]').trigger('click')
      await vi.advanceTimersByTimeAsync(1500)
      await settle()

      const speed = vi.spyOn(backend, 'bandwidthTest')
      await run('bandwidth-test')
      expect(find('bandwidth-start')).not.toBeNull()
      expect(speed).not.toHaveBeenCalled()
      await escape()
      await run('bandwidth-start')
      expect(speed).toHaveBeenCalledTimes(1)
      await escape()

      const dns = vi.spyOn(backend, 'dnsQuery')
      await run('troubleshooting')
      expect(find('troubleshooting')).not.toBeNull()
      expect(dns).toHaveBeenCalledTimes(1)
      await escape()

      await run('traffic-week')
      expect(find('traffic-period-title')!.textContent).toBe('本周')
      await escape()
      await run('traffic-month')
      expect(find('traffic-period-title')!.textContent).toBe('本月')
      await escape()
      await run('traffic-day')
      expect(find('traffic-period-title')!.textContent).toBe('今天')
    } finally {
      wrapper.unmount()
      vi.useRealTimers()
    }
  })

  it('opens TrafficStatsDialog directly and runs on-demand Exit IP lookup from the command palette', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend()
    const exitSpy = vi.spyOn(backend, 'exitIp')
    const wrapper = mount(App, { props: { backend }, attachTo: document.body })
    try {
      await vi.advanceTimersByTimeAsync(100)
      await settle()

      // Open palette and trigger traffic-stats -> opens TrafficStatsDialog without navigating to settings.
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))
      await settle()
      option('action:traffic-stats')?.click()
      await vi.advanceTimersByTimeAsync(100)
      await vi.dynamicImportSettled()
      await settle()
      expect(document.body.querySelector('[data-testid="traffic-stats"]')).not.toBeNull()
      expect(wrapper.find('[data-page="home"].active').exists()).toBe(true)

      // Close TrafficStatsDialog, connect with auto_exit_ip off, switch to profiles, then trigger query-exit-ip.
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
      await settle()
      expect(document.body.querySelector('[data-testid="traffic-stats"]')).toBeNull()

      await wrapper.find('[data-testid="power"]').trigger('click')
      await vi.advanceTimersByTimeAsync(1500)
      await settle()
      expect(exitSpy).not.toHaveBeenCalled()

      await wrapper.find('[data-page="profiles"]').trigger('click')
      await settle()
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))
      await settle()
      option('action:query-exit-ip')?.click()
      await vi.advanceTimersByTimeAsync(600)
      await vi.dynamicImportSettled()
      await settle()

      // The exit IP sheet opens over Profiles; the palette never jumps to Home (R7).
      expect(exitSpy).toHaveBeenCalledTimes(1)
      expect(wrapper.find('[data-page="profiles"].active').exists()).toBe(true)
      expect(document.body.querySelector('[data-testid="exit-ip-sheet"]')).not.toBeNull()
      expect(document.body.querySelector('[data-testid="exit-ip-sheet-ip"]')?.textContent).toContain('203.0.113.42')
    } finally {
      wrapper.unmount()
      vi.useRealTimers()
    }
  })
})
