import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { compareText } from '../lib/format'
import { applyLocale } from '../lib/i18n'
import { FAVORITE_NODES_STORAGE_KEY } from '../lib/proxyFilters'
import { createStore, STORE } from '../lib/store'
import type { NodeGroup } from '../lib/types'
import NodePickerModal from './NodePickerModal.vue'

const cleanups: (() => void)[] = []

function makeGroup(): NodeGroup {
  return {
    name: '节点选择',
    kind: 'manual',
    group_type: 'select',
    now: '🇭🇰 香港 01',
    sort: 'default',
    pinnable: false,
    fixed: null,
    hidden: false,
    icon: null,
    nodes: [
      { name: '自动选择', node_type: 'url-test', tags: [], selected: false, delay_ms: 85, failed: false },
      { name: '🇭🇰 香港 01', node_type: 'ss', tags: ['UDP'], selected: true, delay_ms: 150, failed: false },
      { name: '🇯🇵 东京 02', node_type: 'vless', tags: ['UDP'], selected: false, delay_ms: 90, failed: false },
      { name: '🇺🇸 洛杉矶 01', node_type: 'trojan', tags: [], selected: false, delay_ms: 210, failed: false },
      { name: '🇸🇬 新加坡 01', node_type: 'vless', tags: ['UDP'], selected: false, delay_ms: null, failed: true },
      { name: 'DIRECT', node_type: 'direct', tags: [], selected: false, delay_ms: null, failed: false },
    ],
  }
}

async function mountPicker(groupOverride?: NodeGroup) {
  const backend = createDemoBackend()
  const store = createStore(backend)
  const group = groupOverride ?? makeGroup()
  store.snapshot.value = {
    ...store.snapshot.value,
    connected: true,
    kernel_running: true,
    node_catalog: [
      group,
      {
        name: '自动选择',
        kind: 'auto',
        group_type: 'url-test',
        now: '🇯🇵 东京 02',
        sort: 'default',
        pinnable: true,
        fixed: null,
        hidden: false,
        icon: null,
        nodes: group.nodes.slice(1, 5),
      },
    ],
  }
  const onClose = vi.fn()
  const wrapper = mount(NodePickerModal, {
    props: { open: true, group },
    attrs: { onClose },
    attachTo: document.body,
    global: { provide: { [STORE]: store } },
  })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  await flushPromises()
  return { wrapper, store, backend, onClose, group }
}

function pickerNodeOrder(): string[] {
  return [...document.querySelectorAll<HTMLElement>('[data-testid="node-picker-list"] [data-picker-node]')].map(
    (el) => el.dataset.pickerNode ?? '',
  )
}

function findEl(selector: string): HTMLElement {
  const el = document.querySelector<HTMLElement>(selector)
  if (!el) throw new Error(`Missing element: ${selector}`)
  return el
}

afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup())
  applyLocale('zh-CN')
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
})

describe('NodePickerModal R6 parity (name sort, protocol/region chips, favorites)', () => {
  it('gates disconnected latency tests on the backend offline-probe capability', async () => {
    const { store } = await mountPicker()
    const testGroupButton = () => findEl('[data-testid="node-picker-test"]') as HTMLButtonElement
    const testNodeButton = () => findEl('[data-testid="picker-test-node-🇭🇰 香港 01"]') as HTMLButtonElement

    store.snapshot.value = { ...store.snapshot.value, connected: false, kernel_running: false, offline_node_test: true }
    await flushPromises()
    expect(testGroupButton().disabled).toBe(false)
    expect(testNodeButton().disabled).toBe(false)

    store.snapshot.value = { ...store.snapshot.value, offline_node_test: false }
    await flushPromises()
    expect(testGroupButton().disabled).toBe(true)
    expect(testNodeButton().disabled).toBe(true)
    expect(testNodeButton().title).toBe('连接后才能测速')
    expect(findEl('[data-testid="node-picker-offline-hint"]').textContent).toContain('未连接时无法测速或恢复自动，连接后可用。')
  })

  it('offers retest-failed while disconnected when offline probe is supported', async () => {
    const { store } = await mountPicker()
    store.snapshot.value = { ...store.snapshot.value, connected: false, kernel_running: false, offline_node_test: true }
    await flushPromises()
    const retestSpy = vi.spyOn(store, 'retestFailedNodes').mockResolvedValue(undefined)
    findEl('[data-testid="node-picker-retest-failed"]').click()
    expect(retestSpy).toHaveBeenCalledWith('节点选择')
  })

  it('supports name sort with localStorage persistence and safe fallback on corrupt storage', async () => {
    localStorage.setItem('billow:node-picker-sort', 'not-valid-json')
    await mountPicker()

    const sortBar = findEl('[data-testid="node-picker-sort"]')
    expect(sortBar.querySelector('[data-value="default"]')).not.toBeNull()
    expect(sortBar.querySelector('[data-value="delay"]')).not.toBeNull()
    expect(sortBar.querySelector('[data-value="name"]')).not.toBeNull()

    findEl('[data-testid="node-picker-sort"] [data-value="name"]').click()
    await flushPromises()
    expect(localStorage.getItem('billow:node-picker-sort')).toBe('"name"')

    const names = pickerNodeOrder()
    const expected = [...names].sort(compareText)
    expect(names).toEqual(expected)
    expect(names).not.toEqual(makeGroup().nodes.map((n) => n.name))
  })

  it('pins favorited nodes ahead of non-favorited nodes across all sort modes without closing modal and syncs store', async () => {
    const { store, onClose } = await mountPicker()
    const selectSpy = vi.spyOn(store, 'selectNode')

    // Favorite US node (slowest non-failed) -> immediately pins to top without selecting or closing.
    findEl('[data-testid="picker-fav-node-🇺🇸 洛杉矶 01"]').click()
    await flushPromises()
    expect(selectSpy).not.toHaveBeenCalled()
    expect(onClose).not.toHaveBeenCalled()
    expect(store.isFavoriteNode('节点选择', '🇺🇸 洛杉矶 01')).toBe(true)
    expect(JSON.parse(localStorage.getItem(FAVORITE_NODES_STORAGE_KEY) ?? '{}')).toEqual({
      节点选择: ['🇺🇸 洛杉矶 01'],
    })
    expect(pickerNodeOrder()[0]).toBe('🇺🇸 洛杉矶 01')

    // Switching to delay sort keeps favorited node pinned at index 0, then sorts remaining by live latency.
    findEl('[data-testid="node-picker-sort"] [data-value="delay"]').click()
    await flushPromises()
    expect(pickerNodeOrder()[0]).toBe('🇺🇸 洛杉矶 01')
    expect(pickerNodeOrder().indexOf('🇯🇵 东京 02')).toBeLessThan(pickerNodeOrder().indexOf('🇭🇰 香港 01'))

    // Live testResults override snapshot latency in real time while preserving favorite pinning.
    store.testResults.value = { '🇭🇰 香港 01': { delay: 18, failed: false } }
    await flushPromises()
    expect(pickerNodeOrder()[0]).toBe('🇺🇸 洛杉矶 01')
    expect(pickerNodeOrder().indexOf('🇭🇰 香港 01')).toBeLessThan(pickerNodeOrder().indexOf('🇯🇵 东京 02'))

    // Favorites-only chip narrows to pinned nodes.
    const favOnlyBtn = findEl('[data-testid="node-picker-favorites-only"]')
    favOnlyBtn.click()
    await flushPromises()
    expect(pickerNodeOrder()).toEqual(['🇺🇸 洛杉矶 01'])

    // Unfavoriting clears the only favorite and automatically exits favorites-only mode.
    findEl('[data-testid="picker-fav-node-🇺🇸 洛杉矶 01"]').click()
    await flushPromises()
    expect(store.isFavoriteNode('节点选择', '🇺🇸 洛杉矶 01')).toBe(false)
    expect(document.querySelector('[data-testid="node-picker-favorites-only"]')).toBeNull()
    expect(pickerNodeOrder().length).toBeGreaterThan(1)
  })

  it('offers dynamic protocol and region filter chips, supports combining them, and resets cleanly on empty results', async () => {
    await mountPicker()

    // Only regions actually present in the group appear (HK, JP, SG, US; no DE or GB).
    const regionBar = findEl('[data-testid="node-picker-region-filters"]')
    expect(regionBar.querySelector('[data-testid="picker-region-HK"]')).not.toBeNull()
    expect(regionBar.querySelector('[data-testid="picker-region-JP"]')).not.toBeNull()
    expect(regionBar.querySelector('[data-testid="picker-region-SG"]')).not.toBeNull()
    expect(regionBar.querySelector('[data-testid="picker-region-US"]')).not.toBeNull()
    expect(regionBar.querySelector('[data-testid="picker-region-DE"]')).toBeNull()

    // Protocol chips exclude built-ins/nested groups and show real protocols.
    const protoBar = findEl('[data-testid="node-picker-protocol-filters"]')
    expect(protoBar.querySelector('[data-testid="picker-protocol-VLESS"]')).not.toBeNull()
    expect(protoBar.querySelector('[data-testid="picker-protocol-Trojan"]')).not.toBeNull()

    // Filter by VLESS -> matches JP + SG.
    findEl('[data-testid="picker-protocol-VLESS"]').click()
    await flushPromises()
    expect(pickerNodeOrder()).toEqual(['🇯🇵 东京 02', '🇸🇬 新加坡 01'])

    // Combine with JP region -> matches only JP node.
    findEl('[data-testid="picker-region-JP"]').click()
    await flushPromises()
    expect(pickerNodeOrder()).toEqual(['🇯🇵 东京 02'])

    // Switch protocol to Trojan while JP region is active -> empty state with one-click reset.
    findEl('[data-testid="picker-protocol-Trojan"]').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="node-picker-empty"]')).not.toBeNull()

    findEl('[data-testid="node-picker-clear-filter"]').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="node-picker-empty"]')).toBeNull()
    expect(pickerNodeOrder()).toHaveLength(6)
  })
})

describe('NodePickerModal T4 virtualization, keyboard nav, anti-jump & compact head (R3, R4)', () => {
  function makeLargeGroup(count = 200): NodeGroup {
    return {
      name: '大分组',
      kind: 'manual',
      group_type: 'select',
      now: '🇭🇰 香港 000',
      sort: 'default',
      pinnable: false,
      fixed: null,
      hidden: false,
      icon: null,
      nodes: Array.from({ length: count }, (_, i) => ({
        name: `🇭🇰 香港 ${String(i).padStart(3, '0')}`,
        node_type: i % 2 === 0 ? 'vless' : 'trojan',
        tags: i % 3 === 0 ? ['UDP'] : [],
        selected: i === 0,
        delay_ms: i === 5 ? null : 50 + i,
        failed: i === 5,
      })),
    }
  }

  it('shows config group types and still finds them by Chinese names', async () => {
    for (const language of ['zh-CN', 'en'] as const) {
      applyLocale(language)
      await mountPicker()
      const search = findEl('[data-testid="node-picker-search"]') as HTMLInputElement
      for (const [query, name, label] of [['自动', '自动选择', 'url-test'], ['url-test', '自动选择', 'url-test'], ['直连', 'DIRECT', 'DIRECT']]) {
        search.value = query!
        search.dispatchEvent(new Event('input', { bubbles: true }))
        await flushPromises()
        const text = findEl('[data-testid="home-node-picker"]').textContent
        expect(text).toContain(name)
        expect(text).toContain(label)
        expect(text).not.toContain('洛杉矶')
      }
      cleanups.splice(0).forEach((cleanup) => cleanup())
      document.body.innerHTML = ''
    }
    applyLocale('zh-CN')
  })

  it('formats only visible rows and retains search and the route index across traffic updates', async () => {
    const group = makeLargeGroup(2000)
    const readTags = vi.fn(() => ['UDP'])
    Object.defineProperty(group.nodes[1999]!, 'tags', { get: readTags })
    const { store, wrapper } = await mountPicker(group)
    expect(readTags).not.toHaveBeenCalled()
    const index = store.nodeIndex.value
    store.snapshot.value = { ...store.snapshot.value, download: 1234 }
    await flushPromises()
    expect(store.nodeIndex.value).toBe(index)
    expect(readTags).not.toHaveBeenCalled()

    const search = findEl('[data-testid="node-picker-search"]') as HTMLInputElement
    search.value = '1999'
    search.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    expect(pickerNodeOrder()).toEqual(['🇭🇰 香港 1999'])
    const updated = { ...group, now: group.nodes[1999]!.name }
    store.snapshot.value = { ...store.snapshot.value, node_catalog: [updated] }
    await wrapper.setProps({ group: updated })
    expect(store.nodeIndex.value.resolve(group.name)).toEqual([updated.now])
    expect(search.value).toBe('1999')
    expect(pickerNodeOrder()).toEqual(['🇭🇰 香港 1999'])
  })

  it('virtualizes large groups via .modal-body without putting max-height/overflow on .node-picker-list', async () => {
    await mountPicker(makeLargeGroup(200))
    const rendered = pickerNodeOrder()
    expect(rendered.length).toBeLessThan(50)
    expect(rendered[0]).toBe('🇭🇰 香港 000')

    const list = findEl('[data-testid="node-picker-list"]')
    expect(list.style.maxHeight).toBe('')
    expect(list.style.overflow).toBe('')

    // Scrolling outer .modal-body advances the virtual window to distant nodes.
    const scroller = list.closest<HTMLElement>('.modal-body')!
    Object.defineProperty(scroller, 'clientHeight', { value: 560, configurable: true })
    scroller.scrollTop = 190 * 56
    scroller.dispatchEvent(new Event('scroll'))
    await flushPromises()
    expect(pickerNodeOrder()).toContain('🇭🇰 香港 199')
  })

  it('supports ArrowDown/ArrowUp/Home/End keyboard navigation across rows and Enter selection', async () => {
    const { store } = await mountPicker(makeLargeGroup(80))
    const selectSpy = vi.spyOn(store, 'selectNode')

    const search = findEl('[data-testid="node-picker-search"]')
    search.focus()
    search.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }))
    await flushPromises()
    expect((document.activeElement as HTMLElement)?.dataset.pickerNode).toBe('🇭🇰 香港 000')

    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }))
    await flushPromises()
    expect((document.activeElement as HTMLElement)?.dataset.pickerNode).toBe('🇭🇰 香港 001')

    // End jumps to the last row across the virtual window.
    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true }))
    await flushPromises()
    expect((document.activeElement as HTMLElement)?.dataset.pickerNode).toBe('🇭🇰 香港 079')

    // Home returns to row 0, and ArrowUp on row 0 returns focus to search.
    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }))
    await flushPromises()
    expect((document.activeElement as HTMLElement)?.dataset.pickerNode).toBe('🇭🇰 香港 000')

    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }))
    await flushPromises()
    expect(document.activeElement).toBe(search)

    // Move to row 1 and trigger click (Enter activates button) to select it.
    search.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }))
    await flushPromises()
    document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }))
    await flushPromises()
    ;(document.activeElement as HTMLButtonElement).click()
    await flushPromises()
    expect(selectSpy).toHaveBeenCalledWith('大分组', '🇭🇰 香港 001')
  })

  it('slims compact mobile sticky head by keeping summary scrollable and folding secondary filter chips', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const group = makeGroup()
    store.snapshot.value = { ...store.snapshot.value, connected: true, kernel_running: true, node_catalog: [group] }
    const wrapper = mount(NodePickerModal, {
      props: { open: true, group, compact: true },
      attachTo: document.body,
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    // Summary sits outside sticky .node-picker-head so it scrolls away naturally.
    const head = findEl('[data-testid="node-picker-head"]')
    expect(head.querySelector('[data-testid="node-picker-summary"]')).toBeNull()
    expect(document.querySelector('[data-testid="node-picker-summary"]')).not.toBeNull()

    // Secondary filters are folded behind a toggle on compact viewports.
    expect(document.querySelector('[data-testid="node-picker-filters"]')).toBeNull()
    findEl('[data-testid="node-picker-filter-toggle"]').click()
    await flushPromises()
    expect(document.querySelector('[data-testid="node-picker-filters"]')).not.toBeNull()
  })

  it('freezes delay sort while testing and offers cancel & retest-failed controls', async () => {
    const { store } = await mountPicker()
    findEl('[data-testid="node-picker-sort"] [data-value="delay"]').click()
    await flushPromises()

    const beforeOrder = pickerNodeOrder()
    const retestSpy = vi.spyOn(store, 'retestFailedNodes').mockResolvedValue(undefined)
    findEl('[data-testid="node-picker-retest-failed"]').click()
    expect(retestSpy).toHaveBeenCalledWith('节点选择')

    store.activeTest.value = { kind: 'group', group: '节点选择' }
    await flushPromises()
    store.testResults.value = { '🇺🇸 洛杉矶 01': { delay: 10, failed: false } }
    await flushPromises()
    // Order stays frozen while testing is in-flight.
    expect(pickerNodeOrder()).toEqual(beforeOrder)

    const cancelSpy = vi.spyOn(store, 'cancelNodeTest').mockImplementation(async () => {
      store.activeTest.value = null
      return true
    })
    findEl('[data-testid="node-picker-cancel-test"]').click()
    await flushPromises()
    expect(cancelSpy).toHaveBeenCalledTimes(1)
    // After testing ends, the faster node rises to the top.
    expect(pickerNodeOrder()[0]).toBe('🇺🇸 洛杉矶 01')
  })

  it('captures frozen delay order immediately when opened while a latency test is already running', async () => {
    localStorage.setItem('billow:node-picker-sort', JSON.stringify('delay'))
    const backend = createDemoBackend()
    const store = createStore(backend)
    const group = makeGroup()
    store.snapshot.value = {
      ...store.snapshot.value,
      connected: true,
      kernel_running: true,
      node_catalog: [group],
    }
    // Latency test is ALREADY running before modal opens.
    store.activeTest.value = { kind: 'all' }

    const wrapper = mount(NodePickerModal, {
      props: { open: true, group },
      attachTo: document.body,
      global: { provide: { [STORE]: store } },
    })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await flushPromises()

    const initialOrder = pickerNodeOrder()
    store.testResults.value = { '🇺🇸 洛杉矶 01': { delay: 5, failed: false } }
    await flushPromises()
    // Remains frozen while the in-flight test runs.
    expect(pickerNodeOrder()).toEqual(initialOrder)

    store.activeTest.value = null
    await flushPromises()
    expect(pickerNodeOrder()[0]).toBe('🇺🇸 洛杉矶 01')
  })

  it('uses unified flagship overlay surfaces, semantic latency pills, and compact touch targets', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/NodePickerModal.vue'), 'utf8')
    expect(source).toMatch(/\.node-picker-head\s*\{[^}]*var\(--overlay-surface\)/)
    expect(source).toMatch(/\.node-picker-node-test\.good\s*\{[^}]*var\(--good-soft\)/)
    expect(source).not.toContain('class="icon-btn xs node-picker-fav"')
    expect(source).toMatch(/\.icon-btn\.node-picker-fav\s*\{[^}]*width:\s*28px;[^}]*height:\s*28px;/)
    expect(source).toMatch(/:global\(\.compact \.icon-btn\.node-picker-fav\)\s*\{[^}]*width:\s*34px;[^}]*height:\s*34px;/)
    expect(source).toMatch(/:global\(\.compact \.node-picker-fav::after\)\s*\{[^}]*position:\s*absolute;/)
    expect(source).toMatch(/:global\(\.compact \.node-picker-node-test::after\)\s*\{[^}]*position:\s*absolute;/)
  })
})
