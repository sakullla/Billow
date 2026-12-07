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
