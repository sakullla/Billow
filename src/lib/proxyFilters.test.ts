import { afterEach, describe, expect, it } from 'vitest'
import { applyLocale } from './i18n'
import {
  FAVORITE_NODES_STORAGE_KEY,
  HOME_PINNED_GROUPS_STORAGE_KEY,
  MAX_FAVORITES_PER_GROUP,
  MAX_FAVORITE_GROUPS,
  MAX_HOME_PINNED_GROUPS,
  buildFrozenNodeOrder,
  classifyNodeRegion,
  collectFailedNodeNames,
  collectNodeRegions,
  getGroupFavorites,
  hasAnyFavoriteNodes,
  isFavoriteNode,
  loadFavoriteNodes,
  loadHomePinnedGroups,
  matchesNodeRegion,
  nodeRegionLabel,
  normalizeFavoriteNodes,
  normalizeHomePinnedGroups,
  saveFavoriteNodes,
  saveHomePinnedGroups,
  sortProxyNodes,
  toPlainFavoriteNodes,
  toggleFavoriteNode,
  toggleHomePinnedGroup,
  type FavoriteNodesMap,
} from './proxyFilters'

afterEach(() => {
  localStorage.removeItem(FAVORITE_NODES_STORAGE_KEY)
  localStorage.removeItem(HOME_PINNED_GROUPS_STORAGE_KEY)
  applyLocale('zh-CN')
})

describe('classifyNodeRegion', () => {
  it('detects all 14 major regions via flags, CJK/English names, and bounded ISO codes', () => {
    expect(classifyNodeRegion('🇭🇰 IEPL 01')).toBe('HK')
    expect(classifyNodeRegion('香港 BGP-02')).toBe('HK')
    expect(classifyNodeRegion('HK01 专线')).toBe('HK')

    expect(classifyNodeRegion('🇹🇼 台北-01')).toBe('TW')
    expect(classifyNodeRegion('Taiwan Hinet')).toBe('TW')
    expect(classifyNodeRegion('[TW] 03')).toBe('TW')

    expect(classifyNodeRegion('🇯🇵 东京 01')).toBe('JP')
    expect(classifyNodeRegion('Osaka SoftBank')).toBe('JP')
    expect(classifyNodeRegion('JP-NRT-02')).toBe('JP')

    expect(classifyNodeRegion('🇸🇬 狮城 01')).toBe('SG')
    expect(classifyNodeRegion('Singapore AWS')).toBe('SG')
    expect(classifyNodeRegion('SG_01')).toBe('SG')

    expect(classifyNodeRegion('🇺🇸 洛杉矶 GIA')).toBe('US')
    expect(classifyNodeRegion('San Jose 01')).toBe('US')
    expect(classifyNodeRegion('US-West-02')).toBe('US')

    expect(classifyNodeRegion('🇬🇧 伦敦 01')).toBe('GB')
    expect(classifyNodeRegion('UK-BGP-1')).toBe('GB')

    expect(classifyNodeRegion('🇰🇷 首尔 01')).toBe('KR')
    expect(classifyNodeRegion('KR-ICN-02')).toBe('KR')

    expect(classifyNodeRegion('🇩🇪 法兰克福 01')).toBe('DE')
    expect(classifyNodeRegion('DE-FRA-02')).toBe('DE')

    expect(classifyNodeRegion('🇫🇷 巴黎 01')).toBe('FR')
    expect(classifyNodeRegion('FR-CDG-02')).toBe('FR')

    expect(classifyNodeRegion('🇨🇦 多伦多 01')).toBe('CA')
    expect(classifyNodeRegion('CA-YVR-02')).toBe('CA')

    expect(classifyNodeRegion('🇦🇺 悉尼 01')).toBe('AU')
    expect(classifyNodeRegion('AU-SYD-02')).toBe('AU')

    expect(classifyNodeRegion('🇷🇺 莫斯科 01')).toBe('RU')
    expect(classifyNodeRegion('RU-01')).toBe('RU')

    expect(classifyNodeRegion('🇮🇳 孟买 01')).toBe('IN')
    expect(classifyNodeRegion('IN-01 BGP')).toBe('IN')
    expect(classifyNodeRegion('in02')).toBe('IN')

    expect(classifyNodeRegion('🇳🇱 阿姆斯特丹 01')).toBe('NL')
    expect(classifyNodeRegion('NL-AMS-01')).toBe('NL')
  })

  it('avoids false positives on English words, built-ins, and auto groups', () => {
    for (const name of [
      'DIRECT',
      'REJECT',
      '自动选择',
      '故障转移',
      'Built-in Relay',
      'all-in-one',
      'Custom Proxy',
      'Auto Select',
      'Free Server',
      'Rule Node',
      'Cache Edge',
      'Main Gateway',
      '',
    ]) {
      expect(classifyNodeRegion(name), `expected OTHER for "${name}"`).toBe('OTHER')
    }
  })

  it('collects only present regions in canonical order with OTHER last', () => {
    const regions = collectNodeRegions([
      'US-01',
      '🇭🇰 香港 01',
      '🇭🇰 香港 01',
      '香港 02',
      'DIRECT',
      'JP-Tokyo',
    ])
    expect(regions.map((r) => [r.id, r.count])).toEqual([
      ['HK', 2],
      ['JP', 1],
      ['US', 1],
      ['OTHER', 1],
    ])

    const nonDeduped = collectNodeRegions(['HK-01', 'HK-01'], { dedupe: false })
    expect(nonDeduped.map((r) => [r.id, r.count])).toEqual([['HK', 2]])
    expect(matchesNodeRegion('HK-01', 'HK')).toBe(true)
    expect(matchesNodeRegion('HK-01', 'JP')).toBe(false)
    expect(matchesNodeRegion('HK-01', null)).toBe(true)
  })

  it('provides localized labels for zh-CN and en', () => {
    applyLocale('zh-CN')
    expect(nodeRegionLabel('HK')).toBe('香港')
    expect(nodeRegionLabel('OTHER')).toBe('其他')
    applyLocale('en')
    expect(nodeRegionLabel('HK')).toBe('Hong Kong')
    expect(nodeRegionLabel('OTHER')).toBe('Other')
  })
})

describe('favorite nodes persistence', () => {
  it('reads/writes per-group favorites and handles malformed JSON gracefully', () => {
    expect(loadFavoriteNodes()).toEqual({})

    localStorage.setItem(FAVORITE_NODES_STORAGE_KEY, '{not valid json')
    expect(loadFavoriteNodes()).toEqual({})

    localStorage.setItem(FAVORITE_NODES_STORAGE_KEY, JSON.stringify(['not-an-object']))
    expect(loadFavoriteNodes()).toEqual({})

    let map: FavoriteNodesMap = {}
    map = toggleFavoriteNode(map, '节点选择', 'HK-01')
    map = toggleFavoriteNode(map, '节点选择', 'JP-01')
    map = toggleFavoriteNode(map, '流媒体', 'US-01')
    saveFavoriteNodes(map)

    const loaded = loadFavoriteNodes()
    expect(loaded).toEqual({
      节点选择: ['HK-01', 'JP-01'],
      流媒体: ['US-01'],
    })
    expect(isFavoriteNode(loaded, '节点选择', 'HK-01')).toBe(true)
    expect(isFavoriteNode(loaded, '流媒体', 'HK-01')).toBe(false)
    expect(Array.from(getGroupFavorites(loaded, '节点选择'))).toEqual(['HK-01', 'JP-01'])

    const removed = toggleFavoriteNode(loaded, '流媒体', 'US-01')
    expect(removed).toEqual({ 节点选择: ['HK-01', 'JP-01'] })
    saveFavoriteNodes({})
    expect(localStorage.getItem(FAVORITE_NODES_STORAGE_KEY)).toBeNull()
  })

  it('deduplicates, drops invalid entries, and enforces group/item caps', () => {
    const raw: Record<string, unknown> = {
      '': ['ignored'],
      BadType: 'not-an-array',
      Valid: ['A', 'A', '', 123, 'B'],
    }
    expect(normalizeFavoriteNodes(raw)).toEqual({ Valid: ['A', 'B'] })

    const bigList = Array.from({ length: MAX_FAVORITES_PER_GROUP + 25 }, (_, i) => `N-${i}`)
    const cappedItems = normalizeFavoriteNodes({ Group: bigList })
    expect(cappedItems.Group).toHaveLength(MAX_FAVORITES_PER_GROUP)

    const manyGroups: Record<string, string[]> = {}
    for (let i = 0; i < MAX_FAVORITE_GROUPS + 15; i += 1) {
      manyGroups[`G-${i}`] = ['N-1']
    }
    expect(Object.keys(normalizeFavoriteNodes(manyGroups))).toHaveLength(MAX_FAVORITE_GROUPS)
  })

  it('handles prototype-named group keys safely without prototype pollution', () => {
    const parsed = JSON.parse('{"__proto__":["evil"],"prototype":["evil2"],"constructor":["HK-01"],"toString":["JP-01"]}')
    const normalized = normalizeFavoriteNodes(parsed)
    expect(Object.keys(normalized)).toEqual(['constructor', 'toString'])
    expect(isFavoriteNode(normalized, 'constructor', 'HK-01')).toBe(true)
    expect(isFavoriteNode(normalized, 'toString', 'JP-01')).toBe(true)
    expect(isFavoriteNode(normalized, '__proto__', 'evil')).toBe(false)

    const empty: FavoriteNodesMap = {}
    expect(isFavoriteNode(empty, 'toString', 'HK-01')).toBe(false)
    expect(Array.from(getGroupFavorites(empty, 'toString'))).toEqual([])

    const added = toggleFavoriteNode(empty, 'toString', 'HK-01')
    expect(isFavoriteNode(added, 'toString', 'HK-01')).toBe(true)
    expect(toggleFavoriteNode(added, 'toString', 'HK-01')).toEqual({})
    expect(toggleFavoriteNode(empty, '__proto__', 'evil')).toEqual({})
    expect(hasAnyFavoriteNodes(empty)).toBe(false)
    expect(hasAnyFavoriteNodes(added)).toBe(true)
    expect(toPlainFavoriteNodes(added)).toEqual({ toString: ['HK-01'] })
  })

  it('reads, normalizes, toggles, and caps home pinned groups cleanly', () => {
    expect(loadHomePinnedGroups()).toEqual([])
    localStorage.setItem(HOME_PINNED_GROUPS_STORAGE_KEY, '{bad')
    expect(loadHomePinnedGroups()).toEqual([])

    const many = Array.from({ length: MAX_HOME_PINNED_GROUPS + 10 }, (_, i) => `G-${i}`)
    expect(normalizeHomePinnedGroups(['  节点选择  ', '节点选择', '', 123, ...many])).toHaveLength(
      MAX_HOME_PINNED_GROUPS,
    )

    let groups: string[] = []
    groups = toggleHomePinnedGroup(groups, '节点选择')
    groups = toggleHomePinnedGroup(groups, '流媒体')
    expect(groups).toEqual(['节点选择', '流媒体'])
    saveHomePinnedGroups(groups)
    expect(loadHomePinnedGroups()).toEqual(['节点选择', '流媒体'])

    groups = toggleHomePinnedGroup(groups, '节点选择')
    expect(groups).toEqual(['流媒体'])
    saveHomePinnedGroups([])
    expect(localStorage.getItem(HOME_PINNED_GROUPS_STORAGE_KEY)).toBeNull()
  })
})

describe('sortProxyNodes', () => {
  const sampleNodes = [
    { name: 'US-02', delay_ms: 180, failed: false },
    { name: 'HK-02', delay_ms: null, failed: false },
    { name: 'JP-01', delay_ms: 45, failed: false },
    { name: 'HK-01', delay_ms: null, failed: true },
    { name: 'SG-01', delay_ms: 45, failed: false },
  ]

  it('pins favorites ahead of non-favorites while keeping stable default order', () => {
    const result = sortProxyNodes(sampleNodes, {
      sort: 'default',
      favorites: ['HK-01', 'HK-02'],
    })
    expect(result.map((n) => n.name)).toEqual(['HK-02', 'HK-01', 'US-02', 'JP-01', 'SG-01'])
  })

  it('sorts by name within favorite and non-favorite buckets', () => {
    const result = sortProxyNodes(sampleNodes, {
      sort: 'name',
      favorites: ['US-02', 'HK-01'],
    })
    expect(result.map((n) => n.name)).toEqual(['HK-01', 'US-02', 'HK-02', 'JP-01', 'SG-01'])
  })

  it('sorts by live delay state (tested -> untested -> failed) with favorites pinned and stable ties', () => {
    const liveDelay = new Map([
      ['HK-01', { delay_ms: 30, failed: false }],
      ['HK-02', { delay_ms: null, failed: true }],
      ['US-02', { delay_ms: 120, failed: false }],
      ['JP-01', { delay_ms: 45, failed: false }],
      ['SG-01', { delay_ms: 45, failed: false }],
    ])

    const result = sortProxyNodes(sampleNodes, {
      sort: 'delay',
      favorites: new Set(['HK-02', 'US-02']),
      getDelayState: (node) => liveDelay.get(node.name) ?? node,
    })
    expect(result.map((n) => n.name)).toEqual([
      'US-02', // favorite, 120ms
      'HK-02', // favorite, failed (still ahead of non-favorites)
      'HK-01', // non-favorite, live 30ms (was stale failed in snapshot)
      'JP-01', // non-favorite, 45ms (earlier index than SG-01)
      'SG-01', // non-favorite, 45ms
    ])
  })

  it('freezes delay-sorted order while testing and resumes live delay sorting once released', () => {
    const frozen = buildFrozenNodeOrder(
      sortProxyNodes(sampleNodes, { sort: 'delay' }),
    )
    expect([...frozen.keys()]).toEqual(['JP-01', 'SG-01', 'US-02', 'HK-02', 'HK-01'])

    // Live stream makes HK-01 fastest (10ms) and JP-01 failed, yet frozen order stays stable.
    const liveDelay = new Map([
      ['HK-01', { delay_ms: 10, failed: false }],
      ['JP-01', { delay_ms: null, failed: true }],
      ['SG-01', { delay_ms: 300, failed: false }],
      ['US-02', { delay_ms: 50, failed: false }],
      ['HK-02', { delay_ms: 25, failed: false }],
    ])

    const duringTest = sortProxyNodes(sampleNodes, {
      sort: 'delay',
      frozenOrder: frozen,
      getDelayState: (node) => liveDelay.get(node.name) ?? node,
    })
    expect(duringTest.map((n) => n.name)).toEqual(['JP-01', 'SG-01', 'US-02', 'HK-02', 'HK-01'])

    // Favorites remain pinned while preserving frozen order within each bucket, and unseen nodes append safely.
    const withNewAndFav = sortProxyNodes(
      [...sampleNodes, { name: 'TW-01', delay_ms: 5, failed: false }],
      {
        sort: 'delay',
        favorites: ['US-02'],
        frozenOrder: ['JP-01', 'SG-01', 'US-02', 'HK-02', 'HK-01'],
        getDelayState: (node) => liveDelay.get(node.name) ?? node,
      },
    )
    expect(withNewAndFav.map((n) => n.name)).toEqual(['US-02', 'JP-01', 'SG-01', 'HK-02', 'HK-01', 'TW-01'])

    // Once unfrozen, live latencies take effect immediately.
    const afterTest = sortProxyNodes(sampleNodes, {
      sort: 'delay',
      frozenOrder: null,
      getDelayState: (node) => liveDelay.get(node.name) ?? node,
    })
    expect(afterTest.map((n) => n.name)).toEqual(['HK-01', 'HK-02', 'US-02', 'SG-01', 'JP-01'])
  })
})

describe('collectFailedNodeNames', () => {
  const groups = [
    {
      name: '节点选择',
      nodes: [
        { name: '自动选择', delay_ms: null, failed: true, selected: false, node_type: 'URLTest', tags: [] },
        { name: 'HK-01', delay_ms: 42, failed: false, selected: true, node_type: 'ss', tags: [] },
        { name: 'JP-01', delay_ms: null, failed: true, selected: false, node_type: 'vless', tags: [] },
        { name: 'US-01', delay_ms: null, failed: true, selected: false, node_type: 'trojan', tags: [] },
      ],
    },
    {
      name: '自动选择',
      nodes: [
        { name: 'JP-01', delay_ms: null, failed: true, selected: false, node_type: 'vless', tags: [] },
        { name: 'SG-01', delay_ms: null, failed: true, selected: false, node_type: 'ss', tags: [] },
      ],
    },
  ]

  it('deduplicates failed leaf nodes, skips nested policy groups, and supports group scope & live overlay', () => {
    expect(collectFailedNodeNames(groups)).toEqual(['JP-01', 'US-01', 'SG-01'])
    expect(collectFailedNodeNames(groups, { group: '自动选择' })).toEqual(['JP-01', 'SG-01'])
    expect(
      collectFailedNodeNames(groups, {
        testResults: {
          'JP-01': { delay: 55, failed: false },
          'HK-01': { delay: null, failed: true },
        },
      }),
    ).toEqual(['HK-01', 'US-01', 'SG-01'])
  })
})
