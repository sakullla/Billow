import { compareText } from './format'
import { locale, tr } from './i18n'
import type { NodeGroup, NodeItem } from './types'

/**
 * Shared pure utilities for proxy node region classification, per-group
 * favorite persistence (`localStorage['billow:favorite-nodes']`), and stable
 * favorite-pinned node sorting. Consumed by `store.ts`, `ProxiesView.vue`,
 * and `NodePickerModal.vue`.
 */

export type NodeRegionId =
  | 'HK'
  | 'TW'
  | 'JP'
  | 'SG'
  | 'US'
  | 'GB'
  | 'KR'
  | 'DE'
  | 'FR'
  | 'CA'
  | 'AU'
  | 'RU'
  | 'IN'
  | 'NL'
  | 'OTHER'

export interface NodeRegionMeta {
  readonly id: NodeRegionId
  readonly flag: string
  /** Canonical Simplified Chinese label (also the lookup key for `tr()`). */
  readonly label: string
  readonly enLabel: string
}

export interface NodeRegionCount extends NodeRegionMeta {
  readonly count: number
}

export const NODE_REGIONS: readonly NodeRegionMeta[] = [
  { id: 'HK', flag: '🇭🇰', label: '香港', enLabel: 'Hong Kong' },
  { id: 'TW', flag: '🇹🇼', label: '台湾', enLabel: 'Taiwan' },
  { id: 'JP', flag: '🇯🇵', label: '日本', enLabel: 'Japan' },
  { id: 'SG', flag: '🇸🇬', label: '新加坡', enLabel: 'Singapore' },
  { id: 'US', flag: '🇺🇸', label: '美国', enLabel: 'United States' },
  { id: 'GB', flag: '🇬🇧', label: '英国', enLabel: 'United Kingdom' },
  { id: 'KR', flag: '🇰🇷', label: '韩国', enLabel: 'South Korea' },
  { id: 'DE', flag: '🇩🇪', label: '德国', enLabel: 'Germany' },
  { id: 'FR', flag: '🇫🇷', label: '法国', enLabel: 'France' },
  { id: 'CA', flag: '🇨🇦', label: '加拿大', enLabel: 'Canada' },
  { id: 'AU', flag: '🇦🇺', label: '澳大利亚', enLabel: 'Australia' },
  { id: 'RU', flag: '🇷🇺', label: '俄罗斯', enLabel: 'Russia' },
  { id: 'IN', flag: '🇮🇳', label: '印度', enLabel: 'India' },
  { id: 'NL', flag: '🇳🇱', label: '荷兰', enLabel: 'Netherlands' },
  { id: 'OTHER', flag: '🌐', label: '其他', enLabel: 'Other' },
] as const

const REGION_META_BY_ID = new Map<NodeRegionId, NodeRegionMeta>(
  NODE_REGIONS.map((meta) => [meta.id, meta]),
)

interface RegionRule {
  id: Exclude<NodeRegionId, 'OTHER'>
  flags: readonly string[]
  /** Full CJK or multi-word English region/city names (checked before short codes). */
  keywords: RegExp
  /** Exact ASCII letter tokens matched case-insensitively (e.g. `HK` from `HK-01`, `HK01`, `[HK]`). */
  tokens: readonly string[]
  /** Exact ASCII letter tokens matched case-sensitively (avoids English stop-words like `built-in`). */
  caseSensitiveTokens?: readonly string[]
  /** Extra pattern for numeric lowercase forms such as `in01` / `in-01`. */
  extra?: RegExp
}

const REGION_RULES: readonly RegionRule[] = [
  {
    id: 'HK',
    flags: ['🇭🇰'],
    keywords: /香港|深港|沪港|广港|港专线|港节点|hong\s*kong|hongkong/i,
    tokens: ['hk', 'hkg'],
  },
  {
    id: 'TW',
    flags: ['🇹🇼'],
    keywords: /台湾|台灣|台北|臺北|台中|臺中|高雄|彰化|新北|taiwan|taipei/i,
    tokens: ['tw', 'twn', 'tpe'],
  },
  {
    id: 'JP',
    flags: ['🇯🇵'],
    keywords: /日本|东京|東京|大阪|埼玉|名古屋|札幌|福冈|福岡|冲绳|沖繩|沪日|京日|japan|tokyo|osaka|saitama|nagoya|fukuoka/i,
    tokens: ['jp', 'jpn', 'nrt', 'kix', 'hnd'],
  },
  {
    id: 'SG',
    flags: ['🇸🇬'],
    keywords: /新加坡|狮城|獅城|坡县|singapore/i,
    tokens: ['sg', 'sgp', 'sin'],
  },
  {
    id: 'US',
    flags: ['🇺🇸'],
    keywords:
      /美国|美國|洛杉矶|洛杉磯|圣何塞|聖何塞|西雅图|西雅圖|纽约|紐約|芝加哥|达拉斯|達拉斯|硅谷|矽谷|凤凰城|邁阿密|迈阿密|华盛顿|華盛頓|弗吉尼亚|俄勒冈|亚特兰大|沪美|京美|united\s*states|america|los\s*angeles|san\s*jose|seattle|new\s*york|chicago|dallas|silicon\s*valley|phoenix|miami|washington|virginia|oregon|atlanta|ashburn/i,
    tokens: ['us', 'usa', 'lax', 'sjc', 'sea', 'jfk', 'ord', 'dfw', 'iad'],
  },
  {
    id: 'GB',
    flags: ['🇬🇧'],
    keywords: /英国|英國|伦敦|倫敦|曼彻斯特|曼徹斯特|united\s*kingdom|britain|england|london|manchester/i,
    tokens: ['uk', 'gb', 'gbr', 'lhr'],
  },
  {
    id: 'KR',
    flags: ['🇰🇷'],
    keywords: /韩国|韓國|首尔|首爾|釜山|仁川|春川|korea|seoul|busan|incheon/i,
    tokens: ['kr', 'kor', 'icn'],
  },
  {
    id: 'DE',
    flags: ['🇩🇪'],
    keywords: /德国|德國|法兰克福|法蘭克福|柏林|慕尼黑|杜塞尔多夫|germany|frankfurt|berlin|munich/i,
    tokens: ['de', 'deu', 'fra'],
  },
  {
    id: 'FR',
    flags: ['🇫🇷'],
    keywords: /法国|法國|巴黎|马赛|馬賽|france|paris|marseille/i,
    tokens: ['fr', 'cdg'],
  },
  {
    id: 'CA',
    flags: ['🇨🇦'],
    keywords: /加拿大|多伦多|多倫多|温哥华|溫哥華|蒙特利尔|蒙特利爾|canada|toronto|vancouver|montreal/i,
    tokens: ['ca', 'can', 'yyz', 'yvr'],
  },
  {
    id: 'AU',
    flags: ['🇦🇺'],
    keywords: /澳大利亚|澳大利亞|澳洲|悉尼|墨尔本|墨爾本|布里斯班|珀斯|australia|sydney|melbourne|brisbane|perth/i,
    tokens: ['au', 'aus', 'syd', 'mel'],
  },
  {
    id: 'RU',
    flags: ['🇷🇺'],
    keywords: /俄罗斯|俄羅斯|俄国|俄國|莫斯科|圣彼得堡|聖彼得堡|伯力|新西伯利亚|russia|moscow|petersburg/i,
    tokens: ['ru', 'rus', 'svo'],
  },
  {
    id: 'IN',
    flags: ['🇮🇳'],
    keywords: /印度|孟买|孟買|新德里|班加罗尔|班加羅爾|金奈|india|mumbai|delhi|bangalore|chennai/i,
    tokens: ['ind', 'bom', 'del'],
    caseSensitiveTokens: ['IN'],
    extra: /(?:^|[^A-Za-z])in-?\d/i,
  },
  {
    id: 'NL',
    flags: ['🇳🇱'],
    keywords: /荷兰|荷蘭|阿姆斯特丹|鹿特丹|netherlands|holland|amsterdam|rotterdam/i,
    tokens: ['nl', 'nld', 'ams'],
  },
] as const

const TOKEN_TO_REGION = new Map<string, Exclude<NodeRegionId, 'OTHER'>>()
const CASE_SENSITIVE_TOKEN_TO_REGION = new Map<string, Exclude<NodeRegionId, 'OTHER'>>()
for (const rule of REGION_RULES) {
  for (const token of rule.tokens) {
    TOKEN_TO_REGION.set(token, rule.id)
  }
  if (rule.caseSensitiveTokens) {
    for (const token of rule.caseSensitiveTokens) {
      CASE_SENSITIVE_TOKEN_TO_REGION.set(token, rule.id)
    }
  }
}

export function getNodeRegionMeta(id: NodeRegionId): NodeRegionMeta {
  return REGION_META_BY_ID.get(id) ?? NODE_REGIONS[NODE_REGIONS.length - 1]!
}

/** Localized region display label; reactive to the current UI locale. */
export function nodeRegionLabel(id: NodeRegionId): string {
  const meta = getNodeRegionMeta(id)
  if (locale.value !== 'en') return meta.label
  const translated = tr(meta.label)
  return translated !== meta.label ? translated : meta.enLabel
}

/**
 * Automatically classify a proxy node name into a canonical region bucket.
 * Priority: flag emoji -> full CJK/English region or city name -> bounded ISO/airport code -> `OTHER`.
 */
export function classifyNodeRegion(name: string): NodeRegionId {
  const trimmed = name.trim()
  if (!trimmed) return 'OTHER'

  for (const rule of REGION_RULES) {
    for (const flag of rule.flags) {
      if (trimmed.includes(flag)) return rule.id
    }
  }

  for (const rule of REGION_RULES) {
    if (rule.keywords.test(trimmed)) return rule.id
  }

  const asciiTokens = trimmed.match(/[A-Za-z]+/g)
  if (asciiTokens) {
    for (const rawToken of asciiTokens) {
      const exactMatch = CASE_SENSITIVE_TOKEN_TO_REGION.get(rawToken)
      if (exactMatch) return exactMatch
      const lowerMatch = TOKEN_TO_REGION.get(rawToken.toLowerCase())
      if (lowerMatch) return lowerMatch
    }
  }

  for (const rule of REGION_RULES) {
    if (rule.extra && rule.extra.test(trimmed)) return rule.id
  }

  return 'OTHER'
}

export function matchesNodeRegion(
  name: string,
  region: NodeRegionId | null | '' | undefined,
): boolean {
  if (!region) return true
  return classifyNodeRegion(name) === region
}

/**
 * Aggregate regions that actually exist in the given node names, in canonical
 * order (with `OTHER` last). Deduplicates node names by default so shared nodes
 * across multiple groups are counted once.
 */
export function collectNodeRegions(
  names: Iterable<string>,
  options: { dedupe?: boolean } = {},
): NodeRegionCount[] {
  const dedupe = options.dedupe !== false
  const seen = dedupe ? new Set<string>() : null
  const counts = new Map<NodeRegionId, number>()

  for (const name of names) {
    if (seen) {
      if (seen.has(name)) continue
      seen.add(name)
    }
    const region = classifyNodeRegion(name)
    counts.set(region, (counts.get(region) ?? 0) + 1)
  }

  const result: NodeRegionCount[] = []
  for (const meta of NODE_REGIONS) {
    const count = counts.get(meta.id) ?? 0
    if (count > 0) {
      result.push({ ...meta, count })
    }
  }
  return result
}

export const FAVORITE_NODES_STORAGE_KEY = 'billow:favorite-nodes'
export const FAVORITE_NODES_MIGRATED_KEY = 'billow:favorite-nodes-migrated-v1'
export const MAX_FAVORITE_GROUPS = 200
export const MAX_FAVORITES_PER_GROUP = 200

export const HOME_PINNED_GROUPS_STORAGE_KEY = 'billow:home-pinned-groups'
export const HOME_PINNED_GROUPS_MIGRATED_KEY = 'billow:home-pinned-groups-migrated-v1'
export const MAX_HOME_PINNED_GROUPS = 64

/** Per-group favorited node names persisted in backend shell state and mirrored locally. */
export type FavoriteNodesMap = Record<string, string[]>

export function hasAnyFavoriteNodes(map: FavoriteNodesMap): boolean {
  for (const key of Object.keys(map)) {
    if (Array.isArray(map[key]) && map[key]!.length > 0) return true
  }
  return false
}

/** Converts a null-prototype FavoriteNodesMap into a plain JSON-safe object for IPC calls. */
export function toPlainFavoriteNodes(map: FavoriteNodesMap): Record<string, string[]> {
  const normalized = normalizeFavoriteNodes(map)
  const plain: Record<string, string[]> = {}
  for (const key of Object.keys(normalized)) {
    plain[key] = [...normalized[key]!]
  }
  return plain
}

export function normalizeHomePinnedGroups(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  const out: string[] = []
  const seen = new Set<string>()
  for (const item of raw) {
    if (out.length >= MAX_HOME_PINNED_GROUPS) break
    if (typeof item !== 'string') continue
    const clean = item.trim()
    if (!clean || seen.has(clean)) continue
    seen.add(clean)
    out.push(clean)
  }
  return out
}

export function loadHomePinnedGroups(
  storage: Pick<Storage, 'getItem'> | null = typeof localStorage !== 'undefined' ? localStorage : null,
): string[] {
  if (!storage) return []
  try {
    const raw = storage.getItem(HOME_PINNED_GROUPS_STORAGE_KEY)
    if (!raw) return []
    return normalizeHomePinnedGroups(JSON.parse(raw))
  } catch {
    return []
  }
}

export function saveHomePinnedGroups(
  groups: readonly string[],
  storage: Pick<Storage, 'setItem' | 'removeItem'> | null = typeof localStorage !== 'undefined' ? localStorage : null,
): void {
  if (!storage) return
  const normalized = normalizeHomePinnedGroups(groups)
  try {
    if (normalized.length === 0) {
      if (typeof storage.removeItem === 'function') {
        storage.removeItem(HOME_PINNED_GROUPS_STORAGE_KEY)
      } else {
        storage.setItem(HOME_PINNED_GROUPS_STORAGE_KEY, '[]')
      }
      return
    }
    storage.setItem(HOME_PINNED_GROUPS_STORAGE_KEY, JSON.stringify(normalized))
  } catch {
    /* storage unavailable or quota exceeded */
  }
}

export function toggleHomePinnedGroup(groups: readonly string[], groupName: string): string[] {
  const clean = groupName.trim()
  const normalized = normalizeHomePinnedGroups(groups)
  if (!clean) return normalized
  if (normalized.includes(clean)) {
    return normalized.filter((item) => item !== clean)
  }
  if (normalized.length >= MAX_HOME_PINNED_GROUPS) return normalized
  return [...normalized, clean]
}

const FORBIDDEN_FAVORITE_GROUP_KEYS = new Set(['__proto__', 'prototype'])

function hasOwnGroup(map: FavoriteNodesMap, groupName: string): boolean {
  return typeof Object.hasOwn === 'function'
    ? Object.hasOwn(map, groupName)
    : Object.prototype.hasOwnProperty.call(map, groupName)
}

export function normalizeFavoriteNodes(raw: unknown): FavoriteNodesMap {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return Object.create(null) as FavoriteNodesMap
  }
  const normalized = Object.create(null) as FavoriteNodesMap
  let groupCount = 0

  for (const [groupName, value] of Object.entries(raw as Record<string, unknown>)) {
    if (groupCount >= MAX_FAVORITE_GROUPS) break
    if (!groupName || !groupName.trim() || FORBIDDEN_FAVORITE_GROUP_KEYS.has(groupName) || !Array.isArray(value)) {
      continue
    }
    const deduped: string[] = []
    const seen = new Set<string>()
    for (const item of value) {
      if (deduped.length >= MAX_FAVORITES_PER_GROUP) break
      if (typeof item !== 'string' || !item.trim() || seen.has(item)) continue
      seen.add(item)
      deduped.push(item)
    }
    if (deduped.length > 0) {
      normalized[groupName] = deduped
      groupCount += 1
    }
  }

  return normalized
}

export function loadFavoriteNodes(
  storage: Pick<Storage, 'getItem'> | null = typeof localStorage !== 'undefined' ? localStorage : null,
): FavoriteNodesMap {
  if (!storage) return {}
  try {
    const raw = storage.getItem(FAVORITE_NODES_STORAGE_KEY)
    if (!raw) return {}
    return normalizeFavoriteNodes(JSON.parse(raw))
  } catch {
    return {}
  }
}

export function saveFavoriteNodes(
  map: FavoriteNodesMap,
  storage: Pick<Storage, 'setItem' | 'removeItem'> | null = typeof localStorage !== 'undefined' ? localStorage : null,
): void {
  if (!storage) return
  const normalized = normalizeFavoriteNodes(map)
  try {
    if (Object.keys(normalized).length === 0) {
      if (typeof storage.removeItem === 'function') {
        storage.removeItem(FAVORITE_NODES_STORAGE_KEY)
      } else {
        storage.setItem(FAVORITE_NODES_STORAGE_KEY, '{}')
      }
      return
    }
    storage.setItem(FAVORITE_NODES_STORAGE_KEY, JSON.stringify(normalized))
  } catch {
    /* storage unavailable or quota exceeded */
  }
}

export function isFavoriteNode(map: FavoriteNodesMap, groupName: string, nodeName: string): boolean {
  if (!hasOwnGroup(map, groupName)) return false
  const list = map[groupName]
  return Array.isArray(list) && list.includes(nodeName)
}

export function getGroupFavorites(map: FavoriteNodesMap, groupName: string): ReadonlySet<string> {
  if (!hasOwnGroup(map, groupName)) return new Set()
  const list = map[groupName]
  return new Set(Array.isArray(list) ? list : [])
}

export function toggleFavoriteNode(
  map: FavoriteNodesMap,
  groupName: string,
  nodeName: string,
): FavoriteNodesMap {
  if (!groupName.trim() || !nodeName.trim() || FORBIDDEN_FAVORITE_GROUP_KEYS.has(groupName)) {
    return normalizeFavoriteNodes(map)
  }
  const next = normalizeFavoriteNodes(map)
  const hasGroup = hasOwnGroup(next, groupName)
  const current = hasGroup ? next[groupName]! : []

  if (current.includes(nodeName)) {
    const remaining = current.filter((item) => item !== nodeName)
    if (remaining.length === 0) {
      delete next[groupName]
    } else {
      next[groupName] = remaining
    }
    return next
  }

  if (!hasGroup && Object.keys(next).length >= MAX_FAVORITE_GROUPS) {
    return next
  }

  const updated =
    current.length >= MAX_FAVORITES_PER_GROUP
      ? [...current.slice(current.length - MAX_FAVORITES_PER_GROUP + 1), nodeName]
      : [...current, nodeName]
  next[groupName] = updated
  return next
}

export type ProxyNodeSort = 'default' | 'delay' | 'name'

export interface ProxyNodeDelayState {
  delay_ms: number | null
  failed: boolean
}

export interface SortProxyNodesOptions<T extends Pick<NodeItem, 'name' | 'delay_ms' | 'failed'>> {
  sort: ProxyNodeSort
  favorites?: ReadonlySet<string> | readonly string[]
  /** Override to supply live in-memory delay/failure state instead of static snapshot fields. */
  getDelayState?: (node: T) => ProxyNodeDelayState
  compareName?: (a: string, b: string) => number
  /**
   * Optional frozen node order (captured before a batch latency test starts) so
   * delay-sorted lists do not jump under the pointer while streamed results arrive (R3).
   */
  frozenOrder?: readonly string[] | ReadonlyMap<string, number> | null
}

/** Capture the current visual order of nodes as a name -> rank lookup map for anti-jump freezing (R3). */
export function buildFrozenNodeOrder(
  nodes: readonly (string | Pick<NodeItem, 'name'>)[],
): ReadonlyMap<string, number> {
  const order = new Map<string, number>()
  nodes.forEach((item, index) => {
    const name = typeof item === 'string' ? item : item.name
    if (name && !order.has(name)) order.set(name, index)
  })
  return order
}

function toFrozenOrderMap(
  frozenOrder?: readonly string[] | ReadonlyMap<string, number> | null,
): ReadonlyMap<string, number> | null {
  if (!frozenOrder) return null
  if (frozenOrder instanceof Map || ('get' in frozenOrder && 'size' in frozenOrder)) {
    return frozenOrder.size > 0 ? frozenOrder : null
  }
  return frozenOrder.length > 0 ? buildFrozenNodeOrder(frozenOrder) : null
}

/**
 * Collect deduplicated failed (timed-out) leaf node names across all groups or one specific group,
 * skipping nested policy-group references so counts match backend `test_failed_nodes` (R3).
 */
export function collectFailedNodeNames(
  groups: readonly Pick<NodeGroup, 'name' | 'nodes'>[],
  options: {
    group?: string | null
    testResults?: Readonly<Record<string, { delay: number | null; failed: boolean }>>
  } = {},
): string[] {
  const groupNames = new Set(groups.map((item) => item.name))
  const targetGroups = options.group
    ? groups.filter((item) => item.name === options.group)
    : groups
  const results = options.testResults
  const seen = new Set<string>()
  const failed: string[] = []
  for (const group of targetGroups) {
    for (const node of group.nodes) {
      if (groupNames.has(node.name) || seen.has(node.name)) continue
      const live = results?.[node.name]
      const isFailed = live ? live.failed : node.failed
      if (isFailed) {
        seen.add(node.name)
        failed.push(node.name)
      }
    }
  }
  return failed
}

function toFavoriteSet(favorites?: ReadonlySet<string> | readonly string[]): ReadonlySet<string> | null {
  if (!favorites) return null
  if ('has' in favorites && 'size' in favorites) {
    return favorites.size > 0 ? favorites : null
  }
  return favorites.length > 0 ? new Set(favorites) : null
}

function delaySortKey(state: ProxyNodeDelayState): number {
  if (state.failed) return 2e9
  if (state.delay_ms == null || !Number.isFinite(state.delay_ms)) return 1e9
  return state.delay_ms
}

/**
 * Stably sort proxy nodes with favorited nodes always pinned ahead of
 * non-favorited nodes, preserving the chosen sub-sort (`default`, `delay`, `name`)
 * inside each bucket and original index on ties.
 * When `sort === 'delay'` and `frozenOrder` is supplied, preserves the frozen
 * order inside each bucket so cards stay still while live latency results stream in.
 */
export function sortProxyNodes<T extends Pick<NodeItem, 'name' | 'delay_ms' | 'failed'>>(
  nodes: readonly T[],
  options: SortProxyNodesOptions<T>,
): T[] {
  const favSet = toFavoriteSet(options.favorites)
  const frozenMap = options.sort === 'delay' ? toFrozenOrderMap(options.frozenOrder) : null
  if (options.sort === 'default' && !favSet) {
    return nodes.slice()
  }

  const nameCompare = options.compareName ?? compareText
  const getState = options.getDelayState

  const indexed = nodes.map((node, index) => ({
    node,
    index,
    favorite: favSet ? favSet.has(node.name) : false,
    frozenRank: frozenMap ? (frozenMap.get(node.name) ?? Number.MAX_SAFE_INTEGER) : 0,
    delayKey:
      options.sort === 'delay' && !frozenMap
        ? delaySortKey(getState ? getState(node) : node)
        : 0,
  }))

  indexed.sort((a, b) => {
    if (a.favorite !== b.favorite) return a.favorite ? -1 : 1
    if (options.sort === 'name') {
      return nameCompare(a.node.name, b.node.name) || a.index - b.index
    }
    if (options.sort === 'delay') {
      if (frozenMap) {
        return a.frozenRank - b.frozenRank || a.index - b.index
      }
      return a.delayKey - b.delayKey || a.index - b.index
    }
    return a.index - b.index
  })

  return indexed.map((entry) => entry.node)
}
