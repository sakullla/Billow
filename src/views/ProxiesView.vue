<script setup lang="ts">import { locale, tr } from '../lib/i18n'

import { computed, defineAsyncComponent, defineComponent, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ChainPath from '../components/ChainPath.vue'
import ContextMenu from '../components/ContextMenu.vue'
import EmptyState from '../components/EmptyState.vue'
import GroupIcon from '../components/GroupIcon.vue'
import ProxyNodeGrid, { nodeNameTails } from '../components/ProxyNodeGrid.vue'
import Icon from '../components/Icon.vue'
import Menu, { type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import Segmented from '../components/Segmented.vue'
import { autoTypeLabel, canPickNode, compareText, delayText, delayTone, effectiveGroupDelay, formatRelative, groupStrategy, groupTypeLabel, isInfoNode, isSmartGroup, listedGroups, parseSubscriptionInfo, protocolLabel, protocolSearchTerms, splitNodePrefix, type SubscriptionInfo } from '../lib/format'
import {
  buildFrozenNodeOrder,
  collectNodeRegions,
  matchesNodeRegion,
  nodeRegionLabel,
  sortProxyNodes,
  type NodeRegionCount,
  type NodeRegionId,
  type ProxyNodeSort,
} from '../lib/proxyFilters'
import { highlightTokens, matchesTokens, splitQueryTokens, type HighlightPart } from '../lib/search'
import { insecureReasonLabel } from '../lib/i18n/diagnostics'
import { useStore } from '../lib/store'
import type { Mode, NodeGroup, NodeItem } from '../lib/types'

const NodeShareModal = defineAsyncComponent(() => import('../components/NodeShareModal.vue'))

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const grids = new Map<string, InstanceType<typeof ProxyNodeGrid>>()
const snap = computed(() => store.snapshot.value)
const kernelRunning = computed(() => snap.value.kernel_running)
/** Backend capability: a temporary probe kernel can test latency while disconnected (desktop / Android). */
const offlineProbe = computed(() => snap.value.offline_node_test)
const canTest = computed(() => kernelRunning.value || offlineProbe.value)
const catalog = store.nodeCatalog
/** Config `hidden: true` groups stay out of every list; chains still resolve through `catalog` (R29). */
const listed = computed(() => listedGroups(catalog.value))
const allGroupsHidden = computed(() => catalog.value.length > 0 && listed.value.length === 0)
const showSmartHistory = computed(() => snap.value.running_engine === 'rust' && Boolean(snap.value.active_id) && catalog.value.some(isSmartGroup))
const mode = computed(() => snap.value.mode)
const modeListed = computed(() => {
  if (mode.value === 'global') {
    const globalGroup = listed.value.find((group) => group.name === 'GLOBAL')
    return globalGroup
      ? [globalGroup, ...listed.value.filter((group) => group.name !== 'GLOBAL')]
      : listed.value
  }
  return listed.value.filter((group) => group.name !== 'GLOBAL')
})
const busyKeys = computed(() => Object.keys(store.busy).join('\0'))

type Sort = ProxyNodeSort
const SORTS: { id: Sort; label: string }[] = [
  { id: 'default', get label() { return tr('默认') } },
  { id: 'delay', get label() { return tr('延迟') } },
  { id: 'name', get label() { return tr('名称') } },
]
const MODES: { id: Mode; label: string }[] = [
  { id: 'rule', get label() { return tr('规则') } },
  { id: 'global', get label() { return tr('全局') } },
  { id: 'direct', get label() { return tr('直连') } },
]

const OPEN_KEY = 'proxy-open'

function readPref<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(`billow:${key}`)
    return raw == null ? fallback : (JSON.parse(raw) as T)
  } catch {
    return fallback
  }
}
function writePref(key: string, value: unknown) {
  try {
    localStorage.setItem(`billow:${key}`, JSON.stringify(value))
  } catch {
    /* storage unavailable */
  }
}

const query = ref('')
const toolbarEl = ref<HTMLElement | null>(null)
/**
 * Phones fold sort and filter options into a bottom sheet behind one button so the sticky
 * bar stays one row. A sheet is a transient layer, so it always starts closed.
 */
const optionsOpen = ref(false)
/** Desktop renders the filter options in place; this frame adds no markup around them. */
const InlineFrame = defineComponent({
  name: 'InlineFrame',
  inheritAttrs: false,
  setup(_, { slots }) {
    return () => slots.default?.()
  },
})
/** Escape folds the inline desktop drawer; the phone sheet closes through Modal's own trap. */
function onDrawerEscape(event: KeyboardEvent) {
  if (props.compact) return
  event.stopPropagation()
  event.preventDefault()
  filtersOpen.value = false
}
/** Desktop keeps the sticky bar a calm single row by default; sort & filter chips fold behind a persisted toggle. */
const filtersOpen = ref<boolean>(readPref<unknown>('proxy-filters-open', false) === true)
watch(filtersOpen, (value) => writePref('proxy-filters-open', value))
/** Open group headers stick under the toolbar; its height can change when options open. */
const toolbarHeight = ref(0)
let toolbarObserver: ResizeObserver | null = null
const sort = ref<Sort>(readPref('proxy-sort', 'default'))
type NodeView = 'card' | 'dense' | 'list'
function readView(): NodeView {
  const stored = readPref<string>('proxy-view', '')
  if (stored === 'card' || stored === 'dense' || stored === 'list') return stored
  // Earlier versions only stored the two-column toggle.
  return readPref('proxy-dense', false) ? 'dense' : 'card'
}
const view = ref<NodeView>(readView())
/** The retired desktop 紧凑 view reads as cards; phones still use it as their two-column grid. */
const desktopView = computed<NodeView>(() => (view.value === 'list' ? 'list' : 'card'))
const dense = computed(() => Boolean(props.compact) && view.value === 'dense')
/** Phones already list one node per row; there 列表 is simply their default view. */
const listView = computed(() => !props.compact && view.value === 'list')
/**
 * Auto groups (url-test, fallback, load-balance) are picked by the kernel and cannot be
 * switched by hand, so the page leaves them out by default; their current pick already
 * shows as an entry inside the manual groups. A deep link can still reveal one, and a
 * config with no manual group falls back to listing them (R13).
 */
const revealedAuto = ref<Set<string>>(new Set())
const showAutoGroups = ref<boolean>(readPref<unknown>('proxy-show-auto-groups', false) === true)
watch(showAutoGroups, (value) => writePref('proxy-show-auto-groups', value))
const hasManualGroups = computed(() => listed.value.some((group) => group.kind !== 'auto'))
const totalAutoGroupCount = computed(() => modeListed.value.filter((group) => group.kind === 'auto').length)
const hasAutoGroups = computed(() => hasManualGroups.value && totalAutoGroupCount.value > 0)
function autoHidden(group: NodeGroup): boolean {
  return (
    group.kind === 'auto' &&
    hasManualGroups.value &&
    !showAutoGroups.value &&
    !revealedAuto.value.has(group.name)
  )
}
function revealAuto(group: NodeGroup) {
  if (group.kind !== 'auto' || revealedAuto.value.has(group.name)) return
  revealedAuto.value = new Set([...revealedAuto.value, group.name])
}
/** Rows of manual groups show where their auto entries point; the memo key must follow those picks. */
const autoNowKey = computed(() =>
  catalog.value.filter((group) => group.kind === 'auto').map((group) => `${group.name}=${group.now}`).join('\0'),
)
const catalogByName = computed(() => store.nodeIndex.value.byName)

/** A manual group's entry that is itself an automatic group (自动选择, 故障转移, 智能…). */
function autoOf(node: NodeItem): NodeGroup | null {
  const group = catalogByName.value.get(node.name)
  return group && group.kind === 'auto' ? group : null
}

/** Where a group currently leads, ending at the server that carries the traffic. */
function groupHops(group: NodeGroup): string[] {
  const chain = store.nodeIndex.value.resolve(group.name)
  return chain.length ? chain : group.now ? [group.now] : []
}

/** The server an auto entry currently resolves to, following nested groups (R14). */
function viaOf(node: NodeItem): string {
  if (isSmartGroup(autoOf(node))) return ''
  const chain = store.nodeIndex.value.resolve(node.name)
  return chain[chain.length - 1] ?? ''
}

/** Fallback priority is the config order, independent of the current sort (R14). */
const ranks = new WeakMap<NodeItem[], Map<string, number>>()
function rankOf(group: NodeGroup, node: NodeItem): number {
  const nodes = catalogByName.value.get(group.name)?.nodes
  if (!nodes) return 0
  let order = ranks.get(nodes)
  if (!order) {
    order = new Map(nodes.map((item, i) => [item.name, i + 1]))
    ranks.set(nodes, order)
  }
  return order.get(node.name) ?? 0
}

/** Reveal a hidden automatic group and jump to it from the entry that uses it. */
function openAuto(name: string) {
  const group = catalogByName.value.get(name)
  if (!group) return
  revealAuto(group)
  void locate(name, 'smooth')
}

const hiddenAutoCount = computed(() => modeListed.value.filter((group) => autoHidden(group)).length)
/** Read once at setup so the first paint already has the right groups expanded (R26). */
const storedOpen = readOpen()
const open = ref<Set<string>>(storedOpen ?? defaultOpen())
// Only seed storage when there is a real default group; an empty catalog must not
// be remembered as the user's "everything collapsed" choice (R26).
if (!storedOpen && open.value.size > 0) persistOpen()

watch(sort, (value) => writePref('proxy-sort', value))
watch(view, (value) => writePref('proxy-view', value))

function readBoolPref(key: string, fallback: boolean): boolean {
  const value = readPref<unknown>(key, fallback)
  return typeof value === 'boolean' ? value : fallback
}

const needle = computed(() => query.value.trim().toLowerCase())
const queryTokens = computed(() => splitQueryTokens(query.value))
const hideFailed = ref<boolean>(readBoolPref('proxy-hide-failed', false))
watch(hideFailed, (value) => writePref('proxy-hide-failed', value))

/** Insecure node marks (R4): everything below stays inert while the preference is off. */
const insecureMarks = computed(() => Boolean(store.app.value?.insecure_node_marks))
const hideInsecure = ref<boolean>(readBoolPref('proxy-hide-insecure', false))
watch(hideInsecure, (value) => writePref('proxy-hide-insecure', value))
/** Per-node service checks (R1) are offered only while the probe listener is allowed. */
const nodeProbe = computed(() => Boolean(snap.value.settings?.node_probe))
/** Nodes hidden by the consecutive-timeout rule (R6) can be peeked at without restoring them. */
const showAutoHidden = ref(false)

function insecureOf(node: NodeItem): string[] {
  return insecureMarks.value ? (node.insecure ?? []) : []
}

function insecureTitle(node: NodeItem): string {
  return tr('不安全：{0}', { 0: insecureOf(node).map(insecureReasonLabel).join('、') })
}

function showInsecureReasons(node: NodeItem) {
  store.toast(`${node.name} · ${insecureTitle(node)}`, 'info')
}

interface QuickFilter {
  id: string
  label: string
  kind: 'udp' | 'chained' | 'protocol'
  count: number
}

const BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE'])
const groupNamesSet = computed(() => new Set(catalog.value.map((group) => group.name)))

const NON_PROTOCOL_TYPES = new Set([
  'direct',
  'reject',
  'reject-drop',
  'pass',
  'passrule',
  'selector',
  'url-test',
  'urltest',
  'fallback',
  'load-balance',
  'loadbalance',
  'smart',
  'relay',
  'compatible',
])
const MAX_PROTOCOL_QUICK_FILTERS = 4

const activeTag = ref<string | null>(null)
const activeRegion = ref<NodeRegionId | null>(null)
const favoritesOnly = ref(false)
const regionRowLabel = computed(() => (locale.value === 'en' ? 'Region' : '地区'))

function isUdpNode(node: NodeItem): boolean {
  return node.tags.some((tag) => tag.toUpperCase() === 'UDP')
}

function isChainedNode(node: NodeItem): boolean {
  return Boolean(node.dialer_proxy) || node.tags.some((tag) => tag === 'chained' || tag === '链式')
}

function isFilterableProxyNode(node: NodeItem): boolean {
  return (
    !groupNamesSet.value.has(node.name) &&
    !BUILTIN_POLICIES.has(node.name.toUpperCase()) &&
    !isInfoNode(node.name)
  )
}

// Shared groups often repeat the same servers. Classify each name just once
// for the protocol, region and status filters.
const distinctProxies = computed(() => {
  const nodes = new Map<string, NodeItem>()
  for (const group of modeListed.value) {
    if (autoHidden(group)) continue
    for (const node of group.nodes) {
      if (!nodes.has(node.name) && isFilterableProxyNode(node)) nodes.set(node.name, node)
    }
  }
  return nodes
})

const quickFilters = computed<QuickFilter[]>(() => {
  let udpCount = 0
  let chainedCount = 0
  const protocolCounts = new Map<string, number>()
  for (const node of distinctProxies.value.values()) {
    if (isUdpNode(node)) udpCount += 1
    if (isChainedNode(node)) chainedCount += 1
    const rawType = node.node_type.trim().toLowerCase()
    if (rawType && !NON_PROTOCOL_TYPES.has(rawType)) {
      const label = protocolLabel(node.node_type).trim()
      if (label) protocolCounts.set(label, (protocolCounts.get(label) ?? 0) + 1)
    }
  }

  const chips: QuickFilter[] = []
  if (udpCount > 0) chips.push({ id: 'tag:udp', label: 'UDP', kind: 'udp', count: udpCount })
  if (chainedCount > 0) chips.push({ id: 'tag:chained', label: tr('链式'), kind: 'chained', count: chainedCount })
  const topProtocols = [...protocolCounts.entries()]
    .sort((a, b) => b[1] - a[1] || compareText(a[0], b[0]))
    .slice(0, MAX_PROTOCOL_QUICK_FILTERS)
  for (const [label, count] of topProtocols) {
    chips.push({ id: `proto:${label}`, label, kind: 'protocol', count })
  }
  return chips
})

const regionFilters = computed<NodeRegionCount[]>(() =>
  collectNodeRegions(distinctProxies.value.keys(), { dedupe: false }),
)

const favoriteCount = computed(() => {
  const seen = new Set<string>()
  for (const group of modeListed.value) {
    if (autoHidden(group)) continue
    const favs = store.groupFavorites(group.name)
    if (favs.size === 0) continue
    for (const node of group.nodes) {
      if (favs.has(node.name)) seen.add(`${group.name}::${node.name}`)
    }
  }
  return seen.size
})

watch(quickFilters, (chips) => {
  if (activeTag.value && !chips.some((chip) => chip.id === activeTag.value)) {
    activeTag.value = null
  }
})

watch(regionFilters, (regions) => {
  if (activeRegion.value && !regions.some((region) => region.id === activeRegion.value)) {
    activeRegion.value = null
  }
})

watch(favoriteCount, (count) => {
  if (count === 0 && favoritesOnly.value) {
    favoritesOnly.value = false
  }
})

function toggleQuickTag(id: string) {
  activeTag.value = activeTag.value === id ? null : id
}

function toggleRegionFilter(id: NodeRegionId) {
  activeRegion.value = activeRegion.value === id ? null : id
}

function toggleNodeFavorite(groupName: string, nodeName: string) {
  store.toggleFavoriteNode(groupName, nodeName)
}

function matchesQuickTag(node: NodeItem): boolean {
  const selectedId = activeTag.value
  if (!selectedId) return true
  if (selectedId === 'tag:udp') return isUdpNode(node)
  if (selectedId === 'tag:chained') return isChainedNode(node)
  if (selectedId.startsWith('proto:')) {
    const target = selectedId.slice('proto:'.length)
    return protocolLabel(node.node_type).trim() === target
  }
  return true
}

const hasSearchOrTag = computed(() =>
  Boolean(needle.value || activeTag.value || activeRegion.value || (favoritesOnly.value && favoriteCount.value > 0)),
)
const hidingInsecure = computed(() => insecureMarks.value && hideInsecure.value && insecureNodeCount.value > 0)
const hasActiveFilter = computed(() =>
  Boolean(hasSearchOrTag.value || (hideFailed.value && failedNodeCount.value > 0) || hidingInsecure.value),
)
const activeQuickFilter = computed(() =>
  activeTag.value ? (quickFilters.value.find((chip) => chip.id === activeTag.value) ?? null) : null,
)
const activeRegionFilter = computed(() =>
  activeRegion.value ? (regionFilters.value.find((region) => region.id === activeRegion.value) ?? null) : null,
)
const drawerExpanded = computed(() => (props.compact ? optionsOpen.value : filtersOpen.value))
const hasHiddenSortCue = computed(() => !drawerExpanded.value && sort.value !== 'default')

function resetFilters() {
  query.value = ''
  activeTag.value = null
  activeRegion.value = null
  favoritesOnly.value = false
  hideFailed.value = false
  hideInsecure.value = false
}

type ViewGroup = NodeGroup & { info?: NodeItem[]; hiddenFailedCount?: number }

/** Info text without the provider's leading 【tag】 prefix. */
function infoText(name: string): string {
  return name.replace(/^\s*[【\[][^】\]]*[】\]]\s*/, '').trim() || name
}

const quotaCache = new Map<string, SubscriptionInfo>()
/** Subscription quota / expiry / reset parsed from a group's info nodes (R6); cached per text set. */
function quotaOf(info: readonly NodeItem[]): SubscriptionInfo {
  const texts = info.map((item) => infoText(item.name))
  const key = texts.join('\n')
  let parsed = quotaCache.get(key)
  if (!parsed) {
    parsed = parseSubscriptionInfo(texts)
    if (quotaCache.size > 64) quotaCache.clear()
    quotaCache.set(key, parsed)
  }
  return parsed
}

function quotaTagCount(info: SubscriptionInfo): number {
  return Number(Boolean(info.remaining)) + Number(Boolean(info.expire)) + Number(Boolean(info.resetDays)) + info.others.length
}

function resetText(days: number): string {
  if (days <= 0) return tr('今天重置')
  if (days === 1) return tr('明天重置')
  return tr('{0} 天后重置', { 0: days })
}

function percentText(value: number): string {
  if (value > 0 && value < 0.1) return '<0.1%'
  return `${value < 10 ? value.toFixed(1) : Math.round(value)}%`
}

function manifest(): NodeGroup[] {
  return listedGroups(store.nodeCatalog.value)
}

/** The group a first visit opens: the selected manual group, else the first manual one (R26). */
function currentManualGroup(): NodeGroup | null {
  const manual = manifest().filter(
    (group) => group.kind === 'manual' && (mode.value === 'global' || group.name !== 'GLOBAL'),
  )
  if (mode.value === 'global') {
    const globalGroup = manual.find((group) => group.name === 'GLOBAL')
    if (globalGroup) return globalGroup
  }
  return manual.find((group) => Boolean(group.now)) ?? manual[0] ?? null
}

function defaultOpen(): Set<string> {
  const group =
    currentManualGroup() ??
    modeListed.value.find((item) => !autoHidden(item)) ??
    modeListed.value[0] ??
    null
  return new Set(group ? [group.name] : [])
}

function persistOpen() {
  writePref(OPEN_KEY, [...open.value])
}

/**
 * Saved names only survive while their groups still exist. Missing or corrupt
 * storage returns null (fall back to the default expansion); a saved empty array
 * is a real "everything collapsed" state and stays empty (R26).
 */
function readOpen(): Set<string> | null {
  try {
    const raw = localStorage.getItem(`billow:${OPEN_KEY}`)
    if (raw == null) return null
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return null
    if (parsed.length === 0) return new Set()
    const names = parsed.filter((item): item is string => typeof item === 'string')
    // Non-string entries only: treat as corrupt rather than "all collapsed".
    if (names.length === 0) return null
    const known = new Set(manifest().map((group) => group.name))
    const valid = names.filter((name) => known.has(name))
    return valid.length ? new Set(valid) : null
  } catch {
    return null
  }
}

function toggle(name: string) {
  const wasOpen = open.value.has(name)
  const card = wasOpen ? document.querySelector(`[data-group-card="${CSS.escape(name)}"]`) : null
  const beforeTop = card instanceof HTMLElement ? card.getBoundingClientRect().top : null
  const barBottom = toolbarEl.value?.getBoundingClientRect().bottom ?? 0
  const next = new Set(open.value)
  if (wasOpen) next.delete(name)
  else next.add(name)
  open.value = next
  persistOpen()
  if (wasOpen && beforeTop != null && beforeTop < barBottom - 4) {
    void scrollToGroup(name, 'instant')
  }
}

/** Search matches multi-word tokens across node name, dialer-proxy, and protocol/tags ("ss" exact, 3+ chars prefix like "real" → "reality"). */
function matches(node: NodeItem): boolean {
  if (!queryTokens.value.length) return true
  const nameLower = node.name.toLowerCase()
  if (nameLower.includes(needle.value)) return true
  const dialerLower = node.dialer_proxy?.toLowerCase() ?? ''
  const labels = [...protocolSearchTerms(node.node_type), ...node.tags].map((label) => label.toLowerCase())
  return queryTokens.value.every(
    (token) =>
      nameLower.includes(token) ||
      (dialerLower.length > 0 && dialerLower.includes(token)) ||
      labels.some((label) => label === token || (token.length >= 3 && label.startsWith(token))),
  )
}

/** Full protocol and tag list for the tooltip; rows may clip the tail. */
function metaTitle(node: NodeItem): string {
  const parts = [
    protocolLabel(node.node_type),
    ...node.tags.map((tag) =>
      tag === 'chained'
        ? node.dialer_proxy
          ? tr('链式（前置：{0}）', { 0: dialerTargetLabel(node) })
          : tr('链式')
        : tag,
    ),
  ]
  if (node.dialer_proxy && !node.tags.includes('chained')) {
    parts.push(tr('链式（前置：{0}）', { 0: dialerTargetLabel(node) }))
  }
  return parts.filter(Boolean).join(' · ')
}

function dialerTargetLabel(node: NodeItem): string {
  const dp = node.dialer_proxy
  if (!dp) return ''
  const group = catalogByName.value.get(dp)
  if (group) {
    const chain = store.nodeIndex.value.resolve(dp)
    const leaf = chain[chain.length - 1]
    return leaf ? `${dp} › ${leaf}` : dp
  }
  return dp
}

/** Freeze delay sort order and hidden-failed set during an active batch latency test so cards do not jump under the pointer (R3). */
const frozenOrders = ref<Map<string, ReadonlyMap<string, number>> | null>(null)
const frozenFailedNames = ref<ReadonlySet<string> | null>(null)

function captureFrozenTestState() {
  const orderMap = new Map<string, ReadonlyMap<string, number>>()
  const failedSet = new Set<string>()
  for (const group of modeListed.value) {
    const currentOrder = sortProxyNodes(group.nodes, {
      sort: sort.value,
      favorites: store.groupFavorites(group.name),
      getDelayState: (node) => {
        const state = nodeState(node)
        return { delay_ms: state.delay, failed: state.failed }
      },
    })
    orderMap.set(group.name, buildFrozenNodeOrder(currentOrder))
    for (const node of group.nodes) {
      if (nodeState(node).failed) failedSet.add(node.name)
    }
  }
  frozenOrders.value = orderMap
  frozenFailedNames.value = failedSet
}

watch(
  () => store.testing.value,
  (isTesting) => {
    if (isTesting) {
      captureFrozenTestState()
    } else {
      frozenOrders.value = null
      frozenFailedNames.value = null
    }
  },
  { immediate: true },
)

watch(sort, (nextSort) => {
  if (store.testing.value && nextSort === 'delay') {
    captureFrozenTestState()
    return
  }
  if (frozenOrders.value) frozenOrders.value = null
})

watch(hideFailed, (next) => {
  if (!store.testing.value) return
  if (!next) {
    frozenFailedNames.value = null
    return
  }
  const failedSet = new Set<string>()
  for (const group of modeListed.value) {
    for (const node of group.nodes) {
      if (nodeState(node).failed) failedSet.add(node.name)
    }
  }
  frozenFailedNames.value = failedSet
})

function isHiddenByFailed(node: NodeItem): boolean {
  if (node.selected) return false
  if (store.testing.value && frozenFailedNames.value) {
    return frozenFailedNames.value.has(node.name)
  }
  return nodeState(node).failed
}

function sorted(groupName: string, nodes: NodeItem[]): NodeItem[] {
  const favorites = store.groupFavorites(groupName)
  if (sort.value === 'default' && !favorites.size) return nodes
  return sortProxyNodes(nodes, {
    sort: sort.value,
    favorites,
    frozenOrder: frozenOrders.value?.get(groupName) ?? null,
    getDelayState: (node) => {
      const state = nodeState(node)
      return { delay_ms: state.delay, failed: state.failed }
    },
  })
}

const filteredGroupData = computed(() => {
  const source = modeListed.value
  let hiddenFailedMatched = 0
  const mapped = source
    .filter((group) => !autoHidden(group))
    .map((group): ViewGroup => {
      let nodes = group.nodes
      if (needle.value) nodes = nodes.filter(matches)
      if (activeTag.value) nodes = nodes.filter(matchesQuickTag)
      if (activeRegion.value) nodes = nodes.filter((node) => isFilterableProxyNode(node) && matchesNodeRegion(node.name, activeRegion.value))
      if (favoritesOnly.value && favoriteCount.value > 0) {
        const favs = store.groupFavorites(group.name)
        nodes = nodes.filter((node) => favs.has(node.name))
      }
      // View-only hiding (R4, R6): the selected node always stays in view.
      // Only replace the list when something was dropped, so memoised groups keep their identity.
      if (hidingInsecure.value) {
        const kept = nodes.filter((node) => node.selected || insecureOf(node).length === 0)
        if (kept.length !== nodes.length) nodes = kept
      }
      if (!showAutoHidden.value && autoHiddenCount.value > 0) {
        const kept = nodes.filter((node) => node.selected || !node.auto_hidden)
        if (kept.length !== nodes.length) nodes = kept
      }
      const beforeHideFailed = nodes.length
      if (hideFailed.value && (failedNodeCount.value > 0 || (frozenFailedNames.value?.size ?? 0) > 0)) {
        nodes = nodes.filter((node) => !isHiddenByFailed(node))
      }
      const hiddenFailedCount = beforeHideFailed - nodes.length
      if (hiddenFailedCount > 0) hiddenFailedMatched += hiddenFailedCount
      nodes = sorted(group.name, nodes)
      // Quota/expiry pseudo-nodes leave the grid unless selected or searched for (R11).
      const info = needle.value ? [] : nodes.filter((node) => !node.selected && isInfoNode(node.name))
      if (info.length) {
        const infoNodes = new Set(info)
        nodes = nodes.filter((node) => !infoNodes.has(node))
      }
      if (nodes === group.nodes && hiddenFailedCount === 0) return group
      return {
        ...group,
        nodes,
        ...(info.length ? { info } : {}),
        ...(hiddenFailedCount > 0 ? { hiddenFailedCount } : {}),
      }
    })
  const visible = mapped.filter(
    (group) =>
      !hasSearchOrTag.value ||
      group.nodes.length > 0 ||
      (!activeTag.value && !activeRegion.value && !favoritesOnly.value && matchesTokens(group.name, queryTokens.value)),
  )
  return { visible, hiddenFailedMatched }
})

const groups = computed(() => filteredGroupData.value.visible)
const hiddenFailedByFilterCount = computed(() => filteredGroupData.value.hiddenFailedMatched)

/** Deduplicate identical subscription quota banners across groups sharing the same info pseudo-nodes (R4). */
const quotaShownGroups = computed(() => {
  const shown = new Set<string>()
  const seenKeys = new Set<string>()
  for (const group of groups.value) {
    if (!group.info?.length || !isOpen(group.name)) continue
    const key = group.info.map((item) => infoText(item.name)).join('\n')
    if (seenKeys.has(key)) continue
    seenKeys.add(key)
    shown.add(group.name)
  }
  return shown
})

const matchCount = computed(() =>
  hasSearchOrTag.value ? groups.value.reduce((total, group) => total + group.nodes.length, 0) : 0,
)

/** Groups share nodes, so the page total counts distinct names instead of row copies. */
const distinctNodeCount = computed(() => {
  const seen = new Set<string>()
  modeListed.value.forEach((group) => group.nodes.forEach((node) => seen.add(node.name)))
  return seen.size
})

const allExpanded = computed(
  () => groups.value.length > 0 && groups.value.every((group) => open.value.has(group.name)),
)

function toggleAll() {
  const next = new Set(open.value)
  if (allExpanded.value) groups.value.forEach((group) => next.delete(group.name))
  else groups.value.forEach((group) => next.add(group.name))
  open.value = next
  persistOpen()
}

/** A running test streams results before the next snapshot; afterwards rows use the snapshot (R26). */
function nodeState(node: NodeItem): { delay: number | null; failed: boolean } {
  const result = store.testResults.value[node.name]
  return result ? { delay: result.delay, failed: result.failed } : { delay: node.delay_ms, failed: node.failed }
}

function nodeDelay(node: NodeItem): string {
  const state = nodeState(node)
  return delayText(state.delay, state.failed)
}

function nodeTone(node: NodeItem): string {
  const state = nodeState(node)
  return delayTone(state.delay, state.failed)
}

function groupNowDelay(group: NodeGroup): string {
  const state = effectiveGroupDelay(group, store.nodeIndex.value, store.testResults.value)
  if (!state.target) return ''
  return delayText(state.delay, state.failed)
}

function groupNowTone(group: NodeGroup): string {
  const state = effectiveGroupDelay(group, store.nodeIndex.value, store.testResults.value)
  if (!state.target) return 'none'
  return delayTone(state.delay, state.failed)
}

function countDistinct(predicate: (node: NodeItem) => boolean): number {
  let count = 0
  for (const node of distinctProxies.value.values()) {
    if (predicate(node)) count += 1
  }
  return count
}

const failedNodeCount = computed(() => countDistinct((node) => nodeState(node).failed))
const insecureNodeCount = computed(() => (insecureMarks.value ? countDistinct((node) => insecureOf(node).length > 0) : 0))
/** Hidden by the timeout rule (R6); the backend never hides a selected node. */
const autoHiddenCount = computed(() => countDistinct((node) => Boolean(node.auto_hidden) && !node.selected))

watch(autoHiddenCount, (count) => {
  if (count === 0) showAutoHidden.value = false
})

function restoreAutoHiddenNodes() {
  const id = snap.value.active_id
  if (!id) return
  showAutoHidden.value = false
  void store.restoreAutoHidden(id)
}

/** Proxies of a group worth probing: no nested groups, built-ins or quota pseudo-nodes. */
function probeTargets(group: NodeGroup): string[] {
  return group.nodes.filter(isFilterableProxyNode).map((node) => node.name)
}

function probeNodes(nodes: string[], label: string) {
  if (!nodes.length) return
  store.openNetworkCheck('services', { nodes, label })
}

// Group headers are rendered even when their grid is folded. Keep node scans
// out of the render path (including the v-memo dependency list).
const groupStats = computed(() => {
  const results = store.testResults.value
  const times = store.testTimes.value
  const proxies = distinctProxies.value
  return new Map(groups.value.map((group) => {
    let latest = 0
    let failed = 0
    let ok = 0
    let best: { node: NodeItem; delay: number } | null = null
    for (const node of group.nodes) {
      const at = times[node.name]
      if (at && at > latest) latest = at
      if (!proxies.has(node.name)) continue
      const live = results[node.name]
      if (live ? live.failed : node.failed) {
        failed++
        continue
      }
      const delay = live ? live.delay : node.delay_ms
      if (delay == null) continue
      ok++
      if (group.kind === 'manual' && delay > 0 && (!best || delay < best.delay)) best = { node, delay }
    }
    // Retry operates on the original group even when filters hide failures.
    const original = catalogByName.value.get(group.name)
    let retry = failed
    if (original && original.nodes !== group.nodes) {
      retry = 0
      for (const node of original.nodes) {
        if (proxies.has(node.name) && (results[node.name]?.failed ?? node.failed)) retry++
      }
    }
    return [group.name, {
      latest: latest || null, retry,
      health: ok + failed > 0 ? { ok, tested: ok + failed } : null,
      best: best?.node.selected ? null : best,
    }]
  }))
})

function groupTestedAt(group: NodeGroup) {
  return groupStats.value.get(group.name)?.latest
}

function groupFailedCount(group: NodeGroup) {
  return groupStats.value.get(group.name)?.retry ?? 0
}

function groupHealthStats(group: NodeGroup) {
  return groupStats.value.get(group.name)?.health
}

function groupHealthText(group: NodeGroup): string {
  const stats = groupHealthStats(group)
  if (!stats) return ''
  return props.compact ? `${stats.ok}/${stats.tested}` : tr('可用 {0}/{1}', { 0: stats.ok, 1: stats.tested })
}

function showGroupCount(group: NodeGroup): boolean {
  const stats = groupHealthStats(group)
  if (props.compact && stats) return false
  return !stats || stats.tested < group.nodes.length
}

type NameParts = Record<'prefix' | 'head' | 'tail', HighlightPart[]>
const nameTails = new WeakMap<NodeItem[], ReturnType<typeof nodeNameTails>>()

function splitName(name: string, cut: number, search: string): NameParts {
  const { prefix, rest } = splitNodePrefix(name)
  const parts: NameParts = { prefix: prefix ? highlightTokens(prefix, search) : [], head: [], tail: [] }
  let start = prefix.length
  for (const part of highlightTokens(rest, search)) {
    const end = start + part.text.length
    // A match stays in one piece: it moves to the tail as a whole.
    const at = part.hit && end > cut ? 0 : Math.min(Math.max(cut - start, 0), part.text.length)
    if (at > 0) parts.head.push({ text: part.text.slice(0, at), hit: part.hit })
    if (at < part.text.length) parts.tail.push({ text: part.text.slice(at), hit: part.hit })
    start = end
  }
  return parts
}

/** Reuse the split/highlight work across overlapping windows for this search. */
const nameParts = computed(() => {
  const search = query.value
  const cache = new Map<string, NameParts>()
  return (group: NodeGroup, node: NodeItem) => {
    let tailOf = nameTails.get(group.nodes)
    if (!tailOf) nameTails.set(group.nodes, tailOf = nodeNameTails(group.nodes.map((item) => item.name)))
    // In the phone two-column grid the tail gets the second line, narrower beside a delay or a mark.
    const narrow = nodeDelay(node) || insecureOf(node).length || store.isFavoriteNode(group.name, node.name)
    const cut = tailOf(node.name, dense.value && !narrow ? 14 : undefined)
    const key = `${cut}:${node.name}`
    const hit = cache.get(key)
    if (hit) return hit
    const parts = splitName(node.name, cut, search)
    if (cache.size >= 512) cache.clear()
    cache.set(key, parts)
    return parts
  }
})

/** Where an auto entry leads, or why that is not known yet. */
function viaText(node: NodeItem): string {
  if (isSmartGroup(autoOf(node))) return tr('按站点选择出口')
  const via = viaOf(node)
  if (via) return `→ ${via}`
  return kernelRunning.value ? tr('→ 等待测速') : tr('→ 连接后显示')
}

/** The name is laid out in two pieces; this keeps it whole for assistive technology. */
function nodeLabel(group: NodeGroup, node: NodeItem): string {
  const auto = autoOf(node)
  return [
    isSmartGroup(group) && node.selected ? tr('最近常用') : '',
    groupStrategy(group.group_type)?.ordered ? tr('优先级 {0}', { 0: rankOf(group, node) }) : '',
    node.name,
    auto ? `${groupTypeLabel(auto)} ${viaText(node)}` : metaTitle(node),
  ].filter(Boolean).join(', ')
}

function copyNodeName(node: NodeItem) {
  void store.copyText(node.name, tr('已复制节点名称：{0}', { 0: node.name }))
}

const ctxMenu = ref<{ x: number; y: number; items: MenuItem[]; group: NodeGroup; node: NodeItem | null } | null>(null)
const shareNodeName = ref<string | null>(null)
const mobileSheetTarget = ref<{ group: NodeGroup; node: NodeItem } | null>(null)

let longPressTimer: ReturnType<typeof setTimeout> | null = null
let suppressClickTimer: ReturnType<typeof setTimeout> | null = null
let longPressStart: { x: number; y: number } | null = null
let suppressNextSelectClick = false

function clearSuppressClickTimer() {
  if (suppressClickTimer !== null) {
    clearTimeout(suppressClickTimer)
    suppressClickTimer = null
  }
}

function clearLongPress(resetSuppress = false) {
  if (longPressTimer !== null) {
    clearTimeout(longPressTimer)
    longPressTimer = null
  }
  longPressStart = null
  if (resetSuppress) {
    clearSuppressClickTimer()
    suppressNextSelectClick = false
  }
}

function openNodeDetail(node: NodeItem) {
  shareNodeName.value = node.name
}

function openMobileNodeSheet(group: NodeGroup, node: NodeItem) {
  clearLongPress()
  mobileSheetTarget.value = { group, node }
}

function onNodePointerDown(event: PointerEvent, group: NodeGroup, node: NodeItem) {
  if (!isTouchOrCompact()) return
  if (event.button !== 0 && event.pointerType !== 'touch') return
  const target = event.target as HTMLElement | null
  if (target?.closest('.delay, .node-fav, .node-more, .node-open-auto, .node-insecure')) return
  clearLongPress(true)
  longPressStart = { x: event.clientX, y: event.clientY }
  longPressTimer = setTimeout(() => {
    longPressTimer = null
    longPressStart = null
    clearSuppressClickTimer()
    openMobileNodeSheet(group, node)
    suppressNextSelectClick = true
  }, 480)
}

function onNodePointerMove(event: PointerEvent) {
  if (!longPressStart || longPressTimer === null) return
  if (Math.hypot(event.clientX - longPressStart.x, event.clientY - longPressStart.y) > 10) {
    clearLongPress()
  }
}

function onNodePointerEnd() {
  clearLongPress()
  if (suppressNextSelectClick) {
    clearSuppressClickTimer()
    suppressClickTimer = setTimeout(() => {
      suppressClickTimer = null
      suppressNextSelectClick = false
    }, 350)
  }
}

function onNodeSelectClick(group: NodeGroup, node: NodeItem) {
  if (suppressNextSelectClick) {
    clearSuppressClickTimer()
    suppressNextSelectClick = false
    return
  }
  void pick(group, node)
}

function runMobileSheetAction(action: 'pick' | 'unfix' | 'test' | 'probe' | 'bandwidth' | 'detail' | 'favorite' | 'copy' | 'open-auto') {
  const target = mobileSheetTarget.value
  mobileSheetTarget.value = null
  if (!target) return
  const { group, node } = target
  if (action === 'pick') void pick(group, node)
  else if (action === 'unfix') void store.unfixGroup(group.name)
  else if (action === 'test') void store.testNode(node.name)
  else if (action === 'probe') probeNodes([node.name], node.name)
  else if (action === 'bandwidth') store.openBandwidthTest({ node: node.name, label: node.name })
  else if (action === 'detail') openNodeDetail(node)
  else if (action === 'favorite') toggleNodeFavorite(group.name, node.name)
  else if (action === 'copy') copyNodeName(node)
  else if (action === 'open-auto') openAuto(node.name)
}

/** Said at the entry; the dialogs behind it explain it in full and lead to the setting. */
const probeOffNote = computed(() => (kernelRunning.value && !nodeProbe.value ? tr('按节点检测未开启') : undefined))

/** 检测服务可用性 (R1): needs a running kernel. */
function probeMenuItem(): MenuItem {
  return {
    id: 'probe',
    label: tr('检测服务可用性'),
    icon: 'globe',
    disabled: !kernelRunning.value,
    reason: !kernelRunning.value ? tr('未连接') : undefined,
    testId: 'probe-service',
  }
}

/** Its only entry is the check, so with per-node checks off the browser default stays. */
function openGroupContextMenu(event: MouseEvent, group: NodeGroup) {
  if (!nodeProbe.value || isTouchOrCompact() || !probeTargets(group).length) return
  event.preventDefault()
  ctxMenu.value = { x: event.clientX, y: event.clientY, items: [probeMenuItem()], group, node: null }
}

function isTouchOrCompact(): boolean {
  return (
    Boolean(props.compact) ||
    store.isAndroid.value ||
    store.isIos.value ||
    (typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true)
  )
}

function openNodeContextMenu(event: MouseEvent, group: NodeGroup, node: NodeItem) {
  event.preventDefault()
  if (isTouchOrCompact()) return
  const items: MenuItem[] = []
  if (canPickNode(group)) {
    const isAuto = group.kind === 'auto'
    const busy = Boolean(store.busy[`select:${group.name}`])
    const alreadyPicked = isAuto ? group.fixed === node.name : node.selected
    const offlineAuto = isAuto && !kernelRunning.value
    items.push({
      id: 'pick',
      label: isAuto ? tr('固定此节点') : tr('选择此节点'),
      icon: 'check',
      disabled: alreadyPicked || offlineAuto || busy,
      reason: busy
        ? tr('切换中')
        : alreadyPicked
          ? (isAuto ? tr('已固定') : tr('当前已选'))
          : offlineAuto
            ? tr('未连接')
            : undefined,
    })
    if (isAuto && group.fixed === node.name) {
      items.push({
        id: 'unfix',
        label: tr('取消固定'),
        icon: 'x',
        disabled: offlineAuto || busy,
        reason: offlineAuto ? tr('未连接') : undefined,
      })
    }
  }
  const testBusy = store.testing.value || store.pendingTests.value.has(node.name)
  items.push({
    id: 'test',
    label: tr('测试延迟'),
    icon: 'zap',
    disabled: !canTest.value || testBusy,
    reason: !canTest.value ? tr('未连接') : testBusy ? tr('测速中') : undefined,
  })
  const favorited = store.isFavoriteNode(group.name, node.name)
  items.push({
    id: 'favorite',
    label: favorited ? tr('取消收藏') : tr('收藏节点'),
    icon: 'sparkles',
  })
  items.push({
    id: 'copy',
    label: tr('复制节点名称'),
    icon: 'copy',
  })
  const nestedAuto = autoOf(node)
  if (nestedAuto && !nestedAuto.hidden) {
    items.push({
      id: 'open-auto',
      label: tr('查看组策略与成员'),
      icon: 'chevron-right',
    })
  }
  if (isFilterableProxyNode(node)) {
    items.push({
      id: 'detail',
      label: tr('查看详情与分享'),
      icon: 'info',
      divider: true,
      testId: 'node-detail-share',
    })
    items.push({
      id: 'bandwidth',
      label: tr('带宽测速'),
      icon: 'url-test',
      disabled: !kernelRunning.value,
      reason: !kernelRunning.value ? tr('未连接') : undefined,
      // Heads this entry and the check below it.
      groupLabel: probeOffNote.value,
      testId: 'node-bandwidth-test',
    })
  }
  if (isFilterableProxyNode(node)) items.push(probeMenuItem())
  ctxMenu.value = { x: event.clientX, y: event.clientY, items, group, node }
}

function onNodeContextSelect(item: MenuItem) {
  const target = ctxMenu.value
  ctxMenu.value = null
  if (!target) return
  if (item.id === 'probe') {
    if (target.node) probeNodes([target.node.name], target.node.name)
    else probeNodes(probeTargets(target.group), target.group.name)
    return
  }
  const node = target.node
  if (!node) return
  if (item.id === 'pick') pick(target.group, node)
  else if (item.id === 'unfix') void store.unfixGroup(target.group.name)
  else if (item.id === 'test') void store.testNode(node.name)
  else if (item.id === 'favorite') toggleNodeFavorite(target.group.name, node.name)
  else if (item.id === 'copy') copyNodeName(node)
  else if (item.id === 'open-auto') openAuto(node.name)
  else if (item.id === 'detail') openNodeDetail(node)
  else if (item.id === 'bandwidth') store.openBandwidthTest({ node: node.name, label: node.name })
}

const pendingSelectByGroup = ref<Record<string, string>>({})

function isGroupSwitching(groupName: string): boolean {
  return Boolean(pendingSelectByGroup.value[groupName] || store.busy[`select:${groupName}`])
}

function isNodeSwitching(groupName: string, nodeName: string): boolean {
  return pendingSelectByGroup.value[groupName] === nodeName
}

async function pick(group: NodeGroup, node: NodeItem) {
  if (!canPickNode(group)) return
  if (isGroupSwitching(group.name)) return
  // An auto group's current node can still be picked to fix it there (R28).
  if (node.selected && (group.kind === 'manual' || group.fixed === node.name)) return
  pendingSelectByGroup.value = { ...pendingSelectByGroup.value, [group.name]: node.name }
  try {
    await store.selectNode(group.name, node.name)
  } finally {
    if (pendingSelectByGroup.value[group.name] === node.name) {
      const next = { ...pendingSelectByGroup.value }
      delete next[group.name]
      pendingSelectByGroup.value = next
    }
  }
}

/** Lowest-latency tested proxy in a manual group, hidden if it is already selected. */
function fastestCandidate(group: NodeGroup) {
  return kernelRunning.value ? groupStats.value.get(group.name)?.best : null
}

async function pickFastest(group: NodeGroup) {
  const best = fastestCandidate(group)
  if (!best) return
  const res = await store.selectNode(group.name, best.node.name)
  if (res) {
    store.toast(tr('已切至最快节点：{0} ({1})', { 0: best.node.name, 1: delayText(best.delay, false) }), 'success')
  }
}

const testAllProgressPct = computed<number | null>(() => {
  if ((!store.busy.testAll && !store.busy.testFailed) || store.testProgress.value.total <= 0) return null
  return Math.min(100, Math.round((store.testProgress.value.tested / store.testProgress.value.total) * 100))
})

function groupTestProgressPct(name: string): number | null {
  if (store.activeTest.value?.group !== name || store.testProgress.value.total <= 0) return null
  return Math.min(100, Math.round((store.testProgress.value.tested / store.testProgress.value.total) * 100))
}

function nodeTitle(group: NodeGroup): string | undefined {
  if (group.kind === 'manual') return undefined
  if (group.pinnable) return kernelRunning.value ? tr('点选后固定使用该节点，可随时恢复自动') : tr('内核没有运行，连接后才能固定节点')
  return tr('{0} 组由内核自动择优，不可手动切换', { 0: groupTypeLabel(group) })
}

function isOpen(name: string) {
  return hasSearchOrTag.value || open.value.has(name)
}

/** Gap between the sticky toolbar and a located group header. */
const TOOLBAR_GAP = 12

/**
 * Landing on the page jumps straight to the group before the first paint; a long
 * smooth scroll through every card above it reads as lag, especially on phones.
 * Smooth scrolling is kept for moves within an already visible list.
 */
async function scrollToGroup(name: string | null, behavior: ScrollBehavior = 'instant') {
  if (!name) return
  await nextTick()
  const el = document.querySelector(`[data-group-card="${CSS.escape(name)}"]`)
  if (!(el instanceof HTMLElement)) return
  // The toolbar is sticky and wraps to two rows on phones, so the located card
  // needs a scroll margin equal to its measured height plus a gap (R26).
  const toolbarHeight = toolbarEl.value?.getBoundingClientRect().height ?? 0
  el.style.scrollMarginTop = `${Math.ceil(toolbarHeight) + TOOLBAR_GAP}px`
  el.scrollIntoView?.({ block: 'start', behavior })
  const pill = document.querySelector(`[data-testid="jump-group-${CSS.escape(name)}"]`)
  if (pill instanceof HTMLElement) {
    pill.scrollIntoView?.({ inline: 'nearest', block: 'nearest', behavior })
  }
}

/** The located ring is a short cue, not a lasting state: it fades and the request is cleared. */
const LOCATE_CUE_MS = 1600
let locateTimer: ReturnType<typeof setTimeout> | null = null
const locatedNodeKey = ref<string | null>(null)
let locateNodeTimer: ReturnType<typeof setTimeout> | null = null

function scheduleLocateClear(name: string) {
  if (locateTimer) clearTimeout(locateTimer)
  locateTimer = setTimeout(() => {
    locateTimer = null
    if (store.focusGroup.value === name) store.focusGroup.value = null
  }, LOCATE_CUE_MS)
}

const canLocateActive = computed(() => {
  if (mode.value === 'global') {
    const globalGroup = catalog.value.find((item) => item.name === 'GLOBAL')
    if (globalGroup?.now) return true
  }
  const preferred = currentManualGroup() ?? modeListed.value.find((item) => !autoHidden(item) && Boolean(item.now))
  return Boolean(preferred?.now)
})

async function locateActiveNode() {
  const preferred =
    mode.value === 'global'
      ? (catalog.value.find((item) => item.name === 'GLOBAL' && item.now) ??
        currentManualGroup() ??
        modeListed.value.find((item) => !autoHidden(item) && Boolean(item.now)))
      : (currentManualGroup() ?? modeListed.value.find((item) => !autoHidden(item) && Boolean(item.now)))
  if (!preferred || !preferred.now) return
  revealAuto(preferred)
  if (query.value) query.value = ''
  if (activeTag.value) activeTag.value = null
  if (activeRegion.value) activeRegion.value = null
  if (favoritesOnly.value) favoritesOnly.value = false
  if (!open.value.has(preferred.name)) {
    open.value = new Set([...open.value, preferred.name])
    persistOpen()
  }
  await nextTick()
  await grids.get(preferred.name)?.reveal(preferred.now)
  const groupCard = document.querySelector(`[data-group-card="${CSS.escape(preferred.name)}"]`)
  const nodeEl = groupCard?.querySelector(`[data-node="${CSS.escape(preferred.now)}"]`)
  const target = nodeEl instanceof HTMLElement ? nodeEl : groupCard instanceof HTMLElement ? groupCard : null
  if (target) {
    const barH = toolbarEl.value?.getBoundingClientRect().height ?? 0
    target.style.scrollMarginTop = `${Math.ceil(barH) + TOOLBAR_GAP + 52}px`
    target.scrollIntoView?.({ block: 'center', behavior: 'smooth' })
  }
  locatedNodeKey.value = `${preferred.name}::${preferred.now}`
  if (locateNodeTimer) clearTimeout(locateNodeTimer)
  locateNodeTimer = setTimeout(() => {
    locateNodeTimer = null
    locatedNodeKey.value = null
  }, LOCATE_CUE_MS)
}

/** Home deep links win: open the group, drop a filter that hides it, then scroll to it (R26). */
async function locate(name: string | null, behavior: ScrollBehavior = 'instant') {
  if (!name) return
  const group = manifest().find((item) => item.name === name)
  if (!group) return
  revealAuto(group)
  // A search or quick tag could hide the group or its nodes; the deep link wins.
  if (query.value) query.value = ''
  if (activeTag.value) activeTag.value = null
  if (activeRegion.value) activeRegion.value = null
  if (favoritesOnly.value) favoritesOnly.value = false
  if (!open.value.has(name)) {
    open.value = new Set([...open.value, name])
    persistOpen()
  }
  await scrollToGroup(name, behavior)
  scheduleLocateClear(name)
}

/**
 * Tapping the quick-jump pill bar opens and scrolls directly to that group while
 * keeping any active search/region/protocol/favorite filter intact (R4).
 * On phones, it focuses cleanly on that single group (unless "展开全部" is active).
 */
async function jumpToGroup(name: string) {
  const group = manifest().find((item) => item.name === name)
  if (!group) return
  revealAuto(group)
  if (props.compact && !allExpanded.value) {
    open.value = new Set([name])
    persistOpen()
  } else if (!open.value.has(name)) {
    open.value = new Set([...open.value, name])
    persistOpen()
  }
  await scrollToGroup(name, 'smooth')
  scheduleLocateClear(name)
}

onMounted(() => {
  void (async () => {
    const target = store.focusGroup.value
    if (target) {
      await locate(target)
      if (
        typeof window !== 'undefined' &&
        window.matchMedia?.('(pointer: coarse)').matches !== true &&
        document.activeElement === document.body
      ) {
        const groupBtn = document.querySelector<HTMLElement>(
          `[data-group-card="${CSS.escape(target)}"] [data-testid^="group-toggle-"]`,
        )
        const returnBtn = document.querySelector<HTMLElement>('[data-testid="connection-return"]')
        ;(groupBtn ?? returnBtn)?.focus({ preventScroll: true })
      }
      return
    }
    if (mode.value === 'global' && modeListed.value.some((group) => group.name === 'GLOBAL') && !open.value.has('GLOBAL')) {
      open.value = new Set([...open.value, 'GLOBAL'])
      persistOpen()
    }
    // Only a first visit scrolls to the default group; a saved state stays where the user left it.
    // When that group already leads the list, scrolling would only hide the page head and its
    // 全部测速 action, so the page stays at the top.
    const fallback = currentManualGroup()?.name ?? null
    if (!storedOpen && fallback && groups.value[0]?.name !== fallback) await scrollToGroup(fallback)
  })()
})

watch(() => store.focusGroup.value, (name) => void locate(name, 'smooth'))

watch(
  modeListed,
  (list, prev) => {
    if (list.length > 0 && (!prev || prev.length === 0) && !storedOpen && open.value.size === 0) {
      const seeded = defaultOpen()
      if (seeded.size > 0) {
        open.value = seeded
        persistOpen()
      }
    }
  },
)

watch(
  [mode, () => modeListed.value.some((group) => group.name === 'GLOBAL')],
  ([nextMode, hasGlobal], [prevMode]) => {
    if (nextMode === 'global' && hasGlobal && prevMode !== 'global' && !open.value.has('GLOBAL')) {
      open.value = new Set([...open.value, 'GLOBAL'])
      persistOpen()
    }
  },
)

function measureToolbar() {
  toolbarHeight.value = Math.ceil(toolbarEl.value?.getBoundingClientRect().height ?? 0)
}

watch(toolbarEl, (element, previous) => {
  if (previous) toolbarObserver?.unobserve(previous)
  if (!element) {
    toolbarHeight.value = 0
    return
  }
  if (typeof ResizeObserver !== 'undefined') {
    toolbarObserver ??= new ResizeObserver(measureToolbar)
    toolbarObserver.observe(element)
  }
  measureToolbar()
})

onBeforeUnmount(() => {
  clearLongPress(true)
  toolbarObserver?.disconnect()
  toolbarObserver = null
  if (locateTimer) clearTimeout(locateTimer)
  locateTimer = null
  if (locateNodeTimer) clearTimeout(locateNodeTimer)
  locateNodeTimer = null
  // Leaving early must not keep the request alive for the next visit.
  if (store.focusGroup.value) store.focusGroup.value = null
})

const moreMenuOpen = ref(false)
const proxiesMoreItems = computed<MenuItem[]>(() => {
  const items: MenuItem[] = []
  if (canTest.value && failedNodeCount.value > 0) {
    items.push({
      id: 'retest-failed',
      label: tr('重测超时'),
      icon: 'refresh',
      badge: failedNodeCount.value,
      warn: true,
      disabled: store.testing.value,
      testId: 'retest-failed',
    })
  }
  // Phones have no right-click menus, so the group check sits here (R1).
  const probeGroup = props.compact ? currentManualGroup() : null
  if (probeGroup && probeTargets(probeGroup).length) {
    items.push({
      ...probeMenuItem(),
      groupLabel: probeOffNote.value,
      label: tr('检测「{0}」服务可用性', { 0: probeGroup.name }),
    })
  }
  if (showSmartHistory.value) {
    items.push({
      id: 'clear-smart-history',
      label: store.busy['flush:smart'] ? tr('清除中…') : tr('清除本配置 Smart 历史'),
      icon: 'trash',
      disabled: Boolean(store.busy['flush:smart']),
      testId: 'clear-smart-history',
    })
  }
  if (listed.value.length > 0) {
    const hasActions = items.length > 0
    if (!props.compact) {
      items.push(
        {
          id: 'view-card',
          label: tr('{0}视图', { 0: tr('卡片') }),
          icon: 'grid',
          checked: desktopView.value === 'card',
          divider: hasActions,
          testId: 'node-view-card',
        },
        {
          id: 'view-list',
          label: tr('{0}视图', { 0: tr('列表') }),
          icon: 'list',
          checked: desktopView.value === 'list',
          testId: 'node-view-list',
        },
      )
    } else {
      items.push({
        id: 'toggle-dense',
        label: tr('双列视图'),
        icon: 'grid',
        checked: dense.value,
        divider: hasActions,
        testId: 'toggle-dense',
      })
    }
    if (hasAutoGroups.value) {
      items.push({
        id: 'toggle-auto-groups',
        label: tr('显示自动策略组'),
        icon: 'cpu',
        badge: totalAutoGroupCount.value,
        checked: showAutoGroups.value,
        divider: true,
        testId: 'menu-toggle-auto-groups',
      })
    }
    items.push({
      id: 'toggle-all',
      label: allExpanded.value ? tr('收起全部') : tr('展开全部'),
      icon: allExpanded.value ? 'collapse-all' : 'expand-all',
      divider: !hasAutoGroups.value,
      testId: 'toggle-all',
    })
  }
  return items
})

function onProxiesMoreSelect(item: MenuItem) {
  moreMenuOpen.value = false
  if (item.id === 'probe') {
    const group = currentManualGroup()
    if (group) probeNodes(probeTargets(group), group.name)
  } else if (item.id === 'retest-failed') void store.retestFailedNodes()
  else if (item.id === 'clear-smart-history') void store.clearSmartHistory()
  else if (item.id === 'view-card') view.value = 'card'
  else if (item.id === 'view-list') view.value = 'list'
  else if (item.id === 'toggle-dense') view.value = dense.value ? 'card' : 'dense'
  else if (item.id === 'toggle-auto-groups') showAutoGroups.value = !showAutoGroups.value
  else if (item.id === 'toggle-all') toggleAll()
}

const groupPillsEl = ref<HTMLElement | null>(null)
/** The horizontal chip row (group jump bar, tag or region filters) being mouse-dragged. */
const draggingRow = ref<HTMLElement | null>(null)
let pillsDragCleanup: (() => void) | null = null
let clickSuppressCleanup: (() => void) | null = null

function stopPillsDrag() {
  pillsDragCleanup?.()
  pillsDragCleanup = null
  draggingRow.value = null
}

/** Swallows the click the browser fires right after a drag ends on a chip. */
function suppressClickAfterDrag(row: HTMLElement) {
  clickSuppressCleanup?.()
  const onClick = (event: MouseEvent) => {
    if (!(event.target instanceof Node) || !row.contains(event.target)) return
    event.preventDefault()
    event.stopPropagation()
    clickSuppressCleanup?.()
  }
  const timer = setTimeout(() => clickSuppressCleanup?.(), 0)
  window.addEventListener('click', onClick, true)
  clickSuppressCleanup = () => {
    clearTimeout(timer)
    window.removeEventListener('click', onClick, true)
    clickSuppressCleanup = null
  }
}

/** Left-button drag scrolls any overflowing horizontal chip row. */
function onPillsMouseDown(event: MouseEvent) {
  if (event.button !== 0) return
  const el = event.currentTarget as HTMLElement | null
  if (!el || el.scrollWidth <= el.clientWidth) return
  stopPillsDrag()
  const startX = event.clientX
  const startScrollLeft = el.scrollLeft
  let moved = false

  const onMove = (moveEvent: MouseEvent) => {
    const dx = moveEvent.clientX - startX
    if (!moved && Math.abs(dx) >= 4) {
      moved = true
      draggingRow.value = el
    }
    if (moved) {
      el.scrollLeft = startScrollLeft - dx
      moveEvent.preventDefault()
      updateScrollFade(el)
    }
  }

  const onUp = () => {
    stopPillsDrag()
    if (moved) suppressClickAfterDrag(el)
  }

  window.addEventListener('mousemove', onMove)
  window.addEventListener('mouseup', onUp, { once: true })
  pillsDragCleanup = () => {
    window.removeEventListener('mousemove', onMove)
    window.removeEventListener('mouseup', onUp)
  }
}

function onHorizontalWheel(event: WheelEvent) {
  const el = event.currentTarget as HTMLElement | null
  if (!el || el.scrollWidth <= el.clientWidth) return
  if (Math.abs(event.deltaY) > Math.abs(event.deltaX) && event.deltaY !== 0) {
    el.scrollLeft += event.deltaY
    event.preventDefault()
    updateScrollFade(el)
  }
}

function updateScrollFade(el: HTMLElement | null) {
  if (!el) return
  const overflow = el.scrollWidth - el.clientWidth > 2
  if (!overflow) {
    el.dataset.fade = 'none'
    return
  }
  const atStart = el.scrollLeft <= 2
  const atEnd = el.scrollLeft + el.clientWidth >= el.scrollWidth - 2
  if (atStart && atEnd) el.dataset.fade = 'none'
  else if (atStart) el.dataset.fade = 'right'
  else if (atEnd) el.dataset.fade = 'left'
  else el.dataset.fade = 'both'
}

function onHorizontalScroll(event: Event) {
  updateScrollFade(event.currentTarget as HTMLElement | null)
}

const quickFiltersEl = ref<HTMLElement | null>(null)
const regionFiltersEl = ref<HTMLElement | null>(null)

function refreshAllFades() {
  updateScrollFade(groupPillsEl.value)
  updateScrollFade(quickFiltersEl.value)
  updateScrollFade(regionFiltersEl.value)
}

watch(
  [groupPillsEl, quickFiltersEl, regionFiltersEl, () => groups.value.length, () => quickFilters.value.length, () => regionFilters.value.length],
  () => {
    void nextTick(refreshAllFades)
  },
  { flush: 'post' },
)

function onPillsWheel(event: WheelEvent) {
  const el = groupPillsEl.value
  if (!el || el.scrollWidth <= el.clientWidth) return
  if (Math.abs(event.deltaY) > Math.abs(event.deltaX) && event.deltaY !== 0) {
    el.scrollLeft += event.deltaY
    event.preventDefault()
    updateScrollFade(el)
  }
}

onBeforeUnmount(() => {
  stopPillsDrag()
  clickSuppressCleanup?.()
})
</script>

<template>
  <div class="page proxies" :style="{ '--toolbar-h': `${toolbarHeight}px` }">
    <header class="page-head">
      <div>
        <h1>{{ tr('代理') }}</h1>
        <p class="muted small" :title="hiddenAutoCount ? tr('另有 {0} 个自动组由内核择优，未单独列出', { 0: hiddenAutoCount }) : undefined">
          <template v-if="modeListed.length">{{ modeListed.length - hiddenAutoCount }} {{ tr('个代理组 ·') }} {{ distinctNodeCount }} {{ tr('个节点') }}</template>
          <template v-else-if="allGroupsHidden">{{ tr('配置中的代理组均已隐藏') }}</template>
          <template v-else>{{ snap.nodes_notice ? tr(snap.nodes_notice) : tr('没有代理组') }}</template>
        </p>
      </div>
      <div class="head-actions">
        <Segmented
          v-if="(snap.active_id || snap.custom_profile_active) && !compact"
          :model-value="snap.mode"
          :options="MODES"
          size="sm"
          :label="tr('出站模式')"
          :disabled="store.busy.mode"
          @update:model-value="store.setMode"
        />
        <span
          v-if="store.testing.value && store.testProgress.value.total > 0"
          class="test-progress small mono"
          data-testid="test-progress"
          aria-live="polite"
        >{{ tr('已测') }} {{ store.testProgress.value.tested }}/{{ store.testProgress.value.total }}</span>
        <span
          v-if="!kernelRunning && offlineProbe && snap.node_catalog.length"
          id="proxy-test-hint"
          class="test-hint sr-only"
          data-testid="test-hint"
        > {{ tr('未连接时测速会临时启动探测内核，完成后自动停止，不会建立连接。') }} </span>
        <button
          v-if="store.testing.value"
          type="button"
          class="btn ghost sm"
          :title="tr('取消当前测速')"
          data-testid="cancel-node-test"
          @click="store.cancelNodeTest()"
        >
          <Icon name="x" :size="14" />
          {{ compact ? tr('取消') : tr('取消测速') }}
        </button>
        <!-- Without groups there is nothing to test; the empty state below owns the next step.
             Disconnected, the connect bar's 「立即连接」 is the only primary action. -->
        <button
          v-else-if="canTest && snap.node_catalog.length"
          type="button"
          class="btn sm"
          :class="kernelRunning ? 'primary' : 'ghost'"
          :aria-describedby="!kernelRunning && offlineProbe ? 'proxy-test-hint' : undefined"
          :title="tr('测试全部节点延迟')"
          data-testid="test-all"
          @click="store.testAll()"
        >
          <Icon name="zap" :size="15" />
          {{ compact ? tr('测速') : tr('全部测速') }}
        </button>
        <div
          v-if="proxiesMoreItems.length > 0"
          class="menu-anchor"
          @keydown.esc.stop.prevent="moreMenuOpen = false"
        >
          <button
            type="button"
            class="icon-btn sm menu-trigger"
            :title="tr('更多操作')"
            :aria-label="tr('更多操作')"
            aria-haspopup="menu"
            :aria-expanded="moreMenuOpen"
            data-testid="proxies-more-trigger"
            @click="moreMenuOpen = !moreMenuOpen"
          >
            <Icon name="more" :size="15" />
            <span
              v-if="kernelRunning && failedNodeCount > 0"
              class="menu-trigger-badge warn mono"
              data-testid="proxies-more-failed-badge"
              aria-hidden="true"
            >{{ failedNodeCount }}</span>
          </button>
          <Menu
            :open="moreMenuOpen"
            :items="proxiesMoreItems"
            :label="tr('更多操作')"
            @select="onProxiesMoreSelect"
            @close="moreMenuOpen = false"
          />
        </div>
      </div>
    </header>

    <div
      v-if="compact && (snap.active_id || snap.custom_profile_active) && snap.node_catalog.length"
      class="proxies-mobile-mode"
      data-testid="proxies-mobile-mode"
    >
      <Segmented
        :model-value="snap.mode"
        :options="MODES"
        size="sm"
        :label="tr('出站模式')"
        :disabled="store.busy.mode"
        @update:model-value="store.setMode"
      />
    </div>

    <div
      v-if="!kernelRunning && snap.node_catalog.length"
      class="proxies-connect-bar"
      data-testid="proxies-connect-bar"
    >
      <span class="proxies-connect-text small">
        {{ !kernelRunning && !offlineProbe ? tr('当前未连接，连接后即可测速与实时生效') : tr('当前未连接，测速可用；连接后切换与固定节点才会实时生效') }}
      </span>
      <button
        type="button"
        class="btn primary sm"
        :disabled="store.connecting.value"
        data-testid="proxies-connect"
        @click="store.connect()"
      >
        <span v-if="store.connecting.value" class="spinner xs" />
        <Icon v-else name="power" :size="14" />
        {{ store.connecting.value ? tr('连接中') : tr('立即连接') }}
      </button>
    </div>

    <div
      v-if="snap.mode === 'direct' && snap.node_catalog.length"
      class="proxies-connect-bar direct-bar"
      data-testid="proxies-direct-bar"
    >
      <span class="proxies-connect-text small">
        <Icon name="zap" :size="15" /> {{ tr('当前为直连模式，选择的代理节点不会生效') }} </span>
      <button
        type="button"
        class="btn ghost sm"
        :disabled="Boolean(store.busy.mode)"
        data-testid="proxies-switch-rule"
        @click="store.setMode('rule')"
      > {{ tr('切回规则模式') }} </button>
    </div>

    <div v-if="listed.length" ref="toolbarEl" class="toolbar proxies-toolbar" data-testid="proxy-toolbar">
      <div class="search grow">
        <Icon name="search" :size="15" />
        <input v-model="query" type="search" :placeholder="tr('搜索节点或协议')" data-testid="node-search" data-page-search />
        <span
          v-if="!compact && hasSearchOrTag && matchCount > 0"
          class="toolbar-count search-match-count small mono"
          data-testid="match-count"
          aria-live="polite"
        >{{ tr('匹配') }} {{ matchCount }} {{ tr('个节点') }}</span>
        <kbd v-if="!compact && !query" class="search-kbd" aria-hidden="true">/</kbd>
        <button v-if="query" type="button" class="icon-btn sm" :aria-label="tr('清空搜索')" data-testid="clear-search" @click="query = ''">
          <Icon name="x" :size="14" />
        </button>
      </div>
      <button
        v-if="!drawerExpanded && activeQuickFilter"
        type="button"
        class="chip-btn active proxy-active-filter-pill"
        :aria-label="tr('清除筛选：{0}', { 0: activeQuickFilter.label })"
        :title="tr('点击清除筛选')"
        data-testid="active-quick-filter-pill"
        @click="activeTag = null"
      >
        <span>{{ activeQuickFilter.label }}</span>
        <span class="proxy-quick-count">{{ activeQuickFilter.count }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        v-if="!drawerExpanded && activeRegionFilter"
        type="button"
        class="chip-btn active proxy-active-filter-pill"
        :aria-label="tr('清除筛选：{0}', { 0: nodeRegionLabel(activeRegionFilter.id) })"
        :title="tr('点击清除筛选')"
        data-testid="active-region-filter-pill"
        @click="activeRegion = null"
      >
        <span class="region-flag" aria-hidden="true">{{ activeRegionFilter.flag }}</span>
        <span>{{ nodeRegionLabel(activeRegionFilter.id) }}</span>
        <span class="proxy-quick-count">{{ activeRegionFilter.count }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        v-if="!drawerExpanded && favoritesOnly && favoriteCount > 0"
        type="button"
        class="chip-btn active proxy-active-filter-pill"
        :aria-label="tr('清除筛选：{0}', { 0: tr('仅看收藏') })"
        :title="tr('点击清除筛选')"
        data-testid="active-favorites-filter-pill"
        @click="favoritesOnly = false"
      >
        <span>{{ tr('仅看收藏') }}</span>
        <span class="proxy-quick-count">{{ favoriteCount }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        v-if="!drawerExpanded && hideFailed && failedNodeCount > 0"
        type="button"
        class="chip-btn active proxy-active-filter-pill"
        :aria-label="tr('显示超时节点')"
        :title="tr('显示超时节点')"
        data-testid="active-hide-failed-pill"
        @click="hideFailed = false"
      >
        <span>{{ tr('隐藏超时') }}</span>
        <span class="proxy-quick-count">{{ failedNodeCount }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        v-if="!drawerExpanded && hidingInsecure"
        type="button"
        class="chip-btn active proxy-active-filter-pill"
        :aria-label="tr('显示不安全节点')"
        :title="tr('显示不安全节点')"
        data-testid="active-hide-insecure-pill"
        @click="hideInsecure = false"
      >
        <span>{{ tr('隐藏不安全节点') }}</span>
        <span class="proxy-quick-count">{{ insecureNodeCount }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        v-if="!drawerExpanded && showAutoGroups && hasAutoGroups"
        type="button"
        class="chip-btn active proxy-active-filter-pill"
        :aria-label="tr('显示自动策略组')"
        :title="tr('点击清除筛选')"
        data-testid="active-show-auto-groups-pill"
        @click="showAutoGroups = false"
      >
        <span>{{ tr('显示自动策略组') }}</span>
        <span class="proxy-quick-count">{{ totalAutoGroupCount }}</span>
        <Icon name="x" :size="12" />
      </button>
      <button
        v-if="!drawerExpanded && autoHiddenCount > 0"
        type="button"
        class="chip-btn proxy-active-filter-pill"
        :class="{ active: !showAutoHidden }"
        :title="tr('连续测速超时的节点已从视图隐藏，可在筛选中查看或恢复')"
        data-testid="active-auto-hidden-pill"
        @click="compact ? (optionsOpen = true) : (filtersOpen = true)"
      >
        <span>{{ tr('已自动隐藏 {0} 个', { 0: autoHiddenCount }) }}</span>
      </button>
      <button
        v-if="compact"
        type="button"
        class="icon-btn options-btn menu-trigger"
        :class="{ active: optionsOpen }"
        :aria-expanded="optionsOpen"
        aria-controls="proxy-filter-drawer"
        :aria-label="tr('筛选')"
        :title="tr('筛选')"
        data-testid="toggle-options"
        @click="optionsOpen = !optionsOpen"
      >
        <Icon name="sliders" />
        <span v-if="hasHiddenSortCue" class="menu-trigger-dot accent" aria-hidden="true" />
      </button>
      <button
        v-else
        type="button"
        class="btn ghost sm tool-btn filter-drawer-toggle menu-trigger"
        :class="{ active: filtersOpen }"
        :aria-expanded="filtersOpen"
        :aria-pressed="filtersOpen"
        aria-controls="proxy-filter-drawer"
        :aria-label="filtersOpen ? tr('收起筛选') : tr('筛选')"
        :title="filtersOpen ? tr('收起筛选') : tr('筛选')"
        data-testid="toggle-proxy-filters"
        @click="filtersOpen = !filtersOpen"
      >
        <Icon name="filter" :size="14" />
        <span class="filter-toggle-label">{{ tr('筛选') }}</span>
        <span v-if="hasHiddenSortCue" class="menu-trigger-dot accent" aria-hidden="true" />
      </button>
      <button
        type="button"
        :class="compact ? 'icon-btn options-btn locate-btn' : 'btn ghost sm tool-btn icon-only locate-btn'"
        :disabled="!canLocateActive"
        :aria-label="tr('定位当前选中节点')"
        :title="canLocateActive ? tr('定位当前选中节点') : tr('当前没有已选中的节点')"
        data-testid="locate-active-node"
        @click="locateActiveNode"
      >
        <Icon name="locate" :size="15" />
      </button>
      <span v-if="compact && hasSearchOrTag && matchCount > 0" class="toolbar-count small" data-testid="match-count" aria-live="polite"> {{ tr('匹配') }} {{ matchCount }} {{ tr('个节点') }} </span>

      <!--
        Phones show the options in the shared Modal bottom sheet (drag handle, swipe-down,
        focus trap, Escape and system back); desktop keeps the same content inline.
      -->
      <component
        :is="compact ? Modal : InlineFrame"
        v-if="drawerExpanded"
        :title="tr('筛选')"
        :detent="compact ? 'medium' : undefined"
        @close="optionsOpen = false"
      >
      <div
        id="proxy-filter-drawer"
        class="proxy-filter-drawer"
        :class="{ sheet: compact }"
        data-testid="proxy-filter-drawer"
        @keydown.esc="onDrawerEscape"
      >
        <div v-if="compact" class="proxy-sheet-label">{{ tr('排序') }}</div>
        <div class="proxy-quick-row proxy-sort-row">
          <span v-if="!compact" class="drawer-row-label">{{ tr('排序') }}</span>
          <Segmented v-model="sort" :options="SORTS" size="sm" :label="tr('排序')" data-testid="proxy-sort" />
          <button
            v-if="!compact"
            type="button"
            class="icon-btn sm drawer-close-btn"
            :aria-label="tr('收起筛选')"
            :title="tr('收起筛选')"
            data-testid="close-proxy-filters"
            @click="filtersOpen = false"
          >
            <Icon name="x" :size="14" />
          </button>
        </div>

        <div
          v-if="quickFilters.length || favoriteCount > 0 || failedNodeCount > 0 || insecureNodeCount > 0 || autoHiddenCount > 0 || hasAutoGroups"
          class="proxy-quick-row"
        >
          <span class="drawer-row-label">{{ tr('标签') }}</span>
          <div
            ref="quickFiltersEl"
            class="proxy-quick-filters"
            :class="{ dragging: draggingRow !== null && draggingRow === quickFiltersEl }"
            role="group"
            :aria-label="tr('筛选')"
            data-testid="proxy-quick-filters"
            @mousedown="onPillsMouseDown"
            @wheel="onHorizontalWheel"
            @scroll.passive="onHorizontalScroll"
          >
            <button
              v-if="hasAutoGroups"
              type="button"
              class="chip-btn proxy-quick-chip show-auto-groups-chip"
              :class="{ active: showAutoGroups }"
              :aria-pressed="showAutoGroups"
              data-testid="toggle-show-auto-groups"
              @click="showAutoGroups = !showAutoGroups"
            >
              <span>{{ tr('显示自动策略组') }}</span>
              <span class="proxy-quick-count">{{ totalAutoGroupCount }}</span>
            </button>
            <button
              v-if="failedNodeCount > 0"
              type="button"
              class="chip-btn proxy-quick-chip hide-failed-chip"
              :class="{ active: hideFailed }"
              :aria-pressed="hideFailed"
              data-testid="hide-failed-nodes"
              @click="hideFailed = !hideFailed"
            >
              <span>{{ tr('隐藏超时') }}</span>
              <span class="proxy-quick-count">{{ failedNodeCount }}</span>
            </button>
            <button
              v-if="insecureNodeCount > 0"
              type="button"
              class="chip-btn proxy-quick-chip hide-insecure-chip"
              :class="{ active: hideInsecure }"
              :aria-pressed="hideInsecure"
              data-testid="hide-insecure-nodes"
              @click="hideInsecure = !hideInsecure"
            >
              <span>{{ tr('隐藏不安全节点') }}</span>
              <span class="proxy-quick-count">{{ insecureNodeCount }}</span>
            </button>
            <template v-if="autoHiddenCount > 0">
              <button
                type="button"
                class="chip-btn proxy-quick-chip auto-hidden-chip"
                :class="{ active: !showAutoHidden }"
                :aria-pressed="!showAutoHidden"
                :title="showAutoHidden ? tr('再次隐藏连续超时的节点') : tr('暂时显示自动隐藏的节点')"
                data-testid="auto-hidden-nodes"
                @click="showAutoHidden = !showAutoHidden"
              >
                <span>{{ tr('已自动隐藏 {0} 个', { 0: autoHiddenCount }) }}</span>
              </button>
              <button
                v-if="snap.active_id"
                type="button"
                class="btn ghost sm proxy-quick-reset"
                :disabled="Boolean(store.busy[`restoreHidden:${snap.active_id}`])"
                data-testid="restore-auto-hidden"
                @click="restoreAutoHiddenNodes"
              >
                <Icon name="refresh" :size="13" />
                {{ tr('恢复') }}
              </button>
            </template>
            <button
              v-if="favoriteCount > 0"
              type="button"
              class="chip-btn proxy-quick-chip proxy-fav-chip"
              :class="{ active: favoritesOnly }"
              :aria-pressed="favoritesOnly"
              data-testid="quick-filter-favorites"
              @click="favoritesOnly = !favoritesOnly"
            >
              <Icon name="star" class="star-icon" :size="12" :stroke="2" :filled="favoritesOnly" />
              <span>{{ tr('仅看收藏') }}</span>
              <span class="proxy-quick-count">{{ favoriteCount }}</span>
            </button>
            <button
              v-for="chip in quickFilters"
              :key="chip.id"
              type="button"
              class="chip-btn proxy-quick-chip"
              :class="{ active: activeTag === chip.id }"
              :aria-pressed="activeTag === chip.id"
              :data-testid="`quick-filter-${chip.id}`"
              @click="toggleQuickTag(chip.id)"
            >
              <span>{{ chip.label }}</span>
              <span class="proxy-quick-count">{{ chip.count }}</span>
            </button>
            <button
              v-if="hasActiveFilter"
              type="button"
              class="btn ghost sm proxy-quick-reset"
              data-testid="clear-proxy-quick-filters"
              @click="resetFilters"
            >
              <Icon name="x" :size="13" />
              {{ tr('重置筛选') }}
            </button>
          </div>
        </div>

        <div v-if="regionFilters.length" class="proxy-quick-row proxy-region-row">
          <span class="drawer-row-label">{{ regionRowLabel }}</span>
          <div
            ref="regionFiltersEl"
            class="proxy-quick-filters proxy-region-filters"
            :class="{ dragging: draggingRow !== null && draggingRow === regionFiltersEl }"
            role="group"
            :aria-label="tr('按地区筛选')"
            data-testid="proxy-region-filters"
            @mousedown="onPillsMouseDown"
            @wheel="onHorizontalWheel"
            @scroll.passive="onHorizontalScroll"
          >
            <button
              v-for="region in regionFilters"
              :key="region.id"
              type="button"
              class="chip-btn proxy-quick-chip proxy-region-chip"
              :class="{ active: activeRegion === region.id }"
              :aria-pressed="activeRegion === region.id"
              :data-testid="`region-filter-${region.id}`"
              @click="toggleRegionFilter(region.id)"
            >
              <span class="region-flag" aria-hidden="true">{{ region.flag }}</span>
              <span>{{ nodeRegionLabel(region.id) }}</span>
              <span class="proxy-quick-count">{{ region.count }}</span>
            </button>
            <button
              v-if="hasActiveFilter && !quickFilters.length && favoriteCount === 0 && failedNodeCount === 0 && insecureNodeCount === 0 && autoHiddenCount === 0"
              type="button"
              class="btn ghost sm proxy-quick-reset"
              data-testid="clear-proxy-quick-filters"
              @click="resetFilters"
            >
              <Icon name="x" :size="13" />
              {{ tr('重置筛选') }}
            </button>
          </div>
        </div>
      </div>
        <template v-if="compact" #footer>
          <button
            type="button"
            class="btn primary"
            data-testid="close-proxy-filters"
            @click="optionsOpen = false"
          >{{ tr('完成') }}</button>
        </template>
      </component>

      <div v-if="groups.length > 2" class="proxy-group-nav-row proxy-group-nav-standalone">
        <span v-if="!compact" class="drawer-row-label">{{ tr('分组') }}</span>
        <nav
          ref="groupPillsEl"
          class="group-pills"
          :class="{ dragging: draggingRow !== null && draggingRow === groupPillsEl }"
          :aria-label="tr('代理组快速跳转')"
          data-testid="group-jump-bar"
          @mousedown="onPillsMouseDown"
          @wheel="onPillsWheel"
          @scroll.passive="onHorizontalScroll"
        >
          <button
            v-for="group in groups"
            :key="group.name"
            type="button"
            class="group-pill"
            :class="{
              open: isOpen(group.name),
              focused: store.focusGroup.value === group.name,
              testing: store.activeTest.value?.group === group.name,
            }"
            :aria-busy="store.activeTest.value?.group === group.name || undefined"
            :data-testid="`jump-group-${group.name}`"
            @click="jumpToGroup(group.name)"
          >
            <span class="group-pill-name">{{ group.name }}</span>
            <span class="group-pill-count mono">{{ group.nodes.length }}</span>
          </button>
        </nav>
      </div>
      <div v-if="testAllProgressPct != null" class="test-progress-track" aria-hidden="true">
        <span class="test-progress-fill" :style="{ width: `${testAllProgressPct}%` }" />
      </div>
    </div>

    <EmptyState
      v-if="!snap.node_catalog.length"
      variant="no-data"
      icon="globe"
      :title="snap.nodes_notice ? tr(snap.nodes_notice) : tr('没有代理组')"
      :description="tr('添加并启用一份配置后，这里会列出它的代理组与节点。')"
    >
      <template #action>
        <button type="button" class="btn primary sm" @click="store.go('profiles')">{{ tr('前往配置') }}</button>
      </template>
    </EmptyState>
    <EmptyState
      v-else-if="allGroupsHidden"
      variant="no-data"
      icon="globe"
      :title="tr('配置中的代理组均已隐藏')"
      :description="tr('这份配置把全部代理组标记为 hidden，如需在这里选择节点，请在配置中取消隐藏。')"
      data-testid="all-groups-hidden"
    />
    <EmptyState
      v-else-if="!groups.length && hideFailed && hiddenFailedByFilterCount > 0"
      compact
      variant="no-match"
      :title="tr('匹配的 {0} 个节点均已超时', { 0: hiddenFailedByFilterCount })"
      :description="tr('当前开启了「隐藏超时」，因此隐藏了全部匹配节点。你可以先显示超时节点，或仅重测超时节点。')"
      data-testid="no-match"
    >
      <template #action>
        <button
          type="button"
          class="btn primary sm"
          data-testid="show-failed-nodes-empty"
          @click="hideFailed = false"
        >{{ tr('显示超时节点') }}</button>
        <button
          v-if="canTest && !store.testing.value"
          type="button"
          class="btn ghost sm"
          data-testid="retest-failed-empty"
          @click="store.retestFailedNodes()"
        >{{ tr('重测超时') }}</button>
        <button
          type="button"
          class="btn ghost sm"
          data-testid="reset-proxy-filters"
          @click="resetFilters"
        >{{ tr('重置筛选') }}</button>
      </template>
    </EmptyState>
    <EmptyState
      v-else-if="!groups.length"
      compact
      variant="no-match"
      :title="tr('没有匹配的节点')"
      :description="tr('换一个关键词或筛选条件，或清空当前筛选。')"
      data-testid="no-match"
    >
      <template #action>
        <button
          type="button"
          class="btn ghost sm"
          data-testid="reset-proxy-filters"
          @click="resetFilters"
        >{{ (hideFailed || activeTag || activeRegion || favoritesOnly) && !needle ? tr('重置筛选') : tr('清空筛选') }}</button>
      </template>
    </EmptyState>

    <section
      v-for="(group, index) in groups"
      :key="group.name"
      v-memo="[group, autoNowKey, isOpen(group.name), view, compact, hideFailed, showAutoGroups, insecureMarks, nodeProbe, pendingSelectByGroup[group.name], quotaShownGroups.has(group.name), needle, activeTag, activeRegion, favoritesOnly, store.favoriteNodes.value, store.focusGroup.value, locatedNodeKey, kernelRunning, offlineProbe, store.testProgress.value, store.testResults.value, store.activeTest.value, store.pendingTests.value.size, groupStats.get(group.name), busyKeys, store.isHomeGroupPinned(group.name)]"
      class="card group"
      :class="{ open: isOpen(group.name), located: store.focusGroup.value === group.name }"
      :data-group-card="group.name"
    >
      <header class="group-head" @contextmenu="openGroupContextMenu($event, group)">
        <button
          type="button"
          class="group-toggle"
          :aria-expanded="isOpen(group.name)"
          :aria-controls="`group-nodes-${index}`"
          :data-testid="`group-toggle-${group.name}`"
          @click="toggle(group.name)"
        >
          <span class="group-head-icon"><GroupIcon :icon="group.icon" :type="group.group_type" :size="22" /></span>
          <span class="group-title">
            <span class="group-name">
              <strong>{{ group.name }}</strong>
              <span v-if="autoTypeLabel(group)" class="tag group-kind" data-testid="group-kind">{{ autoTypeLabel(group) }}</span>
              <span
                v-if="group.fixed"
                class="tag accent fixed-tag"
                :title="tr('已固定使用 {0}，恢复自动后由组策略选择', { 0: group.fixed })"
                :data-testid="`group-fixed-${group.name}`"
              >{{ tr('已固定') }}</span>
              <span v-if="showGroupCount(group)" class="muted small group-count mono">{{ group.nodes.length }}</span>
              <span v-if="groupHealthText(group)" class="group-health muted small mono">{{ groupHealthText(group) }}</span>
            </span>
            <span class="group-now small">
              <Icon v-if="group.kind === 'auto'" name="cpu" :size="13" />
              <span v-if="isSmartGroup(group) && group.now" class="muted">{{ tr('最近常用') }}</span>
              <ChainPath v-if="group.now" class="group-now-name" :hops="groupHops(group)" :groups="groupNamesSet" fold />
              <span v-else class="group-now-name">{{ isSmartGroup(group) && kernelRunning ? tr('尚无使用记录') : group.kind === 'auto' ? tr('连接后显示') : '—' }}</span>
              <span v-if="groupNowDelay(group)" class="group-delay mono" :class="groupNowTone(group)">{{ groupNowDelay(group) }}</span>
              <span v-if="store.activeTest.value?.group === group.name" class="small mono" data-testid="group-test-progress" aria-live="polite">{{ tr('已测') }} {{ store.testProgress.value.tested }}/{{ store.testProgress.value.total }}</span>
              <span v-else-if="groupTestedAt(group)" class="group-tested">{{ tr('测速') }} {{ formatRelative(groupTestedAt(group)!) }}</span>
            </span>
          </span>
        </button>
        <div
          v-if="isOpen(group.name) && ((canTest && groupFailedCount(group) > 0) || fastestCandidate(group) || group.fixed)"
          class="group-pill-actions"
          :data-testid="`group-pill-actions-${group.name}`"
        >
          <button
            v-if="canTest && groupFailedCount(group) > 0"
            type="button"
            class="btn ghost sm group-retest-failed"
            :disabled="store.testing.value"
            :title="tr('仅重测该组失败节点')"
            :aria-label="tr('仅重测该组失败节点')"
            :data-testid="`retest-failed-group-${group.name}`"
            @click="store.retestFailedNodes(group.name)"
          >
            <Icon name="refresh" :size="13" />
            <span class="group-retest-failed-label">{{ tr('重测失败') }}</span>
            <span class="mono">{{ groupFailedCount(group) }}</span>
          </button>
          <button
            v-if="fastestCandidate(group)"
            type="button"
            class="btn ghost sm group-fastest"
            :disabled="Boolean(store.busy[`select:${group.name}`])"
            :title="tr('切换至当前最快的节点：{0} ({1})', { 0: fastestCandidate(group)!.node.name, 1: delayText(fastestCandidate(group)!.delay, false) })"
            :data-testid="`pick-fastest-${group.name}`"
            @click="pickFastest(group)"
          >
            <Icon name="zap" :size="13" />
            <span class="group-fastest-label">{{ compact ? tr('最快') : tr('选最快') }}</span>
          </button>
          <button
            v-if="group.fixed"
            type="button"
            class="btn ghost sm group-unfix"
            :disabled="!kernelRunning || Boolean(store.busy[`select:${group.name}`])"
            :title="kernelRunning ? tr('解除固定，由组策略重新选择节点') : tr('内核没有运行')"
            :data-testid="`unfix-group-${group.name}`"
            @click="store.unfixGroup(group.name)"
          > {{ tr('恢复自动') }} </button>
        </div>
        <!-- Pin the group to the top of Home's group list; on phones this is the only pin entry (R4). -->
        <button
          v-if="canPickNode(group) && !group.hidden"
          type="button"
          class="icon-btn group-pin"
          :class="{ active: store.isHomeGroupPinned(group.name) }"
          :aria-pressed="store.isHomeGroupPinned(group.name)"
          :aria-label="store.isHomeGroupPinned(group.name) ? tr('取消在首页置顶 {0}', { 0: group.name }) : tr('在首页置顶 {0}', { 0: group.name })"
          :title="store.isHomeGroupPinned(group.name) ? tr('取消在首页置顶') : tr('在首页置顶')"
          :data-testid="`proxies-pin-group-${group.name}`"
          @click="store.toggleHomePinnedGroup(group.name)"
        >
          <Icon name="pin" :size="15" />
        </button>
        <button
          type="button"
          class="icon-btn group-test"
          :aria-label="tr('测速 {0}', { 0: group.name })"
          :aria-describedby="!kernelRunning && offlineProbe ? 'proxy-test-hint' : undefined"
          :title="canTest ? tr('测试该组延迟') : tr('连接后才能测速')"
          :disabled="!canTest || store.testing.value"
          :aria-busy="store.activeTest.value?.group === group.name || undefined"
          :data-testid="`test-group-${group.name}`"
          @click="store.testGroup(group.name)"
        >
          <span v-if="store.busy[`test:${group.name}`]" class="spinner sm" />
          <Icon v-else name="zap" :size="16" />
        </button>
        <span class="group-chevron" aria-hidden="true" @click="toggle(group.name)">
          <Icon name="chevron-down" class="chevron" :size="16" />
        </span>
        <div v-if="groupTestProgressPct(group.name) != null" class="test-progress-track" aria-hidden="true">
          <span class="test-progress-fill" :style="{ width: `${groupTestProgressPct(group.name)}%` }" />
        </div>
      </header>

      <ProxyNodeGrid
        v-if="isOpen(group.name)"
        :id="`group-nodes-${index}`"
        :ref="(el) => { if (el) grids.set(group.name, el as InstanceType<typeof ProxyNodeGrid>); else grids.delete(group.name) }"
        :nodes="group.nodes"
        :dense="dense"
        :list="listView"
        :compact="compact"
      >
        <template v-if="groupStrategy(group.group_type) || (group.info?.length && quotaShownGroups.has(group.name))" #header>
          <p v-if="groupStrategy(group.group_type)" class="group-strategy small" data-testid="group-strategy">
            <Icon :name="groupStrategy(group.group_type)!.icon" :size="14" />
            <span>{{ groupStrategy(group.group_type)!.hint }}<template v-if="group.pinnable">{{ group.fixed ? tr('当前已固定为 {0}。', { 0: group.fixed }) : tr('点选节点可固定使用。') }}</template></span>
          </p>
          <div v-if="group.info?.length && quotaShownGroups.has(group.name)" class="group-quota small" data-testid="group-info">
            <div
              v-if="quotaOf(group.info).usage"
              class="group-quota-usage"
              :title="quotaOf(group.info).usage!.source"
              data-testid="group-quota-usage"
            >
              <div
                class="usage-bar"
                role="progressbar"
                aria-valuemin="0"
                aria-valuemax="100"
                :aria-valuenow="Math.round(quotaOf(group.info).usage!.percent)"
                :aria-label="tr('订阅流量用量')"
              >
                <span
                  :style="{ width: `${quotaOf(group.info).usage!.percent > 0 ? Math.max(quotaOf(group.info).usage!.percent, 1.5) : 0}%` }"
                  :class="{
                    danger: quotaOf(group.info).usage!.percent >= 98,
                    warn: quotaOf(group.info).usage!.percent > 85 && quotaOf(group.info).usage!.percent < 98,
                  }"
                />
              </div>
              <span class="group-quota-figure mono">{{ quotaOf(group.info).usage!.used }} / {{ quotaOf(group.info).usage!.total }}</span>
              <span class="group-quota-pct mono">{{ percentText(quotaOf(group.info).usage!.percent) }}</span>
            </div>
            <div v-if="quotaTagCount(quotaOf(group.info))" class="group-quota-tags">
              <span v-if="quotaOf(group.info).remaining" class="group-info-item" :title="quotaOf(group.info).remaining!.source">{{ tr('剩余 {0}', { 0: quotaOf(group.info).remaining!.value }) }}</span>
              <span v-if="quotaOf(group.info).expire" class="group-info-item" :title="quotaOf(group.info).expire!.source">{{ tr('到期 {0}', { 0: quotaOf(group.info).expire!.value }) }}</span>
              <span v-if="quotaOf(group.info).resetDays" class="group-info-item" :title="quotaOf(group.info).resetDays!.source">{{ resetText(quotaOf(group.info).resetDays!.value) }}</span>
              <span v-for="(text, textIndex) in quotaOf(group.info).others" :key="`${textIndex}:${text}`" class="group-info-item" :title="text">{{ text }}</span>
            </div>
          </div>
        </template>
        <template #default="{ nodes: visibleNodes }">
          <div
            v-if="!group.nodes.length && group.hiddenFailedCount"
            class="group-empty-filter small muted"
            data-testid="group-hidden-failed"
          >
            <span>{{ tr('当前已开启「隐藏超时」，已隐藏该组全部 {0} 个超时节点。', { 0: group.hiddenFailedCount }) }}</span>
            <button
              type="button"
              class="btn ghost sm"
              data-testid="show-failed-nodes"
              @click="hideFailed = false"
            >{{ tr('显示超时节点') }}</button>
          </div>
          <p v-else-if="!group.nodes.length" class="muted small">
            {{ hasSearchOrTag ? tr('没有匹配的节点') : kernelRunning ? tr('该组暂时没有可用节点，请检查资源页中的订阅源状态。') : tr('连接后加载订阅源节点。') }}
          </p>
          <div
            v-for="node in visibleNodes"
            :key="node.name"
            class="node"
            :class="{
              selected: node.selected,
              switching: isNodeSwitching(group.name, node.name),
              favorited: store.isFavoriteNode(group.name, node.name),
              locked: !canPickNode(group),
              located: locatedNodeKey === `${group.name}::${node.name}`,
              'failed-node': nodeState(node).failed,
              'auto-hidden-node': Boolean(node.auto_hidden) && showAutoHidden,
            }"
            :data-node="node.name"
            @contextmenu.prevent="openNodeContextMenu($event, group, node)"
            @pointerdown="onNodePointerDown($event, group, node)"
            @pointermove="onNodePointerMove"
            @pointerup="onNodePointerEnd"
            @pointercancel="onNodePointerEnd"
            @pointerleave="onNodePointerEnd"
          >
            <button
              type="button"
              class="node-select"
              :tabindex="canPickNode(group) ? undefined : -1"
              :aria-busy="isNodeSwitching(group.name, node.name) || undefined"
              :aria-disabled="(!canPickNode(group) || isGroupSwitching(group.name)) ? 'true' : undefined"
              :aria-pressed="canPickNode(group) ? node.selected : undefined"
              :aria-label="nodeLabel(group, node)"
              :title="nodeTitle(group)"
              :data-testid="`node-select-${node.name}`"
              @click="onNodeSelectClick(group, node)"
              @keydown.enter.prevent="pick(group, node)"
              @keydown.space.prevent="pick(group, node)"
            >
              <span class="node-name" :title="dense && autoOf(node) && viaOf(node) ? `${node.name} → ${viaOf(node)}` : node.name">
                <span class="node-name-head"><span v-if="isSmartGroup(group) && node.selected" class="tag sm">{{ tr('最近常用') }}</span>
                <Icon v-else-if="node.selected" name="check" :size="13" :stroke="2.8" class="node-check" />
                <span
                  v-if="groupStrategy(group.group_type)?.ordered"
                  class="node-rank mono"
                  :title="tr('优先级 {0}', { 0: rankOf(group, node) })"
                  data-testid="node-rank"
                >{{ rankOf(group, node) }}</span>
                <span v-if="nameParts(group, node).prefix.length" class="node-prefix"><template v-for="(part, partIndex) in nameParts(group, node).prefix" :key="partIndex"><mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template></template></span><template v-for="(part, partIndex) in nameParts(group, node).head" :key="partIndex"><mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template></template></span><span v-if="nameParts(group, node).tail.length" class="node-name-tail"><template v-for="(part, partIndex) in nameParts(group, node).tail" :key="partIndex"><mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template></template></span>
                <!-- 紧凑 has no meta line, so an auto entry or chained node keeps its target beside the name. -->
                <span v-if="dense && autoOf(node) && viaOf(node)" class="node-via-inline">→ {{ viaOf(node) }}</span>
                <span v-else-if="dense && node.dialer_proxy" class="node-via-inline">{{ tr('经') }} {{ node.dialer_proxy }}</span>
              </span>
              <!-- An auto group entry says how it picks and where it currently points (R14). -->
              <span v-if="!dense && autoOf(node)" class="node-meta node-via" data-testid="node-via">
                <span class="node-type strategy">{{ groupTypeLabel(autoOf(node)!) }}</span>
                <span class="node-via-target" :title="viaOf(node) || undefined">{{ viaText(node) }}</span>
              </span>
              <span v-else-if="!dense" class="node-meta" :title="metaTitle(node) || undefined" data-testid="node-meta">
                <span v-if="protocolLabel(node.node_type)" class="node-type">{{ protocolLabel(node.node_type) }}</span>
                <span
                  v-for="tag in node.tags"
                  :key="tag"
                  class="node-tag"
                  :class="{ udp: tag === 'UDP', chained: tag === 'chained' }"
                >{{ tag === 'chained' ? (node.dialer_proxy ? tr('链式 · {0}', { 0: node.dialer_proxy }) : tr('链式')) : tag }}</span>
                <span
                  v-if="node.dialer_proxy && !node.tags.includes('chained')"
                  class="node-tag chained"
                  data-testid="node-dialer-fallback"
                >{{ tr('链式 · {0}', { 0: node.dialer_proxy }) }}</span>
              </span>
            </button>
            <button
              v-if="insecureOf(node).length"
              type="button"
              class="icon-btn xs node-insecure"
              :aria-label="insecureTitle(node)"
              :title="insecureTitle(node)"
              :data-testid="`node-insecure-${node.name}`"
              @click.stop="showInsecureReasons(node)"
            >
              <Icon name="alert" :size="12" />
            </button>
            <span
              v-if="isNodeSwitching(group.name, node.name)"
              class="node-switching-state"
              role="status"
              data-testid="node-switching"
            >
              <span class="spinner xs" aria-hidden="true" />
              <span>{{ tr('切换中') }}</span>
            </span>
            <!-- Phones show the star only for favourites; the node sheet toggles it. -->
            <button
              v-else-if="!compact || store.isFavoriteNode(group.name, node.name)"
              type="button"
              class="icon-btn xs node-fav"
              :class="{ active: store.isFavoriteNode(group.name, node.name) }"
              :aria-pressed="store.isFavoriteNode(group.name, node.name)"
              :aria-label="store.isFavoriteNode(group.name, node.name) ? tr('取消收藏') : tr('收藏节点')"
              :title="store.isFavoriteNode(group.name, node.name) ? tr('取消收藏') : tr('收藏节点')"
              :data-testid="`fav-node-${node.name}`"
              @click.stop="toggleNodeFavorite(group.name, node.name)"
            >
              <Icon name="star" class="star-icon" :size="13" :stroke="2" :filled="store.isFavoriteNode(group.name, node.name)" />
            </button>
            <button
              v-if="!isNodeSwitching(group.name, node.name) && autoOf(node) && !autoOf(node)!.hidden"
              type="button"
              class="icon-btn sm node-open-auto"
              :aria-label="tr('查看{0}组 {1}', { 0: groupTypeLabel(autoOf(node)!), 1: node.name })"
              :title="tr('查看「{0}」的{1}策略与成员', { 0: node.name, 1: groupTypeLabel(autoOf(node)!) })"
              :data-testid="`open-auto-${node.name}`"
              @click="openAuto(node.name)"
            >
              <Icon name="chevron-right" :size="14" />
            </button>
            <button
              v-if="compact && !isNodeSwitching(group.name, node.name)"
              type="button"
              class="icon-btn xs node-more"
              :aria-label="tr('更多操作')"
              :title="tr('更多操作')"
              :data-testid="`node-actions-${node.name}`"
              @click.stop="openMobileNodeSheet(group, node)"
            >
              <Icon name="more" :size="14" />
            </button>
            <!-- Phone rows keep one resident action (node-more): an untested node offers 测速 via long-press or the sheet. -->
            <button
              v-if="!isNodeSwitching(group.name, node.name) && (!compact || nodeDelay(node) || store.pendingTests.value.has(node.name))"
              type="button"
              class="delay"
              :class="[nodeTone(node), { busy: store.pendingTests.value.has(node.name), untested: !nodeDelay(node) }]"
              :aria-label="tr('测速 {0}', { 0: node.name })"
              :aria-describedby="!kernelRunning && offlineProbe ? 'proxy-test-hint' : undefined"
              :disabled="!canTest || store.testing.value"
              :aria-busy="store.pendingTests.value.has(node.name) || undefined"
              :title="canTest ? tr('测试延迟') : tr('连接后才能测速')"
              :data-testid="`test-node-${node.name}`"
              @click="store.testNode(node.name)"
            >
              <template v-if="store.pendingTests.value.has(node.name)"><span class="spinner xs" /><span class="sr-only">{{ tr('测速中') }}</span></template>
              <template v-else-if="nodeDelay(node)">{{ nodeDelay(node) }}</template>
              <Icon v-else name="zap" :size="13" class="delay-zap" />
            </button>
          </div>
        </template>
      </ProxyNodeGrid>
    </section>

    <ContextMenu
      :open="Boolean(ctxMenu)"
      :x="ctxMenu?.x ?? 0"
      :y="ctxMenu?.y ?? 0"
      :items="ctxMenu?.items ?? []"
      :label="tr('节点操作')"
      @select="onNodeContextSelect"
      @close="ctxMenu = null"
    />

    <Modal
      :open="Boolean(mobileSheetTarget)"
      :title="mobileSheetTarget?.node.name ?? ''"
      :subtitle="mobileSheetTarget ? [mobileSheetTarget.group.name, protocolLabel(mobileSheetTarget.node.node_type), nodeDelay(mobileSheetTarget.node)].filter(Boolean).join(' · ') : undefined"
      detent="auto"
      @close="mobileSheetTarget = null"
    >
      <div v-if="mobileSheetTarget" class="mobile-node-sheet" data-testid="mobile-node-sheet">
        <button
          v-if="canPickNode(mobileSheetTarget.group) && mobileSheetTarget.group.kind === 'auto' && mobileSheetTarget.group.fixed !== mobileSheetTarget.node.name"
          type="button"
          class="mobile-node-action"
          :disabled="!kernelRunning || isGroupSwitching(mobileSheetTarget.group.name)"
          data-testid="mobile-sheet-pin"
          @click="runMobileSheetAction('pick')"
        >
          <Icon name="pin" :size="16" />
          <span class="grow">{{ tr('固定到此节点') }}</span>
          <span v-if="!kernelRunning" class="muted small">{{ tr('未连接') }}</span>
        </button>
        <button
          v-if="canPickNode(mobileSheetTarget.group) && mobileSheetTarget.group.kind === 'auto' && mobileSheetTarget.group.fixed === mobileSheetTarget.node.name"
          type="button"
          class="mobile-node-action"
          :disabled="!kernelRunning || isGroupSwitching(mobileSheetTarget.group.name)"
          data-testid="mobile-sheet-unfix"
          @click="runMobileSheetAction('unfix')"
        >
          <Icon name="x" :size="16" />
          <span class="grow">{{ tr('取消固定') }}</span>
          <span v-if="!kernelRunning" class="muted small">{{ tr('未连接') }}</span>
        </button>
        <button
          type="button"
          class="mobile-node-action"
          :disabled="!canTest || store.testing.value || store.pendingTests.value.has(mobileSheetTarget.node.name)"
          data-testid="mobile-sheet-test"
          @click="runMobileSheetAction('test')"
        >
          <Icon name="zap" :size="16" />
          <span class="grow">{{ tr('单节点测速') }}</span>
          <span v-if="!canTest" class="muted small">{{ tr('未连接') }}</span>
        </button>
        <button
          v-if="isFilterableProxyNode(mobileSheetTarget.node)"
          type="button"
          class="mobile-node-action"
          :disabled="!kernelRunning"
          data-testid="mobile-sheet-probe"
          @click="runMobileSheetAction('probe')"
        >
          <Icon name="globe" :size="16" />
          <span class="grow">{{ tr('检测服务可用性') }}</span>
          <span v-if="!kernelRunning" class="muted small">{{ tr('未连接') }}</span>
          <span v-else-if="probeOffNote" class="muted small">{{ probeOffNote }}</span>
        </button>
        <button
          v-if="isFilterableProxyNode(mobileSheetTarget.node)"
          type="button"
          class="mobile-node-action"
          :disabled="!kernelRunning"
          data-testid="mobile-sheet-bandwidth"
          @click="runMobileSheetAction('bandwidth')"
        >
          <Icon name="url-test" :size="16" />
          <span class="grow">{{ tr('带宽测速') }}</span>
          <span v-if="!kernelRunning" class="muted small">{{ tr('未连接') }}</span>
          <span v-else-if="probeOffNote" class="muted small">{{ probeOffNote }}</span>
        </button>
        <button
          v-if="isFilterableProxyNode(mobileSheetTarget.node)"
          type="button"
          class="mobile-node-action"
          data-testid="mobile-sheet-detail"
          @click="runMobileSheetAction('detail')"
        >
          <Icon name="info" :size="16" />
          <span class="grow">{{ tr('查看详情与分享') }}</span>
        </button>
        <button
          v-if="autoOf(mobileSheetTarget.node) && !autoOf(mobileSheetTarget.node)!.hidden"
          type="button"
          class="mobile-node-action"
          data-testid="mobile-sheet-open-auto"
          @click="runMobileSheetAction('open-auto')"
        >
          <Icon name="chevron-right" :size="16" />
          <span class="grow">{{ tr('查看组策略与成员') }}</span>
        </button>
        <button
          type="button"
          class="mobile-node-action"
          data-testid="mobile-sheet-favorite"
          @click="runMobileSheetAction('favorite')"
        >
          <Icon name="star" :size="16" />
          <span class="grow">{{ store.isFavoriteNode(mobileSheetTarget.group.name, mobileSheetTarget.node.name) ? tr('取消收藏') : tr('收藏节点') }}</span>
        </button>
        <button
          type="button"
          class="mobile-node-action"
          data-testid="mobile-sheet-copy"
          @click="runMobileSheetAction('copy')"
        >
          <Icon name="copy" :size="16" />
          <span class="grow">{{ tr('复制节点名称') }}</span>
        </button>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="mobileSheetTarget = null">{{ tr('关闭') }}</button>
      </template>
    </Modal>

    <NodeShareModal
      v-if="shareNodeName"
      :open="Boolean(shareNodeName)"
      :node-name="shareNodeName"
      @close="shareNodeName = null"
    />
  </div>
</template>

<style>
/* ═══════════════════════════════════════════════════════════════════════════
   Proxies — Unified Modern Flagship Workbench layout on shared tokens
   (tokens.css / base.css). Groups are elevated cards with de-crowded
   exit-first ChainPath headers; phones list one node per 48px row, desktops
   use an adaptive card grid or list. Row heights come strictly from
   ProxyNodeGrid (NODE_ROW) so windowing and paint always agree.
   ═══════════════════════════════════════════════════════════════════════════ */

/* ───────────── Page head ───────────── */
.page.proxies .page-head {
  flex-wrap: nowrap;
  align-items: center;
}
.page.proxies .page-head > div:first-child {
  min-width: 0;
}
.page.proxies .head-actions {
  flex: none;
  flex-wrap: nowrap;
  margin-left: auto;
}
.page.proxies .test-progress {
  color: var(--text-3);
  font-size: var(--type-caption);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.page.proxies .head-actions .menu-trigger {
  position: relative;
  width: var(--icon-btn);
  height: var(--icon-btn);
  border: 1px solid var(--card-border);
  border-radius: var(--radius-pill);
  background: var(--card-bg);
  box-shadow: var(--card-highlight);
  color: var(--text-2);
}
.page.proxies .head-actions .menu-trigger:hover:not(:disabled) {
  border-color: var(--border-input);
  background: var(--surface);
  color: var(--text);
}
.compact .page.proxies .head-actions .btn {
  position: relative;
  min-height: 36px;
  padding: 0 14px;
  border-radius: var(--radius-pill);
}
.compact .page.proxies .head-actions .btn::after {
  content: '';
  position: absolute;
  inset: -4px 0;
}
.compact .page.proxies .head-actions .menu-trigger {
  width: 36px;
  height: 36px;
  border-color: var(--card-border);
  background: var(--card-bg);
}
.compact .page.proxies .head-actions .menu-trigger::after {
  content: '';
  position: absolute;
  inset: -4px;
}

.page.proxies .proxies-mobile-mode {
  display: flex;
  align-items: center;
}
.page.proxies .proxies-mobile-mode .segmented {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  width: 100%;
}
.page.proxies .proxies-mobile-mode .segmented .segment {
  justify-content: center;
  min-width: 0;
}

/* Offline / direct notices: elevated flagship notice strip with trailing action. */
.page.proxies .proxies-connect-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 46px;
  padding: 8px 12px 8px 15px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  background: var(--card-bg);
  box-shadow: var(--card-shadow), var(--card-highlight);
}
.page.proxies .proxies-connect-bar.direct-bar {
  border-color: color-mix(in srgb, var(--fair) 30%, var(--card-border));
  background: color-mix(in srgb, var(--fair-soft) 50%, var(--surface));
}
.page.proxies .proxies-connect-text {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  color: var(--text-2);
  font-size: var(--type-footnote);
  /* Narrow screens: balanced lines instead of a one-word orphan (R11). */
  text-wrap: balance;
}
.page.proxies .proxies-connect-bar .btn {
  flex: none;
  border-radius: var(--radius-pill);
}
.page.proxies .proxies-connect-bar.direct-bar .proxies-connect-text .icon {
  flex: none;
  color: var(--fair-ink);
}

/* ───────────── Sticky toolbar: streamlined search + filter + locate + jump bar ───────────── */
.page.proxies .proxies-toolbar {
  position: sticky;
  top: 0;
  z-index: 4;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 8px;
  min-width: 0;
  margin: 0 calc(var(--page-pad-x) * -1);
  padding: 6px var(--page-pad-x) 7px;
  border: 0;
  /* Opaque rather than blurred: a backdrop filter would trap the phone filter sheet. */
  background: var(--bg);
}
.shell.chrome-macos:not(.compact) .page.proxies .proxies-toolbar {
  padding-top: 12px;
}
.compact .page.proxies .proxies-toolbar {
  top: var(--safe-top);
  padding: 6px var(--page-pad-x) 7px;
}
.page.proxies .proxies-toolbar .search {
  display: flex;
  flex: 1 1 180px;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.page.proxies .proxies-toolbar .search input {
  flex: 1;
  min-width: 0;
}
.page.proxies .search-match-count {
  flex: none;
  padding: 1px 7px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  color: var(--text-2);
  font-size: max(var(--font-min), 11px);
  font-variant-numeric: tabular-nums;
}
.page.proxies .toolbar-count {
  color: var(--text-3);
  font-size: var(--type-caption);
  white-space: nowrap;
}
.compact .page.proxies .toolbar-count {
  flex-basis: 100%;
  order: 3;
}

/* Filter and locate align visually with the search field on desktop and compact. */
.page.proxies .proxies-toolbar .filter-drawer-toggle,
.page.proxies .proxies-toolbar .options-btn,
.page.proxies .proxies-toolbar .locate-btn {
  position: relative;
  flex: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  height: var(--control-h);
  min-height: var(--control-h);
  min-width: var(--control-h);
  padding: 0 11px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-control);
  background: var(--card-bg);
  box-shadow: var(--card-highlight);
  color: var(--text-2);
  font-size: var(--type-footnote);
  font-weight: 560;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}
.compact .page.proxies .proxies-toolbar .options-btn,
.compact .page.proxies .proxies-toolbar .locate-btn {
  width: 40px;
  height: 40px;
  min-height: 40px;
  min-width: 40px;
  border-radius: var(--radius-pill);
  border-color: var(--card-border);
  background: var(--card-bg);
  box-shadow: var(--shadow-sm), var(--card-highlight);
}
.compact .page.proxies .proxies-toolbar .options-btn::after,
.compact .page.proxies .proxies-toolbar .locate-btn::after {
  content: '';
  position: absolute;
  inset: -2px;
}
.page.proxies .proxies-toolbar .options-btn,
.page.proxies .proxies-toolbar .locate-btn {
  width: var(--control-h);
  padding: 0;
}
.page.proxies .proxies-toolbar .filter-drawer-toggle:hover:not(:disabled),
.page.proxies .proxies-toolbar .options-btn:hover:not(:disabled),
.page.proxies .proxies-toolbar .locate-btn:hover:not(:disabled) {
  border-color: var(--border-input);
  background: var(--surface);
  color: var(--text);
}
.page.proxies .proxies-toolbar .filter-drawer-toggle.active,
.page.proxies .proxies-toolbar .options-btn.active {
  border-color: var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent-ink);
}
.page.proxies .proxies-toolbar .locate-btn:disabled {
  opacity: 0.45;
}
@media (max-width: 900px) {
  .page.proxies .proxies-toolbar .filter-drawer-toggle {
    width: var(--control-h);
    padding: 0;
  }
  .page.proxies .filter-toggle-label {
    position: absolute;
    width: 1px;
    height: 1px;
    margin: -1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }
}

/* Active filters stay visible (and removable) while the drawer is folded. */
.page.proxies .proxy-active-filter-pill {
  display: inline-flex;
  flex: none;
  align-items: center;
  gap: 5px;
  height: var(--segment-h-sm);
  padding: 0 9px 0 11px;
  border-radius: var(--radius-pill);
  font-size: var(--type-caption);
}
.compact .page.proxies .proxy-active-filter-pill {
  order: 3;
  height: 28px;
}

/* ───────────── Filter drawer (desktop inline card, phone bottom sheet) ───────────── */
.page.proxies .proxy-filter-drawer {
  flex: 1 1 100%;
  order: 4;
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
  margin-top: 2px;
  padding: 10px 12px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  background: var(--card-bg);
  box-shadow: var(--shadow-sm), var(--card-highlight);
}
/* Phone: the same options inside the shared Modal sheet (teleported out of .page.proxies). */
.proxy-filter-drawer.sheet {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}
.proxy-filter-drawer.sheet .proxy-sheet-label,
.proxy-filter-drawer.sheet .drawer-row-label {
  color: var(--text-3);
  font-size: var(--type-caption);
  font-weight: 620;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-row,
.page.proxies .proxy-group-nav-row {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  min-width: 0;
  max-width: 100%;
}
/* Phones stack each sheet section under its caption and wrap chips instead of scrolling. */
.proxy-filter-drawer.sheet .proxy-quick-row {
  flex-direction: column;
  align-items: stretch;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-sort-row {
  gap: 8px;
}
.compact :is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-sort-row .segmented {
  width: 100%;
}
.compact :is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-sort-row .segmented .segment {
  flex: 1 1 0;
  justify-content: center;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters {
  flex: 1 1 0;
  display: flex;
  align-items: center;
  gap: 6px;
  width: 0;
  min-width: 0;
  max-width: 100%;
  padding: 1px 0;
  overflow-x: auto;
  overscroll-behavior-x: contain;
  touch-action: pan-x;
  scrollbar-width: none;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters::-webkit-scrollbar,
.page.proxies .group-pills::-webkit-scrollbar {
  display: none;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters.dragging,
.page.proxies .group-pills.dragging,
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters.dragging *,
.page.proxies .group-pills.dragging * {
  cursor: grabbing;
  user-select: none;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .drawer-row-label {
  flex: none;
  padding-right: 2px;
  color: var(--text-3);
  font-size: var(--type-caption);
  font-weight: 580;
  user-select: none;
}
.page.proxies .drawer-close-btn {
  flex: none;
  width: 26px;
  height: 26px;
  margin-left: auto;
  color: var(--text-3);
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-chip,
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-reset {
  display: inline-flex;
  flex: none;
  align-items: center;
  gap: 5px;
  height: var(--segment-h-sm);
  padding: 0 11px;
  border-radius: var(--radius-pill);
  font-size: var(--type-caption);
}
.proxy-filter-drawer.sheet .proxy-quick-chip,
.proxy-filter-drawer.sheet .proxy-quick-reset {
  min-height: 34px;
  padding: 0 12px;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-count {
  font-size: max(var(--font-min), 11px);
  font-variant-numeric: tabular-nums;
  opacity: 0.72;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .region-flag {
  font-size: 13px;
  line-height: 1;
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-fav-chip.active .star-icon {
  color: var(--fair-ink);
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters[data-fade='right'],
.page.proxies .group-pills[data-fade='right'] {
  mask-image: linear-gradient(to right, #000 calc(100% - 22px), transparent);
  -webkit-mask-image: linear-gradient(to right, #000 calc(100% - 22px), transparent);
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters[data-fade='left'],
.page.proxies .group-pills[data-fade='left'] {
  mask-image: linear-gradient(to left, #000 calc(100% - 22px), transparent);
  -webkit-mask-image: linear-gradient(to left, #000 calc(100% - 22px), transparent);
}
:is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-filters[data-fade='both'],
.page.proxies .group-pills[data-fade='both'] {
  mask-image: linear-gradient(to right, transparent, #000 18px, #000 calc(100% - 22px), transparent);
  -webkit-mask-image: linear-gradient(to right, transparent, #000 18px, #000 calc(100% - 22px), transparent);
}

/* Placed after the fade masks so the wrapped sheet chips never fade (also outranks them). */
.modal .proxy-filter-drawer.sheet .proxy-quick-filters {
  width: 100%;
  flex-wrap: wrap;
  overflow: visible;
  mask-image: none;
  -webkit-mask-image: none;
}

/* ───────────── Group jump bar (compact height to keep node cards prominent) ───────────── */
.page.proxies .proxy-group-nav-standalone {
  flex: 1 1 100%;
  order: 5;
  width: 100%;
}
.page.proxies .proxy-group-nav-row .group-pills {
  flex: 1 1 0;
  display: flex;
  align-items: center;
  gap: 4px;
  width: 0;
  min-width: 0;
  max-width: 100%;
  margin: 0;
  padding: 0;
  overflow-x: auto;
  overscroll-behavior-x: contain;
  touch-action: pan-x;
  scrollbar-width: none;
  user-select: none;
  -webkit-user-select: none;
}
.shell:not(.compact) .page.proxies .group-pills {
  cursor: grab;
}
.page.proxies .group-pill {
  display: inline-flex;
  flex: none;
  align-items: center;
  gap: 5px;
  height: 26px;
  padding: 0 10px;
  border: 1px solid transparent;
  border-radius: var(--radius-pill);
  background: transparent;
  color: var(--text-2);
  font-size: var(--type-caption);
  font-weight: 540;
  white-space: nowrap;
  -webkit-tap-highlight-color: transparent;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}
.compact .page.proxies .group-pill {
  height: 28px;
  padding: 0 11px;
}
.page.proxies .group-pill:hover {
  background: var(--hover);
  color: var(--text);
}
.page.proxies .group-pill.open {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent-ink);
  font-weight: 640;
}
.page.proxies .group-pill.focused {
  box-shadow: inset 0 0 0 1.5px var(--accent);
}
.page.proxies .group-pill.testing {
  color: var(--accent-ink);
}
.page.proxies .group-pill-name {
  max-width: 140px;
  overflow: hidden;
  text-overflow: ellipsis;
}
.page.proxies .group-pill-count {
  font-size: max(var(--font-min), 10.5px);
  font-variant-numeric: tabular-nums;
  opacity: 0.68;
}

/* Test progress: a hairline along the bottom of the toolbar or group header. */
.page.proxies .test-progress-track {
  position: absolute;
  left: 0;
  right: 0;
  bottom: 0;
  height: 2px;
  overflow: hidden;
  background: var(--accent-soft);
  pointer-events: none;
}
.page.proxies .test-progress-fill {
  display: block;
  height: 100%;
  border-radius: 0 var(--radius-pill) var(--radius-pill) 0;
  background: var(--accent);
  transition: width var(--dur-base) var(--ease);
}

/* ───────────── Group card (flagship hairline-bordered surface) ───────────── */
.page.proxies .group {
  padding: 0;
  overflow: hidden;
  overflow: clip;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card);
  background: var(--surface);
  box-shadow: var(--card-shadow), var(--card-highlight);
}
.page.proxies .group.located {
  animation: proxy-locate 1.6s var(--ease) both;
}

.page.proxies .group-head {
  position: relative;
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 5px 10px 5px 6px;
  background: var(--surface);
}
.page.proxies .group.open .group-head {
  position: sticky;
  top: var(--toolbar-h, 0px);
  z-index: 3;
  border-bottom: 1px solid var(--separator);
  background: color-mix(in srgb, var(--surface) 97%, var(--bg));
}
.compact .page.proxies .group.open .group-head {
  top: calc(var(--safe-top) + var(--toolbar-h, 0px));
}
.page.proxies .group-toggle {
  display: flex;
  flex: 1;
  align-items: center;
  gap: 11px;
  min-width: 0;
  min-height: calc(46px - 2 * var(--tighten));
  padding: 4px 8px;
  border: 0;
  border-radius: var(--radius-control);
  background: transparent;
  color: inherit;
  text-align: left;
  transition: background var(--dur-fast) var(--ease);
}
/* Touch screens must not keep a sticky hover tint on the header. */
@media (hover: hover) {
  .page.proxies .group-toggle:hover {
    background: var(--hover);
  }
}
.page.proxies .group-toggle:active {
  background: var(--hover);
}
.page.proxies .group-head-icon {
  display: inline-grid;
  flex: none;
  place-items: center;
  width: 32px;
  height: 32px;
  overflow: hidden;
  border-radius: 10px;
  background: var(--control-track);
  color: var(--text-2);
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}
.page.proxies .group.open .group-head-icon {
  background: var(--accent-soft);
  color: var(--accent-ink);
}
.page.proxies .group-head-icon .group-icon {
  background: transparent;
  color: inherit;
}
.page.proxies .group-title {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}
.page.proxies .group-name {
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.page.proxies .group-name strong {
  min-width: 0;
  overflow: hidden;
  color: var(--text);
  font-size: var(--type-body);
  font-weight: 650;
  letter-spacing: -0.015em;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.page.proxies .group-name .tag {
  flex: none;
  height: 18px;
  padding: 0 6px;
  font-size: max(var(--font-min), 10.5px);
}
.page.proxies .tag.group-kind {
  background: var(--sunken);
  color: var(--text-2);
}
.page.proxies .group-count,
.page.proxies .group-health,
.page.proxies .group-tested {
  flex: none;
  color: var(--text-3);
  font-size: max(var(--font-min), 11.5px);
  font-variant-numeric: tabular-nums;
}
.page.proxies .group-count {
  padding: 1px 6px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  color: var(--text-3);
  font-size: max(var(--font-min), 11px);
  font-weight: 600;
}
.page.proxies .group-count + .group-health::before {
  content: none;
}
.page.proxies .group-delay + .group-tested::before {
  content: '· ';
}
.page.proxies .group-now {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  overflow: hidden;
  color: var(--text-2);
  font-size: var(--type-footnote);
  white-space: nowrap;
}
.page.proxies .group-now > .icon,
.page.proxies .group-now > .muted {
  flex: none;
  color: var(--text-3);
}
.page.proxies .group-now-name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
}
/* Compact: .chain-box is the inline-size container so @container (max-width: 299px) folds exit-first. */
.page.proxies .group-now .chain-box {
  flex: 1 1 0;
  min-width: 0;
}
.page.proxies .group-now .chain-exit {
  color: var(--text);
  font-weight: 580;
}
/* Phones keep the server name readable: the airport's leading 【TAG】 is dropped. */
.compact .page.proxies .group-now .chain-exit-prefix {
  display: none;
}
/* Desktop: generous room for group name while keeping exit-first ChainPath and latency crisp. */
.shell:not(.compact) .page.proxies .group-title {
  flex-direction: row;
  align-items: center;
  gap: 14px;
}
.shell:not(.compact) .page.proxies .group-name {
  flex: 0 1 auto;
  max-width: 52%;
}
/* Desktop: .group-now owns inline-size containment so right-aligned cues (cpu icon, 最近常用) sit flush beside the node name. */
.shell:not(.compact) .page.proxies .group-now {
  flex: 1 1 auto;
  justify-content: flex-end;
  container-type: inline-size;
}
.shell:not(.compact) .page.proxies .group-now .chain-box {
  display: inline-flex;
  flex: 0 1 auto;
  min-width: 0;
  max-width: 100%;
  container-type: normal;
}
@container main (max-width: 810px) {
  .page.proxies .group-tested {
    display: none;
  }
}
.compact .page.proxies .group-tested {
  display: none;
}

/* Latency capsule: refined tabular-nums semantic pills for group headers and node rows. */
.page.proxies .group-delay,
.page.proxies .node .delay {
  position: relative;
  display: inline-flex;
  flex: none;
  align-items: center;
  justify-content: center;
  min-width: 50px;
  height: 23px;
  padding: 0 8px;
  border: 1px solid transparent;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  color: var(--text-3);
  font-family: var(--font);
  font-size: max(var(--font-min), 11.5px);
  font-weight: 650;
  font-variant-numeric: tabular-nums;
  box-shadow: none;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}
.page.proxies .group-delay {
  min-width: 0;
  height: 22px;
  padding: 0 8px;
  font-size: max(var(--font-min), 11px);
}
.page.proxies :is(.group-delay, .node .delay).good {
  background: var(--good-soft);
  border-color: color-mix(in srgb, var(--good) 22%, transparent);
  color: var(--good-ink);
}
.page.proxies :is(.group-delay, .node .delay).fair {
  background: var(--fair-soft);
  border-color: color-mix(in srgb, var(--fair) 24%, transparent);
  color: var(--fair-ink);
}
.page.proxies :is(.group-delay, .node .delay):is(.poor, .fail) {
  background: var(--poor-soft);
  border-color: color-mix(in srgb, var(--poor) 24%, transparent);
  color: var(--poor-ink);
}
.page.proxies .node .delay.untested {
  min-width: 30px;
  width: 30px;
  padding: 0;
  border-color: transparent;
  background: transparent;
  color: var(--text-3);
}
.page.proxies .node button.delay:hover:not(:disabled) {
  border-color: color-mix(in srgb, currentColor 40%, transparent);
}
.page.proxies .node .delay.untested:hover:not(:disabled),
.page.proxies .node .delay.untested:focus-visible {
  background: var(--hover);
  border-color: var(--border);
  color: var(--accent-ink);
}
.page.proxies .node .delay:disabled {
  cursor: default;
}
.page.proxies .node .delay.untested:disabled {
  opacity: 0.4;
}
/* Desktop pointers: the idle star and an untested zap take no room. They float over the end of the
   name while the card is hovered or has keyboard focus (Tab still reaches them), so the name never
   moves. A favourite star, measured values and in-flight tests always show in their own place. */
@media (hover: hover) {
  .page.proxies .node-select {
    order: -1;
  }
  .page.proxies .node .node-fav:not(.active),
  .page.proxies .node .delay.untested:not(.busy) {
    z-index: 1;
    order: -1;
    opacity: 0;
    transition: opacity var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
  }
  /* A negative margin of the own width plus the row gap: no net width. */
  .page.proxies .node .node-fav:not(.active) {
    margin-left: -32px;
  }
  .page.proxies .node .delay.untested:not(.busy) {
    margin-left: -36px;
  }
  .page.proxies .node .node-fav:not(.active):has(~ .delay.untested:not(.busy)) {
    --node-cover-end: -32px;
    right: 32px;
  }
  .page.proxies .node:is(:hover, :has(:focus-visible)) .node-fav:not(.active),
  .page.proxies .node:is(:hover, :has(:focus-visible)) .delay.untested:not(.busy) {
    opacity: 1;
  }
  .page.proxies .node:is(:hover, :has(:focus-visible)) .delay.untested:not(.busy):disabled {
    opacity: 0.4;
  }
  /* The card's own background under the floating buttons; clicks beside them still pick the node. */
  .page.proxies .node .node-fav:not(.active)::before,
  .page.proxies .node .node-fav.active ~ .delay.untested:not(.busy)::before {
    content: '';
    position: absolute;
    z-index: -1;
    inset: calc((26px - var(--node-height)) / 2 + 2px) var(--node-cover-end, 0px) calc((26px - var(--node-height)) / 2 + 2px) -20px;
    background: linear-gradient(var(--node-tint, transparent), var(--node-tint, transparent)), var(--surface);
    -webkit-mask-image: linear-gradient(to right, transparent, #000 18px);
    mask-image: linear-gradient(to right, transparent, #000 18px);
    pointer-events: none;
  }
}

.page.proxies .group-pin,
.page.proxies .group-test,
.page.proxies .group-chevron {
  position: relative;
  display: inline-grid;
  flex: none;
  place-items: center;
  width: var(--icon-btn);
  height: var(--icon-btn);
  border-radius: var(--radius-control);
  color: var(--text-3);
}
.page.proxies .group-test:not(:disabled) {
  color: var(--accent-ink);
}
.page.proxies .group-pin {
  color: var(--text-3);
  opacity: 0.45;
  transition: opacity var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}
.page.proxies .group-pin:hover,
.page.proxies .group-pin:focus-visible {
  opacity: 1;
  color: var(--text-2);
}
.page.proxies .group-pin.active {
  opacity: 1;
  background: var(--accent-soft);
  color: var(--accent-ink);
}
@media (hover: hover) {
  .page.proxies .group-pin:not(.active) {
    opacity: 0.32;
  }
  .page.proxies .group-head:hover .group-pin:not(.active),
  .page.proxies .group-pin:focus-visible {
    opacity: 1;
  }
}
.page.proxies .group-chevron {
  width: 26px;
  cursor: pointer;
}
.page.proxies .group-head .chevron {
  color: var(--text-3);
  transition: transform var(--dur-base) var(--ease);
}
.page.proxies .group.open .group-head .chevron {
  transform: rotate(180deg);
}
.page.proxies .group-pill-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex: none;
}
.page.proxies .group-fastest,
.page.proxies .group-unfix,
.page.proxies .group-retest-failed {
  position: relative;
  flex: none;
  gap: 4px;
  min-height: 26px;
  padding: 0 9px;
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-pill);
  background: var(--surface-2);
  color: var(--text-2);
  font-size: var(--type-caption);
  font-weight: 580;
}
.page.proxies .group-fastest {
  background: color-mix(in srgb, var(--good) 8%, var(--surface-2));
  border-color: color-mix(in srgb, var(--good) 20%, transparent);
  color: var(--good-ink);
}
.page.proxies .group-retest-failed {
  background: color-mix(in srgb, var(--fair) 8%, var(--surface-2));
  border-color: color-mix(in srgb, var(--fair) 22%, transparent);
  color: var(--fair-ink);
}
.compact .page.proxies .node-more {
  width: 28px;
  height: 28px;
  min-width: 28px;
  min-height: 28px;
  color: var(--text-3);
}
.compact .page.proxies .node-more::after {
  content: '';
  position: absolute;
  inset: -8px -2px;
}
.mobile-node-sheet {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.mobile-node-action {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: 44px;
  padding: 8px 12px;
  border: 0;
  border-radius: var(--radius-control);
  background: transparent;
  color: var(--text);
  font-size: 14px;
  text-align: left;
  cursor: pointer;
}
.mobile-node-action:hover:not(:disabled) {
  background: var(--hover);
}
.mobile-node-action:disabled {
  opacity: 0.5;
  cursor: default;
}
.compact .page.proxies .group-head {
  display: block;
  padding: 4px 6px 4px 4px;
}
.compact .page.proxies .group-toggle {
  width: 100%;
  gap: 10px;
  min-height: 68px;
  padding: 8px;
}
.compact .page.proxies .group-head:has(.group-pill-actions) .group-toggle {
  min-height: 58px;
  padding-bottom: 4px;
}
.compact .page.proxies .group-head-icon {
  width: 34px;
  height: 34px;
}
.compact .page.proxies .group-title {
  gap: 6px;
}
.compact .page.proxies .group-name {
  min-height: 24px;
  padding-right: 92px;
}
.compact .page.proxies .group-head:not(:has(.group-pin)) .group-name {
  padding-right: 58px;
}
.compact .page.proxies .group-now {
  min-height: 24px;
  gap: 6px;
}
.compact .page.proxies .group-pin,
.compact .page.proxies .group-test,
.compact .page.proxies .group-chevron {
  position: absolute;
  top: 8px;
  z-index: 1;
  height: 32px;
  min-height: 32px;
}
.compact .page.proxies .group-chevron {
  right: 6px;
  width: 24px;
}
.compact .page.proxies .group-pin,
.compact .page.proxies .group-test {
  width: 32px;
  min-width: 32px;
}
.compact .page.proxies .group-test {
  right: 32px;
}
.compact .page.proxies .group-pin {
  right: 66px;
}
.compact .page.proxies .group-pin::after,
.compact .page.proxies .group-test::after {
  content: '';
  position: absolute;
  inset: -6px -2px -1px -2px;
}
.compact .page.proxies .group-pill-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
  margin: 2px 8px 4px 52px;
  padding: 6px 0 2px;
  border-top: 1px solid var(--separator);
}
.compact .page.proxies .group-pill-actions :is(.group-retest-failed, .group-fastest, .group-unfix) {
  position: relative;
  height: 26px;
  min-height: 26px;
  padding: 0 9px;
  font-size: max(var(--font-min), 11.5px);
  max-width: 100%;
  white-space: nowrap;
}
.compact .page.proxies .group-pill-actions :is(.group-retest-failed, .group-fastest, .group-unfix)::after {
  content: '';
  position: absolute;
  inset: -4px -2px;
}

/* ───────────── Nodes (strictly synced with ProxyNodeGrid NODE_ROW height) ───────────── */
.page.proxies .nodes {
  display: grid;
  /* Wide enough for a full name; narrow windows still keep two columns. */
  grid-template-columns: repeat(auto-fill, minmax(min(var(--node-min), 50% - var(--node-gap)), 1fr));
  padding: calc(12px - 2 * var(--tighten)) 14px calc(14px - 2 * var(--tighten));
  border: 0;
  background: transparent;
}
.page.proxies .nodes.list,
.compact .page.proxies .nodes:not(.dense) {
  grid-template-columns: minmax(0, 1fr);
  padding: 0 0 4px;
}
.compact .page.proxies .nodes.dense {
  grid-template-columns: repeat(2, minmax(0, 1fr));
  padding: 10px;
}
.page.proxies .node-grid-header {
  padding-top: 2px;
}
.page.proxies .nodes.list > .node-grid-header,
.compact .page.proxies .nodes:not(.dense) > .node-grid-header {
  padding: 10px 16px 6px;
}

.page.proxies .node {
  position: relative;
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  padding: 0 10px 0 13px;
  border: 1px solid var(--card-border-subtle);
  border-radius: 12px;
  background: var(--surface);
  box-shadow: none;
  cursor: pointer;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease);
}
.page.proxies .node.locked {
  cursor: default;
}
@media (hover: hover) {
  .page.proxies .node:hover:not(.selected):not(.locked) {
    background: var(--surface);
    border-color: var(--border-input);
    box-shadow: var(--shadow-sm);
  }
}
.page.proxies .node.selected {
  --node-tint: color-mix(in srgb, var(--accent-soft) 72%, var(--surface));
  background: var(--node-tint);
  border-color: color-mix(in srgb, var(--accent) 46%, transparent);
  box-shadow: none;
}
.page.proxies .node.selected::before {
  content: '';
  position: absolute;
  left: 0;
  top: 10px;
  bottom: 10px;
  width: 3px;
  border-radius: 0 3px 3px 0;
  background: var(--accent);
}
.page.proxies .node.located {
  animation: proxy-locate 1.6s var(--ease) both;
}
.page.proxies .node.failed-node:not(.selected) .node-name {
  color: var(--text-3);
}
.page.proxies .node.switching {
  background: color-mix(in srgb, var(--accent-soft) 55%, var(--surface-2));
  border-color: var(--accent-border);
}
.page.proxies .node.auto-hidden-node {
  opacity: 0.6;
  border-color: var(--separator);
}

/* List rows (phones, desktop 列表): flush rows with an inset hairline. */
.page.proxies .nodes.list .node,
.compact .page.proxies .nodes:not(.dense) .node {
  padding: 0 12px 0 16px;
  border: 0;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  transform: none;
}
@media (hover: hover) {
  .page.proxies .nodes.list .node:hover:not(.selected):not(.locked) {
    --node-tint: var(--hover);
    background: var(--node-tint);
    box-shadow: none;
    transform: none;
  }
}
.page.proxies .nodes.list .node + .node::after,
.compact .page.proxies .nodes:not(.dense) .node + .node::after {
  content: '';
  position: absolute;
  top: 0;
  left: 16px;
  right: 0;
  height: 0.5px;
  background: var(--separator);
}
.page.proxies .nodes.list .node.selected,
.compact .page.proxies .nodes:not(.dense) .node.selected {
  --node-tint: var(--accent-tint);
  background: var(--node-tint);
  box-shadow: none;
}
.page.proxies .nodes.list .node.selected::before,
.compact .page.proxies .nodes:not(.dense) .node.selected::before {
  top: 8px;
  bottom: 8px;
}
.compact .page.proxies .nodes:not(.dense) .node:active:not(.locked) {
  background: var(--hover);
}

.page.proxies .node-select {
  display: flex;
  flex: 1;
  flex-direction: column;
  align-items: flex-start;
  justify-content: center;
  gap: 2px;
  align-self: stretch;
  min-width: 0;
  padding: 0;
  border: 0;
  background: transparent;
  color: inherit;
  text-align: left;
}
.page.proxies .node.locked .node-select {
  cursor: default;
}
.page.proxies .nodes.list .node-select {
  flex-direction: row;
  align-items: center;
  justify-content: flex-start;
  gap: 16px;
}
/* The head gives way first, so a name that does not fit loses its middle and keeps its number. */
.page.proxies .node-name {
  display: flex;
  align-items: baseline;
  max-width: 100%;
  overflow: hidden;
  color: var(--text);
  font-size: var(--type-secondary);
  font-weight: 540;
  line-height: 1.3;
  white-space: nowrap;
}
.page.proxies .node-name::before,
.page.proxies .node-name::after {
  content: none;
}
.page.proxies :is(.node-name-head, .node-name-tail) {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: pre;
}
.page.proxies .node-name-tail {
  flex: none;
  max-width: 75%;
}
.compact .page.proxies .nodes:not(.dense) .node-name {
  font-size: var(--type-body);
  font-weight: 460;
}
.page.proxies .nodes.list .node-name {
  flex: 1 1 0;
  min-width: 0;
}
.page.proxies .node.selected .node-name {
  color: var(--accent-ink);
  font-weight: 640;
}
.page.proxies .node-prefix {
  color: var(--text-3);
  font-weight: 400;
}
.page.proxies .node-check {
  display: inline-block;
  flex: none;
  margin-right: 5px;
  color: var(--accent);
  vertical-align: -2px;
}
.page.proxies .node-rank {
  display: inline-grid;
  place-items: center;
  min-width: 18px;
  height: 18px;
  margin-right: 6px;
  padding: 0 4px;
  border-radius: 5px;
  background: color-mix(in srgb, var(--text) 7%, transparent);
  color: var(--text-3);
  font-size: max(var(--font-min), 10.5px);
  font-weight: 600;
  vertical-align: 1px;
}
.page.proxies .node.selected .node-rank {
  background: var(--accent);
  color: var(--on-accent);
}
.page.proxies .node.failed-node .node-rank {
  color: var(--poor-ink);
}
.page.proxies .node-meta {
  display: block;
  max-width: 100%;
  min-width: 0;
  overflow: hidden;
  color: var(--text-3);
  font-size: var(--type-caption);
  line-height: 1.3;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.page.proxies .nodes.list .node-meta {
  flex: 0 1 260px;
  text-align: right;
}
.page.proxies .node-meta .node-type {
  display: inline;
  padding: 0;
  background: transparent;
  color: var(--text-2);
  font-size: inherit;
  font-weight: 540;
}
.page.proxies .node-meta .node-type:empty {
  display: none;
}
.page.proxies .node-type.strategy {
  color: var(--accent-ink);
}
.page.proxies .node-tag::before {
  content: '·';
  margin: 0 5px;
  color: var(--text-4);
}
.page.proxies .node-meta > .node-tag:first-child::before {
  content: none;
  margin: 0;
}
.page.proxies .node-tag.chained {
  background: transparent;
  color: var(--fair-ink);
  font-weight: 560;
}
.page.proxies .node-via-target {
  margin-left: 5px;
  color: var(--text-2);
}
.page.proxies .node-via-inline {
  min-width: 0;
  margin-left: 6px;
  overflow: hidden;
  text-overflow: ellipsis;
  color: var(--text-3);
  font-size: var(--type-caption);
}

/* Phone two-column grid: compact tiles with two-line names. */
.compact .page.proxies .nodes.dense .node {
  gap: 3px;
  padding: 0 7px 0 10px;
  border-radius: 13px;
}
.compact .page.proxies .nodes.dense .node-name {
  flex-wrap: wrap;
  max-height: 2.5em;
  font-size: var(--type-footnote);
  line-height: 1.25;
}
.compact .page.proxies .nodes.dense :is(.node-name-head, .node-name-tail, .node-via-inline) {
  max-width: 100%;
}
.compact .page.proxies .nodes.dense .delay {
  min-width: 0;
  height: 22px;
  padding: 0 6px;
  font-size: max(var(--font-min), 11px);
}

/* Row accessories: favourite star, insecure mark, nested-group link, switching state. */
.page.proxies .node-fav,
.page.proxies .node-insecure,
.page.proxies .node-open-auto {
  position: relative;
  flex: none;
  width: 26px;
  height: 26px;
  border-radius: 7px;
  color: var(--text-3);
}
.page.proxies .node-fav {
  transition: color var(--dur-fast) var(--ease), opacity var(--dur-fast) var(--ease);
}
.page.proxies .node-fav:hover,
.page.proxies .node-fav.active {
  color: var(--fair-ink);
}
.page.proxies .node-insecure {
  width: 24px;
  height: 24px;
  color: var(--fair-ink);
}
@media (hover: none) {
  .page.proxies .node-fav {
    opacity: 0.42;
  }
  .page.proxies .node-fav.active {
    opacity: 1;
  }
}
/* Compact mobile touch targets: comfortable >=44px effective tap hit areas without breaking row height. */
.compact .page.proxies .node-fav {
  width: 32px;
  height: 32px;
  min-width: 32px;
  min-height: 32px;
}
.compact .page.proxies .node-fav::after {
  content: '';
  position: absolute;
  inset: -6px -4px;
}
.compact .page.proxies .node-insecure {
  width: 28px;
  height: 28px;
  min-width: 28px;
  min-height: 28px;
}
.compact .page.proxies .node-insecure::after {
  content: '';
  position: absolute;
  inset: -8px -4px;
}
.compact .page.proxies .node-open-auto {
  width: 32px;
  height: 32px;
  min-width: 32px;
  min-height: 32px;
}
.compact .page.proxies .node-open-auto::after {
  content: '';
  position: absolute;
  inset: -6px -4px;
}
.compact .page.proxies .node .delay {
  min-height: 28px;
}
.compact .page.proxies .node .delay::after {
  content: '';
  position: absolute;
  inset: -8px -2px;
}
/* Two-column tiles are narrow: accessories stay compact visually while keeping accessible tap area. */
.compact .page.proxies .nodes.dense .node-fav,
.compact .page.proxies .nodes.dense .node-open-auto {
  width: 26px;
  height: 26px;
  min-width: 26px;
  min-height: 26px;
}
.compact .page.proxies .nodes.dense .node-fav::after,
.compact .page.proxies .nodes.dense .node-open-auto::after {
  inset: -9px -4px;
}
.page.proxies .node-switching-state {
  display: inline-flex;
  flex: none;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: var(--radius-pill);
  background: var(--accent-soft);
  color: var(--accent-ink);
  font-size: max(var(--font-min), 11px);
  font-weight: 600;
}

/* ───────────── Group extras: strategy hint, quota, hidden-failed note ───────────── */
.page.proxies .group-strategy {
  grid-column: 1 / -1;
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
  color: var(--text-3);
  font-size: var(--type-caption);
}
.page.proxies .group-strategy .icon {
  flex: none;
}
.page.proxies .group-quota {
  grid-column: 1 / -1;
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 10px 12px;
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-control);
  background: var(--surface-2);
  color: var(--text-3);
  font-size: var(--type-caption);
}
.page.proxies .group-quota-usage {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}
.page.proxies .group-quota-usage .usage-bar {
  flex: 1 1 auto;
  min-width: 48px;
  height: 6px;
}
.page.proxies .group-quota-figure {
  flex: none;
  color: var(--text-2);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.page.proxies .group-quota-pct {
  flex: none;
  min-width: 3.2em;
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.page.proxies .group-quota-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  min-width: 0;
}
.page.proxies .group-quota .group-info-item {
  max-width: 100%;
  padding: 2px 8px;
  overflow: hidden;
  border-radius: var(--radius-pill);
  background: color-mix(in srgb, var(--text) 6%, transparent);
  color: var(--text-2);
  text-overflow: ellipsis;
  white-space: nowrap;
}
.page.proxies .group-empty-filter {
  grid-column: 1 / -1;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 16px;
}

@keyframes proxy-locate {
  0%,
  45% {
    box-shadow: inset 0 0 0 2px var(--accent);
    background: color-mix(in srgb, var(--accent) 14%, var(--surface));
  }
}

@media (prefers-reduced-motion: reduce) {
  .page.proxies .group.located,
  .page.proxies .node.located {
    animation: none;
    box-shadow: inset 0 0 0 2px var(--accent);
  }
  .page.proxies .node:hover:not(.selected):not(.locked) {
    transform: none;
  }
  :is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-chip,
  :is(.page.proxies, .proxy-filter-drawer.sheet) .proxy-quick-reset,
  .page.proxies .node,
  .page.proxies .node .node-fav,
  .page.proxies .node .delay,
  .page.proxies .group-pill,
  .page.proxies .test-progress-fill,
  .page.proxies .group-head .chevron {
    transition: none;
  }
}
</style>
