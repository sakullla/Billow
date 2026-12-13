<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import ChainPath from './ChainPath.vue'
import EmptyState from './EmptyState.vue'
import GroupIcon from './GroupIcon.vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import {
  autoTypeLabel,
  canPickNode,
  compareText,
  delayText,
  delayTone,
  effectiveGroupDelay,
  isSmartGroup,
  groupTypeLabel,
  isInfoNode,
  protocolLabel,
  resolveChain,
  splitNodePrefix,
} from '../lib/format'
import { tr } from '../lib/i18n'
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
import { useStore } from '../lib/store'
import { vDragScroll } from '../lib/ui/dragScroll'
import { useVirtualList } from '../lib/ui/virtual'
import type { NodeGroup, NodeItem } from '../lib/types'

const BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE'])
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
const MAX_PROTOCOL_FILTERS = 6
const PICKER_SORT_KEY = 'billow:node-picker-sort'
const PICKER_HIDE_FAILED_KEY = 'billow:node-picker-hide-failed'

type PickerSort = ProxyNodeSort
const SORT_OPTIONS: { id: PickerSort; label: string }[] = [
  { id: 'default', get label() { return tr('默认') } },
  { id: 'delay', get label() { return tr('延迟') } },
  { id: 'name', get label() { return tr('名称') } },
]

function readSortPref(): PickerSort {
  try {
    const raw = localStorage.getItem(PICKER_SORT_KEY)
    if (!raw) return 'default'
    const parsed = JSON.parse(raw)
    if (parsed === 'delay' || parsed === 'name') return parsed
    return 'default'
  } catch {
    return 'default'
  }
}

function writeSortPref(value: PickerSort) {
  try {
    localStorage.setItem(PICKER_SORT_KEY, JSON.stringify(value))
  } catch {
    // Storage unavailable; keep in-memory state.
  }
}

function readBoolPref(key: string, fallback: boolean): boolean {
  try {
    const raw = localStorage.getItem(key)
    if (raw === null) return fallback
    const parsed = JSON.parse(raw)
    return typeof parsed === 'boolean' ? parsed : fallback
  } catch {
    return fallback
  }
}

function writeBoolPref(key: string, value: boolean) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch {
    // Storage unavailable; keep in-memory state.
  }
}

const props = withDefaults(
  defineProps<{
    open?: boolean
    group: NodeGroup | null
    compact?: boolean
  }>(),
  { open: true },
)
const emit = defineEmits<{ close: [] }>()

const store = useStore()
const snap = computed(() => store.snapshot.value)
const modalOpen = computed(() => props.open && Boolean(props.group))

const query = ref('')
const activeProtocol = ref<string | null>(null)
const activeRegion = ref<NodeRegionId | null>(null)
const favoritesOnly = ref(false)
const mobileFiltersOpen = ref(false)
const sortMode = ref<PickerSort>(readSortPref())
const hideFailed = ref<boolean>(readBoolPref(PICKER_HIDE_FAILED_KEY, false))
const switchingNode = ref<string | null>(null)
const unfixing = ref(false)
const failedNode = ref<{ name: string; reason: string } | null>(null)
const listEl = ref<HTMLElement | null>(null)
const rowHeight = ref(56)
let openScrollRaf: number | null = null

watch(sortMode, (value) => writeSortPref(value))
watch(hideFailed, (value) => writeBoolPref(PICKER_HIDE_FAILED_KEY, value))

watch(
  () => [props.open, props.group?.name] as const,
  ([isOpen], prev) => {
    if (isOpen || (prev && prev[1] !== props.group?.name)) {
      query.value = ''
      activeProtocol.value = null
      activeRegion.value = null
      favoritesOnly.value = false
      mobileFiltersOpen.value = false
      switchingNode.value = null
      unfixing.value = false
      failedNode.value = null
    }
  },
)

onBeforeUnmount(() => {
  if (openScrollRaf !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(openScrollRaf)
    openScrollRaf = null
  }
})

/**
 * Long groups open with the active row in view. Scrolling (not focusing) keeps touch
 * screens from popping the keyboard or painting a focus ring (R4).
 */
watch(
  modalOpen,
  async (isOpen) => {
    if (!isOpen) return
    await nextTick()
    const group = props.group
    const activeName = group?.fixed || group?.now
    if (!activeName || query.value) return
    const run = () => {
      openScrollRaf = null
      const container = listEl.value
      const scroller = container?.closest<HTMLElement>('.modal-body')
      if (!container || !scroller) return
      const activeIndex = rowModels.value.findIndex((item) => item.node.name === activeName)
      if (activeIndex < 0) return
      if (windowed.value) {
        const listTop = container.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop - scroller.clientTop
        const head = scroller.querySelector<HTMLElement>('.node-picker-head')
        const targetTop = Math.max(0, listTop + activeIndex * rowHeight.value - (scroller.clientHeight - (head?.offsetHeight ?? 0)) / 2)
        scroller.scrollTop = targetTop
        vlist.measure(scroller, listTop)
        return
      }
      const row = container.querySelector<HTMLElement>(
        `[data-picker-node="${CSS.escape(activeName)}"]`,
      )
      if (!row) return
      const head = scroller.querySelector<HTMLElement>('.node-picker-head')
      const view = scroller.getBoundingClientRect()
      const rect = row.getBoundingClientRect()
      const top = view.top + (head?.offsetHeight ?? 0)
      if (rect.top >= top && rect.bottom <= view.bottom) return
      row.scrollIntoView({ block: 'center' })
    }
    if (typeof requestAnimationFrame === 'function') {
      if (openScrollRaf !== null) cancelAnimationFrame(openScrollRaf)
      openScrollRaf = requestAnimationFrame(run)
    } else {
      run()
    }
  },
  { flush: 'post' },
)

const isSwitching = computed(
  () =>
    switchingNode.value !== null ||
    unfixing.value ||
    Boolean(props.group && store.busy[`select:${props.group.name}`]),
)
const offlineAutoGroup = computed(() => Boolean(props.group) && !snap.value.kernel_running && props.group!.kind !== 'manual')
const rowDisabled = computed(() => isSwitching.value || offlineAutoGroup.value)

const catalogByName = computed(() => new Map(snap.value.node_catalog.map((item) => [item.name, item])))
const groupNames = computed(() => new Set(snap.value.node_catalog.map((item) => item.name)))

function nestedGroupOf(node: NodeItem): NodeGroup | null {
  return catalogByName.value.get(node.name) ?? null
}

function viaOf(node: NodeItem): string {
  if (isSmartGroup(nestedGroupOf(node))) return ''
  const chain = resolveChain(node.name, snap.value.node_catalog)
  return chain[chain.length - 1] ?? catalogByName.value.get(node.name)?.now ?? ''
}

function tagLabel(node: NodeItem, tag: string): string {
  if (tag === 'chained') {
    return node.dialer_proxy ? tr('链式 · {0}', { 0: node.dialer_proxy }) : tr('链式')
  }
  return tag
}

const currentHops = computed(() => {
  const group = props.group
  if (!group) return []
  const chain = resolveChain(group.name, snap.value.node_catalog)
  return chain.length ? chain : group.now ? [group.now] : []
})

const currentDelay = computed(() => {
  const none = { text: '—', tone: 'none' }
  const group = props.group
  if (!group || !snap.value.connected) return none
  const state = effectiveGroupDelay(group, snap.value.node_catalog, store.testResults.value)
  if (!state.target || (!state.failed && state.delay == null)) return none
  return { text: delayText(state.delay, state.failed), tone: delayTone(state.delay, state.failed) }
})

const subtitle = computed(() => {
  const group = props.group
  if (!group) return ''
  if (group.fixed) return tr('当前已固定为 {0}。', { 0: group.fixed })
  if (group.kind !== 'manual') return tr('点选后固定使用该节点，可随时恢复自动')
  return tr('选择后立即切换，无需离开首页')
})

function nodeState(node: NodeItem): { delay: number | null; failed: boolean } {
  const live = store.testResults.value[node.name]
  return live ? { delay: live.delay, failed: live.failed } : { delay: node.delay_ms, failed: node.failed }
}

function isSelected(node: NodeItem): boolean {
  return node.selected || props.group?.now === node.name
}

const queryTokens = computed(() => splitQueryTokens(query.value))

function nameParts(name: string) {
  const { prefix, rest } = splitNodePrefix(name)
  return { prefix: prefix ? highlightTokens(prefix, query.value) : [], rest: highlightTokens(rest, query.value) }
}

const failedNodeCount = computed(() => {
  const group = props.group
  if (!group) return 0
  let count = 0
  for (const node of group.nodes) {
    if (!node.selected && isInfoNode(node.name)) continue
    if (nodeState(node).failed) count += 1
  }
  return count
})

const groupFavorites = computed<ReadonlySet<string>>(() =>
  props.group ? store.groupFavorites(props.group.name) : new Set(),
)

const favoriteCount = computed(() => {
  const group = props.group
  if (!group || groupFavorites.value.size === 0) return 0
  let count = 0
  for (const node of group.nodes) {
    if (!node.selected && isInfoNode(node.name)) continue
    if (groupFavorites.value.has(node.name)) count += 1
  }
  return count
})

function isFilterableProxyNode(node: NodeItem): boolean {
  return (
    !nestedGroupOf(node) &&
    !BUILTIN_POLICIES.has(node.name.toUpperCase()) &&
    !isInfoNode(node.name)
  )
}

const protocolFilters = computed<{ label: string; count: number }[]>(() => {
  const group = props.group
  if (!group) return []
  const counts = new Map<string, number>()
  for (const node of group.nodes) {
    if (!isFilterableProxyNode(node)) continue
    const rawType = node.node_type.trim().toLowerCase()
    if (!rawType || NON_PROTOCOL_TYPES.has(rawType)) continue
    const label = protocolLabel(node.node_type).trim()
    if (label) counts.set(label, (counts.get(label) ?? 0) + 1)
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || compareText(a[0], b[0]))
    .slice(0, MAX_PROTOCOL_FILTERS)
    .map(([label, count]) => ({ label, count }))
})

const regionFilters = computed<NodeRegionCount[]>(() => {
  const group = props.group
  if (!group) return []
  const names: string[] = []
  for (const node of group.nodes) {
    if (!isFilterableProxyNode(node)) continue
    names.push(node.name)
  }
  return collectNodeRegions(names)
})

watch(protocolFilters, (items) => {
  if (activeProtocol.value && !items.some((item) => item.label === activeProtocol.value)) {
    activeProtocol.value = null
  }
})

watch(regionFilters, (items) => {
  if (activeRegion.value && !items.some((item) => item.id === activeRegion.value)) {
    activeRegion.value = null
  }
})

watch(favoriteCount, (count) => {
  if (count === 0 && favoritesOnly.value) {
    favoritesOnly.value = false
  }
})

function toggleProtocolFilter(label: string) {
  activeProtocol.value = activeProtocol.value === label ? null : label
}

function toggleRegionFilter(id: NodeRegionId) {
  activeRegion.value = activeRegion.value === id ? null : id
}

function toggleFavorite(node: NodeItem) {
  const group = props.group
  if (!group || isSwitching.value) return
  store.toggleFavoriteNode(group.name, node.name)
}

const hasActiveFilter = computed(
  () =>
    queryTokens.value.length > 0 ||
    Boolean(activeProtocol.value) ||
    Boolean(activeRegion.value) ||
    (favoritesOnly.value && favoriteCount.value > 0) ||
    (hideFailed.value && failedNodeCount.value > 0),
)

function resetFilters() {
  query.value = ''
  activeProtocol.value = null
  activeRegion.value = null
  favoritesOnly.value = false
  hideFailed.value = false
}

function canTestNode(node: NodeItem): boolean {
  if (nestedGroupOf(node)) return false
  if (BUILTIN_POLICIES.has(node.name.toUpperCase()) || isInfoNode(node.name)) return false
  return true
}

/** Freeze delay sort order and hidden-failed set while a latency test runs so rows stay steady under pointer/touch (R3). */
const frozenOrder = ref<ReadonlyMap<string, number> | null>(null)
const frozenFailedNames = ref<ReadonlySet<string> | null>(null)

function captureFrozenTestState() {
  const group = props.group
  if (!group) return
  const currentOrder = sortProxyNodes(group.nodes, {
    sort: sortMode.value,
    favorites: groupFavorites.value,
    getDelayState: (node) => {
      const state = nodeState(node)
      return { delay_ms: state.delay, failed: state.failed }
    },
  })
  frozenOrder.value = buildFrozenNodeOrder(currentOrder)
  const failed = new Set<string>()
  for (const node of group.nodes) {
    if (nodeState(node).failed) failed.add(node.name)
  }
  frozenFailedNames.value = failed
}

watch(
  [() => store.testing.value, modalOpen, () => props.group?.name] as const,
  ([isTesting, isOpen]) => {
    if (isTesting && isOpen) {
      captureFrozenTestState()
    } else if (!isTesting) {
      frozenOrder.value = null
      frozenFailedNames.value = null
    }
  },
  { immediate: true },
)

watch(sortMode, (nextSort) => {
  if (store.testing.value && modalOpen.value && nextSort === 'delay') {
    captureFrozenTestState()
    return
  }
  if (frozenOrder.value) frozenOrder.value = null
})

watch(hideFailed, (next) => {
  if (!store.testing.value) return
  if (!next) {
    frozenFailedNames.value = null
    return
  }
  const failed = new Set<string>()
  for (const node of props.group?.nodes ?? []) {
    if (nodeState(node).failed) failed.add(node.name)
  }
  frozenFailedNames.value = failed
})

function isHiddenByFailed(node: NodeItem): boolean {
  if (node.selected) return false
  if (store.testing.value && frozenFailedNames.value) {
    return frozenFailedNames.value.has(node.name)
  }
  return nodeState(node).failed
}

const filteredResult = computed(() => {
  const group = props.group
  if (!group) return { nodes: [] as NodeItem[], hiddenFailedMatched: 0 }
  const tokens = queryTokens.value
  const favs = groupFavorites.value
  let hiddenFailedMatched = 0
  const matched = group.nodes.filter((node) => {
    if (!tokens.length && !node.selected && isInfoNode(node.name)) return false
    if (activeProtocol.value) {
      if (!isFilterableProxyNode(node) || protocolLabel(node.node_type).trim() !== activeProtocol.value) {
        return false
      }
    }
    if (activeRegion.value) {
      if (!isFilterableProxyNode(node) || !matchesNodeRegion(node.name, activeRegion.value)) {
        return false
      }
    }
    if (favoritesOnly.value && favoriteCount.value > 0 && !favs.has(node.name)) {
      return false
    }
    if (tokens.length) {
      const haystack = [
        node.name,
        node.node_type,
        protocolLabel(node.node_type),
        node.dialer_proxy ?? '',
        viaOf(node),
        ...node.tags,
        ...node.tags.map((tag) => tagLabel(node, tag)),
      ].join(' ')
      if (!matchesTokens(haystack, tokens)) return false
    }
    if (hideFailed.value && (failedNodeCount.value > 0 || (frozenFailedNames.value?.size ?? 0) > 0) && isHiddenByFailed(node)) {
      hiddenFailedMatched += 1
      return false
    }
    return true
  })
  const sorted = sortProxyNodes(matched, {
    sort: sortMode.value,
    favorites: favs,
    frozenOrder: frozenOrder.value,
    getDelayState: (node) => {
      const state = nodeState(node)
      return { delay_ms: state.delay, failed: state.failed }
    },
  })
  return { nodes: sorted, hiddenFailedMatched }
})

const filteredNodes = computed(() => filteredResult.value.nodes)
const hiddenFailedByFilterCount = computed(() => filteredResult.value.hiddenFailedMatched)

interface PickerRowTag {
  key: string
  label: string
  udp: boolean
  chained: boolean
}

interface PickerRowModel {
  node: NodeItem
  index: number
  selected: boolean
  fixed: boolean
  favorited: boolean
  prefix: HighlightPart[]
  rest: HighlightPart[]
  nestedGroup: NodeGroup | null
  nestedLabel: string
  nestedSmart: boolean
  via: string
  protocol: string
  tags: PickerRowTag[]
  canTest: boolean
  delayLabel: string
  tone: string
  testing: boolean
}

/** Precomputed row view-models keep large-group rendering and virtualization free of repeated template work (R4). */
const rowModels = computed<PickerRowModel[]>(() => {
  const group = props.group
  if (!group) return []
  const favs = groupFavorites.value
  const pending = store.pendingTests.value
  return filteredNodes.value.map((node, index) => {
    const parts = nameParts(node.name)
    const nested = nestedGroupOf(node)
    const state = nodeState(node)
    const tags: PickerRowTag[] = node.tags.map((tag) => ({
      key: tag,
      label: tagLabel(node, tag),
      udp: tag === 'UDP',
      chained: tag === 'chained',
    }))
    if (node.dialer_proxy && !node.tags.includes('chained')) {
      tags.push({
        key: 'dialer-fallback',
        label: tr('链式 · {0}', { 0: node.dialer_proxy }),
        udp: false,
        chained: true,
      })
    }
    return {
      node,
      index,
      selected: isSelected(node),
      fixed: group.fixed === node.name,
      favorited: favs.has(node.name),
      prefix: parts.prefix,
      rest: parts.rest,
      nestedGroup: nested,
      nestedLabel: nested ? groupTypeLabel(nested) : '',
      nestedSmart: nested ? isSmartGroup(nested) : false,
      via: nested ? viaOf(node) : '',
      protocol: protocolLabel(node.node_type),
      tags,
      canTest: canTestNode(node),
      delayLabel: delayText(state.delay, state.failed),
      tone: delayTone(state.delay, state.failed),
      testing: pending.has(node.name),
    }
  })
})

const VIRTUAL_THRESHOLD = 40
const windowed = computed(() => rowModels.value.length > VIRTUAL_THRESHOLD)
const vlist = useVirtualList(computed(() => rowModels.value.length), () => rowHeight.value, 6)
const visibleRows = computed(() =>
  windowed.value ? rowModels.value.slice(vlist.window.value.start, vlist.window.value.end) : rowModels.value,
)

let lastContentTop = 0
let activeScroller: HTMLElement | null = null

watch(
  [modalOpen, listEl, windowed, () => rowModels.value.length],
  ([isOpen, container, isWindowed], _, onCleanup) => {
    if (!isOpen || !container || !isWindowed) {
      activeScroller = null
      return
    }
    const scroller = container.closest<HTMLElement>('.modal-body')
    if (!scroller) return
    activeScroller = scroller
    const syncScroll = () => vlist.measure(scroller, lastContentTop)
    const measure = () => {
      const item = container.querySelector<HTMLElement>('.node-picker-item')
      const measuredHeight = item?.getBoundingClientRect().height
      if (measuredHeight && measuredHeight > 20) {
        rowHeight.value = Math.round(measuredHeight) + 2
      }
      const top = container.getBoundingClientRect().top - scroller.getBoundingClientRect().top
      lastContentTop = scroller.scrollTop + top - scroller.clientTop
      syncScroll()
    }
    measure()
    scroller.addEventListener('scroll', syncScroll, { passive: true })
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure)
    observer?.observe(scroller)
    observer?.observe(container)
    onCleanup(() => {
      observer?.disconnect()
      scroller.removeEventListener('scroll', syncScroll)
      if (activeScroller === scroller) activeScroller = null
    })
  },
  { flush: 'post' },
)

watch([query, activeProtocol, activeRegion, favoritesOnly, hideFailed, sortMode, () => props.group?.name], () => {
  vlist.reset(activeScroller)
})

const secondaryFilterCount = computed(
  () => Number(Boolean(activeRegion.value)) + Number(Boolean(activeProtocol.value)),
)
const activeRegionMeta = computed(() =>
  activeRegion.value ? (regionFilters.value.find((item) => item.id === activeRegion.value) ?? null) : null,
)
const showMobileSecondaryFilters = computed(() => !props.compact || mobileFiltersOpen.value)

function onChipRowWheel(event: WheelEvent) {
  const el = event.currentTarget as HTMLElement | null
  if (!el || el.scrollWidth <= el.clientWidth) return
  if (Math.abs(event.deltaY) > Math.abs(event.deltaX) && event.deltaY !== 0) {
    el.scrollLeft += event.deltaY
    event.preventDefault()
  }
}

const fastestCandidate = computed<{ node: NodeItem; delay: number } | null>(() => {
  const group = props.group
  if (!group || !canPickNode(group) || !snap.value.kernel_running) return null
  let best: { node: NodeItem; delay: number } | null = null
  for (const node of group.nodes) {
    if (groupNames.value.has(node.name)) continue
    if (BUILTIN_POLICIES.has(node.name.toUpperCase()) || isInfoNode(node.name)) continue
    const state = nodeState(node)
    if (state.failed || state.delay == null || state.delay <= 0) continue
    if (!best || state.delay < best.delay) {
      best = { node, delay: state.delay }
    }
  }
  if (!best) return null
  if (group.kind === 'manual' ? isSelected(best.node) : group.fixed === best.node.name || (!group.fixed && isSelected(best.node))) {
    return null
  }
  return best
})

const testingGroup = computed(
  () => Boolean(props.group) && (store.activeTest.value?.group === props.group!.name || Boolean(store.busy[`test:${props.group!.name}`])),
)
const testDisabled = computed(() => !snap.value.kernel_running || store.testing.value || isSwitching.value)
const unfixDisabled = computed(() => !snap.value.kernel_running || isSwitching.value)

function requestClose() {
  if (isSwitching.value) return
  emit('close')
}

function initialFocus(): HTMLElement | null | undefined {
  const group = props.group
  if (!group) return undefined
  if (typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true) {
    return undefined
  }
  const activeName = group.fixed || group.now || filteredNodes.value[0]?.name
  if (!activeName) return undefined
  return document.querySelector<HTMLElement>(`[data-picker-node="${CSS.escape(activeName)}"]`)
}

async function pickNode(node: NodeItem, fastestDelay?: number) {
  const group = props.group
  if (!group || !canPickNode(group) || isSwitching.value || offlineAutoGroup.value) return
  const alreadyNoop = group.kind === 'manual' ? isSelected(node) : group.fixed === node.name
  if (alreadyNoop) {
    failedNode.value = null
    emit('close')
    return
  }

  switchingNode.value = node.name
  failedNode.value = null
  const beforeFailure = snap.value.failure
  const beforeNodesError = snap.value.nodes_error
  try {
    const result = await store.selectNode(group.name, node.name)
    const afterGroup = result?.node_catalog.find((item) => item.name === group.name)
    const afterNode = afterGroup?.nodes.find((item) => item.name === node.name)
    const targetActive = Boolean(
      afterGroup &&
        (group.kind === 'manual'
          ? afterGroup.now === node.name || afterNode?.selected
          : afterGroup.fixed === node.name || afterGroup.now === node.name || afterNode?.selected),
    )
    const newErr =
      (result?.nodes_error && result.nodes_error !== beforeNodesError ? result.nodes_error : null) ||
      (result?.failure && result.failure !== beforeFailure ? result.failure : null)

    if (result && !newErr && targetActive) {
      failedNode.value = null
      if (fastestDelay != null) {
        store.toast(tr('已切至最快节点：{0} ({1})', { 0: node.name, 1: delayText(fastestDelay, false) }), 'success')
      }
      emit('close')
      return
    }
    const reason =
      newErr ||
      result?.nodes_error ||
      result?.failure ||
      result?.notice ||
      store.lastRunError.value ||
      tr('节点切换失败')
    failedNode.value = { name: node.name, reason }
  } finally {
    switchingNode.value = null
  }
}

function pickFastest() {
  const best = fastestCandidate.value
  if (!best) return
  void pickNode(best.node, best.delay)
}

async function unfix() {
  const group = props.group
  if (!group || !group.fixed || unfixDisabled.value) return
  unfixing.value = true
  failedNode.value = null
  const beforeFailure = snap.value.failure
  const beforeNodesError = snap.value.nodes_error
  try {
    const result = await store.unfixGroup(group.name)
    const afterGroup = result?.node_catalog.find((item) => item.name === group.name)
    const newErr =
      (result?.nodes_error && result.nodes_error !== beforeNodesError ? result.nodes_error : null) ||
      (result?.failure && result.failure !== beforeFailure ? result.failure : null)
    if (result && !newErr && !afterGroup?.fixed) {
      emit('close')
    }
  } finally {
    unfixing.value = false
  }
}

function openInProxies() {
  const group = props.group
  if (!group || isSwitching.value) return
  emit('close')
  store.go('proxies', group.name)
}

function focusSearchInput() {
  document.querySelector<HTMLElement>('[data-testid="node-picker-search"]')?.focus({ preventScroll: true })
}

async function focusRowAt(targetIndex: number) {
  const total = rowModels.value.length
  if (total <= 0) return
  const clamped = Math.min(Math.max(0, targetIndex), total - 1)
  const target = rowModels.value[clamped]
  if (!target) return
  if (windowed.value) {
    const scroller = activeScroller ?? listEl.value?.closest<HTMLElement>('.modal-body') ?? null
    if (scroller) {
      const start = vlist.window.value.start
      const end = vlist.window.value.end
      if (clamped < start || clamped >= end) {
        scroller.scrollTop = Math.max(0, lastContentTop + clamped * rowHeight.value - scroller.clientHeight / 3)
        vlist.measure(scroller, lastContentTop)
        await nextTick()
      }
    }
  }
  const el = listEl.value?.querySelector<HTMLElement>(
    `[data-picker-node="${CSS.escape(target.node.name)}"]:not(:disabled)`,
  )
  if (el) {
    el.focus({ preventScroll: false })
    el.scrollIntoView?.({ block: 'nearest' })
  }
}

function onRowKeydown(event: KeyboardEvent, rowIndex: number) {
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    void focusRowAt(rowIndex + 1)
    return
  }
  if (event.key === 'ArrowUp') {
    event.preventDefault()
    if (rowIndex <= 0) {
      focusSearchInput()
    } else {
      void focusRowAt(rowIndex - 1)
    }
    return
  }
  if (event.key === 'Home') {
    event.preventDefault()
    void focusRowAt(0)
    return
  }
  if (event.key === 'End') {
    event.preventDefault()
    void focusRowAt(rowModels.value.length - 1)
  }
}

function onSearchKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && query.value) {
    event.preventDefault()
    event.stopPropagation()
    query.value = ''
    return
  }
  if (event.key === 'ArrowDown') {
    if (rowModels.value.length > 0 && !offlineAutoGroup.value) {
      event.preventDefault()
      void focusRowAt(0)
    }
    return
  }
  if (event.key === 'Enter' && queryTokens.value.length > 0 && filteredNodes.value.length > 0) {
    event.preventDefault()
    if (filteredNodes.value.length === 1 && !rowDisabled.value) {
      void pickNode(filteredNodes.value[0]!)
      return
    }
    void focusRowAt(0)
  }
}
</script>

<template>
  <Modal
    :open="modalOpen"
    :title="group?.name ?? ''"
    :subtitle="subtitle"
    :before-close="() => !isSwitching"
    :initial-focus="initialFocus"
    @close="requestClose"
  >
    <div v-if="group" class="node-picker" data-testid="home-node-picker" :data-group="group.name">
      <div class="node-picker-summary" data-testid="node-picker-summary">
        <span class="group-row-icon"><GroupIcon :icon="group.icon" :type="group.group_type" :size="18" /></span>
        <div class="node-picker-summary-body">
          <span v-if="autoTypeLabel(group)" class="tag sm">{{ autoTypeLabel(group) }}</span>
          <span v-if="group.fixed" class="tag sm accent" data-testid="node-picker-fixed-tag">{{ tr('已固定') }}</span>
          <ChainPath
            v-if="currentHops.length"
            class="node-picker-chain"
            :hops="currentHops"
            :groups="groupNames"
            fold
            expandable
          />
          <span v-else class="muted small">{{ tr('未选择节点') }}</span>
          <span
            v-if="currentDelay.tone !== 'none'"
            class="delay mono"
            :class="currentDelay.tone"
            data-testid="node-picker-current-delay"
          >{{ currentDelay.text }}</span>
        </div>
        <div class="node-picker-summary-actions">
          <button
            v-if="group.fixed"
            type="button"
            class="btn ghost sm node-picker-unfix"
            :disabled="unfixDisabled"
            :aria-busy="unfixing || undefined"
            :title="snap.kernel_running ? tr('解除固定，由组策略重新选择节点') : tr('内核没有运行')"
            data-testid="node-picker-unfix"
            @click="unfix"
          >
            <span v-if="unfixing" class="spinner xs" aria-hidden="true" />
            {{ tr('恢复自动') }}
          </button>
          <button
            type="button"
            class="btn ghost sm node-picker-open"
            :disabled="isSwitching"
            :aria-label="tr('前往代理页')"
            :title="tr('在代理页查看该组全部节点与选项')"
            data-testid="node-picker-open-proxies"
            @click="openInProxies"
          >
            <span>{{ tr('代理页') }}</span><Icon name="chevron-right" :size="14" />
          </button>
        </div>
      </div>

      <div class="node-picker-head" data-testid="node-picker-head">
        <div class="node-picker-toolbar">
          <label class="search node-picker-search">
            <Icon name="search" :size="15" />
            <input
              v-model="query"
              type="search"
              :placeholder="tr('搜索节点、协议或 UDP')"
              :aria-label="tr('搜索节点、协议或 UDP')"
              :disabled="isSwitching"
              data-testid="node-picker-search"
              @keydown="onSearchKeydown"
            />
            <button
              v-if="query"
              type="button"
              class="icon-btn xs"
              :aria-label="tr('清空筛选')"
              data-testid="node-picker-search-clear"
              @click="query = ''"
            >
              <Icon name="x" :size="13" />
            </button>
          </label>

          <button
            v-if="testingGroup"
            type="button"
            class="btn ghost sm node-picker-tool"
            :title="tr('取消当前测速')"
            data-testid="node-picker-cancel-test"
            @click="store.cancelNodeTest()"
          >
            <Icon name="x" :size="14" />
            <span>{{ tr('取消') }}</span>
          </button>

          <button
            type="button"
            class="btn ghost sm node-picker-tool"
            :disabled="testDisabled"
            :aria-busy="testingGroup || undefined"
            :aria-label="testingGroup
              ? store.testProgress.value.total > 0
                ? tr('测速中 ({0}/{1})', { 0: store.testProgress.value.tested, 1: store.testProgress.value.total })
                : tr('测速中')
              : tr('测试该组延迟')"
            :title="snap.kernel_running ? tr('测试该组延迟') : tr('连接后才能测速')"
            data-testid="node-picker-test"
            @click="store.testGroup(group.name)"
          >
            <span v-if="testingGroup" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="zap" :size="14" />
            <span v-if="testingGroup && store.testProgress.value.total > 0" class="mono">
              {{ store.testProgress.value.tested }}/{{ store.testProgress.value.total }}
            </span>
            <span v-else>{{ tr('测速') }}</span>
          </button>

          <button
            v-if="fastestCandidate"
            type="button"
            class="btn ghost sm node-picker-tool group-fastest"
            :disabled="isSwitching"
            :title="tr('切换至当前最快的节点：{0} ({1})', { 0: fastestCandidate.node.name, 1: delayText(fastestCandidate.delay, false) })"
            data-testid="node-picker-fastest"
            @click="pickFastest"
          >
            <Icon name="zap" :size="13" />
            {{ tr('最快') }}
          </button>
        </div>

        <div class="node-picker-controls">
          <Segmented
            v-model="sortMode"
            :options="SORT_OPTIONS"
            size="sm"
            :label="tr('排序')"
            :disabled="isSwitching"
            data-testid="node-picker-sort"
          />
          <button
            v-if="compact && (protocolFilters.length || regionFilters.length)"
            type="button"
            class="chip sm node-picker-hide-failed"
            :class="{ active: mobileFiltersOpen || secondaryFilterCount > 0 }"
            :aria-expanded="mobileFiltersOpen"
            data-testid="node-picker-filter-toggle"
            @click="mobileFiltersOpen = !mobileFiltersOpen"
          >
            <Icon name="filter" :size="12" />
            <span>{{ tr('筛选') }}</span>
            <span v-if="secondaryFilterCount > 0" class="mono">{{ secondaryFilterCount }}</span>
          </button>
          <button
            v-if="compact && !mobileFiltersOpen && activeRegionMeta"
            type="button"
            class="chip sm node-picker-hide-failed active"
            data-testid="node-picker-active-region-pill"
            @click="activeRegion = null"
          >
            <span class="region-flag" aria-hidden="true">{{ activeRegionMeta.flag }}</span>
            <span>{{ nodeRegionLabel(activeRegionMeta.id) }}</span>
            <Icon name="x" :size="11" />
          </button>
          <button
            v-if="compact && !mobileFiltersOpen && activeProtocol"
            type="button"
            class="chip sm node-picker-hide-failed active"
            data-testid="node-picker-active-protocol-pill"
            @click="activeProtocol = null"
          >
            <span>{{ activeProtocol }}</span>
            <Icon name="x" :size="11" />
          </button>
          <button
            v-if="favoriteCount > 0"
            type="button"
            class="chip sm node-picker-hide-failed node-picker-fav-only"
            :class="{ active: favoritesOnly }"
            :aria-pressed="favoritesOnly"
            :disabled="isSwitching"
            data-testid="node-picker-favorites-only"
            @click="favoritesOnly = !favoritesOnly"
          >
            <svg class="icon star-icon" width="12" height="12" viewBox="0 0 24 24" :fill="favoritesOnly ? 'currentColor' : 'none'" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="m12 2.6 2.9 5.88 6.5.95-4.7 4.58 1.11 6.47L12 17.42 6.19 20.48 7.3 14.01 2.6 9.43l6.5-.95Z" />
            </svg>
            <span>{{ tr('仅看收藏') }}</span>
            <span class="mono">{{ favoriteCount }}</span>
          </button>
          <button
            v-if="failedNodeCount > 0 || hideFailed"
            type="button"
            class="chip sm node-picker-hide-failed"
            :class="{ active: hideFailed }"
            :aria-pressed="hideFailed"
            :disabled="isSwitching"
            data-testid="node-picker-hide-failed"
            @click="hideFailed = !hideFailed"
          >
            <Icon name="eye-off" :size="13" />
            <span>{{ tr('隐藏超时') }}</span>
            <span v-if="failedNodeCount > 0" class="mono">{{ failedNodeCount }}</span>
          </button>
          <button
            v-if="snap.kernel_running && !store.testing.value && failedNodeCount > 0"
            type="button"
            class="chip sm node-picker-hide-failed"
            :disabled="isSwitching"
            :title="tr('仅重测当前超时的 {0} 个节点', { 0: failedNodeCount })"
            data-testid="node-picker-retest-failed"
            @click="store.retestFailedNodes(group.name)"
          >
            <Icon name="refresh" :size="12" />
            <span>{{ tr('重测超时') }}</span>
          </button>
        </div>

        <div
          v-if="showMobileSecondaryFilters && (protocolFilters.length || regionFilters.length)"
          class="node-picker-filters"
          data-testid="node-picker-filters"
        >
          <div
            v-if="regionFilters.length"
            v-drag-scroll
            class="node-picker-chip-row"
            role="group"
            :aria-label="tr('按地区筛选')"
            data-testid="node-picker-region-filters"
            @wheel="onChipRowWheel"
          >
            <button
              v-for="region in regionFilters"
              :key="region.id"
              type="button"
              class="chip-btn node-picker-chip"
              :class="{ active: activeRegion === region.id }"
              :aria-pressed="activeRegion === region.id"
              :disabled="isSwitching"
              :data-testid="`picker-region-${region.id}`"
              @click="toggleRegionFilter(region.id)"
            >
              <span class="region-flag" aria-hidden="true">{{ region.flag }}</span>
              <span>{{ nodeRegionLabel(region.id) }}</span>
              <span class="node-picker-chip-count mono">{{ region.count }}</span>
            </button>
            <button
              v-if="hasActiveFilter && !protocolFilters.length"
              type="button"
              class="btn ghost sm node-picker-chip-reset"
              :disabled="isSwitching"
              data-testid="node-picker-reset-chips"
              @click="resetFilters"
            >
              <Icon name="x" :size="12" />
              {{ tr('重置筛选') }}
            </button>
          </div>
          <div
            v-if="protocolFilters.length"
            v-drag-scroll
            class="node-picker-chip-row"
            role="group"
            :aria-label="tr('筛选')"
            data-testid="node-picker-protocol-filters"
            @wheel="onChipRowWheel"
          >
            <button
              v-for="proto in protocolFilters"
              :key="proto.label"
              type="button"
              class="chip-btn node-picker-chip"
              :class="{ active: activeProtocol === proto.label }"
              :aria-pressed="activeProtocol === proto.label"
              :disabled="isSwitching"
              :data-testid="`picker-protocol-${proto.label}`"
              @click="toggleProtocolFilter(proto.label)"
            >
              <span>{{ proto.label }}</span>
              <span class="node-picker-chip-count mono">{{ proto.count }}</span>
            </button>
            <button
              v-if="hasActiveFilter"
              type="button"
              class="btn ghost sm node-picker-chip-reset"
              :disabled="isSwitching"
              data-testid="node-picker-reset-chips"
              @click="resetFilters"
            >
              <Icon name="x" :size="12" />
              {{ tr('重置筛选') }}
            </button>
          </div>
        </div>

        <p v-if="!snap.kernel_running" class="muted small node-picker-offline" data-testid="node-picker-offline-hint">
          {{ offlineAutoGroup ? tr('内核没有运行，连接后才能固定节点、测速或恢复自动。') : tr('未连接时无法测速或恢复自动，连接后可用。') }}
        </p>
      </div>

      <EmptyState
        v-if="!filteredNodes.length && hideFailed && hiddenFailedByFilterCount > 0"
        variant="no-match"
        compact
        :title="tr('匹配的 {0} 个节点均已超时', { 0: hiddenFailedByFilterCount })"
        :description="tr('当前开启了「隐藏超时」，可先显示超时节点或仅重测超时节点。')"
        data-testid="node-picker-empty"
      >
        <template #action>
          <button type="button" class="btn primary sm" data-testid="node-picker-show-failed" @click="hideFailed = false">
            {{ tr('显示超时节点') }}
          </button>
          <button type="button" class="btn ghost sm" data-testid="node-picker-clear-filter" @click="resetFilters">
            {{ tr('重置筛选') }}
          </button>
        </template>
      </EmptyState>
      <EmptyState
        v-else-if="!filteredNodes.length && hasActiveFilter"
        variant="no-match"
        compact
        data-testid="node-picker-empty"
      >
        <template #action>
          <button type="button" class="btn ghost sm" data-testid="node-picker-clear-filter" @click="resetFilters">
            {{ !queryTokens.length ? tr('重置筛选') : tr('清空筛选') }}
          </button>
        </template>
      </EmptyState>
      <EmptyState
        v-else-if="!filteredNodes.length"
        variant="no-data"
        compact
        :title="tr('没有可选节点')"
        :description="tr('当前代理组暂无可切换的节点。')"
        data-testid="node-picker-empty"
      />
      <div v-else ref="listEl" class="node-picker-list" data-testid="node-picker-list">
        <div
          v-if="windowed && vlist.offset.value"
          class="node-picker-spacer"
          :style="{ height: `${vlist.offset.value}px` }"
          aria-hidden="true"
        />
        <div
          v-for="row in visibleRows"
          :key="row.node.name"
          class="node-picker-item"
          :class="{
            active: row.selected,
            favorited: row.favorited,
            switching: switchingNode === row.node.name,
            failed: failedNode?.name === row.node.name,
          }"
          :data-node-item="row.node.name"
        >
          <div class="node-picker-line">
            <button
              type="button"
              class="node-picker-row"
              :class="{ active: row.selected, switching: switchingNode === row.node.name }"
              :data-picker-node="row.node.name"
              :data-testid="`picker-node-${row.node.name}`"
              :disabled="offlineAutoGroup"
              :title="offlineAutoGroup ? tr('内核没有运行，连接后才能固定节点') : row.node.name"
              :aria-current="row.selected ? 'true' : undefined"
              :aria-busy="switchingNode === row.node.name || undefined"
              :aria-disabled="rowDisabled || undefined"
              :aria-describedby="failedNode?.name === row.node.name ? `picker-error-${row.index}` : undefined"
              @click="pickNode(row.node)"
              @keydown="onRowKeydown($event, row.index)"
            >
              <span class="node-picker-body">
                <span class="node-picker-title-row">
                  <span class="node-name node-picker-name">
                    <span v-if="row.prefix.length" class="node-prefix"><template v-for="(part, partIdx) in row.prefix" :key="partIdx"><mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template></template></span>
                    <template v-for="(part, partIdx) in row.rest" :key="`r${partIdx}`">
                      <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                    </template>
                  </span>
                  <span v-if="row.fixed" class="tag accent sm">{{ tr('已固定') }}</span>
                  <span v-else-if="row.selected" class="sr-only" data-testid="picker-current-tag">{{ tr('当前') }}</span>
                </span>
                <span v-if="row.nestedGroup" class="node-meta node-via" data-testid="picker-node-via">
                  <span class="node-type strategy">{{ row.nestedLabel }}</span>
                  <span class="node-via-target" :title="row.via || undefined">
                    {{ row.nestedSmart ? tr('按站点选择出口') : row.via ? `→ ${row.via}` : snap.kernel_running ? tr('→ 等待测速') : tr('→ 连接后显示') }}
                  </span>
                </span>
                <span v-else class="node-meta" data-testid="picker-node-meta">
                  <span v-if="row.protocol" class="node-type">{{ row.protocol }}</span>
                  <span
                    v-for="tag in row.tags"
                    :key="tag.key"
                    class="node-tag"
                    :class="{ udp: tag.udp, chained: tag.chained }"
                  >{{ tag.label }}</span>
                </span>
              </span>

              <span
                v-if="switchingNode === row.node.name"
                class="node-picker-state pending"
                role="status"
                data-testid="node-picker-switching"
              >
                <span class="spinner xs" aria-hidden="true" />
                <span>{{ tr('切换中') }}</span>
              </span>
            </button>

            <button
              v-if="switchingNode !== row.node.name"
              type="button"
              class="icon-btn node-picker-fav"
              :class="{ active: row.favorited }"
              :disabled="isSwitching"
              :aria-pressed="row.favorited"
              :aria-label="row.favorited ? tr('取消收藏') : tr('收藏节点')"
              :title="row.favorited ? tr('取消收藏') : tr('收藏节点')"
              :data-testid="`picker-fav-node-${row.node.name}`"
              @click.stop="toggleFavorite(row.node)"
            >
              <svg
                class="icon star-icon"
                width="13"
                height="13"
                viewBox="0 0 24 24"
                :fill="row.favorited ? 'currentColor' : 'none'"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <path d="m12 2.6 2.9 5.88 6.5.95-4.7 4.58 1.11 6.47L12 17.42 6.19 20.48 7.3 14.01 2.6 9.43l6.5-.95Z" />
              </svg>
            </button>

            <button
              v-if="switchingNode !== row.node.name && row.canTest"
              type="button"
              class="delay mono node-picker-node-test"
              :class="[
                row.tone,
                { busy: row.testing, untested: !row.delayLabel },
              ]"
              :disabled="!snap.kernel_running || store.testing.value || isSwitching"
              :aria-busy="row.testing || undefined"
              :aria-label="tr('测速 {0}', { 0: row.node.name })"
              :title="snap.kernel_running ? tr('测试延迟') : tr('连接后才能测速')"
              :data-testid="`picker-test-node-${row.node.name}`"
              @click.stop="store.testNode(row.node.name)"
            >
              <template v-if="row.testing">
                <span class="spinner xs" aria-hidden="true" />
                <span class="sr-only">{{ tr('测速中') }}</span>
              </template>
              <template v-else-if="row.delayLabel">
                {{ row.delayLabel }}
              </template>
              <Icon v-else name="zap" :size="13" class="delay-zap" />
            </button>
            <span
              v-else-if="switchingNode !== row.node.name && row.delayLabel"
              class="delay mono node-picker-delay-static"
              :class="row.tone"
            >{{ row.delayLabel }}</span>
          </div>

          <div
            v-if="failedNode?.name === row.node.name"
            :id="`picker-error-${row.index}`"
            class="node-picker-error field-error small"
            role="alert"
            data-testid="node-picker-error"
          >
            <Icon name="alert" :size="14" />
            <span class="grow">{{ tr(failedNode.reason) }}</span>
            <button
              type="button"
              class="btn ghost sm"
              :disabled="isSwitching"
              data-testid="node-picker-retry"
              @click="pickNode(row.node)"
            >{{ tr('重试') }}</button>
          </div>
        </div>
        <div
          v-if="windowed && vlist.tail.value"
          class="node-picker-spacer"
          :style="{ height: `${vlist.tail.value}px` }"
          aria-hidden="true"
        />
      </div>
    </div>
  </Modal>
</template>

<style scoped>
.node-picker-summary {
  padding: 8px 10px;
  border-radius: 14px;
  background: color-mix(in srgb, var(--surface-2) 78%, var(--surface));
  border: 1px solid var(--card-border);
  box-shadow: var(--card-highlight);
}

.node-picker-head {
  margin-top: 0;
  background: color-mix(in srgb, var(--overlay-surface) 96%, var(--surface));
}

.node-picker-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 7px;
}

.node-picker-hide-failed {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 28px;
  padding: 0 10px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--card-border);
  background: var(--surface-2);
  color: var(--text-2);
  font-size: var(--text-xs);
  font-weight: 560;
  font-variant-numeric: tabular-nums;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.node-picker-hide-failed:hover:not(:disabled) {
  border-color: var(--border-input);
  background: var(--surface);
  color: var(--text);
}

.node-picker-hide-failed.active {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent-ink);
  font-weight: 640;
}

.node-picker-hide-failed:focus-visible,
.node-picker-chip:focus-visible,
.node-picker-fav:focus-visible,
.node-picker-node-test:focus-visible {
  outline: 2px solid var(--accent-ring);
  outline-offset: 2px;
}

.node-picker-filters {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.node-picker-chip-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow-x: auto;
  overscroll-behavior-x: contain;
  touch-action: pan-x;
  scrollbar-width: none;
  padding: 1px 0;
}

.node-picker-chip-row::-webkit-scrollbar {
  display: none;
}

.node-picker-chip {
  flex: none;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 27px;
  padding: 0 10px;
  font-size: var(--text-xs);
  border-color: var(--card-border);
  background: var(--surface-2);
}

.node-picker-chip.active {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent-ink);
}

.node-picker-chip-count {
  font-size: 11px;
  font-variant-numeric: tabular-nums;
  opacity: 0.72;
}

.node-picker-chip-reset {
  flex: none;
  height: 27px;
  padding: 0 9px;
  font-size: var(--text-xs);
}

.region-flag {
  font-size: 13px;
  line-height: 1;
}

.node-picker-fav-only.active .star-icon {
  color: var(--fair-ink);
}

.node-picker-item {
  border: 1px solid transparent;
  border-radius: 12px;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.node-picker-item.active {
  background: linear-gradient(
    135deg,
    color-mix(in srgb, var(--accent-soft) 88%, var(--surface)),
    color-mix(in srgb, var(--accent-tint) 60%, var(--surface))
  );
  border-color: var(--accent-border);
  box-shadow: var(--card-highlight);
}

.icon-btn.node-picker-fav {
  position: relative;
  flex: none;
  width: 28px;
  height: 28px;
  border-radius: 8px;
  color: var(--text-3);
  opacity: 0.45;
  transition: color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease), opacity var(--dur-fast) var(--ease);
}

.node-picker-item:hover .node-picker-fav,
.node-picker-item:focus-within .node-picker-fav,
.node-picker-fav.active {
  opacity: 1;
}

.node-picker-fav:hover:not(:disabled) {
  color: var(--fair-ink);
  background: var(--hover);
}

.node-picker-fav.active {
  color: var(--fair-ink);
}

.node-picker-line {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.node-picker-line .node-picker-row {
  flex: 1 1 auto;
  min-width: 0;
  width: auto;
}

.node-picker-node-test {
  position: relative;
  flex: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 50px;
  height: 26px;
  margin-right: 7px;
  padding: 0 9px;
  border: 1px solid transparent;
  border-radius: var(--radius-pill);
  font-size: 11.5px;
  font-weight: 640;
  font-variant-numeric: tabular-nums;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.node-picker-node-test.good {
  background: var(--good-soft);
  border-color: color-mix(in srgb, var(--good) 22%, transparent);
  color: var(--good-ink);
}

.node-picker-node-test.fair {
  background: var(--fair-soft);
  border-color: color-mix(in srgb, var(--fair) 24%, transparent);
  color: var(--fair-ink);
}

.node-picker-node-test.poor,
.node-picker-node-test.fail {
  background: var(--poor-soft);
  border-color: color-mix(in srgb, var(--poor) 24%, transparent);
  color: var(--poor-ink);
}

.node-picker-node-test:hover:not(:disabled) {
  border-color: color-mix(in srgb, currentColor 36%, transparent);
}

.node-picker-node-test.untested {
  min-width: 32px;
  padding: 0 6px;
  background: transparent;
  color: var(--text-3);
}

.node-picker-node-test.untested:hover:not(:disabled) {
  background: var(--hover);
  border-color: var(--border);
  color: var(--accent-ink);
}

.node-picker-node-test:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

.node-picker-delay-static {
  flex: none;
  margin-right: 10px;
}

.node-picker-spacer {
  flex: none;
  pointer-events: none;
}

:global(.node-picker .node-meta > .node-tag:first-child::before) {
  content: none;
  margin: 0;
}

:global(.compact .icon-btn.node-picker-fav) {
  width: 34px;
  height: 34px;
  min-width: 34px;
  min-height: 34px;
}

:global(.compact .node-picker-fav::after) {
  content: '';
  position: absolute;
  inset: -5px;
}

:global(.compact .node-picker-node-test) {
  min-height: 30px;
}

:global(.compact .node-picker-node-test::after) {
  content: '';
  position: absolute;
  inset: -7px -2px;
}

@media (prefers-reduced-motion: reduce) {
  .node-picker-item,
  .node-picker-hide-failed,
  .node-picker-fav,
  .node-picker-node-test {
    transition: none;
  }
}
</style>
