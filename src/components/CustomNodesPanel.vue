<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { parseTailscaleNodeMeta, type TailscaleNodeMeta } from '../lib/customNodeForm'
import { useWindowedRows } from '../lib/ui/windowedRows'
import { delayTone } from '../lib/format'
import { t, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import type { CustomNode, CustomNodeDelayResult, DialerTarget, LandingRule, TailscaleStatus } from '../lib/types'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import NodeShareModal from './NodeShareModal.vue'
import Toggle from './Toggle.vue'

defineProps<{ compact?: boolean }>()

const emit = defineEmits<{
  openImport: [initialText?: string]
  openAdd: []
  openEdit: [node: CustomNode]
  openRules: []
}>()

const store = useStore()
const customNodes = computed(() => store.customNodes.value)
const nodes = computed(() => customNodes.value.nodes)
const nodesById = computed(() => new Map(nodes.value.map((node) => [node.id, node])))
const enabledCount = computed(() => store.enabledCustomNodes.value.length)
const disabledCount = computed(() => nodes.value.length - enabledCount.value)
const chainedCount = computed(() => nodes.value.filter((n) => n.enabled && n.dialer.kind !== 'direct').length)
const totalChainedCount = computed(() => nodes.value.filter((n) => n.dialer.kind !== 'direct').length)
const totalDirectCount = computed(() => nodes.value.length - totalChainedCount.value)
const warnings = computed(() => store.customNodesWarnings.value)
const activeRuleCount = computed(() =>
  customNodes.value.rules_enabled ? customNodes.value.rules.filter((rule) => rule.enabled).length : 0,
)
const hasSubscription = computed(() => store.snapshot.value.profiles.length > 0 && !store.customProfileActive.value)
const overlayPaused = computed(() => hasSubscription.value && !customNodes.value.overlay_enabled)

const deleting = ref<CustomNode | null>(null)
const disabling = ref<CustomNode | null>(null)
const directConfirming = ref<CustomNode | null>(null)
const disableFeatureConfirm = ref(false)
const sharingNode = ref<CustomNode | null>(null)
const moreOpen = ref(false)
const nodeMenuFor = ref<string | null>(null)
const query = ref('')
type RouteFilter = 'all' | 'chain' | 'direct' | 'disabled'
const routeFilter = ref<RouteFilter>('all')
const sortBy = ref<'default' | 'delay'>('default')
const REORDER_MIME = 'application/x-billow-reorder'

const batchMode = ref(false)
const selectedIds = ref<Set<string>>(new Set())
const batchBusy = ref(false)
const batchDeleteConfirm = ref(false)
const draggingNodeId = ref<string | null>(null)
const dragOverNodeId = ref<string | null>(null)

const canReorder = computed(
  () =>
    nodes.value.length > 1 &&
    sortBy.value === 'default' &&
    routeFilter.value === 'all' &&
    !query.value.trim(),
)

async function moveCustomNode(index: number, delta: -1 | 1) {
  if (!canReorder.value || store.busy['reorder:customNodes']) return
  const ids = nodes.value.map((n) => n.id)
  const nextIndex = index + delta
  if (nextIndex < 0 || nextIndex >= ids.length) return
  const [moved] = ids.splice(index, 1)
  ids.splice(nextIndex, 0, moved!)
  await store.reorderCustomNodes(ids)
}

function isNodeReorderDrag(event: DragEvent): boolean {
  if (draggingNodeId.value !== null) return true
  const types = event.dataTransfer?.types
  if (!types) return false
  return Array.from(types).includes(REORDER_MIME)
}

function onNodeDragStart(event: DragEvent, id: string) {
  if (!canReorder.value) return
  draggingNodeId.value = id
  event.dataTransfer?.setData(REORDER_MIME, `custom-node:${id}`)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function onNodeDragOver(event: DragEvent, targetId: string) {
  if (!canReorder.value || !isNodeReorderDrag(event)) return
  event.preventDefault()
  event.stopPropagation()
  dragOverNodeId.value = targetId
}

async function onNodeDrop(event: DragEvent, targetId: string) {
  if (!canReorder.value || !isNodeReorderDrag(event)) return
  event.preventDefault()
  event.stopPropagation()
  const payload = event.dataTransfer?.getData(REORDER_MIME) || ''
  const sourceId =
    draggingNodeId.value ||
    (payload.startsWith('custom-node:') ? payload.slice('custom-node:'.length) : '')
  draggingNodeId.value = null
  dragOverNodeId.value = null
  if (!sourceId || sourceId === targetId) return
  const ids = nodes.value.map((n) => n.id)
  const from = ids.indexOf(sourceId)
  const to = ids.indexOf(targetId)
  if (from < 0 || to < 0) return
  const [moved] = ids.splice(from, 1)
  ids.splice(to, 0, moved!)
  await store.reorderCustomNodes(ids)
}

function onNodeDragEnd() {
  draggingNodeId.value = null
  dragOverNodeId.value = null
}

watch([disabledCount, totalChainedCount, totalDirectCount], ([dis, ch, dir]) => {
  if (routeFilter.value === 'disabled' && dis === 0) routeFilter.value = 'all'
  else if (routeFilter.value === 'chain' && ch === 0) routeFilter.value = 'all'
  else if (routeFilter.value === 'direct' && dir === 0) routeFilter.value = 'all'
})

watch(nodes, (list) => {
  const valid = new Set(list.map((n) => n.id))
  const next = new Set([...selectedIds.value].filter((id) => valid.has(id)))
  if (next.size !== selectedIds.value.size) selectedIds.value = next
  if (list.length === 0) batchMode.value = false
})

const kernelConnected = computed(() => store.connected.value && store.snapshot.value.kernel_running)
const isRustEngine = computed(() => (store.snapshot.value.running_engine ?? store.displayedKernel.value.id) === 'rust')

function isTailscaleNode(node: CustomNode): boolean {
  return node.protocol.toLowerCase() === 'tailscale'
}

const tailscaleMetaById = computed(() => {
  const map = new Map<string, TailscaleNodeMeta>()
  for (const node of nodes.value) {
    if (isTailscaleNode(node)) {
      map.set(node.id, parseTailscaleNodeMeta(node.raw_yaml, node.name))
    }
  }
  return map
})

const activeTailscaleNames = computed(() => {
  if (!kernelConnected.value || !isRustEngine.value || overlayPaused.value) return []
  return nodes.value
    .filter((node) => node.enabled && isTailscaleNode(node))
    .map((node) => node.name)
})

// On-demand single read when Rust kernel is running; never polls in the background (R7).
watch(
  activeTailscaleNames,
  (names) => {
    for (const name of names) {
      if (store.tailscaleStatuses.value[name]) continue
      void store.tailscaleStatus(name).catch(() => undefined)
    }
  },
  { immediate: true },
)

function tailscaleSummary(node: CustomNode): string {
  const meta = tailscaleMetaById.value.get(node.id)
  if (!meta) return ''
  const parts: string[] = []
  if (meta.hostname) parts.push(meta.hostname)
  if (meta.controlHost) parts.push(meta.controlHost)
  return parts.join(' · ')
}

function tailscaleBadge(node: CustomNode): { label: string; tone: string } | null {
  if (!isTailscaleNode(node) || !node.enabled) return null
  const live: TailscaleStatus | undefined =
    kernelConnected.value && isRustEngine.value ? store.tailscaleStatuses.value[node.name] : undefined
  if (live) {
    switch (live.phase) {
      case 'online':
        return { label: tr('已在线'), tone: 'good' }
      case 'pending_auth':
        return { label: tr('待授权'), tone: 'fair' }
      case 'unregistered':
        return { label: tr('未授权'), tone: 'fair' }
      case 'authorized':
        return { label: tr('已授权待连接'), tone: 'info' }
      case 'idle':
        return { label: tr('待连接'), tone: 'neutral' }
      case 'connecting':
        return { label: tr('连接中'), tone: 'info' }
      case 'key_expired':
        return { label: tr('密钥过期'), tone: 'poor' }
      case 'error':
        return { label: tr('状态异常'), tone: 'poor' }
      default:
        break
    }
  }
  const meta = tailscaleMetaById.value.get(node.id)
  return {
    label: meta?.hasAuthKey ? tr('密钥认证') : tr('浏览器授权'),
    tone: 'neutral',
  }
}

function openTailscaleWorkspace() {
  store.openSettings('tailscale', 'tailscale')
}

function nodeDelay(nodeId: string): CustomNodeDelayResult | null {
  return store.customNodeDelays.value[nodeId] ?? null
}

function isTestingNode(nodeId: string): boolean {
  if (store.busy[`customNodes:test:${nodeId}`]) return true
  return Boolean(store.busy['customNodes:testAll'] && nodesById.value.get(nodeId)?.enabled)
}

function nodeDelayTone(result: CustomNodeDelayResult | null): string {
  return result ? delayTone(result.delay_ms, result.failed) : 'none'
}

function nodeDelayLabel(result: CustomNodeDelayResult | null): string {
  if (!result) return ''
  if (result.error) return tr('当前不可用')
  if (result.failed) return t('customNodes.timeout')
  return result.delay_ms != null ? `${result.delay_ms} ms` : ''
}

async function testSingleNode(node: CustomNode) {
  if (!kernelConnected.value) {
    store.toast(t('customNodes.connectFirst'), 'info')
    return
  }
  if (!node.enabled) {
    store.toast(tr('节点已停用，启用后才能测速'), 'info')
    return
  }
  await store.testCustomNode(node.id)
}

async function testAllNodes() {
  if (!kernelConnected.value) {
    store.toast(t('customNodes.connectFirst'), 'info')
    return
  }
  if (enabledCount.value === 0) {
    store.toast(tr('还没有启用的自建节点，请先导入或启用至少一个节点'), 'info')
    return
  }
  await store.testAllCustomNodes()
}

const moreItems = computed<MenuItem[]>(() => {
  const items: MenuItem[] = [
    {
      id: 'add',
      label: tr('手动添加'),
      icon: 'plus',
      testId: 'open-custom-add',
    },
    {
      id: 'rules',
      label: tr('落地规则'),
      icon: 'route',
      badge: activeRuleCount.value > 0 ? activeRuleCount.value : undefined,
      testId: 'open-landing-rules',
    },
  ]
  const hasBatch = nodes.value.length >= 2
  if (hasBatch) {
    items.push({
      id: 'batch',
      label: batchMode.value ? tr('退出批量管理') : tr('批量管理'),
      icon: 'list',
      checked: batchMode.value,
      divider: true,
      testId: 'custom-batch-toggle',
    })
  }
  if (store.snapshot.value.profiles.length > 0 && !store.customProfileActive.value) {
    items.push({
      id: 'standalone',
      label: tr('切换纯自建配置'),
      icon: 'zap',
      disabled: enabledCount.value === 0 || Boolean(store.busy['customNodes:useProfile']),
      divider: !hasBatch,
    })
  }
  items.push({
    id: 'disable-feature',
    label: tr('关闭自建节点'),
    icon: 'eye-off',
    danger: true,
  })
  return items
})

function onMoreSelect(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'add') {
    emit('openAdd')
  } else if (item.id === 'rules') {
    emit('openRules')
  } else if (item.id === 'batch') {
    toggleBatchMode()
  } else if (item.id === 'standalone') {
    void activateCustomProfile()
  } else if (item.id === 'disable-feature') {
    disableFeatureConfirm.value = true
  }
}

function closeNodeMenu(restoreFocus = false) {
  const id = nodeMenuFor.value
  if (restoreFocus && id) {
    document.querySelector<HTMLElement>(`[data-testid="custom-node-more-${id}"]`)?.focus({ preventScroll: true })
  }
  nodeMenuFor.value = null
}

function nodeMenuItems(node: CustomNode, index: number): MenuItem[] {
  const items: MenuItem[] = [
    {
      id: 'edit',
      label: tr('编辑'),
      icon: 'edit',
      testId: `edit-custom-node-${node.id}`,
    },
    ...(isTailscaleNode(node)
      ? [
          {
            id: 'tailscale-workspace',
            label: tr('打开 Tailscale 工作区'),
            icon: 'network',
            testId: `menu-tailscale-workspace-${node.id}`,
          } satisfies MenuItem,
        ]
      : []),
    {
      id: 'share',
      label: t('customNodes.share'),
      icon: 'external',
      testId: `share-custom-node-${node.id}`,
    },
  ]
  if (canReorder.value && !batchMode.value) {
    items.push(
      {
        id: 'move-up',
        label: tr('上移'),
        icon: 'up',
        disabled: index === 0 || Boolean(store.busy['reorder:customNodes']),
        divider: true,
        testId: `move-custom-node-up-${node.id}`,
      },
      {
        id: 'move-down',
        label: tr('下移'),
        icon: 'down',
        disabled: index === filteredNodes.value.length - 1 || Boolean(store.busy['reorder:customNodes']),
        testId: `move-custom-node-down-${node.id}`,
      },
    )
  }
  items.push({
    id: 'delete',
    label: tr('删除'),
    icon: 'trash',
    danger: true,
    testId: `delete-custom-node-${node.id}`,
  })
  return items
}

function onNodeMenuSelect(node: CustomNode, index: number, item: MenuItem) {
  nodeMenuFor.value = null
  if (item.id === 'edit') {
    emit('openEdit', node)
  } else if (item.id === 'tailscale-workspace') {
    openTailscaleWorkspace()
  } else if (item.id === 'share') {
    sharingNode.value = node
  } else if (item.id === 'move-up') {
    void moveCustomNode(index, -1)
  } else if (item.id === 'move-down') {
    void moveCustomNode(index, 1)
  } else if (item.id === 'delete') {
    deleting.value = node
  }
}

function confirmDisableFeature() {
  disableFeatureConfirm.value = false
  void store.setCustomNodesFeatureEnabled(false)
}

function toggleBatchMode() {
  batchMode.value = !batchMode.value
  if (!batchMode.value) selectedIds.value = new Set()
}

function toggleSelectNode(id: string) {
  const next = new Set(selectedIds.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  selectedIds.value = next
}

const allVisibleSelected = computed(
  () => filteredNodes.value.length > 0 && filteredNodes.value.every((n) => selectedIds.value.has(n.id)),
)

function toggleSelectAllVisible() {
  const next = new Set(selectedIds.value)
  if (allVisibleSelected.value) {
    filteredNodes.value.forEach((n) => next.delete(n.id))
  } else {
    filteredNodes.value.forEach((n) => next.add(n.id))
  }
  selectedIds.value = next
}

const selectedNodes = computed(() => nodes.value.filter((n) => selectedIds.value.has(n.id)))

async function runBatchEnable(enable: boolean) {
  if (batchBusy.value) return
  const targets = selectedNodes.value.filter((n) => n.enabled !== enable)
  if (!targets.length) return
  batchBusy.value = true
  let ok = 0
  try {
    for (const node of targets) {
      const res = await store.setCustomNodeEnabled(node.id, enable)
      if (res) ok++
    }
    if (ok > 0) {
      store.toast(
        enable ? tr('已启用 {0} 个自建节点', { 0: ok }) : tr('已停用 {0} 个自建节点', { 0: ok }),
        'success',
      )
    }
  } finally {
    batchBusy.value = false
  }
}

const batchDeleteImpact = computed(() => {
  const deletingSet = selectedIds.value
  const chainedNodes = nodes.value.filter(
    (item) => !deletingSet.has(item.id) && item.dialer.kind === 'custom_node' && deletingSet.has(item.dialer.id),
  )
  const landingRules = customNodes.value.rules
    .filter((rule) => rule.target.kind === 'custom_node' && deletingSet.has(rule.target.id))
    .map(describeRule)
  return { chainedNodes, landingRules }
})

async function confirmBatchDelete() {
  if (batchBusy.value) return
  const targets = [...selectedNodes.value]
  if (!targets.length) {
    batchDeleteConfirm.value = false
    return
  }
  batchBusy.value = true
  let deleted = 0
  try {
    for (const node of targets) {
      const res = await store.deleteCustomNode(node.id)
      if (res) deleted++
    }
    batchDeleteConfirm.value = false
    selectedIds.value = new Set()
    if (nodes.value.length < 2) batchMode.value = false
    if (deleted > 0) {
      store.toast(tr('已删除 {0} 个自建节点', { 0: deleted }), 'success')
    }
  } finally {
    batchBusy.value = false
  }
}

const rulesByNode = computed(() => {
  const byId = new Map<string, string[]>()
  if (!customNodes.value.rules_enabled) return byId
  for (const rule of customNodes.value.rules) {
    if (!rule.enabled || rule.target.kind !== 'custom_node') continue
    const labels = byId.get(rule.target.id) ?? []
    labels.push(describeRule(rule))
    byId.set(rule.target.id, labels)
  }
  return byId
})

function rulesForNode(nodeId: string): string[] {
  return rulesByNode.value.get(nodeId) ?? []
}

function delaySortRank(nodeId: string): [number, number] {
  const result = nodeDelay(nodeId)
  if (!result) return [1, Number.MAX_SAFE_INTEGER]
  if (result.error || result.failed || result.delay_ms == null) return [2, Number.MAX_SAFE_INTEGER]
  return [0, result.delay_ms]
}

const filteredNodes = computed(() => {
  const needle = query.value.trim().toLowerCase()
  const list = nodes.value.filter((node) => {
    if (routeFilter.value === 'chain' && node.dialer.kind === 'direct') return false
    if (routeFilter.value === 'direct' && node.dialer.kind !== 'direct') return false
    if (routeFilter.value === 'disabled' && node.enabled) return false
    if (!needle) return true
    const endpoint = extractEndpoint(node.raw_yaml)
    const tsMeta = tailscaleMetaById.value.get(node.id)
    return (
      node.name.toLowerCase().includes(needle) ||
      node.protocol.toLowerCase().includes(needle) ||
      node.note.toLowerCase().includes(needle) ||
      (endpoint && endpoint.toLowerCase().includes(needle)) ||
      Boolean(tsMeta?.hostname.toLowerCase().includes(needle)) ||
      Boolean(tsMeta?.controlHost.toLowerCase().includes(needle))
    )
  })
  if (sortBy.value !== 'delay') return list
  return [...list].sort((a, b) => {
    const [rankA, msA] = delaySortRank(a.id)
    const [rankB, msB] = delaySortRank(b.id)
    return rankA - rankB || msA - msB
  })
})

const nodeGrid = ref<HTMLElement | null>(null)
const { rows: nodeRows, before, after, enabled: windowed, onTab } = useWindowedRows(filteredNodes, nodeGrid, {
  height: 128, gap: 12, grid: true, parent: '.main, .modal-body',
})

function extractEndpoint(rawYaml: string): string | null {
  let server = ''
  let port = ''
  for (const line of rawYaml.split(/\r?\n/)) {
    const trimmed = line.trim().replace(/^-\s+/, '')
    if (!trimmed || trimmed.startsWith('#')) continue
    const idx = trimmed.indexOf(':')
    if (idx <= 0) continue
    const key = trimmed.slice(0, idx).trim()
    const val = trimmed.slice(idx + 1).trim().replace(/^['"]|['"]$/g, '')
    if (key === 'server' && !server) server = val
    else if (key === 'port' && !port) port = val
    if (server && port) break
  }
  if (!server) return null
  return port ? `${server}:${port}` : server
}

function describeRule(rule: LandingRule): string {
  if (rule.rule.kind === 'preset') {
    const presetId = rule.rule.id
    const preset = store.landingPresets.value.find((item) => item.id === presetId)
    return preset?.label ?? presetId
  }
  return rule.rule.pattern
}

function affectedByNode(nodeId: string): { chainedNodes: CustomNode[]; landingRules: string[] } {
  const chainedNodes = nodes.value.filter(
    (item) => item.id !== nodeId && item.dialer.kind === 'custom_node' && item.dialer.id === nodeId,
  )
  const landingRules = customNodes.value.rules
    .filter((rule) => rule.target.kind === 'custom_node' && rule.target.id === nodeId)
    .map(describeRule)
  return { chainedNodes, landingRules }
}

const deleteImpact = computed(() => (deleting.value ? affectedByNode(deleting.value.id) : { chainedNodes: [], landingRules: [] }))
const disableImpact = computed(() => (disabling.value ? affectedByNode(disabling.value.id) : { chainedNodes: [], landingRules: [] }))

function protocolTone(protocol: string): string {
  const p = protocol.toLowerCase()
  if (p === 'anytls' || p === 'vless' || p === 'tailscale') return 'proto-teal'
  if (p === 'hysteria2' || p === 'tuic') return 'proto-indigo'
  if (p === 'socks5' || p === 'http') return 'proto-amber'
  return 'proto-slate'
}

function dialerMeta(dialer: DialerTarget): {
  kind: 'direct' | 'chain' | 'warn'
  hopLabel: string
  fullLabel: string
  icon: string
} {
  if (dialer.kind === 'direct') {
    return {
      kind: 'direct',
      hopLabel: t('customNodes.dialer.direct'),
      fullLabel: t('customNodes.dialer.direct'),
      icon: 'zap',
    }
  }
  if (dialer.kind === 'profile_group') {
    const full = dialer.group
      ? t('customNodes.dialer.profileGroupNamed', { group: dialer.group })
      : t('customNodes.dialer.profileGroup')
    return {
      kind: 'chain',
      hopLabel: dialer.group || tr('当前订阅'),
      fullLabel: full,
      icon: 'globe',
    }
  }
  if (dialer.kind === 'fixed_proxy') {
    return {
      kind: 'chain',
      hopLabel: dialer.name,
      fullLabel: t('customNodes.dialer.fixedProxy', { name: dialer.name }),
      icon: 'locate',
    }
  }
  const target = nodesById.value.get(dialer.id)
  if (!target) {
    const label = tr('经自建节点「{0}」中转（已删除）', { 0: dialer.id })
    return { kind: 'warn', hopLabel: tr('前置已删除'), fullLabel: label, icon: 'alert' }
  }
  if (!target.enabled) {
    return {
      kind: 'warn',
      hopLabel: `${target.name}（${tr('已停用')}）`,
      fullLabel: t('customNodes.dialer.customNode', { name: target.name }),
      icon: 'alert',
    }
  }
  return {
    kind: 'chain',
    hopLabel: target.name,
    fullLabel: t('customNodes.dialer.customNode', { name: target.name }),
    icon: 'layers',
  }
}

async function applyQuickToggleChain(node: CustomNode, nextDialer: DialerTarget) {
  if (store.busy['customNodes:save']) return
  await store.saveCustomNode({
    id: node.id,
    name: node.name,
    enabled: node.enabled,
    note: node.note,
    dialer: nextDialer,
    raw_yaml: node.raw_yaml,
  })
}

async function quickToggleChain(node: CustomNode) {
  if (store.busy['customNodes:save']) return
  if (node.dialer.kind !== 'direct') {
    directConfirming.value = node
    return
  }
  await applyQuickToggleChain(node, { kind: 'profile_group', group: null })
}

async function confirmQuickDirect() {
  const target = directConfirming.value
  if (!target) return
  directConfirming.value = null
  await applyQuickToggleChain(target, { kind: 'direct' })
}

async function toggleOverlay(enabled: boolean) {
  await store.setCustomNodesOverlay(enabled)
}

async function toggleNode(node: CustomNode, enabled: boolean) {
  if (!enabled) {
    const impact = affectedByNode(node.id)
    if (impact.chainedNodes.length > 0 || impact.landingRules.length > 0) {
      disabling.value = node
      return
    }
  }
  await store.setCustomNodeEnabled(node.id, enabled)
}

async function confirmDisable() {
  const target = disabling.value
  if (!target) return
  await store.setCustomNodeEnabled(target.id, false)
  disabling.value = null
}

async function activateCustomProfile() {
  await store.useCustomProfile()
}

async function confirmDelete() {
  const target = deleting.value
  if (!target) return
  await store.deleteCustomNode(target.id)
  deleting.value = null
}
</script>

<template>
  <section
    class="custom-nodes-workspace"
    :class="{ 'is-compact': compact, 'standalone-active': store.customProfileActive.value }"
    data-testid="custom-nodes-panel"
  >
    <div class="custom-workspace-bar">
      <div class="custom-workspace-status grow min0">
        <template v-if="store.customProfileActive.value">
          <span class="tag accent sm" data-testid="custom-profile-active-badge">
            {{ t('customNodes.standaloneActive') }}
          </span>
          <span class="muted small ellipsis">
            {{
              store.snapshot.value.profiles.length > 0
                ? tr('切回「订阅配置」点击任意订阅即可恢复')
                : t('customNodes.standaloneDetail')
            }}
          </span>
        </template>
        <template v-else-if="store.snapshot.value.profiles.length > 0">
          <div class="custom-overlay-inline" :title="t('customNodes.overlayHint')">
            <Toggle
              :model-value="customNodes.overlay_enabled"
              :busy="Boolean(store.busy['customNodes:overlay'])"
              :label="t('customNodes.overlay')"
              data-testid="custom-overlay-toggle"
              @update:model-value="toggleOverlay"
            />
            <span class="custom-overlay-label">{{ t('customNodes.overlay') }}</span>
          </div>
          <span v-if="overlayPaused" class="custom-stat-pill warn" data-testid="custom-overlay-paused-badge">
            {{ tr('已暂停叠加') }}
          </span>
          <span v-else class="custom-stat-pill">
            {{ tr('{0}/{1} 启用', { 0: enabledCount, 1: nodes.length }) }}
          </span>
          <span v-if="chainedCount > 0 && !overlayPaused" class="custom-stat-pill accent">
            <Icon name="globe" :size="11" /> {{ tr('{0} 链式', { 0: chainedCount }) }}
          </span>
        </template>
      </div>

      <div class="custom-hero-actions">
        <button
          type="button"
          class="btn sm custom-secondary-btn"
          :disabled="Boolean(store.busy['customNodes:testAll'])"
          :aria-busy="Boolean(store.busy['customNodes:testAll']) || undefined"
          :title="kernelConnected ? t('customNodes.testAll') : t('customNodes.connectFirst')"
          data-testid="test-all-custom-nodes"
          @click="testAllNodes"
        >
          <span v-if="store.busy['customNodes:testAll']" class="spinner xs" aria-hidden="true" />
          <Icon v-else name="zap" :size="14" />
          <span>{{ store.busy['customNodes:testAll'] ? t('customNodes.testing') : t('customNodes.testAll') }}</span>
        </button>
        <button
          type="button"
          class="btn primary sm"
          data-testid="open-custom-import"
          @click="emit('openImport')"
        >
          <Icon name="link" :size="14" /> {{ tr('导入链接') }}
        </button>
        <div class="menu-anchor" @keydown.esc.stop.prevent="moreOpen = false">
          <button
            type="button"
            class="icon-btn sm custom-secondary-btn menu-trigger"
            :title="tr('更多操作')"
            :aria-label="tr('更多操作')"
            aria-haspopup="menu"
            :aria-expanded="moreOpen"
            data-testid="custom-nodes-more"
            @click="moreOpen = !moreOpen"
          >
            <Icon name="more" :size="15" />
            <span
              v-if="activeRuleCount > 0"
              class="menu-trigger-badge mono"
              data-testid="custom-nodes-more-badge"
              aria-hidden="true"
            >{{ activeRuleCount }}</span>
          </button>
          <Menu
            :open="moreOpen"
            :items="moreItems"
            :label="t('customNodes.title')"
            @select="onMoreSelect"
            @close="moreOpen = false"
          />
        </div>
      </div>
    </div>

    <div v-if="warnings.length > 0" class="banner warn small custom-nodes-warnings" role="status" data-testid="custom-nodes-warnings">
      <Icon name="alert" :size="15" />
      <ul class="custom-error-list grow">
        <li v-for="(warning, idx) in warnings" :key="`${warning.code}-${idx}`">{{ warning.message }}</li>
      </ul>
    </div>

    <div v-if="nodes.length >= 2 || query || routeFilter !== 'all'" class="custom-filter-bar" data-testid="custom-filter-bar">
      <div class="search custom-node-search grow">
        <Icon name="search" :size="15" />
        <input
          v-model="query"
          type="search"
          :placeholder="tr('筛选自建节点名称、协议或地址')"
          data-testid="custom-node-search"
        />
        <button
          v-if="query"
          type="button"
          class="icon-btn sm"
          :aria-label="tr('清空筛选')"
          @click="query = ''"
        >
          <Icon name="x" :size="14" />
        </button>
      </div>
      <div class="custom-filter-chips" role="group" :aria-label="tr('按状态筛选')">
        <button
          type="button"
          class="custom-filter-chip"
          :class="{ active: routeFilter === 'all' }"
          data-testid="custom-filter-all"
          @click="routeFilter = 'all'"
        >{{ tr('全部') }} <span class="mono">{{ nodes.length }}</span></button>
        <button
          v-if="totalChainedCount > 0"
          type="button"
          class="custom-filter-chip"
          :class="{ active: routeFilter === 'chain' }"
          data-testid="custom-filter-chain"
          @click="routeFilter = 'chain'"
        >{{ tr('链式') }} <span class="mono">{{ totalChainedCount }}</span></button>
        <button
          v-if="totalDirectCount > 0"
          type="button"
          class="custom-filter-chip"
          :class="{ active: routeFilter === 'direct' }"
          data-testid="custom-filter-direct"
          @click="routeFilter = 'direct'"
        >{{ tr('直连') }} <span class="mono">{{ totalDirectCount }}</span></button>
        <button
          v-if="disabledCount > 0"
          type="button"
          class="custom-filter-chip"
          :class="{ active: routeFilter === 'disabled' }"
          data-testid="custom-filter-disabled"
          @click="routeFilter = 'disabled'"
        >{{ tr('已停用') }} <span class="mono">{{ disabledCount }}</span></button>
        <button
          type="button"
          class="custom-filter-chip"
          :class="{ active: sortBy === 'delay' }"
          :aria-pressed="sortBy === 'delay'"
          :title="tr('按测速延迟升序排列')"
          data-testid="custom-nodes-sort"
          @click="sortBy = sortBy === 'delay' ? 'default' : 'delay'"
        >
          <Icon name="sort" :size="12" />
          {{ tr('按延迟') }}
        </button>
      </div>
    </div>

    <div v-if="batchMode" class="custom-batch-bar" role="region" :aria-label="tr('批量操作')" data-testid="custom-batch-bar">
      <button
        type="button"
        class="btn ghost sm"
        data-testid="custom-batch-select-all"
        @click="toggleSelectAllVisible"
      >
        {{ allVisibleSelected ? tr('取消全选') : tr('全选当前') }}
      </button>
      <span class="muted small mono">{{ tr('已选 {0}', { 0: selectedIds.size }) }}</span>
      <span class="grow" />
      <button
        type="button"
        class="btn ghost sm"
        :disabled="batchBusy || selectedIds.size === 0"
        data-testid="custom-batch-enable"
        @click="runBatchEnable(true)"
      >
        {{ tr('批量启用') }}
      </button>
      <button
        type="button"
        class="btn ghost sm"
        :disabled="batchBusy || selectedIds.size === 0"
        data-testid="custom-batch-disable"
        @click="runBatchEnable(false)"
      >
        {{ tr('批量停用') }}
      </button>
      <button
        type="button"
        class="btn ghost sm danger-text"
        :disabled="batchBusy || selectedIds.size === 0"
        data-testid="custom-batch-delete"
        @click="batchDeleteConfirm = true"
      >
        <Icon name="trash" :size="13" />
        {{ tr('批量删除') }}
      </button>
      <button
        type="button"
        class="btn ghost sm"
        data-testid="custom-batch-done"
        @click="toggleBatchMode"
      >
        {{ tr('完成') }}
      </button>
    </div>

    <!-- Clean Node Cards -->
    <ul
      v-if="filteredNodes.length > 0"
      ref="nodeGrid"
      class="custom-node-grid"
      :class="{ 'overlay-paused': overlayPaused, windowed }"
      @keydown.tab="onTab"
    >
      <li v-if="before" class="window-spacer" aria-hidden="true" :style="{ height: `${before}px` }" />
      <li
        v-for="{ item: node, index } in nodeRows"
        :data-window-index="index"
        :key="node.id"
        class="custom-node-card"
        :class="{
          disabled: !node.enabled,
          chained: node.enabled && dialerMeta(node.dialer).kind === 'chain',
          'has-warn': node.enabled && dialerMeta(node.dialer).kind === 'warn',
          'drag-over': dragOverNodeId === node.id,
          'menu-open': nodeMenuFor === node.id,
        }"
        :draggable="canReorder"
        :data-custom-node="node.id"
        @dragstart="onNodeDragStart($event, node.id)"
        @dragover="onNodeDragOver($event, node.id)"
        @drop="onNodeDrop($event, node.id)"
        @dragend="onNodeDragEnd"
      >
        <div class="custom-node-card-top">
          <button
            v-if="batchMode"
            type="button"
            role="checkbox"
            class="custom-batch-check"
            :class="{ checked: selectedIds.has(node.id) }"
            :aria-checked="selectedIds.has(node.id)"
            :aria-label="tr('选择 {0}', { 0: node.name })"
            :data-testid="`select-custom-node-${node.id}`"
            @click="toggleSelectNode(node.id)"
          >
            <Icon v-if="selectedIds.has(node.id)" name="check" :size="12" :stroke="2.6" />
          </button>
          <div class="custom-node-identity grow min0">
            <div class="custom-node-title-wrap min0">
              <span class="custom-proto-chip mono" :class="protocolTone(node.protocol)">
                {{ node.protocol.toUpperCase() }}
              </span>
              <strong class="custom-node-name ellipsis" :title="node.name">{{ node.name }}</strong>
            </div>
            <div
              v-if="extractEndpoint(node.raw_yaml) || isTailscaleNode(node) || isTestingNode(node.id) || nodeDelay(node.id) || !node.enabled || node.note"
              class="custom-node-meta-row min0"
            >
              <span
                v-if="isTailscaleNode(node) && tailscaleSummary(node)"
                class="custom-node-endpoint mono muted ellipsis"
                :title="tailscaleSummary(node)"
                :data-testid="`custom-node-ts-summary-${node.id}`"
              >
                {{ tailscaleSummary(node) }}
              </span>
              <span
                v-else-if="extractEndpoint(node.raw_yaml)"
                class="custom-node-endpoint mono muted ellipsis"
                :title="extractEndpoint(node.raw_yaml) ?? undefined"
              >
                {{ extractEndpoint(node.raw_yaml) }}
              </span>
              <span
                v-if="tailscaleBadge(node)"
                class="custom-node-delay"
                :class="tailscaleBadge(node)!.tone"
                :data-testid="`custom-node-ts-status-${node.id}`"
              >
                {{ tailscaleBadge(node)!.label }}
              </span>
              <span
                v-if="isTestingNode(node.id)"
                class="custom-node-delay mono muted"
                :data-testid="`custom-node-delay-${node.id}`"
              >{{ t('customNodes.testing') }}</span>
              <span
                v-else-if="nodeDelay(node.id)"
                class="custom-node-delay mono"
                :class="nodeDelayTone(nodeDelay(node.id))"
                :title="nodeDelay(node.id)?.error ? tr(nodeDelay(node.id)!.error!) : undefined"
                :data-testid="`custom-node-delay-${node.id}`"
              >
                {{ nodeDelayLabel(nodeDelay(node.id)) }}
              </span>
              <span v-if="!node.enabled" class="custom-node-note-tag">{{ tr('已停用') }}</span>
              <span v-else-if="node.note" class="custom-node-note-tag ellipsis" :title="node.note">{{ node.note }}</span>
            </div>
          </div>
          <div class="custom-node-actions">
            <Toggle
              :model-value="node.enabled"
              :busy="Boolean(store.busy[`customNodes:toggle:${node.id}`])"
              :label="node.name"
              :data-testid="`toggle-custom-node-${node.id}`"
              @update:model-value="(value) => toggleNode(node, value)"
            />
            <button
              type="button"
              class="icon-btn sm custom-node-tool"
              :disabled="isTestingNode(node.id)"
              :aria-busy="isTestingNode(node.id) || undefined"
              :title="kernelConnected ? t('customNodes.test') : t('customNodes.connectFirst')"
              :aria-label="t('customNodes.test')"
              :data-testid="`test-custom-node-${node.id}`"
              @click="testSingleNode(node)"
            >
              <span v-if="isTestingNode(node.id)" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="zap" :size="15" />
            </button>
            <div class="menu-anchor" @click.stop @keydown.esc.stop.prevent="closeNodeMenu(true)">
              <button
                type="button"
                class="icon-btn sm custom-node-tool"
                :title="tr('更多操作')"
                :aria-label="tr('更多操作')"
                aria-haspopup="menu"
                :aria-expanded="nodeMenuFor === node.id"
                :data-testid="`custom-node-more-${node.id}`"
                @click="nodeMenuFor = nodeMenuFor === node.id ? null : node.id"
              >
                <Icon name="more" :size="15" />
              </button>
              <Menu
                v-if="nodeMenuFor === node.id"
                :open="true"
                :items="nodeMenuItems(node, index)"
                :label="tr('节点操作')"
                @select="(item) => onNodeMenuSelect(node, index, item)"
                @close="closeNodeMenu(false)"
              />
            </div>
          </div>
        </div>

        <div class="custom-route-strip">
          <button
            type="button"
            class="custom-route-trigger grow min0"
            :title="tr('{0} · 点击调整中转方式', { 0: dialerMeta(node.dialer).fullLabel })"
            @click="emit('openEdit', node)"
          >
            <span class="custom-hop-pill" :class="dialerMeta(node.dialer).kind">
              <Icon :name="dialerMeta(node.dialer).icon" :size="12" />
              <span class="ellipsis">{{ dialerMeta(node.dialer).fullLabel }}</span>
            </span>
            <template v-if="node.dialer.kind !== 'direct'">
              <span class="custom-route-arrow" aria-hidden="true">→</span>
              <span class="custom-hop-exit ellipsis">{{ tr('此节点落地') }}</span>
            </template>
            <span
              v-if="rulesForNode(node.id).length > 0"
              class="custom-rule-hit-pill ellipsis"
              :title="rulesForNode(node.id).join('、')"
            >
              <Icon name="route" :size="11" />
              {{
                rulesForNode(node.id).length === 1
                  ? rulesForNode(node.id)[0]
                  : tr('{0} 条落地', { 0: rulesForNode(node.id).length })
              }}
            </span>
          </button>

          <button
            v-if="isTailscaleNode(node)"
            type="button"
            class="custom-quick-chain-btn custom-ts-workspace-btn"
            :title="tr('前往 Tailscale 工作区查看状态、授权或管理 Peer')"
            :data-testid="`open-tailscale-workspace-${node.id}`"
            @click="openTailscaleWorkspace"
          >
            <Icon name="network" :size="11" />
            <span>{{ tr('Tailscale 工作区') }}</span>
          </button>

          <button
            v-if="hasSubscription && node.enabled"
            type="button"
            class="custom-quick-chain-btn"
            :class="{ active: node.dialer.kind !== 'direct' }"
            :disabled="Boolean(store.busy['customNodes:save'])"
            :title="node.dialer.kind === 'direct' ? tr('一键切换为通过当前订阅链式落地') : tr('切换为直连出口')"
            :data-testid="`quick-chain-toggle-${node.id}`"
            @click="quickToggleChain(node)"
          >
            <Icon :name="node.dialer.kind === 'direct' ? 'globe' : 'zap'" :size="11" />
            <span>{{ node.dialer.kind === 'direct' ? tr('改链式') : tr('改直连') }}</span>
          </button>
        </div>
      </li>
      <li v-if="after" class="window-spacer" aria-hidden="true" :style="{ height: `${after}px` }" />
    </ul>
    <div v-else-if="nodes.length > 0" class="muted small custom-node-empty-filter">
      <span>{{ tr('没有匹配的自建节点') }}</span>
      <button type="button" class="btn ghost sm" @click="query = ''; routeFilter = 'all'">{{ tr('重置筛选') }}</button>
    </div>

    <Modal
      :open="Boolean(deleting)"
      :title="tr('删除自建节点')"
      @close="deleting = null"
    >
      <div v-if="deleting" class="stack-sm">
        <p>{{ t('customNodes.deleteConfirm', { name: deleting.name }) }}</p>
        <div
          v-if="deleteImpact.chainedNodes.length > 0 || deleteImpact.landingRules.length > 0"
          class="banner warn small"
          role="alert"
          data-testid="delete-custom-node-impact"
        >
          <Icon name="alert" :size="15" />
          <div class="grow stack-xs">
            <strong>{{ tr('删除后以下引用将失效，需重新指定目标：') }}</strong>
            <ul class="custom-error-list">
              <li v-if="deleteImpact.chainedNodes.length > 0">
                {{ tr('链式代理节点：') }}{{ deleteImpact.chainedNodes.map((n) => n.name).join('、') }}
              </li>
              <li v-if="deleteImpact.landingRules.length > 0">
                {{ tr('指定流量走落地规则：') }}{{ deleteImpact.landingRules.join('、') }}
              </li>
            </ul>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="deleting = null">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn danger"
          :disabled="deleting ? Boolean(store.busy[`customNodes:delete:${deleting.id}`]) : false"
          data-testid="confirm-delete-custom-node"
          @click="confirmDelete"
        >
          {{ tr('删除') }}
        </button>
      </template>
    </Modal>

    <Modal
      :open="Boolean(disabling)"
      :title="tr('停用自建节点')"
      @close="disabling = null"
    >
      <div v-if="disabling" class="stack-sm">
        <p>{{ tr('停用「{0}」会影响以下引用它的配置：', { 0: disabling.name }) }}</p>
        <div class="banner warn small" role="alert" data-testid="disable-custom-node-impact">
          <Icon name="alert" :size="15" />
          <div class="grow stack-xs">
            <ul class="custom-error-list">
              <li v-if="disableImpact.chainedNodes.length > 0">
                {{ tr('链式代理节点：') }}{{ disableImpact.chainedNodes.map((n) => n.name).join('、') }}
              </li>
              <li v-if="disableImpact.landingRules.length > 0">
                {{ tr('指定流量走落地规则：') }}{{ disableImpact.landingRules.join('、') }}
              </li>
            </ul>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="disabling = null">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn danger"
          :disabled="disabling ? Boolean(store.busy[`customNodes:toggle:${disabling.id}`]) : false"
          data-testid="confirm-disable-custom-node"
          @click="confirmDisable"
        >
          {{ tr('仍要停用') }}
        </button>
      </template>
    </Modal>

    <Modal
      :open="Boolean(directConfirming)"
      :title="tr('切换为直连出口？')"
      @close="directConfirming = null"
    >
      <p v-if="directConfirming">
        {{ tr('将「{0}」改为直连出口后，本机将直接连接该落地服务器，不再经过前置中转节点，落地服务端会看到你的真实网络 IP。', { 0: directConfirming.name }) }}
      </p>
      <template #footer>
        <button type="button" class="btn ghost" @click="directConfirming = null">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn primary"
          data-testid="confirm-quick-direct"
          @click="confirmQuickDirect"
        >
          {{ tr('确认改直连') }}
        </button>
      </template>
    </Modal>

    <Modal
      :open="disableFeatureConfirm"
      :title="tr('关闭自建节点功能？')"
      @close="disableFeatureConfirm = false"
    >
      <p>{{ tr('关闭后会隐藏自建节点面板并停止将自建节点叠加到订阅中；已保存的节点与落地规则仍会保留，可在设置中重新开启。') }}</p>
      <template #footer>
        <button type="button" class="btn ghost" @click="disableFeatureConfirm = false">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn danger"
          data-testid="confirm-disable-custom-feature"
          @click="confirmDisableFeature"
        >
          {{ tr('确认关闭') }}
        </button>
      </template>
    </Modal>

    <Modal
      :open="batchDeleteConfirm"
      :title="tr('批量删除自建节点')"
      @close="batchDeleteConfirm = false"
    >
      <div class="stack-sm">
        <p>{{ tr('确定删除选中的 {0} 个自建节点？此操作无法撤销。', { 0: selectedIds.size }) }}</p>
        <div
          v-if="batchDeleteImpact.chainedNodes.length > 0 || batchDeleteImpact.landingRules.length > 0"
          class="banner warn small"
          role="alert"
        >
          <Icon name="alert" :size="15" />
          <div class="grow stack-xs">
            <strong>{{ tr('删除后以下引用将失效，需重新指定目标：') }}</strong>
            <ul class="custom-error-list">
              <li v-if="batchDeleteImpact.chainedNodes.length > 0">
                {{ tr('链式代理节点：') }}{{ batchDeleteImpact.chainedNodes.map((n) => n.name).join('、') }}
              </li>
              <li v-if="batchDeleteImpact.landingRules.length > 0">
                {{ tr('指定流量走落地规则：') }}{{ batchDeleteImpact.landingRules.join('、') }}
              </li>
            </ul>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="batchBusy" @click="batchDeleteConfirm = false">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn danger"
          :disabled="batchBusy"
          data-testid="confirm-batch-delete-custom-nodes"
          @click="confirmBatchDelete"
        >
          <span v-if="batchBusy" class="spinner xs" aria-hidden="true" />
          {{ tr('确认删除') }}
        </button>
      </template>
    </Modal>

    <NodeShareModal
      :open="Boolean(sharingNode)"
      :node="sharingNode"
      @close="sharingNode = null"
    />
  </section>
</template>

<style scoped>
.custom-node-delay {
  flex: none;
  padding: 2px 7px;
  border-radius: 999px;
  border: 1px solid transparent;
  font-size: max(var(--font-min), 11px);
  font-weight: 620;
  font-variant-numeric: tabular-nums;
  line-height: 1.3;
  background: var(--sunken);
  color: var(--text-2);
}

.custom-node-delay.good {
  background: var(--good-soft);
  border-color: color-mix(in srgb, var(--good) 22%, transparent);
  color: var(--good-ink);
}

.custom-node-delay.fair {
  background: var(--fair-soft);
  border-color: color-mix(in srgb, var(--fair) 24%, transparent);
  color: var(--fair-ink);
}

.custom-node-delay.poor,
.custom-node-delay.fail {
  background: var(--poor-soft);
  border-color: color-mix(in srgb, var(--poor) 24%, transparent);
  color: var(--poor-ink);
}

.custom-node-delay.info {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent);
}

:global(.compact .custom-nodes-workspace .custom-hero-actions),
.custom-nodes-workspace.is-compact .custom-hero-actions {
  width: 100%;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

:global(.compact .custom-nodes-workspace .custom-hero-actions > .btn.sm),
.custom-nodes-workspace.is-compact .custom-hero-actions > .btn.sm {
  flex: 1 1 auto;
  min-height: 38px;
}

:global(.compact .custom-nodes-workspace .custom-hero-actions > .menu-anchor),
.custom-nodes-workspace.is-compact .custom-hero-actions > .menu-anchor {
  margin-left: auto;
  flex: none;
}

:global(.compact .custom-nodes-workspace .custom-node-card-top),
.custom-nodes-workspace.is-compact .custom-node-card-top {
  flex-wrap: nowrap;
  align-items: flex-start;
  gap: 10px;
}

:global(.compact .custom-nodes-workspace .custom-node-tool),
.custom-nodes-workspace.is-compact .custom-node-tool {
  position: relative;
  width: 36px;
  height: 36px;
  min-width: 36px;
  min-height: 36px;
}

:global(.compact .custom-nodes-workspace .custom-node-tool::after),
.custom-nodes-workspace.is-compact .custom-node-tool::after {
  content: '';
  position: absolute;
  inset: -4px;
}

:global(.compact .custom-nodes-workspace .custom-quick-chain-btn),
.custom-nodes-workspace.is-compact .custom-quick-chain-btn {
  min-height: 32px;
}

:global(.compact .custom-nodes-workspace .custom-quick-chain-btn::after),
.custom-nodes-workspace.is-compact .custom-quick-chain-btn::after {
  content: '';
  position: absolute;
  inset: -6px 0;
}

:global(.compact .custom-nodes-workspace .custom-filter-chips),
.custom-nodes-workspace.is-compact .custom-filter-chips {
  flex-wrap: nowrap;
  overflow-x: auto;
  scrollbar-width: none;
  padding-bottom: 2px;
}

:global(.compact .custom-nodes-workspace .custom-filter-chips::-webkit-scrollbar),
.custom-nodes-workspace.is-compact .custom-filter-chips::-webkit-scrollbar {
  display: none;
}

.custom-node-title-wrap {
  flex-wrap: nowrap;
}

.custom-batch-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding: 9px 12px;
  border-radius: var(--radius-card);
  border: 1px solid var(--card-border);
  background: var(--card-bg);
  box-shadow: var(--card-shadow), var(--card-highlight);
}

.custom-batch-check {
  flex: none;
  width: 20px;
  height: 20px;
  border-radius: 6px;
  border: 1.5px solid var(--border-strong);
  background: var(--sunken);
  color: var(--on-accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  padding: 0;
}

.custom-batch-check.checked {
  background: var(--accent);
  border-color: var(--accent);
}

.custom-node-card:has(.menu),
.custom-node-card.menu-open {
  position: relative;
  overflow: visible;
  z-index: 40;
}

.custom-node-card.disabled:has(.menu),
.custom-node-card.disabled.menu-open {
  opacity: 1;
}

.custom-node-card[draggable="true"] {
  cursor: grab;
}

.custom-node-card.drag-over {
  border-color: var(--accent);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 22%, transparent);
}
</style>
