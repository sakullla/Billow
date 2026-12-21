<script setup lang="ts">
import { computed, type Component } from 'vue'
import { tr } from '../../lib/i18n'
import { paneOf, type CategoryId } from '../../lib/settings/catalog'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'
import AboutPane from './AboutPane.vue'
import AppearancePane from './AppearancePane.vue'
import DataPane from './DataPane.vue'
import DnsPane from './DnsPane.vue'
import GeneralPane from './GeneralPane.vue'
import KernelPane from './KernelPane.vue'
import NetworkPane from './NetworkPane.vue'
import NodesPane from './NodesPane.vue'
import ProxyPane from './ProxyPane.vue'
import StatsPane from './StatsPane.vue'
import TailscalePane from './TailscalePane.vue'
import TunPane from './TunPane.vue'

/**
 * Renders the panes belonging to one settings category:
 * - Single pane: rendered directly.
 * - `layout === 'tabs'` (Proxy & Takeover, Network & DNS, Kernel & Backup): crisp segmented switcher with live status pills, zero accordions.
 * - `layout === 'stack'` (Appearance & Home): flat vertical sections with clear pane headings, everything immediately visible.
 */
const props = defineProps<{
  panes: readonly CategoryId[]
  layout?: 'tabs' | 'stack'
  /** Active sub-tab when `layout === 'tabs'`. */
  activePane?: CategoryId
  compact?: boolean
}>()

const emit = defineEmits<{ select: [id: CategoryId] }>()

const store = useStore()
const server = useServerMode()
const snap = computed(() => store.snapshot.value)

const currentSubPane = computed<CategoryId>(() =>
  props.activePane && props.panes.includes(props.activePane) ? props.activePane : props.panes[0]!,
)

function tailscaleTabStatus(): { on: boolean; warn?: boolean; label: string } | null {
  const s = snap.value
  const mobile = store.isIos.value || store.isAndroid.value
  const editable = server.value || (!mobile && !s.packet_tunnel)
  const bypass = editable ? (s.settings.system_proxy.tailscale_bypass || '').trim() : ''
  const isRust = (s.running_engine ?? store.displayedKernel.value.id) === 'rust'

  const names = new Set<string>()
  for (const node of s.custom_nodes.nodes) {
    if (node.enabled && node.protocol.toLowerCase() === 'tailscale') names.add(node.name)
  }
  for (const group of s.node_catalog) {
    for (const node of group.nodes) {
      if (node.node_type.toLowerCase() === 'tailscale') names.add(node.name)
    }
  }

  if (s.kernel_running && isRust && names.size > 0) {
    const live = [...names]
      .map((name) => store.tailscaleStatuses.value[name])
      .filter((item): item is NonNullable<typeof item> => Boolean(item))
    if (live.some((item) => item.phase === 'online')) return { on: true, label: tr('已在线') }
    if (live.some((item) => item.phase === 'connecting')) return { on: false, label: tr('连接中') }
    if (live.some((item) => item.phase === 'pending_auth' || item.phase === 'unregistered')) {
      return { on: false, warn: true, label: tr('待授权') }
    }
    if (live.some((item) => item.phase === 'authorized')) return { on: false, label: tr('已授权待连接') }
    if (live.some((item) => item.phase === 'idle')) return { on: false, label: tr('待连接') }
    if (live.some((item) => item.phase === 'key_expired' || item.phase === 'error')) {
      return { on: false, warn: true, label: tr('异常') }
    }
  }
  if (Boolean(bypass) && Boolean(s.tailscale_routing_state?.conflict_with_bypass)) {
    return { on: false, warn: true, label: tr('规则冲突') }
  }
  if (bypass) return { on: true, label: tr('共存中') }
  if (s.tailscale_routing_state?.status === 'active') return { on: true, label: tr('已配置') }
  if (names.size > 0) return { on: false, label: tr('已配置') }
  return null
}

function subTabStatus(id: CategoryId): { on: boolean; warn?: boolean; label: string } | null {
  if (id === 'proxy') return { on: snap.value.system_proxy, label: snap.value.system_proxy ? tr('已开启') : tr('已关闭') }
  if (id === 'tun') return { on: snap.value.tun, label: snap.value.tun ? tr('已开启') : tr('已关闭') }
  if (id === 'dns' && snap.value.settings.dns_override) return { on: true, label: tr('已覆写') }
  if (id === 'tailscale') return tailscaleTabStatus()
  return null
}

function onSubTabsKeydown(event: KeyboardEvent) {
  if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight' && event.key !== 'Home' && event.key !== 'End') return
  const index = props.panes.indexOf(currentSubPane.value)
  if (index < 0 || props.panes.length < 2) return
  event.preventDefault()
  const nextIndex =
    event.key === 'Home'
      ? 0
      : event.key === 'End'
        ? props.panes.length - 1
        : (index + (event.key === 'ArrowRight' ? 1 : -1) + props.panes.length) % props.panes.length
  const nextId = props.panes[nextIndex]
  if (!nextId) return
  emit('select', nextId)
  const list = event.currentTarget as HTMLElement | null
  list?.querySelector<HTMLButtonElement>(`[data-subtab="${nextId}"]`)?.focus()
}

const PANES: Record<CategoryId, Component> = {
  general: GeneralPane,
  proxy: ProxyPane,
  tun: TunPane,
  network: NetworkPane,
  nodes: NodesPane,
  // Legacy tab name; catalog resolves it to `nodes` before it reaches here.
  behavior: NodesPane,
  appearance: AppearancePane,
  stats: StatsPane,
  dns: DnsPane,
  tailscale: TailscalePane,
  kernel: KernelPane,
  backup: DataPane,
  about: AboutPane,
}
</script>

<template>
  <div v-if="panes.length === 1" class="settings-pane" :data-pane="panes[0]">
    <component :is="PANES[panes[0]!]" :compact="compact" />
  </div>
  <div v-else-if="layout === 'tabs'" class="settings-subtabs-wrap">
    <div
      class="settings-subtabs"
      role="tablist"
      :aria-label="tr('子分类')"
      data-testid="settings-subtabs"
      @keydown="onSubTabsKeydown"
    >
      <button
        v-for="id in panes"
        :key="id"
        type="button"
        role="tab"
        class="settings-subtab"
        :class="{ active: currentSubPane === id }"
        :aria-selected="currentSubPane === id"
        :tabindex="currentSubPane === id ? 0 : -1"
        :data-subtab="id"
        :data-testid="`subtab-${id}`"
        @click="emit('select', id)"
      >
        <span class="settings-subtab-label">{{ paneOf(id).label() }}</span>
        <span
          v-if="subTabStatus(id)"
          class="settings-subtab-state"
          :class="{ on: subTabStatus(id)!.on, warn: subTabStatus(id)!.warn }"
          :data-testid="`pane-status-${id}`"
        >{{ subTabStatus(id)!.label }}</span>
      </button>
    </div>
    <div :key="currentSubPane" class="settings-pane" :data-pane="currentSubPane">
      <component :is="PANES[currentSubPane]" :compact="compact" />
    </div>
  </div>
  <div v-else class="settings-pane settings-flat-stack">
    <div v-for="id in panes" :key="id" class="settings-pane-block" :data-pane="id">
      <header class="sgroup-head settings-stack-head">
        <h3>{{ paneOf(id).label() }}</h3>
      </header>
      <component :is="PANES[id]" :compact="compact" />
    </div>
  </div>
</template>
