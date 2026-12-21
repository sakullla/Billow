<script setup lang="ts">
import { computed } from 'vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'

const store = useStore()
const server = useServerMode()
const snap = computed(() => store.snapshot.value)
const mobile = computed(() => store.isIos.value || store.isAndroid.value)
const editable = computed(() => server.value || (!mobile.value && !snap.value.packet_tunnel))
const bypass = computed(() => (editable.value ? (snap.value.settings.system_proxy.tailscale_bypass || '').trim() : ''))
const isRust = computed(() => (snap.value.running_engine ?? store.displayedKernel.value.id) === 'rust')

const tailscaleNames = computed(() => {
  const names = new Set<string>()
  for (const node of snap.value.custom_nodes.nodes) {
    if (node.enabled && node.protocol.toLowerCase() === 'tailscale') names.add(node.name)
  }
  for (const group of snap.value.node_catalog) {
    for (const node of group.nodes) {
      if (node.node_type.toLowerCase() === 'tailscale') names.add(node.name)
    }
  }
  return Array.from(names)
})

const status = computed(() => {
  if (snap.value.kernel_running && isRust.value && tailscaleNames.value.length) {
    const live = tailscaleNames.value
      .map((name) => store.tailscaleStatuses.value[name])
      .filter((item): item is NonNullable<typeof item> => Boolean(item))
    if (live.some((item) => item.phase === 'online')) return tr('已在线')
    if (live.some((item) => item.phase === 'connecting')) return tr('连接中')
    if (live.some((item) => item.phase === 'pending_auth')) return tr('待授权')
    if (live.some((item) => item.phase === 'authorized')) return tr('已授权待连接')
    if (live.some((item) => item.phase === 'idle')) return tr('待连接')
    if (live.some((item) => item.phase === 'key_expired' || item.phase === 'error')) return tr('状态异常')
  }
  if (bypass.value) {
    return bypass.value === 'network' ? tr('共存中 · 整个网段') : tr('共存中 · {0}', { 0: bypass.value })
  }
  if (tailscaleNames.value.length) return tr('已配置')
  return tr('管理工作区')
})

function openWorkspace() {
  store.openSettings('tailscale')
}
</script>

<template>
  <SettingsRow
    nav
    title="Tailscale"
    icon="network"
    :value="status"
    :description="tr('内置节点、授权、托管分流、Peer 拓扑与官方共存')"
    data-testid="open-tailscale-pane"
    @open="openWorkspace"
  />
</template>
