<script setup lang="ts">
import { computed } from 'vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import { tailscaleSummaryOf } from '../../lib/tailscaleStage'
import { useServerMode } from '../../lib/webSession'

const store = useStore()
const server = useServerMode()

/** Same stage label as the Tailscale category pill; coexistence also names its target. */
const status = computed(() => {
  const summary = tailscaleSummaryOf(store, server.value)
  if (summary.kind === 'coexist') {
    return summary.bypass === 'network' ? tr('共存中 · 整个网段') : tr('共存中 · {0}', { 0: summary.bypass })
  }
  return summary.label
})

function openWorkspace() {
  store.openSettings('tailscale')
}
</script>

<template>
  <SettingsRow
    nav
    title="Tailscale"
    icon="link"
    :value="status"
    :description="tr('内置节点、授权、托管分流、Peer 拓扑与官方共存')"
    data-testid="open-tailscale-pane"
    @open="openWorkspace"
  />
</template>
