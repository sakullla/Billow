<script setup lang="ts">
import type { Component } from 'vue'
import { paneOf, type CategoryId } from '../../lib/settings/catalog'
import AboutPane from './AboutPane.vue'
import AppearancePane from './AppearancePane.vue'
import DataPane from './DataPane.vue'
import DeveloperPane from './DeveloperPane.vue'
import DnsPane from './DnsPane.vue'
import GeneralPane from './GeneralPane.vue'
import KernelPane from './KernelPane.vue'
import NetworkPane from './NetworkPane.vue'
import NodesPane from './NodesPane.vue'
import ProxyPane from './ProxyPane.vue'
import StatsPane from './StatsPane.vue'
import TailscalePane from './TailscalePane.vue'
import TunPane from './TunPane.vue'

/** The panes of one settings category; several stand below each other, each with its name. */
defineProps<{
  panes: readonly CategoryId[]
  compact?: boolean
}>()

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
  developer: DeveloperPane,
  kernel: KernelPane,
  backup: DataPane,
  about: AboutPane,
}
</script>

<template>
  <div v-if="panes.length === 1" class="settings-pane" :data-pane="panes[0]">
    <component :is="PANES[panes[0]!]" :compact="compact" />
  </div>
  <div v-else class="settings-pane" data-testid="settings-flat-stack">
    <div v-for="id in panes" :key="id" class="settings-pane-block" :data-pane="id">
      <header class="sgroup-head">
        <h3>{{ paneOf(id).label() }}</h3>
      </header>
      <component :is="PANES[id]" :compact="compact" />
    </div>
  </div>
</template>
