<script setup lang="ts">
import { computed, ref } from 'vue'
import Icon from '../components/Icon.vue'
import TroubleshootingPanel from '../components/TroubleshootingPanel.vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import { haptic } from '../lib/ui/haptics'

/** Phone diagnostics sub-page: checks that run on demand. Pages and traffic stats open from the settings root. */
const store = useStore()
const troubleshooting = ref<InstanceType<typeof TroubleshootingPanel>>()
const snap = computed(() => store.snapshot.value)

function openDnsQueryTool() {
  if (store.isIos.value) haptic('light')
  store.openDnsQuery()
}

function openNetworkCheckTool(tab: 'services' | 'leak') {
  if (store.isIos.value) haptic('light')
  store.openNetworkCheck(tab)
}

function openBandwidthTestTool() {
  if (store.isIos.value) haptic('light')
  store.openBandwidthTest()
}

const exitIp = computed(() => (snap.value.connected ? store.exitIp.value?.ip : undefined))

/** Opens the exit IP sheet in place; offline it explains why and offers to connect (R7). */
function openExitIpTool() {
  if (store.isIos.value) haptic('light')
  store.openExitIpSheet()
}
</script>

<template>
  <div class="tools-sections" data-testid="tool-grid">
    <div class="sgroup-card">
      <button type="button" class="srow srow-nav" data-testid="tool-troubleshoot" @click="troubleshooting?.open()">
        <span class="icon-pill cat-icon tone-accent"><Icon name="activity" :size="16" /></span>
        <span class="srow-main">
          <span class="srow-title">{{ tr('连接排障') }}</span>
          <span class="srow-desc">{{ tr('检查流量接管与转发') }}</span>
        </span>
        <Icon name="chevron-right" :size="16" class="srow-chevron" />
      </button>
    </div>
    <TroubleshootingPanel ref="troubleshooting" />
    <p v-if="!snap.connected" class="settings-note tools-offline" role="note" data-testid="tools-offline">
      <Icon name="info" :size="14" />
      <span>{{ tr('当前未连接，以下工具需连接后使用') }}</span>
    </p>
    <section class="sgroup">
      <header class="sgroup-head"><h3>{{ tr('网络诊断') }}</h3></header>
      <div class="sgroup-card">
        <button
          type="button"
          class="srow srow-nav srow-cat"
          data-tool="dns-query"
          data-testid="tool-dns-query"
          @click="openDnsQueryTool"
        >
          <span class="icon-pill cat-icon tone-accent"><Icon name="search" :size="16" /></span>
          <div class="srow-main">
            <span class="srow-title">{{ tr('DNS 查询') }}</span>
            <span class="srow-desc">{{ tr('解析域名与记录') }}</span>
          </div>
          <Icon name="chevron-right" :size="16" class="srow-chevron" />
        </button>

        <button
          type="button"
          class="srow srow-nav srow-cat"
          data-tool="exit-ip"
          data-testid="tool-exit-ip"
          @click="openExitIpTool"
        >
          <span class="icon-pill cat-icon tone-accent"><Icon name="locate" :size="16" /></span>
          <div class="srow-main">
            <span class="srow-title">{{ tr('出口 IP') }}</span>
            <span class="srow-desc">{{ tr('当前出口与归属地') }}</span>
          </div>
          <span v-if="exitIp" class="srow-value mono">{{ exitIp }}</span>
          <Icon name="chevron-right" :size="16" class="srow-chevron" />
        </button>

        <button
          type="button"
          class="srow srow-nav srow-cat"
          data-tool="service-check"
          data-testid="tool-service-check"
          @click="openNetworkCheckTool('services')"
        >
          <span class="icon-pill cat-icon tone-accent"><Icon name="globe" :size="16" /></span>
          <div class="srow-main">
            <span class="srow-title">{{ tr('服务可用性检测') }}</span>
            <span class="srow-desc">{{ tr('ChatGPT、Netflix 等能否使用') }}</span>
          </div>
          <Icon name="chevron-right" :size="16" class="srow-chevron" />
        </button>

        <button
          type="button"
          class="srow srow-nav srow-cat"
          data-tool="leak-test"
          data-testid="tool-leak-test"
          @click="openNetworkCheckTool('leak')"
        >
          <span class="icon-pill cat-icon tone-accent"><Icon name="shield" :size="16" /></span>
          <div class="srow-main">
            <span class="srow-title">{{ tr('泄漏检测') }}</span>
            <span class="srow-desc">{{ tr('检查 DNS、IPv6 与 WebRTC') }}</span>
          </div>
          <Icon name="chevron-right" :size="16" class="srow-chevron" />
        </button>

        <button
          type="button"
          class="srow srow-nav srow-cat"
          data-tool="bandwidth-test"
          data-testid="tool-bandwidth-test"
          @click="openBandwidthTestTool"
        >
          <span class="icon-pill cat-icon tone-accent"><Icon name="zap" :size="16" /></span>
          <div class="srow-main">
            <span class="srow-title">{{ tr('带宽测速') }}</span>
            <span class="srow-desc">{{ tr('单次下载测速，限时限流') }}</span>
          </div>
          <Icon name="chevron-right" :size="16" class="srow-chevron" />
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.tools-sections {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.tools-sections .sgroup-card {
  background: var(--card-bg);
  border: 1px solid var(--card-border);
  box-shadow: var(--card-shadow), var(--card-highlight);
}

.tools-sections .icon-pill.cat-icon {
  width: 34px;
  height: 34px;
  border-radius: 10px;
}

.tools-offline {
  margin: 0;
}
</style>
