<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../components/Icon.vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import { haptic } from '../lib/ui/haptics'

defineProps<{ compact?: boolean; embedded?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)

function openTool(page: 'connections' | 'logs' | 'rules' | 'resources') {
  if (store.isIos.value) haptic('light')
  store.go(page)
}

function openDnsQueryTool() {
  if (store.isIos.value) haptic('light')
  store.openDnsQuery()
}

function openNetworkCheckTool(tab: 'services' | 'leak') {
  if (store.isIos.value) haptic('light')
  store.openNetworkCheck(tab)
}

function openTrafficStatsTool() {
  if (store.isIos.value) haptic('light')
  store.openTrafficStats()
}

const exitIpSummary = computed(() => {
  if (!snap.value.connected) return tr('连接后可用')
  if (store.exitIpBusy.value) return tr('查询中…')
  if (store.exitIp.value?.ip) return store.exitIp.value.ip
  return tr('按需检测出口')
})

function openExitIpTool() {
  if (store.isIos.value) haptic('light')
  if (!snap.value.connected) {
    store.toast(tr('连接后才能查询出口 IP'), 'info')
    return
  }
  store.go('home')
  void store.queryExitIp({ manual: true })
}
</script>

<template>
  <div :class="embedded ? 'tools-embedded' : 'page settings settings-phone tools-page'">
    <header v-if="!embedded" class="page-head">
      <div>
        <h1>{{ tr('工具') }}</h1>
        <p class="muted small">
          {{
            snap.connected
              ? tr('已连接 · {0} 个活动', { 0: snap.connection_total })
              : tr('监控、分流与网络诊断')
          }}
        </p>
      </div>
    </header>

    <div class="tools-sections" data-testid="tool-grid">
      <section class="sgroup">
        <header class="sgroup-head"><h3>{{ tr('运行监控') }}</h3></header>
        <div class="sgroup-card">
          <button type="button" class="srow srow-nav srow-cat" data-tool="connections" @click="openTool('connections')">
            <span class="cat-icon blue"><Icon name="activity" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('连接') }}</span>
              <span class="srow-desc">{{ tr('实时活动连接与流量明细') }}</span>
            </div>
            <span class="srow-value">{{ snap.connected ? tr('{0} 个活动', { 0: snap.connection_total }) : tr('未连接') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button type="button" class="srow srow-nav srow-cat" data-tool="logs" @click="openTool('logs')">
            <span class="cat-icon amber"><Icon name="terminal" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('日志') }}</span>
              <span class="srow-desc">{{ tr('内核运行输出与级别筛选') }}</span>
            </div>
            <span class="srow-value">{{ snap.logs.length ? tr('{0} 条', { 0: snap.logs.length }) : tr('暂无') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>
        </div>
      </section>

      <section class="sgroup">
        <header class="sgroup-head"><h3>{{ tr('分流与资源') }}</h3></header>
        <div class="sgroup-card">
          <button type="button" class="srow srow-nav srow-cat" data-tool="rules" @click="openTool('rules')">
            <span class="cat-icon violet"><Icon name="route" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('规则') }}</span>
              <span class="srow-desc">{{ tr('分流规则与命中') }}</span>
            </div>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button type="button" class="srow srow-nav srow-cat" data-tool="resources" @click="openTool('resources')">
            <span class="cat-icon green"><Icon name="database" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('外部资源') }}</span>
              <span class="srow-desc">{{ tr('规则集与代理集') }}</span>
            </div>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>
        </div>
      </section>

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
            <span class="cat-icon blue"><Icon name="search" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('DNS 查询') }}</span>
              <span class="srow-desc">{{ tr('解析域名与记录') }}</span>
            </div>
            <span v-if="!snap.kernel_running" class="srow-value">{{ tr('连接后可用') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button
            type="button"
            class="srow srow-nav srow-cat"
            data-tool="traffic-stats"
            data-testid="tool-traffic-stats"
            @click="openTrafficStatsTool"
          >
            <span class="cat-icon green"><Icon name="bar-chart" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('流量统计') }}</span>
              <span class="srow-desc">{{ tr('历史用量与趋势') }}</span>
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
            <span class="cat-icon teal"><Icon name="locate" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('出口 IP') }}</span>
              <span class="srow-desc">{{ tr('检测当前代理出口与归属地') }}</span>
            </div>
            <span class="srow-value" :class="{ mono: Boolean(snap.connected && store.exitIp.value?.ip) }">{{ exitIpSummary }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button
            type="button"
            class="srow srow-nav srow-cat"
            data-tool="service-check"
            data-testid="tool-service-check"
            @click="openNetworkCheckTool('services')"
          >
            <span class="cat-icon violet"><Icon name="globe" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('服务可用性检测') }}</span>
              <span class="srow-desc">{{ tr('ChatGPT、Netflix 等服务能否使用') }}</span>
            </div>
            <span v-if="!snap.connected" class="srow-value">{{ tr('连接后可用') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button
            type="button"
            class="srow srow-nav srow-cat"
            data-tool="leak-test"
            data-testid="tool-leak-test"
            @click="openNetworkCheckTool('leak')"
          >
            <span class="cat-icon amber"><Icon name="shield" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('泄漏检测') }}</span>
              <span class="srow-desc">{{ tr('DNS、IPv6 与 WebRTC 是否绕过代理') }}</span>
            </div>
            <span v-if="!snap.connected" class="srow-value">{{ tr('连接后可用') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.tools-sections {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
</style>
