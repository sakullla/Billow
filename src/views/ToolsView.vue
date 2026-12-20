<script setup lang="ts">
import { computed, ref } from 'vue'
import Icon from '../components/Icon.vue'
import TroubleshootingPanel from '../components/TroubleshootingPanel.vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import { haptic } from '../lib/ui/haptics'

defineProps<{ compact?: boolean; embedded?: boolean }>()
const store = useStore()
const troubleshooting = ref<InstanceType<typeof TroubleshootingPanel>>()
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

function openBandwidthTestTool() {
  if (store.isIos.value) haptic('light')
  store.openBandwidthTest()
}

const rulesSummary = computed(() => {
  const mode = snap.value.mode
  if (mode === 'global') return tr('全局模式不分流')
  if (mode === 'direct') return tr('直连模式不分流')
  const custom = store.visualRules.value.rules.filter((rule) => rule.enabled).length
  return custom ? tr('{0} 条自定义规则', { 0: custom }) : tr('按规则分流')
})

const exitIpSummary = computed(() => {
  if (!snap.value.connected) return tr('连接后可用')
  if (store.exitIpBusy.value) return tr('查询中…')
  if (store.exitIp.value?.ip) return store.exitIp.value.ip
  return tr('按需检测出口')
})

/** Opens the exit IP sheet in place; offline it explains why and offers to connect (R7). */
function openExitIpTool() {
  if (store.isIos.value) haptic('light')
  store.openExitIpSheet()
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
      <section class="sgroup">
        <header class="sgroup-head"><h3>{{ tr('运行监控') }}</h3></header>
        <div class="sgroup-card">
          <button type="button" class="srow srow-nav srow-cat" data-tool="connections" @click="openTool('connections')">
            <span class="icon-pill cat-icon tone-accent"><Icon name="activity" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('连接') }}</span>
              <span class="srow-desc">{{ tr('实时活动连接与流量明细') }}</span>
            </div>
            <span class="srow-value tabular">{{ snap.connected ? tr('{0} 个活动', { 0: snap.connection_total }) : tr('未连接') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button type="button" class="srow srow-nav srow-cat" data-tool="logs" @click="openTool('logs')">
            <span class="icon-pill cat-icon tone-accent"><Icon name="terminal" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('日志') }}</span>
              <span class="srow-desc">{{ tr('内核运行输出与级别筛选') }}</span>
            </div>
            <span class="srow-value tabular">{{ snap.logs.length ? tr('{0} 条', { 0: snap.logs.length }) : tr('暂无') }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>
        </div>
      </section>

      <section class="sgroup">
        <header class="sgroup-head"><h3>{{ tr('分流与资源') }}</h3></header>
        <div class="sgroup-card">
          <button type="button" class="srow srow-nav srow-cat" data-tool="rules" @click="openTool('rules')">
            <span class="icon-pill cat-icon tone-accent"><Icon name="route" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('规则') }}</span>
              <span class="srow-desc">{{ tr('分流规则与命中') }}</span>
            </div>
            <span class="srow-value tabular">{{ rulesSummary }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>

          <button type="button" class="srow srow-nav srow-cat" data-tool="resources" @click="openTool('resources')">
            <span class="icon-pill cat-icon tone-accent"><Icon name="database" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('外部资源') }}</span>
              <span class="srow-desc">{{ tr('规则集与代理集') }}</span>
            </div>
            <span v-if="!snap.kernel_running" class="srow-value">{{ tr('连接后可用') }}</span>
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
            <span class="icon-pill cat-icon tone-accent"><Icon name="search" :size="16" /></span>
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
            <span class="icon-pill cat-icon tone-accent"><Icon name="bar-chart" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('流量统计') }}</span>
              <span class="srow-desc">{{ tr('历史用量与趋势') }}</span>
            </div>
            <span class="srow-value">{{ store.app.value?.traffic_history ? tr('记录中') : tr('未记录') }}</span>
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
              <span class="srow-desc">{{ tr('检测当前代理出口与归属地') }}</span>
            </div>
            <span class="srow-value tabular" :class="{ mono: Boolean(snap.connected && store.exitIp.value?.ip) }">{{ exitIpSummary }}</span>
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
            <span class="icon-pill cat-icon tone-accent"><Icon name="shield" :size="16" /></span>
            <div class="srow-main">
              <span class="srow-title">{{ tr('泄漏检测') }}</span>
              <span class="srow-desc">{{ tr('DNS、IPv6 与 WebRTC 是否绕过代理') }}</span>
            </div>
            <span v-if="!snap.connected" class="srow-value">{{ tr('连接后可用') }}</span>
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
              <span class="srow-desc">{{ tr('按需单次下载测速（限时限流，零后台请求）') }}</span>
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

.tools-sections .srow-value.tabular {
  font-variant-numeric: tabular-nums;
}
</style>
