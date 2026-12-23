<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../../components/Icon.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { t, tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'

/**
 * 首页与统计: what the home page shows (exit IP, today's usage) and the local
 * traffic history. The default-off extras (exit IP details, insights, today's
 * usage) stay folded, so the defaults read as before (R7.7, R10.1).
 */
defineProps<{ compact?: boolean }>()
const store = useStore()
const app = computed(() => store.app.value)

const advancedCount = computed(() => {
  const prefs = app.value
  if (!prefs) return 0
  let count = prefs.exit_ip_details ? 1 : 0
  if (prefs.traffic_history && prefs.traffic_insights) count += 1
  if (prefs.home_today_usage) count += 1
  return count
})
const advancedTitle = computed(() =>
  advancedCount.value
    ? `${tr('首页与统计高级设置')} · ${tr('已自定义 {0} 项', { 0: advancedCount.value })}`
    : tr('首页与统计高级设置'),
)
const advancedSummary = computed(() => tr('出口 IP 详情、流量洞察与首页今日用量'))

/** Query now in the in-place exit IP sheet; offline the sheet explains why and offers to connect. */
function queryExitIpNow() {
  store.openExitIpSheet()
  if (store.connected.value && !store.exitIpBusy.value) void store.queryExitIp({ manual: true })
}
</script>

<template>
  <div class="settings-cols">
    <div class="settings-col">
      <SettingsSection v-if="app" data-testid="settings-network">
        <SettingsRow
          :title="t('settings.exitIp.auto')"
          :description="t('settings.exitIp.detail')"
          setting="exit-ip"
          :stacked="compact"
          data-testid="auto-exit-ip-setting"
        >
          <div class="traffic-row-actions">
            <button
              type="button"
              class="btn ghost sm"
              :disabled="store.exitIpBusy.value"
              :title="store.connected.value ? t('exitIp.query') : t('exitIp.offline')"
              data-testid="manual-exit-ip-btn"
              @click="queryExitIpNow"
            >
              <Icon name="locate" :size="14" />{{ store.exitIpBusy.value ? t('exitIp.querying') : t('exitIp.query') }}
            </button>
            <Toggle
              :model-value="app.auto_exit_ip"
              :label="t('settings.exitIp.auto')"
              data-testid="auto-exit-ip-toggle"
              @update:model-value="store.setAutoExitIp"
            />
          </div>
        </SettingsRow>
        <SettingsRow
          :title="t('settings.traffic.title')"
          :description="t('settings.traffic.detail', { days: store.trafficStats.value?.retention_days ?? 90 })"
          setting="traffic-history"
          :stacked="compact"
          data-testid="traffic-history-setting"
        >
          <div class="traffic-row-actions">
            <button
              type="button"
              class="btn ghost sm"
              data-testid="open-traffic-stats"
              @click="store.openTrafficStats"
            >
              <Icon name="activity" :size="14" />{{ t('settings.traffic.viewButton') }}
            </button>
            <Toggle
              :model-value="app.traffic_history"
              :label="t('settings.traffic.record')"
              data-testid="traffic-history-toggle"
              @update:model-value="store.setTrafficRecording"
            />
          </div>
        </SettingsRow>
      </SettingsSection>
    </div>
    <div class="settings-col">
      <!-- Default-off extras stay folded; search opens the fold (R3, R7, R9). -->
      <SettingsSection
        v-if="app"
        collapsible
        :customized="advancedCount > 0"
        :title="advancedTitle"
        :summary="advancedSummary"
        data-testid="stats-advanced"
      >
        <SettingsRow
          :title="tr('出口 IP 详情')"
          :description="tr('查询出口 IP 时额外显示机构、IP 类型、风险与国旗（多一次第三方查询）')"
          setting="exit-ip-details"
          data-testid="exit-ip-details-setting"
        >
          <Toggle
            :model-value="Boolean(app.exit_ip_details)"
            :busy="Boolean(store.busy['pref:exitIpDetails'])"
            :label="tr('出口 IP 详情')"
            data-testid="exit-ip-details-toggle"
            @update:model-value="store.setExitIpDetails"
          />
        </SettingsRow>
        <!-- Insights read the traffic history, so they only appear while it records (R7). -->
        <SettingsRow
          v-if="app.traffic_history"
          :title="tr('流量洞察')"
          :description="tr('按应用、域名和节点统计用量，并记录三者的关联；仅存于本机，保留 30 天')"
          setting="traffic-insights"
          data-testid="traffic-insights-setting"
        >
          <Toggle
            :model-value="Boolean(app.traffic_insights)"
            :busy="Boolean(store.busy['pref:insights'])"
            :label="tr('流量洞察')"
            data-testid="traffic-insights-toggle"
            @update:model-value="store.setTrafficInsights"
          />
        </SettingsRow>
        <!-- Today's usage reads the history, but stays reachable while its card is on
             so the card can always be turned off after the history is (R7, R9). -->
        <SettingsRow
          v-if="app.traffic_history || app.home_today_usage"
          :title="tr('首页今日用量')"
          :description="tr('在首页显示今天的上传与下载用量')"
          setting="home-today-usage"
          data-testid="home-today-usage-setting"
        >
          <Toggle
            :model-value="Boolean(app.home_today_usage)"
            :busy="Boolean(store.busy['pref:todayUsage'])"
            :label="tr('首页今日用量')"
            data-testid="home-today-usage-toggle"
            @update:model-value="store.setHomeTodayUsage"
          />
        </SettingsRow>
      </SettingsSection>
    </div>
  </div>
</template>

<style scoped>
.traffic-row-actions {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
</style>
