<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import Icon from '../../components/Icon.vue'
import Modal from '../../components/Modal.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { t, tr } from '../../lib/i18n'
import { PALETTE_LIST } from '../../lib/palettes'
import { useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import type { LanguagePreference, ThemePreference } from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
const { current, save } = useSettingsSave()
const app = computed(() => store.app.value)
const openShortcuts = inject<(() => void) | null>('openShortcuts', null)

const THEMES = computed<{ id: ThemePreference; label: string; icon: string }[]>(() => [
  { id: 'system', label: tr('自动'), icon: 'laptop' },
  { id: 'light', label: tr('浅色'), icon: 'sun' },
  { id: 'dark', label: tr('深色'), icon: 'moon' },
])
const PALETTE_OPTIONS = computed(() =>
  PALETTE_LIST.map((meta) => ({
    id: meta.id,
    label: tr(meta.name),
    accent: meta.light.accent,
    darkAccent: meta.dark.accent,
    chrome: meta.light.chrome,
    surface: meta.light.surface,
    darkChrome: meta.dark.chrome,
    darkSurface: meta.dark.surface,
  })),
)
const LANGUAGES = computed<{ id: LanguagePreference; label: string }[]>(() => [
  { id: 'system', label: t('language.system') },
  { id: 'zh-CN', label: tr('简体中文') },
  { id: 'en', label: 'English' },
])

const isMobile = computed(() => store.isAndroid.value || store.isIos.value)
const autoConnectDescription = computed(() => {
  if (isMobile.value) return tr('打开 Billow 后自动连接；连续失败时会停止重试')
  if (store.snapshot.value.packet_tunnel) return tr('打开 Billow 后自动连接。连接成功后由 macOS 在更新或断线后恢复连接；在 Billow 断开或退出会停止恢复。')
  return tr('打开 Billow 后自动连接；连续失败时会停下并恢复系统代理')
})
const desktopWindow = computed(() => Boolean(app.value && !isMobile.value))
const confirmDisableCustomNodes = ref(false)

function onToggleCustomNodes(on: boolean) {
  if (on) {
    void store.setCustomNodesFeatureEnabled(true)
    return
  }
  const snap = store.snapshot.value
  if (snap.custom_profile_active || snap.custom_nodes.nodes.length > 0) {
    confirmDisableCustomNodes.value = true
    return
  }
  void store.setCustomNodesFeatureEnabled(false)
}

function confirmDisableCustomNodesAction() {
  confirmDisableCustomNodes.value = false
  void store.setCustomNodesFeatureEnabled(false)
}

/** Counts the default-off extras folded under the General advanced section. */
const generalAdvancedCount = computed(() => {
  const prefs = app.value
  if (!prefs) return 0
  let count = prefs.exit_ip_details ? 1 : 0
  if (prefs.traffic_history && prefs.traffic_insights) count += 1
  if (prefs.home_today_usage) count += 1
  return count
})
const generalAdvancedTitle = computed(() =>
  generalAdvancedCount.value
    ? `${tr('首页与统计高级设置')} · ${tr('已自定义 {0} 项', { 0: generalAdvancedCount.value })}`
    : tr('首页与统计高级设置'),
)
const generalAdvancedSummary = computed(() => tr('出口 IP 详情、流量洞察与首页今日用量'))

function queryExitIpNow() {
  if (!store.connected.value) {
    store.toast(t('exitIp.offline'), 'info')
    return
  }
  store.go('home')
  void store.queryExitIp({ manual: true })
}
</script>

<template>
  <SettingsSection :title="tr('外观')">
    <SettingsRow :title="tr('主题')" setting="theme" :stacked="compact">
      <Segmented :model-value="store.theme.value" :options="THEMES" size="sm" :label="tr('主题')" @update:model-value="store.setTheme" />
    </SettingsRow>
    <SettingsRow
      :title="tr('配色方案')"
      :description="tr('与明暗模式自由组合，采用柔和中性底板与克制主色')"
      setting="palette"
      stacked
      data-testid="palette-setting"
    >
      <div class="palette-picker" role="radiogroup" :aria-label="tr('配色方案')" data-testid="palette-picker">
        <button
          v-for="item in PALETTE_OPTIONS"
          :key="item.id"
          type="button"
          role="radio"
          class="palette-chip"
          :class="{ active: store.palette.value === item.id }"
          :aria-checked="store.palette.value === item.id"
          :data-value="item.id"
          :style="{
            '--pv-accent': item.accent,
            '--pv-dark-accent': item.darkAccent,
            '--pv-chrome': item.chrome,
            '--pv-surface': item.surface,
            '--pv-dark-chrome': item.darkChrome,
            '--pv-dark-surface': item.darkSurface,
          }"
          @click="store.setPalette(item.id)"
        >
          <span class="palette-preview" aria-hidden="true">
            <span class="palette-pv-side">
              <span class="palette-pv-dot" />
              <span class="palette-pv-bar" />
              <span class="palette-pv-bar short" />
            </span>
            <span class="palette-pv-main">
              <span class="palette-pv-pill" />
              <span class="palette-pv-lines"><i /><i /></span>
            </span>
            <span v-if="store.palette.value === item.id" class="palette-check">
              <Icon name="check" :size="10" :stroke="2.8" />
            </span>
          </span>
          <span class="palette-label">{{ item.label }}</span>
        </button>
      </div>
    </SettingsRow>
    <SettingsRow
      :title="t('settings.language.title')"
      :description="t('settings.language.detail')"
      setting="language"
      :stacked="compact"
      data-testid="language-setting"
    >
      <Segmented
        class="language-control"
        :model-value="store.language.value"
        :options="LANGUAGES"
        size="sm"
        :label="t('settings.language.title')"
        data-testid="language-select"
        @update:model-value="store.setLanguage"
      />
    </SettingsRow>
  </SettingsSection>

  <SettingsSection :title="tr('启动')" data-testid="startup-settings">
    <SettingsRow
      :title="tr('打开时自动启动内核')"
      :description="autoConnectDescription"
      setting="auto-connect"
    >
      <Toggle
        :model-value="current.auto_connect"
        :label="tr('打开时自动启动内核')"
        data-testid="auto-connect-toggle"
        @update:model-value="(on) => save({ auto_connect: on })"
      />
    </SettingsRow>
    <template v-if="desktopWindow && app && app.autostart != null">
      <SettingsRow :title="tr('开机自启')" :description="tr('登录系统后自动运行 Billow')" setting="autostart">
        <Toggle :model-value="Boolean(app.autostart)" :busy="store.busy.autostart" :label="tr('开机自启')" @update:model-value="store.setAutostart" />
      </SettingsRow>
      <SettingsRow
        v-if="app.autostart"
        nested
        :title="tr('静默启动')"
        :description="tr('开机自启时不弹出主窗口，只在托盘显示')"
        setting="silent-start"
      >
        <Toggle
          :model-value="app.silent_start"
          :label="tr('静默启动')"
          @update:model-value="(on) => store.setBehavior(app!.close_to_tray, on, app!.release_ui_on_close, app!.show_tray_speed)"
        />
      </SettingsRow>
    </template>
  </SettingsSection>

  <SettingsSection v-if="desktopWindow && app" :title="tr('窗口')">
    <SettingsRow :title="tr('关闭时最小化到托盘')" :description="tr('关闭窗口后继续在后台运行；从托盘菜单退出')" setting="close-to-tray">
      <Toggle
        :model-value="app.close_to_tray"
        :label="tr('关闭时最小化到托盘')"
        @update:model-value="(on) => store.setBehavior(on, app!.silent_start, app!.release_ui_on_close, app!.show_tray_speed)"
      />
    </SettingsRow>
    <!-- Lightweight mode only exists while the window stays in the tray (R44). -->
    <SettingsRow
      v-if="app.close_to_tray"
      nested
      :title="t('settings.behavior.releaseUi')"
      :description="t('settings.behavior.releaseUiDetail')"
      setting="release-ui"
      data-testid="release-ui-setting"
    >
      <Toggle
        :model-value="app.release_ui_on_close"
        :label="t('settings.behavior.releaseUi')"
        data-testid="release-ui-toggle"
        @update:model-value="(on) => store.setBehavior(app!.close_to_tray, app!.silent_start, on, app!.show_tray_speed)"
      />
    </SettingsRow>
    <SettingsRow
      v-if="store.isMac.value"
      :title="t('settings.behavior.traySpeed')"
      :description="t('settings.behavior.traySpeedDetail')"
      setting="tray-speed"
      data-testid="tray-speed-setting"
    >
      <Toggle
        :model-value="Boolean(app.show_tray_speed)"
        :label="t('settings.behavior.traySpeed')"
        data-testid="tray-speed-toggle"
        @update:model-value="(on) => store.setBehavior(app!.close_to_tray, app!.silent_start, app!.release_ui_on_close, on)"
      />
    </SettingsRow>
  </SettingsSection>

  <SettingsSection v-if="app" :title="tr('首页与统计')" data-testid="settings-network">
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
          :disabled="!store.connected.value || store.exitIpBusy.value"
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

  <!-- Default-off extras stay folded so the General page looks as before; search opens the fold (R3, R7, R9). -->
  <SettingsSection
    v-if="app"
    collapsible
    :title="generalAdvancedTitle"
    :summary="generalAdvancedSummary"
    data-testid="general-advanced"
  >
    <SettingsRow
      :title="tr('出口 IP 详情')"
      :description="tr('查询出口 IP 时额外显示机构、IP 类型、风险与国旗（多一次 ipapi.is 请求）')"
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
    <template v-if="app.traffic_history">
      <SettingsRow
        :title="tr('流量洞察')"
        :description="tr('额外按应用和域名统计用量与代理占比，只保存在本机')"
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
    </template>
    <!-- Today's usage also needs the history, but stays reachable while its card is on
         so the card can always be turned off after the history is (R7, R9). -->
    <template v-if="app.traffic_history || app.home_today_usage">
      <SettingsRow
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
    </template>
  </SettingsSection>

  <SettingsSection :title="tr('功能')" data-testid="settings-features">
    <SettingsRow
      :title="t('customNodes.title')"
      :description="tr('在配置页管理独立自建节点、链式代理与落地分流规则；关闭后隐藏入口并停止注入')"
      setting="custom-nodes"
      data-testid="custom-nodes-feature-setting"
    >
      <Toggle
        :model-value="store.customNodesFeatureEnabled.value"
        :busy="Boolean(store.busy['customNodes:overlay'])"
        :label="t('customNodes.title')"
        data-testid="custom-nodes-feature-toggle"
        @update:model-value="onToggleCustomNodes"
      />
    </SettingsRow>
  </SettingsSection>

  <Modal
    :open="confirmDisableCustomNodes"
    :title="tr('关闭自建节点与落地？')"
    @close="confirmDisableCustomNodes = false"
  >
    <p class="small">
      {{
        store.snapshot.value.custom_profile_active
          ? tr('当前正在使用「纯自建节点」模式；关闭后会停止注入并隐藏自建节点入口，已有节点数据会保留在本地。')
          : tr('关闭后会停止向运行配置注入自建节点与落地规则，并隐藏入口；已有节点数据会保留在本地，随时可重新开启。')
      }}
    </p>
    <template #footer>
      <button type="button" class="btn ghost" @click="confirmDisableCustomNodes = false">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn danger"
        data-testid="confirm-disable-custom-nodes"
        @click="confirmDisableCustomNodesAction"
      >
        {{ tr('确认关闭') }}
      </button>
    </template>
  </Modal>

  <SettingsSection v-if="openShortcuts && !compact" :title="tr('键盘')">
    <SettingsRow
      nav
      :title="tr('键盘快捷键')"
      :description="isMobile ? tr('命令面板、搜索聚焦与快速清除') : tr('应用内快捷键与全局快捷键')"
      setting="shortcuts"
      data-testid="settings-shortcuts"
      @open="openShortcuts()"
    />
  </SettingsSection>
</template>

<style scoped>
.traffic-row-actions {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
</style>
