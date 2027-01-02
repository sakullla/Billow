<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import Modal from '../../components/Modal.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { t, tr } from '../../lib/i18n'
import { useSettingsSave } from '../../lib/settings/save'
import { useServerMode } from '../../lib/webSession'
import { useStore } from '../../lib/store'
import type { LanguagePreference } from '../../lib/types'

/** 通用: startup, window, language, features and shortcuts. */
defineProps<{ compact?: boolean }>()
const store = useStore()
const serverMode = useServerMode()
const { current, save } = useSettingsSave()
const app = computed(() => store.app.value)
const openShortcuts = inject<(() => void) | null>('openShortcuts', null)

const LANGUAGES = computed<{ id: LanguagePreference; label: string }[]>(() => [
  { id: 'system', label: t('language.system') },
  { id: 'zh-CN', label: tr('简体中文') },
  { id: 'en', label: 'English' },
])

const isMobile = computed(() => store.isAndroid.value || store.isIos.value)
const autoConnectDescription = computed(() => {
  if (isMobile.value) return tr('连续失败后停止重试')
  if (store.snapshot.value.packet_tunnel) return tr('更新或断线后由 macOS 恢复连接。手动断开或退出 Billow 后停止恢复。')
  return tr('连续失败后停止重试并恢复系统代理')
})
const desktopWindow = computed(() => Boolean(app.value && !isMobile.value && !serverMode.value))
const confirmDisableCustomNodes = ref(false)
const confirmDisableTailscale = ref(false)

function onToggleCustomNodes(on: boolean) {
  if (on) {
    void store.setCustomNodesFeatureEnabled(true, { silent: true })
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

function onToggleTailscale(on: boolean) {
  if (on) {
    void store.setTailscaleFeatureEnabled(true, { silent: true })
    return
  }
  if (store.hasActiveTailscale.value) {
    confirmDisableTailscale.value = true
    return
  }
  void store.setTailscaleFeatureEnabled(false)
}

function confirmDisableTailscaleAction() {
  confirmDisableTailscale.value = false
  void store.setTailscaleFeatureEnabled(false)
}
</script>

<template>
  <SettingsSection v-if="desktopWindow && app" :title="tr('启动与窗口')" data-testid="startup-settings">
    <SettingsRow :title="tr('打开时自动启动内核')" :description="autoConnectDescription" setting="auto-connect">
      <Toggle
        :model-value="current.auto_connect"
        :label="tr('打开时自动启动内核')"
        data-testid="auto-connect-toggle"
        @update:model-value="(on) => save({ auto_connect: on })"
      />
    </SettingsRow>
    <template v-if="app.autostart != null">
      <SettingsRow :title="tr('开机自启')" setting="autostart">
        <Toggle :model-value="Boolean(app.autostart)" :busy="store.busy.autostart" :label="tr('开机自启')" @update:model-value="store.setAutostart" />
      </SettingsRow>
      <SettingsRow
        v-if="app.autostart"
        nested
        :title="tr('静默启动')"
        :description="tr('仅在托盘显示，不打开主窗口')"
        setting="silent-start"
      >
        <Toggle
          :model-value="app.silent_start"
          :label="tr('静默启动')"
          @update:model-value="(on) => store.setBehavior(app!.close_to_tray, on, app!.release_ui_on_close, app!.show_tray_speed)"
        />
      </SettingsRow>
    </template>
    <SettingsRow :title="tr('关闭时最小化到托盘')" setting="close-to-tray">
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
    <SettingsRow
      v-if="store.isWindows.value || store.isLinux.value"
      :title="tr('桌面悬浮状态窗')"
      :description="tr('在桌面显示紧凑置顶网速小窗，主窗口最小化或释放界面内存后仍可独立运行')"
      setting="floating-window"
      data-testid="floating-window-setting"
    >
      <template v-if="app.floating_window_limited" #below>
        <p class="srow-desc floating-limited-note" data-testid="floating-window-limited-note">
          {{ tr('当前为 Wayland 会话，合成器可能限制置顶显示与窗口坐标记忆。') }}
        </p>
      </template>
      <Toggle
        :model-value="Boolean(app.floating_window)"
        :label="tr('桌面悬浮状态窗')"
        data-testid="floating-window-toggle"
        @update:model-value="store.setFloatingWindow"
      />
    </SettingsRow>
  </SettingsSection>
  <SettingsSection :title="desktopWindow ? tr('界面与功能') : undefined" data-testid="settings-features">
    <!-- Phones have no window options, so startup joins this group instead of standing alone. -->
    <SettingsRow
      v-if="!serverMode && !desktopWindow"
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
    <SettingsRow
      :title="t('settings.language.title')"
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
    <SettingsRow
      :title="t('customNodes.title')"
      :description="tr('关闭后停用并隐藏入口')"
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
    <SettingsRow
      title="Tailscale"
      setting="tailscale-feature"
      data-testid="tailscale-feature-setting"
    >
      <Toggle
        :model-value="store.tailscaleFeatureEnabled.value"
        :busy="Boolean(store.busy['tailscale:feature'])"
        label="Tailscale"
        data-testid="tailscale-feature-toggle"
        @update:model-value="onToggleTailscale"
      />
    </SettingsRow>
    <SettingsRow
      v-if="openShortcuts && !compact"
      nav
      :title="tr('键盘快捷键')"
      setting="shortcuts"
      data-testid="settings-shortcuts"
      @open="openShortcuts()"
    />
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

  <Modal
    :open="confirmDisableTailscale"
    :title="tr('关闭 Tailscale？')"
    @close="confirmDisableTailscale = false"
  >
    <p class="small">
      {{ tr('关闭后会停用已启用的 Tailscale 节点、托管分流与官方共存旁路，并隐藏设置与首页入口；本地节点数据会保留，随时可重新开启。') }}
    </p>
    <template #footer>
      <button type="button" class="btn ghost" @click="confirmDisableTailscale = false">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn danger"
        data-testid="confirm-disable-tailscale"
        @click="confirmDisableTailscaleAction"
      >
        {{ tr('确认关闭') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.floating-limited-note {
  margin-top: 4px;
  color: var(--fair-ink);
}
</style>
