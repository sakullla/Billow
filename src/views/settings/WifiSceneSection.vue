<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import Icon from '../../components/Icon.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import type { WifiSceneAction } from '../../lib/types'

/** Wi-Fi scene automation (R5): an automation preference, shown on the General page. */
defineProps<{ compact?: boolean }>()
const store = useStore()

// ── Cross-platform Wi-Fi / SSID scene automation (R5)
const wifi = computed(() => store.wifiScene.value)
const wifiBusy = computed(() => Boolean(store.busy.wifiScene))
const wifiRefreshing = ref(false)
const ssidDraft = ref('')
const isIosOnDemand = computed(() => store.isIos.value || wifi.value.platform_mode === 'ios_on_demand')

const WIFI_ACTIONS = computed<{ id: WifiSceneAction; label: string }[]>(() => [
  { id: 'direct', label: tr('切换直连') },
  { id: 'disconnect', label: tr('断开连接') },
])

const wifiStatusBadge = computed(() => {
  if (wifi.value.active) return tr('场景生效中')
  if (wifi.value.overridden) return tr('已手动覆盖')
  if (wifi.value.enabled) return tr('已开启')
  if (wifi.value.trusted_ssids.length) return tr('已保存 {0} 个', { 0: wifi.value.trusted_ssids.length })
  return undefined
})

const wifiMasterDescription = computed(() =>
  isIosOnDemand.value
    ? tr('连入受信任 Wi-Fi 时按系统按需规则自动断开 VPN，离开自动恢复')
    : tr('连入受信任 Wi-Fi 时自动切直连或断开代理，离开后自动恢复'),
)

const wifiPermissionHint = computed(() => {
  if (wifi.value.permission === 'restricted') {
    return tr('当前系统环境暂无法探测 Wi-Fi 名称（如缺少 nmcli / iwgetid），Wi-Fi 场景将保持待命')
  }
  if (store.isMac.value) {
    return tr('macOS 14+ 需要为 Billow 开启定位权限才能读取当前 Wi-Fi 名称（SSID），授权前不会误判切换')
  }
  if (store.isAndroid.value) {
    return tr('读取当前 Wi-Fi 名称（SSID）需要定位权限，仅在开启 Wi-Fi 场景自动化时按需申请')
  }
  return tr('缺少读取 Wi-Fi 名称（SSID）的权限，授权前保持当前代理状态不变')
})

const currentSsidTrusted = computed(() => {
  const ssid = wifi.value.current_ssid
  return Boolean(ssid && wifi.value.trusted_ssids.includes(ssid))
})

async function refreshWifiScene() {
  if (wifiRefreshing.value) return
  wifiRefreshing.value = true
  try {
    await store.refreshWifiSceneStatus()
  } finally {
    wifiRefreshing.value = false
  }
}

async function saveWifi(patch: Partial<{ enabled: boolean; trusted_ssids: string[]; action: WifiSceneAction }>) {
  await store.saveWifiSceneSettings({
    enabled: patch.enabled ?? wifi.value.enabled,
    trusted_ssids: patch.trusted_ssids ?? wifi.value.trusted_ssids,
    action: patch.action ?? wifi.value.action,
  })
}

function addTrustedSsid(raw: string) {
  if (wifiBusy.value) return
  const cleaned = raw.trim()
  if (!cleaned) return
  if (wifi.value.trusted_ssids.includes(cleaned)) {
    ssidDraft.value = ''
    return
  }
  ssidDraft.value = ''
  void saveWifi({ trusted_ssids: [...wifi.value.trusted_ssids, cleaned] })
}

function removeTrustedSsid(ssid: string) {
  if (wifiBusy.value) return
  void saveWifi({ trusted_ssids: wifi.value.trusted_ssids.filter((item) => item !== ssid) })
}

function addCurrentWifiSsid() {
  if (wifiBusy.value || !wifi.value.current_ssid || currentSsidTrusted.value) return
  addTrustedSsid(wifi.value.current_ssid)
}

function requestWifiPermission() {
  void store.requestWifiScenePermission(!store.isAndroid.value)
}

onMounted(() => {
  void refreshWifiScene()
})

</script>

<template>
  <SettingsSection :title="tr('Wi-Fi 场景自动化')" data-testid="wifi-scene-section">
    <SettingsRow
      :title="tr('启用 Wi-Fi 场景自动化')"
      :description="wifiMasterDescription"
      :badge="wifiStatusBadge"
      setting="wifi-scene"
      data-testid="wifi-scene-row"
    >
      <Toggle
        :model-value="wifi.enabled"
        :busy="wifiBusy"
        :label="tr('启用 Wi-Fi 场景自动化')"
        data-testid="wifi-scene-toggle"
        @update:model-value="(on) => saveWifi({ enabled: on })"
      />
    </SettingsRow>

    <template v-if="wifi.enabled">
      <SettingsRow
        v-if="!isIosOnDemand"
        nested
        :title="tr('接入受信任 Wi-Fi 时的动作')"
        :description="wifi.action === 'direct' ? tr('自动切换为直连模式，保持内核运行') : tr('自动断开代理连接，离开后自动恢复')"
        :stacked="compact"
        data-testid="wifi-scene-action-row"
      >
        <Segmented
          :model-value="wifi.action"
          :options="WIFI_ACTIONS"
          size="sm"
          :disabled="wifiBusy"
          :label="tr('接入受信任 Wi-Fi 时的动作')"
          data-testid="wifi-scene-action"
          @update:model-value="(action) => saveWifi({ action })"
        />
      </SettingsRow>
      <div v-else class="srow srow-info wifi-scene-info-row" data-testid="wifi-scene-ios-note">
        <p class="wifi-scene-note muted small">
          <Icon name="info" :size="14" />
          <span>{{ tr('iOS 使用系统 NEOnDemandRule 按需规则，在受信任 Wi-Fi 下自动断开并在离开后重连。') }}</span>
        </p>
      </div>

      <div
        v-if="!isIosOnDemand && (wifi.permission === 'denied' || wifi.permission === 'restricted')"
        class="srow srow-info wifi-scene-info-row"
        data-testid="wifi-scene-permission"
      >
        <div class="wifi-perm-banner">
          <p class="wifi-scene-note warn small grow">
            <Icon name="alert" :size="14" />
            <span>{{ wifiPermissionHint }}</span>
          </p>
          <button
            v-if="wifi.permission === 'denied'"
            type="button"
            class="btn sm"
            :disabled="Boolean(store.busy.wifiScenePermission)"
            data-testid="wifi-scene-request-permission"
            @click="requestWifiPermission"
          >
            <span v-if="store.busy.wifiScenePermission" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="shield" :size="14" />
            {{ store.isAndroid.value ? tr('申请定位权限') : tr('打开权限设置') }}
          </button>
        </div>
      </div>

      <div class="srow srow-form wifi-ssid-block" data-testid="wifi-scene-ssids">
        <div class="wifi-current-bar">
          <span class="small wifi-current-label" data-testid="wifi-current-ssid">
            <template v-if="wifi.current_ssid">
              {{ tr('当前 Wi-Fi：') }}<strong class="mono">{{ wifi.current_ssid }}</strong>
            </template>
            <template v-else-if="isIosOnDemand">
              {{ tr('受信任 Wi-Fi 名称（区分大小写）') }}
            </template>
            <template v-else>
              <span class="muted">{{ tr('当前未检测到 Wi-Fi 名称') }}</span>
            </template>
          </span>
          <div class="wifi-current-actions">
            <button
              v-if="wifi.current_ssid"
              type="button"
              class="btn sm"
              :disabled="currentSsidTrusted || wifiBusy"
              data-testid="wifi-scene-add-current"
              @click="addCurrentWifiSsid"
            >
              <Icon :name="currentSsidTrusted ? 'check' : 'plus'" :size="13" />
              {{ currentSsidTrusted ? tr('已在列表中') : tr('添加当前 Wi-Fi') }}
            </button>
            <button
              v-if="!isIosOnDemand"
              type="button"
              class="icon-btn sm"
              :disabled="wifiRefreshing || wifiBusy"
              :title="tr('刷新当前 Wi-Fi')"
              :aria-label="tr('刷新当前 Wi-Fi')"
              data-testid="wifi-scene-refresh"
              @click="refreshWifiScene"
            >
              <Icon name="refresh" :size="14" :class="{ spin: wifiRefreshing }" />
            </button>
          </div>
        </div>

        <form class="wifi-ssid-form" @submit.prevent="addTrustedSsid(ssidDraft)">
          <input
            v-model="ssidDraft"
            class="input sm grow"
            spellcheck="false"
            autocomplete="off"
            :placeholder="tr('输入受信任 Wi-Fi 名称（SSID），按回车添加')"
            :aria-label="tr('受信任 Wi-Fi 名称')"
            data-testid="wifi-ssid-input"
          />
          <button
            type="submit"
            class="btn sm"
            :disabled="!ssidDraft.trim() || wifiBusy"
            data-testid="wifi-ssid-add"
          >
            <Icon name="plus" :size="14" />{{ tr('添加') }}
          </button>
        </form>

        <div v-if="wifi.trusted_ssids.length" class="wifi-ssid-chips" data-testid="wifi-ssid-list">
          <span
            v-for="ssid in wifi.trusted_ssids"
            :key="ssid"
            class="wifi-ssid-chip"
            :class="{ active: wifi.active_ssid === ssid }"
            data-testid="wifi-ssid-item"
            :data-ssid="ssid"
          >
            <span class="mono">{{ ssid }}</span>
            <button
              type="button"
              class="icon-btn xs"
              :disabled="wifiBusy"
              :title="tr('移除')"
              :aria-label="tr('移除 {0}', { 0: ssid })"
              data-testid="wifi-ssid-remove"
              :data-ssid="ssid"
              @click="removeTrustedSsid(ssid)"
            >
              <Icon name="x" :size="12" />
            </button>
          </span>
        </div>
        <p v-else class="muted small" data-testid="wifi-ssid-empty">{{ tr('尚未添加受信任 Wi-Fi') }}</p>

        <p v-if="wifi.active && wifi.active_ssid" class="wifi-scene-note ok small" data-testid="wifi-scene-active">
          <Icon name="check" :size="13" />
          <span>{{ tr('已连入受信任 Wi-Fi「{0}」，场景规则生效中', { 0: wifi.active_ssid }) }}</span>
        </p>
        <p v-else-if="wifi.overridden" class="wifi-scene-note muted small" data-testid="wifi-scene-overridden">
          <Icon name="info" :size="13" />
          <span>{{ tr('检测到手动操作，当前 Wi-Fi 停留期间不再自动覆盖代理状态') }}</span>
        </p>
      </div>
    </template>
  </SettingsSection>
</template>

<style scoped>
.wifi-scene-info-row {
  padding-top: 8px;
  padding-bottom: 10px;
}
.wifi-perm-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  width: 100%;
}
.wifi-scene-note {
  display: inline-flex;
  align-items: flex-start;
  gap: 6px;
  margin: 0;
}
.wifi-scene-note > svg {
  flex: none;
  margin-top: 2px;
}
.wifi-scene-note.ok {
  color: var(--good-ink);
}
.wifi-scene-note.warn {
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--fair-soft);
  color: var(--fair-ink);
}
.wifi-ssid-block {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.wifi-current-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.wifi-current-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.wifi-ssid-form {
  display: flex;
  align-items: center;
  gap: 8px;
}
.wifi-ssid-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.wifi-ssid-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 6px 3px 10px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--border);
  background: var(--sunken);
  color: var(--text);
  font-size: var(--text-sm);
}
.wifi-ssid-chip.active {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--accent-ink);
}
</style>
