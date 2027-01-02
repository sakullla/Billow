<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import Modal from '../../components/Modal.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { killSwitchReasonLabel } from '../../lib/i18n/diagnostics'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'
import type { PersistentKillSwitchStatus, UnlockAllReport } from '../../lib/types'

/**
 * Kill Switch (R5): off by default, turning it on asks first, and a platform
 * that cannot block shows the switch disabled with the reason instead of
 * pretending to protect.
 */
/** `title` names the switch for the platform (VPN platforms say what it does instead of "Kill Switch"). */
const props = defineProps<{ setting: string; title?: string }>()
const store = useStore()
const serverMode = useServerMode()

const status = computed(() => store.killSwitch.value)
const enabled = computed(() => status.value?.enabled ?? Boolean(store.snapshot.value.settings.kill_switch))
const allowLan = computed(() => status.value?.allow_lan ?? Boolean(store.snapshot.value.settings.kill_switch_allow_lan))
const supported = computed(() => status.value?.supported ?? false)
const busy = computed(() => Boolean(store.busy.killSwitch))
const confirming = ref(false)
const confirmingPersistent = ref(false)
const confirmingUnlockAll = ref(false)
const persistentStatus = ref<PersistentKillSwitchStatus | null>(null)
const persistentBusy = ref(false)
const persistentError = ref<string | null>(null)
const unlockReport = ref<UnlockAllReport | null>(null)
const settingsBusy = computed(() => Boolean(store.busy.settings))
const unlockBusy = computed(() => Boolean(store.busy.unlockAll))

/**
 * Desktop TUN takeover (not the macOS system VPN) only blocks while TUN is on, so
 * the switch waits for TUN; one already on can still be turned off.
 */
const desktopTakeover = computed(() => !store.isAndroid.value && !store.isIos.value && !store.snapshot.value.packet_tunnel)
const isWindowsDesktop = computed(() => desktopTakeover.value && store.isWindows.value && !serverMode.value)
const persistentEnabled = computed(() => Boolean(store.snapshot.value.settings.persistent_kill_switch))
const offlineLanWhitelist = computed(() => Boolean(store.snapshot.value.settings.kill_switch_offline_lan_whitelist))
const unlockRowRevealed = ref(false)
watch(
  () => store.settingsFocus.value,
  (focus) => {
    if (focus === 'emergency-unlock-all') unlockRowRevealed.value = true
  },
  { immediate: true },
)
const showPersistentControls = computed(
  () => persistentEnabled.value || Boolean(persistentStatus.value?.active),
)
const showEmergencyUnlockRow = computed(
  () => showPersistentControls.value || unlockRowRevealed.value || Boolean(unlockReport.value),
)
const tunRequired = computed(() => desktopTakeover.value && !store.snapshot.value.tun)
const blocked = computed(() => !supported.value || tunRequired.value)

/** Applies on the next tunnel start where the system VPN owns the setting. */
const appliesOnNextConnect = computed(() => store.isIos.value || (store.isMac.value && store.snapshot.value.packet_tunnel))

const description = computed(() => {
  if (status.value && !status.value.supported) {
    return tr('不可用：{0}', { 0: killSwitchReasonLabel(status.value.reason) })
  }
  if (tunRequired.value) return tr('需要先开启 TUN 模式，仅接管期间生效')
  if (status.value?.needs_tun) return tr('内核意外退出时阻断全部流量，防止真实 IP 泄漏；仅在 TUN 模式接管时生效')
  return tr('内核意外退出时阻断全部流量，防止真实 IP 泄漏')
})

function onToggle(on: boolean) {
  if (on) {
    if (blocked.value) return
    confirming.value = true
    return
  }
  void store.setKillSwitch(false)
}

function confirmEnable() {
  confirming.value = false
  void store.setKillSwitch(true, allowLan.value)
}

async function refreshPersistentStatus() {
  if (!isWindowsDesktop.value) return
  try {
    persistentStatus.value = await store.persistentKillSwitchStatus()
  } catch {
    persistentStatus.value = null
  }
}

function onTogglePersistent(on: boolean) {
  if (on) {
    confirmingPersistent.value = true
    return
  }
  void setPersistent(false)
}

async function setPersistent(on: boolean) {
  confirmingPersistent.value = false
  if (persistentBusy.value) return
  const previous = persistentEnabled.value
  persistentBusy.value = true
  persistentError.value = null
  try {
    const saved = await store.saveSettings({ persistent_kill_switch: on })
    if (!saved) return
    try {
      const synced = await store.syncPersistentKillSwitch()
      if (synced) persistentStatus.value = synced
      else await refreshPersistentStatus()
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      persistentError.value = message
      store.toast(message, 'error')
      if (on !== previous) {
        await store.saveSettings({ persistent_kill_switch: previous }, { quiet: true })
      }
      await refreshPersistentStatus()
    }
  } finally {
    persistentBusy.value = false
  }
}

async function onToggleOfflineLan(on: boolean) {
  if (persistentBusy.value) return
  const previous = offlineLanWhitelist.value
  persistentBusy.value = true
  persistentError.value = null
  try {
    const saved = await store.saveSettings({ kill_switch_offline_lan_whitelist: on })
    if (!saved) return
    try {
      const synced = await store.syncPersistentKillSwitch()
      if (synced) persistentStatus.value = synced
      else await refreshPersistentStatus()
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      persistentError.value = message
      store.toast(message, 'error')
      if (on !== previous) {
        await store.saveSettings({ kill_switch_offline_lan_whitelist: previous }, { quiet: true })
      }
      await refreshPersistentStatus()
    }
  } finally {
    persistentBusy.value = false
  }
}

async function executeEmergencyUnlock() {
  confirmingUnlockAll.value = false
  const report = await store.emergencyUnlockAll()
  if (report) {
    persistentError.value = null
    unlockReport.value = report
    await store.loadKillSwitch()
    await refreshPersistentStatus()
  }
}

const persistentBadge = computed(() => {
  if (!persistentEnabled.value) return undefined
  if (persistentStatus.value?.active) {
    return tr('{0} 条 WFP 规则', { 0: persistentStatus.value.persistent_filter_count })
  }
  if (persistentError.value) return undefined
  return tr('已启用')
})

onMounted(() => {
  void store.loadKillSwitch()
  if (isWindowsDesktop.value) void refreshPersistentStatus()
})

watch(isWindowsDesktop, (win) => {
  if (win) void refreshPersistentStatus()
})
</script>

<template>
  <SettingsRow
    :title="props.title ?? 'Kill Switch'"
    :description="description"
    :setting="props.setting"
    data-testid="kill-switch-setting"
    :data-supported="status ? String(status.supported) : undefined"
    :data-needs-tun-on="tunRequired ? 'true' : undefined"
  >
    <!-- A switch left on where support or TUN went away (e.g. the service stopped) can still be turned off. -->
    <Toggle
      :model-value="enabled"
      :busy="busy"
      :disabled="blocked && !enabled"
      :label="props.title ?? 'Kill Switch'"
      data-testid="kill-switch-toggle"
      @update:model-value="onToggle"
    />
  </SettingsRow>
  <SettingsRow
    v-if="enabled && supported"
    nested
    :title="tr('阻断时允许局域网')"
    :description="tr('阻断期间仍可访问打印机、NAS 等局域网设备')"
    data-testid="kill-switch-lan-setting"
  >
    <Toggle
      :model-value="allowLan"
      :busy="busy"
      :label="tr('阻断时允许局域网')"
      data-testid="kill-switch-lan-toggle"
      @update:model-value="(on) => store.setKillSwitch(true, on)"
    />
  </SettingsRow>

  <!-- Windows-only native user-mode persistent WFP Kill Switch & Emergency Unlock All (R8) -->
  <template v-if="isWindowsDesktop">
    <SettingsRow
      nested
      :title="tr('持久化防泄漏锁')"
      :description="tr('比普通 Kill Switch 更严格：关闭应用或重启电脑后仍阻断直连')"
      :badge="persistentBadge"
      setting="persistent-kill-switch"
      data-testid="persistent-kill-switch-row"
    >
      <template #below>
        <p
          v-if="persistentError"
          class="field-error small ks-note"
          role="alert"
          data-testid="persistent-kill-switch-error"
        >
          <Icon name="alert" :size="13" />
          <span>{{ persistentError }}</span>
        </p>
        <p
          v-if="persistentStatus?.skipped_rules.length"
          class="small ks-note warn"
          data-testid="persistent-kill-switch-skipped"
        >
          <Icon name="info" :size="13" />
          <span>{{ tr('{0} 条带共享运行时过滤的应用规则已自动跳过映像级持久锁', { 0: persistentStatus.skipped_rules.length }) }}</span>
        </p>
      </template>
      <Toggle
        :model-value="persistentEnabled"
        :busy="settingsBusy || persistentBusy"
        :label="tr('Windows 持久化 WFP 网络锁')"
        data-testid="persistent-kill-switch-toggle"
        @update:model-value="onTogglePersistent"
      />
    </SettingsRow>

    <SettingsRow
      v-if="showPersistentControls"
      nested
      :title="tr('离线阻断时放行内网白名单')"
      :description="tr('仅放行全局内网白名单交集，DNS 与阻止规则仍优先')"
      setting="kill-switch-offline-lan"
      data-testid="kill-switch-offline-lan-row"
    >
      <Toggle
        :model-value="offlineLanWhitelist"
        :busy="settingsBusy || persistentBusy"
        :label="tr('防泄漏离线时放行内网白名单直连')"
        data-testid="kill-switch-offline-lan-toggle"
        @update:model-value="onToggleOfflineLan"
      />
    </SettingsRow>

    <SettingsRow
      v-if="showEmergencyUnlockRow"
      nested
      :title="tr('紧急解除网络锁')"
      :description="tr('清除全部持久化 WFP 规则并恢复联网')"
      setting="emergency-unlock-all"
      data-testid="emergency-unlock-all-row"
    >
      <template #below>
        <div v-if="unlockReport" class="ks-report small" role="status" data-testid="emergency-unlock-report">
          <div class="ks-report-head">
            <Icon name="check" :size="14" />
            <strong>{{ unlockReport.summary || tr('已完成紧急解除网络锁') }}</strong>
          </div>
          <p class="muted">
            {{ tr('已清除 {0} 条持久化 WFP 规则，关闭 {1} 条按应用锁与 {2} 条 Block 规则，局域网暴露防护已保留。', {
              0: unlockReport.wfp_filters_removed,
              1: unlockReport.disabled_app_kill_switches,
              2: unlockReport.disabled_block_rules,
            }) }}
          </p>
          <p v-if="unlockReport.recovery_hint" class="muted">{{ unlockReport.recovery_hint }}</p>
        </div>
      </template>
      <button
        type="button"
        class="btn sm"
        :class="{ danger: Boolean(persistentStatus?.active) }"
        :disabled="unlockBusy"
        data-testid="emergency-unlock-all-btn"
        @click="confirmingUnlockAll = true"
      >
        <span v-if="unlockBusy" class="spinner xs" aria-hidden="true" />
        {{ tr('解除网络锁') }}
      </button>
    </SettingsRow>
  </template>

  <Modal :open="confirming" :title="tr('开启 Kill Switch？')" @close="confirming = false">
    <div class="small kill-switch-confirm" data-testid="kill-switch-confirm">
      <p>{{ tr('开启后，代理接管期间内核一旦意外退出，Billow 会阻断全部网络连接，直到内核恢复或你点击「恢复网络」。') }}</p>
      <p v-if="status?.needs_tun">{{ tr('只在 TUN 模式接管时生效，系统代理模式无法阻断绕过代理的应用。') }}</p>
      <p v-if="store.isLinux.value && !store.isAndroid.value" data-testid="kill-switch-linux-reload">
        {{ tr('Linux 上切换 Kill Switch 会重新加载正在运行的 TUN，连接会短暂中断。') }}
      </p>
      <p v-if="appliesOnNextConnect">{{ tr('在下次连接时生效。') }}</p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" @click="confirming = false">{{ tr('取消') }}</button>
      <button type="button" class="btn primary" data-testid="kill-switch-confirm-enable" @click="confirmEnable">
        {{ tr('开启保护') }}
      </button>
    </template>
  </Modal>

  <Modal
    :open="confirmingPersistent"
    :title="tr('开启持久化 WFP 网络锁？')"
    @close="confirmingPersistent = false"
  >
    <div class="small kill-switch-confirm" data-testid="persistent-kill-switch-confirm">
      <p>{{ tr('开启后将通过微软原生用户态 WFP 安装持久化阻断过滤器（无需新增内核驱动）。') }}</p>
      <p>{{ tr('一旦后台服务停止、崩溃、引擎离线或系统重启，受控网络将保持阻断以杜绝真实 IP 泄漏。') }}</p>
      <p>{{ tr('如需紧急恢复联网，请点击「紧急解除网络锁」或在管理员终端执行 billow-service unlock-all。') }}</p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" @click="confirmingPersistent = false">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn primary"
        data-testid="persistent-kill-switch-confirm-enable"
        @click="setPersistent(true)"
      >
        {{ tr('确认开启') }}
      </button>
    </template>
  </Modal>

  <Modal
    :open="confirmingUnlockAll"
    :title="tr('确认紧急解除网络锁？')"
    @close="confirmingUnlockAll = false"
  >
    <div class="small kill-switch-confirm" data-testid="emergency-unlock-confirm">
      <p>{{ tr('此操作将立即清除所有 Billow 持久化 WFP 阻断规则，并持久化变更以下配置：') }}</p>
      <ul class="ks-list">
        <li>{{ tr('关闭全局与按应用持久化 Kill Switch') }}</li>
        <li>{{ tr('停用已启用的 Block 应用规则并将默认阻止策略重置为直连') }}</li>
        <li>{{ tr('停用网络场景自动化（保留局域网暴露防护）') }}</li>
      </ul>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" @click="confirmingUnlockAll = false">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn danger"
        :disabled="unlockBusy"
        data-testid="emergency-unlock-confirm-btn"
        @click="executeEmergencyUnlock"
      >
        {{ tr('立即解除网络锁') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.kill-switch-confirm p {
  margin: 0 0 8px;
}
.kill-switch-confirm p:last-child {
  margin-bottom: 0;
}
.ks-note {
  display: inline-flex;
  align-items: flex-start;
  gap: 6px;
  margin-top: 6px;
}
.ks-note.warn {
  color: var(--fair-ink);
}
.ks-report {
  margin-top: 8px;
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.ks-report p {
  margin: 0;
}
.ks-report-head {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--good-ink);
}
.ks-list {
  margin: 4px 0 0;
  padding-left: 18px;
}
.ks-list li {
  margin-bottom: 4px;
}
</style>
