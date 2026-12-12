<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import Modal from '../../components/Modal.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { killSwitchReasonLabel } from '../../lib/i18n/diagnostics'
import { useStore } from '../../lib/store'

/**
 * Kill Switch (R5): off by default, turning it on asks first, and a platform
 * that cannot block shows the switch disabled with the reason instead of
 * pretending to protect.
 */
/** `title` names the switch for the platform (VPN platforms say what it does instead of "Kill Switch"). */
const props = defineProps<{ setting: string; title?: string }>()
const store = useStore()

const status = computed(() => store.killSwitch.value)
const enabled = computed(() => status.value?.enabled ?? Boolean(store.snapshot.value.settings.kill_switch))
const allowLan = computed(() => status.value?.allow_lan ?? Boolean(store.snapshot.value.settings.kill_switch_allow_lan))
const supported = computed(() => status.value?.supported ?? false)
const busy = computed(() => Boolean(store.busy.killSwitch))
const confirming = ref(false)

/**
 * Desktop TUN takeover (not the macOS system VPN) only blocks while TUN is on, so
 * the switch waits for TUN; one already on can still be turned off.
 */
const desktopTakeover = computed(() => !store.isAndroid.value && !store.isIos.value && !store.snapshot.value.packet_tunnel)
const tunRequired = computed(() => desktopTakeover.value && !store.snapshot.value.tun)
const blocked = computed(() => !supported.value || tunRequired.value)

/** Applies on the next tunnel start where the system VPN owns the setting. */
const appliesOnNextConnect = computed(() => store.isIos.value || (store.isMac.value && store.snapshot.value.packet_tunnel))

const description = computed(() => {
  if (status.value && !status.value.supported) {
    return tr('不可用：{0}', { 0: killSwitchReasonLabel(status.value.reason) })
  }
  if (tunRequired.value) return tr('需要先开启 TUN 模式：Kill Switch 只在 TUN 接管时阻断流量')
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

onMounted(() => {
  void store.loadKillSwitch()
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
</template>

<style scoped>
.kill-switch-confirm p {
  margin: 0 0 8px;
}
.kill-switch-confirm p:last-child {
  margin-bottom: 0;
}
</style>
