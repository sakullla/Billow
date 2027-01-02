<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import Icon from '../Icon.vue'
import SelectField from '../SelectField.vue'
import Toggle from '../Toggle.vue'
import SettingsRow from './SettingsRow.vue'
import SettingsSection from './SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import {
  defaultWslInboundConfig,
  type WslInboundConfig,
  type WslStatus,
} from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()

const snap = computed(() => store.snapshot.value)
const wslConfig = computed<WslInboundConfig>(() => snap.value.settings.wsl_proxy ?? defaultWslInboundConfig())
const busy = computed(() => Boolean(store.busy.wslProxy || store.busy.settings))
const mixedPort = computed(() => snap.value.mixed_port ?? snap.value.settings.mixed_port ?? snap.value.config_values.mixed_port ?? 7890)
const customPorts = computed(() => new Set((snap.value.settings.custom_inbounds ?? []).map((item) => item.port)))

const status = ref<WslStatus | null>(null)
const refreshing = ref(false)
const firewallSyncing = ref(false)
const portText = ref(String(wslConfig.value.port))
const portError = ref<string | null>(null)
const targetTypeDraft = ref<string>(wslConfig.value.target_type)
const targetDraft = ref(wslConfig.value.target ?? '')
const targetError = ref<string | null>(null)

watch(
  () => wslConfig.value.port,
  (next) => {
    if (!portError.value) portText.value = String(next)
  },
)
watch(
  () => [wslConfig.value.target_type, wslConfig.value.target] as const,
  ([nextType, nextTarget]) => {
    targetTypeDraft.value = nextType
    targetDraft.value = nextTarget ?? ''
    targetError.value = null
  },
)

const targetDirty = computed(
  () =>
    targetTypeDraft.value !== wslConfig.value.target_type ||
    targetDraft.value.trim() !== (wslConfig.value.target ?? ''),
)

const TARGET_TYPES = computed(() => [
  { value: 'default', label: tr('跟随默认分流') },
  { value: 'group', label: tr('指定策略组') },
  { value: 'node', label: tr('指定具体节点') },
  { value: 'direct', label: tr('直连') },
])

const groupNames = computed(() =>
  store.nodeCatalog.value.filter((g) => !g.hidden && g.name !== 'GLOBAL').map((g) => g.name),
)
const nodeNames = computed(() => {
  const seen = new Set<string>()
  for (const g of store.nodeCatalog.value) {
    for (const n of g.nodes) {
      if (n.name && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(n.name)) seen.add(n.name)
    }
  }
  return Array.from(seen)
})

async function refreshStatus() {
  if (refreshing.value) return
  refreshing.value = true
  try {
    status.value = await store.wslProxyStatus()
  } catch {
    status.value = null
  } finally {
    refreshing.value = false
  }
}

async function saveWsl(patch: Partial<WslInboundConfig>) {
  const next: WslInboundConfig = { ...wslConfig.value, ...patch }
  const res = await store.setWslProxy(next)
  if (res) void refreshStatus()
}

function commitPort() {
  const raw = portText.value.trim()
  const port = Number(raw)
  if (!/^\d+$/.test(raw) || !Number.isInteger(port) || port < 1 || port > 65535) {
    portError.value = tr('监听端口必须是 1–65535 之间的整数')
    return
  }
  if (port === mixedPort.value) {
    portError.value = tr('端口 {0} 与主混合端口冲突，请换用其他端口', { 0: port })
    return
  }
  if (customPorts.value.has(port)) {
    portError.value = tr('端口 {0} 与现有自定义本地入口冲突', { 0: port })
    return
  }
  portError.value = null
  if (port !== wslConfig.value.port) void saveWsl({ port })
}

function onTargetTypeChange(next: string) {
  targetError.value = null
  targetTypeDraft.value = next
  if (next === 'default' || next === 'direct') {
    targetDraft.value = ''
    if (next !== wslConfig.value.target_type || wslConfig.value.target) {
      void saveWsl({ target_type: next, target: null })
    }
    return
  }
  targetDraft.value = next === wslConfig.value.target_type ? (wslConfig.value.target ?? '') : ''
}

function commitTarget(requireValue = false) {
  if (targetTypeDraft.value !== 'group' && targetTypeDraft.value !== 'node') return
  const trimmed = targetDraft.value.trim()
  if (!trimmed) {
    if (requireValue) {
      targetError.value = tr('请选择或填写固定出站目标')
    }
    return
  }
  targetError.value = null
  if (
    targetTypeDraft.value !== wslConfig.value.target_type ||
    trimmed !== (wslConfig.value.target ?? '')
  ) {
    void saveWsl({ target_type: targetTypeDraft.value, target: trimmed })
  }
}

async function copyShellCommand() {
  const cmd = status.value?.shell_export_command
  if (!cmd) return
  await store.copyText(cmd, tr('已复制 WSL 环境变量命令'))
}

async function syncFirewall() {
  if (firewallSyncing.value) return
  firewallSyncing.value = true
  try {
    await store.syncInboundFirewall()
    await refreshStatus()
  } finally {
    firewallSyncing.value = false
  }
}

const modeLabel = computed(() => {
  const mode = status.value?.detection.network_mode
  if (mode === 'nat') return 'NAT'
  if (mode === 'mirrored') return 'Mirrored'
  return tr('未检测到')
})

const detectionSummary = computed(() => {
  const det = status.value?.detection
  if (!det) return tr('自动探测 WSL 2 网络模式并提供独立代理端口')
  if (!det.wsl_installed) return det.detail || tr('未检测到已安装的 WSL 2')
  const parts = [modeLabel.value]
  if (det.adapter) parts.push(`${det.adapter.name} (${det.adapter.ipv4})`)
  else if (det.proxy_host) parts.push(det.proxy_host)
  return parts.join(' · ')
})

const statusBadge = computed(() => {
  if (!wslConfig.value.enabled) return undefined
  if (status.value?.active) return tr('运行中')
  return undefined
})

onMounted(() => {
  void refreshStatus()
})
</script>

<template>
  <SettingsSection title="WSL 2" data-testid="wsl-proxy-section">
    <SettingsRow
      :title="tr('WSL 2 代理通道')"
      :description="detectionSummary"
      :badge="statusBadge"
      setting="wsl-proxy"
      data-testid="wsl-proxy-row"
    >
      <div class="wsl-inline">
        <button
          type="button"
          class="icon-btn sm"
          :disabled="refreshing"
          :title="tr('重新探测 WSL 2')"
          :aria-label="tr('重新探测 WSL 2')"
          data-testid="wsl-refresh"
          @click="refreshStatus"
        >
          <Icon name="refresh" :size="14" :class="{ spin: refreshing }" />
        </button>
        <Toggle
          :model-value="wslConfig.enabled"
          :busy="busy"
          :label="tr('WSL 2 代理通道')"
          data-testid="wsl-proxy-toggle"
          @update:model-value="(on) => saveWsl({ enabled: on })"
        />
      </div>
    </SettingsRow>

    <template v-if="wslConfig.enabled">
      <SettingsRow :title="tr('WSL 混合端口')" setting="wsl-proxy-port">
        <template #below>
          <span v-if="portError" class="field-error small" role="alert" data-testid="wsl-port-error">
            <Icon name="alert" :size="13" /><span>{{ portError }}</span>
          </span>
        </template>
        <div class="inline-field">
          <input
            v-model="portText"
            class="input sm mono srow-input short"
            inputmode="numeric"
            placeholder="7898"
            :aria-label="tr('WSL 混合端口')"
            data-testid="wsl-port-input"
            @input="portError = null"
            @blur="commitPort"
            @keydown.enter.prevent="commitPort"
          />
          <button
            v-if="portText.trim() !== String(wslConfig.port) || portError"
            type="button"
            class="btn sm"
            :disabled="busy"
            data-testid="wsl-port-save"
            @mousedown.prevent
            @click="commitPort"
          >{{ tr('保存') }}</button>
        </div>
      </SettingsRow>

      <SettingsRow :title="tr('WSL 出站目标')" :stacked="compact">
        <template #below>
          <span v-if="targetError" class="field-error small" role="alert" data-testid="wsl-target-error">
            <Icon name="alert" :size="13" /><span>{{ targetError }}</span>
          </span>
        </template>
        <div class="wsl-target-controls">
          <SelectField
            :model-value="targetTypeDraft"
            :options="TARGET_TYPES"
            :sheet="compact"
            size="sm"
            :label="tr('WSL 出站目标')"
            data-testid="wsl-target-type"
            @update:model-value="(v) => onTargetTypeChange(String(v))"
          />
          <template v-if="targetTypeDraft === 'group' || targetTypeDraft === 'node'">
            <input
              v-model="targetDraft"
              class="input sm srow-input"
              :list="targetTypeDraft === 'group' ? 'wsl-group-list' : 'wsl-node-list'"
              :placeholder="tr('输入或选择目标')"
              data-testid="wsl-target-input"
              @input="targetError = null"
              @blur="commitTarget(false)"
              @keydown.enter.prevent="commitTarget(true)"
            />
            <button
              v-if="targetDirty || targetError"
              type="button"
              class="btn sm"
              :disabled="busy"
              data-testid="wsl-target-save"
              @mousedown.prevent
              @click="commitTarget(true)"
            >{{ tr('保存') }}</button>
          </template>
          <datalist id="wsl-group-list">
            <option v-for="g in groupNames" :key="g" :value="g" />
          </datalist>
          <datalist id="wsl-node-list">
            <option v-for="n in nodeNames" :key="n" :value="n" />
          </datalist>
        </div>
      </SettingsRow>

      <SettingsRow :title="tr('宿主机与局域网直连绕过')">
        <Toggle
          :model-value="wslConfig.bypass_lan"
          :disabled="busy"
          :label="tr('宿主机与局域网直连绕过')"
          data-testid="wsl-bypass-lan"
          @update:model-value="(on) => saveWsl({ bypass_lan: on })"
        />
      </SettingsRow>

      <SettingsRow
        v-if="status && !status.firewall_synced"
        :title="tr('Windows 防火墙放行')"
        :description="status?.detection.firewall_subnets.length ? tr('未放行 WSL 子网：{0}', { 0: status.detection.firewall_subnets.join(', ') }) : tr('同步 WSL 入站防火墙规则')"
      >
        <button
          type="button"
          class="btn sm"
          :disabled="firewallSyncing"
          data-testid="wsl-firewall-sync"
          @click="syncFirewall"
        >
          {{ tr('立即放行') }}
        </button>
      </SettingsRow>

      <div v-if="status?.shell_export_command" class="srow srow-form wsl-env-box" data-testid="wsl-env-box">
        <div class="wsl-env-head">
          <span class="small strong">{{ tr('WSL 终端代理命令') }}</span>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="wsl-copy-env"
            @click="copyShellCommand"
          >
            <Icon name="copy" :size="13" />{{ tr('复制命令') }}
          </button>
        </div>
        <code class="wsl-cmd mono small" data-testid="wsl-env-command">{{ status.shell_export_command }}</code>
      </div>
    </template>
  </SettingsSection>
</template>

<style scoped>
.wsl-inline,
.wsl-target-controls {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.wsl-env-box {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 8px;
}
.wsl-env-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  gap: 8px;
}
.wsl-cmd {
  display: block;
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  overflow-wrap: anywhere;
  user-select: text;
}
</style>
