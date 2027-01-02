<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import Icon from '../Icon.vue'
import SelectField, { type SelectOption } from '../SelectField.vue'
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
  },
)

const TARGET_TYPES = computed(() => [
  { value: 'default', label: tr('跟随默认分流') },
  { value: 'group', label: tr('指定策略组') },
  { value: 'node', label: tr('指定具体节点') },
  { value: 'direct', label: tr('直连') },
])

const groupOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = store.nodeCatalog.value
    .filter((g) => !g.hidden && g.name !== 'GLOBAL')
    .map((g) => ({
      value: g.name,
      label: g.name,
      hint: g.now || undefined,
      groupName: g.name,
      groupIcon: g.icon,
      groupType: g.group_type,
    }))
  const cur = targetDraft.value.trim()
  if (targetTypeDraft.value === 'group' && cur && !list.some((o) => o.value === cur)) {
    list.unshift({ value: cur, label: cur })
  }
  return list
})

const nodeOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const list: SelectOption[] = []
  for (const g of store.nodeCatalog.value) {
    for (const n of g.nodes) {
      if (n.name && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(n.name) && !seen.has(n.name)) {
        seen.add(n.name)
        list.push({ value: n.name, label: n.name, hint: n.node_type || undefined })
      }
    }
  }
  const cur = targetDraft.value.trim()
  if (targetTypeDraft.value === 'node' && cur && !seen.has(cur)) {
    list.unshift({ value: cur, label: cur })
  }
  return list
})

const targetSelectOptions = computed<SelectOption[]>(() =>
  targetTypeDraft.value === 'group' ? groupOptions.value : nodeOptions.value,
)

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

function syncTargetDrafts() {
  targetTypeDraft.value = wslConfig.value.target_type
  targetDraft.value = wslConfig.value.target ?? ''
}

async function saveWsl(patch: Partial<WslInboundConfig>): Promise<boolean> {
  const next: WslInboundConfig = { ...wslConfig.value, ...patch }
  const res = await store.setWslProxy(next)
  if (res && !res.input_error) {
    void refreshStatus()
    return true
  }
  return false
}

async function commitPort() {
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
  if (port !== wslConfig.value.port) {
    const ok = await saveWsl({ port })
    if (!ok) portText.value = String(wslConfig.value.port)
  }
}

async function onTargetTypeChange(next: string) {
  if (busy.value) return
  targetTypeDraft.value = next
  if (next === 'default' || next === 'direct') {
    targetDraft.value = ''
    if (next !== wslConfig.value.target_type || wslConfig.value.target) {
      const ok = await saveWsl({ target_type: next, target: null })
      if (!ok) syncTargetDrafts()
    }
    return
  }
  targetDraft.value = next === wslConfig.value.target_type ? (wslConfig.value.target ?? '') : ''
}

async function onTargetSelect(nextTarget: string) {
  if (busy.value) return
  const trimmed = nextTarget.trim()
  if (!trimmed || (targetTypeDraft.value !== 'group' && targetTypeDraft.value !== 'node')) return
  const nextType = targetTypeDraft.value
  targetDraft.value = trimmed
  if (
    nextType !== wslConfig.value.target_type ||
    trimmed !== (wslConfig.value.target ?? '')
  ) {
    const ok = await saveWsl({ target_type: nextType, target: trimmed })
    if (!ok) syncTargetDrafts()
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

      <SettingsRow :title="tr('WSL 出站目标')" :stacked="compact" data-testid="wsl-target-row">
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
          <SelectField
            v-if="(targetTypeDraft === 'group' || targetTypeDraft === 'node') && targetSelectOptions.length"
            :model-value="targetDraft"
            :options="targetSelectOptions"
            :sheet="compact"
            size="sm"
            :node-names="targetTypeDraft === 'node'"
            :label="targetTypeDraft === 'group' ? tr('目标策略组') : tr('目标节点')"
            data-testid="wsl-target-select"
            @update:model-value="(v) => onTargetSelect(String(v))"
          />
          <span
            v-else-if="targetTypeDraft === 'group' || targetTypeDraft === 'node'"
            class="small muted"
            data-testid="wsl-target-empty"
          >
            {{ tr('暂无可用节点') }}
          </span>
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
        <div class="wsl-code-card">
          <div class="wsl-env-head">
            <span class="wsl-env-title small strong">
              <Icon name="terminal" :size="13" class="muted" />
              <span>{{ tr('WSL 终端代理命令') }}</span>
            </span>
            <button
              type="button"
              class="btn sm tonal"
              data-testid="wsl-copy-env"
              @click="copyShellCommand"
            >
              <Icon name="copy" :size="13" />{{ tr('复制命令') }}
            </button>
          </div>
          <pre class="wsl-cmd mono small" data-testid="wsl-env-command">{{ status.shell_export_command }}</pre>
        </div>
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
}
.wsl-code-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--border);
  background: var(--sunken);
}
.wsl-env-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  gap: 8px;
  flex-wrap: wrap;
}
.wsl-env-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.wsl-cmd {
  margin: 0;
  line-height: 1.5;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  user-select: text;
}
</style>
