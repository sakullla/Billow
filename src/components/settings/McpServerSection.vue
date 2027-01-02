<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from '../Icon.vue'
import Modal from '../Modal.vue'
import Segmented from '../Segmented.vue'
import Toggle from '../Toggle.vue'
import SettingsRow from './SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'
import type { McpAuditEntry, McpPermissionTier, McpTokenResetView } from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
const serverMode = useServerMode()

const status = computed(() => store.mcpStatus.value)
const busy = computed(() => Boolean(store.busy.mcp))
const showStdio = computed(() => !serverMode.value && !status.value.headless)

const portText = ref(String(status.value.httpPort))
const portError = ref<string | null>(null)
const freshToken = ref<McpTokenResetView | null>(null)
const tokenVisible = ref(false)
const auditOpen = ref(false)
const auditLoading = ref(false)
const auditEntries = ref<McpAuditEntry[]>([])

watch(
  () => status.value.httpPort,
  (next) => {
    if (!portError.value) portText.value = String(next)
  },
)

onBeforeUnmount(() => {
  freshToken.value = null
  tokenVisible.value = false
})

const TIERS = computed<{ id: McpPermissionTier; label: string }[]>(() => [
  { id: 'readonly', label: tr('只读') },
  { id: 'controlled_write', label: tr('受控写入') },
  { id: 'full_ops', label: tr('完整运维') },
])

const anyMcpActive = computed(() => Boolean((showStdio.value && status.value.stdioEnabled) || status.value.httpEnabled))

const tierHint = computed(() => {
  if (status.value.permissionTier === 'full_ops') {
    return status.value.headless
      ? tr('无头服务端默认拒绝高危写操作')
      : tr('高危操作将弹出二次确认，60 秒未确认自动拒绝')
  }
  if (status.value.permissionTier === 'controlled_write') {
    return tr('允许切节点、测速与编辑规则，拒绝高危接管操作')
  }
  return tr('仅允许查询状态、连接、规则与日志')
})

const httpBadge = computed(() => {
  if (!status.value.httpEnabled) return undefined
  return status.value.httpRunning ? tr('监听中') : undefined
})

async function onChangeTier(tier: McpPermissionTier) {
  await store.setMcpConfig({ permissionTier: tier })
}

async function onToggleStdio(enabled: boolean) {
  await store.setMcpConfig({ stdioEnabled: enabled })
}

async function onToggleHttp(enabled: boolean) {
  await store.setMcpConfig({ httpEnabled: enabled })
}

async function commitHttpPort() {
  const raw = portText.value.trim()
  const port = Number(raw)
  if (!/^\d+$/.test(raw) || !Number.isInteger(port) || port < 1024 || port > 65535) {
    portError.value = tr('MCP HTTP 端口必须是 1024–65535 之间的整数')
    return
  }
  portError.value = null
  if (port !== status.value.httpPort) {
    await store.setMcpConfig({ httpPort: port })
  }
}

async function resetToken() {
  const res = await store.mcpResetToken()
  if (res) {
    freshToken.value = res
    tokenVisible.value = false
  }
}

async function copyStdioConfig() {
  const json = JSON.stringify(status.value.stdioClientConfig, null, 2)
  await store.copyText(json, tr('已复制 MCP stdio 客户端配置'))
}

async function copyHttpConfig() {
  const configObj = freshToken.value?.httpClientConfig ?? status.value.httpClientConfigMasked
  const json = JSON.stringify(configObj, null, 2)
  await store.copyText(
    json,
    freshToken.value
      ? tr('已复制 MCP HTTP 客户端配置（含新令牌）')
      : tr('已复制 MCP HTTP 客户端配置（令牌已脱敏，如需明文请先重置令牌）'),
  )
}

async function copyFreshToken() {
  if (!freshToken.value?.token) return
  await store.copyText(freshToken.value.token, tr('已复制 MCP Bearer Token'))
}

async function openAuditLogs() {
  auditOpen.value = true
  auditLoading.value = true
  try {
    auditEntries.value = await store.mcpAuditLogs(100)
  } finally {
    auditLoading.value = false
  }
}

function formatTime(ms: number): string {
  if (!ms) return '—'
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

function formatArgs(args: unknown): string {
  try {
    return JSON.stringify(args ?? {})
  } catch {
    return '{}'
  }
}

onMounted(() => {
  void store.refreshMcpStatus()
})
</script>

<template>
  <div class="sgroup-part" data-testid="mcp-server-section">
    <SettingsRow
      v-if="showStdio"
      :title="tr('MCP 命令行传输（stdio）')"
      :description="tr('供 Claude Code / Cursor / Codex 通过 billow mcp 连接')"
      setting="mcp-stdio"
      data-testid="mcp-stdio-row"
    >
      <div class="mcp-inline-actions">
        <button
          v-if="status.stdioEnabled"
          type="button"
          class="btn ghost sm"
          data-testid="mcp-copy-stdio"
          @click="copyStdioConfig"
        >
          <Icon name="copy" :size="13" />{{ tr('复制配置') }}
        </button>
        <Toggle
          :model-value="status.stdioEnabled"
          :busy="busy"
          :label="tr('MCP 命令行传输（stdio）')"
          data-testid="mcp-stdio-toggle"
          @update:model-value="onToggleStdio"
        />
      </div>
    </SettingsRow>

    <SettingsRow
      :title="tr('MCP 本地 HTTP 服务')"
      :description="tr('仅监听 127.0.0.1，需 Bearer Token 鉴权')"
      :badge="httpBadge"
      setting="mcp-http"
      data-testid="mcp-http-row"
    >
      <template #below>
        <p v-if="status.lastError" class="field-error small mcp-note" role="alert" data-testid="mcp-last-error">
          <Icon name="alert" :size="13" /><span>{{ status.lastError }}</span>
        </p>
      </template>
      <Toggle
        :model-value="status.httpEnabled"
        :busy="busy"
        :label="tr('MCP 本地 HTTP 服务')"
        data-testid="mcp-http-toggle"
        @update:model-value="onToggleHttp"
      />
    </SettingsRow>

    <SettingsRow
      v-if="anyMcpActive"
      nested
      :title="tr('MCP 权限档位')"
      :description="tierHint"
      setting="mcp-server"
      :stacked="compact"
      data-testid="mcp-server-row"
    >
      <Segmented
        :model-value="status.permissionTier"
        :options="TIERS"
        size="sm"
        :disabled="busy"
        :label="tr('MCP 权限档位')"
        data-testid="mcp-tier-select"
        @update:model-value="onChangeTier"
      />
    </SettingsRow>

    <template v-if="status.httpEnabled">
      <div class="srow srow-form nested mcp-http-box" data-testid="mcp-http-details">
        <div class="mcp-http-row">
          <label class="mcp-port-field">
            <span class="small muted">{{ tr('仅回环端口') }}</span>
            <div class="inline-field">
              <span class="mono small muted">127.0.0.1:</span>
              <input
                v-model="portText"
                class="input sm mono srow-input short"
                inputmode="numeric"
                placeholder="17890"
                :aria-label="tr('MCP HTTP 端口')"
                data-testid="mcp-http-port"
                @input="portError = null"
                @blur="commitHttpPort"
                @keydown.enter.prevent="commitHttpPort"
              />
              <button
                v-if="portText.trim() !== String(status.httpPort) || portError"
                type="button"
                class="btn sm"
                :disabled="busy"
                data-testid="mcp-http-port-save"
                @mousedown.prevent
                @click="commitHttpPort"
              >{{ tr('保存') }}</button>
            </div>
          </label>
          <span class="mono small muted" data-testid="mcp-http-url">{{ status.httpEndpointUrl }}</span>
        </div>
        <p v-if="portError" class="field-error small" role="alert" data-testid="mcp-http-port-error">
          <Icon name="alert" :size="13" /><span>{{ portError }}</span>
        </p>

        <div class="mcp-token-row">
          <div class="mcp-token-meta min0">
            <span class="small muted">Bearer Token</span>
            <code class="mono small mcp-token-value" data-testid="mcp-token-display">
              {{ freshToken && tokenVisible ? freshToken.token : (status.tokenMasked || '••••') }}
            </code>
          </div>
          <div class="mcp-inline-actions">
            <button
              v-if="freshToken"
              type="button"
              class="icon-btn sm"
              :title="tokenVisible ? tr('隐藏令牌') : tr('显示新令牌')"
              :aria-label="tokenVisible ? tr('隐藏令牌') : tr('显示新令牌')"
              data-testid="mcp-token-toggle-vis"
              @click="tokenVisible = !tokenVisible"
            >
              <Icon :name="tokenVisible ? 'eye-off' : 'eye'" :size="14" />
            </button>
            <button
              v-if="freshToken"
              type="button"
              class="btn ghost sm"
              data-testid="mcp-copy-token"
              @click="copyFreshToken"
            >
              <Icon name="copy" :size="13" />{{ tr('复制令牌') }}
            </button>
            <button
              type="button"
              class="btn sm"
              :disabled="busy"
              data-testid="mcp-reset-token"
              @click="resetToken"
            >
              <Icon name="refresh" :size="13" />{{ tr('重置令牌') }}
            </button>
            <button
              type="button"
              class="btn sm tonal"
              data-testid="mcp-copy-http-config"
              @click="copyHttpConfig"
            >
              <Icon name="copy" :size="13" />{{ tr('复制客户端配置') }}
            </button>
          </div>
        </div>
      </div>
    </template>

    <SettingsRow
      v-if="anyMcpActive"
      nav
      nested
      :title="tr('MCP 审计日志')"
      :description="tr('查看写操作与高危调用记录')"
      data-testid="mcp-audit-open"
      @open="openAuditLogs"
    />

    <Modal
      :open="auditOpen"
      :title="tr('MCP 审计日志')"
      :subtitle="tr('记录所有写操作与高危调用，敏感凭据已自动脱敏')"
      wide
      detent="tall"
      @close="auditOpen = false"
    >
      <div class="mcp-audit-body" data-testid="mcp-audit-modal">
        <div v-if="auditLoading" class="muted small mcp-audit-empty">
          <span class="spinner xs" aria-hidden="true" /><span>{{ tr('正在读取…') }}</span>
        </div>
        <p v-else-if="!auditEntries.length" class="muted small mcp-audit-empty" data-testid="mcp-audit-empty">
          {{ tr('暂无 MCP 审计记录') }}
        </p>
        <ul v-else class="mcp-audit-list" data-testid="mcp-audit-list">
          <li v-for="(entry, idx) in auditEntries" :key="`${entry.timestampMs}-${idx}`" class="mcp-audit-item">
            <div class="mcp-audit-head">
              <span class="mono small strong">{{ entry.tool }}</span>
              <span class="mcp-badge">{{ entry.decision }}</span>
              <span class="mcp-badge">{{ entry.transport }}</span>
              <span class="muted small mono">{{ formatTime(entry.timestampMs) }} · {{ entry.durationMs }}ms</span>
            </div>
            <div class="muted small">
              {{ entry.clientName || 'MCP Client' }} · {{ entry.tier }}
              <span v-if="entry.error" class="field-error"> · {{ entry.error }}</span>
            </div>
            <code class="mono small mcp-audit-args">{{ formatArgs(entry.redactedArgs) }}</code>
          </li>
        </ul>
      </div>
    </Modal>
  </div>
</template>

<style scoped>
.mcp-inline-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.mcp-note {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-top: 6px;
}
.mcp-http-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.mcp-http-row,
.mcp-token-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.mcp-port-field {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.mcp-token-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.mcp-token-value {
  padding: 2px 6px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  word-break: break-all;
}
.mcp-audit-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.mcp-audit-empty {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 12px 0;
}
.mcp-audit-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.mcp-audit-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--separator);
}
.mcp-audit-item:last-child {
  border-bottom: 0;
  padding-bottom: 0;
}
.mcp-audit-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.mcp-badge {
  font-size: 11px;
  line-height: 1.4;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--surface-2);
  color: var(--text-2);
}
.mcp-audit-args {
  display: block;
  padding: 4px 6px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  overflow-wrap: anywhere;
}
</style>
