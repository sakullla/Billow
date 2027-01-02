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
const stdioActive = computed(() => showStdio.value && status.value.stdioEnabled)
const httpActive = computed(() => status.value.httpEnabled)
const anyMcpActive = computed(() => Boolean(stdioActive.value || httpActive.value))

type McpClientPreset = 'claude' | 'cursor' | 'codex' | 'json'
type McpConfigTransport = 'stdio' | 'http'
type McpAuditDecisionFilter = 'all' | 'approved' | 'denied' | 'error'

const portText = ref(String(status.value.httpPort))
const portError = ref<string | null>(null)
const freshToken = ref<McpTokenResetView | null>(null)
const tokenVisible = ref(false)
const clientPreset = ref<McpClientPreset>('claude')
const configTransport = ref<McpConfigTransport>(stdioActive.value ? 'stdio' : 'http')
const auditOpen = ref(false)
const auditLoading = ref(false)
const auditEntries = ref<McpAuditEntry[]>([])
const auditFilter = ref<McpAuditDecisionFilter>('all')

watch(
  () => status.value.httpPort,
  (next) => {
    if (!portError.value) portText.value = String(next)
  },
)

watch(
  () => status.value.tokenMasked,
  (nextMasked) => {
    if (freshToken.value && nextMasked !== freshToken.value.tokenMasked) {
      freshToken.value = null
      tokenVisible.value = false
    }
  },
)

const activeFreshToken = computed<McpTokenResetView | null>(() => {
  const ft = freshToken.value
  if (!ft) return null
  if (status.value.tokenMasked !== ft.tokenMasked) return null
  return ft
})

watch(
  [stdioActive, httpActive],
  ([hasStdio, hasHttp]) => {
    if (configTransport.value === 'stdio' && !hasStdio && hasHttp) {
      configTransport.value = 'http'
    } else if (configTransport.value === 'http' && !hasHttp && hasStdio) {
      configTransport.value = 'stdio'
    }
  },
  { immediate: true },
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

const CLIENT_PRESETS = computed<{ id: McpClientPreset; label: string }[]>(() => [
  { id: 'claude', label: 'Claude Code' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'codex', label: 'Codex' },
  { id: 'json', label: tr('通用 JSON') },
])

const TRANSPORT_OPTIONS = computed<{ id: McpConfigTransport; label: string }[]>(() => [
  { id: 'stdio', label: tr('CLI stdio') },
  { id: 'http', label: tr('本地 HTTP') },
])

const AUDIT_FILTERS = computed<{ id: McpAuditDecisionFilter; label: string }[]>(() => [
  { id: 'all', label: tr('全部决策') },
  { id: 'approved', label: tr('已批准') },
  { id: 'denied', label: tr('已拒绝') },
  { id: 'error', label: tr('失败') },
])

const effectiveTransport = computed<McpConfigTransport>(() => {
  if (stdioActive.value && httpActive.value) return configTransport.value
  return httpActive.value ? 'http' : 'stdio'
})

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

const presetTargetMeta = computed(() => {
  if (clientPreset.value === 'claude') return 'CLI'
  if (clientPreset.value === 'cursor') return '.cursor/mcp.json'
  if (clientPreset.value === 'codex') return '~/.codex/config.toml'
  return 'mcp.json'
})

const liveHttpClientConfig = computed(() => {
  const base = status.value.httpClientConfigMasked as {
    mcpServers?: Record<
      string,
      {
        type?: unknown
        url?: unknown
        headers?: Record<string, unknown>
        [key: string]: unknown
      }
    >
    [key: string]: unknown
  }
  const baseServers = base?.mcpServers
  const baseBillow = baseServers?.billow
  const liveUrl =
    (typeof status.value.httpEndpointUrl === 'string' && status.value.httpEndpointUrl.trim()) ||
    (typeof baseBillow?.url === 'string' && baseBillow.url.trim()) ||
    `http://127.0.0.1:${status.value.httpPort}/mcp`
  const token = activeFreshToken.value?.token
  const authHeader = token
    ? `Bearer ${token}`
    : typeof baseBillow?.headers?.Authorization === 'string' && baseBillow.headers.Authorization.trim()
      ? baseBillow.headers.Authorization.trim()
      : `Bearer ${status.value.tokenMasked || '****'}`

  return {
    ...(base ?? {}),
    mcpServers: {
      ...(baseServers ?? {}),
      billow: {
        ...(baseBillow ?? {}),
        url: liveUrl,
        headers: {
          ...(baseBillow?.headers ?? {}),
          Authorization: authHeader,
        },
      },
    },
  }
})

const clientConfigSnippet = computed(() => {
  const transport = effectiveTransport.value
  const httpConfigObj = liveHttpClientConfig.value
  if (clientPreset.value === 'cursor' || clientPreset.value === 'json') {
    return JSON.stringify(transport === 'http' ? httpConfigObj : status.value.stdioClientConfig, null, 2)
  }

  if (transport === 'stdio') {
    const servers = (
      status.value.stdioClientConfig as {
        mcpServers?: Record<string, { command?: unknown; args?: unknown }>
      }
    )?.mcpServers
    const billow = servers?.billow
    const cmd = typeof billow?.command === 'string' && billow.command.trim() ? billow.command.trim() : 'billow'
    const args = Array.isArray(billow?.args) && billow.args.length ? billow.args.map(String) : ['mcp']

    if (clientPreset.value === 'claude') {
      return `claude mcp add --transport stdio billow -- ${[cmd, ...args].join(' ')}`
    }
    return [
      '[mcp_servers.billow]',
      `command = ${JSON.stringify(cmd)}`,
      `args = ${JSON.stringify(args)}`,
    ].join('\n')
  }

  const httpBillow = httpConfigObj.mcpServers.billow
  const url = httpBillow.url
  const authHeader = httpBillow.headers.Authorization

  if (clientPreset.value === 'claude') {
    return `claude mcp add --transport http billow ${url} --header "Authorization: ${authHeader}"`
  }
  return [
    '[mcp_servers.billow]',
    `url = ${JSON.stringify(url)}`,
    `http_headers = { Authorization = ${JSON.stringify(authHeader)} }`,
  ].join('\n')
})

function auditCategory(entry: McpAuditEntry): Exclude<McpAuditDecisionFilter, 'all'> {
  const d = (entry.decision || '').toLowerCase()
  if (
    d.includes('deny') ||
    d.includes('denied') ||
    d.includes('reject') ||
    d.includes('timeout') ||
    d.includes('block') ||
    d.includes('forbid')
  ) {
    return 'denied'
  }
  if (d.includes('error') || d.includes('fail') || Boolean(entry.error)) {
    return 'error'
  }
  return 'approved'
}

function decisionLabel(entry: McpAuditEntry): string {
  const cat = auditCategory(entry)
  if (cat === 'error') return tr('失败')
  if (cat === 'denied') return tr('已拒绝')
  return tr('已批准')
}

function decisionTone(entry: McpAuditEntry): string {
  const cat = auditCategory(entry)
  if (cat === 'error') return 'poor'
  if (cat === 'denied') return 'warn'
  return 'ok'
}

function transportLabel(raw: string): string {
  const lower = (raw || '').toLowerCase()
  if (lower === 'http' || lower === 'streamable_http') return tr('本地 HTTP')
  return tr('CLI stdio')
}

const filteredAuditEntries = computed(() => {
  if (auditFilter.value === 'all') return auditEntries.value
  return auditEntries.value.filter((entry) => auditCategory(entry) === auditFilter.value)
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
    const updated = await store.setMcpConfig({ httpPort: port })
    if (!updated) portText.value = String(status.value.httpPort)
  }
}

async function resetToken() {
  const res = await store.mcpResetToken()
  if (res) {
    freshToken.value = res
    tokenVisible.value = false
  }
}

async function copyClientConfig() {
  const text = clientConfigSnippet.value
  if (effectiveTransport.value === 'http') {
    await store.copyText(
      text,
      activeFreshToken.value
        ? tr('已复制 MCP HTTP 客户端配置（含新令牌）')
        : tr('已复制 MCP HTTP 客户端配置（令牌已脱敏，如需明文请先重置令牌）'),
    )
    return
  }
  await store.copyText(text, tr('已复制 MCP stdio 客户端配置'))
}

async function copyFreshToken() {
  if (!activeFreshToken.value?.token) return
  await store.copyText(activeFreshToken.value.token, tr('已复制 MCP Bearer Token'))
}

async function openAuditLogs() {
  auditFilter.value = 'all'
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
    return JSON.stringify(args ?? {}, null, 2)
  } catch {
    return '{}'
  }
}

onMounted(() => {
  void store.refreshMcpStatus()
})
</script>

<template>
  <div
    class="sgroup-part"
    :data-setting="!anyMcpActive ? 'mcp-server' : undefined"
    data-testid="mcp-server-section"
  >
    <SettingsRow
      v-if="anyMcpActive"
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
        scrollable
        :disabled="busy"
        :label="tr('MCP 权限档位')"
        data-testid="mcp-tier-select"
        @update:model-value="onChangeTier"
      />
    </SettingsRow>

    <SettingsRow
      v-if="showStdio"
      :title="tr('MCP 命令行传输（stdio）')"
      :description="tr('供 Claude Code / Cursor / Codex 通过 billow mcp 连接')"
      setting="mcp-stdio"
      data-testid="mcp-stdio-row"
    >
      <Toggle
        :model-value="status.stdioEnabled"
        :busy="busy"
        :label="tr('MCP 命令行传输（stdio）')"
        data-testid="mcp-stdio-toggle"
        @update:model-value="onToggleStdio"
      />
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
          <code class="mono small muted mcp-endpoint" data-testid="mcp-http-url">{{ status.httpEndpointUrl }}</code>
        </div>
        <p v-if="portError" class="field-error small" role="alert" data-testid="mcp-http-port-error">
          <Icon name="alert" :size="13" /><span>{{ portError }}</span>
        </p>

        <div class="mcp-token-row">
          <div class="mcp-token-meta min0">
            <span class="small muted">Bearer Token</span>
            <code class="mono small mcp-token-value" data-testid="mcp-token-display">
              {{ activeFreshToken && tokenVisible ? activeFreshToken.token : (status.tokenMasked || '••••') }}
            </code>
          </div>
          <div class="mcp-inline-actions">
            <button
              v-if="activeFreshToken"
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
              v-if="activeFreshToken"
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
          </div>
        </div>
      </div>
    </template>

    <div v-if="anyMcpActive" class="srow srow-form nested mcp-presets-box" data-testid="mcp-client-presets">
      <div class="mcp-presets-head">
        <Segmented
          v-model="clientPreset"
          :options="CLIENT_PRESETS"
          size="sm"
          scrollable
          :label="tr('复制客户端配置')"
          data-testid="mcp-client-preset"
        />
        <Segmented
          v-if="stdioActive && httpActive"
          v-model="configTransport"
          :options="TRANSPORT_OPTIONS"
          size="sm"
          scrollable
          :label="tr('传输方式')"
          data-testid="mcp-client-transport"
        />
      </div>

      <div class="mcp-code-card">
        <div class="mcp-code-head">
          <span class="mono small muted">{{ presetTargetMeta }} · {{ transportLabel(effectiveTransport) }}</span>
          <button
            type="button"
            class="btn sm tonal"
            data-testid="mcp-copy-client-config"
            @click="copyClientConfig"
          >
            <Icon name="copy" :size="13" />{{ tr('复制客户端配置') }}
          </button>
        </div>
        <pre class="mcp-code-pre mono small" data-testid="mcp-client-config-preview">{{ clientConfigSnippet }}</pre>
      </div>
    </div>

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
        <div class="mcp-audit-toolbar">
          <Segmented
            v-model="auditFilter"
            :options="AUDIT_FILTERS"
            size="sm"
            scrollable
            :label="tr('全部决策')"
            data-testid="mcp-audit-filter"
          />
          <span v-if="!auditLoading" class="small muted tabular">{{ filteredAuditEntries.length }}</span>
        </div>

        <div v-if="auditLoading" class="muted small mcp-audit-empty">
          <span class="spinner xs" aria-hidden="true" /><span>{{ tr('正在读取…') }}</span>
        </div>
        <p v-else-if="!filteredAuditEntries.length" class="muted small mcp-audit-empty" data-testid="mcp-audit-empty">
          {{ auditEntries.length ? tr('无匹配项') : tr('暂无 MCP 审计记录') }}
        </p>
        <ul v-else class="mcp-audit-list" data-testid="mcp-audit-list">
          <li
            v-for="(entry, idx) in filteredAuditEntries"
            :key="`${entry.timestampMs}-${idx}`"
            class="mcp-audit-item"
            data-testid="mcp-audit-item"
          >
            <div class="mcp-audit-head">
              <span class="mono small strong">{{ entry.tool }}</span>
              <span class="mcp-decision" :class="decisionTone(entry)">{{ decisionLabel(entry) }}</span>
              <span class="muted small mono">
                {{ transportLabel(entry.transport) }} · {{ formatTime(entry.timestampMs) }} · {{ entry.durationMs }}ms
              </span>
            </div>
            <div class="muted small mcp-audit-meta">
              {{ entry.clientName || 'MCP Client' }} · {{ entry.tier }}
              <span
                v-if="entry.error"
                class="mcp-audit-reason"
                :class="decisionTone(entry)"
              > · {{ entry.error }}</span>
            </div>
            <details class="mcp-audit-args-fold">
              <summary class="small muted">{{ tr('调用参数（已脱敏）') }}</summary>
              <pre class="mono small mcp-audit-args">{{ formatArgs(entry.redactedArgs) }}</pre>
            </details>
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
.mcp-http-box,
.mcp-presets-box {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 10px;
  min-width: 0;
}
.mcp-http-row,
.mcp-token-row,
.mcp-presets-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}
.mcp-port-field {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.mcp-endpoint {
  overflow-wrap: anywhere;
}
.mcp-token-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.mcp-token-value {
  padding: 2px 7px;
  border-radius: var(--radius-xs);
  background: var(--sunken);
  word-break: break-all;
}
.mcp-code-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--border);
  background: var(--sunken);
}
.mcp-code-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.mcp-code-pre {
  margin: 0;
  max-height: 150px;
  overflow: auto;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
  user-select: text;
}
.mcp-audit-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.mcp-audit-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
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
  gap: 10px;
}
.mcp-audit-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--separator);
}
.mcp-audit-item:last-child {
  border-bottom: 0;
  padding-bottom: 0;
}
.mcp-audit-head {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 8px;
}
.mcp-decision {
  font-size: var(--text-sm);
  font-weight: 560;
}
.mcp-decision.ok {
  color: var(--good-ink);
}
.mcp-decision.warn {
  color: var(--fair-ink);
}
.mcp-decision.poor {
  color: var(--poor-ink);
}
.mcp-audit-meta {
  overflow-wrap: anywhere;
}
.mcp-audit-reason.warn {
  color: var(--fair-ink);
}
.mcp-audit-reason.poor {
  color: var(--poor-ink);
}
.mcp-audit-args-fold {
  margin-top: 2px;
}
.mcp-audit-args-fold > summary {
  cursor: pointer;
  user-select: none;
  display: inline-block;
}
.mcp-audit-args {
  margin: 6px 0 0;
  padding: 6px 8px;
  border-radius: var(--radius-xs);
  background: var(--sunken);
  overflow-wrap: anywhere;
  white-space: pre-wrap;
  max-height: 160px;
  overflow: auto;
}
</style>
