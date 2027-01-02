<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { parseHttpUrl } from '../../lib/httpUrl'
import Icon from '../../components/Icon.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import EditorDialog from '../../components/settings/EditorDialog.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'
import { subscriptionUserAgent } from '../../lib/subscription'
import type { NodeTestMode } from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
const serverMode = useServerMode()
const showExitGuard = computed(() => !store.isAndroid.value && !store.isIos.value && !serverMode.value)
const exitGuardBadge = computed(() => {
  const eg = store.exitGuard.value
  if (eg.status.bannerAlerts.length > 0) return tr('告警')
  if (eg.config.enabled) return tr('已开启')
  return undefined
})
const exitGuardValue = computed(() => {
  const eg = store.exitGuard.value
  const alerts = eg.status.bannerAlerts.length
  if (alerts > 0) return tr('{0} 项告警', { 0: alerts })
  if (!eg.config.enabled) return tr('前往诊断')
  const count = eg.config.rules.length
  return count > 0 ? tr('{0} 条规则', { 0: count }) : tr('前往诊断')
})
function openExitGuardDiagnostics() {
  store.go({ page: 'diagnostics' })
}
const { current, save } = useSettingsSave()
const snap = computed(() => store.snapshot.value)
const settings = computed(() => snap.value.settings)
const config = computed(() => snap.value.config_values)
const busy = computed(() => Boolean(store.busy.settings))

function effective(key: 'unified_delay'): boolean {
  return current.value[key] ?? config.value[key] ?? false
}

// ── Delay test: mode, concurrency, URL, timeout and per-group URL overrides (R10).
const TEST_MODES = computed<{ id: NodeTestMode; label: string }[]>(() => [
  { id: 'http', label: 'HTTP' },
  { id: 'tcping', label: 'TCPing' },
  { id: 'http_fallback_tcping', label: tr('HTTP 回退 TCPing') },
])
const currentTestMode = computed<NodeTestMode>(() => current.value.test_mode ?? 'http')

const testUrl = ref(settings.value.test_url)
const timeout = ref(settings.value.test_timeout_ms ? String(settings.value.test_timeout_ms) : '')
const concurrency = ref(settings.value.test_concurrency ? String(settings.value.test_concurrency) : '')
const probeFocused = ref<'url' | 'timeout' | 'concurrency' | null>(null)
const testUrlError = ref<string | null>(null)
const timeoutError = ref<string | null>(null)
const concurrencyError = ref<string | null>(null)
watch(() => settings.value.test_url, (value) => {
  if (probeFocused.value !== 'url' && !testUrlError.value) testUrl.value = value
})
watch(() => settings.value.test_timeout_ms, (value) => {
  if (probeFocused.value !== 'timeout' && !timeoutError.value) timeout.value = value ? String(value) : ''
})
watch(() => settings.value.test_concurrency, (value) => {
  if (probeFocused.value !== 'concurrency' && !concurrencyError.value) concurrency.value = value ? String(value) : ''
})
const testUrlDirty = computed(() => testUrl.value.trim() !== current.value.test_url)
const timeoutDirty = computed(() => timeout.value.trim() !== (current.value.test_timeout_ms ? String(current.value.test_timeout_ms) : ''))
const concurrencyDirty = computed(
  () => concurrency.value.trim() !== (current.value.test_concurrency ? String(current.value.test_concurrency) : ''),
)

function commitConcurrency(unmounting = false) {
  probeFocused.value = null
  const raw = concurrency.value.trim()
  const value = raw ? Number(raw) : 0
  if (raw && (!/^\d+$/.test(raw) || !Number.isInteger(value) || value < 1 || value > 32)) {
    const msg = tr('测速并发数必须是 1–32 的整数，留空使用默认值 16')
    concurrencyError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  concurrencyError.value = null
  concurrency.value = value ? String(value) : ''
  if (value !== (current.value.test_concurrency ?? 0)) void save({ test_concurrency: value }, { quiet: false })
}

// ── Per-group test URL overrides (R10).
const groupUrlsOpen = ref(false)
const groupUrlRows = ref<{ group: string; url: string }[]>([])
const newGroupName = ref('')
const newGroupUrl = ref('')
const groupUrlError = ref<string | null>(null)
const savedGroupUrls = computed<Record<string, string>>(() => current.value.group_test_urls ?? {})
const groupUrlCount = computed(() => Object.keys(savedGroupUrls.value).length)
const availableGroupNames = computed(() =>
  store.nodeCatalog.value.map((g) => g.name).filter((name) => name && name !== 'GLOBAL'),
)
function openGroupUrls() {
  groupUrlRows.value = Object.entries(savedGroupUrls.value).map(([group, url]) => ({ group, url }))
  newGroupName.value = ''
  newGroupUrl.value = ''
  groupUrlError.value = null
  groupUrlsOpen.value = true
}
function addGroupUrlRow() {
  const group = newGroupName.value.trim()
  const url = newGroupUrl.value.trim()
  if (!group) {
    groupUrlError.value = tr('请选择或输入代理组名称')
    return
  }
  if (!url || !parseHttpUrl(url)) {
    groupUrlError.value = tr('测速地址必须是有效的 http:// 或 https:// 网址')
    return
  }
  groupUrlError.value = null
  const existing = groupUrlRows.value.find((row) => row.group === group)
  if (existing) existing.url = url
  else groupUrlRows.value.push({ group, url })
  newGroupName.value = ''
  newGroupUrl.value = ''
}
function buildGroupUrlsDraft(): Record<string, string> | null {
  const pending = newGroupName.value.trim() || newGroupUrl.value.trim()
    ? [{ group: newGroupName.value.trim(), url: newGroupUrl.value.trim() }]
    : []
  const out: Record<string, string> = {}
  for (const row of [...groupUrlRows.value, ...pending]) {
    const g = row.group.trim()
    const u = row.url.trim()
    if (!g && !u) continue
    if (!g) {
      groupUrlError.value = tr('代理组名称不能为空')
      return null
    }
    if (!parseHttpUrl(u)) {
      groupUrlError.value = tr('「{0}」的测速地址必须是有效的 http:// 或 https:// 网址', { 0: g })
      return null
    }
    out[g] = u
  }
  return out
}
const groupUrlsDirty = computed(() => {
  if (newGroupName.value.trim() || newGroupUrl.value.trim()) return true
  const currentMap: Record<string, string> = {}
  for (const row of groupUrlRows.value) {
    if (row.group.trim() && row.url.trim()) currentMap[row.group.trim()] = row.url.trim()
  }
  return JSON.stringify(currentMap) !== JSON.stringify(savedGroupUrls.value)
})
async function saveGroupUrls() {
  const built = buildGroupUrlsDraft()
  if (!built) return
  groupUrlError.value = null
  if (await save({ group_test_urls: built }, { quiet: false })) {
    groupUrlsOpen.value = false
  }
}

function commitTestUrl(unmounting = false) {
  probeFocused.value = null
  const url = testUrl.value.trim()
  if (url && !parseHttpUrl(url)) {
    const msg = tr('测速地址必须是有效的 http:// 或 https:// 网址')
    testUrlError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  testUrlError.value = null
  testUrl.value = url
  if (url !== current.value.test_url) void save({ test_url: url }, { quiet: false })
}

function commitTimeout(unmounting = false) {
  probeFocused.value = null
  const raw = timeout.value.trim()
  const ms = raw ? Number(raw) : 0
  if (raw && (!/^\d+$/.test(raw) || !Number.isInteger(ms) || ms < 0)) {
    const msg = tr('测速超时需要是非负整数（毫秒）')
    timeoutError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  timeoutError.value = null
  timeout.value = ms ? String(ms) : ''
  if (ms !== current.value.test_timeout_ms) void save({ test_timeout_ms: ms }, { quiet: false })
}

// ── Subscription User-Agent: saved on blur / Enter / unmount.
const subscriptionUa = ref(settings.value.subscription_user_agent)
const uaFocused = ref(false)
const uaError = ref<string | null>(null)
const defaultUa = computed(() => subscriptionUserAgent(store.kernel.value.version))
watch(() => settings.value.subscription_user_agent, (value) => {
  if (!uaFocused.value && !uaError.value) subscriptionUa.value = value
})
const uaDirty = computed(() => subscriptionUa.value.trim() !== current.value.subscription_user_agent)
function commitUa(unmounting = false) {
  uaFocused.value = false
  const value = subscriptionUa.value
  if (value.length > 256 || /[^\x20-\x7e]/.test(value)) {
    const msg = tr('User-Agent 只能包含可打印的 ASCII 字符，不能含换行')
    uaError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  uaError.value = null
  const trimmed = value.trim()
  subscriptionUa.value = trimmed
  if (trimmed !== current.value.subscription_user_agent) {
    void save({ subscription_user_agent: trimmed }, { quiet: false })
  }
}
onBeforeUnmount(() => {
  if (testUrlDirty.value) commitTestUrl(true)
  if (timeoutDirty.value) commitTimeout(true)
  if (concurrencyDirty.value) commitConcurrency(true)
  if (uaDirty.value) commitUa(true)
})

const nodesAdvancedCount = computed(() => {
  let count = 0
  if (settings.value.test_timeout_ms) count += 1
  if (settings.value.test_concurrency) count += 1
  if (groupUrlCount.value) count += 1
  if (settings.value.unified_delay != null) count += 1
  if (store.app.value?.insecure_node_marks) count += 1
  if (current.value.node_probe) count += 1
  return count
})
const nodesAdvancedSummary = computed(() => tr('测速细节与节点检测'))
</script>

<template>
  <SettingsSection>
    <SettingsRow
      :title="tr('切换节点后重连')"
      :description="tr('已有连接会中断')"
      setting="node-switch"
      data-testid="node-switch-settings"
    >
      <Toggle
        :model-value="current.close_connections_on_switch"
        :label="tr('切换节点后重连')"
        data-testid="close-on-node-switch"
        @update:model-value="(on) => save({ close_connections_on_switch: on })"
      />
    </SettingsRow>
    <SettingsRow
      :title="tr('延迟测速模式')"
      setting="test-mode"
      :stacked="compact"
      data-testid="test-mode-row"
    >
      <Segmented
        :model-value="currentTestMode"
        :options="TEST_MODES"
        size="sm"
        :disabled="busy"
        :label="tr('延迟测速模式')"
        data-testid="test-mode-select"
        @update:model-value="(mode) => save({ test_mode: mode }, { quiet: false })"
      />
    </SettingsRow>
    <SettingsRow :title="tr('测速地址')" setting="test-url" :stacked="compact">
      <template #below>
        <span v-if="testUrlError" id="test-url-error" class="field-error small" role="alert" data-testid="test-url-error"><Icon name="alert" :size="13" />{{ testUrlError }}</span>
      </template>
      <div class="inline-field" :class="{ 'full-width': compact }">
        <input
          v-model="testUrl"
          class="input sm mono srow-input"
          :class="compact ? 'full' : 'wide'"
          type="url"
          inputmode="url"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          placeholder="http://www.gstatic.com/generate_204"
          :aria-label="tr('测速地址')"
          :aria-invalid="testUrlError ? 'true' : undefined"
          :aria-describedby="testUrlError ? 'test-url-error' : undefined"
          data-testid="test-url"
          @focus="probeFocused = 'url'"
          @input="testUrlError = null"
          @blur="commitTestUrl()"
          @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
        />
        <button
          v-if="testUrlDirty || testUrlError"
          type="button"
          class="btn sm"
          :disabled="busy"
          data-testid="save-test-url"
          @mousedown.prevent
          @click="commitTestUrl()"
        >{{ tr('保存') }}</button>
      </div>
    </SettingsRow>
    <SettingsRow
      :title="tr('订阅 User-Agent')"
      setting="subscription-ua"
      :stacked="compact"
      data-testid="subscription-settings"
    >
      <template #below>
        <span v-if="uaError" id="subscription-ua-error" class="field-error small" role="alert" data-testid="subscription-ua-error"><Icon name="alert" :size="13" />{{ uaError }}</span>
      </template>
      <div class="inline-field" :class="{ 'full-width': compact }">
        <input
          v-model="subscriptionUa"
          class="input sm mono srow-input"
          :class="compact ? 'full' : 'wide'"
          type="text"
          maxlength="256"
          :placeholder="defaultUa"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          enterkeyhint="done"
          :aria-label="tr('默认 User-Agent')"
          :aria-invalid="uaError ? 'true' : undefined"
          :aria-describedby="uaError ? 'subscription-ua-error' : undefined"
          data-testid="global-subscription-user-agent"
          @focus="uaFocused = true"
          @input="uaError = null"
          @blur="commitUa()"
          @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
        />
        <button
          v-if="uaDirty || uaError"
          type="button"
          class="btn sm"
          :disabled="busy"
          data-testid="save-subscription-ua"
          @mousedown.prevent
          @click="commitUa()"
        >{{ tr('保存') }}</button>
      </div>
    </SettingsRow>
  </SettingsSection>
  <SettingsSection
    collapsible
    :custom-count="nodesAdvancedCount"
    :summary="nodesAdvancedSummary"
    data-testid="behavior-advanced"
  >
    <SettingsRow
      :title="tr('统一延迟')"
      :description="tr('测速不计握手耗时')"
      :badge="settings.unified_delay != null ? tr('已覆盖') : undefined"
      setting="unified-delay"
    >
      <Toggle :model-value="effective('unified_delay')" :busy="busy" :label="tr('统一延迟')" @update:model-value="(on) => save({ unified_delay: on })" />
    </SettingsRow>
    <SettingsRow :title="tr('测速超时（毫秒）')" setting="test-timeout">
      <template #below>
        <span v-if="timeoutError" id="test-timeout-error" class="field-error small" role="alert" data-testid="test-timeout-error"><Icon name="alert" :size="13" />{{ timeoutError }}</span>
      </template>
      <div class="inline-field">
        <input
          v-model="timeout"
          class="input sm mono srow-input short"
          inputmode="numeric"
          placeholder="5000"
          :aria-label="tr('测速超时（毫秒）')"
          :aria-invalid="timeoutError ? 'true' : undefined"
          :aria-describedby="timeoutError ? 'test-timeout-error' : undefined"
          data-testid="test-timeout"
          @focus="probeFocused = 'timeout'"
          @input="timeoutError = null"
          @blur="commitTimeout()"
          @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
        />
        <button
          v-if="timeoutDirty || timeoutError"
          type="button"
          class="btn sm"
          :disabled="busy"
          data-testid="save-test-timeout"
          @mousedown.prevent
          @click="commitTimeout()"
        >{{ tr('保存') }}</button>
      </div>
    </SettingsRow>
    <SettingsRow
      :title="tr('测速并发数')"
      :description="tr('1–32，留空为 16')"
      setting="test-concurrency"
    >
      <template #below>
        <span v-if="concurrencyError" id="test-concurrency-error" class="field-error small" role="alert" data-testid="test-concurrency-error">
          <Icon name="alert" :size="13" />{{ concurrencyError }}
        </span>
      </template>
      <div class="inline-field">
        <input
          v-model="concurrency"
          class="input sm mono srow-input short"
          inputmode="numeric"
          placeholder="16"
          :aria-label="tr('测速并发数')"
          :aria-invalid="concurrencyError ? 'true' : undefined"
          :aria-describedby="concurrencyError ? 'test-concurrency-error' : undefined"
          data-testid="test-concurrency-input"
          @focus="probeFocused = 'concurrency'"
          @input="concurrencyError = null"
          @blur="commitConcurrency()"
          @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
        />
        <button
          v-if="concurrencyDirty || concurrencyError"
          type="button"
          class="btn sm"
          :disabled="busy"
          data-testid="save-test-concurrency"
          @mousedown.prevent
          @click="commitConcurrency()"
        >{{ tr('保存') }}</button>
      </div>
    </SettingsRow>
    <SettingsRow
      nav
      :title="tr('单代理组测速地址')"
      :value="groupUrlCount ? tr('{0} 组', { 0: groupUrlCount }) : tr('跟随全局')"
      setting="group-test-urls"
      data-testid="open-group-test-urls"
      @open="openGroupUrls"
    />
    <!-- Default-off checks (R1, R4). -->
    <SettingsRow
      v-if="store.app.value"
      :title="tr('标记不安全节点')"
      :description="tr('跳过证书验证、明文传输或弱加密')"
      setting="insecure-node-marks"
      data-testid="insecure-node-marks-setting"
    >
      <Toggle
        :model-value="Boolean(store.app.value.insecure_node_marks)"
        :busy="Boolean(store.busy['pref:insecureMarks'])"
        :label="tr('标记不安全节点')"
        data-testid="insecure-node-marks-toggle"
        @update:model-value="store.setInsecureNodeMarks"
      />
    </SettingsRow>
    <SettingsRow
      :title="tr('允许按节点检测')"
      :description="tr('重连后生效，会在本机开启隐藏探测端口')"
      setting="node-probe"
      data-testid="node-probe-setting"
    >
      <Toggle
        :model-value="Boolean(current.node_probe)"
        :busy="busy"
        :label="tr('允许按节点检测')"
        data-testid="node-probe-toggle"
        @update:model-value="(on) => save({ node_probe: on })"
      />
    </SettingsRow>
  </SettingsSection>

  <SettingsSection v-if="showExitGuard" data-testid="nodes-exit-guard-section">
    <SettingsRow
      nav
      :title="tr('AI 与出口风控守护')"
      :description="tr('在「诊断」页管理风控守护规则')"
      :badge="exitGuardBadge"
      :value="exitGuardValue"
      setting="exit-guard"
      data-testid="nodes-exit-guard-entry"
      @open="openExitGuardDiagnostics"
    />
  </SettingsSection>

  <EditorDialog
    :open="groupUrlsOpen"
    :title="tr('单代理组测速地址')"
    :subtitle="tr('覆盖指定代理组的 HTTP 测速地址，留空或移除则恢复全局测速地址')"
    wide
    :dirty="groupUrlsDirty"
    :saving="busy"
    save-testid="save-group-test-urls"
    @save="saveGroupUrls"
    @close="groupUrlsOpen = false"
  >
    <div class="kv-editor" data-testid="group-test-urls-editor">
      <div class="kv-add-row">
        <input
          v-model="newGroupName"
          class="input sm kv-key"
          list="billow-group-test-url-names"
          spellcheck="false"
          :placeholder="tr('代理组名称')"
          :aria-label="tr('代理组名称')"
          data-testid="group-url-name-input"
        />
        <datalist id="billow-group-test-url-names">
          <option v-for="g in availableGroupNames" :key="g" :value="g" />
        </datalist>
        <input
          v-model="newGroupUrl"
          class="input sm mono grow"
          type="url"
          spellcheck="false"
          placeholder="https://www.gstatic.com/generate_204"
          :aria-label="tr('测速地址')"
          data-testid="group-url-value-input"
          @keydown.enter.prevent="addGroupUrlRow"
        />
        <button
          type="button"
          class="btn sm"
          :disabled="!newGroupName.trim() || !newGroupUrl.trim()"
          data-testid="add-group-url-btn"
          @click="addGroupUrlRow"
        >
          <Icon name="plus" :size="14" />{{ tr('添加') }}
        </button>
      </div>
      <p v-if="groupUrlError" class="field-error small" role="alert" data-testid="group-url-error">
        <Icon name="alert" :size="13" /><span>{{ groupUrlError }}</span>
      </p>
      <div v-if="groupUrlRows.length" class="kv-list" data-testid="group-url-list">
        <div v-for="(row, index) in groupUrlRows" :key="index" class="kv-row">
          <input v-model="row.group" class="input sm kv-key" :aria-label="tr('代理组名称')" />
          <input v-model="row.url" class="input sm mono grow" type="url" spellcheck="false" :aria-label="tr('测速地址')" />
          <button
            type="button"
            class="icon-btn sm"
            :title="tr('删除')"
            :aria-label="tr('删除')"
            :data-testid="`remove-group-url-${index}`"
            @click="groupUrlRows.splice(index, 1)"
          >
            <Icon name="x" :size="14" />
          </button>
        </div>
      </div>
      <p v-else class="muted small">{{ tr('尚未配置单代理组测速地址，所有代理组均使用全局测速地址') }}</p>
    </div>
  </EditorDialog>
</template>

<style scoped>
.inline-field.full-width {
  width: 100%;
}
.inline-field.full-width > .srow-input {
  flex: 1;
  min-width: 0;
}
</style>
