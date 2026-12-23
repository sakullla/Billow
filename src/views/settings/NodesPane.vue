<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import Toggle from '../../components/Toggle.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import { subscriptionUserAgent } from '../../lib/subscription'

defineProps<{ compact?: boolean }>()
const store = useStore()
const { current, save } = useSettingsSave()
const snap = computed(() => store.snapshot.value)
const settings = computed(() => snap.value.settings)
const config = computed(() => snap.value.config_values)
const busy = computed(() => Boolean(store.busy.settings))
const overridden = tr('已覆盖')

function effective(key: 'unified_delay'): boolean {
  return current.value[key] ?? config.value[key] ?? false
}

// ── Delay test: URL and timeout save on blur / Enter / unmount with validation.
const testUrl = ref(settings.value.test_url)
const timeout = ref(settings.value.test_timeout_ms ? String(settings.value.test_timeout_ms) : '')
const probeFocused = ref<'url' | 'timeout' | null>(null)
const testUrlError = ref<string | null>(null)
const timeoutError = ref<string | null>(null)
watch(() => settings.value.test_url, (value) => {
  if (probeFocused.value !== 'url' && !testUrlError.value) testUrl.value = value
})
watch(() => settings.value.test_timeout_ms, (value) => {
  if (probeFocused.value !== 'timeout' && !timeoutError.value) timeout.value = value ? String(value) : ''
})
const testUrlDirty = computed(() => testUrl.value.trim() !== current.value.test_url)
const timeoutDirty = computed(() => timeout.value.trim() !== (current.value.test_timeout_ms ? String(current.value.test_timeout_ms) : ''))

function isValidProbeUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw)
    return parsed.protocol === 'http:' || parsed.protocol === 'https:'
  } catch {
    return false
  }
}

function commitTestUrl(unmounting = false) {
  probeFocused.value = null
  const url = testUrl.value.trim()
  if (url && !isValidProbeUrl(url)) {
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
  if (uaDirty.value) commitUa(true)
})

const nodesAdvancedCount = computed(() => {
  let count = 0
  if (settings.value.unified_delay != null) count += 1
  if (store.app.value?.insecure_node_marks) count += 1
  if (current.value.node_probe) count += 1
  return count
})
const nodesAdvancedTitle = computed(() =>
  nodesAdvancedCount.value
    ? `${tr('测速与节点高级设置')} · ${tr('已自定义 {0} 项', { 0: nodesAdvancedCount.value })}`
    : tr('测速与节点高级设置'),
)
const nodesAdvancedSummary = computed(() => tr('统一延迟、不安全节点标记与按节点检测'))
</script>

<template>
  <div class="settings-cols">
    <div class="settings-col">
      <SettingsSection>
        <SettingsRow
          :title="tr('切换节点后重连')"
          :description="tr('让旧连接立即改走新节点，下载或通话可能中断')"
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
        <SettingsRow :title="tr('测速地址')" :description="tr('测试节点延迟时请求的网址')" setting="test-url" stacked>
          <template #below>
            <span v-if="testUrlError" id="test-url-error" class="field-error small" role="alert" data-testid="test-url-error"><Icon name="alert" :size="13" />{{ testUrlError }}</span>
          </template>
          <div class="inline-field full-width">
            <input
              v-model="testUrl"
              class="input sm mono srow-input full"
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
              class="btn primary sm"
              :disabled="busy"
              data-testid="save-test-url"
              @mousedown.prevent
              @click="commitTestUrl()"
            >{{ tr('保存') }}</button>
          </div>
        </SettingsRow>
        <SettingsRow :title="tr('测速超时')" :description="tr('超过这个时间（毫秒）算作超时')" setting="test-timeout">
          <template #below>
            <span v-if="timeoutError" id="test-timeout-error" class="field-error small" role="alert" data-testid="test-timeout-error"><Icon name="alert" :size="13" />{{ timeoutError }}</span>
          </template>
          <div class="inline-field">
            <input
              v-model="timeout"
              class="input sm mono srow-input short"
              inputmode="numeric"
              placeholder="5000"
              :aria-label="tr('测速超时')"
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
              class="btn primary sm"
              :disabled="busy"
              data-testid="save-test-timeout"
              @mousedown.prevent
              @click="commitTimeout()"
            >{{ tr('保存') }}</button>
          </div>
        </SettingsRow>
        <SettingsRow
          :title="tr('订阅 User-Agent')"
          :description="tr('更新订阅时使用；留空用默认值，单个订阅可在「编辑信息」中覆盖')"
          :badge="settings.subscription_user_agent ? tr('已自定义') : undefined"
          setting="subscription-ua"
          stacked
          data-testid="subscription-settings"
        >
          <template #below>
            <span v-if="uaError" id="subscription-ua-error" class="field-error small" role="alert" data-testid="subscription-ua-error"><Icon name="alert" :size="13" />{{ uaError }}</span>
          </template>
          <div class="inline-field full-width">
            <input
              v-model="subscriptionUa"
              class="input sm mono srow-input full"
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
              class="btn primary sm"
              :disabled="busy"
              data-testid="save-subscription-ua"
              @mousedown.prevent
              @click="commitUa()"
            >{{ tr('保存') }}</button>
          </div>
        </SettingsRow>
      </SettingsSection>
    </div>
    <div class="settings-col">
      <SettingsSection
        collapsible
        :customized="nodesAdvancedCount > 0"
        :title="nodesAdvancedTitle"
        :summary="nodesAdvancedSummary"
        data-testid="behavior-advanced"
      >
        <SettingsRow
          :title="tr('统一延迟')"
          :description="tr('测速时去除握手耗时，结果更接近真实体验')"
          :badge="settings.unified_delay != null ? overridden : undefined"
          setting="unified-delay"
        >
          <Toggle :model-value="effective('unified_delay')" :busy="busy" :label="tr('统一延迟')" @update:model-value="(on) => save({ unified_delay: on })" />
        </SettingsRow>
        <!-- Default-off checks (R1, R4). -->
        <SettingsRow
          v-if="store.app.value"
          :title="tr('标记不安全节点')"
          :description="tr('在代理页标出跳过证书验证、明文传输或弱加密的节点')"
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
          :description="tr('在节点和分组菜单中检测服务可用性，不改变当前选择；会在本机增加一个隐藏探测端口，重新连接后生效')"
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
    </div>
  </div>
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
