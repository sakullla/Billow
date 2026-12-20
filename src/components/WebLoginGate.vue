<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import BrandMark from './BrandMark.vue'
import Icon from './Icon.vue'
import { loginWebServer, WebAuthError } from '../lib/backend'
import { applyLocale, locale, tr } from '../lib/i18n'
import type { WebServerStatus } from '../lib/types'

const props = defineProps<{
  serverStatus?: WebServerStatus | null
  reason?: string | null
  submit?: (secret: string) => Promise<void>
}>()

const emit = defineEmits<{
  authenticated: []
}>()

const secret = ref('')
const showSecret = ref(false)
const busy = ref(false)
const errorText = ref<string | null>(null)
const inputEl = ref<HTMLInputElement | null>(null)

const editionLabel = computed(() => {
  const raw = props.serverStatus?.edition?.trim()
  if (!raw) return ''
  if (raw.toLowerCase() === 'rust') return 'Rust'
  if (raw.toLowerCase() === 'mihomo') return 'Mihomo'
  return raw
})

const versionBadge = computed(() => {
  const version = props.serverStatus?.version?.trim()
  const edition = editionLabel.value
  if (!version && !edition) return ''
  const v = version ? (version.startsWith('v') ? version : `v${version}`) : ''
  return [v, edition].filter(Boolean).join(' · ')
})

const hostBadge = computed(() => {
  const os = props.serverStatus?.host_os?.trim()
  const arch = props.serverStatus?.host_arch?.trim()
  return [os, arch].filter(Boolean).join(' / ')
})

const visibleError = computed(() => errorText.value ?? props.reason ?? null)

function toggleLocale() {
  applyLocale(locale.value === 'en' ? 'zh-CN' : 'en')
}

function formatLoginError(error: unknown): string {
  if (error instanceof WebAuthError) {
    if (error.status === 401) return tr('密码错误，请重试')
    if (error.status === 429) return tr('尝试次数过多，请稍后再试')
    return error.message ? tr(error.message) : tr('登录失败，请稍后重试')
  }
  if (error && typeof error === 'object' && 'status' in error) {
    const status = Number((error as { status?: unknown }).status)
    if (status === 401) return tr('密码错误，请重试')
    if (status === 429) return tr('尝试次数过多，请稍后再试')
  }
  if (error instanceof TypeError) {
    return tr('无法连接到服务器，请检查网络或服务状态')
  }
  if (error instanceof Error && error.message.trim()) {
    if (/failed to fetch|networkerror|load failed/i.test(error.message)) {
      return tr('无法连接到服务器，请检查网络或服务状态')
    }
    return tr(error.message)
  }
  return tr('登录失败，请稍后重试')
}

async function onSubmit() {
  if (busy.value) return
  const value = secret.value.trim()
  if (!value) {
    errorText.value = tr('请输入访问密码')
    inputEl.value?.focus()
    return
  }
  busy.value = true
  errorText.value = null
  try {
    const runner = props.submit ?? loginWebServer
    await runner(value)
    secret.value = ''
    emit('authenticated')
  } catch (error) {
    errorText.value = formatLoginError(error)
    inputEl.value?.focus()
    inputEl.value?.select?.()
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  inputEl.value?.focus()
})
</script>

<template>
  <div class="web-login-shell" data-testid="web-login-gate">
    <div class="web-login-top">
      <button
        type="button"
        class="web-login-lang"
        :aria-label="tr('切换语言')"
        data-testid="web-login-lang"
        @click="toggleLocale"
      >
        <Icon name="globe" :size="14" />
        <span>{{ locale === 'en' ? '中文' : 'EN' }}</span>
      </button>
    </div>

    <section class="web-login-card" aria-labelledby="web-login-title">
      <header class="web-login-head">
        <BrandMark size="xl" />
        <div class="web-login-titles">
          <h1 id="web-login-title">Billow</h1>
          <p class="web-login-subtitle">{{ tr('远程管理面板') }}</p>
        </div>
        <div v-if="versionBadge || hostBadge" class="web-login-badges" data-testid="web-login-badges">
          <span v-if="versionBadge" class="web-login-badge accent" data-testid="web-login-version">{{ versionBadge }}</span>
          <span v-if="hostBadge" class="web-login-badge" data-testid="web-login-host">{{ hostBadge }}</span>
        </div>
      </header>

      <form class="web-login-form" novalidate @submit.prevent="onSubmit">
        <label class="web-login-field" for="web-login-secret-input">
          <span class="web-login-label">{{ tr('访问密码') }}</span>
          <div class="web-login-input-wrap" :class="{ invalid: Boolean(errorText) }">
            <Icon name="lock" :size="16" class="web-login-lead-icon" />
            <input
              id="web-login-secret-input"
              ref="inputEl"
              v-model="secret"
              :type="showSecret ? 'text' : 'password'"
              autocomplete="current-password"
              :disabled="busy"
              :placeholder="tr('输入管理面板访问密码')"
              :aria-invalid="Boolean(errorText) || undefined"
              data-testid="web-login-secret"
              @input="errorText = null"
            />
            <button
              type="button"
              class="web-login-eye"
              :aria-label="showSecret ? tr('隐藏密码') : tr('显示密码')"
              :aria-pressed="showSecret"
              :disabled="busy"
              data-testid="web-login-toggle-secret"
              @click="showSecret = !showSecret"
            >
              <Icon :name="showSecret ? 'eye-off' : 'eye'" :size="16" />
            </button>
          </div>
        </label>

        <div
          v-if="visibleError"
          class="web-login-error"
          role="alert"
          data-testid="web-login-error"
        >
          <Icon name="alert" :size="15" />
          <span>{{ visibleError }}</span>
        </div>

        <button
          type="submit"
          class="btn primary web-login-submit"
          :disabled="busy"
          :aria-busy="busy || undefined"
          data-testid="web-login-submit"
        >
          <span v-if="busy" class="spinner sm" aria-hidden="true" />
          <span>{{ busy ? tr('登录中…') : tr('登录') }}</span>
        </button>
      </form>
    </section>
  </div>
</template>

<style scoped>
.web-login-shell {
  position: relative;
  display: grid;
  place-items: center;
  min-height: 100vh;
  min-height: 100dvh;
  padding: var(--space-6) var(--space-4);
  background: var(--ambient-canvas), var(--bg);
  color: var(--text);
}

.web-login-top {
  position: fixed;
  top: max(var(--space-4), var(--safe-top));
  right: max(var(--space-4), var(--safe-right));
  z-index: var(--z-bar);
}

.web-login-lang {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 11px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--card-border);
  background: var(--card-bg);
  backdrop-filter: var(--glass-blur);
  -webkit-backdrop-filter: var(--glass-blur);
  color: var(--text-2);
  font-size: var(--text-sm);
  font-weight: 560;
  cursor: pointer;
  box-shadow: var(--shadow-sm);
  transition: background var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease);
}

.web-login-lang:hover {
  background: var(--surface);
  color: var(--text);
  border-color: var(--border-input);
}

.web-login-card {
  width: 100%;
  max-width: 392px;
  display: flex;
  flex-direction: column;
  gap: var(--space-5);
  padding: 30px 26px 26px;
  border-radius: var(--radius-panel);
  background: var(--card-bg);
  backdrop-filter: var(--glass-blur);
  -webkit-backdrop-filter: var(--glass-blur);
  border: 1px solid var(--card-border);
  box-shadow: var(--shadow-lg), var(--card-highlight);
}

.web-login-head {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: var(--space-3);
}

.web-login-titles {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.web-login-titles h1 {
  margin: 0;
  font-size: var(--text-2xl);
  font-weight: 700;
  letter-spacing: -0.025em;
  line-height: var(--leading-tight);
  color: var(--text);
}

.web-login-subtitle {
  margin: 0;
  font-size: var(--text-md);
  color: var(--text-3);
}

.web-login-badges {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 6px;
}

.web-login-badge {
  display: inline-flex;
  align-items: center;
  height: 22px;
  padding: 0 9px;
  border-radius: var(--radius-pill);
  font-size: var(--text-xs);
  font-weight: 580;
  font-family: var(--mono);
  background: var(--control-track);
  color: var(--text-2);
  border: 1px solid var(--card-border-subtle);
}

.web-login-badge.accent {
  background: var(--accent-soft);
  color: var(--accent-ink);
  border-color: var(--accent-border);
}

.web-login-form {
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

.web-login-field {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.web-login-label {
  font-size: var(--text-sm);
  font-weight: 560;
  color: var(--text-2);
}

.web-login-input-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 44px;
  padding: 0 6px 0 12px;
  border-radius: var(--radius-control);
  background: var(--surface);
  border: 1px solid var(--border-input);
  transition: border-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.web-login-input-wrap:focus-within {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-ring);
}

.web-login-input-wrap.invalid {
  border-color: var(--poor);
}

.web-login-lead-icon {
  color: var(--text-3);
}

.web-login-input-wrap input {
  flex: 1 1 auto;
  min-width: 0;
  height: 100%;
  border: 0;
  background: transparent;
  color: var(--text);
  font-size: var(--text-base);
  outline: none;
}

.web-login-input-wrap input::placeholder {
  color: var(--text-4);
}

.web-login-eye {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text-3);
  cursor: pointer;
  transition: background var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.web-login-eye:hover:not(:disabled) {
  background: var(--hover);
  color: var(--text);
}

.web-login-error {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  background: var(--poor-soft);
  color: var(--poor-ink);
  font-size: var(--text-sm);
  line-height: var(--leading-normal);
}

.web-login-error :deep(.icon) {
  margin-top: 1px;
}

.web-login-submit {
  width: 100%;
  height: 44px;
  justify-content: center;
  font-size: var(--text-base);
  font-weight: 600;
  border-radius: var(--radius-control);
}
</style>
