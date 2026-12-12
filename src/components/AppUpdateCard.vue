<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed } from 'vue'
import { formatBytes } from '../lib/format'
import BrandMark from './BrandMark.vue'
import Icon from './Icon.vue'
import Toggle from './Toggle.vue'
import { useStore } from '../lib/store'

/** `card` is the desktop settings card; `row` sits inside the grouped list. `hideBrand` avoids repeating the About hero. */
withDefaults(defineProps<{ variant?: 'card' | 'row'; hideBrand?: boolean }>(), { variant: 'card', hideBrand: false })

const store = useStore()
const update = store.appUpdate
const status = update.status
const offer = update.offer
const product = computed(() => store.app.value?.edition === 'rust' ? 'Billow Rust' : 'Billow')
const percent = computed(() => update.total.value
  ? Math.min(100, Math.round(update.downloaded.value / update.total.value * 100)) : null)
const showProgress = computed(() => status.value === 'downloading' || status.value === 'installing')
const progressLabel = computed(() => {
  if (status.value === 'installing') return tr('正在安装…')
  if (update.total.value && percent.value !== null) {
    return `${formatBytes(update.downloaded.value)} / ${formatBytes(update.total.value)} (${percent.value}%)`
  }
  if (update.downloaded.value > 0) return formatBytes(update.downloaded.value)
  return tr('正在连接下载…')
})
const rowTitle = computed(() => {
  if (status.value === 'ready') return tr('更新已就绪')
  if (status.value === 'downloading') return tr('正在下载更新')
  if (status.value === 'installing') return tr('正在安装更新')
  if (offer.value) return tr('发现新版本 v{0}', { 0: offer.value.version })
  if (status.value === 'current') return tr('已是最新版本')
  return tr('检查更新')
})
const idleDescription = computed(() => `${tr('当前')} ${product.value} v${store.app.value?.version ?? '—'}`)
const autoUpdateDescription = computed(() =>
  update.automatic.value
    ? tr('启动时自动检查 Billow 新版本').replace('Billow', product.value)
    : tr('自动检查更新已关闭'),
)
const description = computed(() => {
  if (!store.backend.live) return tr('应用更新在安装版中可用')
  if (status.value === 'checking') return tr('正在检查新版本…')
  if (status.value === 'current') return tr('当前已是最新版本')
  if (status.value === 'downloading') return percent.value === null ? tr('正在下载更新…') : tr('正在下载更新 {0}%', { 0: percent.value })
  if (status.value === 'installing') return tr('正在安装更新…')
  if (status.value === 'ready') return tr('更新已安装，重启后生效')
  if (offer.value) return tr('发现新版本 v{0}', { 0: offer.value.version })
  return idleDescription.value
})
</script>

<template>
  <div v-if="variant === 'row'" class="update-row" :class="{ 'no-brand': hideBrand }" data-testid="app-update">
    <div class="nav-row static" data-testid="app-update-check-row">
      <BrandMark v-if="!hideBrand" class="nav-row-brand" />
      <div class="grow min0" aria-live="polite">
        <span v-if="!hideBrand" class="nav-row-title">{{ product }} <span class="muted mono update-version">v{{ store.app.value?.version ?? '—' }}</span></span>
        <span v-else class="nav-row-title" :class="{ 'update-fresh': Boolean(offer) || status === 'ready' }">{{ rowTitle }}</span>
        <p class="small" :class="offer || status === 'ready' ? 'update-fresh' : 'muted'">{{ description }}</p>
        <div
          v-if="showProgress"
          class="update-progress"
          data-testid="app-update-progress"
        >
          <div
            class="update-progress-track"
            role="progressbar"
            :aria-label="tr('更新下载进度')"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="status === 'downloading' && percent !== null ? percent : undefined"
          >
            <div
              class="update-progress-fill"
              :class="{ indeterminate: status === 'installing' || percent === null }"
              :style="status === 'downloading' && percent !== null ? { width: `${percent}%` } : undefined"
            />
          </div>
          <span class="update-progress-text mono muted">{{ progressLabel }}</span>
        </div>
      </div>
      <button v-if="status === 'ready'" type="button" class="btn primary sm" @click="update.restart()">{{ tr('重启') }}</button>
      <button v-else-if="offer" type="button" class="btn primary sm" :disabled="update.busy.value" @click="update.install()">
        {{ offer.kind === 'desktop' ? tr('安装') : tr('下载') }}
      </button>
      <button
        v-else-if="store.backend.live"
        type="button"
        class="btn ghost sm"
        :disabled="update.busy.value"
        @click="update.check()"
      >
        <Icon name="refresh" :size="15" :class="{ spin: status === 'checking' }" />{{ tr('检查') }} </button>
    </div>
    <div v-if="store.backend.live" class="nav-row static auto-update-row" data-testid="app-update-auto-row">
      <div class="grow min0">
        <span class="nav-row-title">{{ tr('启动时检查更新') }}</span>
        <p class="small muted">{{ autoUpdateDescription }}</p>
      </div>
      <Toggle :model-value="update.automatic.value" :label="tr('启动时检查更新')" data-testid="automatic-app-updates" @update:model-value="update.setAutomatic" />
    </div>
    <div v-if="offer || update.error.value" class="update-row-notes small">
      <p v-if="offer?.kind === 'android'" class="muted">{{ tr('下载新版 APK 后由 Android 确认安装，已有配置会保留。') }}</p>
      <p v-else-if="offer?.kind === 'ios'" class="muted">{{ tr('下载新版 IPA 后自行签名安装。') }}</p>
      <p v-else-if="offer" class="muted">{{ tr('下载完成后会断开代理连接并安装。') }}</p>
      <p v-if="update.error.value" class="field-error" role="alert">{{ tr('更新失败：') }}{{ update.error.value }}</p>
      <details v-if="offer?.body"><summary>{{ tr('版本说明') }}</summary><p>{{ offer.body }}</p></details>
    </div>
  </div>
  <section v-else class="card" data-testid="app-update">
    <header class="card-head"><h2>{{ tr('应用更新') }}</h2><span class="muted small">v{{ store.app.value?.version ?? '—' }}</span></header>
    <div class="setting-row">
      <div class="grow min0" aria-live="polite">
        <strong>{{ description }}</strong>
        <div
          v-if="showProgress"
          class="update-progress"
          data-testid="app-update-progress"
        >
          <div
            class="update-progress-track"
            role="progressbar"
            :aria-label="tr('更新下载进度')"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="status === 'downloading' && percent !== null ? percent : undefined"
          >
            <div
              class="update-progress-fill"
              :class="{ indeterminate: status === 'installing' || percent === null }"
              :style="status === 'downloading' && percent !== null ? { width: `${percent}%` } : undefined"
            />
          </div>
          <span class="update-progress-text mono muted">{{ progressLabel }}</span>
        </div>
        <p v-if="offer?.kind === 'android'" class="muted small">{{ tr('下载新版 APK 后，由 Android 确认安装，已有配置会保留。') }}</p>
        <p v-else-if="offer?.kind === 'ios'" class="muted small">{{ tr('下载新版 IPA 后自行签名安装。') }}</p>
        <p v-else-if="offer" class="muted small">{{ tr('更新下载完成后会断开代理连接并安装，请先保存正在进行的工作。') }}</p>
        <p v-if="update.error.value" class="small" role="alert">{{ tr('更新失败：') }}{{ update.error.value }}</p>
      </div>
      <button v-if="status === 'ready'" type="button" class="btn primary sm" @click="update.restart()">{{ tr('重启应用') }}</button>
      <button v-else-if="offer" type="button" class="btn primary sm" :disabled="update.busy.value" @click="update.install()">
        {{ offer.kind === 'android' ? tr('下载新版 APK') : offer.kind === 'ios' ? tr('下载新版 IPA') : tr('下载并安装') }}
      </button>
      <button v-else type="button" class="btn ghost sm" :disabled="!store.backend.live || update.busy.value" @click="update.check()">
        <Icon name="refresh" :size="15" :class="{ spin: status === 'checking' }" />{{ tr('检查更新') }} </button>
    </div>
    <div v-if="store.backend.live" class="setting-row" data-testid="app-update-auto-row">
      <div class="grow min0">
        <span class="nav-row-title">{{ tr('启动时检查更新') }}</span>
        <p class="small muted">{{ autoUpdateDescription }}</p>
      </div>
      <Toggle :model-value="update.automatic.value" :label="tr('启动时检查更新')" data-testid="automatic-app-updates" @update:model-value="update.setAutomatic" />
    </div>
    <div v-if="offer?.body" class="update-notes small"><details><summary>{{ tr('版本说明') }}</summary><p>{{ offer.body }}</p></details></div>
  </section>
</template>

<style scoped>
.update-notes { padding: 0 20px 16px; }
.update-notes p,
.update-row-notes details p { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 240px; overflow: auto; }
.update-version { font-size: var(--text-sm); font-weight: 500; margin-left: 4px; }
.auto-update-row { padding-inline-start: 60px; }
.update-row.no-brand .auto-update-row { padding-inline-start: 16px; }
.update-fresh { color: var(--accent-ink); font-weight: 560; }
.update-row-notes {
  display: grid;
  gap: 6px;
  padding: 0 var(--space-4) var(--space-3) 60px;
}
.update-row.no-brand .update-row-notes {
  padding-inline-start: 16px;
}
.update-row-notes summary { cursor: pointer; color: var(--text-2); font-weight: 600; }
.update-progress {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin-top: 6px;
}
.update-progress-track {
  position: relative;
  height: 6px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  overflow: hidden;
}
.update-progress-fill {
  height: 100%;
  border-radius: var(--radius-pill);
  background: var(--accent);
  transition: width 160ms var(--ease);
}
.update-progress-fill.indeterminate {
  width: 38%;
  animation: update-progress-slide 1.2s ease-in-out infinite;
}
.update-progress-text {
  font-size: var(--text-xs);
  font-variant-numeric: tabular-nums;
}
@keyframes update-progress-slide {
  0% { transform: translateX(-100%); }
  100% { transform: translateX(300%); }
}
@media (prefers-reduced-motion: reduce) {
  .update-progress-fill { transition: none; }
  .update-progress-fill.indeterminate {
    width: 100%;
    opacity: 0.65;
    animation: none;
  }
}
</style>
