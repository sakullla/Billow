<script setup lang="ts">
import { computed, ref } from 'vue'
import AppUpdateCard from '../../components/AppUpdateCard.vue'
import BrandMark from '../../components/BrandMark.vue'
import Icon from '../../components/Icon.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { REPO_LABEL, REPO_URL, openExternal } from '../../lib/links'
import { useStore } from '../../lib/store'

defineProps<{ compact?: boolean }>()
const store = useStore()
const app = computed(() => store.app.value)
const product = computed(() => app.value?.edition === 'rust' ? 'Billow Rust' : 'Billow')
const isMobile = computed(() => store.isAndroid.value || store.isIos.value)
const resolvedDataDir = ref<string | null>(null)
const openingDataDir = ref(false)
const dataDir = computed(() => app.value?.data_dir?.trim() || resolvedDataDir.value || null)
const kernel = store.displayedKernel
const distinctKernelVersion = computed(() => {
  const kVer = kernel.value.version?.trim()
  if (!kVer) return null
  const appVer = app.value?.version?.trim()
  if (appVer && kVer.replace(/^v/i, '') === appVer.replace(/^v/i, '')) return null
  return kVer
})

function openRepo() {
  openExternal(REPO_URL).catch(() => store.toast(tr('无法打开浏览器，请访问 ') + REPO_URL, 'error'))
}

async function openDataDir() {
  if (openingDataDir.value) return
  openingDataDir.value = true
  try {
    const path = await store.openDataDir()
    if (path) resolvedDataDir.value = path
  } finally {
    openingDataDir.value = false
  }
}

async function copyDataDir() {
  if (!dataDir.value) return
  await store.copyText(dataDir.value, tr('已复制数据目录路径'))
}
</script>

<template>
  <section class="about-hero" data-setting="about" data-testid="settings-about">
    <BrandMark size="xl" />
    <div class="about-hero-text">
      <h3>{{ product }}</h3>
      <p class="muted">{{ tr('跨平台代理客户端 · GPL-3.0') }}</p>
      <p class="about-hero-versions mono">
        <span>v{{ app?.version ?? '—' }}</span>
        <span v-if="distinctKernelVersion">{{ distinctKernelVersion }}</span>
      </p>
    </div>
    <button type="button" class="btn ghost sm" :title="REPO_URL" data-testid="open-repo" @click="openRepo">
      <Icon name="github" :size="15" />{{ REPO_LABEL }}<Icon name="external" :size="12" />
    </button>
  </section>

  <SettingsSection :title="tr('应用更新')">
    <div data-setting="app-update" class="about-update">
      <AppUpdateCard variant="row" hide-brand />
    </div>
  </SettingsSection>

  <SettingsSection :title="tr('本地数据')">
    <SettingsRow
      :title="tr('数据目录')"
      setting="data-dir"
      :stacked="compact"
      data-testid="data-dir-row"
    >
      <template #description>
        <span v-if="dataDir" class="mono about-data-path" data-testid="data-dir-path">{{ dataDir }}</span>
        <span v-else>{{ tr('存放订阅配置、覆写库、规则与本地快照') }}</span>
      </template>
      <div class="about-data-actions">
        <button
          v-if="!isMobile"
          type="button"
          class="btn sm"
          :disabled="openingDataDir"
          data-testid="open-data-dir"
          @click="openDataDir"
        >
          <span v-if="openingDataDir" class="spinner xs" aria-hidden="true" />
          <Icon v-else name="external" :size="14" />{{ tr('打开目录') }}
        </button>
        <button
          v-if="dataDir"
          type="button"
          class="btn ghost sm"
          data-testid="copy-data-dir"
          @click="copyDataDir"
        >
          <Icon name="copy" :size="14" />{{ tr('复制路径') }}
        </button>
      </div>
    </SettingsRow>
  </SettingsSection>
</template>

<style scoped>
.about-data-path {
  overflow-wrap: anywhere;
  user-select: text;
}
.about-data-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
