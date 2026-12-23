<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../../components/Icon.vue'
import Segmented from '../../components/Segmented.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import { tr } from '../../lib/i18n'
import { PALETTE_LIST } from '../../lib/palettes'
import { useStore } from '../../lib/store'
import { density, densityPreference, setDensityPreference, type DensityPreference } from '../../lib/ui/density'
import type { ThemePreference } from '../../lib/types'

/** 外观: theme, interface density (desktop) and the accent palette. */
const props = defineProps<{ compact?: boolean }>()
const store = useStore()

const THEMES = computed<{ id: ThemePreference; label: string; icon: string }[]>(() => [
  { id: 'system', label: tr('自动'), icon: 'laptop' },
  { id: 'light', label: tr('浅色'), icon: 'sun' },
  { id: 'dark', label: tr('深色'), icon: 'moon' },
])
// Phone and tablet layouts keep their touch sizes, so there is nothing to choose there.
const showDensity = computed(() => !props.compact && !store.isAndroid.value && !store.isIos.value)
const DENSITIES = computed<{ id: DensityPreference; label: string }[]>(() => [
  { id: 'auto', label: tr('自动') },
  { id: 'compact', label: tr('紧凑') },
  { id: 'standard', label: tr('标准') },
  { id: 'comfortable', label: tr('宽松') },
])
const densityDescription = computed(() =>
  densityPreference.value === 'auto'
    ? tr('按屏幕分辨率、缩放倍率和窗口大小选择，当前为{0}', { 0: DENSITIES.value.find((item) => item.id === density.value)!.label })
    : tr('固定使用所选密度，只保存在本机'),
)
const PALETTE_OPTIONS = computed(() =>
  PALETTE_LIST.map((meta) => ({
    id: meta.id,
    label: tr(meta.name),
    accent: meta.light.accent,
    darkAccent: meta.dark.accent,
    chrome: meta.light.chrome,
    surface: meta.light.surface,
    darkChrome: meta.dark.chrome,
    darkSurface: meta.dark.surface,
    grad: meta.light.grad,
    darkGrad: meta.dark.grad,
    brandTile: meta.light.brandTile,
    darkBrandTile: meta.dark.brandTile,
  })),
)
</script>

<template>
  <SettingsSection data-testid="appearance-settings">
    <SettingsRow :title="tr('主题')" setting="theme" :stacked="compact">
      <Segmented :model-value="store.theme.value" :options="THEMES" size="sm" :label="tr('主题')" @update:model-value="store.setTheme" />
    </SettingsRow>
    <SettingsRow v-if="showDensity" :title="tr('界面密度')" :description="densityDescription" setting="density" data-testid="density-setting">
      <Segmented
        :model-value="densityPreference"
        :options="DENSITIES"
        size="sm"
        :label="tr('界面密度')"
        data-testid="density-select"
        @update:model-value="setDensityPreference"
      />
    </SettingsRow>
    <SettingsRow
      :title="tr('配色方案')"
      :description="tr('与明暗模式自由组合，适配当前系统原生界面')"
      setting="palette"
      stacked
      data-testid="palette-setting"
    >
      <div class="palette-picker" role="radiogroup" :aria-label="tr('配色方案')" data-testid="palette-picker">
        <button
          v-for="item in PALETTE_OPTIONS"
          :key="item.id"
          type="button"
          role="radio"
          class="palette-chip"
          :class="{ active: store.palette.value === item.id }"
          :aria-checked="store.palette.value === item.id"
          :data-value="item.id"
          :style="{
            '--pv-accent': item.accent,
            '--pv-dark-accent': item.darkAccent,
            '--pv-chrome': item.chrome,
            '--pv-surface': item.surface,
            '--pv-dark-chrome': item.darkChrome,
            '--pv-dark-surface': item.darkSurface,
            '--pv-grad-a': item.grad[0],
            '--pv-grad-b': item.grad[1],
            '--pv-dark-grad-a': item.darkGrad[0],
            '--pv-dark-grad-b': item.darkGrad[1],
            '--pv-brand-a': item.brandTile[0],
            '--pv-brand-c': item.brandTile[2],
            '--pv-dark-brand-a': item.darkBrandTile[0],
            '--pv-dark-brand-c': item.darkBrandTile[2],
          }"
          @click="store.setPalette(item.id)"
        >
          <span class="palette-preview" aria-hidden="true">
            <span class="palette-pv-side">
              <span class="palette-pv-dot" />
              <span class="palette-pv-bar" />
              <span class="palette-pv-bar short" />
            </span>
            <span class="palette-pv-main">
              <span class="palette-pv-pill" />
              <span class="palette-pv-lines"><i /><i /></span>
            </span>
            <span v-if="store.palette.value === item.id" class="palette-check">
              <Icon name="check" :size="10" :stroke="2.8" />
            </span>
          </span>
          <span class="palette-label">
            <span class="palette-swatch-dot" aria-hidden="true" />
            <span class="palette-label-text">{{ item.label }}</span>
          </span>
        </button>
      </div>
    </SettingsRow>
  </SettingsSection>
</template>
