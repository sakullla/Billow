<script setup lang="ts">
import { computed, defineAsyncComponent } from 'vue'
import GroupedList from '../components/GroupedList.vue'
import PageHeader from '../components/PageHeader.vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import { useServerMode } from '../lib/webSession'
import ToolsView from './ToolsView.vue'

const TroubleshootingPanel = defineAsyncComponent(() => import('../components/TroubleshootingPanel.vue'))
const ExitGuardPanel = defineAsyncComponent(() => import('../components/ExitGuardPanel.vue'))

/**
 * Troubleshooting first, the other tools listed below with their last results
 * (R8). Phones and wide windows share this page; every tool opens as a dialog.
 */
defineProps<{ compact?: boolean }>()

const store = useStore()
const serverMode = useServerMode()
const showExitGuard = computed(
  () => !store.isAndroid.value && !store.isIos.value && !serverMode.value,
)
</script>

<template>
  <div class="page diagnostics">
    <PageHeader :title="tr('诊断')" />
    <GroupedList :title="tr('连接排障')" data-testid="diagnostics-troubleshooting">
      <TroubleshootingPanel />
    </GroupedList>
    <GroupedList v-if="showExitGuard" :title="tr('AI 与出口风控守护')" data-testid="diagnostics-exit-guard">
      <ExitGuardPanel :compact="compact" />
    </GroupedList>
    <ToolsView :compact="compact" />
  </div>
</template>

<style scoped>
.diagnostics {
  gap: var(--group-gap);
}
/* The title sits where it does on pages with a search field. */
.diagnostics > .page-header {
  min-height: var(--control-h);
}
/* The phone's back bar already shows the title. */
.diagnostics > .page-header[data-compact-bar] {
  min-height: 0;
  margin-bottom: calc(10px - var(--group-gap));
}
/* One reading width for the answer and the list below it. */
.diagnostics > .grouped-list {
  width: 100%;
  max-width: 1020px;
}
/* Let an open row menu inside a GroupedList extend past the rounded card body. */
.diagnostics > .grouped-list:has(.menu) {
  position: relative;
  z-index: 30;
}
.diagnostics :deep(.grouped-list-body:has(.menu)) {
  overflow: visible;
}
</style>
