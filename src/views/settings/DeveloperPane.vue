<script setup lang="ts">
import { computed } from 'vue'
import CliShimsSection from '../../components/settings/CliShimsSection.vue'
import CustomInboundsSection from '../../components/settings/CustomInboundsSection.vue'
import McpServerSection from '../../components/settings/McpServerSection.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import WslProxySection from '../../components/settings/WslProxySection.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import { useServerMode } from '../../lib/webSession'

defineProps<{ compact?: boolean }>()

const store = useStore()
const serverMode = useServerMode()

const isMobile = computed(() => store.isAndroid.value || store.isIos.value)
const showMcpServer = computed(() => !isMobile.value || serverMode.value)
const showCliShims = computed(() => !isMobile.value && !serverMode.value)
const showCustomInbounds = computed(() => !isMobile.value || serverMode.value)
const showWslProxy = computed(
  () => !isMobile.value && !serverMode.value && !store.snapshot.value.packet_tunnel && store.isWindows.value,
)
</script>

<template>
  <SettingsSection v-if="showMcpServer" :title="tr('MCP 运维服务')" data-testid="developer-mcp-section">
    <McpServerSection :compact="compact" />
  </SettingsSection>
  <SettingsSection v-if="showCliShims" :title="tr('CLI 命令托管（Shim）')" data-testid="developer-cli-shims-section">
    <CliShimsSection :compact="compact" />
  </SettingsSection>
  <CustomInboundsSection v-if="showCustomInbounds" :compact="compact" />
  <WslProxySection v-if="showWslProxy" :compact="compact" />
</template>
