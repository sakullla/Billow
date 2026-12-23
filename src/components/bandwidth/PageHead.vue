<script setup lang="ts">
import Icon from '../Icon.vue'
import { tr } from '../../lib/i18n'

defineProps<{ title: string; subtitle?: string }>()
const emit = defineEmits<{ back: [] }>()
</script>

<template>
  <header class="page-head">
    <button type="button" class="icon-btn" :aria-label="tr('返回')" :title="tr('返回')" data-page-back data-testid="bandwidth-back" @click="emit('back')">
      <Icon name="chevron-left" :size="18" />
    </button>
    <div class="page-head-text">
      <h3>{{ title }}</h3>
      <p v-if="subtitle" class="muted small">{{ subtitle }}</p>
    </div>
    <slot />
  </header>
</template>

<style scoped>
.page-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.page-head-text {
  flex: 1;
  min-width: 0;
}

.page-head h3 {
  font-size: var(--text-lg);
  font-weight: 650;
  overflow-wrap: anywhere;
}

.page-head p {
  margin: 0;
}
</style>
