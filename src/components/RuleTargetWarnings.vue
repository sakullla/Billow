<script setup lang="ts">
import Icon from './Icon.vue'

defineProps<{ warnings?: string[] }>()
</script>

<template>
  <div v-if="warnings?.length" class="banner warn small" role="status" data-testid="rule-target-warnings">
    <Icon name="alert" :size="14" />
    <div class="messages">
      <div v-for="warning in warnings" :key="warning">{{ warning }}</div>
    </div>
  </div>
</template>

<style scoped>
.messages {
  max-height: 6em;
  overflow: auto;
  overflow-wrap: anywhere;
}
</style>
