<script setup lang="ts">
/**
 * Large page title (iOS large title / macOS window title area). The shell
 * swaps it for a compact glass title bar once it scrolls away on phones, so a
 * page only renders this header; the h1 stays the page's accessible heading.
 */
defineProps<{
  title: string
  /** One quiet line under the title: counts, state, last update. */
  subtitle?: string
  /** Optional hover hint for the subtitle (full text when it is shortened). */
  subtitleTitle?: string
}>()
</script>

<template>
  <header class="page-head large-title-header" data-large-title>
    <div class="large-title-text">
      <h1>{{ title }}</h1>
      <p v-if="subtitle || $slots.subtitle" class="muted small" :title="subtitleTitle">
        <slot name="subtitle">{{ subtitle }}</slot>
      </p>
    </div>
    <div v-if="$slots.actions" class="head-actions large-title-actions">
      <slot name="actions" />
    </div>
  </header>
</template>
