<script setup lang="ts">
import { computed, inject, type Ref } from 'vue'

/**
 * Large page title (Surge/Stash modern dashboard header). On compact primary pages,
 * the shell swaps it for a compact glass title bar once scrolled away. On compact
 * secondary pages (beneath `.back-bar`), the duplicate visual `<h1>` collapses to
 * `.sr-only` so `.back-bar-title` is the sole visible title while semantic heading
 * hierarchy and compact subtitle/actions remain intact.
 */
const props = withDefaults(
  defineProps<{
    title: string
    /** One quiet line under the title: counts, state, last update. */
    subtitle?: string
    /** Optional hover hint for the subtitle (full text when it is shortened). */
    subtitleTitle?: string
    /** Explicitly collapse the visual h1 into `.sr-only` when `.back-bar` owns the visible title. */
    compactBar?: boolean
  }>(),
  { compactBar: undefined },
)

const injectedBackBar = inject<Ref<boolean> | null>('mobileBackBar', null)
const inCompactBackBar = computed(() => (props.compactBar !== undefined ? props.compactBar : Boolean(injectedBackBar?.value)))
</script>

<template>
  <header
    class="page-head large-title-header"
    :class="{ 'is-compact-bar': inCompactBackBar }"
    :data-large-title="inCompactBackBar ? undefined : ''"
    :data-compact-bar="inCompactBackBar ? 'true' : undefined"
  >
    <div class="large-title-text">
      <h1 :class="{ 'sr-only': inCompactBackBar }">{{ title }}</h1>
      <p v-if="subtitle || $slots.subtitle" class="muted small" :title="subtitleTitle">
        <slot name="subtitle">{{ subtitle }}</slot>
      </p>
    </div>
    <div v-if="$slots.actions" class="head-actions large-title-actions">
      <slot name="actions" />
    </div>
  </header>
</template>
