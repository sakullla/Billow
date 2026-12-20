<script setup lang="ts">
import { computed } from 'vue'
import { iconGlyph } from './iconGlyphs'

const props = withDefaults(defineProps<{
  name: string
  navigation?: boolean
  size?: number
  stroke?: number
  label?: string
  filled?: boolean
}>(), {
  size: 18,
  stroke: 1.75,
})

const glyph = computed(() => iconGlyph(props.name))
</script>

<template>
  <svg
    class="icon"
    :class="{ 'nav-icon': navigation }"
    :data-icon="name"
    :width="size"
    :height="size"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    :stroke-width="stroke"
    stroke-linecap="round"
    stroke-linejoin="round"
    :role="label ? 'img' : undefined"
    :aria-label="label"
    :aria-hidden="label ? undefined : 'true'"
  >
    <path :d="glyph.outline" :fill="filled && glyph.face ? 'currentColor' : 'none'" />
    <path v-if="glyph.detail" :d="glyph.detail" />
  </svg>
</template>
