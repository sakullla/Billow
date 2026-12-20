<script setup lang="ts">
import { computed, useId } from 'vue'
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
const power = computed(() => props.name === 'power')
// Keep paint servers local to navigation. Long, virtualized node lists use
// the same geometry with the caller's status color and no gradient DOM.
const gradientId = `icon-${useId()}`
const gradient = computed(() => props.navigation && !power.value)
const outlinePaint = computed(() => gradient.value ? `url(#${gradientId}) currentColor` : 'currentColor')
const facePaint = computed(() => gradient.value ? `url(#${gradientId}-face) currentColor` : 'currentColor')
</script>

<template>
  <svg
    class="icon"
    :class="{ 'nav-icon': gradient }"
    :data-icon="name"
    :width="size"
    :height="size"
    viewBox="0 0 24 24"
    fill="none"
    :stroke="outlinePaint"
    :stroke-width="stroke"
    stroke-linecap="round"
    stroke-linejoin="round"
    :role="label ? 'img' : undefined"
    :aria-label="label"
    :aria-hidden="label ? undefined : 'true'"
  >
    <defs v-if="gradient">
      <linearGradient :id="gradientId" gradientUnits="userSpaceOnUse" x1="5" y1="2" x2="17" y2="22">
        <stop stop-color="var(--icon-light)" />
        <stop offset="1" stop-color="var(--icon-deep)" />
      </linearGradient>
      <linearGradient v-if="glyph.face" :id="`${gradientId}-face`" x1="0" y1="0" x2="0.45" y2="1">
        <stop stop-color="var(--icon-light)" />
        <stop offset="0.55" stop-color="var(--icon-light)" stop-opacity=".55" />
        <stop offset="0.56" stop-color="var(--icon-deep)" stop-opacity=".22" />
        <stop offset="1" stop-color="var(--icon-deep)" stop-opacity=".65" />
      </linearGradient>
    </defs>
    <g :class="{ 'nav-art': navigation || power }">
      <path
        :d="glyph.outline"
        :fill="glyph.face ? facePaint : 'none'"
        :fill-opacity="filled ? 1 : 'var(--icon-wash, 0.12)'"
      />
      <path v-if="glyph.detail" :d="glyph.detail" :stroke="power ? 'var(--icon-accent, var(--accent))' : undefined" />
    </g>
  </svg>
</template>
