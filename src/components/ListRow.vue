<script setup lang="ts">
import Icon from './Icon.vue'

/**
 * One row of an inset grouped list: optional 28px icon tile, title, one-line
 * subtitle, a trailing value and a chevron when it navigates. Renders a button
 * when it is actionable (`nav` or `clickable`), otherwise a plain row; extra
 * controls go in the `trailing` slot.
 */
const props = withDefaults(
  defineProps<{
    title: string
    subtitle?: string
    value?: string
    icon?: string
    iconTone?: 'accent' | 'good' | 'fair' | 'poor' | 'violet' | 'gray'
    /** Shows a chevron and renders as a button. */
    nav?: boolean
    /** Renders as a button without a chevron. */
    clickable?: boolean
    disabled?: boolean
    tone?: 'default' | 'danger'
  }>(),
  { tone: 'default' },
)
const emit = defineEmits<{ click: [event: MouseEvent] }>()

function onClick(event: MouseEvent) {
  if (props.disabled) return
  emit('click', event)
}
</script>

<template>
  <component
    :is="nav || clickable ? 'button' : 'div'"
    :type="nav || clickable ? 'button' : undefined"
    class="list-row"
    :class="{ danger: tone === 'danger', 'has-icon': Boolean(icon || $slots.leading) }"
    :disabled="nav || clickable ? disabled : undefined"
    @click="onClick"
  >
    <slot name="leading">
      <span v-if="icon" class="list-row-icon" :class="`tone-${iconTone ?? 'accent'}`" aria-hidden="true">
        <Icon :name="icon" :size="16" :stroke="2" />
      </span>
    </slot>
    <span class="list-row-main">
      <span class="list-row-title">{{ title }}</span>
      <span v-if="subtitle || $slots.subtitle" class="list-row-subtitle"><slot name="subtitle">{{ subtitle }}</slot></span>
    </span>
    <span v-if="value || $slots.value" class="list-row-value"><slot name="value">{{ value }}</slot></span>
    <slot name="trailing" />
    <Icon v-if="nav" name="chevron-right" :size="16" class="list-row-chevron" />
  </component>
</template>
