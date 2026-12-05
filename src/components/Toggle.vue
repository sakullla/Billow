<script setup lang="ts">
import { haptic } from '../lib/ui/haptics'

const props = defineProps<{ modelValue: boolean; disabled?: boolean; busy?: boolean; label?: string }>()
const emit = defineEmits<{ 'update:modelValue': [value: boolean] }>()

function onToggle() {
  haptic('light')
  emit('update:modelValue', !props.modelValue)
}
</script>

<template>
  <button
    type="button"
    role="switch"
    class="toggle"
    :class="{ on: modelValue, busy }"
    :aria-checked="modelValue"
    :aria-busy="busy || undefined"
    :aria-label="label"
    :disabled="disabled || busy"
    @click="onToggle"
  >
    <span class="toggle-knob" />
  </button>
</template>
