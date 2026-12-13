<script setup lang="ts" generic="T extends string">
import { nextTick, onMounted, ref, watch } from 'vue'
import { vDragScroll } from '../lib/ui/dragScroll'
import { haptic } from '../lib/ui/haptics'
import Icon from './Icon.vue'

const props = defineProps<{
  modelValue: T | null
  options: readonly { id: T; label: string; icon?: string }[]
  label?: string
  size?: 'sm' | 'md'
  block?: boolean
  disabled?: boolean
  /** Lay segments out in one horizontally scrolling row instead of squeezing them (narrow screens, many options). */
  scrollable?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: T] }>()

function select(id: T) {
  if (props.modelValue !== id) haptic('selection')
  emit('update:modelValue', id)
}

const group = ref<HTMLElement | null>(null)

/**
 * Scrollable rows keep the selected segment fully visible. Only the row's own
 * scrollLeft changes, so the page never jumps vertically.
 */
function revealActive() {
  if (!props.scrollable) return
  const row = group.value
  const active = row?.querySelector<HTMLElement>('.segment.active')
  if (!row || !active) return
  const edge = 12
  const left = active.offsetLeft - edge
  const right = active.offsetLeft + active.offsetWidth + edge
  if (left < row.scrollLeft) row.scrollLeft = Math.max(0, left)
  else if (right > row.scrollLeft + row.clientWidth) row.scrollLeft = right - row.clientWidth
}

watch(
  () => [props.modelValue, props.options.length] as const,
  () => {
    void nextTick(revealActive)
  },
)
onMounted(revealActive)

// Roving tabindex: the group is one tab stop, arrows move the selection (R30).
function tabIndex(index: number): number | undefined {
  if (props.disabled) return undefined
  const active = props.options.findIndex((option) => option.id === props.modelValue)
  return index === (active >= 0 ? active : 0) ? 0 : -1
}

function onKeydown(event: KeyboardEvent, index: number) {
  const count = props.options.length
  if (!count) return
  let next = -1
  if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (index + 1) % count
  else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (index - 1 + count) % count
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = count - 1
  if (next < 0) return
  event.preventDefault()
  const option = props.options[next]
  if (!option) return
  emit('update:modelValue', option.id)
  group.value?.querySelectorAll<HTMLButtonElement>('.segment')[next]?.focus()
}
</script>

<template>
  <div ref="group" v-drag-scroll class="segmented" :class="[size ?? 'md', { block, scrollable }]" role="radiogroup" :aria-label="label">
    <button
      v-for="(option, index) in options"
      :key="option.id"
      type="button"
      role="radio"
      class="segment"
      :class="{ active: modelValue === option.id }"
      :aria-checked="modelValue === option.id"
      :tabindex="tabIndex(index)"
      :disabled="disabled"
      :data-value="option.id"
      @click="select(option.id)"
      @keydown="onKeydown($event, index)"
    >
      <Icon v-if="option.icon" :name="option.icon" :size="15" />
      <span>{{ option.label }}</span>
    </button>
  </div>
</template>
