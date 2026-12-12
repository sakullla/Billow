<script setup lang="ts">
import { computed, ref } from 'vue'
import { tr } from '../lib/i18n'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'

/**
 * Shared tool-page toolbar: search field (focusable with `/` through
 * `data-page-search`), match count, a filter slot (segmented control or
 * select) and an optional "···" menu for rarer actions.
 */
const props = withDefaults(
  defineProps<{
    modelValue: string
    placeholder?: string
    /** Visible match count text, e.g. "12 / 80". */
    count?: string
    menuItems?: readonly MenuItem[]
    menuLabel?: string
    /** Optional `data-testid` for the search input. */
    searchTestId?: string
  }>(),
  { menuItems: () => [] },
)
const emit = defineEmits<{ 'update:modelValue': [value: string]; select: [item: MenuItem] }>()

const menuOpen = ref(false)
const anchor = ref<HTMLElement | null>(null)
const resolvedPlaceholder = computed(() => props.placeholder ?? tr('搜索'))
const resolvedMenuLabel = computed(() => props.menuLabel ?? tr('更多操作'))

function onInput(event: Event) {
  emit('update:modelValue', (event.target as HTMLInputElement).value)
}

function clear() {
  emit('update:modelValue', '')
}

function onSelect(item: MenuItem) {
  menuOpen.value = false
  emit('select', item)
}
</script>

<template>
  <div class="page-toolbar" role="search">
    <label class="search">
      <Icon name="search" :size="15" />
      <input
        type="search"
        :value="modelValue"
        :placeholder="resolvedPlaceholder"
        :aria-label="resolvedPlaceholder"
        :data-testid="searchTestId"
        data-page-search
        autocomplete="off"
        spellcheck="false"
        @input="onInput"
      />
      <span v-if="count" class="page-toolbar-count" aria-live="polite">{{ count }}</span>
      <button
        v-if="modelValue"
        type="button"
        class="icon-btn sm"
        :aria-label="tr('清除搜索')"
        @click="clear"
      >
        <Icon name="x" :size="14" />
      </button>
    </label>
    <div v-if="$slots.filters" class="page-toolbar-filters">
      <slot name="filters" />
    </div>
    <slot name="actions" />
    <div v-if="menuItems.length" ref="anchor" class="menu-anchor">
      <button
        type="button"
        class="icon-btn menu-trigger"
        aria-haspopup="menu"
        :aria-expanded="menuOpen"
        :aria-label="resolvedMenuLabel"
        :title="resolvedMenuLabel"
        data-testid="page-toolbar-more"
        @click="menuOpen = !menuOpen"
      >
        <Icon name="more" :size="16" />
      </button>
      <Menu
        :open="menuOpen"
        :items="menuItems"
        :label="resolvedMenuLabel"
        :anchor="anchor"
        @select="onSelect"
        @close="menuOpen = false"
      />
    </div>
  </div>
</template>
