<script setup lang="ts">
import { computed } from 'vue'
import { highlightTokens } from '../lib/search'

/** Renders `text` with every search-query hit wrapped in `<mark>` (tool-page search results). */
const props = defineProps<{ text: string; query: string }>()
const parts = computed(() => highlightTokens(props.text ?? '', props.query))
</script>

<template><template v-for="(part, index) in parts" :key="index"><mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template></template></template>
