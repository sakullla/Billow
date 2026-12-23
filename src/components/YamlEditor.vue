<script setup lang="ts">import { tr } from '../lib/i18n'

import { onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import type { KnownNames } from '../lib/yaml/complete'
import type { YamlEditorHandle } from '../lib/yaml/editor'
import type { OverrideLanguage } from '../lib/yaml/script'
import Icon from './Icon.vue'

const props = withDefaults(
  defineProps<{
    modelValue: string
    readonly?: boolean
    placeholder?: string
    label?: string
    /** Proxy/group names from outside the text (e.g. the profile an override applies to). */
    names?: KnownNames
    /** Editing a 覆写: complete `+key` / `key+` / `key!` modifiers. */
    override?: boolean
    language?: OverrideLanguage
    lineWrap?: boolean
    showToolbar?: boolean
  }>(),
  { showToolbar: true },
)
const emit = defineEmits<{ 'update:modelValue': [value: string]; save: [] }>()

const host = ref<HTMLElement | null>(null)
const handle = shallowRef<YamlEditorHandle | null>(null)
const failed = ref(false)
const wrapped = ref(Boolean(props.lineWrap))
const canUndo = ref(false)
const canRedo = ref(false)
let disposed = false

onMounted(async () => {
  try {
    // The editor is a separate chunk; the rest of the app never pays for it.
    const { createYamlEditor } = await import('../lib/yaml/editor')
    if (disposed || !host.value) return
    handle.value = createYamlEditor(host.value, {
      doc: props.modelValue,
      readOnly: props.readonly,
      lineWrap: wrapped.value,
      placeholder: props.placeholder,
      label: props.label,
      names: () => props.names ?? {},
      override: props.override,
      language: props.language,
      onChange: (value) => emit('update:modelValue', value),
      onSave: () => emit('save'),
      onHistoryChange: (state) => {
        canUndo.value = state.canUndo
        canRedo.value = state.canRedo
      },
    })
    const initialHistory = handle.value.historyState()
    canUndo.value = initialHistory.canUndo
    canRedo.value = initialHistory.canRedo
  } catch (error) {
    console.error(error)
    failed.value = true
  }
})

watch(
  () => props.modelValue,
  (value) => handle.value?.setValue(value),
)
watch(
  () => props.language,
  (value) => handle.value?.setLanguage(value ?? 'yaml'),
)
watch(
  () => props.readonly,
  (value) => handle.value?.setReadOnly(Boolean(value)),
)
watch(
  () => props.lineWrap,
  (value) => {
    if (value === undefined) return
    wrapped.value = value
    handle.value?.setLineWrap(value)
  },
)

function openSearch() {
  handle.value?.openSearch()
}

function runUndo() {
  handle.value?.undo()
}

function runRedo() {
  handle.value?.redo()
}

function toggleWrap() {
  wrapped.value = !wrapped.value
  handle.value?.setLineWrap(wrapped.value)
}

onBeforeUnmount(() => {
  disposed = true
  handle.value?.destroy()
})

defineExpose({
  focus: () => handle.value?.focus(),
  openSearch,
  undo: runUndo,
  redo: runRedo,
  toggleWrap,
  wrapped,
  handle,
})
</script>

<template>
  <div class="yaml-editor" :class="{ ready: handle, readonly, wrapped }" data-testid="yaml-editor">
    <div v-if="showToolbar" class="yaml-editor-toolbar" role="toolbar" :aria-label="tr('编辑器工具栏')" data-testid="yaml-editor-toolbar">
      <button
        v-if="!failed"
        type="button"
        class="btn ghost xs yaml-tool-btn"
        :disabled="!handle"
        :title="tr('查找')"
        data-testid="yaml-toolbar-search"
        @click="openSearch"
      >
        <Icon name="search" :size="13" />
        <span>{{ tr('查找') }}</span>
      </button>
      <template v-if="!readonly && !failed">
        <button
          type="button"
          class="btn ghost xs yaml-tool-btn"
          :disabled="!handle || !canUndo"
          :title="tr('撤销')"
          :aria-label="tr('撤销')"
          data-testid="yaml-toolbar-undo"
          @click="runUndo"
        >
          <Icon name="undo" :size="13" />
          <span>{{ tr('撤销') }}</span>
        </button>
        <button
          type="button"
          class="btn ghost xs yaml-tool-btn"
          :disabled="!handle || !canRedo"
          :title="tr('重做')"
          :aria-label="tr('重做')"
          data-testid="yaml-toolbar-redo"
          @click="runRedo"
        >
          <Icon name="redo" :size="13" />
          <span>{{ tr('重做') }}</span>
        </button>
      </template>
      <span class="grow" />
      <button
        type="button"
        class="btn ghost xs yaml-tool-btn"
        :class="{ active: wrapped }"
        :aria-pressed="wrapped"
        :title="tr('自动换行')"
        data-testid="yaml-toolbar-wrap"
        @click="toggleWrap"
      >
        <Icon name="wrap-text" :size="13" />
        <span>{{ tr('换行') }}</span>
      </button>
    </div>
    <div ref="host" class="yaml-editor-host" />
    <!-- Fallback when the editor chunk cannot load: plain text, still editable. -->
    <textarea
      v-if="failed"
      class="editor-text mono"
      :class="{ wrapped }"
      :value="modelValue"
      :readonly="readonly"
      :aria-label="label"
      spellcheck="false"
      @input="emit('update:modelValue', ($event.target as HTMLTextAreaElement).value)"
    />
    <div v-else-if="!handle" class="yaml-editor-loading muted small"><span class="spinner xs" /> {{ tr('正在载入编辑器…') }}</div>
  </div>
</template>

<style scoped>
.yaml-editor {
  display: flex;
  flex-direction: column;
}

.yaml-editor-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 5px 8px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  flex: none;
}

.yaml-tool-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-height: var(--segment-h-sm);
  padding: 2px 8px;
  font-size: var(--text-xs);
  border-radius: var(--radius-sm, 6px);
}

.yaml-tool-btn.active {
  background: var(--accent-soft);
  color: var(--accent-ink);
}

.yaml-editor-host {
  flex: 1 1 0;
  min-height: 0;
  height: auto;
  overflow: hidden;
}

.editor-text.wrapped {
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
