<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { tr } from '../../lib/i18n'
import Modal from '../Modal.vue'

/**
 * The one place multi-field and list settings are edited: changes stay in the
 * dialog until 保存, closing with unsaved edits asks before discarding, and
 * Ctrl/⌘+S saves from any field.
 */
const props = withDefaults(
  defineProps<{
    title: string
    subtitle?: string
    open?: boolean
    dirty?: boolean
    saving?: boolean
    wide?: boolean
    saveLabel?: string
    saveTestid?: string
    cancelTestid?: string
  }>(),
  { open: true },
)
const emit = defineEmits<{ save: []; close: [] }>()

const discardOpen = ref(false)

watch(
  () => props.open,
  (open) => {
    if (!open) discardOpen.value = false
  },
)

function beforeClose(): boolean {
  if (props.saving) return false
  if (!props.dirty) return true
  discardOpen.value = true
  return false
}

function requestClose() {
  if (beforeClose()) emit('close')
}

function keepEditing() {
  discardOpen.value = false
}

async function discardChanges() {
  discardOpen.value = false
  await nextTick()
  emit('close')
}

function onKeydown(event: KeyboardEvent) {
  if (!props.open || discardOpen.value) return
  if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 's') {
    event.preventDefault()
    event.stopPropagation()
    if (!props.saving) emit('save')
  }
}
// The dialog is the top layer while open, so the shortcut works wherever focus is
// (fields, footer buttons or nothing focused at all).
onMounted(() => document.addEventListener('keydown', onKeydown, true))
onBeforeUnmount(() => document.removeEventListener('keydown', onKeydown, true))
</script>

<template>
  <Modal
    :open="open"
    :title="title"
    :subtitle="subtitle"
    :wide="wide"
    :before-close="beforeClose"
    @close="emit('close')"
  >
    <div class="editor-dialog">
      <slot />
    </div>
    <template #footer>
      <div class="editor-dialog-start">
        <slot name="footer-start" />
      </div>
      <button type="button" class="btn ghost" :disabled="saving" :data-testid="cancelTestid ?? 'editor-cancel'" @click="requestClose">
        {{ tr('取消') }}
      </button>
      <button
        type="button"
        class="btn primary"
        :disabled="saving"
        :aria-busy="saving || undefined"
        :data-testid="saveTestid"
        @click="emit('save')"
      >
        <span v-if="saving" class="spinner xs" aria-hidden="true" />
        {{ saveLabel ?? tr('保存') }}
      </button>
    </template>
  </Modal>

  <Modal :open="discardOpen" :title="tr('放弃未保存的修改？')" @close="keepEditing">
    <p class="small">{{ tr('关闭后，当前对「{0}」的修改不会保存。', { 0: title }) }}</p>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="keep-editing" @click="keepEditing">{{ tr('继续编辑') }}</button>
      <button type="button" class="btn danger" data-testid="discard-edits" @click="discardChanges">{{ tr('放弃修改') }}</button>
    </template>
  </Modal>
</template>
