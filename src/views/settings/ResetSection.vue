<script setup lang="ts">
import { ref } from 'vue'
import Icon from '../../components/Icon.vue'
import Modal from '../../components/Modal.vue'
import { tr } from '../../lib/i18n'

/**
 * Restore-defaults button placed right after the groups it affects. The label
 * names what is reset, and the confirmation lists what changes and what stays.
 */
const props = defineProps<{
  /** Button and dialog title, e.g. 恢复 TUN 默认设置. */
  title: string
  resets: readonly string[]
  keeps: readonly string[]
  /** `reset-<name>` opens the dialog, `confirm-reset-<name>` applies it. */
  name: string
}>()
const emit = defineEmits<{ confirm: [] }>()
const open = ref(false)

function confirm() {
  open.value = false
  emit('confirm')
}
</script>

<template>
  <div class="settings-pane-foot">
    <button type="button" class="btn ghost sm" :data-testid="`reset-${props.name}`" @click="open = true">
      <Icon name="refresh" :size="14" />{{ props.title }}
    </button>
    <Modal :open="open" :title="props.title" @close="open = false">
      <div class="reset-scope small" :data-testid="`reset-${props.name}-scope`">
        <section data-scope="resets">
          <h4>{{ tr('会恢复为默认值') }}</h4>
          <ul>
            <li v-for="item in props.resets" :key="item">{{ item }}</li>
          </ul>
        </section>
        <section data-scope="keeps">
          <h4>{{ tr('不受影响') }}</h4>
          <ul>
            <li v-for="item in props.keeps" :key="item">{{ item }}</li>
          </ul>
        </section>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="open = false">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" :data-testid="`confirm-reset-${props.name}`" @click="confirm">{{ tr('恢复默认') }}</button>
      </template>
    </Modal>
  </div>
</template>

<style scoped>
.reset-scope {
  display: grid;
  gap: 14px;
}
.reset-scope h4 {
  margin: 0 0 6px;
  font-size: inherit;
  font-weight: 640;
}
.reset-scope ul {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}
.reset-scope li {
  padding: 3px 9px;
  border-radius: var(--radius-pill);
  background: var(--control-track);
  color: var(--text-2);
}
</style>
