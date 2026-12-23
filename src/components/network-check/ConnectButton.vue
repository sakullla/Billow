<script setup lang="ts">
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'

/** The way out of "not connected", the same in every tool. */
const emit = defineEmits<{
  /** It goes to the profiles page, so the dialog has to give way. */
  leave: []
}>()
const store = useStore()

function act() {
  if (store.hasProfiles.value) return void store.connect()
  emit('leave')
  store.go('profiles')
}
</script>

<template>
  <button type="button" class="btn primary" :disabled="store.connecting.value" @click="act">
    <span v-if="store.connecting.value" class="spinner sm" aria-hidden="true" />{{ store.hasProfiles.value ? tr('立即连接') : tr('添加配置') }}
  </button>
</template>
