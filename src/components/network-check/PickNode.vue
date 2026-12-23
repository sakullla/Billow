<script setup lang="ts">
import { computed, ref } from 'vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import Icon from '../Icon.vue'

/** Use a checked node: says which group changes, and what happens to open connections, before it does. */
const props = defineProps<{ node: string; /** Group the check was started from. */ from: string | null }>()
const emit = defineEmits<{ done: []; cancel: [] }>()
const store = useStore()

/** Only hand-picked groups; GLOBAL takes effect in global mode alone. */
const groups = computed(() => store.snapshot.value.node_catalog.filter((group) =>
  group.kind === 'manual' && !group.hidden
  && (group.name !== 'GLOBAL' || store.snapshot.value.mode === 'global')
  && group.nodes.some((item) => item.name === props.node)))
const free = computed(() => groups.value.filter((group) => group.now !== props.node))
const chosen = ref<string | null>(null)
const target = computed(() => free.value.find((group) => group.name === chosen.value)
  ?? free.value.find((group) => group.name === props.from)
  ?? free.value[0])
const closesConnections = computed(() => store.snapshot.value.settings.close_connections_on_switch)

const busy = ref(false)
const failure = ref('')

async function apply() {
  const group = target.value
  if (!group || busy.value) return
  busy.value = true
  failure.value = ''
  try {
    const result = await store.selectNode(group.name, props.node)
    const now = result?.node_catalog.find((item) => item.name === group.name)?.now
    if (result && !result.nodes_error && now === props.node) {
      store.toast(tr('「{0}」已切换到 {1}', { 0: group.name, 1: props.node }), 'success')
      emit('done')
      return
    }
    failure.value = tr(result?.nodes_error || store.lastRunError.value || '节点切换失败')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section class="pick" data-testid="network-check-pick">
    <p v-if="!groups.length" class="muted" role="status" data-testid="pick-none">{{ tr('没有包含该节点的手动选择组，无法直接选用') }}</p>
    <template v-else>
      <ul role="radiogroup" :aria-label="tr('要更改的代理组')">
        <li v-for="group in groups" :key="group.name">
          <label :class="{ current: group.now === node }">
            <input
              type="radio"
              name="pick-group"
              :value="group.name"
              :checked="target?.name === group.name"
              :disabled="busy || group.now === node"
              :data-testid="`pick-group-${group.name}`"
              @change="chosen = group.name"
            />
            <span class="min0">
              <strong>{{ group.name }}</strong>
              <span class="small muted">{{ group.now === node ? tr('正在使用该节点') : `${group.now || '—'} → ${node}` }}</span>
            </span>
          </label>
        </li>
      </ul>
      <p v-if="target" class="small" data-testid="pick-impact">
        {{ tr('将更改代理组「{0}」，使用该组的流量会改走这个节点。', { 0: target.name }) }}
        {{ closesConnections ? tr('该组经旧节点的连接会断开。') : tr('已有连接保持不变。') }}
      </p>
    </template>
    <p v-if="failure" class="field-error small" role="alert" data-testid="pick-error"><Icon name="alert" :size="13" />{{ failure }}</p>
    <div class="actions">
      <button type="button" class="btn ghost" :disabled="busy" @click="emit('cancel')">{{ tr('返回') }}</button>
      <button v-if="target" type="button" class="btn primary" :disabled="busy" data-testid="pick-apply" @click="apply">
        <span v-if="busy" class="spinner sm" aria-hidden="true" />{{ tr('确认切换') }}
      </button>
    </div>
  </section>
</template>

<style scoped>
.pick {
  display: grid;
  gap: 14px;
}
.pick p {
  margin: 0;
}
.pick ul {
  margin: 0;
  padding: 0;
  list-style: none;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-control);
}
.pick li + li {
  border-top: 1px solid var(--separator);
}
.pick label {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: var(--row-min-h);
  padding: 8px 14px;
  cursor: pointer;
}
.pick label.current {
  cursor: default;
}
.pick label .min0 {
  display: grid;
  gap: 2px;
  overflow-wrap: anywhere;
}
.actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
