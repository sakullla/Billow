<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { splitNodePrefix } from '../lib/format'
import { tr } from '../lib/i18n'
import Icon from './Icon.vue'

/**
 * A proxy chain in reading order: the group a rule or selector starts from first,
 * any upstream transit server (`dialer-proxy` / `relay`), and the exit server last.
 * Inline keeps the server relay readable and folds policy groups first; steps lists
 * every hop with its role (`策略组` / `中转` / `出口`).
 */
const props = defineProps<{
  hops: readonly string[]
  /** Known policy group names so real transit servers are distinguished from groups. */
  groups?: ReadonlySet<string>
  variant?: 'inline' | 'steps'
  /** Style the exit like the connection table's outbound pill. */
  pill?: boolean
  /** In a narrow slot, fold policy groups first rather than clipping the server name. */
  fold?: boolean
  /** Allow tapping anywhere on a multi-hop inline chain to toggle full path details. */
  expandable?: boolean
}>()

const BUILTIN_POLICIES = new Set(['direct', 'reject', 'reject-drop', 'pass', 'pass-rule', 'compatible'])

function isGroupHop(hop: string): boolean {
  if (!props.groups || props.groups.size === 0) return true
  return props.groups.has(hop) || hop === 'GLOBAL'
}

function isRelayServer(hop: string, index: number): boolean {
  if (index >= props.hops.length - 1) return false
  if (!props.groups || props.groups.size === 0) return false
  if (isGroupHop(hop)) return false
  return !BUILTIN_POLICIES.has(hop.toLowerCase())
}

const exit = computed(() => props.hops[props.hops.length - 1] ?? '')
const exitParts = computed(() => splitNodePrefix(exit.value))
const relayServers = computed(() =>
  props.hops.filter((hop, index) => isRelayServer(hop, index)),
)
const lastRelay = computed(() => relayServers.value[relayServers.value.length - 1] ?? '')
const hasRelay = computed(() => Boolean(lastRelay.value))

/** Normal chain: `via` is hops[0]; Chained proxy: `via` is only a leading policy group, if any. */
const via = computed(() => {
  if (props.hops.length <= 1) return ''
  if (hasRelay.value) {
    return isGroupHop(props.hops[0]!) ? props.hops[0]! : ''
  }
  return props.hops[0]!
})

const hidden = computed(() => {
  if (hasRelay.value) {
    return Math.max(0, props.hops.length - (via.value ? 3 : 2))
  }
  return Math.max(0, props.hops.length - 2)
})

const full = computed(() => props.hops.join(' → '))

const canExpand = computed(
  () =>
    props.variant !== 'steps' &&
    props.hops.length > 1 &&
    (Boolean(props.expandable) || hasRelay.value || hidden.value > 0 || Boolean(props.fold)),
)

const rootEl = ref<HTMLElement | null>(null)
const expanded = ref(false)

function closeExpanded() {
  expanded.value = false
}

function toggleExpanded(event: Event) {
  if (!canExpand.value) return
  event.stopPropagation()
  event.preventDefault()
  expanded.value = !expanded.value
}

function onChainClick(event: Event) {
  if (!props.expandable || !canExpand.value) return
  toggleExpanded(event)
}

function onOutsidePointerDown(event: Event) {
  const target = event.target as Node | null
  if (rootEl.value && target && rootEl.value.contains(target)) return
  closeExpanded()
}

function onEscapeKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') closeExpanded()
}

function detachListeners() {
  if (typeof document === 'undefined') return
  document.removeEventListener('pointerdown', onOutsidePointerDown, true)
  document.removeEventListener('keydown', onEscapeKeydown)
}

watch(expanded, (open) => {
  if (typeof document === 'undefined') return
  if (open) {
    document.addEventListener('pointerdown', onOutsidePointerDown, true)
    document.addEventListener('keydown', onEscapeKeydown)
  } else {
    detachListeners()
  }
})

watch(() => full.value, () => {
  if (expanded.value) expanded.value = false
})

onBeforeUnmount(() => {
  detachListeners()
})

function stepRole(hop: string, index: number): { kind: 'exit' | 'relay' | 'group' | ''; label: string } {
  if (index === props.hops.length - 1) {
    return { kind: 'exit', label: props.hops.length > 1 ? tr('出口') : '' }
  }
  if (isRelayServer(hop, index)) {
    return { kind: 'relay', label: tr('中转') }
  }
  if (props.groups && props.groups.size > 0 && isGroupHop(hop)) {
    return { kind: 'group', label: tr('策略组') }
  }
  return { kind: '', label: '' }
}
</script>

<template>
  <ol v-if="variant === 'steps'" class="chain-steps" data-testid="chain-steps">
    <li
      v-for="(hop, index) in hops"
      :key="`${index}:${hop}`"
      :class="stepRole(hop, index).kind"
    >
      <span class="chain-step-name">{{ hop }}</span>
      <span
        v-if="stepRole(hop, index).label"
        class="chain-step-tag"
        :class="stepRole(hop, index).kind"
      >{{ stepRole(hop, index).label }}</span>
    </li>
  </ol>
  <span ref="rootEl" v-else :class="[fold ? 'chain-box' : 'chain-wrap', { 'chain-expanded': expanded }]">
    <span
      class="chain"
      :class="{ 'is-chained': hasRelay, 'chain-expandable': Boolean(expandable && canExpand) }"
      :title="full || undefined"
      :aria-expanded="canExpand ? expanded : undefined"
      data-testid="chain-path"
      @click="onChainClick"
    >
      <template v-if="via">
        <span class="chain-via">{{ via }}</span>
        <span
          v-if="hidden"
          class="chain-more mono chain-trigger"
          :aria-label="tr('经过另外 {0} 跳', { 0: hidden })"
          :title="tr('点击查看完整链路')"
          data-testid="chain-expand-trigger"
          @click="toggleExpanded"
        >+{{ hidden }}</span>
        <span
          v-if="fold && !hasRelay"
          class="chain-count mono chain-trigger"
          :title="tr('点击查看完整链路')"
          data-testid="chain-expand-trigger"
          @click="toggleExpanded"
        >+{{ hops.length - 1 }}</span>
        <Icon name="chevron-right" :size="12" class="chain-sep" :class="{ 'chain-via-sep': hasRelay }" />
      </template>
      <template v-else-if="hasRelay && hidden">
        <span
          class="chain-more mono chain-trigger"
          :aria-label="tr('经过另外 {0} 跳', { 0: hidden })"
          :title="tr('点击查看完整链路')"
          data-testid="chain-expand-trigger"
          @click="toggleExpanded"
        >+{{ hidden }}</span>
      </template>
      <template v-if="hasRelay">
        <span
          class="chain-relay-badge chain-trigger"
          :title="tr('点击查看完整链路')"
          data-testid="chain-relay-badge"
          @click="toggleExpanded"
        >{{ tr('链式') }}</span>
        <span class="chain-relay" data-testid="chain-relay">{{ lastRelay }}</span>
        <span class="chain-relay-arrow" aria-hidden="true">→</span>
      </template>
      <span class="chain-exit" :class="{ 'outbound-pill': pill }" :data-policy="pill ? exit.toUpperCase() : undefined"><template v-if="exitParts.prefix"><span class="chain-exit-prefix">{{ exitParts.prefix }}</span>{{ exitParts.rest }}</template><template v-else>{{ exit || '—' }}</template></span>
    </span>
    <span
      v-if="expanded"
      class="chain-detail"
      role="status"
      :aria-label="full"
      data-testid="chain-detail"
      @click="toggleExpanded"
    >
      <template v-for="(hop, index) in hops" :key="`d:${index}:${hop}`">
        <span v-if="index > 0" class="chain-detail-sep" aria-hidden="true">→</span>
        <span class="chain-detail-hop" :class="stepRole(hop, index).kind">
          <span>{{ hop }}</span>
          <span v-if="stepRole(hop, index).label" class="chain-detail-role">{{ stepRole(hop, index).label }}</span>
        </span>
      </template>
    </span>
  </span>
</template>

<style scoped>
.chain-expanded {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  max-width: 100%;
  white-space: normal;
}

.chain-expandable,
.chain-trigger {
  cursor: pointer;
}

.chain-detail {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 3px 5px;
  max-width: 100%;
  padding: 5px 8px;
  border-radius: 8px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  font-size: 11.5px;
  line-height: 1.4;
  color: var(--text-2);
  white-space: normal;
  word-break: break-word;
  cursor: pointer;
}

.chain-detail-hop {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.chain-detail-hop.exit {
  color: var(--text);
  font-weight: 600;
}

.chain-detail-hop.relay {
  color: var(--accent-ink);
  font-weight: 560;
}

.chain-detail-role {
  padding: 0 4px;
  border-radius: 4px;
  background: var(--sunken);
  color: var(--text-3);
  font-size: 10px;
  font-weight: 560;
}

.chain-detail-sep {
  color: var(--text-3);
}
</style>
