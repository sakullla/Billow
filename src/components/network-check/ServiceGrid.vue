<script setup lang="ts">
import { computed } from 'vue'
import { tr } from '../../lib/i18n'
import { probeElapsedLabel, probeReasonLabel, probeStatusLabel } from '../../lib/i18n/diagnostics'
import Icon from '../Icon.vue'
import { isCancelled, resultOrigin, serviceGroups, serviceName, type ServiceRun } from './services'

/** Every service of one exit or node, with its own recheck button. */
const props = defineProps<{
  run: ServiceRun
  /** Rechecks are off while something runs or nothing is connected. */
  locked: boolean
  /** Ids measured on an earlier exit. */
  stale: readonly string[]
  /** The results come from separate checks, so each names its time and exit. */
  mixed: boolean
}>()
const emit = defineEmits<{ retest: [id: string] }>()

function noteOf(id: string): string {
  const item = props.run.items[id]
  // Its badge says it all: nothing was measured.
  if (!item || isCancelled(item)) return ''
  return [
    probeReasonLabel(item.reason),
    props.stale.includes(id) ? tr('旧结果') : '',
    props.mixed ? resultOrigin(item, props.run.node) : '',
  ].filter(Boolean).join(' · ')
}

const groups = computed(() => serviceGroups(props.run).map((group) => {
  const services = group.ids.map((id) => ({
    id,
    name: props.run.items[id]?.name ?? serviceName(id),
    pending: props.run.pending.includes(id),
    result: props.run.items[id] ?? null,
    note: noteOf(id),
    cancelled: isCancelled(props.run.items[id]),
  }))
  return { ...group, services }
}))

const TONES: Record<string, string> = { available: 'good', restricted: 'fair', unavailable: 'poor' }
const latencyTone = (ms: number) => (ms < 200 ? 'fast' : ms >= 450 ? 'slow' : '')
</script>

<template>
  <div class="diag-categories">
    <div v-for="group in groups" :key="group.category" class="diag-category" :data-category="group.category">
      <span class="diag-section-label">{{ group.label }}</span>
      <ul class="diag-service-grid">
        <li
          v-for="svc in group.services"
          :key="svc.id"
          class="diag-service-card"
          :class="svc.pending || !svc.result || svc.cancelled ? 'is-pending' : `is-${svc.result.status}`"
          :data-service="svc.id"
          :data-status="svc.pending ? 'pending' : svc.cancelled ? 'cancelled' : svc.result?.status ?? 'none'"
        >
          <div class="diag-service-top">
            <span class="diag-service-name">{{ svc.name }}</span>
            <div class="diag-service-right">
              <span v-if="svc.pending" class="diag-probing-label"><span class="spinner xs" aria-hidden="true" />{{ tr('检测中') }}</span>
              <span v-else-if="svc.cancelled" class="netcheck-badge">{{ probeReasonLabel('cancelled') }}</span>
              <template v-else-if="svc.result">
                <span v-if="svc.result.region" class="diag-region-pill" data-testid="service-region">{{ svc.result.region }}</span>
                <span
                  v-if="svc.result.elapsed_ms > 0 && svc.result.status !== 'failed'"
                  class="diag-latency"
                  :class="latencyTone(svc.result.elapsed_ms)"
                  data-testid="service-latency"
                >{{ probeElapsedLabel(svc.result.elapsed_ms) }}</span>
                <span class="netcheck-badge" :class="TONES[svc.result.status] ?? 'muted'">{{ probeStatusLabel(svc.result.status) }}</span>
              </template>
              <span v-else class="netcheck-badge">{{ tr('未检测') }}</span>
              <button
                type="button"
                class="icon-btn sm"
                :disabled="locked"
                :aria-label="tr('重新检测 {0}', { 0: svc.name })"
                :title="tr('重新检测 {0}', { 0: svc.name })"
                :data-testid="`service-retest-${svc.id}`"
                @click="emit('retest', svc.id)"
              ><Icon name="refresh" :size="13" /></button>
            </div>
          </div>
          <span v-if="!svc.pending && svc.note" class="diag-service-reason">{{ svc.note }}</span>
        </li>
      </ul>
    </div>
  </div>
</template>
