<script setup lang="ts">
import { ref } from 'vue'
import { tr } from '../../lib/i18n'
import {
  leakCheckLabel,
  leakEvidenceLabel,
  leakEvidenceValue,
  leakReasonLabel,
  leakStatusLabel,
  probeElapsedLabel,
} from '../../lib/i18n/diagnostics'
import type { LeakCheck, LeakCheckId, LeakEvidence, LeakStatus } from '../../lib/types'
import Icon from '../Icon.vue'
import { isCancelledCheck, LEAK_ORDER, type LeakFix, type LeakVerdict } from './leak'

/** One verdict with one main fix; the evidence of each item follows. */
defineProps<{
  verdict: LeakVerdict
  checks: Partial<Record<LeakCheckId, LeakCheck>>
  /** The item being measured now. */
  active: LeakCheckId | null
  /** When and on which exit it was measured. */
  meta: string
  stale: boolean
  fixes: readonly LeakFix[]
}>()
const emit = defineEmits<{ fix: [item: LeakFix] }>()

const ICONS: Record<LeakCheckId, string> = { dns: 'globe', ipv6: 'network', webrtc: 'wifi' }
const VERDICT_ICONS: Record<LeakStatus | 'cancelled', string> = { safe: 'shield-check', risk: 'shield-alert', incomplete: 'alert', cancelled: 'info' }
const MISMATCHES = ['resolver', 'ipv6_device', 'stun_mapped', 'webrtc_candidate']
const moreOpen = ref(false)

/** Cancelling is the user's choice, not a finding: it stays neutral. */
const TONES = { safe: 'good', risk: 'poor', running: 'running', incomplete: 'fair', cancelled: 'neutral' }
const tone = (status: LeakVerdict['status']) => TONES[status]
const stateOf = (check: LeakCheck) => (isCancelledCheck(check) ? 'cancelled' : check.status)
const isMismatch = (check: LeakCheck, item: LeakEvidence) => check.status === 'risk' && MISMATCHES.includes(item.kind)
</script>

<template>
  <div class="leak-verdict" :class="tone(verdict.status)" :data-status="verdict.status" role="status" data-testid="leak-verdict">
    <span class="leak-verdict-icon" aria-hidden="true">
      <span v-if="verdict.status === 'running'" class="spinner sm" />
      <Icon v-else :name="VERDICT_ICONS[verdict.status]" :size="20" />
    </span>
    <div class="grow min0">
      <div class="leak-verdict-title">{{ verdict.text }}</div>
      <div class="leak-verdict-hint small">{{ verdict.hint }}</div>
      <div v-if="meta" class="netcheck-meta small" data-testid="leak-meta">
        {{ meta }}<span v-if="stale" class="netcheck-stale" data-testid="leak-stale"> · {{ tr('出口或接管方式已变化，结果可能已过期') }}</span>
      </div>
      <div v-if="fixes.length" class="netcheck-suggest">
        <button type="button" class="btn primary sm" :data-suggestion="fixes[0]!.id" data-testid="leak-main-fix" @click="emit('fix', fixes[0]!)">
          {{ tr('前往「{0}」', { 0: fixes[0]!.title }) }}
        </button>
        <button
          v-if="fixes.length > 1"
          type="button"
          class="btn ghost sm"
          :aria-expanded="moreOpen"
          data-testid="leak-more-fixes"
          @click="moreOpen = !moreOpen"
        >{{ tr('其他建议（{0}）', { 0: fixes.length - 1 }) }}<Icon :name="moreOpen ? 'chevron-down' : 'chevron-right'" :size="13" /></button>
      </div>
      <div v-if="moreOpen && fixes.length > 1" class="netcheck-suggest">
        <button v-for="item in fixes.slice(1)" :key="item.id" type="button" class="btn ghost sm" :data-suggestion="item.id" @click="emit('fix', item)">
          {{ tr('前往「{0}」', { 0: item.title }) }}
        </button>
      </div>
    </div>
  </div>

  <ul class="diag-leak-grid">
    <li
      v-for="id in LEAK_ORDER"
      :key="id"
      class="diag-leak-card"
      :class="checks[id] ? `tone-${tone(stateOf(checks[id]!))}` : 'is-pending'"
      :data-check="id"
      :data-status="checks[id] ? stateOf(checks[id]!) : 'pending'"
    >
      <div class="diag-leak-head">
        <div class="diag-leak-id">
          <span class="diag-leak-icon" aria-hidden="true"><Icon :name="ICONS[id]" :size="15" /></span>
          <span class="diag-leak-name">{{ leakCheckLabel(id) }}</span>
        </div>
        <div class="diag-leak-right">
          <span v-if="checks[id]?.elapsed_ms" class="diag-latency" data-testid="leak-latency">{{ probeElapsedLabel(checks[id]!.elapsed_ms) }}</span>
          <span v-if="checks[id]" class="netcheck-badge" :class="tone(stateOf(checks[id]!))" data-testid="leak-status">
            {{ isCancelledCheck(checks[id]!) ? leakReasonLabel(checks[id]!.reason) : leakStatusLabel(checks[id]!.status) }}
          </span>
          <span v-else class="netcheck-badge" data-testid="leak-status">
            <span v-if="active === id" class="spinner xs" aria-hidden="true" />{{ active === id ? tr('检测中') : tr('等待中') }}
          </span>
        </div>
      </div>
      <template v-if="checks[id]">
        <p v-if="!isCancelledCheck(checks[id]!)" class="netcheck-reason small">{{ leakReasonLabel(checks[id]!.reason) }}</p>
        <dl v-if="checks[id]!.evidence.length" class="leak-evidence" data-testid="leak-evidence">
          <div
            v-for="(item, index) in checks[id]!.evidence"
            :key="`${item.kind}-${index}`"
            class="leak-evidence-row"
            :class="{ 'is-mismatch': isMismatch(checks[id]!, item) }"
            :data-kind="item.kind"
          >
            <dt>{{ leakEvidenceLabel(item.kind) }}</dt>
            <dd class="min0">
              <span :class="{ mono: item.kind !== 'fact' }">{{ leakEvidenceValue(item.kind, item.value) }}</span>
              <span v-if="item.label" class="leak-evidence-extra">{{ item.label }}</span>
            </dd>
          </div>
        </dl>
      </template>
    </li>
  </ul>
</template>
