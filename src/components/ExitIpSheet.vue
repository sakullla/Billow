<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { t, tr } from '../lib/i18n'
import { ipRiskLabel, ipTypeLabel } from '../lib/i18n/diagnostics'
import { formatClock } from '../lib/format'
import { useStore } from '../lib/store'
import Icon from './Icon.vue'
import Modal from './Modal.vue'

/**
 * In-place exit IP sheet (R7). Opens over the current page from Tools, the
 * command palette or the home row; it never navigates. It reuses the store's
 * exit IP state, so the home card and this sheet always agree.
 */
const emit = defineEmits<{ close: [] }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const info = computed(() => store.exitIp.value)
const connected = computed(() => snap.value.connected)
const detailsOn = computed(() => Boolean(store.app.value?.exit_ip_details))

/** Regional indicator pair for an ISO country code; drawn by the system font, no network asset. */
function countryFlag(code: string | undefined): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(...[...code].map((letter) => 0x1f1e6 + letter.charCodeAt(0) - 65))
}

const flag = computed(() => countryFlag(info.value?.country_code))
const chips = computed(() => {
  const value = info.value
  if (!value || !detailsOn.value) return []
  return [
    value.ip_type ? { key: 'type', text: ipTypeLabel(value.ip_type), tone: '' } : null,
    value.risk ? { key: 'risk', text: ipRiskLabel(value.risk), tone: value.risk } : null,
  ].filter((chip): chip is { key: string; text: string; tone: string } => chip !== null)
})
const carrier = computed(() => {
  const value = info.value
  if (!value) return ''
  const asn = detailsOn.value && value.asn_org && value.asn_org !== value.isp ? value.asn_org : ''
  return [value.isp, asn].filter(Boolean).join(' · ')
})
const metaText = computed(() => {
  const value = info.value
  if (!value) return ''
  const base = t('exitIp.meta', { service: value.service || '—', time: formatClock(value.time_ms) })
  const elapsed = store.exitIpElapsed.value
  return elapsed != null ? `${base} · ${tr('耗时 {0} ms', { 0: elapsed })}` : base
})

const copied = ref(false)
let copiedTimer: ReturnType<typeof setTimeout> | null = null
async function copyIp() {
  const ip = info.value?.ip
  if (!ip) return
  await store.copyText(ip, t('exitIp.copied'))
  copied.value = true
  if (copiedTimer) clearTimeout(copiedTimer)
  copiedTimer = setTimeout(() => {
    copied.value = false
    copiedTimer = null
  }, 1600)
}
onBeforeUnmount(() => {
  if (copiedTimer) clearTimeout(copiedTimer)
})

function requery() {
  void store.queryExitIp({ manual: true })
}

/** The other checks of this same exit; the sheet gives way to them. */
function openTool(open: () => void) {
  emit('close')
  open()
}

function connectNow() {
  void store.connect()
}
</script>

<template>
  <Modal :open="true" :title="t('exitIp.title')" detent="auto" @close="emit('close')">
    <div class="exit-sheet" data-testid="exit-ip-sheet">
      <template v-if="!connected">
        <div class="exit-sheet-offline" data-testid="exit-ip-sheet-offline">
          <span class="exit-sheet-offline-icon" aria-hidden="true"><Icon name="globe" :size="22" /></span>
          <p class="exit-sheet-offline-text">{{ t('exitIp.offline') }}</p>
          <button
            v-if="store.hasProfiles.value"
            type="button"
            class="btn primary"
            :disabled="store.connecting.value"
            data-testid="exit-ip-sheet-connect"
            @click="connectNow"
          >
            <span v-if="store.connecting.value" class="spinner sm" aria-hidden="true" />
            <Icon v-else name="power" :size="15" />
            {{ tr('连接代理') }}
          </button>
        </div>
      </template>
      <template v-else>
        <div v-if="info" class="exit-sheet-result" :class="{ stale: store.exitIpStale.value }">
          <button
            type="button"
            class="exit-sheet-ip mono"
            :class="{ copied }"
            :title="t('exitIp.copy')"
            :aria-label="`${t('exitIp.copy')} ${info.ip}`"
            data-testid="exit-ip-sheet-ip"
            @click="copyIp"
          >
            <span>{{ info.ip }}</span>
            <Icon :name="copied ? 'check' : 'copy'" :size="15" class="exit-sheet-copy-icon" />
          </button>
          <p class="exit-sheet-region" data-testid="exit-ip-sheet-region">
            <span v-if="flag" class="exit-sheet-flag" aria-hidden="true">{{ flag }}</span>
            <span>{{ info.region || '—' }}</span>
          </p>
          <p v-if="carrier" class="exit-sheet-carrier" data-testid="exit-ip-sheet-isp">{{ carrier }}</p>
          <div v-if="chips.length" class="exit-sheet-chips" data-testid="exit-ip-sheet-details">
            <span
              v-for="chip in chips"
              :key="chip.key"
              class="exit-sheet-chip"
              :class="chip.tone ? `risk-${chip.tone}` : ''"
              :data-testid="`exit-ip-sheet-${chip.key}`"
            >{{ chip.text }}</span>
          </div>
          <p v-if="store.exitIpStale.value" class="exit-sheet-stale" data-testid="exit-ip-sheet-stale">
            <Icon name="alert" :size="13" /> {{ tr('节点或模式已切换，结果可能已变化') }}
          </p>
          <p class="exit-sheet-meta" data-testid="exit-ip-sheet-meta">{{ metaText }}</p>
        </div>
        <div v-else-if="store.exitIpBusy.value" class="exit-sheet-loading" role="status" data-testid="exit-ip-sheet-loading">
          <span class="spinner" aria-hidden="true" />
          <span>{{ t('exitIp.querying') }}</span>
        </div>
        <p
          v-else-if="!store.exitIpError.value"
          class="exit-sheet-empty"
          data-testid="exit-ip-sheet-empty"
        >{{ t('exitIp.onDemandHint') }}</p>
        <p v-if="store.exitIpError.value" class="field-error small exit-sheet-error" role="alert" data-testid="exit-ip-sheet-error">
          <Icon name="alert" :size="13" />{{ tr(store.exitIpError.value) }}
        </p>
        <div class="exit-sheet-next">
          <button type="button" class="btn ghost sm" data-testid="exit-ip-sheet-check" @click="openTool(() => store.openNetworkCheck('services'))">
            <Icon name="shield" :size="14" />{{ tr('网络检测') }}
          </button>
          <button type="button" class="btn ghost sm" data-testid="exit-ip-sheet-bandwidth" @click="openTool(() => store.openBandwidthTest())">
            <Icon name="zap" :size="14" />{{ tr('带宽测速') }}
          </button>
        </div>
      </template>
    </div>
    <template v-if="connected" #footer>
      <button
        type="button"
        class="btn ghost"
        :disabled="!info"
        data-testid="exit-ip-sheet-copy"
        @click="copyIp"
      >
        <Icon name="copy" :size="15" /> {{ t('exitIp.copy') }}
      </button>
      <button
        type="button"
        class="btn primary"
        :disabled="store.exitIpBusy.value"
        :aria-busy="store.exitIpBusy.value || undefined"
        data-testid="exit-ip-sheet-refresh"
        @click="requery"
      >
        <span v-if="store.exitIpBusy.value" class="spinner sm" aria-hidden="true" />
        <Icon v-else name="refresh" :size="15" />
        {{ store.exitIpBusy.value ? t('exitIp.querying') : store.exitIpError.value && !info ? t('exitIp.retry') : tr('重新查询') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.exit-sheet-empty {
  margin: 0;
  padding: var(--space-4) var(--space-2);
  color: var(--text-3);
  text-align: center;
}
.exit-sheet {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
}
.exit-sheet-result {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 20px 16px 16px;
  border-radius: var(--radius-card);
  background:
    radial-gradient(88% 72% at 50% 0%, color-mix(in srgb, var(--accent) 10%, transparent) 0%, transparent 72%),
    var(--surface-2);
  border: 1px solid var(--card-border);
  box-shadow: var(--card-highlight);
  text-align: center;
  min-width: 0;
}
.exit-sheet-ip {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  max-width: 100%;
  padding: 6px 12px;
  border: 0;
  border-radius: var(--radius-control);
  background: transparent;
  color: var(--text);
  font-size: clamp(20px, 6vw, 26px);
  font-weight: 660;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.015em;
  cursor: pointer;
  overflow-wrap: anywhere;
  transition: background var(--dur-fast) var(--ease);
}
.exit-sheet-ip:hover,
.exit-sheet-ip:focus-visible {
  background: var(--hover);
}
.exit-sheet-ip span {
  min-width: 0;
  overflow-wrap: anywhere;
  user-select: text;
}
.exit-sheet-copy-icon {
  flex: none;
  color: var(--text-3);
}
.exit-sheet-ip.copied .exit-sheet-copy-icon {
  color: var(--good);
}
.exit-sheet-result.stale .exit-sheet-ip {
  color: var(--text-2);
}
.exit-sheet-region {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 6px;
  max-width: 100%;
  margin: 0;
  font-size: var(--type-body);
  font-weight: 560;
  color: var(--text);
  overflow-wrap: anywhere;
}
.exit-sheet-flag {
  font-size: 18px;
  line-height: 1;
}
.exit-sheet-carrier {
  margin: 0;
  max-width: 100%;
  color: var(--text-3);
  font-size: var(--type-footnote);
  overflow-wrap: anywhere;
}
.exit-sheet-chips {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 6px;
  margin-top: 2px;
}
.exit-sheet-chip {
  padding: 2px 9px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  color: var(--text-2);
  font-size: var(--type-caption);
  font-weight: 560;
}
.exit-sheet-chip.risk-low {
  background: var(--good-soft);
  color: var(--good-ink);
}
.exit-sheet-chip.risk-medium {
  background: var(--fair-soft);
  color: var(--fair-ink);
}
.exit-sheet-chip.risk-high {
  background: var(--poor-soft);
  color: var(--poor-ink);
}
.exit-sheet-stale {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  margin: 4px 0 0;
  padding: 4px 10px;
  border-radius: var(--radius-pill);
  background: var(--fair-soft);
  border: 1px solid color-mix(in srgb, var(--fair) 26%, transparent);
  color: var(--fair-ink);
  font-size: var(--type-caption);
  font-weight: 580;
}
.exit-sheet-meta {
  margin: 2px 0 0;
  max-width: 100%;
  color: var(--text-3);
  font-size: var(--type-caption);
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.exit-sheet-next {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px;
}
.exit-sheet-loading {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  min-height: 120px;
  color: var(--text-3);
}
.exit-sheet-error {
  display: flex;
  align-items: center;
  gap: 5px;
  margin: 0;
}
.exit-sheet-offline {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--space-3);
  padding: var(--space-4) 0 var(--space-2);
  text-align: center;
}
.exit-sheet-offline-icon {
  display: grid;
  place-items: center;
  width: 48px;
  height: 48px;
  border-radius: 14px;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--accent-ink);
}
.exit-sheet-offline-text {
  margin: 0;
  color: var(--text-2);
}
</style>
