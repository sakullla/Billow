<script setup lang="ts">import { locale, tr } from '../lib/i18n'

import { computed, inject, onBeforeUnmount, ref, watch } from 'vue'
import { STORE, type DnsHistoryItem } from '../lib/store'
import {
  DNS_QUERY_TYPES,
  isValidDnsName,
  type DnsCompareResult,
  type DnsQueryResult,
  type DnsQueryType,
} from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField from './SelectField.vue'

/**
 * Resolves one name through the kernel's live DNS config (R31, R7, R8), or
 * compares direct vs proxy DNS side by side. The dialog opens while the kernel
 * is down so the reason is visible; only single-mode queries are disabled then.
 */
const props = withDefaults(
  defineProps<{
    running: boolean
    query: (name: string, qtype: DnsQueryType) => Promise<DnsQueryResult>
    compare?: (name: string, qtype: DnsQueryType, directServer?: string | null) => Promise<DnsCompareResult>
    open?: boolean
    /** Optional prefilled domain (also reads `store.dnsQueryPrefill` when opened cross-page). */
    initialName?: string | null
    /** Phones pick the record type from a bottom sheet and wrap controls cleanly. */
    compact?: boolean
  }>(),
  { open: true },
)
const emit = defineEmits<{ close: []; testRule: [target: string] }>()
const store = inject(STORE, null)
const bi = (zh: string, en: string) => (locale.value === 'en' ? en : zh)

const DNS_RCODES: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
}

function rcodeName(status: number | null): string | null {
  if (status === null) return null
  return DNS_RCODES[status] ?? null
}

function formatStatusMeta(status: number): string {
  const label = rcodeName(status)
  return label ? `${status} (${label})` : String(status)
}

type QueryMode = 'single' | 'compare'
const MAX_LOCAL_HISTORY = 20
const localHistory = ref<DnsHistoryItem[]>([])
const mode = ref<QueryMode>('single')
const name = ref('')
const qtype = ref<DnsQueryType>('A')
const directServer = ref('')
const pending = ref(false)
const inputError = ref<string | null>(null)
const result = ref<DnsQueryResult | null>(null)
const compareResult = ref<DnsCompareResult | null>(null)
const failure = ref<string | null>(null)
const copied = ref(false)
const historyOpen = ref(!props.compact)
const input = ref<HTMLInputElement | null>(null)
let generation = 0
let copyTimer: ReturnType<typeof setTimeout> | null = null

const compareFn = computed(() => props.compare ?? store?.dnsCompareQuery ?? null)
const modeOptions = computed<{ id: QueryMode; label: string }[]>(() => [
  { id: 'single', label: tr('单路查询') },
  { id: 'compare', label: tr('直连 vs 代理对照') },
])

const prefillSource = computed(() => {
  const raw = props.initialName ?? store?.dnsQueryPrefill.value ?? ''
  return raw.trim()
})

function resetTransientState() {
  generation += 1
  pending.value = false
  inputError.value = null
  result.value = null
  compareResult.value = null
  failure.value = null
  copied.value = false
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = null
  }
}

watch(
  [() => props.open, prefillSource],
  ([open, prefill], prev) => {
    if (!open) {
      if (prev?.[0]) {
        resetTransientState()
        name.value = ''
      }
      return
    }
    if (prefill) {
      name.value = prefill
      inputError.value = null
    }
  },
  { immediate: true },
)

const typeOptions = DNS_QUERY_TYPES.map((type) => ({ value: type, label: type }))
const blockedReason = computed(() => {
  if (mode.value === 'compare') return null
  return props.running ? null : tr('内核没有运行，连接后才能查询')
})
const canQuery = computed(() => {
  if (pending.value) return false
  if (mode.value === 'compare') return Boolean(compareFn.value)
  return props.running
})
const history = computed<DnsHistoryItem[]>(() =>
  store ? store.dnsQueryHistory.value : localHistory.value,
)

function recordHistory(queryName: string, queryType: DnsQueryType) {
  if (store) {
    store.recordDnsHistory(queryName, queryType)
    return
  }
  const cleaned = queryName.trim().replace(/\.$/, '')
  if (!cleaned) return
  const key = `${cleaned.toLowerCase()}|${queryType}`
  const filtered = localHistory.value.filter(
    (item) => `${item.name.toLowerCase()}|${item.qtype}` !== key,
  )
  localHistory.value = [{ name: cleaned, qtype: queryType, time_ms: Date.now() }, ...filtered].slice(
    0,
    MAX_LOCAL_HISTORY,
  )
}

function clearHistory() {
  if (store) store.clearDnsHistory()
  else localHistory.value = []
}

function applyHistory(item: DnsHistoryItem) {
  name.value = item.name
  qtype.value = item.qtype
  inputError.value = null
  if (canQuery.value) void submit()
}

const ruleTestTarget = computed(() => {
  const fromCompare = compareResult.value?.name?.trim().replace(/\.$/, '')
  if (mode.value === 'compare' && fromCompare) return fromCompare
  const fromResult = result.value?.name?.trim().replace(/\.$/, '')
  if (fromResult) return fromResult
  const raw = name.value.trim().replace(/\.$/, '')
  return raw && isValidDnsName(raw) ? raw : ''
})

const directAnswerValues = computed(
  () => new Set((compareResult.value?.direct.answers ?? []).map((item) => item.value.toLowerCase())),
)
const proxyAnswerValues = computed(
  () => new Set((compareResult.value?.proxy.answers ?? []).map((item) => item.value.toLowerCase())),
)

function isDirectAnswerDiff(value: string): boolean {
  if (!compareResult.value?.differs) return false
  return !proxyAnswerValues.value.has(value.toLowerCase())
}

function isProxyAnswerDiff(value: string): boolean {
  if (!compareResult.value?.differs) return false
  return !directAnswerValues.value.has(value.toLowerCase())
}

function formatCompareText(res: DnsCompareResult): string {
  const lines = [
    `${res.name || name.value.trim()} (${res.qtype || qtype.value}) · ${res.differs ? tr('存在差异') : tr('结果一致')}${res.fake_ip_detected ? ` · ${tr('命中 FakeIP')}` : ''}`,
    `[${tr('直连解析')} · ${res.direct_server}]`,
    formatResultText(res.direct),
    `[${tr('代理 / 内核解析')}]`,
    formatResultText(res.proxy),
  ]
  return lines.join('\n')
}

function formatResultText(res: DnsQueryResult): string {
  const target = res.name || name.value.trim()
  const type = res.qtype || qtype.value
  const statusPart = res.status !== null && res.status !== 0 ? ` · RCODE ${formatStatusMeta(res.status)}` : ''
  const lines = [`${target} (${type}) · ${res.elapsed_ms} ms${statusPart}`]
  if (res.answers.length) {
    for (const answer of res.answers) {
      lines.push(`${answer.type}\t${answer.value}\tTTL ${answer.ttl}s`)
    }
  } else if (res.error) {
    lines.push(res.error)
  } else if (res.status === null || res.status === 0) {
    lines.push(tr('查询成功（NOERROR），但没有返回 {0} 记录。', { 0: type }))
  }
  return lines.join('\n')
}

async function copyResults() {
  const text =
    mode.value === 'compare' && compareResult.value
      ? formatCompareText(compareResult.value)
      : result.value
        ? formatResultText(result.value)
        : null
  if (!text) return
  let ok = false
  if (store) {
    ok = await store.copyText(text, tr('已复制 DNS 解析结果'))
  } else {
    try {
      await navigator.clipboard?.writeText(text)
      ok = true
    } catch {
      ok = false
    }
  }
  if (ok) {
    copied.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copied.value = false
    }, 1800)
  }
}

function testInRules() {
  const target = ruleTestTarget.value
  if (!target) return
  emit('testRule', target)
  if (store) store.openRuleMatch({ target })
  emit('close')
}

function onInput() {
  inputError.value = null
}

async function submit() {
  if (!canQuery.value) return
  const text = name.value.trim()
  if (!text) {
    inputError.value = tr('请输入域名')
    return
  }
  if (!isValidDnsName(text)) {
    inputError.value = tr('域名格式无效，例如 example.com')
    return
  }
  inputError.value = null
  failure.value = null
  copied.value = false
  pending.value = true
  recordHistory(text, qtype.value)
  const ticket = ++generation
  try {
    if (mode.value === 'compare' && compareFn.value) {
      const answer = await compareFn.value(text, qtype.value, directServer.value.trim() || null)
      if (ticket !== generation) return
      compareResult.value = answer
      result.value = null
    } else {
      const answer = await props.query(text, qtype.value)
      if (ticket !== generation) return
      result.value = answer
      compareResult.value = null
    }
  } catch (error) {
    if (ticket !== generation) return
    result.value = null
    compareResult.value = null
    failure.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (ticket === generation) pending.value = false
  }
}

function setType(value: string | number) {
  qtype.value = String(value) as DnsQueryType
}

/** Guard auto-focus on touch/coarse pointers so mobile soft keyboard does not auto-pop. */
function initialFocusTarget(): HTMLElement | null {
  if (typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches) {
    return null
  }
  return input.value
}

onBeforeUnmount(() => {
  generation += 1
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = null
  }
})
</script>

<template>
  <Modal :open="open" :title="tr('DNS 查询')" :subtitle="tr('使用内核当前生效的 DNS 配置解析')" :wide="mode === 'compare'" :initial-focus="initialFocusTarget" @close="emit('close')">
    <form class="dns-query" data-testid="dns-query-form" @submit.prevent="submit">
      <Segmented
        v-if="compareFn"
        v-model="mode"
        :options="modeOptions"
        size="sm"
        block
        :label="bi('查询模式', 'Query mode')"
        data-testid="dns-query-mode"
      />
      <div class="dns-query-row" :class="{ compact }">
        <input
          ref="input"
          v-model="name"
          class="input mono grow dns-query-input"
          type="text"
          placeholder="example.com"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          enterkeyhint="search"
          :aria-label="tr('域名')"
          :aria-invalid="inputError ? 'true' : undefined"
          data-testid="dns-query-name"
          @input="onInput"
        />
        <div class="dns-query-controls">
          <SelectField
            class="dns-query-type"
            :model-value="qtype"
            :options="typeOptions"
            :sheet="compact"
            size="sm"
            :label="tr('记录类型')"
            data-testid="dns-query-type"
            @update:model-value="setType"
          />
          <button type="submit" class="btn primary sm dns-query-submit" :disabled="!canQuery" data-testid="dns-query-submit">
            <Icon name="search" :size="14" />{{ pending ? tr('查询中') : tr('查询') }}
          </button>
        </div>
      </div>
      <div v-if="mode === 'compare' && compareFn" class="dns-compare-upstream">
        <input
          v-model="directServer"
          class="input sm mono grow"
          type="text"
          spellcheck="false"
          autocomplete="off"
          :placeholder="tr('直连上游（可选）') + ' · 223.5.5.5:53 / https://dns.alidns.com/dns-query'"
          :aria-label="tr('直连上游（可选）')"
          data-testid="dns-direct-server"
        />
      </div>
      <p v-if="blockedReason" class="muted small" role="status" data-testid="dns-query-blocked">
        <Icon name="info" :size="13" /> {{ blockedReason }}
      </p>
      <p v-if="inputError" class="field-error small" role="alert" data-testid="dns-query-input-error">
        <Icon name="alert" :size="13" /> {{ inputError }}
      </p>
    </form>

    <section v-if="history.length" class="dns-history" data-testid="dns-history">
      <div class="dns-history-head">
        <button
          type="button"
          class="dns-history-toggle muted small"
          :aria-expanded="historyOpen"
          data-testid="dns-history-toggle"
          @click="historyOpen = !historyOpen"
        >
          <Icon :name="historyOpen ? 'chevron-down' : 'chevron-right'" :size="13" />
          <span>{{ tr('最近查询历史') }}</span>
          <span class="dns-history-count mono">{{ history.length }}</span>
        </button>
        <button type="button" class="link-btn small" data-testid="dns-history-clear" @click="clearHistory">
          {{ tr('清空历史') }}
        </button>
      </div>
      <div v-if="historyOpen" class="dns-history-list" data-testid="dns-history-list">
        <button
          v-for="item in history"
          :key="`${item.name}|${item.qtype}`"
          type="button"
          class="chip dns-history-chip"
          data-testid="dns-history-item"
          @click="applyHistory(item)"
        >
          <span class="mono">{{ item.name }}</span>
          <span class="dns-history-type mono muted">{{ item.qtype }}</span>
        </button>
      </div>
      <p v-if="historyOpen" class="muted small dns-history-note">{{ tr('会话历史仅存于内存，重启后自动清空') }}</p>
    </section>

    <div v-if="failure" class="field-error small" role="alert" data-testid="dns-query-error">
      <Icon name="alert" :size="13" /> {{ failure }}
    </div>
    <section
      v-else-if="mode === 'compare' && compareResult"
      class="dns-query-result"
      aria-live="polite"
      data-testid="dns-compare-result"
    >
      <div class="dns-result-bar">
        <div class="dns-compare-badges">
          <span class="muted small mono">{{ compareResult.name || name.trim() }} · {{ compareResult.qtype || qtype }}</span>
          <span
            v-if="compareResult.differs"
            class="tag warn sm"
            data-testid="dns-compare-differs"
          >{{ tr('存在差异') }}</span>
          <span
            v-else
            class="tag ok sm"
            data-testid="dns-compare-consistent"
          >{{ tr('结果一致') }}</span>
          <span
            v-if="compareResult.fake_ip_detected"
            class="tag accent sm"
            data-testid="dns-compare-fakeip"
          >{{ tr('命中 FakeIP') }}</span>
        </div>
        <div class="dns-result-actions">
          <button
            type="button"
            class="btn ghost sm"
            data-testid="dns-query-copy"
            @click="copyResults"
          >
            <Icon :name="copied ? 'check' : 'copy'" :size="13" />{{ tr('复制结果') }}
          </button>
          <button
            v-if="ruleTestTarget"
            type="button"
            class="btn ghost sm"
            data-testid="dns-query-test-rule"
            @click="testInRules"
          >
            <Icon name="route" :size="13" />{{ tr('在规则页测试') }}
          </button>
        </div>
      </div>

      <div class="dns-compare-grid" :class="{ compact }">
        <div class="dns-compare-pane" data-testid="dns-compare-direct">
          <header class="dns-compare-pane-head">
            <strong class="small">{{ tr('直连解析') }}</strong>
            <span class="muted small mono ellipsis" :title="compareResult.direct_server">{{ compareResult.direct_server }}</span>
            <span class="muted small mono dns-compare-ms">{{ compareResult.direct.elapsed_ms }} ms</span>
          </header>
          <p v-if="compareResult.direct.error" class="field-error small" role="alert">
            <Icon name="alert" :size="13" /> {{ compareResult.direct.error }}
          </p>
          <table v-else-if="compareResult.direct.answers.length" class="dns-query-table small">
            <thead>
              <tr>
                <th>{{ tr('类型') }}</th>
                <th>{{ tr('值') }}</th>
                <th class="num">TTL</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="(answer, index) in compareResult.direct.answers"
                :key="index"
                :class="{ 'is-diff': isDirectAnswerDiff(answer.value) }"
                data-testid="dns-compare-direct-answer"
              >
                <td class="mono">{{ answer.type }}</td>
                <td class="mono value">{{ answer.value }}</td>
                <td class="mono num">{{ answer.ttl }} {{ tr('秒') }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else class="dns-query-empty muted small">
            <Icon name="info" :size="13" />
            <span>{{ tr('查询成功（NOERROR），但没有返回 {0} 记录。', { 0: compareResult.qtype || qtype }) }}</span>
          </p>
        </div>

        <div class="dns-compare-pane" data-testid="dns-compare-proxy">
          <header class="dns-compare-pane-head">
            <strong class="small">{{ tr('代理 / 内核解析') }}</strong>
            <span class="muted small mono dns-compare-ms">{{ compareResult.proxy.elapsed_ms }} ms</span>
          </header>
          <p v-if="compareResult.proxy.error" class="field-error small" role="alert">
            <Icon name="alert" :size="13" /> {{ compareResult.proxy.error }}
          </p>
          <table v-else-if="compareResult.proxy.answers.length" class="dns-query-table small">
            <thead>
              <tr>
                <th>{{ tr('类型') }}</th>
                <th>{{ tr('值') }}</th>
                <th class="num">TTL</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="(answer, index) in compareResult.proxy.answers"
                :key="index"
                :class="{ 'is-diff': isProxyAnswerDiff(answer.value) }"
                data-testid="dns-compare-proxy-answer"
              >
                <td class="mono">{{ answer.type }}</td>
                <td class="mono value">{{ answer.value }}</td>
                <td class="mono num">{{ answer.ttl }} {{ tr('秒') }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else class="dns-query-empty muted small">
            <Icon name="info" :size="13" />
            <span>{{ tr('查询成功（NOERROR），但没有返回 {0} 记录。', { 0: compareResult.qtype || qtype }) }}</span>
          </p>
        </div>
      </div>
    </section>
    <section v-else-if="result" class="dns-query-result" aria-live="polite" data-testid="dns-query-result">
      <div class="dns-result-bar">
        <p class="muted small mono grow" data-testid="dns-query-meta">
          {{ result.name || name.trim() }} · {{ result.qtype || qtype }} {{ tr('· 耗时') }} {{ result.elapsed_ms }} ms<template v-if="result.status !== null && result.status !== 0"> {{ tr('· 状态码') }} {{ formatStatusMeta(result.status) }}</template>
        </p>
        <div class="dns-result-actions">
          <button
            type="button"
            class="btn ghost sm"
            data-testid="dns-query-copy"
            @click="copyResults"
          >
            <Icon :name="copied ? 'check' : 'copy'" :size="13" />{{ tr('复制结果') }}
          </button>
          <button
            v-if="ruleTestTarget"
            type="button"
            class="btn ghost sm"
            data-testid="dns-query-test-rule"
            @click="testInRules"
          >
            <Icon name="route" :size="13" />{{ tr('在规则页测试') }}
          </button>
        </div>
      </div>
      <p v-if="result.error" class="field-error small" role="alert" data-testid="dns-query-error">
        <Icon name="alert" :size="13" /> {{ result.error }}
      </p>
      <table v-if="result.answers.length" class="dns-query-table small">
        <thead>
          <tr>
            <th>{{ tr('类型') }}</th>
            <th>{{ tr('值') }}</th>
            <th class="num">TTL</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(answer, index) in result.answers" :key="index" data-testid="dns-query-answer">
            <td class="mono">{{ answer.type }}</td>
            <td class="mono value">{{ answer.value }}</td>
            <td class="mono num">{{ answer.ttl }} {{ tr('秒') }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="!result.error" class="dns-query-empty muted small" data-testid="dns-query-empty">
        <Icon name="info" :size="14" />
        <span>
          {{
            result.status === null || result.status === 0
              ? tr('查询成功（NOERROR），但没有返回 {0} 记录。', { 0: result.qtype || qtype })
              : tr('未返回记录（{0}）。', { 0: formatStatusMeta(result.status) })
          }}
        </span>
      </p>
    </section>
  </Modal>
</template>

<style scoped>
.dns-query {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.dns-query-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.dns-query-controls {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex: none;
}

.dns-query-row.compact {
  flex-wrap: wrap;
}

.dns-query-row.compact .dns-query-input {
  flex: 1 1 100%;
  width: 100%;
}

.dns-query-row.compact .dns-query-controls {
  display: grid;
  grid-template-columns: minmax(108px, 1fr) minmax(0, 1.35fr);
  align-items: stretch;
  width: 100%;
}

.dns-query-row.compact .dns-query-controls :deep(.select-trigger),
.dns-query-row.compact .dns-query-submit {
  width: 100%;
  min-width: 0;
}

.dns-query-row.compact .dns-query-submit {
  justify-content: center;
}

@media (max-width: 560px) {
  .dns-query-row {
    flex-wrap: wrap;
  }
  .dns-query-row .dns-query-input {
    flex: 1 1 100%;
    width: 100%;
  }
  .dns-query-row .dns-query-controls {
    display: grid;
    grid-template-columns: minmax(108px, 1fr) minmax(0, 1.35fr);
    align-items: stretch;
    width: 100%;
  }
  .dns-query-row .dns-query-controls :deep(.select-trigger),
  .dns-query-row .dns-query-submit {
    width: 100%;
    min-width: 0;
  }
  .dns-query-row .dns-query-submit {
    justify-content: center;
  }
}

.dns-query-row .input {
  min-width: 0;
}

.dns-history {
  margin-top: 10px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dns-history-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.dns-history-toggle {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 4px;
  margin-left: -4px;
  border-radius: 6px;
  transition: color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

.dns-history-toggle:hover {
  color: var(--text);
  background: var(--hover);
}

.dns-history-count {
  padding: 0 5px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
  color: var(--text-3);
  font-size: max(var(--font-min), 11px);
}

.dns-history-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  max-height: 120px;
  overflow-y: auto;
  overscroll-behavior: contain;
}

.dns-history-chip {
  max-width: 100%;
  gap: 5px;
}

.dns-history-type {
  font-size: max(var(--font-min), 11px);
}

.dns-query-result {
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dns-result-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px 10px;
}

.dns-result-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.dns-query-empty {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin: 4px 0 0;
  padding: 11px 13px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
  box-shadow: var(--card-highlight);
}

.dns-query-table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-control);
  background: var(--surface-2);
  overflow: hidden;
  font-variant-numeric: tabular-nums;
}

.dns-query-table th,
.dns-query-table td {
  padding: 7px 10px;
  text-align: left;
  border-bottom: 1px solid var(--separator);
  vertical-align: top;
}

.dns-query-table tbody tr:last-child td {
  border-bottom: 0;
}

.dns-query-table th {
  font-weight: 600;
  font-size: var(--text-xs);
  letter-spacing: 0.02em;
  color: var(--text-3);
  background: var(--surface-tint);
}

.dns-query-table .num {
  text-align: right;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.dns-query-table .value {
  word-break: break-all;
}

.dns-query-table tr.is-diff td {
  background: var(--fair-soft);
}

.dns-compare-upstream {
  display: flex;
  align-items: center;
  gap: 8px;
}

.dns-history-note {
  margin: 0;
  font-size: max(var(--font-min), 11px);
}

.dns-compare-badges {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.dns-compare-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.dns-compare-grid.compact {
  grid-template-columns: minmax(0, 1fr);
}

@media (max-width: 640px) {
  .dns-compare-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.dns-compare-pane {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
  min-width: 0;
}

.dns-compare-pane-head {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.dns-compare-ms {
  margin-left: auto;
  flex: none;
}
</style>
