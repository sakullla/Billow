<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed, inject, onBeforeUnmount, ref } from 'vue'
import { STORE, type DnsHistoryItem } from '../lib/store'
import { DNS_QUERY_TYPES, isValidDnsName, type DnsQueryResult, type DnsQueryType } from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import SelectField from './SelectField.vue'

/**
 * Resolves one name through the kernel's live DNS config (R31, R8). The dialog
 * opens while the kernel is down so the reason is visible; only the query
 * button is disabled then.
 */
const props = defineProps<{
  running: boolean
  query: (name: string, qtype: DnsQueryType) => Promise<DnsQueryResult>
  /** Phones pick the record type from a bottom sheet. */
  compact?: boolean
}>()
const emit = defineEmits<{ close: []; testRule: [target: string] }>()
const store = inject(STORE, null)

const MAX_LOCAL_HISTORY = 20
const localHistory = ref<DnsHistoryItem[]>([])
const name = ref('')
const qtype = ref<DnsQueryType>('A')
const pending = ref(false)
const inputError = ref<string | null>(null)
const result = ref<DnsQueryResult | null>(null)
const failure = ref<string | null>(null)
const copied = ref(false)
const input = ref<HTMLInputElement | null>(null)
let generation = 0
let copyTimer: ReturnType<typeof setTimeout> | null = null

const typeOptions = DNS_QUERY_TYPES.map((type) => ({ value: type, label: type }))
const blockedReason = computed(() => (props.running ? null : tr('内核没有运行，连接后才能查询')))
const canQuery = computed(() => props.running && !pending.value)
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
  const fromResult = result.value?.name?.trim().replace(/\.$/, '')
  if (fromResult) return fromResult
  const raw = name.value.trim().replace(/\.$/, '')
  return raw && isValidDnsName(raw) ? raw : ''
})

function formatResultText(res: DnsQueryResult): string {
  const target = res.name || name.value.trim()
  const type = res.qtype || qtype.value
  const statusPart = res.status !== null && res.status !== 0 ? ` · RCODE ${res.status}` : ''
  const lines = [`${target} (${type}) · ${res.elapsed_ms} ms${statusPart}`]
  if (res.answers.length) {
    for (const answer of res.answers) {
      lines.push(`${answer.type}\t${answer.value}\tTTL ${answer.ttl}s`)
    }
  } else if (res.error) {
    lines.push(res.error)
  }
  return lines.join('\n')
}

async function copyResults() {
  if (!result.value) return
  const text = formatResultText(result.value)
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
    const answer = await props.query(text, qtype.value)
    if (ticket !== generation) return
    result.value = answer
  } catch (error) {
    if (ticket !== generation) return
    result.value = null
    failure.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (ticket === generation) pending.value = false
  }
}

function setType(value: string | number) {
  qtype.value = String(value) as DnsQueryType
}

onBeforeUnmount(() => {
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = null
  }
})
</script>

<template>
  <Modal :title="tr('DNS 查询')" :subtitle="tr('使用内核当前生效的 DNS 配置解析')" :initial-focus="() => input" @close="emit('close')">
    <form class="dns-query" data-testid="dns-query-form" @submit.prevent="submit">
      <div class="dns-query-row">
        <input
          ref="input"
          v-model="name"
          class="input mono grow"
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
        <SelectField
          :model-value="qtype"
          :options="typeOptions"
          :sheet="compact"
          size="sm"
          :label="tr('记录类型')"
          data-testid="dns-query-type"
          @update:model-value="setType"
        />
        <button type="submit" class="btn primary sm" :disabled="!canQuery" data-testid="dns-query-submit">
          <Icon name="search" :size="14" />{{ pending ? tr('查询中') : tr('查询') }}
        </button>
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
        <span class="muted small">{{ tr('最近查询') }}</span>
        <button type="button" class="link-btn small" data-testid="dns-history-clear" @click="clearHistory">
          {{ tr('清空历史') }}
        </button>
      </div>
      <div class="dns-history-list" data-testid="dns-history-list">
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
    </section>

    <div v-if="failure" class="field-error small" role="alert" data-testid="dns-query-error">
      <Icon name="alert" :size="13" /> {{ failure }}
    </div>
    <section v-else-if="result" class="dns-query-result" aria-live="polite" data-testid="dns-query-result">
      <div class="dns-result-bar">
        <p class="muted small mono grow" data-testid="dns-query-meta">
          {{ result.name || name.trim() }} · {{ result.qtype || qtype }} {{ tr('· 耗时') }} {{ result.elapsed_ms }} ms<template v-if="result.status !== null && result.status !== 0"> {{ tr('· 状态码') }} {{ result.status }}</template>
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

.dns-history-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.dns-history-chip {
  max-width: 100%;
  gap: 5px;
}

.dns-history-type {
  font-size: 11px;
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

.dns-query-table {
  width: 100%;
  border-collapse: collapse;
}

.dns-query-table th,
.dns-query-table td {
  padding: 6px 8px;
  text-align: left;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}

.dns-query-table th {
  font-weight: 500;
  color: var(--muted);
}

.dns-query-table .num {
  text-align: right;
  white-space: nowrap;
}

.dns-query-table .value {
  word-break: break-all;
}
</style>
