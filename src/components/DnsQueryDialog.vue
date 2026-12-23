<script setup lang="ts">
import { computed, inject, onBeforeUnmount, ref, watch } from 'vue'
import { tr } from '../lib/i18n'
import { STORE, type DnsHistoryItem } from '../lib/store'
import {
  DNS_ADDRESS_PAIR,
  DNS_QUERY_TYPES,
  dnsChoiceTypes,
  parseDnsInput,
  type DnsCompareResult,
  type DnsQueryChoice,
  type DnsQueryResult,
  type DnsQueryType,
} from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import ConnectButton from './network-check/ConnectButton.vue'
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

const DNS_RCODES: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
}

function formatStatusMeta(status: number): string {
  const label = DNS_RCODES[status]
  return label ? `${status} (${label})` : String(status)
}

type QueryMode = 'single' | 'compare'
/** One record type of the last query. A and AAAA asked together are two, so either can fail alone. */
interface Entry {
  qtype: DnsQueryType
  single: DnsQueryResult | null
  compare: DnsCompareResult | null
  failure: string | null
}

const MAX_LOCAL_HISTORY = 20
const COMMON_NAMES = ['google.com', 'github.com', 'youtube.com', 'baidu.com']
const localHistory = ref<DnsHistoryItem[]>([])
const mode = ref<QueryMode>('single')
const name = ref('')
const qtype = ref<DnsQueryChoice>('A')
const directServer = ref('')
const pending = ref(false)
const cancelled = ref(false)
const inputError = ref<string | null>(null)
const entries = ref<Entry[]>([])
/** The name the shown results belong to; the field may already hold another one. */
const queriedName = ref('')
const copied = ref('')
/** `null` until the user folds or unfolds it: phones fold it once there is a result to show. */
const historyChoice = ref<boolean | null>(null)
const historyOpen = computed(() => historyChoice.value ?? !(props.compact && entries.value.length))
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
  cancelled.value = false
  inputError.value = null
  entries.value = []
  copied.value = ''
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

const choiceLabel = (choice: DnsQueryChoice) => (choice === DNS_ADDRESS_PAIR ? 'A + AAAA' : choice)
const typeOptions = ['A', 'AAAA', DNS_ADDRESS_PAIR, ...DNS_QUERY_TYPES.filter((type) => type !== 'A' && type !== 'AAAA')].map(
  (type) => ({ value: type, label: choiceLabel(type as DnsQueryChoice) }),
)
const blockedReason = computed(() => {
  if (mode.value === 'compare') return null
  return props.running ? null : tr('内核没有运行，连接后才能查询')
})
const available = computed(() => (mode.value === 'compare' ? Boolean(compareFn.value) : props.running))
const history = computed<DnsHistoryItem[]>(() =>
  store ? store.dnsQueryHistory.value : localHistory.value,
)

function recordHistory(queryName: string, choice: DnsQueryChoice) {
  if (store) {
    store.recordDnsHistory(queryName, choice)
    return
  }
  const key = `${queryName.toLowerCase()}|${choice}`
  const rest = localHistory.value.filter((item) => `${item.name.toLowerCase()}|${item.qtype}` !== key)
  localHistory.value = [{ name: queryName, qtype: choice, time_ms: Date.now() }, ...rest].slice(0, MAX_LOCAL_HISTORY)
}

function clearHistory() {
  if (store) store.clearDnsHistory()
  else localHistory.value = []
}

function applyHistory(item: Pick<DnsHistoryItem, 'name' | 'qtype'>) {
  name.value = item.name
  qtype.value = item.qtype
  inputError.value = null
  if (available.value) void run()
}

async function run() {
  if (!available.value) return
  const parsed = parseDnsInput(name.value)
  if (parsed.problem) {
    inputError.value = {
      empty: tr('请输入域名'),
      ip: tr('这是 IP 地址，请输入域名'),
      invalid: tr('域名格式无效，例如 example.com'),
    }[parsed.problem]
    return
  }
  const target = parsed.name
  name.value = target
  queriedName.value = target
  inputError.value = null
  cancelled.value = false
  entries.value = []
  pending.value = true
  recordHistory(target, qtype.value)
  const ticket = ++generation
  const compare = mode.value === 'compare' ? compareFn.value : null
  const server = directServer.value.trim() || null
  const done = await Promise.all(
    dnsChoiceTypes(qtype.value).map(async (type): Promise<Entry> => {
      const entry: Entry = { qtype: type, single: null, compare: null, failure: null }
      try {
        if (compare) entry.compare = await compare(target, type, server)
        else entry.single = await props.query(target, type)
      } catch (error) {
        entry.failure = error instanceof Error ? error.message : String(error)
      }
      return entry
    }),
  )
  if (ticket !== generation) return
  entries.value = done
  pending.value = false
}

function submit() {
  if (!pending.value) void run()
}

function cancel() {
  generation += 1
  pending.value = false
  cancelled.value = true
}

/** A new type or mode answers right away when a usable name is already there. */
function rerun() {
  entries.value = []
  if (pending.value) cancel()
  cancelled.value = false
  if (!parseDnsInput(name.value).problem) void run()
}

function setType(value: string | number) {
  if (value === qtype.value) return
  qtype.value = String(value) as DnsQueryChoice
  rerun()
}

watch(mode, rerun)

// ── Results ──

interface Pane {
  id: 'single' | 'direct' | 'proxy'
  title: string
  server: string
  result: DnsQueryResult
}

function panesOf(entry: Entry): Pane[] {
  if (entry.compare) {
    return [
      { id: 'direct', title: tr('直连解析'), server: entry.compare.direct_server, result: entry.compare.direct },
      { id: 'proxy', title: tr('代理 / 内核解析'), server: '', result: entry.compare.proxy },
    ]
  }
  return entry.single ? [{ id: 'single', title: '', server: '', result: entry.single }] : []
}

const answerTestId = (pane: Pane) => (pane.id === 'single' ? 'dns-query-answer' : `dns-compare-${pane.id}-answer`)
const noRecords = (result: DnsQueryResult) => !result.answers.length && (result.status === 0 || (result.status === null && !result.error))

function isDiff(entry: Entry, pane: Pane, value: string): boolean {
  if (!entry.compare?.differs) return false
  const other = pane.id === 'direct' ? entry.compare.proxy : entry.compare.direct
  return !other.answers.some((answer) => answer.value.toLowerCase() === value.toLowerCase())
}

/** 198.18.0.0/15 is the block kernels hand FakeIP addresses out of. */
function hitsFakeIp(entry: Entry): boolean {
  if (entry.compare) return entry.compare.fake_ip_detected
  return Boolean(entry.single?.answers.some((answer) => answer.type === 'A' && /^198\.1[89]\./.test(answer.value)))
}

type Side = 'answers' | 'empty' | 'missing' | 'failed'

/** Whether a side answered at all: an empty answer and NXDOMAIN (3) are answers, a refusal or a timeout is not. */
function sideOf(result: DnsQueryResult): Side {
  if (result.answers.length) return 'answers'
  if (result.status === 3) return 'missing'
  return noRecords(result) ? 'empty' : 'failed'
}

/** Two sides without records count as equal in the backend, also when one or both never answered. */
function compareVerdict(result: DnsCompareResult): { tone: string; label: string; testid: string } {
  const sides = [sideOf(result.direct), sideOf(result.proxy)]
  if (sides.every((side) => side === 'failed')) return { tone: 'danger', label: tr('查询失败'), testid: 'dns-compare-failed' }
  if (result.differs) return { tone: 'warn', label: tr('存在差异'), testid: 'dns-compare-differs' }
  if (sides.includes('failed')) return { tone: 'warn', label: tr('无法对照'), testid: 'dns-compare-failed' }
  if (sides[0] !== sides[1]) return { tone: 'warn', label: tr('存在差异'), testid: 'dns-compare-differs' }
  return { tone: sides[0] === 'missing' ? '' : 'ok', label: tr('结果一致'), testid: 'dns-compare-consistent' }
}

function compareReason(result: DnsCompareResult): string {
  const sides = [sideOf(result.direct), sideOf(result.proxy)]
  const direct = sides[0] === 'answers'
  const proxy = sides[1] === 'answers'
  if (sides.every((side) => side === 'failed')) return tr('两边都查询失败')
  if (sides.every((side) => side === 'missing')) return tr('两边都返回域名不存在')
  if (sides[0] === 'failed') return proxy ? tr('直连侧查询失败，只有代理侧返回了记录') : tr('直连侧查询失败')
  if (sides[1] === 'failed') return direct ? tr('代理侧查询失败，只有直连侧返回了记录') : tr('代理侧查询失败')
  if (!direct && !proxy && sides[0] !== sides[1]) {
    return sides[0] === 'missing' ? tr('直连侧返回域名不存在，代理侧没有返回记录') : tr('代理侧返回域名不存在，直连侧没有返回记录')
  }
  if (!direct && !proxy) return tr('两边都没有返回记录')
  if (!direct) return tr('只有代理侧返回了记录')
  if (!proxy) return tr('只有直连侧返回了记录')
  if (result.fake_ip_detected) return tr('代理侧返回的是 FakeIP，地址不同属正常')
  if (result.differs) return tr('两边地址不同。CDN 会按网络分配地址，不一定异常')
  return tr('两边返回相同的记录')
}

const ruleTestTarget = computed(() => (entries.value.some((entry) => !entry.failure) ? queriedName.value : ''))

function formatResultText(res: DnsQueryResult, type: DnsQueryType): string {
  const statusPart = res.status !== null && res.status !== 0 ? ` · RCODE ${formatStatusMeta(res.status)}` : ''
  const lines = [`${res.name || queriedName.value} (${res.qtype || type}) · ${res.elapsed_ms} ms${statusPart}`]
  if (res.answers.length) {
    for (const answer of res.answers) lines.push(`${answer.type}\t${answer.value}\tTTL ${answer.ttl}s`)
  } else if (noRecords(res)) {
    lines.push(tr('查询成功（NOERROR），但没有返回 {0} 记录。', { 0: type }))
  } else if (res.error) {
    lines.push(tr(res.error))
  }
  return lines.join('\n')
}

function formatEntry(entry: Entry): string {
  if (entry.failure) return `${queriedName.value} (${entry.qtype}) · ${tr(entry.failure)}`
  if (entry.single) return formatResultText(entry.single, entry.qtype)
  const res = entry.compare!
  return [
    `${res.name || queriedName.value} (${entry.qtype}) · ${compareVerdict(res).label} · ${compareReason(res)}${res.fake_ip_detected ? ` · ${tr('命中 FakeIP')}` : ''}`,
    `[${tr('直连解析')} · ${res.direct_server}]`,
    formatResultText(res.direct, entry.qtype),
    `[${tr('代理 / 内核解析')}]`,
    formatResultText(res.proxy, entry.qtype),
  ].join('\n')
}

/** `key` names the button that turns into a check mark. */
async function copy(text: string, key: string, message: string) {
  let ok = false
  if (store) {
    ok = await store.copyText(text, message)
  } else {
    try {
      await navigator.clipboard?.writeText(text)
      ok = true
    } catch {
      ok = false
    }
  }
  if (!ok) return
  copied.value = key
  if (copyTimer) clearTimeout(copyTimer)
  copyTimer = setTimeout(() => {
    copied.value = ''
  }, 1800)
}

const copyResults = () => copy(entries.value.map(formatEntry).join('\n\n'), 'all', tr('已复制 DNS 解析结果'))

function testInRules() {
  const target = ruleTestTarget.value
  if (!target) return
  emit('testRule', target)
  if (store) store.openRuleMatch({ target })
  emit('close')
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
        :label="tr('查询模式')"
        data-testid="dns-query-mode"
      />
      <div class="dns-query-row" :class="{ compact }">
        <input
          ref="input"
          v-model="name"
          class="input mono grow dns-query-input"
          type="text"
          :placeholder="tr('域名或网址，例如 example.com')"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          enterkeyhint="search"
          :aria-label="tr('域名')"
          :aria-invalid="inputError ? 'true' : undefined"
          data-testid="dns-query-name"
          @input="inputError = null"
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
          <button type="submit" class="btn sm dns-query-submit" :class="{ primary: !blockedReason }" :disabled="!available || pending" data-testid="dns-query-submit">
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
          :placeholder="tr('直连上游（可选）') + ' · 223.5.5.5:53'"
          :aria-label="tr('直连上游（可选）')"
          data-testid="dns-direct-server"
        />
      </div>
      <div v-if="blockedReason" class="dns-blocked">
        <p class="muted small" role="status" data-testid="dns-query-blocked"><Icon name="info" :size="13" /> {{ blockedReason }}</p>
        <ConnectButton v-if="store" class="sm" data-testid="dns-query-connect" @leave="emit('close')" />
      </div>
      <p v-if="inputError" class="field-error small" role="alert" data-testid="dns-query-input-error">
        <Icon name="alert" :size="13" /> {{ inputError }}
      </p>
    </form>

    <p v-if="pending" class="dns-pending muted small" role="status" data-testid="dns-query-pending">
      <span class="spinner xs" aria-hidden="true" />{{ tr('查询中') }}
      <button type="button" class="link-btn" data-testid="dns-query-cancel" @click="cancel">{{ tr('取消') }}</button>
    </p>
    <p v-else-if="cancelled" class="dns-pending muted small" role="status" data-testid="dns-query-cancelled">{{ tr('已取消') }}</p>

    <div v-if="entries.length" class="dns-results" aria-live="polite">
      <div class="dns-result-bar">
        <span class="dns-result-name mono">{{ queriedName }}</span>
        <div class="dns-result-actions">
          <button type="button" class="btn ghost sm" data-testid="dns-query-copy" @click="copyResults">
            <Icon :name="copied === 'all' ? 'check' : 'copy'" :size="13" />{{ tr('复制结果') }}
          </button>
          <button v-if="ruleTestTarget" type="button" class="btn ghost sm" data-testid="dns-query-test-rule" @click="testInRules">
            <Icon name="route" :size="13" />{{ tr('在规则页测试') }}
          </button>
        </div>
      </div>

      <section
        v-for="entry in entries"
        :key="entry.qtype"
        class="dns-query-result"
        :data-qtype="entry.qtype"
        :data-testid="entry.failure ? 'dns-query-failed' : entry.compare ? 'dns-compare-result' : 'dns-query-result'"
      >
        <p v-if="entry.failure" class="field-error small" role="alert" data-testid="dns-query-error">
          <Icon name="alert" :size="13" /> {{ entry.qtype }} · {{ tr(entry.failure) }}
        </p>
        <div v-else-if="entry.compare" class="dns-conclusion">
          <span class="tag sm" :class="compareVerdict(entry.compare).tone" :data-testid="compareVerdict(entry.compare).testid">{{ compareVerdict(entry.compare).label }}</span>
          <span v-if="entry.compare.fake_ip_detected" class="tag accent sm" data-testid="dns-compare-fakeip">{{ tr('命中 FakeIP') }}</span>
          <span class="small">{{ entry.qtype }} · {{ compareReason(entry.compare) }}</span>
        </div>
        <p v-else-if="entry.single" class="muted small dns-meta" data-testid="dns-query-meta">
          {{ entry.qtype }} {{ tr('· 耗时') }} {{ entry.single.elapsed_ms }} ms<template v-if="entry.single.status !== null && entry.single.status !== 0"> {{ tr('· 状态码') }} {{ formatStatusMeta(entry.single.status) }}</template>
        </p>

        <div :class="{ 'dns-compare-grid': entry.compare, compact }">
          <div
            v-for="pane in panesOf(entry)"
            :key="pane.id"
            :class="{ 'dns-compare-pane': entry.compare }"
            :data-testid="entry.compare ? `dns-compare-${pane.id}` : undefined"
          >
            <header v-if="entry.compare" class="dns-compare-pane-head">
              <strong class="small">{{ pane.title }}</strong>
              <span v-if="pane.server" class="muted small mono ellipsis" :title="pane.server">{{ pane.server }}</span>
              <span class="muted small mono dns-compare-ms">{{ pane.result.elapsed_ms }} ms</span>
            </header>
            <table v-if="pane.result.answers.length" class="dns-query-table small">
              <thead>
                <tr>
                  <th>{{ tr('类型') }}</th>
                  <th>{{ tr('值') }}</th>
                  <th class="num">TTL</th>
                  <th><span class="sr-only">{{ tr('复制') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="(answer, index) in pane.result.answers"
                  :key="index"
                  :class="{ 'is-diff': isDiff(entry, pane, answer.value) }"
                  :data-testid="answerTestId(pane)"
                >
                  <td class="mono">{{ answer.type }}</td>
                  <td class="mono value">
                    {{ answer.value }}
                    <span v-if="isDiff(entry, pane, answer.value)" class="dns-only">{{ tr('仅此侧') }}</span>
                  </td>
                  <td class="mono num">{{ answer.ttl }} {{ tr('秒') }}</td>
                  <td class="dns-copy">
                    <button
                      type="button"
                      class="icon-btn"
                      :aria-label="`${tr('复制')} ${answer.value}`"
                      data-testid="dns-copy-value"
                      @click="copy(answer.value, `${entry.qtype}-${pane.id}-${index}`, tr('已复制'))"
                    >
                      <Icon :name="copied === `${entry.qtype}-${pane.id}-${index}` ? 'check' : 'copy'" :size="13" />
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
            <p v-else-if="pane.result.error && !noRecords(pane.result)" class="field-error small" role="alert" data-testid="dns-query-error">
              <Icon name="alert" :size="13" /> {{ tr(pane.result.error) }}
            </p>
            <p v-else class="dns-query-empty muted small" data-testid="dns-query-empty">
              <Icon name="info" :size="14" />
              <span>
                {{
                  noRecords(pane.result)
                    ? tr('查询成功（NOERROR），但没有返回 {0} 记录。', { 0: entry.qtype })
                    : tr('未返回记录（{0}）。', { 0: formatStatusMeta(pane.result.status ?? 0) })
                }}
              </span>
            </p>
          </div>
        </div>
        <p v-if="hitsFakeIp(entry)" class="muted small dns-note" data-testid="dns-fakeip-note">
          {{ tr('FakeIP 是内核分配的虚拟地址，连接时再按域名解析真实地址，属正常现象。') }}
        </p>
      </section>
    </div>

    <section v-if="history.length" class="dns-history" data-testid="dns-history">
      <div class="dns-history-head">
        <button
          type="button"
          class="dns-history-toggle muted small"
          :aria-expanded="historyOpen"
          data-testid="dns-history-toggle"
          @click="historyChoice = !historyOpen"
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
          <span class="mono ellipsis">{{ item.name }}</span>
          <span class="dns-history-type mono muted">{{ choiceLabel(item.qtype) }}</span>
        </button>
      </div>
      <p v-if="historyOpen" class="muted small dns-note">{{ tr('会话历史仅存于内存，重启后自动清空') }}</p>
    </section>
    <section v-else-if="!entries.length && !pending && available" class="dns-history" data-testid="dns-suggestions">
      <span class="muted small">{{ tr('常用域名') }}</span>
      <div class="dns-history-list">
        <button
          v-for="item in COMMON_NAMES"
          :key="item"
          type="button"
          class="chip dns-history-chip"
          data-testid="dns-suggestion"
          @click="applyHistory({ name: item, qtype })"
        ><span class="mono">{{ item }}</span></button>
      </div>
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

.dns-blocked {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
}

.dns-blocked p {
  margin: 0;
}

.dns-blocked .btn {
  flex: none;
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

.dns-history-head .link-btn {
  font-size: var(--text-sm);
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

.dns-results {
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.dns-result-name {
  min-width: 0;
  font-weight: 600;
  overflow-wrap: anywhere;
}

.dns-pending {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 12px 0 0;
}

.dns-conclusion {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.dns-meta,
.dns-note {
  margin: 0;
  font-variant-numeric: tabular-nums;
}

.dns-only {
  margin-left: 4px;
  color: var(--fair-ink);
  font-family: var(--font);
  white-space: nowrap;
}

.dns-query-table .dns-copy {
  width: 1%;
  padding: 2px 6px 2px 0;
}

.dns-query-result {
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
