<script setup lang="ts">
import { computed, defineAsyncComponent, nextTick, onBeforeUnmount, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import ContextMenu from '../components/ContextMenu.vue'
import EmptyState from '../components/EmptyState.vue'
import HighlightText from '../components/HighlightText.vue'
import Icon from '../components/Icon.vue'
import Menu, { type MenuInfo, type MenuItem } from '../components/Menu.vue'
import PageHeader, { type PageTab } from '../components/PageHeader.vue'
import Segmented from '../components/Segmented.vue'
import SelectField from '../components/SelectField.vue'
import Skeleton from '../components/Skeleton.vue'
import RuleForm, { type VisualRulePrefill } from '../components/resources/RuleForm.vue'
import { provideTabHeader } from '../components/resources/tabHeader'
import { useUnsavedGuard } from '../components/resources/unsaved'
import UnsavedDialog from '../components/resources/UnsavedDialog.vue'
import { compareText, formatRelative } from '../lib/format'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { ruleKindLabel, ruleKindSearchText, rulePayloadLabel } from '../lib/clashKeywords'
import { tr } from '../lib/i18n'
import { provideTabMemory, type RulesTab } from '../lib/navigation'
import { useResources } from '../lib/resources'
import { useStore } from '../lib/store'
import { useColumnResize } from '../lib/ui/columns'
import { densityRows } from '../lib/ui/density'
import { useDynamicVirtualList } from '../lib/ui/dynamicVirtual'
import { LANDING_GROUP_NAME, VISUAL_RULE_TYPES, type RuleMatchResult, type RuleRow, type VisualRule, type VisualRuleType } from '../lib/types'
import { buildRulePrefill, normalizePolicyValue, visualRuleDedupValueKey } from '../lib/visualRules'

const ResourcesView = defineAsyncComponent(() => import('./ResourcesView.vue'))
const GeoPanel = defineAsyncComponent(() => import('../components/resources/GeoPanel.vue'))
const RulePacks = defineAsyncComponent(() => import('../components/resources/RulePacks.vue'))
const RuleSetForm = defineAsyncComponent(() => import('../components/resources/RuleSetForm.vue'))
const VisualRulesModal = defineAsyncComponent(() => import('../components/VisualRulesModal.vue'))
const AppRulesPanel = defineAsyncComponent(() => import('../components/AppRulesPanel.vue'))

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const activeTab = computed<RulesTab>(() => {
  if (store.tabs.rules === 'sets' && !store.ruleSetsVisible.value) return 'running'
  if (store.tabs.rules === 'apps' && (store.isAndroid.value || store.isIos.value)) return 'running'
  return store.tabs.rules
})
const visualRulesProfileId = ref<string | null>(null)
const visualRulePrefill = ref<VisualRulePrefill | null>(null)
const visualRuleEdit = shallowRef<{ id: string } | null>(null)
const warningCount = computed(() => store.visualRuleWarnings.value.length)
const customRulesCount = computed(() => store.visualRules.value.rules.filter((rule) => rule.enabled).length)
const appRulesCount = computed(() => store.appRouting.value.rules.filter((rule) => rule.enabled).length)
const appDegradeCount = computed(() => store.appRuleDegradations.value.length)
const tabs = computed<PageTab[]>(() => [
  { id: 'running', label: tr('生效规则'), testId: 'rules-tab-running' },
  {
    id: 'custom',
    label: tr('自定义规则'),
    count: customRulesCount.value || undefined,
    alert: warningCount.value ? tr('{0} 条规则的策略已失效', { 0: warningCount.value }) : undefined,
    testId: 'rules-tab-custom',
  },
  ...(!store.isAndroid.value && !store.isIos.value
    ? [{
        id: 'apps',
        label: tr('应用'),
        count: appRulesCount.value || undefined,
        alert: appDegradeCount.value ? tr('{0} 项在当前内核已降级', { 0: appDegradeCount.value }) : undefined,
        testId: 'rules-tab-apps',
      }]
    : []),
  ...(store.ruleSetsVisible.value ? [{ id: 'sets', label: tr('规则集'), testId: 'rules-tab-sets' }] : []),
])
provideTabMemory()

function switchTab(next: RulesTab, onSwitched?: () => void) {
  store.setTab('rules', next, onSwitched)
}
watch(activeTab, async (next) => {
  if (next !== 'custom') {
    visualRulePrefill.value = null
    visualRuleEdit.value = null
  }
  // Back from a rule set: the filters are still here, the list comes back where it was.
  if (next !== 'running' || !restoreRuleReturn()) return
  await nextTick()
  if (scroller.value && pendingRestoreScrollTop != null) scroller.value.scrollTop = pendingRestoreScrollTop
  pendingRestoreScrollTop = null
  virtual.measure(scroller.value)
})

/** What the 规则集 tab offers, for profiles without one: the tab appears with the first set. */
const setDialog = ref<'form' | 'packs' | 'geo' | null>(null)
async function closeSetForm() {
  setDialog.value = null
  // The form has to be gone before the switch, or it would ask about its text.
  await nextTick()
  if (store.ruleSetsVisible.value) switchTab('sets')
}

function openVisualRules(prefill: VisualRulePrefill | null = null, profileId?: string | null, editRuleId?: string | null) {
  visualRulePrefill.value = prefill
  visualRuleEdit.value = editRuleId ? { id: editRuleId } : null
  visualRulesProfileId.value = profileId ?? snap.value.active_id
  switchTab('custom')
}

/** The tested target, with or without scheme, port, path and mask, as a host or an address. */
function matchedTarget(): { host?: string; ip?: string } {
  const raw = matchTarget.value.trim().replace(/^https?:\/\//i, '').split(/[/?#]/)[0]?.replace(/^\[|\]$/g, '') ?? ''
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) return { ip: raw }
  if (raw.includes(':') && !/^[^:]+:\d+$/.test(raw)) return { ip: raw }
  return { host: raw.replace(/:\d+$/, '') }
}

function buildPrefillFromMatch(): VisualRulePrefill {
  const res = matchResult.value
  const primaryGroup =
    store.nodeCatalog.value.find(
      (g) => g.kind === 'manual' && !g.hidden && g.name !== 'GLOBAL' && g.name !== LANDING_GROUP_NAME,
    )?.name ?? null
  const found = res?.normalized_ip
    ? { ip: res.normalized_ip }
    : res?.normalized_host
      ? { host: res.normalized_host }
      : res?.effective_process
        ? { process: res.effective_process }
        : matchedTarget()
  return buildRulePrefill({ ...found, policy: res?.matched?.proxy }, primaryGroup)
}

// ── New rule under the match result ──
const newRule = ref<{ changed: boolean } | null>(null)
const newRulePrefill = shallowRef<VisualRulePrefill | null>(null)
const newRuleSaving = ref(false)
const newRuleError = ref<string | null>(null)
const newRuleButton = ref<HTMLButtonElement | null>(null)

function openNewRule() {
  newRuleError.value = null
  newRulePrefill.value = buildPrefillFromMatch()
}

function closeNewRule() {
  newRulePrefill.value = null
  newRuleError.value = null
  void nextTick(() => newRuleButton.value?.focus({ preventScroll: true }))
}

/** Saves the one rule on top of whatever is saved now, then shows where the target goes. */
async function saveNewRule(rule: Omit<VisualRule, 'id'>) {
  if (newRuleSaving.value) return
  newRuleSaving.value = true
  newRuleError.value = null
  const saved = await store.addVisualRule({ id: '', ...rule }, true)
  newRuleSaving.value = false
  if (!saved) {
    newRuleError.value = store.lastRunError.value ?? tr('保存分流规则失败')
    return
  }
  newRulePrefill.value = null
  await load(true)
  await runMatch()
}

/** Leaving the page or testing something else would drop the form. */
const newRuleGuard = useUnsavedGuard(store, {
  dirty: () => Boolean(newRulePrefill.value && newRule.value?.changed),
  busy: () => newRuleSaving.value,
  discard: () => {
    newRulePrefill.value = null
  },
})

function onVisualRulesSaved() {
  if (snap.value.kernel_running) {
    void load(true)
  }
}

type SortKey = 'order' | 'hits'

const ROW_HEIGHT = computed(() => (props.compact ? 76 : densityRows.value.rule))

const ruleCols = useColumnResize('rules', [
  { id: 'kind', defaultWidth: 148, minWidth: 80, maxWidth: 260 },
  { id: 'payload', defaultWidth: 180, minWidth: 96, maxWidth: 860 },
  { id: 'proxy', defaultWidth: 136, minWidth: 72, maxWidth: 380 },
  { id: 'hit', defaultWidth: 60, minWidth: 48, maxWidth: 180 },
], {
  measure: () => {
    const head = scroller.value?.querySelector('.rule-head')
    if (!head) return {}
    return Object.fromEntries(
      ['kind', 'payload', 'proxy', 'hit'].map(id => [
        id,
        head.querySelector(`[data-testid="col-resize-rule-${id}"]`)?.parentElement?.getBoundingClientRect().width ?? 0,
      ]),
    )
  },
})

const ruleScrollStyle = computed(() =>
  props.compact
    ? undefined
    : {
        '--col-rule-kind': `${ruleCols.widths.kind}px`,
        '--col-rule-payload': `${ruleCols.widths.payload}px`,
        '--col-rule-proxy': `${ruleCols.widths.proxy}px`,
        '--col-rule-hit': `${ruleCols.widths.hit}px`,
      },
)

const rules = shallowRef<RuleRow[]>([])
const error = ref<string | null>(null)
const loading = ref(false)
const loaded = ref(false)
const query = ref('')
const kind = ref<string | number>('all')
const proxy = ref<string | number>('all')
const sort = ref<SortKey>('order')
const toggling = reactive<Record<string, boolean>>({})
const togglingCustom = reactive<Record<string, boolean>>({})
const restoringAll = ref(false)
let loadId = 0

async function load(quiet = false) {
  const request = ++loadId
  if (snap.value.connected && snap.value.packet_controller_ready === false) {
    error.value = null
    loading.value = true
    return
  }
  if (!quiet) loading.value = true
  try {
    const result = await store.backend.rules()
    if (request !== loadId) return
    if (result.error) {
      error.value = result.error
      rules.value = []
    } else {
      rules.value = result.rules
      if (!hasHits.value) sort.value = 'order'
      if (!disabledCount.value) onlyDisabled.value = false
      error.value = null
    }
  } catch (err) {
    if (request !== loadId) return
    error.value = err instanceof Error ? err.message : String(err)
    rules.value = []
  } finally {
    if (request === loadId) {
      loading.value = false
      loaded.value = true
    }
  }
}

const hasHits = computed(() =>
  rules.value.some((rule) => rule.hit_count != null || rule.last_hit != null),
)

watch(hasHits, (available) => {
  if (!available) sort.value = 'order'
})

function countsOf(values: string[]): [string, number][] {
  const counts = new Map<string, number>()
  values.forEach((value) => counts.set(value, (counts.get(value) ?? 0) + 1))
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || compareText(a[0], b[0]))
}

/** Config spelling of a row; kernel and config spellings of one type share it, so filters use it too. */
const kindOf = (rule: { kind: string; payload: string }) => ruleKindLabel(rule.kind, rule.payload)
const payloadOf = (rule: { kind: string; payload: string }) => rulePayloadLabel(rule.kind, rule.payload)

const kinds = computed(() => countsOf(rules.value.map(kindOf)))
const proxies = computed(() => countsOf(rules.value.map((rule) => rule.proxy)))

const kindOptions = computed(() => [
  { value: 'all', get label() { return tr('全部类型') } },
  ...kinds.value.map(([name, count]) => ({ value: name, label: name, hint: String(count), keywords: ruleKindSearchText(name) })),
])
const proxyOptions = computed(() => [
  { value: 'all', get label() { return tr('全部策略') } },
  ...proxies.value.map(([name, count]) => ({ value: name, label: name, hint: String(count) })),
])

const header = provideTabHeader(() =>
  activeTab.value === 'running'
    ? {
        query,
        placeholder: () => tr('搜索规则'),
        label: () => tr('搜索规则内容或策略'),
        count: () => (isFiltered.value ? `${filtered.value.length} / ${rules.value.length}` : undefined),
        hidden: () => !rules.value.length,
      }
    : null,
)
const needle = computed(() => query.value.trim().toLowerCase())
const queryTokens = computed(() => splitQueryTokens(query.value))
const onlyDisabled = ref(false)
const disabledCount = computed(() => rules.value.filter((rule) => rule.disabled).length)
watch(disabledCount, (count) => {
  if (count === 0) onlyDisabled.value = false
})
const filtersOpen = ref(false)
/** Choices in the filter panel. While it is closed they show as removable chips. */
const activeFilters = computed(() => [
  ...(kind.value !== 'all' ? [{ id: 'kind', label: String(kind.value), clear: () => { kind.value = 'all' } }] : []),
  ...(proxy.value !== 'all' ? [{ id: 'proxy', label: String(proxy.value), clear: () => { proxy.value = 'all' } }] : []),
  ...(onlyDisabled.value ? [{ id: 'disabled', label: tr('已禁用'), clear: () => { onlyDisabled.value = false } }] : []),
])
const isFiltered = computed(() => Boolean(needle.value) || activeFilters.value.length > 0)

const filtered = computed(() => {
  const tokens = queryTokens.value
  const indexed = rules.value.map((rule, index) => ({ rule, index }))
  const list = indexed.filter(({ rule }) => {
    if (onlyDisabled.value && !rule.disabled) return false
    if (kind.value !== 'all' && kindOf(rule) !== kind.value) return false
    if (proxy.value !== 'all' && rule.proxy !== proxy.value) return false
    if (!tokens.length) return true
    return matchesTokens(`${ruleKindSearchText(rule.kind, rule.payload)} ${rule.payload} ${payloadOf(rule)} ${rule.proxy}`, tokens)
  })
  if (sort.value === 'hits') {
    list.sort((a, b) => (b.rule.hit_count ?? -1) - (a.rule.hit_count ?? -1) || a.index - b.index)
  }
  return list
})

const scroller = ref<HTMLElement | null>(null)
const virtual = useDynamicVirtualList(
  computed(() => filtered.value.length),
  {
    estimateHeight: () => ROW_HEIGHT.value,
    overscan: 8,
    scroller,
    keyOf: (i) => {
      const entry = filtered.value[i]
      return entry ? (entry.rule.key ?? `i${entry.index}`) : i
    },
  },
)
const VALID_VISUAL_TYPES = new Set<string>(VISUAL_RULE_TYPES)
type RuleSource = 'custom' | 'ruleset' | 'subscription'

function customRuleKey(type: string, value: string, policy: string): string | null {
  const k = ruleKindLabel(type, value)
  if (!VALID_VISUAL_TYPES.has(k)) return null
  const normVal = visualRuleDedupValueKey(k as VisualRuleType, value)
  const normPolicy = normalizePolicyValue(policy)
  return `${k}|${normVal}|${normPolicy}`
}

const customRuleLookup = computed(() => {
  const map = new Map<string, VisualRule>()
  const activeId = snap.value.active_id
  const relevant = store.visualRules.value.rules.filter(
    (rule) =>
      rule.enabled &&
      (rule.scope.kind === 'global' ||
        (rule.scope.kind === 'profile' && activeId != null && rule.scope.profile_id === activeId)),
  )
  // Higher-priority rules overwrite lower-priority entries: profile > global.
  const rank = (rule: VisualRule) => (rule.scope.kind === 'profile' ? 1 : 0)
  for (const vr of [...relevant].sort((a, b) => rank(a) - rank(b))) {
    const key = customRuleKey(vr.rule_type, vr.value, vr.policy)
    if (key) map.set(key, vr)
  }
  return map
})

function matchedCustomRule(rule: RuleRow): VisualRule | null {
  const key = customRuleKey(rule.kind, payloadOf(rule), rule.proxy)
  return key ? (customRuleLookup.value.get(key) ?? null) : null
}

function ruleSourceLabel(source: RuleSource): string {
  if (source === 'custom') return tr('自定义')
  if (source === 'ruleset') return tr('规则集')
  return tr('订阅')
}

const visible = computed(() => filtered.value.slice(virtual.window.value.start, virtual.window.value.end))
const visibleRows = computed(() =>
  visible.value.map(({ rule, index }) => {
    const customRule = matchedCustomRule(rule)
    const source: RuleSource = customRule ? 'custom' : isRuleSet(rule) ? 'ruleset' : 'subscription'
    return { rule, index, customRule, source }
  }),
)

const observedRows = new Map<HTMLElement, number>()
const observedByKey = new Map<string, HTMLElement>()
let rowObserver: ResizeObserver | null = null
if (typeof ResizeObserver !== 'undefined') {
  rowObserver = new ResizeObserver((entries) => {
    if (!props.compact) return
    for (const entry of entries) {
      const el = entry.target as HTMLElement
      if (!el.isConnected) {
        rowObserver?.unobserve(el)
        observedRows.delete(el)
        continue
      }
      const idx = observedRows.get(el)
      if (idx == null) continue
      const h = entry.borderBoxSize?.[0]?.blockSize ?? entry.contentRect.height
      if (h > 0) virtual.setItemHeight(idx, h, scroller.value)
    }
  })
}

function clearObservedRows() {
  rowObserver?.disconnect()
  observedRows.clear()
  observedByKey.clear()
}

function bindRuleRow(el: unknown, rowKey: string, rowIndex: number) {
  const prev = observedByKey.get(rowKey)
  if (!(el instanceof HTMLElement)) {
    if (prev) {
      rowObserver?.unobserve(prev)
      observedRows.delete(prev)
      observedByKey.delete(rowKey)
    }
    return
  }
  if (prev && prev !== el) {
    rowObserver?.unobserve(prev)
    observedRows.delete(prev)
  }
  if (!props.compact) {
    observedByKey.delete(rowKey)
    observedRows.delete(el)
    rowObserver?.unobserve(el)
    return
  }
  observedByKey.set(rowKey, el)
  observedRows.set(el, rowIndex)
  rowObserver?.observe(el)
  const h = el.getBoundingClientRect?.().height ?? 0
  if (h > 0) virtual.setItemHeight(rowIndex, h, scroller.value)
}

watch(
  () => props.compact,
  (isCompact) => {
    if (!isCompact) clearObservedRows()
    virtual.invalidate(scroller.value, { keepScroll: true })
  },
)

let suppressFilterReset = false
let pendingRestoreScrollTop: number | null = null

// A remounted list (empty state round trip) and a changed filter both start at the
// first row instead of the previous offset (R31).
watch(scroller, (el) => virtual.measure(el))
watch([query, kind, proxy, sort, onlyDisabled], () => {
  if (suppressFilterReset) return
  virtual.reset(scroller.value)
})

function resetFilters() {
  query.value = ''
  kind.value = 'all'
  proxy.value = 'all'
  onlyDisabled.value = false
}

const labelOf = (rule: RuleRow) => payloadOf(rule) || kindOf(rule)
const isRuleSetKind = (ruleKind: string) => /^rule-?set$/i.test(ruleKind.trim())
const isRuleSet = (rule: RuleRow) => isRuleSetKind(rule.kind) && Boolean(rule.payload.trim())

function ruleExpression(rule: RuleRow): string {
  return [kindOf(rule), payloadOf(rule), rule.proxy].filter(Boolean).join(',')
}

async function copyRuleRow(rule: RuleRow) {
  const expr = ruleExpression(rule)
  await store.copyText(expr, tr('已复制规则：{0}', { 0: expr }))
}

/** Policies that name a proxy group can be opened; DIRECT/REJECT and plain nodes stay labels. */
const groupNames = computed(() => new Set(store.nodeCatalog.value.map((group) => group.name)))
const isGroup = (name: string) => groupNames.value.has(name)

// ── Static rule matcher panel (R2, R4) ──
const matcherOpen = ref(false)
const matchExtraOpen = ref(false)
const matchTarget = ref('')
const matchPort = ref('')
const matchProcess = ref('')
const matchSrcIp = ref('')
const matchNetwork = ref<'' | 'tcp' | 'udp'>('')
const matchResolveDns = ref(false)
const matchPending = ref(false)
const matchError = ref<string | null>(null)
const matchResult = shallowRef<RuleMatchResult | null>(null)
const matchInputRef = ref<HTMLInputElement | null>(null)
const highlightedRowIndex = ref<number | null>(null)
let highlightTimer: ReturnType<typeof setTimeout> | null = null
let matchGen = 0

const MATCH_NETWORK_OPTIONS = computed((): readonly { id: '' | 'tcp' | 'udp'; label: string }[] => [
  { id: '', label: tr('不限') },
  { id: 'tcp', label: 'TCP' },
  { id: 'udp', label: 'UDP' },
])

function clearHighlight() {
  if (highlightTimer) {
    clearTimeout(highlightTimer)
    highlightTimer = null
  }
  highlightedRowIndex.value = null
}

function toggleMatcher() {
  if (!snap.value.kernel_running) return
  if (matcherOpen.value && !newRuleGuard.request(toggleMatcher)) return
  newRulePrefill.value = null
  matcherOpen.value = !matcherOpen.value
  if (matcherOpen.value) {
    void nextTick(() => matchInputRef.value?.focus({ preventScroll: true }))
  }
}

function clearMatch() {
  if (!newRuleGuard.request(clearMatch)) return
  newRulePrefill.value = null
  ++matchGen
  matchTarget.value = ''
  matchPort.value = ''
  matchProcess.value = ''
  matchSrcIp.value = ''
  matchNetwork.value = ''
  matchResolveDns.value = false
  matchError.value = null
  matchResult.value = null
  matchPending.value = false
  clearHighlight()
  void nextTick(() => matchInputRef.value?.focus({ preventScroll: true }))
}

function parseOptionalPort(raw: string): { value: number | null; error: string | null } {
  const trimmed = raw.trim()
  if (!trimmed) return { value: null, error: null }
  if (!/^\d{1,5}$/.test(trimmed)) return { value: null, error: tr('目标端口无效（应为 1-65535）') }
  const port = Number(trimmed)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { value: null, error: tr('目标端口无效（应为 1-65535）') }
  }
  return { value: port, error: null }
}

async function runMatch() {
  if (!newRuleGuard.request(() => void runMatch())) return
  if (!snap.value.kernel_running) {
    matchError.value = tr('内核未运行，连接后可测试规则匹配')
    return
  }
  const target = matchTarget.value.trim()
  if (!target) {
    matchError.value = tr('请输入要测试的域名或 IP')
    return
  }
  const parsedPort = parseOptionalPort(matchPort.value)
  if (parsedPort.error) {
    matchError.value = parsedPort.error
    return
  }
  const processName = matchProcess.value.trim() || null
  const srcIp = matchSrcIp.value.trim() || null
  const network = matchNetwork.value || null
  matchError.value = null
  matchPending.value = true
  newRulePrefill.value = null
  const ticket = ++matchGen
  try {
    const result = await store.matchRule({
      target,
      dst_port: parsedPort.value,
      process: processName,
      src_ip: srcIp,
      network,
      resolve_dns: matchResolveDns.value,
    })
    if (ticket !== matchGen) return
    matchResult.value = result
  } catch (err) {
    if (ticket !== matchGen) return
    matchError.value = tr(err instanceof Error ? err.message : String(err))
  } finally {
    if (ticket === matchGen) matchPending.value = false
  }
}

async function locateRuleRow(rowIndex: number, ruleKey?: string | null) {
  if (!rules.value.length) return
  const findPos = () =>
    filtered.value.findIndex((item) => item.index === rowIndex || (ruleKey != null && item.rule.key === ruleKey))
  let pos = findPos()
  if (pos < 0 && isFiltered.value) {
    resetFilters()
    store.toast(tr('已清空当前筛选以定位命中规则'), 'info')
    await nextTick()
    pos = findPos()
  }
  if (pos < 0) {
    store.toast(tr('未在当前规则列表中找到该行'), 'info')
    return
  }
  await nextTick()
  if (scroller.value) {
    virtual.scrollToIndex(pos, scroller.value, 'center')
    virtual.measure(scroller.value)
  } else {
    virtual.scrollToIndex(pos, null, 'center')
  }
  clearHighlight()
  const resolvedIndex = filtered.value[pos]?.index ?? rowIndex
  highlightedRowIndex.value = resolvedIndex
  // The tester can push the entire list below the fold on small displays.
  void nextTick(() => {
    scroller.value?.querySelector<HTMLElement>('[data-rule-highlighted]')?.scrollIntoView?.({ block: 'nearest' })
  })
  highlightTimer = setTimeout(() => {
    highlightedRowIndex.value = null
    highlightTimer = null
  }, 3200)
}

function saveRuleReturn(targetPage: 'resources' | 'proxies' | 'connections') {
  store.ruleReturn.value = {
    sessionId: store.connectionSessionId.value,
    profileId: snap.value.active_id,
    targetPage,
    query: query.value,
    kindFilter: String(kind.value),
    proxyFilter: String(proxy.value),
    disabledOnly: onlyDisabled.value,
    listScrollTop: scroller.value?.scrollTop ?? virtual.scrollTop.value,
    limit: filtered.value.length,
    matcherOpen: matcherOpen.value,
    matchTarget: matchTarget.value,
    matchPort: matchPort.value,
    matchProcess: matchProcess.value,
    sort: sort.value,
    matchSrcIp: matchSrcIp.value,
    matchNetwork: matchNetwork.value,
    matchResolveDns: matchResolveDns.value,
    matchExtraOpen: matchExtraOpen.value,
    matchResult: matchResult.value,
  }
}

function ruleFilterValue(rule: RuleRow): string {
  const k = kindOf(rule)
  const p = payloadOf(rule)
  return p ? `${k} (${p})` : k
}

function openRuleConnections(rule: RuleRow) {
  if ((rule.hit_count ?? 0) <= 0) return
  const filterLabel = ruleFilterValue(rule)
  store.go('connections', undefined, {
    onCommit() {
      store.connectionReturn.value = null
      saveRuleReturn('connections')
      store.diagnosticTarget.value = {
        kind: 'connection-search',
        query: '',
        rule: filterLabel,
      }
    },
  })
}

function editCustomRule(vr: VisualRule) {
  const profileId = vr.scope.kind === 'profile' ? vr.scope.profile_id : snap.value.active_id
  openVisualRules(null, profileId, vr.id)
}

async function toggleCustomRule(vr: VisualRule) {
  if (togglingCustom[vr.id] || store.busy['visualRules:save']) return
  togglingCustom[vr.id] = true
  const nextEnabled = !vr.enabled
  const context = loadId
  try {
    const nextRules = store.visualRules.value.rules.map((item) =>
      item.id === vr.id ? { ...item, enabled: nextEnabled } : item,
    )
    const saved = await store.saveVisualRules(nextRules)
    if (!saved || context !== loadId) return
    if (snap.value.kernel_running) {
      await load(true)
      if (matcherOpen.value && matchResult.value && matchTarget.value.trim()) {
        void runMatch()
      }
    }
  } finally {
    delete togglingCustom[vr.id]
  }
}

function openRuleSet(name: string) {
  const trimmed = name.trim()
  if (!trimmed) return
  // Only once the page is really left: an unsaved form can still keep the user here.
  store.go('rule-providers', undefined, {
    onCommit() {
      saveRuleReturn('resources')
      store.focusProvider.value = { kind: 'rule', name: trimmed }
    },
  })
}

function openProxyGroup(name: string) {
  const trimmed = name.trim()
  if (!trimmed) return
  store.go('proxies', trimmed, { onCommit: () => saveRuleReturn('proxies') })
}

function onPolicyClick(policyName: string) {
  if (isGroup(policyName)) {
    openProxyGroup(policyName)
    return
  }
  proxy.value = proxy.value === policyName ? 'all' : policyName
}

const ctxMenu = ref<{ x: number; y: number; items: MenuItem[]; info?: MenuInfo[]; rule?: RuleRow } | null>(null)
let menuTriggerEl: HTMLElement | null = null

function closeCtxMenu() {
  ctxMenu.value = null
  if (menuTriggerEl?.isConnected) {
    menuTriggerEl.focus({ preventScroll: true })
  }
  menuTriggerEl = null
}

function openHeadMenu(event: MouseEvent) {
  if (props.compact || !ruleCols.customized.value) return
  event.preventDefault()
  menuTriggerEl = null
  ctxMenu.value = {
    x: event.clientX,
    y: event.clientY,
    items: [{ id: 'reset-cols', get label() { return tr('恢复默认列宽') }, icon: 'refresh' }],
  }
}

function dnsTargetForRule(rule: RuleRow): string | null {
  const k = kindOf(rule)
  if (k !== 'DOMAIN' && k !== 'DOMAIN-SUFFIX') return null
  const host = rule.payload.trim().replace(/^\.+/, '')
  return host && !/\s/.test(host) ? host : null
}

function openDnsFromMatcher() {
  const host = matchResult.value?.normalized_host || matchTarget.value.trim().replace(/:\d+$/, '')
  store.openDnsQuery(host || undefined)
}

function buildRowMenuItems(rule: RuleRow): MenuItem[] {
  const customRule = matchedCustomRule(rule)
  const items: MenuItem[] = [
    { id: 'copy', get label() { return tr('复制规则') }, icon: 'copy' },
    {
      id: 'filter-kind',
      label: kind.value === kindOf(rule) ? tr('取消类型筛选') : tr('仅看 {0}', { 0: kindOf(rule) }),
      icon: 'filter',
    },
    {
      id: 'filter-proxy',
      label: proxy.value === rule.proxy ? tr('取消策略筛选') : tr('仅看策略「{0}」', { 0: rule.proxy }),
      icon: 'filter',
    },
  ]
  if ((rule.hit_count ?? 0) > 0) {
    items.push({ id: 'view-hits', label: tr('查看命中连接'), icon: 'activity', testId: 'rule-menu-view-hits' })
  }
  if (customRule) {
    items.push(
      { id: 'edit-custom', label: tr('编辑自定义规则'), icon: 'edit', divider: true, testId: 'rule-menu-edit-custom' },
      {
        id: 'toggle-custom',
        label: customRule.enabled ? tr('停用自定义规则') : tr('启用自定义规则'),
        icon: customRule.enabled ? 'pause' : 'play',
        disabled: Boolean(togglingCustom[customRule.id]),
        reason: tr('保存中'),
        testId: 'rule-menu-toggle-custom',
      },
    )
  }
  if (dnsTargetForRule(rule)) {
    items.push({ id: 'dns-query', get label() { return tr('DNS 查询') }, icon: 'search' })
  }
  if (isRuleSet(rule)) {
    items.push({ id: 'open-ruleset', label: tr('查看规则集「{0}」', { 0: rule.payload }), icon: 'database' })
  }
  if (isGroup(rule.proxy)) {
    items.push({ id: 'open-group', label: tr('前往代理组「{0}」', { 0: rule.proxy }), icon: 'globe' })
  }
  items.push({
    id: 'toggle',
    label: rule.disabled ? tr('恢复启用此规则') : tr('临时禁用此规则'),
    icon: rule.disabled ? 'play' : 'pause',
    disabled: !rule.key,
    reason: tr('内置'),
  })
  return items
}

const rowMenuInfo = (rule: RuleRow): MenuInfo[] => (hasHits.value ? [{ id: 'hits', text: hitTitle(rule) }] : [])

function openRowMenu(rule: RuleRow, event: MouseEvent) {
  if (props.compact) return
  event.preventDefault()
  menuTriggerEl = null
  ctxMenu.value = { x: event.clientX, y: event.clientY, items: buildRowMenuItems(rule), info: rowMenuInfo(rule), rule }
}

function openMobileRowMenu(rule: RuleRow, event: MouseEvent) {
  const el = event.currentTarget as HTMLElement | null
  menuTriggerEl = el
  const rect = el?.getBoundingClientRect()
  const x = rect ? rect.right : event.clientX
  const y = rect ? rect.bottom + 4 : event.clientY
  ctxMenu.value = { x, y, items: buildRowMenuItems(rule), info: rowMenuInfo(rule), rule }
}

function toggleKind(rule: RuleRow) {
  const name = kindOf(rule)
  kind.value = kind.value === name ? 'all' : name
}

function onContextSelect(item: MenuItem) {
  const target = ctxMenu.value?.rule
  closeCtxMenu()
  if (item.id === 'reset-cols') {
    ruleCols.resetAll()
    return
  }
  if (!target) return
  if (item.id === 'copy') void copyRuleRow(target)
  else if (item.id === 'filter-kind') toggleKind(target)
  else if (item.id === 'filter-proxy') proxy.value = proxy.value === target.proxy ? 'all' : target.proxy
  else if (item.id === 'view-hits') openRuleConnections(target)
  else if (item.id === 'edit-custom') {
    const customRule = matchedCustomRule(target)
    if (customRule) editCustomRule(customRule)
  } else if (item.id === 'toggle-custom') {
    const customRule = matchedCustomRule(target)
    if (customRule) void toggleCustomRule(customRule)
  } else if (item.id === 'dns-query') store.openDnsQuery(dnsTargetForRule(target) ?? undefined)
  else if (item.id === 'open-ruleset') openRuleSet(target.payload)
  else if (item.id === 'open-group') openProxyGroup(target.proxy)
  else if (item.id === 'toggle') void toggle(target)
}

function lastHitText(rule: RuleRow): string {
  if (!rule.last_hit) return ''
  const ms = Date.parse(rule.last_hit)
  return Number.isNaN(ms) ? '' : formatRelative(ms, Date.now(), 'narrow')
}

function hitText(rule: RuleRow): string {
  return rule.hit_count == null ? '—' : rule.hit_count.toLocaleString()
}

function hitLabel(rule: RuleRow): string {
  if (rule.hit_count == null) return '—'
  return rule.hit_count === 1 ? tr('命中 1 次') : tr('命中 {0} 次', { 0: hitText(rule) })
}

/** The time of the last hit is in the row menu and the tooltip, not in the row. */
function hitTitle(rule: RuleRow): string {
  const last = lastHitText(rule)
  return last ? `${hitLabel(rule)} · ${tr('最近命中 {0}', { 0: last })}` : hitLabel(rule)
}

/**
 * Temporary disable/enable. The returned snapshot is merged in place so the
 * list, filters and scroll position survive; a failure leaves the row untouched
 * and reports the reason through a toast (R28).
 */
async function toggle(rule: RuleRow) {
  const key = rule.key
  if (!key || toggling[key]) return
  toggling[key] = true
  const disabling = !rule.disabled
  const context = loadId
  try {
    const result = await store.backend.setRuleDisabled(key, disabling)
    if (context !== loadId) return
    if (result.error) {
      store.toast(result.error, 'error')
      return
    }
    rules.value = result.rules
    store.toast(
      disabling ? tr('已临时禁用 {0}，重启后恢复', { 0: labelOf(rule) }) : tr('已恢复 {0}', { 0: labelOf(rule) }),
      'success',
    )
    if (matcherOpen.value && matchResult.value && matchTarget.value.trim()) {
      void runMatch()
    }
  } catch (err) {
    store.toast(tr('规则没有修改：{0}', { 0: err instanceof Error ? err.message : String(err) }), 'error')
  } finally {
    delete toggling[key]
  }
}

async function restoreAllDisabled() {
  if (restoringAll.value) return
  const count = disabledCount.value
  if (!count) return
  restoringAll.value = true
  const context = loadId
  try {
    const result = await store.restoreAllDisabledRules()
    if (context !== loadId) return
    if (result.error) {
      store.toast(result.error, 'error')
      return
    }
    rules.value = result.rules
    store.toast(tr('已恢复全部 {0} 条已禁用规则', { 0: count }), 'success')
    if (matcherOpen.value && matchResult.value && matchTarget.value.trim()) {
      void runMatch()
    }
  } catch (err) {
    if (context !== loadId) return
    store.toast(tr('恢复已禁用规则失败：{0}', { 0: err instanceof Error ? err.message : String(err) }), 'error')
  } finally {
    restoringAll.value = false
  }
}

function consumeRulesActionRequest(): boolean {
  const req = store.rulesActionRequest.value
  if (!req) return false
  store.clearRulesAction()
  if (req.tab === 'custom') {
    openVisualRules(req.prefill ?? null, req.profileId ?? null, req.editRuleId)
  } else {
    switchTab(req.tab)
  }
  return true
}

function consumeRulesMatcherRequest(): boolean {
  const req = store.rulesMatcherRequest.value
  if (!req) return false
  store.clearRulesMatcher()
  switchTab('running', () => {
    matcherOpen.value = true
    if (req.target !== undefined) matchTarget.value = req.target ?? ''
    if (req.dstPort !== undefined) matchPort.value = req.dstPort != null ? String(req.dstPort) : ''
    if (req.process !== undefined) matchProcess.value = req.process ?? ''
    if (req.srcIp !== undefined) matchSrcIp.value = req.srcIp ?? ''
    if (req.network !== undefined) {
      const net = (req.network ?? '').toLowerCase()
      matchNetwork.value = net === 'tcp' || net === 'udp' ? net : ''
    }
    if (req.resolveDns !== undefined) matchResolveDns.value = Boolean(req.resolveDns)
    if (matchPort.value || matchProcess.value || matchSrcIp.value || matchNetwork.value || matchResolveDns.value) {
      matchExtraOpen.value = true
    }
    matchError.value = null
    if (matchTarget.value.trim() && snap.value.kernel_running) {
      void runMatch()
    } else {
      void nextTick(() => matchInputRef.value?.focus({ preventScroll: true }))
    }
  })
  return true
}

function consumeDiagnosticTarget(): boolean {
  const target = store.diagnosticTarget.value
  if (!target || target.kind !== 'rule-match') return false
  store.diagnosticTarget.value = null
  switchTab('running', () => {
    matcherOpen.value = true
    matchTarget.value = target.target
    matchPort.value = target.dstPort != null ? String(target.dstPort) : ''
    matchProcess.value = target.process ?? ''
    if (matchPort.value || matchProcess.value) {
      matchExtraOpen.value = true
    }
    matchError.value = null
    if (snap.value.kernel_running) {
      void runMatch()
    }
  })
  return true
}

function restoreRuleReturn(): boolean {
  const saved = store.ruleReturn.value
  if (!saved) return false
  store.ruleReturn.value = null
  if (
    !snap.value.kernel_running ||
    saved.sessionId !== store.connectionSessionId.value ||
    saved.profileId !== snap.value.active_id
  ) {
    return false
  }
  suppressFilterReset = true
  query.value = saved.query
  kind.value = saved.kindFilter
  proxy.value = saved.proxyFilter
  onlyDisabled.value = saved.disabledOnly
  matcherOpen.value = saved.matcherOpen
  matchTarget.value = saved.matchTarget
  matchPort.value = saved.matchPort
  matchProcess.value = saved.matchProcess
  sort.value = saved.sort
  matchSrcIp.value = saved.matchSrcIp
  matchNetwork.value = saved.matchNetwork
  matchResolveDns.value = saved.matchResolveDns
  matchExtraOpen.value = saved.matchExtraOpen
  matchResult.value = saved.matchResult
  pendingRestoreScrollTop = saved.listScrollTop
  void nextTick(() => {
    suppressFilterReset = false
  })
  return true
}

watch(
  () => store.diagnosticTarget.value,
  (target) => {
    if (target?.kind === 'rule-match') {
      consumeDiagnosticTarget()
    }
  },
)

watch(
  () => store.rulesActionRequest.value,
  (req) => {
    if (req) {
      consumeRulesActionRequest()
    }
  },
)

watch(
  () => store.rulesMatcherRequest.value,
  (req) => {
    if (req) {
      consumeRulesMatcherRequest()
    }
  },
)

// Do not keep the previous classification or a stale lookup error after
// updating a database. An explicit DNS-assisted test must not run on its own.
watch(useResources(store).ruleDataVersion, () => {
  const repeat = matcherOpen.value && (matchPending.value || matchResult.value || matchError.value)
  ++matchGen
  matchPending.value = false
  matchResult.value = null
  matchError.value = null
  clearHighlight()
  if (!snap.value.kernel_running) return
  void load(true)
  if (repeat && matchTarget.value.trim() && !matchResolveDns.value && !newRulePrefill.value) void runMatch()
})

// A stopped kernel or profile switch drops rows (R31), while a background refresh
// of the same active profile reloads quietly while keeping filters and scroll position.
watch(
  [() => snap.value.kernel_running, () => snap.value.active_id, () => store.current.value?.updated_ms, () => snap.value.packet_controller_ready, store.connectionSessionId],
  ([running, activeId, updatedMs, ready, session], [prevRunning, prevActiveId, prevUpdatedMs, prevReady, prevSession]) => {
    const sameActiveSession =
      running && prevRunning && activeId === prevActiveId && ready === prevReady
    if (sameActiveSession) {
      if (updatedMs === prevUpdatedMs && session === prevSession) return
      ++matchGen
      matchPending.value = false
      matchResult.value = null
      matchError.value = null
      const savedScrollTop = scroller.value?.scrollTop ?? virtual.scrollTop.value
      void load(true).then(async () => {
        await nextTick()
        if (scroller.value) {
          scroller.value.scrollTop = savedScrollTop
          virtual.measure(scroller.value)
        }
      })
      return
    }
    ++loadId
    ++matchGen
    clearHighlight()
    matchResult.value = null
    matchError.value = null
    matchPending.value = false
    pendingRestoreScrollTop = null
    rules.value = []
    resetFilters()
    if (running) {
      void load()
      return
    }
    rules.value = []
    error.value = null
    loading.value = false
    resetFilters()
  },
)

onMounted(() => {
  const consumedAction = consumeRulesActionRequest()
  const consumedMatcher = consumeRulesMatcherRequest()
  const consumedTarget = consumedAction || consumedMatcher || consumeDiagnosticTarget()
  if (!consumedTarget) {
    restoreRuleReturn()
  }
  void load().then(async () => {
    await nextTick()
    if (pendingRestoreScrollTop != null && scroller.value) {
      scroller.value.scrollTop = pendingRestoreScrollTop
      pendingRestoreScrollTop = null
    }
    virtual.measure(scroller.value)
  })
})
onBeforeUnmount(() => {
  ++loadId
  ++matchGen
  clearHighlight()
  clearObservedRows()
})

const menuInfo = computed<MenuInfo[]>(() => {
  if (!rules.value.length) return []
  const total = isFiltered.value
    ? tr('匹配 {0} / {1} 条规则，自上而下匹配', { 0: filtered.value.length, 1: rules.value.length })
    : tr('{0} 条规则，自上而下匹配', { 0: rules.value.length })
  return hasHits.value
    ? [{ id: 'rules', text: `${total} ${tr('· 命中信息来自内核')}` }]
    : [{ id: 'rules', text: total }, { id: 'no-hits', text: tr('当前内核不提供命中信息，已隐藏命中列。') }]
})

const moreItems = computed<MenuItem[]>(() => {
  // Custom rules live in the top-level tab (R4).
  const items = snap.value.kernel_running ? runningItems() : []
  if (!store.ruleSetsVisible.value) {
    items.push(
      { id: 'add-set', label: tr('添加规则集'), icon: 'plus', divider: items.length > 0, testId: 'add-first-rule-set' },
      { id: 'packs', label: tr('精选规则包'), icon: 'layers', testId: 'open-first-packs' },
    )
  }
  items.push({ id: 'geo', label: tr('GEO 数据库'), icon: 'database', divider: items.length > 0 && store.ruleSetsVisible.value, testId: 'open-geo' })
  return items
})

function runningItems(): MenuItem[] {
  const items: MenuItem[] = []
  if (props.compact && hasHits.value) {
    items.push({ id: 'sort-hits', label: tr('按命中次数排序'), icon: 'sort', checked: sort.value === 'hits', testId: 'rule-sort-hits' })
  }
  if (disabledCount.value) {
    items.push({
      id: 'restore-all',
      label: tr('恢复全部已禁用规则'),
      icon: 'play',
      badge: disabledCount.value,
      disabled: restoringAll.value,
      reason: tr('恢复中'),
      testId: 'rule-restore-all-disabled',
    })
  }
  items.push({
    id: 'refresh',
    label: loading.value ? tr('刷新中') : tr('刷新'),
    icon: 'refresh',
    disabled: loading.value,
    reason: tr('刷新中'),
    divider: items.length > 0,
    testId: 'refresh-rules',
  })
  if (!props.compact && ruleCols.customized.value) {
    items.push({ id: 'reset-cols', label: tr('恢复列宽'), icon: 'refresh', testId: 'reset-rule-cols' })
  }
  return items
}

const moreOpen = ref(false)
const moreAnchor = ref<HTMLElement | null>(null)
function onMore(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'sort-hits') sort.value = sort.value === 'hits' ? 'order' : 'hits'
  else if (item.id === 'restore-all') void restoreAllDisabled()
  else if (item.id === 'refresh') void load()
  else if (item.id === 'reset-cols') ruleCols.resetAll()
  else if (item.id === 'add-set') setDialog.value = 'form'
  else if (item.id === 'packs') setDialog.value = 'packs'
  else if (item.id === 'geo') setDialog.value = 'geo'
}
</script>

<template>
  <div class="page rules">
    <PageHeader
      :title="tr('规则')"
      :tabs="tabs"
      :tab="activeTab"
      panel-id="rules-panel"
      v-bind="header.searchProps.value"
      data-testid="rule-toolbar"
      @update:tab="switchTab($event as RulesTab)"
    >
      <!-- The back bar of a phone has no room for it. -->
      <template v-if="compact && activeTab === 'running' && snap.kernel_running && rules.length" #tools>
        <button
          type="button"
          class="icon-btn rule-filter-toggle"
          :class="{ active: filtersOpen || activeFilters.length }"
          :aria-label="activeFilters.length ? tr('筛选（{0}）', { 0: activeFilters.length }) : tr('筛选')"
          :aria-expanded="filtersOpen"
          aria-controls="rule-filter-panel"
          data-testid="toggle-rule-filters"
          @click="filtersOpen = !filtersOpen"
        ><Icon name="sliders" :size="18" /></button>
      </template>
      <template #actions>
        <div :ref="(el) => { header.actions.value = el as HTMLElement | null }" class="tab-actions" />
        <template v-if="activeTab === 'running'">
          <button
            v-if="snap.kernel_running && rules.length && !compact"
            type="button"
            class="btn ghost sm"
            :class="{ active: filtersOpen || activeFilters.length }"
            :aria-expanded="filtersOpen"
            aria-controls="rule-filter-panel"
            data-testid="toggle-rule-filters"
            @click="filtersOpen = !filtersOpen"
          >{{ activeFilters.length ? tr('筛选（{0}）', { 0: activeFilters.length }) : tr('筛选') }}</button>
          <button
            v-if="snap.kernel_running"
            type="button"
            class="btn ghost sm rule-matcher-toggle"
            :class="{ active: matcherOpen }"
            :aria-expanded="matcherOpen"
            aria-controls="rule-matcher-panel"
            data-testid="rule-match-toggle"
            @click="toggleMatcher"
          >{{ tr('匹配测试') }}</button>
          <div ref="moreAnchor" class="menu-anchor">
            <button
              type="button"
              class="icon-btn menu-trigger"
              aria-haspopup="menu"
              :aria-expanded="moreOpen"
              :aria-label="tr('更多操作')"
              :title="tr('更多操作')"
              data-testid="page-toolbar-more"
              @click="moreOpen = !moreOpen"
            >
              <Icon name="more" :size="16" />
            </button>
            <Menu :open="moreOpen" :items="moreItems" :info="snap.kernel_running ? menuInfo : undefined" :label="tr('更多操作')" :anchor="moreAnchor" @select="onMore" @close="moreOpen = false" />
          </div>
        </template>
      </template>
    </PageHeader>

    <div v-if="activeTab === 'running'" id="rules-panel" class="tab-panel rules-running" role="tabpanel" aria-labelledby="rules-panel-tab-running">
    <div
      v-if="rules.length && filtersOpen"
      id="rule-filter-panel"
      class="conn-filter-drawer rule-filters"
      role="region"
      :aria-label="tr('筛选')"
      data-testid="rule-filter-panel"
    >
      <SelectField
        v-model="kind"
        :options="kindOptions"
        :sheet="compact"
        size="sm"
        :label="tr('按类型筛选')"
        class="rule-filter"
        :class="{ filtered: kind !== 'all' }"
        data-testid="rule-kind-filter"
      />
      <SelectField
        v-model="proxy"
        :options="proxyOptions"
        :sheet="compact"
        size="sm"
        :label="tr('按策略筛选')"
        class="rule-filter"
        :class="{ filtered: proxy !== 'all' }"
        data-testid="rule-proxy-filter"
      />
      <button
        v-if="disabledCount > 0"
        type="button"
        class="chip-btn"
        :class="{ active: onlyDisabled }"
        :aria-pressed="onlyDisabled"
        data-testid="rule-disabled-filter"
        @click="onlyDisabled = !onlyDisabled"
      > {{ tr('已禁用') }} {{ disabledCount }}
      </button>
      <button
        v-if="activeFilters.length"
        type="button"
        class="btn ghost sm rule-filter-reset"
        data-testid="reset-rule-toolbar"
        @click="resetFilters"
      >{{ tr('重置') }}</button>
    </div>
    <div
      v-else-if="activeFilters.length"
      class="conn-active-chips"
      role="region"
      :aria-label="tr('筛选')"
      data-testid="rule-active-chips"
    >
      <button
        v-for="chip in activeFilters"
        :key="chip.id"
        type="button"
        class="chip-btn conn-active-chip active"
        :data-testid="`rule-active-chip-${chip.id}`"
        @click="chip.clear()"
      >
        <span class="conn-quick-label">{{ chip.label }}</span>
        <Icon name="x" :size="12" />
      </button>
    </div>

    <div
      v-if="warningCount > 0"
      class="banner warn small"
      role="status"
      data-testid="rules-visual-warnings"
    >
      <Icon name="alert" :size="15" />
      <span class="grow">
        {{ tr('有 {0} 条可视化分流规则的目标在当前配置中不存在，已改用 DIRECT。', { 0: warningCount }) }}
      </span>
      <button type="button" class="btn ghost sm" @click="openVisualRules()">
        {{ tr('修改规则') }}
      </button>
    </div>

    <Skeleton v-if="loading && !rules.length && snap.kernel_running" variant="list" :rows="8" />

    <section v-if="matcherOpen" id="rule-matcher-panel" class="card rule-matcher" data-testid="rule-matcher-panel">
      <div class="rule-matcher-head">
        <h2 class="rule-matcher-title">{{ tr('规则匹配测试') }}</h2>
        <button
          v-if="matchTarget || matchPort || matchProcess || matchSrcIp || matchNetwork || matchResolveDns || matchResult || matchError"
          type="button"
          class="btn ghost sm"
          data-testid="rule-match-clear"
          @click="clearMatch()"
        >
          {{ tr('清空') }}
        </button>
        <button
          type="button"
          class="icon-btn sm"
          :aria-label="tr('收起匹配测试')"
          data-testid="rule-match-close"
          @click="toggleMatcher"
        >
          <Icon name="x" :size="14" />
        </button>
      </div>

      <form class="rule-matcher-form" data-testid="rule-match-form" @submit.prevent="runMatch">
        <div class="rule-matcher-row">
          <input
            ref="matchInputRef"
            v-model="matchTarget"
            class="input mono grow"
            type="text"
            :placeholder="tr('目标域名或 IP')"
            spellcheck="false"
            autocomplete="off"
            autocapitalize="off"
            enterkeyhint="search"
            :disabled="!snap.kernel_running"
            :aria-label="tr('目标域名或 IP')"
            :aria-invalid="matchError ? 'true' : undefined"
            data-testid="rule-match-target"
            @input="matchError = null"
          />
          <button
            type="submit"
            class="btn sm"
            :class="{ primary: !newRulePrefill && snap.kernel_running }"
            :disabled="!snap.kernel_running || matchPending"
            :aria-busy="matchPending || undefined"
            data-testid="rule-match-submit"
          >
            <span v-if="matchPending" class="spinner xs" aria-hidden="true" />
            {{ matchPending ? tr('匹配中') : tr('测试') }}
          </button>
        </div>
        <div class="rule-matcher-options">
          <button
            type="button"
            class="btn ghost sm"
            :class="{ active: matchExtraOpen || Boolean(matchPort || matchProcess || matchSrcIp || matchNetwork || matchResolveDns) }"
            :aria-expanded="matchExtraOpen"
            aria-controls="rule-match-optional"
            data-testid="rule-match-extra-toggle"
            @click="matchExtraOpen = !matchExtraOpen"
          >
            <Icon :name="matchExtraOpen ? 'chevron-down' : 'chevron-right'" :size="13" />
            {{ tr('高级选项') }}
          </button>
        </div>

        <div v-if="matchExtraOpen" id="rule-match-optional" class="rule-matcher-extra" data-testid="rule-match-extra">
          <label class="rule-matcher-field">
            <span class="small muted">{{ tr('目标端口') }}</span>
            <input
              v-model="matchPort"
              class="input mono"
              type="text"
              inputmode="numeric"
              placeholder="443"
              :disabled="!snap.kernel_running"
              data-testid="rule-match-port"
              @input="matchError = null"
            />
          </label>
          <label class="rule-matcher-field grow">
            <span class="small muted">{{ tr('进程名或路径') }}</span>
            <input
              v-model="matchProcess"
              class="input mono"
              type="text"
              placeholder="curl"
              spellcheck="false"
              autocomplete="off"
              :disabled="!snap.kernel_running"
              data-testid="rule-match-process"
              @input="matchError = null"
            />
          </label>
          <label class="rule-matcher-field">
            <span class="small muted">{{ tr('来源 IP') }}</span>
            <input
              v-model="matchSrcIp"
              class="input mono"
              type="text"
              placeholder="192.168.1.10"
              spellcheck="false"
              autocomplete="off"
              :disabled="!snap.kernel_running"
              data-testid="rule-match-src-ip"
              @input="matchError = null"
            />
          </label>
          <div class="rule-matcher-field">
            <span class="small muted">{{ tr('网络协议') }}</span>
            <Segmented
              v-model="matchNetwork"
              :options="MATCH_NETWORK_OPTIONS"
              size="sm"
              :disabled="!snap.kernel_running"
              :label="tr('网络协议')"
              data-testid="rule-match-network"
            />
          </div>
          <div class="rule-matcher-dns">
            <label class="rule-matcher-dns-opt small">
              <input
                v-model="matchResolveDns"
                type="checkbox"
                :disabled="!snap.kernel_running"
                aria-describedby="rule-match-dns-scope"
                data-testid="rule-match-resolve-dns"
              />
              <span>{{ tr('允许直连 DNS 解析') }}</span>
            </label>
            <span id="rule-match-dns-scope" class="muted small">
              {{ matchResolveDns
                ? tr('仅在勾选且遇到未带 no-resolve 的 IP 规则时发起直连 DNS 解析')
                : tr('仅检查生效规则和缓存的规则集，不联网。') }}
            </span>
          </div>
        </div>

        <p v-if="!snap.kernel_running" class="muted small rule-matcher-status" role="status" data-testid="rule-match-blocked">
          {{ tr('内核未运行，连接后可测试规则匹配') }}
        </p>
        <p v-if="matchError" class="field-error small rule-matcher-status" role="alert" data-testid="rule-match-error">
          <Icon name="alert" :size="13" /> {{ matchError }}
        </p>
      </form>

      <div v-if="matchResult" class="rule-matcher-result" aria-live="polite" data-testid="rule-match-result">
        <p class="muted small rule-matcher-summary" data-testid="rule-match-summary">
          <span class="rule-matcher-summary-label">{{ tr('匹配结果') }}</span>
          <span class="mono">{{ matchResult.normalized_host || matchResult.normalized_ip || matchTarget.trim() }}<template v-if="matchResult.effective_port != null">:{{ matchResult.effective_port }}</template><template v-if="matchResult.effective_network"> · {{ matchResult.effective_network.toUpperCase() }}</template><template v-if="matchResult.effective_src_ip"> · {{ matchResult.effective_src_ip }}</template><template v-if="matchResult.effective_process"> · {{ matchResult.effective_process }}</template></span>
        </p>

        <div
          v-if="matchResult.dns_used || matchResult.fake_ip_detected"
          class="rule-matcher-dns-basis small"
          data-testid="rule-match-dns-basis"
        >
          <span v-if="matchResult.dns_used" class="muted">{{ tr('已通过 DNS 解析辅助判定') }}</span>
          <span v-if="matchResult.resolved_ips?.length" class="mono muted">
            {{ tr('解析结果') }}: {{ matchResult.resolved_ips.join(', ') }}
          </span>
          <span v-if="matchResult.fake_ip_detected" class="muted" data-testid="rule-match-fake-ip">
            {{ tr('检测到 FakeIP，已回退真实解析') }}
          </span>
        </div>

        <div v-if="matchResult.matched" class="rule-matcher-hit" data-testid="rule-match-hit">
          <dl class="rule-matcher-facts">
            <dt>{{ tr('命中规则') }}</dt>
            <dd>
              <strong>{{ payloadOf(matchResult.matched) || kindOf(matchResult.matched) }}</strong>
              <span class="muted">{{ matchResult.matched.payload ? `${kindOf(matchResult.matched)} · ` : '' }}{{ tr('第 {0} 条', { 0: matchResult.matched.row_index + 1 }) }}</span>
            </dd>
            <template v-if="matchResult.matched.sub_rule">
              <dt>{{ tr('规则集条目') }}</dt>
              <dd data-testid="rule-match-sub-rule">{{ matchResult.matched.sub_rule }}</dd>
            </template>
            <dt>{{ tr('策略') }}</dt>
            <dd>
              <button
                v-if="isGroup(matchResult.matched.proxy)"
                type="button"
                class="link-btn rule-match-group"
                :aria-label="tr('前往代理组「{0}」', { 0: matchResult.matched.proxy })"
                data-testid="rule-match-open-group"
                @click="openProxyGroup(matchResult.matched.proxy)"
              >{{ matchResult.matched.proxy }}</button>
              <strong v-else>{{ matchResult.matched.proxy }}</strong>
            </dd>
          </dl>
          <div class="rule-matcher-actions">
            <button
              type="button"
              class="btn ghost sm"
              data-testid="rule-match-locate"
              @click="locateRuleRow(matchResult.matched.row_index, matchResult.matched.rule_key)"
            >
              {{ tr('定位规则') }}
            </button>
            <button
              v-if="isRuleSetKind(matchResult.matched.kind) && matchResult.matched.payload"
              type="button"
              class="btn ghost sm"
              data-testid="rule-match-open-ruleset"
              @click="openRuleSet(matchResult.matched.payload)"
            >
              {{ tr('查看规则集') }}
            </button>
            <button
              v-if="!newRulePrefill"
              ref="newRuleButton"
              type="button"
              class="btn sm"
              data-testid="rule-match-create-visual-rule"
              @click="openNewRule"
            >{{ tr('新建规则') }}</button>
          </div>
        </div>
        <div v-else class="rule-matcher-miss-block">
          <p class="muted small rule-matcher-miss" data-testid="rule-match-miss">
            {{ tr('未静态命中任何规则') }}
          </p>
          <div class="rule-matcher-actions">
            <button
              v-if="!newRulePrefill"
              ref="newRuleButton"
              type="button"
              class="btn sm"
              data-testid="rule-match-create-visual-rule"
              @click="openNewRule"
            >{{ tr('新建规则') }}</button>
          </div>
        </div>

        <div v-if="newRulePrefill" class="rule-matcher-new" data-testid="rule-match-new-rule">
          <RuleForm
            ref="newRule"
            :prefill="newRulePrefill"
            :rules="store.visualRules.value.rules"
            :profile-id="snap.active_id"
            :submit-label="tr('保存')"
            :busy="newRuleSaving"
            :compact="compact"
            primary
            @submit="saveNewRule"
            @cancel="closeNewRule"
            @edit-existing="(id) => store.openRulesAction('custom', { editRuleId: id })"
          />
          <p v-if="newRuleError" class="field-error small" role="alert">{{ newRuleError }}</p>
        </div>

        <div v-if="matchResult.skipped_disabled.length" class="rule-matcher-section" data-testid="rule-match-skipped">
          <div class="rule-matcher-section-head small">
            <strong>{{ tr('已跳过 {0} 条临时禁用规则', { 0: matchResult.skipped_disabled.length }) }}</strong>
          </div>
          <ul class="rule-matcher-list">
            <li
              v-for="(item, idx) in matchResult.skipped_disabled"
              :key="`skip-${item.row_index}-${idx}`"
              class="rule-matcher-item small"
              data-testid="rule-match-skipped-item"
            >
              <div class="rule-matcher-item-main">
                <span class="mono muted">#{{ item.row_index + 1 }}</span>
                <span class="mono small">{{ kindOf(item) }}</span>
                <span v-if="item.payload" class="mono">{{ payloadOf(item) }}</span>
                <span class="muted" aria-hidden="true">→</span>
                <span class="mono">{{ item.proxy }}</span>
                <code v-if="item.sub_rule" class="mono muted">({{ item.sub_rule }})</code>
              </div>
              <button
                type="button"
                class="btn ghost sm"
                @click="locateRuleRow(item.row_index, item.rule_key)"
              >{{ tr('定位') }}</button>
            </li>
          </ul>
        </div>

        <div v-if="matchResult.preceding_uncertain.length" class="rule-matcher-section" data-testid="rule-match-uncertain">
          <div class="rule-matcher-section-head small">
            <strong>{{ tr('前置待核验（{0}）', { 0: matchResult.preceding_uncertain.length }) }}</strong>
            <span class="muted">{{ tr('以下规则位于确认命中之前，静态条件下无法完全排除') }}</span>
          </div>
          <ul class="rule-matcher-list">
            <li
              v-for="(item, idx) in matchResult.preceding_uncertain"
              :key="`uncertain-${item.row_index}-${idx}`"
              class="rule-matcher-item small"
              data-testid="rule-match-uncertain-item"
            >
              <div class="rule-matcher-item-body">
                <div class="rule-matcher-item-main">
                  <span class="mono muted">#{{ item.row_index + 1 }}</span>
                  <span class="mono small">{{ kindOf(item) }}</span>
                  <span v-if="item.payload" class="mono">{{ payloadOf(item) }}</span>
                  <span class="muted" aria-hidden="true">→</span>
                  <span class="mono">{{ item.proxy }}</span>
                </div>
                <p class="muted small rule-matcher-reason">{{ tr(item.reason) }}</p>
              </div>
              <div class="rule-matcher-item-actions">
                <button
                  type="button"
                  class="btn ghost sm"
                  @click="locateRuleRow(item.row_index, item.rule_key)"
                >{{ tr('定位') }}</button>
                <button
                  v-if="item.provider_name"
                  type="button"
                  class="btn ghost sm"
                  data-testid="rule-match-uncertain-provider"
                  @click="openRuleSet(item.provider_name)"
                >
                  {{ tr('查看规则集') }}
                </button>
                <button
                  v-if="item.needs_dns"
                  type="button"
                  class="btn ghost sm"
                  data-testid="rule-match-uncertain-dns"
                  @click="openDnsFromMatcher()"
                >
                  {{ tr('DNS 查询') }}
                </button>
              </div>
            </li>
          </ul>
        </div>
      </div>
    </section>

    <EmptyState v-if="!snap.kernel_running" compact variant="unavailable" icon="route" :title="tr('内核未运行')" :description="tr('连接后可查看生效的规则并测试匹配结果。')">
      <template #action>
        <button
          type="button"
          class="btn primary sm"
          :disabled="store.connecting.value"
          :aria-busy="store.connecting.value || undefined"
          data-testid="empty-connect"
          @click="store.connect()"
        >
          <span v-if="store.connecting.value" class="spinner xs" aria-hidden="true" />
          <Icon v-else :name="store.hasProfiles.value ? 'power' : 'plus'" :size="14" />
          {{ store.hasProfiles.value ? (store.connecting.value ? tr('连接中') : tr('立即连接')) : tr('添加配置') }}
        </button>
      </template>
    </EmptyState>
    <EmptyState v-else-if="loaded && error && !rules.length" variant="error" :title="tr('读取失败')" :description="error">
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="retry-rules" @click="load()">{{ tr('重试') }}</button>
      </template>
    </EmptyState>
    <EmptyState v-else-if="loaded && !rules.length" variant="no-data" icon="route" :title="tr('没有规则')" :description="tr('当前配置没有可显示的分流规则。')">
      <template #action>
        <button type="button" class="btn ghost sm" @click="load()">{{ tr('刷新') }}</button>
      </template>
    </EmptyState>
    <EmptyState v-else-if="rules.length && !filtered.length" variant="no-match" :title="tr('没有匹配的规则')" :description="tr('换一个关键词或筛选条件，或清空当前筛选。')">
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="clear-rule-filter" @click="resetFilters">{{ tr('清空筛选') }}</button>
      </template>
    </EmptyState>

    <div
      v-if="filtered.length"
      ref="scroller"
      class="card list-card rule-scroll"
      :class="{ 'custom-cols': !compact && ruleCols.customized.value, 'has-hits': hasHits }"
      :style="ruleScrollStyle"
      data-testid="rule-scroll"
      @scroll="virtual.onScroll"
    >
      <!-- Column captions: without them the hit count and last-hit time are bare numbers. -->
      <div
        v-if="!compact"
        class="rule-head"
        data-testid="rule-head"
        @contextmenu="openHeadMenu"
      >
        <span class="rule-kind-cell rule-head-cell"> {{ tr('类型') }} <span
            class="col-resizer"
            :class="{ active: ruleCols.resizingId.value === 'kind' }"
            role="separator"
            aria-orientation="vertical"
            :title="tr('拖拽调整列宽，双击恢复默认')"
            data-testid="col-resize-rule-kind"
            @pointerdown="ruleCols.startResize('kind', $event)"
            @dblclick="ruleCols.resetColumn('kind', $event)"
            @click.stop
          />
        </span>
        <span class="rule-head-main rule-head-cell"> {{ tr('内容') }} <span
            class="col-resizer"
            :class="{ active: ruleCols.resizingId.value === 'payload' }"
            role="separator"
            aria-orientation="vertical"
            :title="tr('拖拽调整列宽，双击恢复默认')"
            data-testid="col-resize-rule-payload"
            @pointerdown="ruleCols.startResize('payload', $event)"
            @dblclick="ruleCols.resetColumn('payload', $event)"
            @click.stop
          />
        </span>
        <span class="rule-head-proxy rule-head-cell"> {{ tr('策略') }} <span
            class="col-resizer"
            :class="{ active: ruleCols.resizingId.value === 'proxy' }"
            role="separator"
            aria-orientation="vertical"
            :title="tr('拖拽调整列宽，双击恢复默认')"
            data-testid="col-resize-rule-proxy"
            @pointerdown="ruleCols.startResize('proxy', $event)"
            @dblclick="ruleCols.resetColumn('proxy', $event)"
            @click.stop
          />
        </span>
        <template v-if="hasHits">
          <span class="rule-hit rule-head-cell">
            <button
              type="button"
              class="th-sort num"
              :class="{ active: sort === 'hits' }"
              :aria-pressed="sort === 'hits'"
              :aria-label="sort === 'hits' ? tr('点击恢复默认顺序') : tr('按命中次数排序')"
              :title="sort === 'hits' ? tr('点击恢复默认顺序') : tr('点击按命中次数降序排列')"
              data-testid="rule-sort-hits"
              @click="sort = sort === 'hits' ? 'order' : 'hits'"
            > {{ tr('命中') }}<Icon v-if="sort === 'hits'" name="down" :size="11" />
            </button>
            <span
              class="col-resizer"
              :class="{ active: ruleCols.resizingId.value === 'hit' }"
              role="separator"
              aria-orientation="vertical"
              :title="tr('拖拽调整列宽，双击恢复默认')"
              data-testid="col-resize-rule-hit"
              @pointerdown="ruleCols.startResize('hit', $event)"
              @dblclick="ruleCols.resetColumn('hit', $event)"
              @click.stop
            />
          </span>
        </template>
        <span class="rule-actions"><span class="sr-only">{{ tr('操作') }}</span></span>
      </div>
      <div v-if="virtual.offset.value" class="rule-spacer" aria-hidden="true" :style="{ height: `${virtual.offset.value}px` }" />
      <div
        v-for="({ rule, index, customRule, source }, position) in visibleRows"
        :key="rule.key ?? `i${index}`"
        :ref="(el) => bindRuleRow(el, rule.key ?? `i${index}`, virtual.window.value.start + position)"
        class="rule-row"
        :class="{ 'is-compact': compact, disabled: rule.disabled, highlighted: highlightedRowIndex === index }"
        :data-row-index="virtual.window.value.start + position"
        :data-rule-index="index"
        :data-rule-key="rule.key ?? undefined"
        :data-rule-source="source"
        :data-rule-disabled="rule.disabled ? 'true' : undefined"
        :data-rule-highlighted="highlightedRowIndex === index ? 'true' : undefined"
        data-testid="rule-row"
        @contextmenu="openRowMenu(rule, $event)"
      >
        <span class="rule-kind-cell" :class="{ 'no-payload': !rule.payload }">
          <!-- Plain text on phones: too small to tap, and the row menu filters by both. -->
          <component
            :is="compact ? 'span' : 'button'"
            :type="compact ? undefined : 'button'"
            class="rule-kind"
            :class="{ filtered: kind === kindOf(rule) }"
            :aria-pressed="compact ? undefined : kind === kindOf(rule)"
            :title="compact ? undefined : kind === kindOf(rule) ? `${kindOf(rule)} · ${tr('取消类型筛选')}` : tr('仅看 {0} 规则', { 0: kindOf(rule) })"
            data-testid="rule-kind-tag"
            @click="compact || toggleKind(rule)"
          >
            <span class="ellipsis"><HighlightText :text="kindOf(rule)" :query="query" /></span>
          </component>
          <span
            v-if="compact"
            class="rule-source-tag"
            :class="`is-${source}`"
            :data-rule-source="source"
            data-testid="rule-source-tag"
          >{{ ruleSourceLabel(source) }}</span>
          <span v-if="rule.disabled && !compact" class="rule-off-tag" :title="tr('临时禁用，重启后恢复')" data-testid="rule-off-tag">{{ tr('已禁用') }}</span>
        </span>
        <span v-if="!compact || rule.payload" class="rule-payload ellipsis" :title="payloadOf(rule)">
          <template v-if="rule.payload">
            <span class="rule-payload-text ellipsis">
              <HighlightText :text="payloadOf(rule)" :query="query" />
            </span>
          </template>
          <template v-else>—</template>
          <span
            v-if="!compact"
            class="rule-source-tag"
            :class="`is-${source}`"
            :data-rule-source="source"
            data-testid="rule-source-tag"
          >{{ ruleSourceLabel(source) }}</span>
          <button
            v-if="!compact && isRuleSet(rule)"
            type="button"
            class="icon-btn xs rule-open-provider"
            :title="tr('查看规则集「{0}」详情', { 0: rule.payload })"
            :aria-label="tr('查看规则集 {0}', { 0: rule.payload })"
            data-testid="rule-open-provider"
            @click="openRuleSet(rule.payload)"
          >
            <Icon name="external" :size="12" />
          </button>
        </span>
        <span class="rule-proxy" :data-policy="rule.proxy.toUpperCase()">
          <component
            :is="compact ? 'span' : 'button'"
            :type="compact ? undefined : 'button'"
            class="rule-proxy-badge"
            :class="{ link: !compact, filtered: !isGroup(rule.proxy) && proxy === rule.proxy }"
            :title="compact ? undefined : isGroup(rule.proxy) ? tr('前往代理组「{0}」', { 0: rule.proxy }) : proxy === rule.proxy ? tr('取消策略筛选') : tr('仅看策略「{0}」', { 0: rule.proxy })"
            :data-testid="isGroup(rule.proxy) ? 'rule-proxy-link' : 'rule-proxy-filter-tag'"
            @click="compact || onPolicyClick(rule.proxy)"
          >
            <HighlightText :text="rule.proxy" :query="query" />
          </component>
        </span>
        <span v-if="hasHits" class="rule-stats">
          <button
            v-if="(rule.hit_count ?? 0) > 0"
            type="button"
            class="rule-hit rule-hit-link mono"
            :title="`${hitTitle(rule)} · ${tr('查看命中连接')}`"
            :aria-label="`${hitLabel(rule)} · ${tr('查看命中连接')}`"
            data-rule-hit
            data-testid="rule-view-hits"
            @click="openRuleConnections(rule)"
          >
            {{ compact ? hitLabel(rule) : hitText(rule) }}
          </button>
          <span v-else class="rule-hit mono" :title="hitTitle(rule)" data-rule-hit>
            {{ compact ? hitLabel(rule) : hitText(rule) }}
          </span>
        </span>
        <div v-if="compact && (rule.disabled || customRule)" class="rule-status small">
          <span v-if="rule.disabled" class="rule-off-tag" :title="tr('临时禁用，重启后恢复')" data-testid="rule-off-tag">{{ tr('已禁用') }}</span>
          <button
            v-if="rule.disabled && rule.key"
            type="button"
            class="btn ghost sm rule-toggle pinned"
            :disabled="toggling[rule.key]"
            :aria-busy="toggling[rule.key] || undefined"
            :aria-label="tr('启用规则 {0}', { 0: labelOf(rule) })"
            data-testid="rule-toggle"
            @click="toggle(rule)"
          >{{ toggling[rule.key] ? tr('恢复中') : tr('启用') }}</button>
          <template v-if="customRule">
            <button
              type="button"
              class="btn ghost sm rule-edit-custom"
              :aria-label="tr('编辑自定义规则 {0}', { 0: labelOf(rule) })"
              data-testid="rule-edit-custom"
              @click="editCustomRule(customRule)"
            >
              <Icon name="edit" :size="13" />
              <span>{{ tr('编辑规则') }}</span>
            </button>
            <button
              type="button"
              class="btn ghost sm rule-toggle rule-custom-toggle pinned"
              :disabled="Boolean(togglingCustom[customRule.id])"
              :aria-busy="togglingCustom[customRule.id] || undefined"
              :aria-pressed="customRule.enabled"
              :aria-label="customRule.enabled ? tr('停用自定义规则 {0}', { 0: labelOf(rule) }) : tr('启用自定义规则 {0}', { 0: labelOf(rule) })"
              data-testid="rule-custom-toggle"
              @click="toggleCustomRule(customRule)"
            >{{ togglingCustom[customRule.id] ? tr('保存中') : customRule.enabled ? tr('停用') : tr('启用') }}</button>
          </template>
        </div>
        <span class="rule-actions">
          <button
            v-if="!compact"
            type="button"
            class="icon-btn sm rule-copy"
            :aria-label="tr('复制规则 {0}', { 0: labelOf(rule) })"
            :title="tr('复制规则')"
            data-testid="rule-copy"
            @click="copyRuleRow(rule)"
          >
            <Icon name="copy" :size="13" />
          </button>
          <button
            v-if="!compact && customRule"
            type="button"
            class="icon-btn sm rule-edit-custom"
            :aria-label="tr('编辑自定义规则 {0}', { 0: labelOf(rule) })"
            :title="tr('编辑规则')"
            data-testid="rule-edit-custom"
            @click="editCustomRule(customRule)"
          >
            <Icon name="edit" :size="13" />
          </button>
          <button
            v-if="!compact && customRule"
            type="button"
            class="btn ghost sm rule-toggle rule-custom-toggle"
            :class="{ pinned: !customRule.enabled || Boolean(togglingCustom[customRule.id]) }"
            :disabled="Boolean(togglingCustom[customRule.id])"
            :aria-busy="togglingCustom[customRule.id] || undefined"
            :aria-pressed="customRule.enabled"
            :aria-label="customRule.enabled ? tr('停用自定义规则 {0}', { 0: labelOf(rule) }) : tr('启用自定义规则 {0}', { 0: labelOf(rule) })"
            :title="customRule.enabled ? tr('停用此自定义规则') : tr('启用此自定义规则')"
            data-testid="rule-custom-toggle"
            @click="toggleCustomRule(customRule)"
          >
            {{ togglingCustom[customRule.id] ? tr('保存中') : customRule.enabled ? tr('停用') : tr('启用') }}
          </button>
          <button
            v-if="!compact && rule.key && (!customRule || rule.disabled)"
            type="button"
            class="btn ghost sm rule-toggle"
            :class="{ pinned: rule.disabled || toggling[rule.key] }"
            :disabled="toggling[rule.key]"
            :aria-busy="toggling[rule.key] || undefined"
            :aria-label="rule.disabled ? tr('启用规则 {0}', { 0: labelOf(rule) }) : tr('临时禁用规则 {0}', { 0: labelOf(rule) })"
            data-testid="rule-toggle"
            @click="toggle(rule)"
          >
            {{ toggling[rule.key] ? (rule.disabled ? tr('恢复中') : tr('禁用中')) : rule.disabled ? tr('启用') : tr('禁用') }}
          </button>
          <button
            v-if="compact"
            type="button"
            class="icon-btn sm rule-row-more"
            aria-haspopup="menu"
            :aria-label="`${tr('规则操作')} · ${labelOf(rule)}`"
            :title="tr('更多操作')"
            data-testid="rule-row-menu"
            @click="openMobileRowMenu(rule, $event)"
          >
            <Icon name="more" :size="17" />
          </button>
        </span>
      </div>
      <div v-if="virtual.tail.value" class="rule-spacer" aria-hidden="true" :style="{ height: `${virtual.tail.value}px` }" />
    </div>

    <ContextMenu
      :open="Boolean(ctxMenu)"
      :x="ctxMenu?.x ?? 0"
      :y="ctxMenu?.y ?? 0"
      :items="ctxMenu?.items ?? []"
      :info="ctxMenu?.info"
      :label="tr('规则操作')"
      @select="onContextSelect"
      @close="closeCtxMenu"
    />
    <UnsavedDialog
      :open="newRuleGuard.asking.value"
      :message="tr('这条规则还没有保存，放弃后无法恢复。')"
      discard-test-id="discard-new-rule"
      @keep="newRuleGuard.keep"
      @discard="newRuleGuard.discard"
    />
    </div>

    <div v-else-if="activeTab === 'apps'" id="rules-panel" class="tab-panel" role="tabpanel" aria-labelledby="rules-panel-tab-apps">
      <AppRulesPanel :compact="compact" />
    </div>

    <div v-else-if="activeTab === 'sets'" id="rules-panel" class="tab-panel" role="tabpanel" aria-labelledby="rules-panel-tab-sets">
      <ResourcesView scope="rule" :compact="compact" />
    </div>

    <div v-else id="rules-panel" class="tab-panel" role="tabpanel" aria-labelledby="rules-panel-tab-custom">
    <VisualRulesModal
      embedded
      :open="activeTab === 'custom'"
      :profile-id="visualRulesProfileId ?? snap.active_id"
      :compact="compact"
      :prefill="visualRulePrefill"
      :edit="visualRuleEdit"
      @saved="onVisualRulesSaved"
    />
    </div>

    <RuleSetForm v-if="setDialog === 'form'" open :item="null" :compact="compact" @close="closeSetForm" />
    <RulePacks v-if="setDialog === 'packs'" open :compact="compact" @close="setDialog = null" />
    <GeoPanel v-if="setDialog === 'geo'" dialog :compact="compact" @close="setDialog = null" />
  </div>
</template>

<style scoped>
.rule-matcher {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px 16px;
}

.rule-matcher-head {
  display: flex;
  align-items: center;
  gap: 6px;
}

.rule-matcher-title {
  margin: 0 auto 0 0;
  font-size: 15px;
  font-weight: 660;
}

.rule-matcher-form {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rule-matcher-row,
.rule-matcher-options {
  display: flex;
  align-items: center;
  gap: 8px;
}

.rule-matcher-options {
  flex-wrap: wrap;
  column-gap: 16px;
}

.rule-matcher-options > .btn {
  margin-left: -8px;
}

.rule-matcher-row .input {
  flex: 1 1 0;
  min-width: 0;
}

.rule-matcher-extra {
  display: grid;
  grid-template-columns: minmax(96px, 0.65fr) minmax(128px, 1.5fr) minmax(132px, 1fr) auto;
  gap: 10px;
}

@container main (max-width: 760px) {
  .rule-matcher-extra {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.compact .rule-matcher {
  gap: 8px;
  padding: 10px var(--space-3) 14px;
}

.compact .rule-matcher .btn.sm {
  min-height: var(--touch-min);
}

.compact .rule-matcher .icon-btn {
  width: var(--touch-min);
  height: var(--touch-min);
  margin-right: -6px;
}

.compact .rule-matcher-extra {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.compact .rule-matcher-field :deep(.segment) {
  flex: 1 1 0;
  justify-content: center;
  padding-inline: 3px;
}

.compact .rule-matcher-field :deep(.segmented) {
  min-height: var(--touch-min);
}

.rule-matcher-dns {
  grid-column: 1 / -1;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 12px;
}

.compact .rule-matcher-dns-opt {
  min-height: var(--touch-min);
}

.rule-matcher-dns-opt {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  cursor: pointer;
  color: var(--text-2);
  user-select: none;
}

.rule-matcher-dns-basis {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.rule-matcher-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.rule-matcher-field .input {
  width: 100%;
  min-width: 0;
}

.rule-matcher-status {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
}

.rule-matcher-result {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 4px;
  overflow-wrap: anywhere;
}

.rule-matcher-summary {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  margin: 0;
}

.rule-matcher-summary-label {
  flex: none;
  font-weight: 600;
  color: var(--text-2);
}

.rule-matcher-hit {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rule-matcher-facts {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 6px 16px;
  margin: 0;
}

.rule-matcher-facts dt {
  color: var(--text-3);
}

.rule-matcher-facts dd {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 2px 8px;
  margin: 0;
}

.rule-matcher-new {
  padding-top: 12px;
  border-top: 1px solid var(--separator);
}

.rule-matcher-new :deep(.vr-panel) {
  padding: 0;
  border: 0;
  background: none;
}

.rule-matcher-actions {
  margin-left: -8px;
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.rule-matcher-miss {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
}

.rule-matcher-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rule-matcher-section-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.rule-matcher-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rule-matcher-item {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 0;
}

.rule-matcher-item-body {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1 1 200px;
}

.rule-matcher-item-main {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.rule-matcher-reason {
  margin: 0;
}

.rule-matcher-item-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.rule-row.highlighted {
  background: color-mix(in srgb, var(--accent) 14%, transparent);
  box-shadow: inset 3px 0 0 var(--accent);
}

.rule-matcher-miss-block {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rule-matcher-toggle.active {
  background: var(--accent-soft);
  color: var(--accent-ink);
}
</style>
