<script setup lang="ts">
import { computed, defineComponent, h, nextTick, ref, watch } from 'vue'
import { tr } from '../lib/i18n'
import { ruleKindSearchText } from '../lib/clashKeywords'
import { useStore } from '../lib/store'
import {
  formatVisualRuleLine,
  LANDING_GROUP_NAME,
  visualRuleSupportsNoResolve,
  type VisualRule,
  type VisualRulePosition,
  type VisualRuleScope,
  type VisualRulesPreview,
} from '../lib/types'
import {
  buildLocalVisualRulesPreview,
  BUILTIN_VISUAL_RULE_POLICIES,
  getVisualRulePolicyTone,
  parseBatchVisualRules,
  prepareVisualRuleCandidate,
  splitVisualRulesPreview,
  visualRuleDedupKey,
  visualRuleScopeKey,
} from '../lib/visualRules'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'
import { useUnsavedGuard } from './resources/unsaved'
import UnsavedDialog from './resources/UnsavedDialog.vue'
import RuleForm, { type VisualRulePrefill } from './resources/RuleForm.vue'
import TabActions from './resources/TabActions.vue'
import { useTabSearch } from './resources/tabHeader'
import { MANUAL_POLICY, rulePolicyOptions } from './resources/text'

const REORDER_MIME = 'application/x-billow-reorder'
const QUICKFIX_PLACEHOLDER = '__quickfix__'

type ScopeFilter = 'all' | 'global' | 'profile'
type StatusFilter = 'all' | 'enabled' | 'disabled' | 'warning'
type ActivePanel = 'none' | 'form' | 'batch' | 'presets' | 'preview'

const props = withDefaults(
  defineProps<{
    open?: boolean
    profileId?: string | null
    compact?: boolean
    prefill?: VisualRulePrefill | null
    /** Open this saved rule for editing; `prefill` starts a new one when it is gone. A new object asks again. */
    edit?: { id: string } | null
    embedded?: boolean
  }>(),
  { open: true, embedded: false },
)

const emit = defineEmits<{
  close: []
  saved: []
}>()

const store = useStore()
const snap = computed(() => store.snapshot.value)
const profiles = computed(() => snap.value.profiles)

const targetProfileId = computed<string | null>(() => {
  if (props.profileId && profiles.value.some((p) => p.id === props.profileId)) return props.profileId
  return store.current.value?.id ?? profiles.value[0]?.id ?? null
})
const targetProfile = computed(() =>
  targetProfileId.value ? profiles.value.find((p) => p.id === targetProfileId.value) ?? null : null,
)

// Core state
const draftRules = ref<VisualRule[]>([])
const initialSnapshot = ref('')
const activePanel = ref<ActivePanel>('none')
const formError = ref<string | null>(null)
const editingRuleId = ref<string | null>(null)
const openRuleMenuId = ref<string | null>(null)

/** The open form and what it starts from; a new key starts it afresh. */
const ruleForm = ref<{ submit: () => boolean; filled: boolean; changed: boolean; scope: () => VisualRuleScope } | null>(null)
const formFilled = computed(() => Boolean(ruleForm.value?.filled))
/** A form filled in from elsewhere, e.g. a connection or a saved rule, holds no work of the user's until it is changed. */
const formTouched = computed(() => Boolean(formPrefill.value || editingRuleId.value ? ruleForm.value?.changed : ruleForm.value?.filled))
/** Why a new rule is on screen when an existing one was asked for. */
const formNotice = ref<string | null>(null)
/** The saved rule the form was filled from, to notice when it changes elsewhere. Empty for a rule not saved yet. */
const formSource = ref('')
/** The form holds the user's changes to a rule that was changed elsewhere as well. */
const formOutdated = ref(false)
const formKey = ref(0)
const formPrefill = ref<VisualRulePrefill | null>(null)
const editingRule = computed(() => draftRules.value.find((rule) => rule.id === editingRuleId.value) ?? null)

const formOpen = computed(() => activePanel.value === 'form')
const batchOpen = computed(() => activePanel.value === 'batch')
const presetsOpen = computed(() => activePanel.value === 'presets')
const previewOpen = computed(() => activePanel.value === 'preview')
const emptyState = computed(() => !draftRules.value.length && activePanel.value === 'none')

// Search & filter state
const searchQuery = ref('')
const scopeFilter = ref<ScopeFilter>('all')
const statusFilter = ref<StatusFilter>('all')
const policyFilter = ref('')

/** On the page the search field is in the header; the dialog has its own. */
const inHeader = useTabSearch({
  query: searchQuery,
  placeholder: () => tr('搜索规则'),
  testId: 'visual-rules-search',
  count: () => (hasActiveFilters.value ? `${visibleRules.value.length} / ${draftRules.value.length}` : undefined),
  hidden: () => !draftRules.value.length || activePanel.value !== 'none',
})

const filterOpen = ref(false)
const filterCount = computed(
  () => [scopeFilter.value !== 'all', statusFilter.value !== 'all', Boolean(policyFilter.value)].filter(Boolean).length,
)

// Selection & bulk actions state
const selectionMode = ref(false)
const selectedIds = ref<Set<string>>(new Set())
const bulkPolicy = ref('DIRECT')

// Batch import state
const batchText = ref('')
const batchPolicy = ref('DIRECT')
const batchPolicyManual = ref(false)
const batchScope = ref<'global' | 'profile'>('global')
const batchPosition = ref<VisualRulePosition>('prepend')

// Preview state
const previewLoading = ref(false)
const previewData = ref<VisualRulesPreview | null>(null)
const previewSignature = ref<string | null>(null)
const previewProfileId = ref<string | null>(null)
const previewError = ref<string | null>(null)
let previewSeq = 0

// Drag state
const draggingRuleId = ref<string | null>(null)
const dragOverRuleId = ref<string | null>(null)

let tempRuleSeq = 1

const POSITION_OPTIONS = computed((): readonly { id: VisualRulePosition; label: string }[] => [
  { id: 'prepend', label: tr('前置') },
  { id: 'before_match', label: tr('兜底前') },
])

const SCOPE_FILTER_OPTIONS = computed((): readonly { id: ScopeFilter; label: string }[] => {
  const opts: { id: ScopeFilter; label: string }[] = [
    { id: 'all', label: tr('全部 ({0})', { 0: draftRules.value.length }) },
    { id: 'global', label: tr('全局') },
  ]
  if (targetProfile.value) {
    opts.push({ id: 'profile', label: tr('当前配置') })
  }
  return opts
})

const BATCH_SCOPE_OPTIONS = computed((): readonly { id: 'global' | 'profile'; label: string }[] => {
  const opts: { id: 'global' | 'profile'; label: string }[] = [
    { id: 'global', label: tr('全局生效') },
  ]
  if (targetProfile.value) {
    opts.push({ id: 'profile', label: tr('仅「{0}」', { 0: targetProfile.value.name }) })
  }
  return opts
})

const primaryManualGroup = computed(
  () =>
    store.nodeCatalog.value.find(
      (g) => g.kind === 'manual' && !g.hidden && g.name !== 'GLOBAL' && g.name !== LANDING_GROUP_NAME,
    )?.name ?? null,
)

const validPolicyTargets = computed<Set<string>>(() => {
  const set = new Set<string>(BUILTIN_VISUAL_RULE_POLICIES)
  for (const group of store.nodeCatalog.value) {
    set.add(group.name)
    for (const node of group.nodes) {
      if (node.name) set.add(node.name)
    }
  }
  if (store.customNodes.value.overlay_enabled && store.enabledCustomNodes.value.length > 0) {
    set.add(LANDING_GROUP_NAME)
  }
  for (const node of store.enabledCustomNodes.value) {
    if (node.name) set.add(node.name)
  }
  return set
})

const hasActiveCatalog = computed(() => store.nodeCatalog.value.length > 0)

const quickFixPolicyOptions = computed<SelectOption[]>(() => [
  { value: QUICKFIX_PLACEHOLDER, label: tr('改选有效策略…'), icon: 'edit' },
  ...rulePolicyOptions(store),
])

const bulkPolicyOptions = computed<SelectOption[]>(() => rulePolicyOptions(store))

const batchPolicyOptions = computed<SelectOption[]>(() => {
  const options = rulePolicyOptions(store)
  const seen = new Set(options.map((opt) => String(opt.value)))
  const current = batchPolicy.value.trim()
  if (current && !seen.has(current)) {
    options.push({ value: current, label: current, hint: tr('自定义'), icon: 'edit' })
  }
  options.push({ value: MANUAL_POLICY, label: tr('手动输入策略名…'), icon: 'edit' })
  return options
})

const statusFilterOptions = computed<SelectOption[]>(() => {
  const opts: SelectOption[] = [
    { value: 'all', label: tr('全部状态') },
    { value: 'enabled', label: tr('已启用') },
    { value: 'disabled', label: tr('已停用') },
  ]
  if (missingTargetCount.value > 0) {
    opts.push({
      value: 'warning',
      label: tr('策略失效 ({0})', { 0: missingTargetCount.value }),
      icon: 'alert',
    })
  }
  return opts
})

const policyFilterOptions = computed<SelectOption[]>(() => {
  const policies = new Set<string>()
  for (const rule of draftRules.value) {
    if (rule.policy.trim()) policies.add(rule.policy.trim())
  }
  const opts: SelectOption[] = [{ value: '', label: tr('全部策略') }]
  for (const policy of policies) {
    opts.push({ value: policy, label: policy })
  }
  return opts
})

function serializeRules(list: readonly VisualRule[]): string {
  return JSON.stringify(
    list.map((r) => [r.enabled, r.scope, r.rule_type, r.value, r.policy, r.no_resolve, r.note, r.position ?? 'prepend']),
  )
}

const currentDraftSignature = computed(() => serializeRules(draftRules.value))

const canSave = computed(() =>
  !(batchOpen.value && batchText.value.trim()) &&
  (currentDraftSignature.value !== initialSnapshot.value || (formOpen.value && formFilled.value)),
)

const isDirty = computed(
  () =>
    props.open &&
    (currentDraftSignature.value !== initialSnapshot.value ||
      (formOpen.value && formTouched.value) ||
      (batchOpen.value && Boolean(batchText.value.trim()))),
)

const hasFreshPreview = computed(
  () =>
    previewData.value !== null &&
    previewSignature.value === currentDraftSignature.value &&
    previewProfileId.value === targetProfileId.value,
)

function rulePolicyMissing(rule: VisualRule): string | null {
  if (!rule.enabled) return null
  const appliesToTarget =
    rule.scope.kind === 'global' ||
    (targetProfileId.value !== null && rule.scope.profile_id === targetProfileId.value)

  if (hasFreshPreview.value && appliesToTarget) {
    const match = previewData.value!.warnings.find((w) => w.rule_id === rule.id)
    if (match) {
      return tr('目标策略「{0}」在当前配置中不存在，应用时将使用 DIRECT', { 0: match.policy })
    }
    return null
  }

  const activeId = snap.value.active_id
  const appliesToActive =
    activeId !== null &&
    (rule.scope.kind === 'profile'
      ? rule.scope.profile_id === activeId
      : targetProfileId.value === null || targetProfileId.value === activeId)

  if (appliesToActive) {
    const policy = rule.policy.trim()
    const warningFromStore = store.visualRuleWarnings.value.find(
      (w) => w.rule_id === rule.id && w.policy === policy,
    )
    if (warningFromStore) {
      return tr('目标策略「{0}」在当前配置中不存在，应用时将使用 DIRECT', { 0: warningFromStore.policy })
    }
    if (hasActiveCatalog.value && !validPolicyTargets.value.has(policy)) {
      return tr('目标策略「{0}」在当前配置中不存在，应用时将使用 DIRECT', { 0: rule.policy })
    }
  }
  return null
}

const missingTargetCount = computed(
  () => draftRules.value.filter((r) => Boolean(rulePolicyMissing(r))).length,
)

const hasMixedScopes = computed(() => {
  let hasGlobal = false
  let hasProfile = false
  for (const r of draftRules.value) {
    if (r.scope.kind === 'global') hasGlobal = true
    else hasProfile = true
    if (hasGlobal && hasProfile) return true
  }
  return false
})

const hasActiveFilters = computed(
  () =>
    Boolean(searchQuery.value.trim()) ||
    scopeFilter.value !== 'all' ||
    statusFilter.value !== 'all' ||
    Boolean(policyFilter.value),
)

const visibleRules = computed(() => {
  const needle = searchQuery.value.trim().toLowerCase()
  return draftRules.value
    .map((rule, index) => ({ rule, index }))
    .filter(({ rule }) => {
      if (scopeFilter.value === 'global' && rule.scope.kind !== 'global') return false
      if (scopeFilter.value === 'profile') {
        if (rule.scope.kind !== 'profile' || rule.scope.profile_id !== targetProfileId.value) return false
      }
      if (statusFilter.value === 'enabled' && !rule.enabled) return false
      if (statusFilter.value === 'disabled' && rule.enabled) return false
      if (statusFilter.value === 'warning' && !rulePolicyMissing(rule)) return false
      if (policyFilter.value && rule.policy.trim() !== policyFilter.value) return false
      if (needle) {
        const hay = `${rule.value} ${rule.policy} ${rule.note} ${ruleKindSearchText(rule.rule_type, rule.value)}`.toLowerCase()
        if (!hay.includes(needle)) return false
      }
      return true
    })
})

const canReorderVisible = computed(
  () => !hasActiveFilters.value && !selectionMode.value && draftRules.value.length > 1,
)

const selectedCount = computed(() => selectedIds.value.size)

const allVisibleSelected = computed(
  () =>
    visibleRules.value.length > 0 &&
    visibleRules.value.every(({ rule }) => selectedIds.value.has(rule.id)),
)

const batchScopeValue = computed<VisualRuleScope>(() =>
  batchScope.value === 'profile' && targetProfileId.value
    ? { kind: 'profile', profile_id: targetProfileId.value }
    : { kind: 'global' },
)

const batchParseResult = computed(() => {
  if (!batchText.value.trim()) {
    return { items: [], duplicates: [], invalid: [], totalLines: 0 }
  }
  return parseBatchVisualRules(batchText.value, {
    defaultPolicy: batchPolicy.value.trim() || 'DIRECT',
    scope: batchScopeValue.value,
    position: batchPosition.value,
    existingRules: draftRules.value,
  })
})

const batchIssues = computed(() => [
  ...batchParseResult.value.invalid,
  ...batchParseResult.value.duplicates,
])

const groupedPreview = computed(() => {
  if (previewData.value) {
    return splitVisualRulesPreview(previewData.value)
  }
  return buildLocalVisualRulesPreview(draftRules.value, targetProfileId.value)
})

const allPreviewLines = computed(() => [
  ...groupedPreview.value.prependLines,
  ...groupedPreview.value.beforeMatchLines,
])

function scopeLabel(scope: VisualRuleScope): string {
  if (scope.kind === 'global') return tr('全局')
  const found = profiles.value.find((p) => p.id === scope.profile_id)
  return found ? found.name : tr('配置 {0}', { 0: scope.profile_id })
}

function resetFilters() {
  searchQuery.value = ''
  scopeFilter.value = 'all'
  statusFilter.value = 'all'
  policyFilter.value = ''
}

function resetForm() {
  editingRuleId.value = null
  formPrefill.value = null
  formNotice.value = null
  formSource.value = ''
  formOutdated.value = false
  formError.value = null
  formKey.value += 1
}

function setPanel(next: ActivePanel) {
  openRuleMenuId.value = null
  if (activePanel.value === next) {
    if (next === 'form') resetForm()
    activePanel.value = 'none'
    return
  }
  if (activePanel.value === 'form') {
    resetForm()
  }
  activePanel.value = next
  if (next === 'batch') {
    batchScope.value = scopeFilter.value === 'profile' && targetProfile.value ? 'profile' : 'global'
    batchPolicy.value = primaryManualGroup.value ?? 'DIRECT'
    batchPolicyManual.value = false
  } else if (next === 'preview') {
    void runPreview()
  }
}

function openNewRuleForm() {
  if (formOpen.value && editingRuleId.value === null) {
    closeRuleForm()
    return
  }
  resetForm()
  activePanel.value = 'form'
}

function closeRuleForm() {
  resetForm()
  if (activePanel.value === 'form') activePanel.value = 'none'
}

function togglePresets() {
  setPanel('presets')
}

function toggleBatch() {
  setPanel('batch')
}

async function togglePreview() {
  setPanel('preview')
}

/** What is needed less often than adding and searching. */
const moreOpen = ref(false)
const moreTrigger = ref<HTMLButtonElement | null>(null)
const moreItems = computed<MenuItem[]>(() => [
  { id: 'batch', label: tr('批量导入'), testId: 'visual-rules-batch-toggle' },
  { id: 'presets', label: tr('常用模板'), testId: 'visual-rules-presets-toggle' },
  { id: 'preview', label: tr('预览规则'), testId: 'visual-rules-preview-toggle' },
  { id: 'select', label: tr('批量管理'), testId: 'visual-rules-select-mode' },
])
function onMore(item: MenuItem) {
  moreOpen.value = false
  if (item.id === 'batch') toggleBatch()
  else if (item.id === 'presets') togglePresets()
  else if (item.id === 'preview') void togglePreview()
  else if (item.id === 'select') toggleSelectionMode()
}

function showWarnings() {
  statusFilter.value = 'warning'
  filterOpen.value = true
}

/** A panel takes the place of the toolbar: the focus follows it in and goes back to where it came from. */
const root = ref<HTMLElement | null>(null)
let panelOrigin: HTMLElement | null = null
watch(activePanel, async (next, previous) => {
  if (previous === 'none') panelOrigin = document.activeElement as HTMLElement | null
  await nextTick()
  if (!props.open || !root.value) return
  const find = (selector: string) => document.querySelector<HTMLElement>(selector)
  const touch = window.matchMedia?.('(pointer: coarse)').matches === true
  const origin = panelOrigin?.isConnected && root.value.contains(panelOrigin) ? panelOrigin : null
  const target = next === 'none'
    ? origin ?? find('[data-testid="visual-rules-add-toggle"]')
    : (next === 'form' && !touch ? find('[data-testid="visual-rule-value"]') : null) ?? find('[data-panel-back]')
  target?.focus({ preventScroll: next === 'none' })
})

// ── Lifecycle & reactive guards ─────────────────────────────────────────────

function applyPrefill(prefill: VisualRulePrefill) {
  resetForm()
  formPrefill.value = prefill
  activePanel.value = 'form'
}

/** What another page asked for: an existing rule, else a new one. */
function openRequested() {
  const { edit, prefill } = props
  if (!edit) {
    if (prefill) applyPrefill(prefill)
    return
  }
  // The list keeps its own unsaved changes; only a form in use would be lost.
  if (formOpen.value && formTouched.value && !guard.request(openRequested)) return
  if (draftRules.value.some((rule) => rule.id === edit.id)) {
    startEditRule(edit.id)
    return
  }
  applyPrefill(prefill ?? {})
  formNotice.value = tr('原来的自定义规则已被删除，请新建规则')
}

const savedRule = (id: string, rules: readonly VisualRule[] = store.visualRules.value.rules) => rules.find((rule) => rule.id === id)

/** The list has changes of its own, so it does not follow the saved rules. */
const listChanged = () => currentDraftSignature.value !== initialSnapshot.value

/**
 * The rule in the form was changed or deleted elsewhere. An untouched form follows; one with
 * changes stays as it is and says so, and the user decides which version to keep.
 */
function followSavedRule(rules: readonly VisualRule[], held: VisualRule | null) {
  const id = editingRuleId.value
  if (!id || !formSource.value) return
  const saved = savedRule(id, rules)
  if (!saved) {
    draftRules.value = draftRules.value.filter((rule) => rule.id !== id)
    keepAsNewRule(held?.enabled)
    return
  }
  if (serializeRules([saved]) === formSource.value) {
    formOutdated.value = false
    return
  }
  // Changes made in the list, such as another policy, are the user's as well.
  if (!formTouched.value && held && serializeRules([held]) === formSource.value) loadSavedRule(rules)
  else formOutdated.value = true
}

/** Starts the form over from what is saved now. */
function loadSavedRule(rules: readonly VisualRule[] = store.visualRules.value.rules) {
  const id = editingRuleId.value
  const saved = id && savedRule(id, rules)
  if (!saved) return
  const focused = document.activeElement?.closest('.vr-form-card, .vr-form-notice')
  draftRules.value = draftRules.value.map((rule) => (rule.id === id ? copyRule(saved) : rule))
  if (focused) editExisting(id)
  else startEditRule(id)
}

/** The rule in the form was deleted elsewhere. What it held stays on screen as a new rule. */
function keepAsNewRule(enabled = true) {
  editingRuleId.value = null
  formSource.value = ''
  formOutdated.value = false
  formPrefill.value = { enabled }
  formNotice.value = tr('原来的自定义规则已被删除，提交后会新建一条')
}

/** The form stays open with another rule in it, so the focus moves to its first field. */
function editExisting(ruleId: string) {
  startEditRule(ruleId)
  void nextTick(() => root.value?.querySelector<HTMLElement>('[data-testid="visual-rule-value"]')?.focus())
}

const guard = useUnsavedGuard(store, {
  dirty: () => props.open && isDirty.value,
  busy: () => props.open && Boolean(store.busy['visualRules:save']),
  discard: () => {
    syncFromStore()
    resetForm()
    batchText.value = ''
    activePanel.value = 'none'
    if (!props.embedded) emit('close')
  },
})
const beforeClose = () => guard.request()

function copyRule(r: VisualRule): VisualRule {
  return {
    ...r,
    id: r.id || `draft-${tempRuleSeq++}`,
    scope: r.scope.kind === 'global' ? { kind: 'global' } : { kind: 'profile', profile_id: r.scope.profile_id },
    position: r.position === 'before_match' ? 'before_match' : 'prepend',
  }
}

function syncFromStore(source: readonly VisualRule[] = store.visualRules.value.rules) {
  draftRules.value = source.map(copyRule)
  initialSnapshot.value = serializeRules(draftRules.value)
}

watch(
  () => props.open,
  (open) => {
    if (!open) {
      ++previewSeq
      guard.keep()
      openRuleMenuId.value = null
      draggingRuleId.value = null
      dragOverRuleId.value = null
          return
    }
    syncFromStore()
    resetFilters()
    filterOpen.value = false
    moreOpen.value = false
    activePanel.value = 'none'
    selectionMode.value = false
    selectedIds.value = new Set()
    bulkPolicy.value = primaryManualGroup.value ?? 'DIRECT'
    batchText.value = ''
    batchPolicy.value = primaryManualGroup.value ?? 'DIRECT'
    batchPolicyManual.value = false
    batchScope.value = 'global'
    batchPosition.value = 'prepend'
    openRuleMenuId.value = null
    previewData.value = null
    previewSignature.value = null
    previewProfileId.value = null
    previewError.value = null
    resetForm()
    openRequested()
  },
  { immediate: true },
)

watch(
  () => store.visualRules.value.rules,
  (next) => {
    if (!props.open || !props.embedded) return
    const held = editingRule.value
    // Changes in the form alone do not hold the list back, or saving them would undo what was changed elsewhere.
    if (!listChanged()) syncFromStore(next)
    followSavedRule(next, held)
  },
)

watch([() => props.prefill, () => props.edit], () => {
  if (props.open) openRequested()
})

watch(missingTargetCount, (count) => {
  if (count === 0 && statusFilter.value === 'warning') {
    statusFilter.value = 'all'
  }
})

function onBatchPolicySelect(value: string | number) {
  const next = String(value)
  if (next === MANUAL_POLICY) {
    batchPolicyManual.value = true
    return
  }
  batchPolicyManual.value = false
  batchPolicy.value = next
}

function templateScope(): VisualRuleScope {
  if (scopeFilter.value === 'profile' && targetProfileId.value) {
    return { kind: 'profile', profile_id: targetProfileId.value }
  }
  return { kind: 'global' }
}

function putRule(rule: Omit<VisualRule, 'id'>) {
  const id = editingRuleId.value
  draftRules.value = id
    ? draftRules.value.map((item) => (item.id === id ? { id, ...rule } : item))
    : [{ id: `draft-${tempRuleSeq++}`, ...rule }, ...draftRules.value]
  resetForm()
  activePanel.value = 'none'
}

function startEditRule(ruleId: string) {
  openRuleMenuId.value = null
  resetForm()
  editingRuleId.value = ruleId
  const saved = savedRule(ruleId)
  formSource.value = saved ? serializeRules([saved]) : ''
  activePanel.value = 'form'
}

function quickFixRulePolicy(ruleId: string, value: string | number) {
  const nextPolicy = String(value).trim()
  if (!nextPolicy || nextPolicy === QUICKFIX_PLACEHOLDER) return
  formError.value = null
  draftRules.value = draftRules.value.map((r) => (r.id === ruleId ? { ...r, policy: nextPolicy } : r))
  if (previewOpen.value) void runPreview()
}

function toggleRuleEnabled(ruleId: string, enabled: boolean) {
  const target = draftRules.value.find((r) => r.id === ruleId)
  if (!target) return
  formError.value = null
  if (enabled) {
    const prepared = prepareVisualRuleCandidate({ ...target, enabled: true }, draftRules.value, target.id)
    if (prepared.error) {
      formError.value = prepared.error.message
      return
    }
  }
  draftRules.value = draftRules.value.map((r) => (r.id === ruleId ? { ...r, enabled } : r))
  if (previewOpen.value) void runPreview()
}

function removeRule(ruleId: string) {
  openRuleMenuId.value = null
  if (editingRuleId.value === ruleId) closeRuleForm()
  if (selectedIds.value.has(ruleId)) {
    const nextSel = new Set(selectedIds.value)
    nextSel.delete(ruleId)
    selectedIds.value = nextSel
  }
  draftRules.value = draftRules.value.filter((r) => r.id !== ruleId)
  if (previewOpen.value) void runPreview()
}

// ── Batch import action ─────────────────────────────────────────────────────

function submitBatchImport() {
  const parsed = batchParseResult.value
  if (!parsed.items.length) return
  const additions: VisualRule[] = parsed.items.map((entry) => ({
    id: `draft-${tempRuleSeq++}`,
    ...entry.rule,
  }))
  draftRules.value = [...additions, ...draftRules.value]
  const skipped = parsed.duplicates.length + parsed.invalid.length
  batchText.value = ''
  activePanel.value = 'none'
  if (skipped > 0) {
    store.toast(tr('已导入 {0} 条规则，跳过 {1} 条重复或无效项', { 0: additions.length, 1: skipped }), 'info')
  } else {
    store.toast(tr('已导入 {0} 条规则', { 0: additions.length }), 'info')
  }
}

// ── Multi-select & bulk actions ─────────────────────────────────────────────

function toggleSelectionMode() {
  selectionMode.value = !selectionMode.value
  if (!selectionMode.value) {
    selectedIds.value = new Set()
    focusMoreButton()
  }
}

/** The bulk bar holds the focused button and leaves with it; ··· is where the mode was turned on. */
function focusMoreButton() {
  void nextTick(() => moreTrigger.value?.focus({ preventScroll: true }))
}

function toggleRuleSelected(ruleId: string, checked: boolean) {
  const next = new Set(selectedIds.value)
  if (checked) next.add(ruleId)
  else next.delete(ruleId)
  selectedIds.value = next
}

function toggleSelectAllVisible() {
  const next = new Set(selectedIds.value)
  if (allVisibleSelected.value) {
    for (const { rule } of visibleRules.value) next.delete(rule.id)
  } else {
    for (const { rule } of visibleRules.value) next.add(rule.id)
  }
  selectedIds.value = next
}

function bulkSetEnabled(enabled: boolean) {
  if (!selectedIds.value.size) return
  formError.value = null
  if (!enabled) {
    draftRules.value = draftRules.value.map((r) =>
      selectedIds.value.has(r.id) ? { ...r, enabled: false } : r,
    )
    if (previewOpen.value) void runPreview()
    return
  }
  const seenEnabled = new Set<string>()
  for (const r of draftRules.value) {
    if (r.enabled) seenEnabled.add(visualRuleDedupKey(r.scope, r.rule_type, r.value))
  }
  let skippedDup = 0
  draftRules.value = draftRules.value.map((r) => {
    if (!selectedIds.value.has(r.id) || r.enabled) return r
    const key = visualRuleDedupKey(r.scope, r.rule_type, r.value)
    if (seenEnabled.has(key)) {
      skippedDup += 1
      return r
    }
    seenEnabled.add(key)
    return { ...r, enabled: true }
  })
  if (skippedDup > 0) {
    formError.value = tr('已跳过 {0} 条同作用域重复规则，其余已启用', { 0: skippedDup })
  }
  if (previewOpen.value) void runPreview()
}

function bulkApplyPolicy() {
  const target = bulkPolicy.value.trim()
  if (!selectedIds.value.size || !target) return
  formError.value = null
  draftRules.value = draftRules.value.map((r) =>
    selectedIds.value.has(r.id) ? { ...r, policy: target } : r,
  )
  if (previewOpen.value) void runPreview()
}

function bulkDeleteSelected() {
  if (!selectedIds.value.size) return
  const doomed = selectedIds.value
  if (editingRuleId.value && doomed.has(editingRuleId.value)) {
    closeRuleForm()
  }
  draftRules.value = draftRules.value.filter((r) => !doomed.has(r.id))
  selectedIds.value = new Set()
  if (!draftRules.value.length) selectionMode.value = false
  if (previewOpen.value) void runPreview()
}

// ── Row menu & drag reorder ─────────────────────────────────────────────────

function ruleMenuItems(index: number): MenuItem[] {
  const items: MenuItem[] = props.compact
    ? [{ id: 'edit', label: tr('编辑'), icon: 'edit', testId: `visual-rule-edit-${index}` }]
    : []
  if (canReorderVisible.value) {
    items.push(
      {
        id: 'up',
        label: tr('上移'),
        icon: 'up',
        disabled: index === 0,
        testId: `visual-rule-up-${index}`,
      },
      {
        id: 'down',
        label: tr('下移'),
        icon: 'down',
        disabled: index === draftRules.value.length - 1,
        testId: `visual-rule-down-${index}`,
      },
    )
  }
  items.push({
    id: 'delete',
    label: tr('删除'),
    icon: 'trash',
    danger: true,
    testId: `visual-rule-delete-${index}`,
  })
  return items
}

function onRuleMenuSelect(rule: VisualRule, index: number, menuItem: MenuItem) {
  openRuleMenuId.value = null
  if (menuItem.id === 'edit') startEditRule(rule.id)
  else if (menuItem.id === 'up') moveRule(index, -1)
  else if (menuItem.id === 'down') moveRule(index, 1)
  else if (menuItem.id === 'delete') removeRule(rule.id)
}

function moveRule(index: number, delta: -1 | 1) {
  const nextIndex = index + delta
  if (nextIndex < 0 || nextIndex >= draftRules.value.length) return
  const next = [...draftRules.value]
  const [moved] = next.splice(index, 1)
  next.splice(nextIndex, 0, moved!)
  draftRules.value = next
  if (previewOpen.value) void runPreview()
}

function onRuleDragStart(event: DragEvent, id: string) {
  if (!canReorderVisible.value) return
  draggingRuleId.value = id
  event.dataTransfer?.setData(REORDER_MIME, `visual-rule:${id}`)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function isRuleReorderDrag(event: DragEvent): boolean {
  return draggingRuleId.value !== null || Array.from(event.dataTransfer?.types ?? []).includes(REORDER_MIME)
}

function onRuleDragOver(event: DragEvent, targetId: string) {
  if (!canReorderVisible.value || !isRuleReorderDrag(event)) return
  event.preventDefault()
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  dragOverRuleId.value = targetId
}

function onRuleDrop(event: DragEvent, targetId: string) {
  if (!canReorderVisible.value || !isRuleReorderDrag(event)) return
  event.preventDefault()
  const payload = event.dataTransfer?.getData(REORDER_MIME) || ''
  const sourceId =
    draggingRuleId.value || (payload.startsWith('visual-rule:') ? payload.slice('visual-rule:'.length) : '')
  draggingRuleId.value = null
  dragOverRuleId.value = null
  if (!sourceId || sourceId === targetId) return
  const from = draftRules.value.findIndex((r) => r.id === sourceId)
  const to = draftRules.value.findIndex((r) => r.id === targetId)
  if (from < 0 || to < 0) return
  const next = [...draftRules.value]
  const [moved] = next.splice(from, 1)
  next.splice(to, 0, moved!)
  draftRules.value = next
  if (previewOpen.value) void runPreview()
}

function onRuleDragEnd() {
  draggingRuleId.value = null
  dragOverRuleId.value = null
}

// ── Offline-safe Quick Presets ──────────────────────────────────────────────

interface QuickTemplate {
  id: string
  label: string
  targetLabel: string
  count: number
  rules: () => Omit<VisualRule, 'id' | 'enabled' | 'scope'>[]
}

const QUICK_TEMPLATES = computed<QuickTemplate[]>(() => {
  const proxyPolicy = primaryManualGroup.value ?? 'DIRECT'
  return [
    {
      id: 'lan-direct',
      label: tr('局域网直连'),
      targetLabel: 'DIRECT',
      count: 3,
      rules: () => [
        { rule_type: 'IP-CIDR', value: '192.168.0.0/16', policy: 'DIRECT', no_resolve: true, note: tr('局域网直连') },
        { rule_type: 'IP-CIDR', value: '10.0.0.0/8', policy: 'DIRECT', no_resolve: true, note: tr('局域网直连') },
        { rule_type: 'IP-CIDR', value: '172.16.0.0/12', policy: 'DIRECT', no_resolve: true, note: tr('局域网直连') },
      ],
    },
    {
      id: 'cn-ip-direct',
      label: tr('中国 IP 直连'),
      targetLabel: 'DIRECT',
      count: 1,
      rules: () => [
        { rule_type: 'GEOIP', value: 'CN', policy: 'DIRECT', no_resolve: true, note: tr('中国大陆直连') },
      ],
    },
    {
      id: 'openai-proxy',
      label: tr('OpenAI 走代理'),
      targetLabel: proxyPolicy,
      count: 1,
      rules: () => [
        { rule_type: 'DOMAIN-SUFFIX', value: 'openai.com', policy: proxyPolicy, no_resolve: false, note: 'OpenAI' },
      ],
    },
    {
      id: 'github-proxy',
      label: tr('GitHub 走代理'),
      targetLabel: proxyPolicy,
      count: 1,
      rules: () => [
        { rule_type: 'DOMAIN-SUFFIX', value: 'github.com', policy: proxyPolicy, no_resolve: false, note: 'GitHub' },
      ],
    },
    {
      id: 'ad-reject',
      label: tr('广告拦截示例'),
      targetLabel: 'REJECT',
      count: 1,
      rules: () => [
        { rule_type: 'DOMAIN-KEYWORD', value: 'adservice', policy: 'REJECT', no_resolve: false, note: tr('广告拦截') },
      ],
    },
  ]
})

function applyTemplate(tpl: QuickTemplate) {
  formError.value = null
  const scope = templateScope()
  const sk = visualRuleScopeKey(scope)
  const additions: VisualRule[] = []
  for (const item of tpl.rules()) {
    const key = visualRuleDedupKey(scope, item.rule_type, item.value)
    const exists = draftRules.value.some(
      (existing) =>
        visualRuleScopeKey(existing.scope) === sk &&
        visualRuleDedupKey(existing.scope, existing.rule_type, existing.value) === key,
    )
    if (exists) continue
    additions.push({
      id: `draft-${tempRuleSeq++}`,
      enabled: true,
      scope,
      position: 'prepend',
      ...item,
    })
  }
  if (!additions.length) {
    store.toast(tr('该模板规则已在列表中'), 'info')
    return
  }
  draftRules.value = [...additions, ...draftRules.value]
  activePanel.value = 'none'
}

// ── Preview & Save ──────────────────────────────────────────────────────────

async function runPreview() {
  const seq = ++previewSeq
  const reqProfileId = targetProfileId.value
  const reqSignature = currentDraftSignature.value
  previewLoading.value = true
  previewError.value = null
  try {
    const result = await store.previewVisualRules(reqProfileId, draftRules.value)
    if (seq !== previewSeq) return
    previewData.value = result
    previewSignature.value = reqSignature
    previewProfileId.value = reqProfileId
  } catch (error) {
    if (seq !== previewSeq) return
    previewError.value = error instanceof Error ? error.message : String(error)
    previewData.value = null
    previewSignature.value = null
    previewProfileId.value = null
  } finally {
    if (seq === previewSeq) previewLoading.value = false
  }
}

async function copyPreviewLines() {
  if (!allPreviewLines.value.length) return
  await store.copyText(allPreviewLines.value.join('\n'), tr('已复制规则列表'))
}

function requestClose() {
  if (guard.request() && !props.embedded) emit('close')
}

async function saveAll() {
  if (store.busy['visualRules:save']) return
  formError.value = null

  if (formOpen.value && formFilled.value && !ruleForm.value!.submit()) return

  const payload: VisualRule[] = draftRules.value.map((r) => ({
    ...r,
    id: r.id.startsWith('draft-') ? '' : r.id,
  }))
  const res = await store.saveVisualRules(payload)
  if (!res) {
    formError.value = store.lastRunError.value ?? tr('保存分流规则失败')
    return
  }
  syncFromStore(res.visual_rules.rules)
  emit('saved')
  if (!props.embedded) {
    emit('close')
  }
}

defineExpose({
  isDirty,
  requestLeave: guard.request,
})

const PanelShell = defineComponent({
  setup(_, { slots }) {
    return () => {
      if (props.embedded) {
        if (!props.open) return null
        return h('section', { class: 'vr-workspace', 'data-testid': 'visual-rules-workspace' }, [
          slots.default?.(),
          slots.footer ? h('footer', { class: 'vr-embed-footer' }, slots.footer()) : null,
        ])
      }
      return h(
        Modal,
        {
          open: props.open,
          wide: !emptyState.value,
          detent: emptyState.value ? 'auto' : 'tall',
          title: tr('可视化分流规则'),
          beforeClose,
          onClose: () => emit('close'),
        },
        slots,
      )
    }
  },
})
</script>

<template>
  <PanelShell>
    <div ref="root" class="vr-modal stack" data-testid="visual-rules-modal">
      <!-- Missing target policy banner -->
      <div
        v-if="missingTargetCount > 0 && activePanel === 'none'"
        class="banner warn small vr-missing-banner"
        role="status"
        data-testid="visual-rules-missing-warning"
      >
        <Icon name="alert" :size="15" />
        <span class="grow">
          {{ tr('{0} 条规则的策略已失效', { 0: missingTargetCount }) }}
        </span>
        <button
          v-if="statusFilter !== 'warning'"
          type="button"
          class="link-btn small"
          data-testid="visual-rules-filter-warnings"
          @click="showWarnings"
        >
          {{ tr('仅看异常') }}
        </button>
      </div>

      <!-- Search, filter, add and everything else; a panel takes its place. -->
      <div v-if="activePanel === 'none'" class="vr-toolbar" :class="{ 'vr-start': emptyState }" data-testid="visual-rules-toolbar">
        <strong v-if="emptyState" data-testid="visual-rules-empty">{{ tr('还没有自定义规则') }}</strong>
        <div v-if="draftRules.length && !inHeader" class="search vr-search">
          <Icon name="search" :size="14" />
          <input
            v-model="searchQuery"
            type="search"
            :placeholder="tr('搜索匹配值、备注或策略…')"
            :aria-label="tr('搜索规则')"
            data-testid="visual-rules-search"
          />
          <button
            v-if="searchQuery"
            type="button"
            class="icon-btn xs"
            :aria-label="tr('清空')"
            @click="searchQuery = ''"
          >
            <Icon name="x" :size="12" />
          </button>
        </div>

        <TabActions :inline="emptyState">
          <div class="vr-toolbar-actions">
            <button
              v-if="draftRules.length"
              type="button"
              class="btn ghost sm"
              :class="{ active: filterOpen || filterCount }"
              :aria-expanded="filterOpen"
              :aria-label="filterCount ? tr('筛选（{0}）', { 0: filterCount }) : tr('筛选')"
              data-testid="visual-rules-filter-toggle"
              @click="filterOpen = !filterOpen"
            >
              <Icon v-if="compact" name="sliders" :size="18" />
              <template v-else>{{ filterCount ? tr('筛选（{0}）', { 0: filterCount }) : tr('筛选') }}</template>
            </button>
            <button
              type="button"
              class="btn sm"
              :class="emptyState ? { primary: !canSave } : 'ghost'"
              :aria-label="tr('添加规则')"
              data-testid="visual-rules-add-toggle"
              @click="openNewRuleForm"
            >
              <Icon v-if="compact && !emptyState" name="plus" :size="18" />
              <template v-else>{{ tr('添加规则') }}</template>
            </button>
            <template v-if="emptyState">
              <button type="button" class="btn ghost sm" data-testid="visual-rules-batch-toggle" @click="toggleBatch">{{ tr('批量导入') }}</button>
              <button type="button" class="btn ghost sm" data-testid="visual-rules-presets-toggle" @click="togglePresets">{{ tr('常用模板') }}</button>
            </template>
            <div v-else class="menu-anchor">
              <button
                ref="moreTrigger"
                type="button"
                class="icon-btn sm menu-trigger"
                :aria-label="tr('更多操作')"
                :title="tr('更多操作')"
                aria-haspopup="menu"
                :aria-expanded="moreOpen"
                data-testid="visual-rules-more"
                @click="moreOpen = !moreOpen"
              >
                <Icon name="more" :size="15" />
              </button>
              <Menu :open="moreOpen" :items="moreItems" :label="tr('更多操作')" @select="onMore" @close="moreOpen = false" />
            </div>
          </div>
        </TabActions>
      </div>

      <div v-if="activePanel === 'none' && filterOpen && draftRules.length > 0" class="vr-filter-bar" data-testid="visual-rules-filter-bar">
        <Segmented
          v-model="scopeFilter"
          :options="SCOPE_FILTER_OPTIONS"
          size="sm"
          scrollable
          :label="tr('按作用域筛选')"
          data-testid="visual-rules-scope-filter"
        />

        <div class="vr-filter-selects">
          <SelectField
            :model-value="statusFilter"
            :options="statusFilterOptions"
            :sheet="compact"
            size="sm"
            :label="tr('按状态筛选')"
            class="vr-filter-select"
            data-testid="visual-rules-status-filter"
            @update:model-value="(val) => { statusFilter = String(val) as StatusFilter }"
          />
          <SelectField
            v-if="policyFilterOptions.length > 2"
            :model-value="policyFilter"
            :options="policyFilterOptions"
            :sheet="compact"
            size="sm"
            :label="tr('按目标策略筛选')"
            class="vr-filter-select"
            data-testid="visual-rules-policy-filter"
            @update:model-value="(val) => { policyFilter = String(val) }"
          />
          <button
            v-if="hasActiveFilters"
            type="button"
            class="link-btn small"
            data-testid="visual-rules-reset-filters"
            @click="resetFilters"
          >
            {{ tr('重置筛选') }}
          </button>
        </div>

        <span class="grow" />

        <span v-if="hasActiveFilters" class="muted small vr-match-count">
          {{ tr('显示 {0} / {1}', { 0: visibleRules.length, 1: draftRules.length }) }}
        </span>
      </div>

      <!-- Contextual error outside form -->
      <p v-if="!formOpen && formError" class="field-error small" role="alert" data-testid="visual-rule-error">
        <Icon name="alert" :size="13" />
        <span>{{ formError }}</span>
      </p>

      <p v-if="formOpen && formNotice" class="small vr-form-notice" role="status" data-testid="visual-rule-notice">{{ formNotice }}</p>
      <div v-else-if="formOpen && formOutdated" class="small vr-form-notice" role="status" data-testid="visual-rule-notice">
        <span>{{ tr('这条规则已在别处被修改，提交后会覆盖那边的内容') }}</span>
        <button type="button" class="link-btn small" data-testid="visual-rule-load-saved" @click="loadSavedRule()">{{ tr('放弃我的改动并载入最新内容') }}</button>
      </div>

      <RuleForm
        v-if="formOpen"
        ref="ruleForm"
        :key="formKey"
        :rule="editingRule"
        :prefill="formPrefill"
        :rules="draftRules"
        :profile-id="targetProfileId"
        :for-profile="scopeFilter === 'profile'"
        :compact="compact"
        @submit="putRule"
        @cancel="closeRuleForm"
        @edit-existing="editExisting"
      />

      <!-- Batch Paste Import -->
      <section v-if="batchOpen" class="vr-panel stack-sm" data-testid="visual-rules-batch-panel">
        <div class="vr-panel-head">
          <button type="button" class="icon-btn sm" :aria-label="tr('返回')" :title="tr('返回')" data-panel-back @click="activePanel = 'none'">
            <Icon name="chevron-left" :size="16" />
          </button>
          <h3>{{ tr('批量导入') }}</h3>
        </div>
        <p class="muted small vr-panel-hint">
          {{ tr('每行一条：支持域名、网址、IP/CIDR、ASN 或标准规则（TYPE,VALUE,POLICY[,no-resolve]），# 开头视为注释。') }}
        </p>

        <div class="vr-batch-options">
          <div class="field vr-batch-policy">
            <div class="field-label-row">
              <span>{{ tr('默认目标策略') }}</span>
              <button
                v-if="batchPolicyManual"
                type="button"
                class="link-btn small"
                @click="batchPolicyManual = false"
              >
                {{ tr('从列表选择') }}
              </button>
            </div>
            <SelectField
              v-if="!batchPolicyManual"
              :model-value="batchPolicy"
              :options="batchPolicyOptions"
              :sheet="compact"
              size="sm"
              :label="tr('默认目标策略')"
              data-testid="visual-rules-batch-policy"
              @update:model-value="onBatchPolicySelect"
            />
            <input
              v-else
              v-model="batchPolicy"
              type="text"
              spellcheck="false"
              :placeholder="tr('例如：节点选择 或 DIRECT')"
              data-testid="visual-rules-batch-policy-manual"
            />
          </div>

          <div v-if="BATCH_SCOPE_OPTIONS.length > 1" class="field">
            <span>{{ tr('生效范围') }}</span>
            <Segmented
              v-model="batchScope"
              :options="BATCH_SCOPE_OPTIONS"
              size="sm"
              scrollable
              :label="tr('批量导入作用域')"
              data-testid="visual-rules-batch-scope"
            />
          </div>

          <div class="field">
            <span>{{ tr('插入位置') }}</span>
            <Segmented
              v-model="batchPosition"
              :options="POSITION_OPTIONS"
              size="sm"
              scrollable
              :label="tr('批量导入位置')"
              data-testid="visual-rules-batch-position"
            />
          </div>
        </div>

        <textarea
          v-model="batchText"
          class="vr-batch-textarea mono small"
          rows="5"
          spellcheck="false"
          :placeholder="'openai.com\nhttps://claude.ai/chat\n192.168.0.0/16\nDOMAIN-KEYWORD,adservice,REJECT'"
          :aria-label="tr('批量粘贴规则')"
          data-testid="visual-rules-batch-input"
        />

        <div v-if="batchText.trim()" class="vr-batch-feedback stack-xs" data-testid="visual-rules-batch-summary">
          <div class="vr-batch-counts small">
            <span class="vr-count-good">
              {{ tr('可导入 {0} 条', { 0: batchParseResult.items.length }) }}
            </span>
            <span v-if="batchParseResult.duplicates.length" class="muted">
              · {{ tr('跳过重复 {0} 条', { 0: batchParseResult.duplicates.length }) }}
            </span>
            <span v-if="batchParseResult.invalid.length" class="vr-count-bad">
              · {{ tr('无效 {0} 行', { 0: batchParseResult.invalid.length }) }}
            </span>
          </div>

          <ul v-if="batchIssues.length" class="vr-batch-issues small" data-testid="visual-rules-batch-issues">
            <li v-for="issue in batchIssues.slice(0, 8)" :key="`${issue.kind}-${issue.lineNumber}`">
              <span class="mono muted">{{ tr('第 {0} 行', { 0: issue.lineNumber }) }}</span>
              <code class="mono vr-issue-raw">{{ issue.raw }}</code>
              <span :class="issue.kind === 'invalid' ? 'vr-count-bad' : 'muted'">{{ issue.reason }}</span>
            </li>
            <li v-if="batchIssues.length > 8" class="muted">
              {{ tr('其余 {0} 项未展开', { 0: batchIssues.length - 8 }) }}
            </li>
          </ul>
        </div>

        <div class="vr-form-foot">
          <button
            v-if="batchText"
            type="button"
            class="btn ghost sm"
            @click="batchText = ''"
          >
            {{ tr('清空') }}
          </button>
          <button
            type="button"
            class="btn sm"
            :disabled="!batchParseResult.items.length"
            data-testid="visual-rules-batch-submit"
            @click="submitBatchImport"
          >
            {{ tr('导入 {0} 条规则', { 0: batchParseResult.items.length }) }}
          </button>
        </div>
      </section>

      <!-- Mutually Exclusive Panel 3: Offline-safe Quick Presets -->
      <section v-if="presetsOpen" class="vr-panel stack-sm" data-testid="visual-rules-presets-panel">
        <div class="vr-panel-head">
          <button type="button" class="icon-btn sm" :aria-label="tr('返回')" :title="tr('返回')" data-panel-back @click="activePanel = 'none'">
            <Icon name="chevron-left" :size="16" />
          </button>
          <h3>{{ tr('常用模板') }}</h3>
        </div>
        <div class="vr-preset-grid">
          <button
            v-for="tpl in QUICK_TEMPLATES"
            :key="tpl.id"
            type="button"
            class="vr-preset-btn"
            :data-testid="`visual-rule-preset-${tpl.id}`"
            @click="applyTemplate(tpl)"
          >
            <span class="vr-preset-main">{{ tpl.label }}</span>
            <span class="vr-preset-meta mono small">
              → {{ tpl.targetLabel }}
            </span>
          </button>
        </div>
        <p v-if="!hasActiveCatalog" class="muted small vr-inline-note">
          <Icon name="info" :size="13" />
          <span>{{ tr('当前未加载节点目录，代理类模板暂默认使用 DIRECT，保存前可随时修改目标策略。') }}</span>
        </p>
      </section>

      <!-- Mutually Exclusive Panel 4: Grouped Standard Rules Preview -->
      <section v-if="previewOpen" class="vr-panel stack-sm" data-testid="visual-rules-preview-panel">
        <div class="vr-panel-head">
          <button type="button" class="icon-btn sm" :aria-label="tr('返回')" :title="tr('返回')" data-panel-back @click="activePanel = 'none'">
            <Icon name="chevron-left" :size="16" />
          </button>
          <h3>{{ tr('生成的标准分流规则 ({0} 条)', { 0: groupedPreview.totalLines }) }}</h3>
          <button
            v-if="allPreviewLines.length"
            type="button"
            class="btn ghost sm"
            data-testid="visual-rules-copy-preview"
            @click="copyPreviewLines"
          >{{ tr('复制') }}</button>
        </div>
        <div v-if="previewLoading" class="muted small">
          <span class="spinner xs" /> {{ tr('正在生成预览…') }}
        </div>
        <p v-else-if="previewError" class="field-error small" role="alert">{{ previewError }}</p>
        <template v-else>
          <div v-if="previewData?.warnings.length" class="banner warn small" data-testid="visual-rules-preview-warnings">
            <Icon name="alert" :size="14" />
            <ul class="vr-warn-list">
              <li v-for="(w, wIdx) in previewData.warnings" :key="`${w.rule_id}-${wIdx}`">
                {{ w.reason }}
              </li>
            </ul>
          </div>

          <div
            v-if="groupedPreview.prependLines.length"
            class="vr-preview-group"
            data-testid="visual-rules-preview-prepend"
          >
            <div class="vr-preview-group-label small muted">
              {{ tr('前置规则（订阅规则之前 · {0} 条）', { 0: groupedPreview.prependLines.length }) }}
            </div>
            <pre class="vr-preview-code mono small">{{ groupedPreview.prependLines.join('\n') }}</pre>
          </div>

          <div
            v-if="groupedPreview.beforeMatchLines.length"
            class="vr-preview-group"
            data-testid="visual-rules-preview-before-match"
          >
            <div class="vr-preview-group-label small muted">
              {{ tr('兜底前规则（MATCH / FINAL 之前 · {0} 条）', { 0: groupedPreview.beforeMatchLines.length }) }}
            </div>
            <pre class="vr-preview-code mono small">{{ groupedPreview.beforeMatchLines.join('\n') }}</pre>
          </div>

          <p v-if="!groupedPreview.totalLines" class="muted small">
            {{ tr('当前没有可注入的启用规则。') }}
          </p>
        </template>
      </section>

      <!-- Multi-Select Bulk Actions Bar -->
      <div v-if="selectionMode && activePanel === 'none' && draftRules.length > 0" class="vr-bulk-bar" data-testid="visual-rules-bulk-bar">
        <label class="vr-bulk-select-all small">
          <input
            type="checkbox"
            :checked="allVisibleSelected"
            :aria-label="tr('全选当前规则')"
            data-testid="visual-rules-select-all"
            @change="toggleSelectAllVisible"
          />
          <span>{{ tr('已选 {0} 条', { 0: selectedCount }) }}</span>
        </label>

        <div class="vr-bulk-actions">
          <button
            type="button"
            class="btn ghost xs"
            :disabled="!selectedCount"
            data-testid="visual-rules-bulk-enable"
            @click="bulkSetEnabled(true)"
          >
            {{ tr('启用') }}
          </button>
          <button
            type="button"
            class="btn ghost xs"
            :disabled="!selectedCount"
            data-testid="visual-rules-bulk-disable"
            @click="bulkSetEnabled(false)"
          >
            {{ tr('停用') }}
          </button>
          <div class="vr-bulk-policy-group">
            <SelectField
              :model-value="bulkPolicy"
              :options="bulkPolicyOptions"
              :sheet="compact"
              size="sm"
              :label="tr('批量修改策略')"
              class="vr-bulk-policy-select"
              data-testid="visual-rules-bulk-policy"
              @update:model-value="(val) => { bulkPolicy = String(val) }"
            />
            <button
              type="button"
              class="btn ghost xs"
              :disabled="!selectedCount"
              data-testid="visual-rules-bulk-policy-apply"
              @click="bulkApplyPolicy"
            >
              {{ tr('改策略') }}
            </button>
          </div>
          <button
            type="button"
            class="btn ghost xs vr-bulk-delete"
            :disabled="!selectedCount"
            data-testid="visual-rules-bulk-delete"
            @click="bulkDeleteSelected"
          >
            {{ tr('删除') }}
          </button>
        </div>
        <button type="button" class="btn ghost xs" data-testid="visual-rules-select-done" @click="toggleSelectionMode">
          {{ tr('完成') }}
        </button>
      </div>

      <!-- Empty State: filtered out -->
      <div v-if="draftRules.length && !visibleRules.length" class="vr-empty" data-testid="visual-rules-filter-empty">
        <strong>{{ tr('没有匹配当前筛选条件的规则') }}</strong>
        <button
          type="button"
          class="btn ghost sm"
          @click="resetFilters"
        >
          {{ tr('重置筛选') }}
        </button>
      </div>

      <!-- Semantic Rules List -->
      <ul v-else-if="draftRules.length" class="vr-list" data-testid="visual-rules-list">
        <li
          v-for="({ rule, index }) in visibleRules"
          :key="`${rule.id}-${index}`"
          class="vr-row"
          :class="{
            disabled: !rule.enabled,
            selected: selectionMode && selectedIds.has(rule.id),
            'has-warning': Boolean(rulePolicyMissing(rule)),
            'drag-over': dragOverRuleId === rule.id,
          }"
          :draggable="canReorderVisible"
          :data-testid="`visual-rule-row-${index}`"
          @dragstart="onRuleDragStart($event, rule.id)"
          @dragover="onRuleDragOver($event, rule.id)"
          @drop="onRuleDrop($event, rule.id)"
          @dragend="onRuleDragEnd"
        >
          <label v-if="selectionMode" class="vr-row-check">
            <input
              type="checkbox"
              :checked="selectedIds.has(rule.id)"
              :aria-label="tr('选择规则 {0}', { 0: rule.value })"
              :data-testid="`visual-rule-select-${index}`"
              @change="(e) => toggleRuleSelected(rule.id, (e.target as HTMLInputElement).checked)"
            />
          </label>

          <div class="vr-row-main grow min0">
            <strong class="vr-row-value" :title="rule.value">{{ rule.value }}</strong>
            <div class="vr-row-meta">
              <span v-if="compact" :class="{ 'vr-policy-lost': rulePolicyMissing(rule) }">{{ rule.policy }}</span>
              <span class="vr-type-pill">{{ rule.rule_type }}</span>
              <span v-if="rule.scope.kind === 'profile'">{{ tr('仅「{0}」', { 0: scopeLabel(rule.scope) }) }}</span>
              <span v-else-if="hasMixedScopes">{{ tr('全局') }}</span>
              <span v-if="rule.position === 'before_match'" data-testid="visual-rule-position-tag">{{ tr('兜底前') }}</span>
              <span v-if="rule.no_resolve && visualRuleSupportsNoResolve(rule.rule_type)">no-resolve</span>
              <span v-if="rule.note" class="vr-meta-note" :title="rule.note">{{ rule.note }}</span>
            </div>

            <!-- Inline missing-policy warning + 1-click quick-fix -->
            <div
              v-if="rulePolicyMissing(rule)"
              class="vr-row-warn"
              role="status"
              :data-testid="`visual-rule-warning-${index}`"
            >
              <div class="vr-row-warn-text small">
                <span :title="rulePolicyMissing(rule)!">{{ tr('策略「{0}」不存在，应用时使用 DIRECT', { 0: rule.policy }) }}</span>
              </div>
              <SelectField
                :model-value="QUICKFIX_PLACEHOLDER"
                :options="quickFixPolicyOptions"
                :sheet="compact"
                size="sm"
                :label="tr('改选有效策略')"
                class="vr-quickfix-select"
                :data-testid="`visual-rule-quickfix-${index}`"
                @update:model-value="(val) => quickFixRulePolicy(rule.id, val)"
              />
            </div>
          </div>

          <span
            v-if="!compact"
            class="vr-policy-badge"
            :class="`tone-${getVisualRulePolicyTone(rule.policy, Boolean(rulePolicyMissing(rule)))}`"
            :title="rule.policy"
          >{{ rule.policy }}</span>
          <div class="vr-row-actions">
            <button
              v-if="!compact"
              type="button"
              class="icon-btn sm vr-row-edit"
              :title="tr('编辑')"
              :aria-label="tr('编辑规则')"
              :data-testid="`visual-rule-edit-${index}`"
              @click="startEditRule(rule.id)"
            >
              <Icon name="edit" :size="14" />
            </button>
            <Toggle
              :model-value="rule.enabled"
              :label="formatVisualRuleLine(rule)"
              :data-testid="`visual-rule-toggle-${index}`"
              @update:model-value="(val) => toggleRuleEnabled(rule.id, val)"
            />
            <div class="menu-anchor">
              <button
                type="button"
                class="icon-btn sm menu-trigger"
                :aria-label="tr('更多操作')"
                :title="tr('更多操作')"
                aria-haspopup="menu"
                :aria-expanded="openRuleMenuId === rule.id"
                :data-testid="`visual-rule-more-${index}`"
                @click="openRuleMenuId = openRuleMenuId === rule.id ? null : rule.id"
              >
                <Icon name="more" :size="14" />
              </button>
              <Menu
                :open="openRuleMenuId === rule.id"
                :items="ruleMenuItems(index)"
                :label="tr('更多操作')"
                @select="(menuItem) => onRuleMenuSelect(rule, index, menuItem)"
                @close="openRuleMenuId = null"
              />
            </div>
          </div>
        </li>
      </ul>
    </div>

    <template v-if="canSave" #footer>
      <button type="button" class="btn ghost" @click="requestClose">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn primary"
        :disabled="Boolean(store.busy['visualRules:save'])"
        data-testid="visual-rules-save"
        @click="saveAll"
      >
        <span v-if="store.busy['visualRules:save']" class="spinner xs" aria-hidden="true" />
        {{ tr('保存规则') }}
      </button>
    </template>
  </PanelShell>

  <UnsavedDialog
    :open="guard.asking.value"
    :message="tr('关闭后，这次对可视化分流规则的修改不会保存。')"
    discard-test-id="discard-visual-rules"
    @keep="guard.keep"
    @discard="guard.discard"
  />
</template>

<style scoped>
.vr-workspace {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

:deep(.vr-embed-footer) {
  position: sticky;
  bottom: var(--safe-bottom, 0px);
  z-index: 4;
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 0 4px;
  border-top: 1px solid var(--separator);
  background: var(--bg);
}

:global(.compact .vr-workspace .vr-embed-footer) {
  bottom: var(--dock-clearance);
  padding-bottom: 10px;
}

:global(html[data-keyboard] .vr-workspace .vr-embed-footer),
:global(html[data-keyboard] .compact .vr-workspace .vr-embed-footer) {
  bottom: var(--ime-lift, 0px);
  padding-bottom: 10px;
}

.vr-modal {
  min-width: 0;
  gap: 12px;
}

.vr-missing-banner {
  align-items: center;
}

.vr-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

/* On the page its controls are up in the header. */
.vr-toolbar:empty {
  display: none;
}

.vr-search {
  flex: 1 1 140px;
  min-width: 0;
}

.vr-toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.vr-filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.vr-filter-selects {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.vr-filter-select {
  min-width: 112px;
}

.vr-match-count {
  white-space: nowrap;
}

.vr-form-notice {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 12px;
  margin: 0;
  color: var(--fair-ink);
}

.vr-panel {
  min-width: 0;
  padding: 14px var(--row-pad-x);
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-card);
  background: var(--card-bg);
}

.vr-panel-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.vr-panel-head h3 {
  flex: 1;
  min-width: 0;
  font-size: var(--text-lg);
  font-weight: 650;
}

/* Editing shows up on the row; touch screens always see it. */
@media (hover: hover) {
  .vr-row-edit {
    opacity: 0;
  }
  .vr-row:hover .vr-row-edit,
  .vr-row:focus-within .vr-row-edit {
    opacity: 1;
  }
}

.vr-panel-hint {
  margin: 0;
}

.vr-inline-note {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
}

.vr-form-foot {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 8px;
  padding-top: 4px;
}

/* Batch import */
.vr-batch-options {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px;
  min-width: 0;
}

.vr-batch-options > .field {
  min-width: 0;
  max-width: 100%;
}

.vr-batch-policy {
  flex: 1 1 180px;
  min-width: 150px;
}

.vr-batch-textarea {
  width: 100%;
  resize: vertical;
  min-height: 98px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--border-input);
  background: var(--surface);
  color: var(--text);
  line-height: 1.5;
}

.vr-batch-counts {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.vr-count-good {
  color: var(--good-ink);
  font-weight: 500;
}

.vr-count-bad {
  color: var(--poor-ink);
}

.vr-batch-issues {
  list-style: none;
  margin: 6px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.vr-batch-issues li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 6px;
}

.vr-issue-raw {
  max-width: 240px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Presets */
.vr-preset-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
  gap: 8px;
}

.vr-preset-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 9px 11px;
  border-radius: var(--radius-control);
  background: transparent;
  color: var(--text);
  font-size: 13px;
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

.vr-preset-btn:hover {
  background: var(--hover);
}

.vr-preset-main {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 500;
}

.vr-preset-meta {
  color: var(--muted);
  white-space: nowrap;
}

/* Preview */
.vr-preview-group {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.vr-preview-group-label {
  font-weight: 500;
}

.vr-preview-code {
  margin: 0;
  max-height: 50vh;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}

.vr-warn-list {
  margin: 0;
  padding-left: 16px;
}

/* Multi-select bulk bar */
.vr-bulk-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.vr-bulk-select-all {
  flex: 1;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 500;
  cursor: pointer;
}

.vr-bulk-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.vr-bulk-policy-group {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.vr-bulk-policy-select {
  min-width: 112px;
}

.vr-bulk-delete:not(:disabled) {
  color: var(--poor-ink);
}

/* Empty states */
.vr-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 28px 16px;
  text-align: center;
}

.vr-start {
  flex-direction: column;
  gap: 16px;
  padding: 18px 0;
}

.vr-start .vr-toolbar-actions {
  justify-content: center;
}

.vr-start strong {
  text-align: center;
  font-weight: 520;
  color: var(--text-2);
}

@media (max-width: 399px) {
  .vr-toolbar-actions .btn.sm {
    padding-inline: 7px;
  }
}

/* Semantic rule rows */
.vr-list {
  list-style: none;
  margin: 0;
  padding: 0;
  overflow: hidden;
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-card);
  background: var(--card-bg);
}

.vr-row {
  position: relative;
  display: flex;
  align-items: center;
  gap: 14px;
  min-height: var(--row-min-h);
  padding: var(--list-row-pad-y) calc(var(--row-pad-x) - 6px) var(--list-row-pad-y) var(--row-pad-x);
}
.vr-row + .vr-row::before {
  content: '';
  position: absolute;
  inset: 0 0 auto var(--row-pad-x);
  height: 1px;
  background: var(--separator);
}

.vr-list:has(.menu) {
  overflow: visible;
}

.vr-row:has(.menu) {
  z-index: 20;
}

.vr-row.disabled {
  opacity: 0.6;
}

.vr-row.selected {
  background: var(--accent-tint);
}

.vr-row.drag-over {
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 20%, transparent);
  border-radius: var(--radius-control);
}

.vr-row-check {
  display: inline-flex;
  align-items: center;
  flex: none;
  cursor: pointer;
}

.vr-row-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.vr-type-pill {
  font-size: inherit;
}

.vr-row-value {
  overflow: hidden;
  font-size: var(--type-body);
  font-weight: 600;
  line-height: 1.35;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.vr-policy-badge {
  flex: 0 1 auto;
  max-width: 34%;
  overflow: hidden;
  color: var(--text-2);
  font-size: var(--type-secondary);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.vr-policy-badge.tone-warn,
.vr-policy-lost {
  color: var(--fair-ink);
}

.vr-row-meta {
  overflow: hidden;
  color: var(--text-3);
  font-size: var(--type-footnote);
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* The parts of the line are inline, so one ellipsis closes it. */
.vr-row-meta > span + span::before {
  content: ' · ';
}

.vr-meta-note {
  overflow-wrap: anywhere;
}

.vr-row-warn {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 2px;
}

.vr-row-warn-text {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: var(--fair-ink);
  flex: 1 1 200px;
}

/* SelectField has several roots, so a scoped class does not reach it. */
.vr-row-warn :deep(.vr-quickfix-select) {
  min-width: 180px;
  flex: none;
}

.vr-missing-banner .link-btn {
  flex: none;
}

.vr-row-actions {
  display: flex;
  align-items: center;
  gap: 4px;
  flex: none;
}

@media (max-width: 720px) {

  .vr-bulk-actions {
    order: 1;
    width: 100%;
  }

}

@media (prefers-reduced-motion: reduce) {
}
</style>
