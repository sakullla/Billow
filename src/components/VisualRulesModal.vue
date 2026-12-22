<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import { registerLayer } from '../lib/ui/focus'
import {
  formatVisualRuleLine,
  LANDING_GROUP_NAME,
  visualRuleSupportsNoResolve,
  type VisualRule,
  type VisualRulePosition,
  type VisualRuleScope,
  type VisualRulesPreview,
  type VisualRuleType,
} from '../lib/types'
import {
  analyzeVisualRuleInput,
  buildLocalVisualRulesPreview,
  BUILTIN_VISUAL_RULE_POLICIES,
  getVisualRuleGroups,
  getVisualRulePolicyTone,
  getVisualRuleTypeLabel,
  getVisualRuleTypeMeta,
  parseBatchVisualRules,
  prepareVisualRuleCandidate,
  splitVisualRulesPreview,
  VISUAL_RULE_MAX_NOTE_LENGTH,
  visualRuleDedupKey,
  visualRuleNoteCharCount,
  visualRuleScopeKey,
  type VisualRuleInputSuggestion,
} from '../lib/visualRules'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'

const REORDER_MIME = 'application/x-billow-reorder'
const MANUAL_POLICY = '__manual__'
const QUICKFIX_PLACEHOLDER = '__quickfix__'

type ScopeFilter = 'all' | 'global' | 'profile'
type StatusFilter = 'all' | 'enabled' | 'disabled' | 'warning'
type ActivePanel = 'none' | 'form' | 'batch' | 'presets' | 'preview'

const props = defineProps<{
  open: boolean
  profileId?: string | null
  compact?: boolean
}>()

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

const modalSubtitle = computed(() =>
  targetProfile.value
    ? tr('管理全局与「{0}」分流规则', { 0: targetProfile.value.name })
    : tr('管理全局分流规则'),
)

// Core state
const draftRules = ref<VisualRule[]>([])
const initialSnapshot = ref('')
const discardOpen = ref(false)
const activePanel = ref<ActivePanel>('none')
const formError = ref<string | null>(null)
const formErrorField = ref<'value' | 'policy' | 'note' | 'general' | null>(null)
const editingRuleId = ref<string | null>(null)
const openRuleMenuId = ref<string | null>(null)

const formOpen = computed(() => activePanel.value === 'form')
const batchOpen = computed(() => activePanel.value === 'batch')
const presetsOpen = computed(() => activePanel.value === 'presets')
const previewOpen = computed(() => activePanel.value === 'preview')

// Search & filter state
const searchQuery = ref('')
const scopeFilter = ref<ScopeFilter>('all')
const statusFilter = ref<StatusFilter>('all')
const policyFilter = ref('')

// Selection & bulk actions state
const selectionMode = ref(false)
const selectedIds = ref<Set<string>>(new Set())
const bulkPolicy = ref('DIRECT')

// Form state
const formScope = ref<'global' | 'profile'>('global')
const formScopeProfileId = ref<string | null>(null)
const formType = ref<VisualRuleType>('DOMAIN-SUFFIX')
const formValue = ref('')
const formPolicy = ref('DIRECT')
const formPolicyManual = ref(false)
const formNoResolve = ref(false)
const formPosition = ref<VisualRulePosition>('prepend')
const formNote = ref('')
const advancedOpen = ref(false)

// Grouped rule type picker state
const typePickerOpen = ref(false)
const typePickerQuery = ref('')
const typeTriggerRef = ref<HTMLButtonElement | null>(null)
const typePopoverRef = ref<HTMLDivElement | null>(null)
const typeSearchRef = ref<HTMLInputElement | null>(null)
const typePopoverStyle = ref<Record<string, string>>({})
const typeFlipAbove = ref(false)
let releaseTypeLayer: (() => void) | null = null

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

const ruleTypeGroups = computed(() => getVisualRuleGroups())
const selectedTypeMeta = computed(() => getVisualRuleTypeMeta(formType.value))
const filteredTypeGroups = computed(() => {
  const needle = typePickerQuery.value.trim().toLowerCase()
  if (!needle) return ruleTypeGroups.value
  return ruleTypeGroups.value
    .map((group) => ({
      ...group,
      types: group.types.filter(
        (meta) =>
          meta.type.toLowerCase().includes(needle) ||
          meta.label.toLowerCase().includes(needle) ||
          meta.description.toLowerCase().includes(needle) ||
          meta.example.toLowerCase().includes(needle),
      ),
    }))
    .filter((group) => group.types.length > 0)
})

const smartSuggestion = computed<VisualRuleInputSuggestion | null>(() => {
  if (!formOpen.value) return null
  return analyzeVisualRuleInput(formType.value, formValue.value)
})

const noteCharCount = computed(() => visualRuleNoteCharCount(formNote.value))

const POSITION_OPTIONS = computed((): readonly { id: VisualRulePosition; label: string }[] => [
  { id: 'prepend', label: tr('前置（订阅规则之前）') },
  { id: 'before_match', label: tr('兜底前（MATCH / FINAL 之前）') },
])

const COMPACT_POSITION_OPTIONS = computed((): readonly { id: VisualRulePosition; label: string }[] => [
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

const FORM_SCOPE_OPTIONS = computed((): readonly { id: 'global' | 'profile'; label: string }[] => {
  const opts: { id: 'global' | 'profile'; label: string }[] = [
    { id: 'global', label: tr('全局生效') },
  ]
  const boundProfileId = formScopeProfileId.value ?? targetProfileId.value
  if (boundProfileId) {
    const found = profiles.value.find((p) => p.id === boundProfileId)
    const label = found ? found.name : tr('配置 {0}', { 0: boundProfileId })
    opts.push({ id: 'profile', label: tr('仅「{0}」', { 0: label }) })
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

function buildBasePolicyOptions(): SelectOption[] {
  const seen = new Set<string>()
  const options: SelectOption[] = [
    { value: 'DIRECT', label: 'DIRECT', hint: tr('直连'), icon: 'zap' },
    { value: 'REJECT', label: 'REJECT', hint: tr('拦截'), icon: 'shield' },
    { value: 'REJECT-DROP', label: 'REJECT-DROP', hint: tr('静默丢弃'), icon: 'shield' },
    { value: 'PASS', label: 'PASS', hint: tr('跳过匹配'), icon: 'arrow-right' },
  ]
  for (const opt of options) seen.add(String(opt.value))
  for (const group of store.nodeCatalog.value) {
    if (group.hidden || seen.has(group.name)) continue
    seen.add(group.name)
    options.push({
      value: group.name,
      label: group.name,
      hint: tr('代理组'),
      groupIcon: group.icon,
      groupType: group.group_type || 'select',
    })
  }
  if (store.enabledCustomNodes.value.length > 0 && !seen.has(LANDING_GROUP_NAME)) {
    seen.add(LANDING_GROUP_NAME)
    options.push({ value: LANDING_GROUP_NAME, label: LANDING_GROUP_NAME, hint: tr('自建'), icon: 'layers' })
  }
  return options
}

const quickFixPolicyOptions = computed<SelectOption[]>(() => [
  { value: QUICKFIX_PLACEHOLDER, label: tr('改选有效策略…'), icon: 'edit' },
  ...buildBasePolicyOptions(),
])

const bulkPolicyOptions = computed<SelectOption[]>(() => buildBasePolicyOptions())

const policyOptions = computed<SelectOption[]>(() => {
  const options = buildBasePolicyOptions()
  const seen = new Set(options.map((opt) => String(opt.value)))
  const current = formPolicy.value.trim()
  if (current && !seen.has(current)) {
    options.push({ value: current, label: current, hint: tr('自定义'), icon: 'edit' })
  }
  options.push({ value: MANUAL_POLICY, label: tr('手动输入策略名…'), icon: 'edit' })
  return options
})

const batchPolicyOptions = computed<SelectOption[]>(() => {
  const options = buildBasePolicyOptions()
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

const advancedSummary = computed(() => {
  const parts: string[] = []
  if (formScope.value === 'profile') {
    const pid = formScopeProfileId.value ?? targetProfileId.value
    const found = pid ? profiles.value.find((p) => p.id === pid) : null
    parts.push(found ? tr('仅「{0}」', { 0: found.name }) : tr('仅当前配置'))
  }
  if (formPosition.value === 'before_match') {
    parts.push(tr('兜底前'))
  }
  if (visualRuleSupportsNoResolve(formType.value) && formNoResolve.value) {
    parts.push('no-resolve')
  }
  return parts.join(' · ')
})

function serializeRules(list: readonly VisualRule[]): string {
  return JSON.stringify(
    list.map((r) => [r.enabled, r.scope, r.rule_type, r.value, r.policy, r.no_resolve, r.note, r.position ?? 'prepend']),
  )
}

const currentDraftSignature = computed(() => serializeRules(draftRules.value))

const isDirty = computed(
  () =>
    props.open &&
    (currentDraftSignature.value !== initialSnapshot.value ||
      (formOpen.value && (Boolean(formValue.value.trim()) || editingRuleId.value !== null)) ||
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
      return tr('目标策略「{0}」在当前配置中不存在，应用时将被安全跳过', { 0: match.policy })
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
      return tr('目标策略「{0}」在当前配置中不存在，应用时将被安全跳过', { 0: warningFromStore.policy })
    }
    if (hasActiveCatalog.value && !validPolicyTargets.value.has(policy)) {
      return tr('目标策略「{0}」在当前配置中不存在，应用时将被安全跳过', { 0: rule.policy })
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
        const typeLabel = getVisualRuleTypeLabel(rule.rule_type).toLowerCase()
        const hay = `${rule.value} ${rule.policy} ${rule.note} ${rule.rule_type} ${typeLabel}`.toLowerCase()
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
  formScopeProfileId.value = targetProfileId.value
  formScope.value = scopeFilter.value === 'profile' && targetProfile.value ? 'profile' : 'global'
  formType.value = 'DOMAIN-SUFFIX'
  formValue.value = ''
  formPolicy.value = 'DIRECT'
  formPolicyManual.value = false
  formNoResolve.value = false
  formPosition.value = 'prepend'
  formNote.value = ''
  advancedOpen.value = false
  formError.value = null
  formErrorField.value = null
  closeTypePicker(false)
}

function setPanel(next: ActivePanel) {
  openRuleMenuId.value = null
  closeTypePicker(false)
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

// ── Grouped rule type picker logic ──────────────────────────────────────────

function updateTypePopoverPosition() {
  const trigger = typeTriggerRef.value
  if (!trigger) return
  const rect = trigger.getBoundingClientRect()
  const vw = window.innerWidth || 1024
  const vh = window.innerHeight || 768
  const gap = 6
  const margin = 10
  const spaceBelow = Math.max(0, vh - rect.bottom - margin)
  const spaceAbove = Math.max(0, rect.top - margin)
  const placeAbove = spaceBelow < 320 && spaceAbove > spaceBelow
  typeFlipAbove.value = placeAbove

  const minWidth = Math.max(Math.round(rect.width), 300)
  const maxWidth = Math.min(Math.max(minWidth, 380), vw - margin * 2)
  const left = Math.max(margin, Math.min(Math.round(rect.left), vw - minWidth - margin))
  const availableSpace = Math.min(380, Math.max(140, (placeAbove ? spaceAbove : spaceBelow) - gap))

  typePopoverStyle.value = {
    minWidth: `${minWidth}px`,
    maxWidth: `${maxWidth}px`,
    maxHeight: `${Math.round(availableSpace)}px`,
    left: `${left}px`,
    ...(placeAbove
      ? { bottom: `${Math.round(vh - rect.top + gap)}px` }
      : { top: `${Math.round(rect.bottom + gap)}px` }),
  }
}

function onTypeOutsideMousedown(event: Event) {
  const target = event.target
  if (!(target instanceof Node)) return
  if (typePopoverRef.value?.contains(target)) return
  if (typeTriggerRef.value?.contains(target)) return
  closeTypePicker(false)
}

function attachTypeListeners() {
  document.addEventListener('mousedown', onTypeOutsideMousedown)
  window.addEventListener('resize', updateTypePopoverPosition)
  releaseTypeLayer = registerLayer(() => closeTypePicker(true))
}

function detachTypeListeners() {
  document.removeEventListener('mousedown', onTypeOutsideMousedown)
  window.removeEventListener('resize', updateTypePopoverPosition)
  releaseTypeLayer?.()
  releaseTypeLayer = null
}

function openTypePicker() {
  if (typePickerOpen.value) return
  typePickerQuery.value = ''
  if (!props.compact) updateTypePopoverPosition()
  typePickerOpen.value = true
}

function closeTypePicker(restoreFocus = false) {
  if (!typePickerOpen.value) return
  typePickerOpen.value = false
  typePickerQuery.value = ''
  if (restoreFocus) {
    void nextTick(() => typeTriggerRef.value?.focus({ preventScroll: true }))
  }
}

function toggleTypePicker() {
  if (typePickerOpen.value) closeTypePicker(true)
  else openTypePicker()
}

function selectRuleType(nextType: VisualRuleType) {
  const changed = formType.value !== nextType
  formType.value = nextType
  if (!visualRuleSupportsNoResolve(nextType)) {
    formNoResolve.value = false
  } else if (changed && editingRuleId.value === null && (nextType === 'IP-CIDR' || nextType === 'IP-CIDR6')) {
    formNoResolve.value = true
  }
  formError.value = null
  formErrorField.value = null
  closeTypePicker(true)
}

watch([typePickerOpen, () => props.compact], ([isOpen, compact]) => {
  if (compact) {
    detachTypeListeners()
    return
  }
  if (isOpen) {
    attachTypeListeners()
    void nextTick(() => {
      updateTypePopoverPosition()
      typeSearchRef.value?.focus({ preventScroll: true })
    })
  } else {
    detachTypeListeners()
  }
})

onBeforeUnmount(() => {
  detachTypeListeners()
})

// ── Lifecycle & reactive guards ─────────────────────────────────────────────

watch(
  () => props.open,
  (open) => {
    if (!open) {
      ++previewSeq
      discardOpen.value = false
      openRuleMenuId.value = null
      draggingRuleId.value = null
      dragOverRuleId.value = null
      closeTypePicker(false)
      return
    }
    draftRules.value = store.visualRules.value.rules.map((r) => ({
      ...r,
      id: r.id || `draft-${tempRuleSeq++}`,
      scope: r.scope.kind === 'global' ? { kind: 'global' } : { kind: 'profile', profile_id: r.scope.profile_id },
      position: r.position === 'before_match' ? 'before_match' : 'prepend',
    }))
    initialSnapshot.value = serializeRules(draftRules.value)
    resetFilters()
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
  },
  { immediate: true },
)

watch(formType, (next) => {
  if (!visualRuleSupportsNoResolve(next)) {
    formNoResolve.value = false
  }
})

watch(scopeFilter, (next) => {
  if (formOpen.value) return
  formScopeProfileId.value = targetProfileId.value
  formScope.value = next === 'profile' && targetProfile.value ? 'profile' : 'global'
})

watch(missingTargetCount, (count) => {
  if (count === 0 && statusFilter.value === 'warning') {
    statusFilter.value = 'all'
  }
})

function onPolicySelect(value: string | number) {
  const next = String(value)
  formError.value = null
  formErrorField.value = null
  if (next === MANUAL_POLICY) {
    formPolicyManual.value = true
    return
  }
  formPolicyManual.value = false
  formPolicy.value = next
}

function onBatchPolicySelect(value: string | number) {
  const next = String(value)
  if (next === MANUAL_POLICY) {
    batchPolicyManual.value = true
    return
  }
  batchPolicyManual.value = false
  batchPolicy.value = next
}

function applySmartSuggestion() {
  const suggestion = smartSuggestion.value
  if (!suggestion) return
  formType.value = suggestion.suggestedType
  formValue.value = suggestion.suggestedValue
  if (suggestion.suggestedPolicy) {
    formPolicyManual.value = false
    formPolicy.value = suggestion.suggestedPolicy
  }
  if (!visualRuleSupportsNoResolve(suggestion.suggestedType)) {
    formNoResolve.value = false
  } else if (suggestion.suggestedNoResolve !== undefined) {
    formNoResolve.value = suggestion.suggestedNoResolve
  }
  formError.value = null
  formErrorField.value = null
}

function buildScope(): VisualRuleScope {
  if (formScope.value === 'profile') {
    const pid = formScopeProfileId.value ?? targetProfileId.value
    if (pid) return { kind: 'profile', profile_id: pid }
  }
  return { kind: 'global' }
}

function templateScope(): VisualRuleScope {
  if (formOpen.value) return buildScope()
  if (scopeFilter.value === 'profile' && targetProfileId.value) {
    return { kind: 'profile', profile_id: targetProfileId.value }
  }
  return { kind: 'global' }
}

function submitRuleForm() {
  formError.value = null
  formErrorField.value = null
  const scope = buildScope()
  const existing = editingRuleId.value !== null
    ? draftRules.value.find((r) => r.id === editingRuleId.value) ?? null
    : null

  const prepared = prepareVisualRuleCandidate(
    {
      enabled: existing?.enabled ?? true,
      scope,
      rule_type: formType.value,
      value: formValue.value,
      policy: formPolicy.value,
      no_resolve: visualRuleSupportsNoResolve(formType.value) ? formNoResolve.value : false,
      note: formNote.value,
      position: formPosition.value,
    },
    draftRules.value,
    existing?.id ?? null,
  )
  if (prepared.error || !prepared.rule) {
    formError.value = prepared.error?.message ?? tr('规则格式无效')
    formErrorField.value = prepared.error?.field ?? 'general'
    return
  }

  const nextRule: VisualRule = {
    id: existing?.id ?? `draft-${tempRuleSeq++}`,
    ...prepared.rule,
  }
  if (existing) {
    draftRules.value = draftRules.value.map((r) => (r.id === existing.id ? nextRule : r))
  } else {
    draftRules.value = [nextRule, ...draftRules.value]
  }
  resetForm()
  activePanel.value = 'none'
}

function startEditRule(ruleId: string) {
  const target = draftRules.value.find((r) => r.id === ruleId)
  if (!target) return
  openRuleMenuId.value = null
  closeTypePicker(false)
  formError.value = null
  formErrorField.value = null
  editingRuleId.value = target.id
  if (target.scope.kind === 'profile') {
    formScopeProfileId.value = target.scope.profile_id
    formScope.value = 'profile'
  } else {
    formScopeProfileId.value = targetProfileId.value
    formScope.value = 'global'
  }
  formType.value = target.rule_type
  formValue.value = target.value
  formPolicy.value = target.policy
  formPolicyManual.value = false
  formNoResolve.value = target.no_resolve
  formPosition.value = target.position === 'before_match' ? 'before_match' : 'prepend'
  formNote.value = target.note
  advancedOpen.value = target.scope.kind === 'profile' || target.position === 'before_match'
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
      formErrorField.value = prepared.error.field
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
  }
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
    formErrorField.value = 'general'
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
  const items: MenuItem[] = []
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
  if (menuItem.id === 'up') moveRule(index, -1)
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
  if (previewOpen.value) void runPreview()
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

function beforeClose(): boolean {
  if (store.busy['visualRules:save']) return false
  if (isDirty.value) {
    discardOpen.value = true
    return false
  }
  return true
}

function requestClose() {
  if (store.busy['visualRules:save']) return
  if (isDirty.value) {
    discardOpen.value = true
    return
  }
  emit('close')
}

async function confirmDiscard() {
  discardOpen.value = false
  await nextTick()
  emit('close')
}

async function saveAll() {
  if (store.busy['visualRules:save']) return
  formError.value = null
  formErrorField.value = null

  if (formOpen.value && formValue.value.trim()) {
    submitRuleForm()
    if (formError.value) return
  }

  const payload: VisualRule[] = draftRules.value.map((r) => ({
    ...r,
    id: r.id.startsWith('draft-') ? '' : r.id,
  }))
  const res = await store.saveVisualRules(payload)
  if (!res) {
    formError.value = store.lastRunError.value ?? tr('保存分流规则失败')
    formErrorField.value = 'general'
    return
  }
  emit('saved')
  emit('close')
}
</script>

<template>
  <Modal
    :open="open"
    wide
    detent="tall"
    :title="tr('可视化分流规则')"
    :subtitle="modalSubtitle"
    :before-close="beforeClose"
    @close="emit('close')"
  >
    <div class="vr-modal stack" data-testid="visual-rules-modal">
      <!-- Missing target policy banner -->
      <div
        v-if="missingTargetCount > 0"
        class="banner warn small vr-missing-banner"
        role="status"
        data-testid="visual-rules-missing-warning"
      >
        <Icon name="alert" :size="15" />
        <span class="grow">
          {{ tr('有 {0} 条启用规则指向当前配置中不存在的策略组，应用时将被安全跳过，建议修改目标或停用。', { 0: missingTargetCount }) }}
        </span>
        <button
          v-if="statusFilter !== 'warning'"
          type="button"
          class="link-btn small"
          data-testid="visual-rules-filter-warnings"
          @click="statusFilter = 'warning'"
        >
          {{ tr('仅看异常') }}
        </button>
      </div>

      <!-- Primary Toolbar: search + quiet panel triggers + single primary CTA -->
      <div class="vr-toolbar" data-testid="visual-rules-toolbar">
        <div class="search vr-search">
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

        <div class="vr-toolbar-actions">
          <button
            type="button"
            class="btn ghost sm"
            :class="{ active: batchOpen }"
            :aria-expanded="batchOpen"
            data-testid="visual-rules-batch-toggle"
            @click="toggleBatch"
          >
            <Icon name="clipboard" :size="14" />
            <span>{{ tr('批量导入') }}</span>
          </button>
          <button
            type="button"
            class="btn ghost sm"
            :class="{ active: presetsOpen }"
            :aria-expanded="presetsOpen"
            data-testid="visual-rules-presets-toggle"
            @click="togglePresets"
          >
            <Icon name="sparkles" :size="14" />
            <span>{{ tr('常用模板') }}</span>
          </button>
          <button
            type="button"
            class="btn ghost sm"
            :class="{ active: previewOpen }"
            :aria-expanded="previewOpen"
            data-testid="visual-rules-preview-toggle"
            @click="togglePreview"
          >
            <Icon name="code" :size="14" />
            <span>{{ previewOpen ? tr('收起预览') : tr('预览规则') }}</span>
          </button>
          <button
            type="button"
            class="btn sm"
            :class="formOpen ? 'ghost active' : 'primary'"
            :aria-expanded="formOpen"
            data-testid="visual-rules-add-toggle"
            @click="openNewRuleForm"
          >
            <Icon name="plus" :size="14" />
            <span>{{ tr('添加规则') }}</span>
          </button>
        </div>
      </div>

      <!-- Secondary Filter & Selection Bar -->
      <div v-if="draftRules.length > 0" class="vr-filter-bar" data-testid="visual-rules-filter-bar">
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
        <button
          type="button"
          class="btn ghost sm"
          :class="{ active: selectionMode }"
          data-testid="visual-rules-select-mode"
          @click="toggleSelectionMode"
        >
          <Icon name="check-circle" :size="14" />
          <span>{{ selectionMode ? tr('完成多选') : tr('批量管理') }}</span>
        </button>
      </div>

      <!-- Contextual error outside form -->
      <p v-if="!formOpen && formError" class="field-error small" role="alert" data-testid="visual-rule-error">
        <Icon name="alert" :size="13" />
        <span>{{ formError }}</span>
      </p>

      <!-- Mutually Exclusive Panel 1: Add / Edit Rule Form with Progressive Disclosure -->
      <form
        v-if="formOpen"
        class="vr-panel vr-form-card stack-sm"
        novalidate
        data-testid="visual-rule-form"
        @submit.prevent="submitRuleForm"
      >
        <div class="vr-panel-head">
          <strong class="small">{{ editingRuleId !== null ? tr('编辑分流规则') : tr('添加分流规则') }}</strong>
          <button
            type="button"
            class="icon-btn xs"
            :aria-label="tr('关闭')"
            @click="closeRuleForm"
          >
            <Icon name="x" :size="13" />
          </button>
        </div>

        <div class="vr-form-primary-grid">
          <!-- Grouped Chinese Rule Type Picker -->
          <div class="field">
            <span>{{ tr('规则类型') }}</span>
            <button
              ref="typeTriggerRef"
              type="button"
              role="combobox"
              class="input select-trigger vr-type-trigger"
              :class="{ open: typePickerOpen }"
              :aria-haspopup="compact ? 'dialog' : 'listbox'"
              :aria-expanded="typePickerOpen"
              :aria-label="`${tr('规则类型')}：${selectedTypeMeta.label} (${selectedTypeMeta.type})`"
              data-testid="visual-rule-type"
              @click="toggleTypePicker"
            >
              <span class="vr-type-trigger-label">{{ selectedTypeMeta.label }}</span>
              <span class="vr-type-trigger-code mono">{{ selectedTypeMeta.type }}</span>
              <Icon name="chevron-down" :size="14" class="select-chevron" />
            </button>
          </div>

          <!-- Match Value -->
          <label class="field">
            <span>{{ tr('匹配值') }}</span>
            <input
              v-model="formValue"
              type="text"
              class="mono"
              spellcheck="false"
              :placeholder="selectedTypeMeta.example"
              :aria-invalid="formErrorField === 'value' ? 'true' : undefined"
              data-testid="visual-rule-value"
              @input="formError = null; formErrorField = null"
            />
          </label>
        </div>

        <!-- Smart Input Suggestion Bar -->
        <div
          v-if="smartSuggestion"
          class="vr-smart-hint"
          role="status"
          data-testid="visual-rule-smart-hint"
        >
          <Icon name="sparkles" :size="14" />
          <span class="small grow">{{ smartSuggestion.reason }}</span>
          <button
            type="button"
            class="btn ghost xs vr-smart-apply"
            data-testid="visual-rule-smart-apply"
            @click="applySmartSuggestion"
          >
            {{ smartSuggestion.actionLabel }}
          </button>
        </div>

        <div class="vr-form-secondary-grid">
          <!-- Target Policy -->
          <div class="field">
            <div class="field-label-row">
              <span>{{ tr('目标策略') }}</span>
              <button
                v-if="formPolicyManual"
                type="button"
                class="link-btn small"
                @click="formPolicyManual = false"
              >
                {{ tr('从列表选择') }}
              </button>
            </div>
            <SelectField
              v-if="!formPolicyManual"
              :model-value="formPolicy"
              :options="policyOptions"
              :sheet="compact"
              :label="tr('目标策略')"
              class="field-select"
              data-testid="visual-rule-policy"
              @update:model-value="onPolicySelect"
            />
            <input
              v-else
              v-model="formPolicy"
              type="text"
              spellcheck="false"
              :placeholder="tr('例如：节点选择 或 DIRECT')"
              :aria-invalid="formErrorField === 'policy' ? 'true' : undefined"
              data-testid="visual-rule-policy-manual"
              @input="formError = null; formErrorField = null"
            />
          </div>

          <!-- Note (aligned to backend 120-char limit) -->
          <label class="field">
            <div class="field-label-row">
              <span>{{ tr('备注（可选）') }}</span>
              <span
                v-if="noteCharCount >= 90"
                class="muted small mono"
                :class="{ 'vr-note-over': noteCharCount > VISUAL_RULE_MAX_NOTE_LENGTH }"
              >
                {{ noteCharCount }}/{{ VISUAL_RULE_MAX_NOTE_LENGTH }}
              </span>
            </div>
            <input
              v-model="formNote"
              type="text"
              :maxlength="VISUAL_RULE_MAX_NOTE_LENGTH"
              :placeholder="tr('便于记录规则用途')"
              :aria-invalid="formErrorField === 'note' ? 'true' : undefined"
              data-testid="visual-rule-note"
              @input="formError = null; formErrorField = null"
            />
          </label>
        </div>

        <!-- Progressive Disclosure: Advanced Options -->
        <div class="vr-advanced-block">
          <button
            type="button"
            class="vr-advanced-toggle"
            :aria-expanded="advancedOpen"
            data-testid="visual-rule-advanced-toggle"
            @click="advancedOpen = !advancedOpen"
          >
            <Icon :name="advancedOpen ? 'chevron-down' : 'chevron-right'" :size="14" />
            <span>{{ tr('高级选项') }}</span>
            <span v-if="advancedSummary" class="vr-advanced-summary muted small">{{ advancedSummary }}</span>
          </button>

          <div
            v-if="advancedOpen"
            class="vr-advanced-panel stack-sm"
            data-testid="visual-rule-advanced-panel"
          >
            <div v-if="FORM_SCOPE_OPTIONS.length > 1" class="vr-adv-row">
              <span class="small muted vr-adv-label">{{ tr('生效范围') }}</span>
              <Segmented
                v-model="formScope"
                :options="FORM_SCOPE_OPTIONS"
                size="sm"
                scrollable
                :label="tr('规则作用域')"
                data-testid="visual-rule-scope"
              />
            </div>

            <div class="vr-adv-row">
              <span class="small muted vr-adv-label">{{ tr('插入位置') }}</span>
              <Segmented
                v-model="formPosition"
                :options="compact ? COMPACT_POSITION_OPTIONS : POSITION_OPTIONS"
                size="sm"
                scrollable
                :label="tr('插入位置')"
                data-testid="visual-rule-position"
              />
            </div>
            <p class="muted small vr-inline-note">
              <Icon name="info" :size="13" />
              <span>{{ tr('前置规则优先级高于订阅原规则；兜底前规则仅在订阅规则均未命中时生效') }}</span>
            </p>

            <div v-if="visualRuleSupportsNoResolve(formType)" class="vr-adv-row">
              <span class="small muted vr-adv-label mono">no-resolve</span>
              <div class="vr-no-resolve">
                <Toggle
                  v-model="formNoResolve"
                  label="no-resolve"
                  data-testid="visual-rule-no-resolve"
                />
                <span class="small muted">{{ tr('跳过 DNS 解析，直接按目标 IP 匹配') }}</span>
              </div>
            </div>
          </div>
        </div>

        <p
          v-if="formType === 'PROCESS-NAME' || formType === 'PROCESS-PATH'"
          class="muted small vr-inline-note"
          data-testid="visual-rule-process-hint"
        >
          <Icon name="info" :size="13" />
          <span>{{ tr('提示：iOS 等不支持进程名识别的系统会忽略 PROCESS-NAME 规则，但不影响保存与桌面端生效。') }}</span>
        </p>

        <p v-if="formError" class="field-error small" role="alert" data-testid="visual-rule-error">
          <Icon name="alert" :size="13" />
          <span>{{ formError }}</span>
        </p>

        <div class="vr-form-foot">
          <button
            type="button"
            class="btn ghost sm"
            data-testid="visual-rule-cancel-edit"
            @click="closeRuleForm"
          >
            {{ editingRuleId !== null ? tr('取消编辑') : tr('取消') }}
          </button>
          <button
            type="submit"
            class="btn primary sm"
            data-testid="visual-rule-add"
          >
            <Icon :name="editingRuleId !== null ? 'check' : 'plus'" :size="14" />
            {{ editingRuleId !== null ? tr('更新规则') : tr('添加到列表') }}
          </button>
        </div>
      </form>

      <!-- Mutually Exclusive Panel 2: Batch Paste Import -->
      <section v-if="batchOpen" class="vr-panel stack-sm" data-testid="visual-rules-batch-panel">
        <div class="vr-panel-head">
          <strong class="small">{{ tr('批量粘贴导入') }}</strong>
          <button type="button" class="icon-btn xs" :aria-label="tr('关闭')" @click="activePanel = 'none'">
            <Icon name="x" :size="13" />
          </button>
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
              :options="COMPACT_POSITION_OPTIONS"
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
            class="btn primary sm"
            :disabled="!batchParseResult.items.length"
            data-testid="visual-rules-batch-submit"
            @click="submitBatchImport"
          >
            <Icon name="plus" :size="14" />
            {{ tr('导入 {0} 条规则', { 0: batchParseResult.items.length }) }}
          </button>
        </div>
      </section>

      <!-- Mutually Exclusive Panel 3: Offline-safe Quick Presets -->
      <section v-if="presetsOpen" class="vr-panel stack-sm" data-testid="visual-rules-presets-panel">
        <div class="vr-panel-head">
          <strong class="small">{{ tr('常用模板') }}</strong>
          <button
            type="button"
            class="icon-btn xs"
            :aria-label="tr('关闭')"
            @click="activePanel = 'none'"
          >
            <Icon name="x" :size="13" />
          </button>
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
            <span class="vr-preset-main">
              <Icon name="plus" :size="13" />
              <span>{{ tpl.label }}</span>
            </span>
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
        <header class="vr-panel-head">
          <strong class="small">{{ tr('生成的标准分流规则 ({0} 条)', { 0: groupedPreview.totalLines }) }}</strong>
          <div class="vr-preview-head-actions">
            <button
              v-if="allPreviewLines.length"
              type="button"
              class="btn ghost xs"
              data-testid="visual-rules-copy-preview"
              @click="copyPreviewLines"
            >
              <Icon name="copy" :size="13" />{{ tr('复制') }}
            </button>
            <button
              type="button"
              class="icon-btn xs"
              :aria-label="tr('关闭')"
              @click="activePanel = 'none'"
            >
              <Icon name="x" :size="13" />
            </button>
          </div>
        </header>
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
      <div v-if="selectionMode && draftRules.length > 0" class="vr-bulk-bar" data-testid="visual-rules-bulk-bar">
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
            class="btn ghost xs danger"
            :disabled="!selectedCount"
            data-testid="visual-rules-bulk-delete"
            @click="bulkDeleteSelected"
          >
            <Icon name="trash" :size="13" />
            <span>{{ tr('删除') }}</span>
          </button>
        </div>
      </div>

      <!-- Empty State: no rules at all -->
      <div v-if="!draftRules.length" class="vr-empty" data-testid="visual-rules-empty">
        <Icon name="route" :size="22" class="muted" />
        <strong>{{ tr('还没有可视化分流规则') }}</strong>
        <p class="muted small">{{ tr('可逐条添加、批量粘贴导入，或从常用模板一键开始。') }}</p>
        <div v-if="activePanel === 'none'" class="vr-empty-actions">
          <button
            type="button"
            class="btn primary sm"
            data-testid="visual-rules-empty-add"
            @click="openNewRuleForm"
          >
            <Icon name="plus" :size="14" />{{ tr('添加规则') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="visual-rules-empty-batch"
            @click="toggleBatch"
          >
            <Icon name="clipboard" :size="14" />{{ tr('批量导入') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="visual-rules-empty-presets"
            @click="togglePresets"
          >
            <Icon name="sparkles" :size="14" />{{ tr('常用模板') }}
          </button>
        </div>
      </div>

      <!-- Empty State: filtered out -->
      <div v-else-if="!visibleRules.length" class="vr-empty" data-testid="visual-rules-filter-empty">
        <Icon name="search" :size="20" class="muted" />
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
      <ul v-else class="vr-list" data-testid="visual-rules-list">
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
            <!-- Natural semantic line: Chinese type + monospace value → semantic policy -->
            <div class="vr-row-primary">
              <span class="vr-type-pill" :title="rule.rule_type">
                {{ getVisualRuleTypeLabel(rule.rule_type) }}
              </span>
              <code class="mono vr-row-value">{{ rule.value }}</code>
              <span class="vr-row-arrow muted" aria-hidden="true">→</span>
              <span
                class="vr-policy-badge"
                :class="`tone-${getVisualRulePolicyTone(rule.policy, Boolean(rulePolicyMissing(rule)))}`"
              >
                {{ rule.policy }}
              </span>
            </div>

            <!-- Quiet secondary metadata -->
            <div
              v-if="
                rule.scope.kind === 'profile' ||
                hasMixedScopes ||
                rule.position === 'before_match' ||
                (rule.no_resolve && visualRuleSupportsNoResolve(rule.rule_type)) ||
                rule.note
              "
              class="vr-row-meta small muted"
            >
              <span v-if="rule.scope.kind === 'profile'" class="vr-meta-item">
                {{ tr('仅「{0}」', { 0: scopeLabel(rule.scope) }) }}
              </span>
              <span v-else-if="hasMixedScopes" class="vr-meta-item">
                {{ tr('全局') }}
              </span>
              <span
                v-if="rule.position === 'before_match'"
                class="vr-meta-chip"
                data-testid="visual-rule-position-tag"
              >
                {{ tr('兜底前') }}
              </span>
              <span
                v-if="rule.no_resolve && visualRuleSupportsNoResolve(rule.rule_type)"
                class="vr-meta-item mono"
              >
                no-resolve
              </span>
              <span v-if="rule.note" class="vr-meta-note ellipsis" :title="rule.note">
                {{ rule.note }}
              </span>
            </div>

            <!-- Inline missing-policy warning + 1-click quick-fix -->
            <div
              v-if="rulePolicyMissing(rule)"
              class="vr-row-warn"
              role="status"
              :data-testid="`visual-rule-warning-${index}`"
            >
              <div class="vr-row-warn-text small">
                <Icon name="alert" :size="13" />
                <span>{{ rulePolicyMissing(rule) }}</span>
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

          <div class="vr-row-actions">
            <Toggle
              :model-value="rule.enabled"
              :label="formatVisualRuleLine(rule)"
              :data-testid="`visual-rule-toggle-${index}`"
              @update:model-value="(val) => toggleRuleEnabled(rule.id, val)"
            />
            <button
              type="button"
              class="icon-btn sm"
              :title="tr('编辑')"
              :aria-label="tr('编辑规则')"
              :data-testid="`visual-rule-edit-${index}`"
              @click="startEditRule(rule.id)"
            >
              <Icon name="edit" :size="14" />
            </button>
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

    <template #footer>
      <span class="muted small grow">
        {{ tr('启用 {0} / 共 {1} 条', { 0: draftRules.filter((r) => r.enabled).length, 1: draftRules.length }) }}
      </span>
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
  </Modal>

  <!-- Grouped Rule Type Picker: Desktop Popover -->
  <Teleport to="body">
    <div
      v-if="typePickerOpen && !compact"
      ref="typePopoverRef"
      class="vr-type-popover"
      :class="{ above: typeFlipAbove }"
      :style="typePopoverStyle"
      data-focus-portal
      data-testid="visual-rule-type-popover"
    >
      <div class="select-search">
        <Icon name="search" :size="13" />
        <input
          ref="typeSearchRef"
          v-model="typePickerQuery"
          type="search"
          :placeholder="tr('搜索规则类型或示例…')"
          :aria-label="tr('筛选规则类型')"
          data-testid="visual-rule-type-search"
        />
        <button
          v-if="typePickerQuery"
          type="button"
          class="icon-btn xs"
          :aria-label="tr('清空')"
          @click="typePickerQuery = ''"
        >
          <Icon name="x" :size="12" />
        </button>
      </div>
      <div class="vr-type-list" role="listbox" :aria-label="tr('规则类型')">
        <div v-for="group in filteredTypeGroups" :key="group.id" class="vr-type-group" role="group" :aria-label="group.label">
          <div class="vr-type-group-head">{{ group.label }}</div>
          <button
            v-for="meta in group.types"
            :key="meta.type"
            type="button"
            role="option"
            class="vr-type-opt"
            :class="{ selected: meta.type === formType }"
            :aria-selected="meta.type === formType"
            :aria-label="`${meta.label} (${meta.type})`"
            :data-option-value="meta.type"
            @click="selectRuleType(meta.type)"
          >
            <span class="vr-type-opt-top">
              <span class="vr-type-opt-code mono">{{ meta.type }}</span>
              <span class="vr-type-opt-label">{{ meta.label }}</span>
            </span>
            <span class="vr-type-opt-desc muted small">{{ meta.description }} · {{ meta.example }}</span>
          </button>
        </div>
        <p v-if="!filteredTypeGroups.length" class="select-empty muted small">{{ tr('无匹配项') }}</p>
      </div>
    </div>
  </Teleport>

  <!-- Grouped Rule Type Picker: Mobile Sheet -->
  <Modal
    v-if="compact"
    :open="typePickerOpen"
    :title="tr('选择规则类型')"
    @close="closeTypePicker(false)"
  >
    <div class="stack-sm">
      <div class="search">
        <Icon name="search" :size="14" />
        <input
          v-model="typePickerQuery"
          type="search"
          :placeholder="tr('搜索规则类型或示例…')"
          :aria-label="tr('筛选规则类型')"
          data-testid="visual-rule-type-search"
        />
        <button
          v-if="typePickerQuery"
          type="button"
          class="icon-btn xs"
          :aria-label="tr('清空')"
          @click="typePickerQuery = ''"
        >
          <Icon name="x" :size="12" />
        </button>
      </div>
      <div class="vr-type-list vr-type-list-sheet" role="listbox" :aria-label="tr('规则类型')">
        <div v-for="group in filteredTypeGroups" :key="group.id" class="vr-type-group" role="group" :aria-label="group.label">
          <div class="vr-type-group-head">{{ group.label }}</div>
          <button
            v-for="meta in group.types"
            :key="meta.type"
            type="button"
            role="option"
            class="vr-type-opt"
            :class="{ selected: meta.type === formType }"
            :aria-selected="meta.type === formType"
            :aria-label="`${meta.label} (${meta.type})`"
            :data-option-value="meta.type"
            @click="selectRuleType(meta.type)"
          >
            <span class="vr-type-opt-top">
              <span class="vr-type-opt-code mono">{{ meta.type }}</span>
              <span class="vr-type-opt-label">{{ meta.label }}</span>
            </span>
            <span class="vr-type-opt-desc muted small">{{ meta.description }} · {{ meta.example }}</span>
          </button>
        </div>
        <p v-if="!filteredTypeGroups.length" class="select-empty muted small">{{ tr('无匹配项') }}</p>
      </div>
    </div>
  </Modal>

  <Modal :open="discardOpen" :title="tr('放弃未保存的修改？')" @close="discardOpen = false">
    <p>{{ tr('关闭后，这次对可视化分流规则的修改不会保存。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" @click="discardOpen = false">{{ tr('继续编辑') }}</button>
      <button type="button" class="btn danger" data-testid="discard-visual-rules" @click="confirmDiscard">{{ tr('放弃修改') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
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

.vr-search {
  flex: 1 1 200px;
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

.vr-panel {
  min-width: 0;
  padding: 14px;
  border-radius: var(--radius-card);
  border: 1px solid var(--card-border);
  background: var(--surface-2);
  box-shadow: var(--card-highlight);
}

.vr-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.vr-panel-hint {
  margin: 0;
}

.vr-form-primary-grid,
.vr-form-secondary-grid {
  display: grid;
  grid-template-columns: minmax(190px, 1fr) minmax(220px, 1.45fr);
  gap: 10px;
}

.vr-form-primary-grid > .field,
.vr-form-secondary-grid > .field {
  min-width: 0;
}

.vr-type-trigger {
  justify-content: space-between;
  gap: 8px;
}

.vr-type-trigger-label {
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.vr-type-trigger-code {
  font-size: 11px;
  color: var(--muted);
  margin-left: auto;
  flex: none;
}

.vr-smart-hint {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--accent-soft);
  color: var(--accent-ink);
}

.vr-smart-apply {
  flex: none;
}

.vr-note-over {
  color: var(--poor-ink);
}

.vr-advanced-block {
  border-top: 1px solid var(--separator);
  padding-top: 8px;
}

.vr-advanced-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border: 0;
  background: transparent;
  padding: 2px 0;
  color: var(--text-2);
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
}

.vr-advanced-toggle:hover {
  color: var(--text);
}

.vr-advanced-summary {
  font-weight: 400;
}

.vr-advanced-panel {
  margin-top: 10px;
  min-width: 0;
}

.vr-adv-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
  max-width: 100%;
}

.vr-adv-label {
  min-width: 68px;
}

.vr-no-resolve {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  max-width: 100%;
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

.vr-batch-feedback {
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--surface);
  border: 1px solid var(--card-border);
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
  border: 1px solid var(--card-border);
  background: var(--card-bg);
  color: var(--text);
  font-size: 13px;
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

.vr-preset-btn:hover {
  border-color: var(--accent-border);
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
.vr-preview-head-actions {
  display: flex;
  align-items: center;
  gap: 4px;
}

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
  padding: 10px 12px;
  border-radius: var(--radius-control);
  background: var(--surface);
  border: 1px solid var(--card-border);
  max-height: 180px;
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
  padding: 8px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--accent-border);
  background: var(--accent-tint);
}

.vr-bulk-select-all {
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

/* Empty states */
.vr-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 28px 16px;
  text-align: center;
  border-radius: var(--radius-card);
  border: 1px solid var(--card-border);
  background: var(--surface-2);
}

.vr-empty p {
  margin: 0;
}

.vr-empty-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px;
  margin-top: 6px;
}

/* Semantic rule rows */
.vr-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.vr-row {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--card-border);
  background: var(--card-bg);
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

.vr-row:has(.menu) {
  z-index: 20;
}

.vr-row[draggable='true'] {
  cursor: grab;
}

.vr-row.disabled {
  opacity: 0.6;
}

.vr-row.selected {
  border-color: var(--accent-border);
  background: var(--accent-tint);
}

.vr-row.has-warning {
  border-color: color-mix(in srgb, var(--fair) 55%, var(--border));
}

.vr-row.drag-over {
  border-color: var(--accent);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 20%, transparent);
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

.vr-row-primary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.vr-type-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: var(--radius-xs);
  background: var(--surface-2);
  color: var(--text-2);
  font-size: 11.5px;
  font-weight: 500;
  white-space: nowrap;
}

.vr-row-value {
  overflow-wrap: anywhere;
  font-size: 13px;
  font-weight: 500;
  color: var(--text);
}

.vr-row-arrow {
  font-size: 12px;
}

.vr-policy-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: var(--radius-pill);
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}

.vr-policy-badge.tone-direct {
  background: var(--good-soft);
  color: var(--good-ink);
}

.vr-policy-badge.tone-reject {
  background: var(--poor-soft);
  color: var(--poor-ink);
}

.vr-policy-badge.tone-proxy {
  background: var(--accent-soft);
  color: var(--accent-ink);
}

.vr-policy-badge.tone-warn {
  background: var(--fair-soft);
  color: var(--fair-ink);
}

.vr-policy-badge.tone-neutral {
  background: var(--surface-2);
  color: var(--text-2);
}

.vr-row-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.vr-meta-item {
  white-space: nowrap;
}

.vr-meta-chip {
  padding: 0 6px;
  border-radius: var(--radius-xs);
  background: var(--surface-2);
  color: var(--text-2);
  font-size: 11px;
  white-space: nowrap;
}

.vr-meta-note {
  max-width: 340px;
}

.vr-row-warn {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 2px;
  padding: 6px 8px;
  border-radius: var(--radius-sm);
  background: var(--fair-soft);
}

.vr-row-warn-text {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: var(--fair-ink);
  flex: 1 1 200px;
}

.vr-quickfix-select {
  min-width: 140px;
  flex: none;
}

.vr-row-actions {
  display: flex;
  align-items: center;
  gap: 4px;
  flex: none;
}

/* Grouped Rule Type Picker Popover & List */
.vr-type-popover {
  position: fixed;
  z-index: var(--z-select);
  display: flex;
  flex-direction: column;
  border-radius: var(--radius-panel);
  border: 1px solid var(--card-border);
  background: var(--overlay-surface);
  box-shadow: var(--shadow-lg);
  overflow: hidden;
}

.vr-type-list {
  overflow-y: auto;
  padding: 6px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 320px;
}

.vr-type-list-sheet {
  max-height: 60dvh;
  padding: 0;
}

.vr-type-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.vr-type-group-head {
  padding: 4px 8px 2px;
  font-size: 11px;
  font-weight: 600;
  color: var(--muted);
  letter-spacing: 0.02em;
}

.vr-type-opt {
  display: flex;
  flex-direction: column;
  gap: 2px;
  width: 100%;
  padding: 7px 9px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text);
  text-align: left;
  cursor: pointer;
  transition: background var(--dur-fast) var(--ease);
}

.vr-type-opt:hover {
  background: var(--hover);
}

.vr-type-opt.selected {
  background: var(--accent-soft);
}

.vr-type-opt-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
}

.vr-type-opt-label {
  order: 1;
  font-size: 13px;
  font-weight: 500;
}

.vr-type-opt-code {
  order: 2;
  font-size: 11px;
  color: var(--muted);
}

.vr-type-opt-desc {
  font-size: 11.5px;
  line-height: 1.35;
}

@media (max-width: 720px) {
  .vr-form-primary-grid,
  .vr-form-secondary-grid {
    grid-template-columns: 1fr;
  }

  .vr-row {
    flex-wrap: wrap;
    align-items: flex-start;
  }

  .vr-row-actions {
    width: 100%;
    justify-content: flex-end;
    padding-top: 4px;
    border-top: 1px solid var(--separator);
  }

  .vr-meta-note {
    max-width: 100%;
  }
}

@media (prefers-reduced-motion: reduce) {
  .vr-row,
  .vr-preset-btn,
  .vr-type-opt {
    transition: none;
  }
}
</style>
