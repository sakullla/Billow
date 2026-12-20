<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  formatVisualRuleLine,
  LANDING_GROUP_NAME,
  VISUAL_RULE_TYPES,
  visualRuleSupportsNoResolve,
  type VisualRule,
  type VisualRulePosition,
  type VisualRuleScope,
  type VisualRulesPreview,
  type VisualRuleType,
} from '../lib/types'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'

const REORDER_MIME = 'application/x-billow-reorder'
const MANUAL_POLICY = '__manual__'
const BUILTIN_POLICIES = ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'] as const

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

type ScopeFilter = 'all' | 'global' | 'profile'
const scopeFilter = ref<ScopeFilter>('all')
const draftRules = ref<VisualRule[]>([])
const initialSnapshot = ref('')
const discardOpen = ref(false)
const formError = ref<string | null>(null)
const formErrorField = ref<'value' | 'policy' | 'general' | null>(null)
const editingRuleId = ref<string | null>(null)
const formOpen = ref(false)
const presetsOpen = ref(false)
const openRuleMenuId = ref<string | null>(null)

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

const POSITION_OPTIONS = computed((): readonly { id: VisualRulePosition; label: string }[] => [
  { id: 'prepend', label: tr('前置（订阅规则之前）') },
  { id: 'before_match', label: tr('兜底前（MATCH / FINAL 之前）') },
])

// Preview state
const previewOpen = ref(false)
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

const RULE_TYPE_OPTIONS: SelectOption[] = VISUAL_RULE_TYPES.map((type) => ({
  value: type,
  label: type,
}))

const primaryManualGroup = computed(
  () =>
    snap.value.node_catalog.find(
      (g) => g.kind === 'manual' && !g.hidden && g.name !== 'GLOBAL' && g.name !== LANDING_GROUP_NAME,
    )?.name ?? null,
)

const validPolicyTargets = computed<Set<string>>(() => {
  const set = new Set<string>(BUILTIN_POLICIES)
  for (const group of snap.value.node_catalog) {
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

const hasActiveCatalog = computed(() => snap.value.node_catalog.length > 0)

const policyOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const options: SelectOption[] = [
    { value: 'DIRECT', label: 'DIRECT', hint: tr('直连'), icon: 'zap' },
    { value: 'REJECT', label: 'REJECT', hint: tr('拦截'), icon: 'shield' },
    { value: 'REJECT-DROP', label: 'REJECT-DROP', hint: tr('静默丢弃'), icon: 'shield' },
    { value: 'PASS', label: 'PASS', hint: tr('跳过匹配'), icon: 'arrow-right' },
  ]
  for (const opt of options) seen.add(String(opt.value))
  for (const group of snap.value.node_catalog) {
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
  const current = formPolicy.value.trim()
  if (current && !seen.has(current)) {
    options.push({ value: current, label: current, hint: tr('自定义'), icon: 'edit' })
  }
  options.push({ value: MANUAL_POLICY, label: tr('手动输入策略名…'), icon: 'edit' })
  return options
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

function valuePlaceholder(type: VisualRuleType): string {
  switch (type) {
    case 'DOMAIN':
      return 'api.example.com'
    case 'DOMAIN-SUFFIX':
      return 'example.com'
    case 'DOMAIN-KEYWORD':
      return 'google'
    case 'DOMAIN-REGEX':
      return '^.*\\.example\\.com$'
    case 'DOMAIN-WILDCARD':
      return '*.example.com'
    case 'IP-CIDR':
      return '192.168.0.0/16'
    case 'IP-CIDR6':
      return '2001:db8::/32'
    case 'SRC-IP-CIDR':
      return '192.168.1.0/24'
    case 'GEOIP':
      return 'CN'
    case 'GEOSITE':
      return 'cn / google / openai'
    case 'IP-ASN':
      return '13335'
    case 'RULE-SET':
      return 'reject / proxy'
    case 'PROCESS-NAME':
      return 'curl / Chrome.exe'
    case 'PROCESS-PATH':
      return '/usr/bin/curl'
    case 'DST-PORT':
      return '443 / 8000-9000'
    case 'NETWORK':
      return 'tcp / udp'
  }
}

function isValidIpv4Cidr(raw: string): boolean {
  const parts = raw.split('/')
  if (parts.length !== 2) return false
  const [ip, prefixStr] = parts
  if (!ip || !prefixStr || !/^\d{1,2}$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
  const octets = ip.split('.')
  if (octets.length !== 4) return false
  return octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) >= 0 && Number(octet) <= 255)
}

function isValidIpv6Cidr(raw: string): boolean {
  const parts = raw.split('/')
  if (parts.length !== 2) return false
  const [ip, prefixStr] = parts
  if (!ip || !prefixStr || !/^\d{1,3}$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false
  if (!ip.includes(':') || !/^[0-9a-fA-F:.]+$/.test(ip)) return false
  try {
    new URL(`http://[${ip}]/`)
    return true
  } catch {
    return false
  }
}

function isValidPortExpr(raw: string): boolean {
  const chunks = raw.split(/[\/,]/).map((part) => part.trim()).filter(Boolean)
  if (!chunks.length) return false
  return chunks.every((chunk) => {
    if (/^\d{1,5}$/.test(chunk)) {
      const p = Number(chunk)
      return p >= 1 && p <= 65535
    }
    const range = chunk.match(/^(\d{1,5})-(\d{1,5})$/)
    if (!range) return false
    const start = Number(range[1])
    const end = Number(range[2])
    return start >= 1 && end <= 65535 && start <= end
  })
}

function scopeKey(scope: VisualRuleScope): string {
  return scope.kind === 'global' ? 'global' : `profile:${scope.profile_id}`
}

function normalizeValueForCheck(type: VisualRuleType, raw: string): string {
  const trimmed = raw.trim()
  if (
    type === 'DOMAIN' ||
    type === 'DOMAIN-SUFFIX' ||
    type === 'DOMAIN-KEYWORD' ||
    type === 'DOMAIN-WILDCARD' ||
    type === 'GEOSITE' ||
    type === 'NETWORK'
  ) {
    return trimmed.toLowerCase().replace(/^\.+|\.+$/g, '')
  }
  if (type === 'GEOIP') return trimmed.toUpperCase()
  return trimmed
}

function validateRuleInput(
  candidate: {
    scope: VisualRuleScope
    rule_type: VisualRuleType
    value: string
    policy: string
    enabled: boolean
  },
  ignoreId: string | null,
): { message: string; field: 'value' | 'policy' | 'general' } | null {
  const val = candidate.value.trim()
  if (!val) return { message: tr('请填写匹配值'), field: 'value' }
  if (val.includes(',') || /[\r\n]/.test(val)) {
    return { message: tr('匹配值不能包含逗号或换行'), field: 'value' }
  }
  const policy = candidate.policy.trim()
  if (!policy) return { message: tr('请选择或填写目标策略'), field: 'policy' }
  if (policy.includes(',') || /[\r\n]/.test(policy)) {
    return { message: tr('目标策略名称格式无效'), field: 'policy' }
  }

  if (candidate.rule_type === 'IP-CIDR' && !isValidIpv4Cidr(val)) {
    return { message: tr('IP-CIDR 格式无效，例如 192.168.0.0/16'), field: 'value' }
  }
  if (candidate.rule_type === 'IP-CIDR6' && !isValidIpv6Cidr(val)) {
    return { message: tr('IP-CIDR6 格式无效，例如 2001:db8::/32'), field: 'value' }
  }
  if (candidate.rule_type === 'SRC-IP-CIDR' && !isValidIpv4Cidr(val) && !isValidIpv6Cidr(val)) {
    return { message: tr('IP-CIDR 格式无效，例如 192.168.0.0/16'), field: 'value' }
  }
  if (candidate.rule_type === 'DST-PORT' && !isValidPortExpr(val)) {
    return { message: tr('端口格式无效，请输入 1-65535 或端口范围（如 8000-9000）'), field: 'value' }
  }
  if (
    (candidate.rule_type === 'DOMAIN' ||
      candidate.rule_type === 'DOMAIN-SUFFIX' ||
      candidate.rule_type === 'DOMAIN-WILDCARD') &&
    (/\s/.test(val) || val.includes('://') || val.includes('/'))
  ) {
    return { message: tr('请输入有效域名，不包含协议或路径'), field: 'value' }
  }
  if (candidate.rule_type === 'DOMAIN-REGEX') {
    try {
      new RegExp(val)
    } catch {
      const msg = `无效的正则表达式：${val}`
      return { message: tr(msg), field: 'value' }
    }
  }
  if (candidate.rule_type === 'NETWORK' && !/^(tcp|udp)$/i.test(val)) {
    const msg = `无效的网络协议：${val}`
    return { message: tr(msg), field: 'value' }
  }
  if (candidate.rule_type === 'IP-ASN' && !/^\d+$/.test(val)) {
    const msg = `无效的 ASN 编号：${val}`
    return { message: tr(msg), field: 'value' }
  }
  if (candidate.rule_type === 'GEOIP' && !/^[A-Za-z0-9_-]{2,64}$/.test(val)) {
    return { message: tr('GEOIP 需为国家/地区代码，例如 CN、US、PRIVATE'), field: 'value' }
  }

  if (candidate.enabled) {
    const norm = normalizeValueForCheck(candidate.rule_type, val)
    const sk = scopeKey(candidate.scope)
    const dup = draftRules.value.some((existing) => {
      if ((ignoreId !== null && existing.id === ignoreId) || !existing.enabled) return false
      return (
        scopeKey(existing.scope) === sk &&
        existing.rule_type === candidate.rule_type &&
        normalizeValueForCheck(existing.rule_type, existing.value) === norm
      )
    })
    if (dup) {
      return { message: tr('同作用域内已存在相同的启用规则'), field: 'value' }
    }
  }
  return null
}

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
      (formOpen.value && (Boolean(formValue.value.trim()) || editingRuleId.value !== null))),
)

const visibleRules = computed(() =>
  draftRules.value
    .map((rule, index) => ({ rule, index }))
    .filter(({ rule }) => {
      if (scopeFilter.value === 'global') return rule.scope.kind === 'global'
      if (scopeFilter.value === 'profile') {
        return rule.scope.kind === 'profile' && rule.scope.profile_id === targetProfileId.value
      }
      return true
    }),
)

const canReorderVisible = computed(() => scopeFilter.value === 'all' && draftRules.value.length > 1)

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

  // Authoritative backend preview for the current draft & targetProfileId takes precedence.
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

function scopeLabel(scope: VisualRuleScope): string {
  if (scope.kind === 'global') return tr('全局')
  const found = profiles.value.find((p) => p.id === scope.profile_id)
  return found ? found.name : tr('配置 {0}', { 0: scope.profile_id })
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
  formError.value = null
  formErrorField.value = null
}

watch(
  () => props.open,
  (open) => {
    if (!open) {
      ++previewSeq
      discardOpen.value = false
      openRuleMenuId.value = null
      draggingRuleId.value = null
      dragOverRuleId.value = null
      return
    }
    draftRules.value = store.visualRules.value.rules.map((r) => ({
      ...r,
      id: r.id || `draft-${tempRuleSeq++}`,
      scope: r.scope.kind === 'global' ? { kind: 'global' } : { kind: 'profile', profile_id: r.scope.profile_id },
      position: r.position === 'before_match' ? 'before_match' : 'prepend',
    }))
    initialSnapshot.value = serializeRules(draftRules.value)
    scopeFilter.value = 'all'
    formOpen.value = false
    presetsOpen.value = false
    openRuleMenuId.value = null
    previewOpen.value = false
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
  } else if (editingRuleId.value === null && (next === 'IP-CIDR' || next === 'IP-CIDR6')) {
    formNoResolve.value = true
  }
})

watch(scopeFilter, (next) => {
  if (formOpen.value) return
  formScopeProfileId.value = targetProfileId.value
  formScope.value = next === 'profile' && targetProfile.value ? 'profile' : 'global'
})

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

function openNewRuleForm() {
  openRuleMenuId.value = null
  if (formOpen.value && editingRuleId.value === null) {
    closeRuleForm()
    return
  }
  resetForm()
  formOpen.value = true
}

function closeRuleForm() {
  resetForm()
  formOpen.value = false
}

function togglePresets() {
  openRuleMenuId.value = null
  presetsOpen.value = !presetsOpen.value
}

function submitRuleForm() {
  formError.value = null
  formErrorField.value = null
  const scope = buildScope()
  const existing = editingRuleId.value !== null
    ? draftRules.value.find((r) => r.id === editingRuleId.value) ?? null
    : null
  const candidate: VisualRule = {
    id: existing?.id ?? `draft-${tempRuleSeq++}`,
    enabled: existing?.enabled ?? true,
    scope,
    rule_type: formType.value,
    value: formValue.value.trim(),
    policy: formPolicy.value.trim(),
    no_resolve: visualRuleSupportsNoResolve(formType.value) ? formNoResolve.value : false,
    note: formNote.value.trim(),
    position: formPosition.value,
  }
  const err = validateRuleInput(candidate, existing?.id ?? null)
  if (err) {
    formError.value = err.message
    formErrorField.value = err.field
    return
  }
  if (existing) {
    draftRules.value = draftRules.value.map((r) => (r.id === existing.id ? candidate : r))
  } else {
    draftRules.value = [candidate, ...draftRules.value]
  }
  resetForm()
  formOpen.value = false
  if (previewOpen.value) void runPreview()
}

function startEditRule(ruleId: string) {
  const target = draftRules.value.find((r) => r.id === ruleId)
  if (!target) return
  openRuleMenuId.value = null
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
  formOpen.value = true
}

function toggleRuleEnabled(ruleId: string, enabled: boolean) {
  const target = draftRules.value.find((r) => r.id === ruleId)
  if (!target) return
  formError.value = null
  if (enabled) {
    const err = validateRuleInput({ ...target, enabled: true }, target.id)
    if (err) {
      formError.value = err.message
      formErrorField.value = err.field
      return
    }
  }
  draftRules.value = draftRules.value.map((r) => (r.id === ruleId ? { ...r, enabled } : r))
  if (previewOpen.value) void runPreview()
}

function removeRule(ruleId: string) {
  openRuleMenuId.value = null
  if (editingRuleId.value === ruleId) closeRuleForm()
  draftRules.value = draftRules.value.filter((r) => r.id !== ruleId)
  if (previewOpen.value) void runPreview()
}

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

interface QuickTemplate {
  id: string
  label: string
  rules: () => Omit<VisualRule, 'id' | 'enabled' | 'scope'>[]
}

const QUICK_TEMPLATES = computed<QuickTemplate[]>(() => {
  const proxyPolicy = primaryManualGroup.value ?? 'DIRECT'
  return [
    {
      id: 'lan-direct',
      label: tr('局域网直连'),
      rules: () => [
        { rule_type: 'IP-CIDR', value: '192.168.0.0/16', policy: 'DIRECT', no_resolve: true, note: tr('局域网直连') },
        { rule_type: 'IP-CIDR', value: '10.0.0.0/8', policy: 'DIRECT', no_resolve: true, note: tr('局域网直连') },
        { rule_type: 'IP-CIDR', value: '172.16.0.0/12', policy: 'DIRECT', no_resolve: true, note: tr('局域网直连') },
      ],
    },
    {
      id: 'cn-ip-direct',
      label: tr('中国 IP 直连'),
      rules: () => [
        { rule_type: 'GEOIP', value: 'CN', policy: 'DIRECT', no_resolve: true, note: tr('中国大陆直连') },
      ],
    },
    {
      id: 'openai-proxy',
      label: tr('OpenAI 走代理'),
      rules: () => [
        { rule_type: 'DOMAIN-SUFFIX', value: 'openai.com', policy: proxyPolicy, no_resolve: false, note: 'OpenAI' },
      ],
    },
    {
      id: 'github-proxy',
      label: tr('GitHub 走代理'),
      rules: () => [
        { rule_type: 'DOMAIN-SUFFIX', value: 'github.com', policy: proxyPolicy, no_resolve: false, note: 'GitHub' },
      ],
    },
    {
      id: 'ad-reject',
      label: tr('广告拦截示例'),
      rules: () => [
        { rule_type: 'DOMAIN-KEYWORD', value: 'adservice', policy: 'REJECT', no_resolve: false, note: tr('广告拦截') },
      ],
    },
  ]
})

function applyTemplate(tpl: QuickTemplate) {
  formError.value = null
  const scope = templateScope()
  const sk = scopeKey(scope)
  const additions: VisualRule[] = []
  for (const item of tpl.rules()) {
    const norm = normalizeValueForCheck(item.rule_type, item.value)
    const exists = draftRules.value.some(
      (existing) =>
        scopeKey(existing.scope) === sk &&
        existing.rule_type === item.rule_type &&
        normalizeValueForCheck(existing.rule_type, existing.value) === norm,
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

async function runPreview() {
  const seq = ++previewSeq
  const reqProfileId = targetProfileId.value
  const reqSignature = currentDraftSignature.value
  previewOpen.value = true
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

async function togglePreview() {
  if (previewOpen.value) {
    previewOpen.value = false
    return
  }
  await runPreview()
}

const previewLines = computed(() => {
  if (previewData.value) return previewData.value.lines
  return draftRules.value.filter((r) => r.enabled).map(formatVisualRuleLine)
})

async function copyPreviewLines() {
  if (!previewLines.value.length) return
  await store.copyText(previewLines.value.join('\n'), tr('已复制规则列表'))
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

  // Strip temporary draft ids so backend assigns stable ids cleanly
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
    :title="tr('可视化分流规则')"
    :subtitle="tr('无需手写 YAML，启用的规则将按顺序前置到目标配置规则顶部')"
    :before-close="beforeClose"
    @close="emit('close')"
  >
    <div class="vr-modal stack" data-testid="visual-rules-modal">
      <!-- Missing target policy banner -->
      <div
        v-if="missingTargetCount > 0"
        class="banner warn small"
        role="status"
        data-testid="visual-rules-missing-warning"
      >
        <Icon name="alert" :size="15" />
        <span>
          {{ tr('有 {0} 条启用规则指向当前配置中不存在的策略组，应用时将被安全跳过，建议修改目标或停用。', { 0: missingTargetCount }) }}
        </span>
      </div>

      <!-- Primary Toolbar -->
      <div class="vr-list-toolbar" data-testid="visual-rules-toolbar">
        <Segmented
          v-model="scopeFilter"
          :options="SCOPE_FILTER_OPTIONS"
          size="sm"
          :label="tr('按作用域筛选')"
          data-testid="visual-rules-scope-filter"
        />
        <span class="grow" />
        <div class="vr-toolbar-actions">
          <button
            type="button"
            class="btn ghost sm"
            :class="{ active: presetsOpen }"
            :aria-expanded="presetsOpen"
            data-testid="visual-rules-presets-toggle"
            @click="togglePresets"
          >
            <Icon name="sparkles" :size="14" />
            {{ tr('常用模板') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            :class="{ active: previewOpen }"
            data-testid="visual-rules-preview-toggle"
            @click="togglePreview"
          >
            <Icon name="code" :size="14" />
            {{ previewOpen ? tr('收起预览') : tr('预览规则') }}
          </button>
          <button
            type="button"
            class="btn primary sm"
            :aria-expanded="formOpen"
            data-testid="visual-rules-add-toggle"
            @click="openNewRuleForm"
          >
            <Icon name="plus" :size="14" />
            {{ tr('添加规则') }}
          </button>
        </div>
      </div>

      <p v-if="!formOpen && formError" class="field-error small" role="alert" data-testid="visual-rule-error">
        <Icon name="alert" :size="13" />
        <span>{{ formError }}</span>
      </p>

      <!-- On-demand Quick Presets -->
      <section v-if="presetsOpen" class="vr-presets" data-testid="visual-rules-presets-panel">
        <div class="vr-presets-head">
          <strong class="small">{{ tr('常用模板') }}</strong>
          <button
            type="button"
            class="icon-btn xs"
            :aria-label="tr('关闭')"
            @click="presetsOpen = false"
          >
            <Icon name="x" :size="13" />
          </button>
        </div>
        <div class="vr-preset-chips">
          <button
            v-for="tpl in QUICK_TEMPLATES"
            :key="tpl.id"
            type="button"
            class="chip"
            :data-testid="`visual-rule-preset-${tpl.id}`"
            @click="applyTemplate(tpl)"
          >
            <Icon name="plus" :size="12" />{{ tpl.label }}
          </button>
        </div>
      </section>

      <!-- On-demand Add / Edit Form -->
      <form v-if="formOpen" class="vr-form-card stack-sm" novalidate data-testid="visual-rule-form" @submit.prevent="submitRuleForm">
        <div class="vr-form-head">
          <strong class="small">{{ editingRuleId !== null ? tr('编辑分流规则') : tr('添加分流规则') }}</strong>
          <Segmented
            v-if="FORM_SCOPE_OPTIONS.length > 1"
            v-model="formScope"
            :options="FORM_SCOPE_OPTIONS"
            size="sm"
            :label="tr('规则作用域')"
            data-testid="visual-rule-scope"
          />
        </div>

        <div class="vr-form-grid">
          <div class="field">
            <span>{{ tr('规则类型') }}</span>
            <SelectField
              :model-value="formType"
              :options="RULE_TYPE_OPTIONS"
              :sheet="compact"
              :label="tr('规则类型')"
              class="field-select"
              data-testid="visual-rule-type"
              @update:model-value="(val) => { formType = String(val) as VisualRuleType; formError = null; formErrorField = null }"
            />
          </div>

          <label class="field">
            <span>{{ tr('匹配值') }}</span>
            <input
              v-model="formValue"
              type="text"
              class="mono"
              spellcheck="false"
              :placeholder="valuePlaceholder(formType)"
              :aria-invalid="formErrorField === 'value' ? 'true' : undefined"
              data-testid="visual-rule-value"
              @input="formError = null; formErrorField = null"
            />
          </label>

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
        </div>

        <div class="vr-position-row">
          <span class="small muted">{{ tr('插入位置') }}</span>
          <Segmented
            v-model="formPosition"
            :options="POSITION_OPTIONS"
            size="sm"
            :label="tr('插入位置')"
            data-testid="visual-rule-position"
          />
        </div>
        <p class="muted small vr-platform-note">
          <Icon name="info" :size="13" />
          <span>{{ tr('前置规则优先级高于订阅原规则；兜底前规则仅在订阅规则均未命中时生效') }}</span>
        </p>

        <div class="vr-form-extra">
          <label class="field grow">
            <span>{{ tr('备注（可选）') }}</span>
            <input
              v-model="formNote"
              type="text"
              maxlength="80"
              :placeholder="tr('便于记录规则用途')"
              data-testid="visual-rule-note"
            />
          </label>
          <div v-if="visualRuleSupportsNoResolve(formType)" class="vr-no-resolve">
            <Toggle
              v-model="formNoResolve"
              label="no-resolve"
              data-testid="visual-rule-no-resolve"
            />
            <span class="small mono">no-resolve</span>
          </div>
          <div class="vr-form-submit-row">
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
        </div>

        <p
          v-if="formType === 'PROCESS-NAME' || formType === 'PROCESS-PATH'"
          class="muted small vr-platform-note"
          data-testid="visual-rule-process-hint"
        >
          <Icon name="info" :size="13" />
          <span>{{ tr('提示：iOS 等不支持进程名识别的系统会忽略 PROCESS-NAME 规则，但不影响保存与桌面端生效。') }}</span>
        </p>

        <p v-if="formError" class="field-error small" role="alert" data-testid="visual-rule-error">
          <Icon name="alert" :size="13" />
          <span>{{ formError }}</span>
        </p>
      </form>

      <!-- Rules List -->
      <div v-if="!visibleRules.length" class="vr-empty" data-testid="visual-rules-empty">
        <Icon name="route" :size="22" class="muted" />
        <strong>{{ tr('还没有可视化分流规则') }}</strong>
        <p class="muted small">{{ tr('按需添加自定义规则，或从常用模板快速导入。') }}</p>
        <div v-if="!formOpen && !presetsOpen" class="vr-empty-actions">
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
            data-testid="visual-rules-empty-presets"
            @click="presetsOpen = true"
          >
            <Icon name="sparkles" :size="14" />{{ tr('常用模板') }}
          </button>
        </div>
      </div>

      <ul v-else class="vr-list" data-testid="visual-rules-list">
        <li
          v-for="({ rule, index }) in visibleRules"
          :key="`${rule.id}-${index}`"
          class="vr-row"
          :class="{
            disabled: !rule.enabled,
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
          <div class="vr-row-main grow min0">
            <div class="vr-row-line">
              <span class="tag sm" :class="rule.scope.kind === 'global' ? 'accent' : ''">
                {{ scopeLabel(rule.scope) }}
              </span>
              <span class="tag sm mono">{{ rule.rule_type }}</span>
              <code class="mono vr-row-value">{{ rule.value }}</code>
              <span class="muted" aria-hidden="true">→</span>
              <span
                class="tag sm mono"
                :class="{ warn: Boolean(rulePolicyMissing(rule)) }"
              >
                {{ rule.policy }}
              </span>
              <span v-if="rule.no_resolve && visualRuleSupportsNoResolve(rule.rule_type)" class="tag sm mono">
                no-resolve
              </span>
              <span v-if="rule.position === 'before_match'" class="tag sm" data-testid="visual-rule-position-tag">
                {{ tr('兜底前（MATCH / FINAL 之前）') }}
              </span>
              <span v-if="rule.note" class="muted small ellipsis" :title="rule.note">{{ rule.note }}</span>
            </div>
            <p
              v-if="rulePolicyMissing(rule)"
              class="field-error small vr-row-warn"
              role="status"
              :data-testid="`visual-rule-warning-${index}`"
            >
              <Icon name="alert" :size="13" />
              <span>{{ rulePolicyMissing(rule) }}</span>
            </p>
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

      <!-- Standard Rules Preview Panel -->
      <section v-if="previewOpen" class="vr-preview card" data-testid="visual-rules-preview-panel">
        <header class="vr-preview-head">
          <strong class="small">{{ tr('生成的标准分流规则 ({0} 条)', { 0: previewLines.length }) }}</strong>
          <span class="grow" />
          <button
            v-if="previewLines.length"
            type="button"
            class="btn ghost xs"
            data-testid="visual-rules-copy-preview"
            @click="copyPreviewLines"
          >
            <Icon name="copy" :size="13" />{{ tr('复制') }}
          </button>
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
          <pre v-if="previewLines.length" class="vr-preview-code mono small">{{ previewLines.join('\n') }}</pre>
          <p v-else class="muted small">{{ tr('当前没有可前置注入的启用规则。') }}</p>
        </template>
      </section>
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
}

.vr-presets {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 11px 13px;
  border-radius: var(--radius-card);
  border: 1px solid var(--card-border);
  background: var(--surface-2);
  box-shadow: var(--card-highlight);
}

.vr-presets-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.vr-preset-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.vr-toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.vr-form-card {
  padding: 14px;
  border-radius: var(--radius-card);
  border: 1px solid var(--card-border);
  background: var(--surface-2);
  box-shadow: var(--card-highlight);
}

.vr-form-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.vr-form-grid {
  display: grid;
  grid-template-columns: minmax(140px, 1fr) minmax(180px, 1.5fr) minmax(150px, 1.2fr);
  gap: 10px;
}

.vr-form-extra {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px;
}

.vr-position-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.vr-no-resolve {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 36px;
}

.vr-form-submit-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.vr-platform-note {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
}

.vr-list-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.vr-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 26px 16px;
  text-align: center;
  border-radius: var(--radius-card);
  border: 1px dashed var(--border-input);
  background: var(--surface-2);
}

.vr-empty-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px;
  margin-top: 6px;
}

.vr-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.vr-row {
  position: relative;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 13px;
  border-radius: var(--radius-control);
  border: 1px solid var(--card-border);
  background: var(--card-bg);
  box-shadow: var(--card-highlight);
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

.vr-row:has(.menu) {
  z-index: 20;
}

.vr-row[draggable="true"] {
  cursor: grab;
}

.vr-row.disabled {
  opacity: 0.65;
}

.vr-row.has-warning {
  border-color: color-mix(in srgb, var(--fair) 55%, var(--border));
}

.vr-row.drag-over {
  border-color: var(--accent);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 20%, transparent);
}

.vr-row-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.vr-row-line {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.vr-row-value {
  overflow-wrap: anywhere;
  font-size: 13px;
}

.vr-row-warn {
  margin: 0;
}

.vr-row-actions {
  display: flex;
  align-items: center;
  gap: 4px;
  flex: none;
}

.vr-preview {
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.vr-preview-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.vr-preview-code {
  margin: 0;
  padding: 11px 12px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border);
  max-height: 200px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}

.vr-warn-list {
  margin: 0;
  padding-left: 16px;
}

@media (max-width: 720px) {
  .vr-form-grid {
    grid-template-columns: 1fr;
  }

  .vr-form-submit-row {
    width: 100%;
    justify-content: flex-end;
  }
}
</style>
