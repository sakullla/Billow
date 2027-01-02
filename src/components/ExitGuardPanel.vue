<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { locale, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  defaultExitGuardRule,
  type AiServiceId,
  type DriftLockMode,
  type ExitGuardAction,
  type ExitGuardConfig,
  type ExitGuardRule,
  type IpRiskLevel,
  type RuleGuardPhase,
} from '../lib/types'
import Icon from './Icon.vue'
import ListRow from './ListRow.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'

type RulePresetId = 'ai_guard' | 'pinned_region' | 'custom'

const QUICK_COUNTRIES = [
  { code: 'JP', name: () => tr('日本') },
  { code: 'US', name: () => tr('美国') },
  { code: 'SG', name: () => tr('新加坡') },
  { code: 'TW', name: () => tr('台湾') },
  { code: 'HK', name: () => tr('香港') },
  { code: 'KR', name: () => tr('韩国') },
  { code: 'GB', name: () => tr('英国') },
  { code: 'DE', name: () => tr('德国') },
] as const
const QUICK_COUNTRY_CODES = new Set<string>(QUICK_COUNTRIES.map((item) => item.code))

const AI_SERVICE_LABELS: Record<AiServiceId, string> = {
  chatgpt: 'ChatGPT',
  claude: 'Claude',
  gemini: 'Gemini',
}

const props = withDefaults(defineProps<{ compact?: boolean }>(), { compact: false })
const store = useStore()

const guardView = computed(() => store.exitGuard.value)
const config = computed(() => guardView.value.config)
const status = computed(() => guardView.value.status)
const busy = computed(() => Boolean(store.busy.exitGuard || store.busy.exitGuardCheck))
const isRust = computed(() => store.snapshot.value.engine === 'rust')
const isDesktop = computed(() => !store.isAndroid.value && !store.isIos.value)

const groupNames = computed(() =>
  store.nodeCatalog.value
    .filter((g) => !g.hidden && g.name !== 'GLOBAL')
    .map((g) => g.name),
)
const appRuleOptions = computed(() =>
  store.appRouting.value.rules.map((r) => ({ id: r.id, name: r.name || r.id })),
)
const customInbounds = computed(() => store.snapshot.value.settings.custom_inbounds ?? [])
const inboundNames = computed(() =>
  customInbounds.value.map((i) => i.name).filter(Boolean),
)

const runtimeByRule = computed(() => {
  const map = new Map(status.value.rules.map((item) => [item.ruleId, item]))
  return map
})

const globalPaused = computed(() =>
  Boolean(status.value.globalPausedUntilMs && status.value.globalPausedUntilMs > Date.now()),
)

const openRuleMenuId = ref<string | null>(null)

onMounted(() => {
  void store.refreshExitGuard()
  if (!store.appRouting.value.rules.length) {
    void store.refreshAppRouting()
  }
})

function cloneConfig(): ExitGuardConfig {
  return JSON.parse(JSON.stringify(config.value)) as ExitGuardConfig
}

async function toggleEnabled(next: boolean) {
  const draft = cloneConfig()
  draft.enabled = next
  await store.setExitGuardConfig(draft)
}

async function toggleDesktopNotifications(next: boolean) {
  const draft = cloneConfig()
  draft.desktopNotifications = next
  await store.setExitGuardConfig(draft)
}

async function toggleRuleEnabled(ruleId: string, next: boolean) {
  const draft = cloneConfig()
  const target = draft.rules.find((r) => r.id === ruleId)
  if (!target) return
  target.enabled = next
  await store.setExitGuardConfig(draft)
}

async function deleteRule(ruleId: string) {
  const draft = cloneConfig()
  draft.rules = draft.rules.filter((r) => r.id !== ruleId)
  await store.setExitGuardConfig(draft)
}

function toggleRuleMenu(ruleId: string) {
  openRuleMenuId.value = openRuleMenuId.value === ruleId ? null : ruleId
}

function ruleMenuItems(rule: ExitGuardRule): MenuItem[] {
  const runtime = runtimeByRule.value.get(rule.id)
  const items: MenuItem[] = []
  if (config.value.enabled && rule.enabled) {
    items.push({
      id: 'check',
      label: tr('立即巡检'),
      icon: 'refresh',
      disabled: busy.value,
      testId: `exit-guard-rule-check-${rule.id}`,
    })
    if (runtime?.lastObservation?.ip) {
      items.push({
        id: 'adopt',
        label: tr('采纳基线'),
        icon: 'check',
        disabled: busy.value,
        testId: `exit-guard-rule-adopt-${rule.id}`,
      })
    }
    const paused = runtime?.phase === 'paused'
    items.push({
      id: 'pause',
      label: paused ? tr('恢复') : tr('暂停 30 分钟'),
      icon: paused ? 'play' : 'pause',
      disabled: busy.value,
      testId: `exit-guard-rule-pause-${rule.id}`,
    })
  }
  items.push({
    id: 'edit',
    label: tr('编辑'),
    icon: 'edit',
    divider: items.length > 0,
    disabled: busy.value,
    testId: `exit-guard-rule-edit-${rule.id}`,
  })
  items.push({
    id: 'delete',
    label: tr('删除'),
    icon: 'trash',
    danger: true,
    disabled: busy.value,
    testId: `exit-guard-rule-delete-${rule.id}`,
  })
  return items
}

function onRuleMenuSelect(rule: ExitGuardRule, item: MenuItem) {
  openRuleMenuId.value = null
  const runtime = runtimeByRule.value.get(rule.id)
  switch (item.id) {
    case 'check':
      void store.exitGuardCheckNow(rule.id)
      break
    case 'adopt':
      void store.exitGuardAdoptBaseline(rule.id)
      break
    case 'pause':
      if (runtime?.phase === 'paused') void store.exitGuardResume(rule.id)
      else void store.exitGuardPause(rule.id)
      break
    case 'edit':
      openEdit(rule)
      break
    case 'delete':
      void deleteRule(rule.id)
      break
  }
}

function phaseLabel(phase?: RuleGuardPhase): string {
  switch (phase) {
    case 'healthy':
      return tr('正常')
    case 'alerting':
      return tr('告警')
    case 'circuit_broken':
      return tr('已熔断')
    case 'failover_switched':
      return tr('已切备')
    case 'pre_check_blocking':
      return tr('前验拦截')
    case 'paused':
      return tr('已暂停')
    case 'idle':
      return tr('待巡检')
    default:
      return tr('已停用')
  }
}

function phaseTone(phase?: RuleGuardPhase): string {
  switch (phase) {
    case 'healthy':
      return 'ok'
    case 'circuit_broken':
    case 'pre_check_blocking':
      return 'bad'
    case 'alerting':
    case 'failover_switched':
      return 'warn'
    default:
      return 'muted'
  }
}

function actionLabel(action: ExitGuardAction): string {
  if (action === 'circuit_break') return tr('熔断阻断')
  if (action === 'auto_failover') return tr('自动切备')
  return tr('仅告警')
}

function driftLabel(mode: DriftLockMode): string {
  if (mode === 'country') return tr('锁定国家')
  if (mode === 'exact_ip') return tr('锁定精确 IP')
  return tr('关闭')
}

function formatAiServices(list: readonly AiServiceId[]): string {
  return list.map((id) => AI_SERVICE_LABELS[id] ?? id).join(', ')
}

function scopeSummary(rule: ExitGuardRule): string {
  if (rule.scope.kind === 'app_rule') {
    const ruleId = rule.scope.rule_id
    const match = appRuleOptions.value.find((item) => item.id === ruleId)
    const label = match?.name ?? ruleId
    return rule.scope.group
      ? tr('应用规则：{0}（策略组：{1}）', { 0: label, 1: rule.scope.group })
      : tr('应用规则：{0}', { 0: label })
  }
  if (rule.scope.kind === 'inbound') {
    return rule.scope.group
      ? tr('本地入口：{0}（策略组：{1}）', { 0: rule.scope.inbound_name, 1: rule.scope.group })
      : tr('本地入口：{0}', { 0: rule.scope.inbound_name })
  }
  return tr('策略组：{0}', { 0: rule.scope.group || tr('未选择') })
}

function inferGroupForAppRule(ruleId: string): string {
  const trimmed = ruleId.trim()
  if (!trimmed) return ''
  const rule = store.appRouting.value.rules.find((r) => r.id === trimmed)
  if (!rule || rule.action !== 'proxy') return ''
  const target = rule.target?.trim() ?? ''
  if (!target) return ''
  if (rule.target_type === 'group' || groupNames.value.includes(target)) return target
  return ''
}

function inferGroupForInbound(inboundName: string): string {
  const trimmed = inboundName.trim()
  if (!trimmed) return ''
  const inbound = customInbounds.value.find((i) => i.name === trimmed)
  if (!inbound) return ''
  const target = inbound.target?.trim() ?? ''
  if (!target) return ''
  if (inbound.target_type === 'group' || groupNames.value.includes(target)) return target
  return ''
}

// ── Rule editor modal ──
const editorOpen = ref(false)
const editorAdvancedOpen = ref(false)
const editingId = ref<string | null>(null)
const editorError = ref<string | null>(null)
const selectedPreset = ref<RulePresetId>('custom')

function hintText(zh: string, en: string): string {
  return locale.value === 'en' ? en : zh
}

const form = reactive({
  id: '',
  name: '',
  enabled: true,
  scopeKind: 'group' as 'group' | 'app_rule' | 'inbound',
  scopeGroup: '',
  scopeRuleId: '',
  scopeInboundName: '',
  appRuleInboundName: '',
  selectedCountries: [] as string[],
  extraCountriesText: '',
  aiChatgpt: false,
  aiClaude: false,
  aiGemini: false,
  maxRisk: '' as '' | IpRiskLevel,
  rejectDatacenter: false,
  driftLock: 'off' as DriftLockMode,
  preCheckGate: false,
  action: 'alert_only' as ExitGuardAction,
  fallbackGroup: '',
  fallbackNodesText: '',
  circuitBreakOnFailoverExhausted: true,
  intervalSecs: 300,
  checkOnNodeChange: true,
})

const presetOptions = computed(() => [
  { id: 'ai_guard' as const, label: tr('AI 账号稳定守护') },
  { id: 'pinned_region' as const, label: tr('固定地区出口') },
  { id: 'custom' as const, label: tr('自定义规则') },
])

const actionOptions = computed(() => [
  { id: 'alert_only' as const, label: tr('仅告警') },
  { id: 'auto_failover' as const, label: tr('自动切备') },
  { id: 'circuit_break' as const, label: tr('熔断阻断') },
])

const scopeKindOptions = computed(() => [
  { id: 'group' as const, label: tr('策略组') },
  { id: 'app_rule' as const, label: tr('应用规则') },
  { id: 'inbound' as const, label: tr('自定义入口') },
])

const groupSelectOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = groupNames.value.map((g) => ({ value: g, label: g }))
  const current = form.scopeGroup.trim()
  if (current && !groupNames.value.includes(current)) {
    list.unshift({ value: current, label: current })
  }
  return list
})

const linkedGroupSelectOptions = computed<SelectOption[]>(() => [
  { value: '', label: tr('未选择') },
  ...groupSelectOptions.value,
])

const appRuleSelectOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = [
    { value: '', label: tr('请选择应用规则') },
    ...appRuleOptions.value.map((item) => ({ value: item.id, label: item.name })),
  ]
  const current = form.scopeRuleId.trim()
  if (current && !appRuleOptions.value.some((item) => item.id === current)) {
    list.push({ value: current, label: current })
  }
  return list
})

const inboundSelectOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = inboundNames.value.map((name) => ({ value: name, label: name }))
  const current = form.scopeInboundName.trim()
  if (current && !inboundNames.value.includes(current)) {
    list.unshift({ value: current, label: current })
  }
  return list
})

const fallbackGroupSelectOptions = computed<SelectOption[]>(() => {
  const list: SelectOption[] = [
    { value: '', label: tr('留空则使用当前组候选') },
    ...groupNames.value.map((g) => ({ value: g, label: g })),
  ]
  const current = form.fallbackGroup.trim()
  if (current && !groupNames.value.includes(current)) {
    list.push({ value: current, label: current })
  }
  return list
})

const maxRiskOptions = computed<SelectOption[]>(() => [
  { value: '', label: tr('不限制') },
  { value: 'low', label: tr('低风险') },
  { value: 'medium', label: tr('中风险') },
  { value: 'high', label: tr('高风险') },
])

const driftLockOptions = computed<SelectOption[]>(() => [
  { value: 'off', label: tr('关闭') },
  { value: 'country', label: tr('锁定国家') },
  { value: 'exact_ip', label: tr('锁定精确 IP') },
])

function onScopeKindChange(next: 'group' | 'app_rule' | 'inbound') {
  const prev = form.scopeKind
  form.scopeKind = next
  if (next === 'group') {
    form.scopeInboundName = ''
    form.appRuleInboundName = ''
    if (!form.scopeGroup.trim()) form.scopeGroup = groupNames.value[0] ?? ''
  } else if (next === 'app_rule') {
    form.scopeInboundName = ''
    if (prev !== 'app_rule') form.appRuleInboundName = ''
    if (!form.scopeRuleId && appRuleOptions.value.length) {
      form.scopeRuleId = appRuleOptions.value[0]!.id
    }
    form.scopeGroup = inferGroupForAppRule(form.scopeRuleId)
  } else {
    form.appRuleInboundName = ''
    if (!form.scopeInboundName && inboundNames.value.length) {
      form.scopeInboundName = inboundNames.value[0]!
    }
    form.scopeGroup = inferGroupForInbound(form.scopeInboundName)
  }
}

function onScopeRuleChange(val: string | number) {
  const nextId = String(val)
  if (nextId !== form.scopeRuleId) {
    form.appRuleInboundName = ''
  }
  form.scopeRuleId = nextId
  form.scopeGroup = inferGroupForAppRule(form.scopeRuleId)
}

function onScopeInboundChange(val: string | number) {
  form.scopeInboundName = String(val)
  form.scopeGroup = inferGroupForInbound(form.scopeInboundName)
}

function toggleQuickCountry(code: string) {
  const idx = form.selectedCountries.indexOf(code)
  if (idx >= 0) {
    form.selectedCountries.splice(idx, 1)
  } else {
    form.selectedCountries.push(code)
  }
}

function applyPreset(preset: RulePresetId) {
  selectedPreset.value = preset
  const presetNames = new Set([
    '',
    tr('AI 账号稳定守护'),
    tr('固定地区出口'),
    tr('自定义规则'),
  ])
  const shouldOverwriteName = presetNames.has(form.name.trim())

  if (preset === 'ai_guard') {
    if (shouldOverwriteName) form.name = tr('AI 账号稳定守护')
    form.action = 'auto_failover'
    form.selectedCountries = ['JP', 'US', 'SG']
    form.extraCountriesText = ''
    form.aiChatgpt = true
    form.aiClaude = true
    form.aiGemini = false
    form.maxRisk = 'medium'
    form.rejectDatacenter = true
    form.driftLock = 'country'
    form.preCheckGate = false
    form.checkOnNodeChange = true
    form.circuitBreakOnFailoverExhausted = true
    editorAdvancedOpen.value = false
  } else if (preset === 'pinned_region') {
    if (shouldOverwriteName) form.name = tr('固定地区出口')
    form.action = 'alert_only'
    form.selectedCountries = ['JP']
    form.extraCountriesText = ''
    form.aiChatgpt = false
    form.aiClaude = false
    form.aiGemini = false
    form.maxRisk = ''
    form.rejectDatacenter = false
    form.driftLock = 'country'
    form.preCheckGate = false
    form.checkOnNodeChange = true
    form.circuitBreakOnFailoverExhausted = true
    editorAdvancedOpen.value = false
  } else {
    if (shouldOverwriteName) form.name = ''
    form.action = 'alert_only'
    form.selectedCountries = []
    form.extraCountriesText = ''
    form.aiChatgpt = false
    form.aiClaude = false
    form.aiGemini = false
    form.maxRisk = ''
    form.rejectDatacenter = false
    form.driftLock = 'off'
    form.preCheckGate = false
    form.checkOnNodeChange = true
    form.circuitBreakOnFailoverExhausted = true
    editorAdvancedOpen.value = false
  }
}

function openCreate() {
  editingId.value = null
  editorError.value = null
  selectedPreset.value = 'custom'
  const fresh = defaultExitGuardRule({
    scope: { kind: 'group', group: groupNames.value[0] ?? '' },
  })
  loadForm(fresh)
  editorOpen.value = true
}

function openEdit(rule: ExitGuardRule) {
  editingId.value = rule.id
  editorError.value = null
  selectedPreset.value = 'custom'
  loadForm(rule)
  editorOpen.value = true
}

function loadForm(rule: ExitGuardRule) {
  form.id = rule.id
  form.name = rule.name
  form.enabled = rule.enabled
  form.scopeKind = rule.scope.kind
  form.scopeGroup =
    rule.scope.kind === 'group'
      ? rule.scope.group
      : (rule.scope.group ?? '')
  form.scopeRuleId = rule.scope.kind === 'app_rule' ? rule.scope.rule_id : ''
  form.scopeInboundName = rule.scope.kind === 'inbound' ? rule.scope.inbound_name : ''
  form.appRuleInboundName =
    rule.scope.kind === 'app_rule' ? (rule.scope.inbound_name ?? '') : ''
  const quick: string[] = []
  const extra: string[] = []
  for (const raw of rule.allowedCountries) {
    const code = raw.trim().toUpperCase()
    if (!code) continue
    if (QUICK_COUNTRY_CODES.has(code)) {
      if (!quick.includes(code)) quick.push(code)
    } else if (!extra.includes(code)) {
      extra.push(code)
    }
  }
  form.selectedCountries = quick
  form.extraCountriesText = extra.join(', ')
  form.aiChatgpt = rule.requiredAiServices.includes('chatgpt')
  form.aiClaude = rule.requiredAiServices.includes('claude')
  form.aiGemini = rule.requiredAiServices.includes('gemini')
  form.maxRisk = rule.maxRisk ?? ''
  form.rejectDatacenter = rule.rejectDatacenter
  form.driftLock = rule.driftLock
  form.preCheckGate = rule.preCheckGate
  form.action = rule.action
  form.fallbackGroup = rule.fallbackGroup ?? ''
  form.fallbackNodesText = rule.fallbackNodes.join(', ')
  form.circuitBreakOnFailoverExhausted = rule.circuitBreakOnFailoverExhausted
  form.intervalSecs = rule.intervalSecs ?? config.value.defaultIntervalSecs
  form.checkOnNodeChange = rule.checkOnNodeChange
  editorAdvancedOpen.value = Boolean(
    rule.maxRisk ||
      rule.rejectDatacenter ||
      rule.driftLock !== 'off' ||
      rule.preCheckGate ||
      (rule.intervalSecs && rule.intervalSecs !== config.value.defaultIntervalSecs),
  )
}

async function saveRule() {
  editorError.value = null
  const scope =
    form.scopeKind === 'app_rule'
      ? {
          kind: 'app_rule' as const,
          rule_id: form.scopeRuleId.trim(),
          group: form.scopeGroup.trim() || null,
          inbound_name: form.appRuleInboundName.trim() || null,
        }
      : form.scopeKind === 'inbound'
        ? {
            kind: 'inbound' as const,
            inbound_name: form.scopeInboundName.trim(),
            group: form.scopeGroup.trim() || null,
          }
        : {
            kind: 'group' as const,
            group: form.scopeGroup.trim(),
          }

  if (scope.kind === 'group' && !scope.group) {
    editorError.value = tr('请选择或填写守护目标策略组')
    return
  }
  if (scope.kind === 'app_rule' && !scope.rule_id) {
    editorError.value = tr('请选择或填写目标应用规则')
    return
  }
  if (scope.kind === 'inbound' && !scope.inbound_name) {
    editorError.value = tr('请选择或填写目标自定义入口')
    return
  }

  const requiredAiServices: AiServiceId[] = []
  if (form.aiChatgpt) requiredAiServices.push('chatgpt')
  if (form.aiClaude) requiredAiServices.push('claude')
  if (form.aiGemini) requiredAiServices.push('gemini')

  const extraCountries = form.extraCountriesText
    .split(/[\s,，;；]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((s) => /^[A-Z]{2}$/.test(s))
  const allowedCountries = Array.from(new Set([...form.selectedCountries, ...extraCountries]))

  const fallbackNodes = form.fallbackNodesText
    .split(/[\n,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)

  const draft = cloneConfig()
  const existing = draft.rules.find((r) => r.id === editingId.value)
  const nextRule: ExitGuardRule = {
    id: editingId.value ?? (form.id || `guard-${Date.now().toString(36)}`),
    name:
      form.name.trim() ||
      (scope.kind === 'group'
        ? scope.group
        : scope.kind === 'app_rule'
          ? scope.rule_id
          : scope.inbound_name),
    enabled: form.enabled,
    scope,
    allowedCountries,
    requiredAiServices,
    maxRisk: form.maxRisk || null,
    rejectDatacenter: form.rejectDatacenter,
    driftLock: form.driftLock,
    baseline: existing?.baseline ?? null,
    preCheckGate: form.preCheckGate,
    action: form.action,
    fallbackGroup: form.fallbackGroup.trim() || null,
    fallbackNodes,
    circuitBreakOnFailoverExhausted: form.circuitBreakOnFailoverExhausted,
    intervalSecs: Math.max(30, Math.min(3600, Number(form.intervalSecs) || 300)),
    checkOnNodeChange: form.checkOnNodeChange,
  }

  if (editingId.value) {
    const idx = draft.rules.findIndex((r) => r.id === editingId.value)
    if (idx >= 0) draft.rules[idx] = nextRule
    else draft.rules.push(nextRule)
  } else {
    draft.rules.push(nextRule)
  }

  const saved = await store.setExitGuardConfig(draft)
  if (saved) editorOpen.value = false
}
</script>

<template>
  <div class="eg-panel" :class="{ compact: props.compact }" data-testid="exit-guard-panel">
    <ListRow
      :title="tr('出口风控守护')"
      :subtitle="tr('巡检出口国家、AI 可用性与 IP 风险漂移')"
    >
      <template #actions>
        <Toggle
          :model-value="config.enabled"
          :disabled="busy"
          :label="tr('出口风控守护')"
          data-testid="exit-guard-master-toggle"
          @update:model-value="toggleEnabled"
        />
      </template>
    </ListRow>

    <template v-if="config.enabled || config.rules.length">
      <ListRow
        v-if="isDesktop"
        :title="tr('桌面通知')"
        :subtitle="tr('触发告警、切备或熔断时发送系统通知')"
      >
        <template #actions>
          <div class="eg-inline-actions">
            <button
              type="button"
              class="btn ghost sm"
              :disabled="busy"
              data-testid="exit-guard-test-notif"
              @click="store.testDesktopNotification()"
            >
              {{ tr('测试') }}
            </button>
            <Toggle
              :model-value="config.desktopNotifications"
              :disabled="busy"
              :label="tr('桌面通知')"
              data-testid="exit-guard-notif-toggle"
              @update:model-value="toggleDesktopNotifications"
            />
          </div>
        </template>
      </ListRow>

      <ListRow
        :title="tr('守护规则')"
        :subtitle="config.rules.length
          ? tr('已配置 {0} 条规则', { 0: config.rules.length })
          : tr('添加规则以监控指定策略组或应用出口')"
      >
        <template #actions>
          <div class="eg-inline-actions">
            <button
              v-if="config.enabled && config.rules.length"
              type="button"
              class="btn ghost sm"
              :disabled="busy"
              data-testid="exit-guard-check-now"
              @click="store.exitGuardCheckNow()"
            >
              {{ tr('巡检') }}
            </button>
            <button
              v-if="config.enabled && config.rules.length"
              type="button"
              class="btn ghost sm"
              :disabled="busy"
              data-testid="exit-guard-pause-all"
              @click="globalPaused ? store.exitGuardResume() : store.exitGuardPause()"
            >
              {{ globalPaused ? tr('恢复') : tr('暂停 30 分钟') }}
            </button>
            <button
              type="button"
              class="btn sm"
              :disabled="busy"
              data-testid="exit-guard-add-rule"
              @click="openCreate"
            >
              {{ tr('添加规则') }}
            </button>
          </div>
        </template>
      </ListRow>

      <div v-if="!isRust && config.rules.some((r) => r.action === 'circuit_break')" class="eg-note">
        <Icon name="info" :size="15" />
        <span>{{ tr('当前为 Mihomo 内核：熔断阻断仅 Billow Rust 版支持，将降级为告警或自动切备。') }}</span>
      </div>

      <div
        v-for="rule in config.rules"
        :key="rule.id"
        class="eg-rule-row"
        :class="{ disabled: !rule.enabled }"
        :data-testid="`exit-guard-rule-${rule.id}`"
      >
        <div class="eg-rule-main min0">
          <div class="eg-rule-head">
            <span
              class="eg-status-dot"
              :class="phaseTone(runtimeByRule.get(rule.id)?.phase)"
              aria-hidden="true"
            />
            <span class="eg-rule-name">{{ rule.name || rule.id }}</span>
            <span class="eg-status" :class="phaseTone(runtimeByRule.get(rule.id)?.phase)">
              {{ phaseLabel(runtimeByRule.get(rule.id)?.phase) }}
            </span>
            <span class="eg-rule-action-label">· {{ actionLabel(rule.action) }}</span>
            <span v-if="rule.driftLock !== 'off'" class="eg-rule-action-label">· {{ driftLabel(rule.driftLock) }}</span>
          </div>
          <div class="eg-rule-meta">
            <span>{{ scopeSummary(rule) }}</span>
            <span v-if="rule.allowedCountries.length"> · {{ rule.allowedCountries.join('/') }}</span>
            <span v-if="rule.requiredAiServices.length"> · {{ formatAiServices(rule.requiredAiServices) }}</span>
            <span v-if="rule.baseline?.ip" class="mono"> · {{ rule.baseline.countryCode ? `${rule.baseline.countryCode} ${rule.baseline.ip}` : rule.baseline.ip }}</span>
          </div>
          <div v-if="runtimeByRule.get(rule.id)?.lastObservation?.ip" class="eg-rule-obs mono">
            {{ [
              runtimeByRule.get(rule.id)?.activeNode,
              runtimeByRule.get(rule.id)?.lastObservation?.countryCode,
              runtimeByRule.get(rule.id)?.lastObservation?.ip,
            ].filter(Boolean).join(' · ') }}
          </div>
        </div>

        <div class="eg-rule-actions">
          <Toggle
            :model-value="rule.enabled"
            :disabled="busy"
            :label="rule.name || rule.id"
            :data-testid="`exit-guard-rule-toggle-${rule.id}`"
            @update:model-value="(val) => toggleRuleEnabled(rule.id, val)"
          />
          <div class="menu-anchor">
            <button
              type="button"
              class="icon-btn sm"
              :disabled="busy"
              :title="tr('更多操作')"
              :aria-label="tr('更多操作')"
              aria-haspopup="menu"
              :aria-expanded="openRuleMenuId === rule.id"
              :data-testid="`exit-guard-rule-more-${rule.id}`"
              @click="toggleRuleMenu(rule.id)"
            >
              <Icon name="more" :size="15" />
            </button>
            <Menu
              :open="openRuleMenuId === rule.id"
              :items="ruleMenuItems(rule)"
              :label="rule.name || rule.id"
              @select="(item) => onRuleMenuSelect(rule, item)"
              @close="openRuleMenuId = null"
            />
          </div>
        </div>
      </div>
    </template>

    <Modal
      v-if="editorOpen"
      :open="editorOpen"
      :title="editingId ? tr('编辑出口风控规则') : tr('新增出口风控规则')"
      detent="tall"
      wide
      data-testid="exit-guard-editor-modal"
      @close="editorOpen = false"
    >
      <div class="eg-form">
        <p v-if="editorError" class="eg-error" role="alert">{{ editorError }}</p>

        <div v-if="!editingId" class="eg-preset-bar">
          <Segmented
            :model-value="selectedPreset"
            :options="presetOptions"
            :label="tr('新增出口风控规则')"
            block
            data-testid="exit-guard-preset"
            @update:model-value="applyPreset"
          />
        </div>

        <div class="eg-field-grid">
          <label class="eg-field">
            <span>{{ tr('规则名称') }}</span>
            <input v-model="form.name" class="input" type="text" :placeholder="tr('例如：AI 开发出口守护')" />
          </label>
          <div class="eg-field">
            <span>{{ tr('违规处置动作') }}</span>
            <Segmented
              v-model="form.action"
              :options="actionOptions"
              :label="tr('违规处置动作')"
              block
              data-testid="exit-guard-action"
            />
          </div>
        </div>

        <div class="eg-field-grid">
          <div class="eg-field">
            <span>{{ tr('保护对象') }}</span>
            <Segmented
              :model-value="form.scopeKind"
              :options="scopeKindOptions"
              :label="tr('保护对象')"
              block
              data-testid="exit-guard-scope-kind"
              @update:model-value="onScopeKindChange"
            />
          </div>

          <div v-if="form.scopeKind === 'group'" class="eg-field">
            <span>{{ tr('目标策略组') }}</span>
            <SelectField
              v-if="groupSelectOptions.length"
              :model-value="form.scopeGroup"
              :options="groupSelectOptions"
              :label="tr('目标策略组')"
              :sheet="props.compact"
              data-testid="exit-guard-scope-group"
              @update:model-value="(val) => { form.scopeGroup = String(val) }"
            />
            <input
              v-else
              v-model="form.scopeGroup"
              class="input"
              :placeholder="tr('输入或选择策略组')"
              data-testid="exit-guard-scope-group"
            />
          </div>

          <div v-else-if="form.scopeKind === 'app_rule'" class="eg-field">
            <span>{{ tr('目标应用规则') }}</span>
            <SelectField
              :model-value="form.scopeRuleId"
              :options="appRuleSelectOptions"
              :label="tr('目标应用规则')"
              :sheet="props.compact"
              data-testid="exit-guard-scope-rule"
              @update:model-value="onScopeRuleChange"
            />
          </div>

          <div v-else class="eg-field">
            <span>{{ tr('目标本地入口') }}</span>
            <SelectField
              v-if="inboundSelectOptions.length"
              :model-value="form.scopeInboundName"
              :options="inboundSelectOptions"
              :label="tr('目标本地入口')"
              :sheet="props.compact"
              data-testid="exit-guard-scope-inbound"
              @update:model-value="onScopeInboundChange"
            />
            <input
              v-else
              v-model="form.scopeInboundName"
              class="input"
              data-testid="exit-guard-scope-inbound"
              :placeholder="tr('输入或选择入口名称')"
              @change="onScopeInboundChange(form.scopeInboundName)"
            />
          </div>
        </div>

        <div v-if="form.scopeKind !== 'group'" class="eg-field" data-testid="exit-guard-scope-group-field">
          <span>{{ tr('关联策略组') }}</span>
          <SelectField
            v-if="linkedGroupSelectOptions.length > 1"
            :model-value="form.scopeGroup"
            :options="linkedGroupSelectOptions"
            :label="tr('关联策略组')"
            :sheet="props.compact"
            data-testid="exit-guard-scope-group-input"
            @update:model-value="(val) => { form.scopeGroup = String(val) }"
          />
          <input
            v-else
            v-model="form.scopeGroup"
            class="input"
            data-testid="exit-guard-scope-group-input"
            :placeholder="tr('自动匹配所选规则/入口绑定的策略组，也可手动指定')"
          />
        </div>

        <div class="eg-field">
          <span>{{ tr('常用地区快捷选择') }}</span>
          <div class="eg-country-grid" role="group" :aria-label="tr('常用地区快捷选择')">
            <button
              v-for="item in QUICK_COUNTRIES"
              :key="item.code"
              type="button"
              class="eg-country-btn"
              :class="{ active: form.selectedCountries.includes(item.code) }"
              :aria-pressed="form.selectedCountries.includes(item.code)"
              :data-testid="`exit-guard-country-${item.code}`"
              @click="toggleQuickCountry(item.code)"
            >
              <span>{{ item.name() }}</span>
              <span class="eg-country-code mono">{{ item.code }}</span>
            </button>
          </div>
          <input
            v-model="form.extraCountriesText"
            class="input"
            type="text"
            :placeholder="tr('自由补充其他地区代码')"
            :aria-label="tr('自由补充其他地区代码')"
            data-testid="exit-guard-countries-extra"
          />
        </div>

        <div class="eg-field">
          <span>{{ tr('必需可用的 AI 服务') }}</span>
          <div class="eg-toggle-list">
            <div class="eg-toggle-row">
              <span class="eg-toggle-label">ChatGPT</span>
              <Toggle
                :model-value="form.aiChatgpt"
                label="ChatGPT"
                data-testid="exit-guard-ai-chatgpt"
                @update:model-value="(val) => { form.aiChatgpt = val }"
              />
            </div>
            <div class="eg-toggle-row">
              <span class="eg-toggle-label">Claude</span>
              <Toggle
                :model-value="form.aiClaude"
                label="Claude"
                data-testid="exit-guard-ai-claude"
                @update:model-value="(val) => { form.aiClaude = val }"
              />
            </div>
            <div class="eg-toggle-row">
              <span class="eg-toggle-label">Gemini</span>
              <Toggle
                :model-value="form.aiGemini"
                label="Gemini"
                data-testid="exit-guard-ai-gemini"
                @update:model-value="(val) => { form.aiGemini = val }"
              />
            </div>
          </div>
        </div>

        <div v-if="form.action === 'auto_failover'" class="eg-field-grid">
          <div class="eg-field">
            <span>{{ tr('备用策略组（可选）') }}</span>
            <SelectField
              :model-value="form.fallbackGroup"
              :options="fallbackGroupSelectOptions"
              :label="tr('备用策略组（可选）')"
              :sheet="props.compact"
              data-testid="exit-guard-fallback-group"
              @update:model-value="(val) => { form.fallbackGroup = String(val) }"
            />
          </div>
          <label class="eg-field">
            <span>{{ tr('备用节点（逗号分隔）') }}</span>
            <input v-model="form.fallbackNodesText" class="input" :placeholder="tr('节点 A, 节点 B')" />
          </label>
        </div>

        <button
          type="button"
          class="eg-disclosure"
          :aria-expanded="editorAdvancedOpen"
          data-testid="exit-guard-advanced-toggle"
          @click="editorAdvancedOpen = !editorAdvancedOpen"
        >
          <span>{{ tr('高级检测项（周期、风险阈值、漂移锁定）') }}</span>
          <Icon name="chevron-right" :size="14" class="eg-chevron" :class="{ open: editorAdvancedOpen }" />
        </button>

        <template v-if="editorAdvancedOpen">
          <div class="eg-field-grid">
            <label class="eg-field">
              <span>{{ tr('巡检周期（秒）') }}</span>
              <input v-model.number="form.intervalSecs" class="input" type="number" min="30" max="3600" />
              <span class="eg-field-hint">{{ hintText('定期自动复查当前出口状态，最短 30 秒', 'Automatically re-check the active exit on this interval (min 30s)') }}</span>
            </label>
            <div class="eg-field">
              <span>{{ tr('最大 IP 风险阈值') }}</span>
              <SelectField
                :model-value="form.maxRisk"
                :options="maxRiskOptions"
                :label="tr('最大 IP 风险阈值')"
                :sheet="props.compact"
                data-testid="exit-guard-max-risk"
                @update:model-value="(val) => { form.maxRisk = String(val) as '' | IpRiskLevel }"
              />
              <span class="eg-field-hint">{{ hintText('超过所选风险等级时触发违规处置', 'Trigger the violation action when IP risk exceeds this level') }}</span>
            </div>
            <div class="eg-field">
              <span>{{ tr('出口漂移锁定') }}</span>
              <SelectField
                :model-value="form.driftLock"
                :options="driftLockOptions"
                :label="tr('出口漂移锁定')"
                :sheet="props.compact"
                data-testid="exit-guard-drift-lock"
                @update:model-value="(val) => { form.driftLock = String(val) as DriftLockMode }"
              />
              <span class="eg-field-hint">{{ hintText('出口国家或 IP 偏离已采纳基线时告警或阻断', 'Alert or block if the exit country or IP drifts from the adopted baseline') }}</span>
            </div>
          </div>

          <div class="eg-toggle-list">
            <div class="eg-toggle-row">
              <div class="eg-toggle-copy">
                <span class="eg-toggle-label">{{ tr('拒绝机房 IP') }}</span>
                <span class="eg-toggle-desc">{{ hintText('检测到数据中心或云主机出口 IP 时判为不合规', 'Flag datacenter or cloud-hosted exit IPs as non-compliant') }}</span>
              </div>
              <Toggle
                :model-value="form.rejectDatacenter"
                :label="tr('拒绝机房 IP')"
                data-testid="exit-guard-reject-dc"
                @update:model-value="(val) => { form.rejectDatacenter = val }"
              />
            </div>
            <div class="eg-toggle-row">
              <div class="eg-toggle-copy">
                <span class="eg-toggle-label">{{ tr('启动或切换节点前验放行') }}</span>
                <span class="eg-toggle-desc">{{ hintText('首次连接或切节点通过校验前先阻断受保护流量', 'Block protected traffic until startup or node-switch verification passes') }}</span>
              </div>
              <Toggle
                :model-value="form.preCheckGate"
                :label="tr('启动或切换节点前验放行')"
                data-testid="exit-guard-precheck"
                @update:model-value="(val) => { form.preCheckGate = val }"
              />
            </div>
            <div class="eg-toggle-row">
              <div class="eg-toggle-copy">
                <span class="eg-toggle-label">{{ tr('切换节点后自动复检') }}</span>
                <span class="eg-toggle-desc">{{ hintText('目标策略组手动或自动切节点后立即执行一次巡检', 'Run a check immediately after the target group switches nodes') }}</span>
              </div>
              <Toggle
                :model-value="form.checkOnNodeChange"
                :label="tr('切换节点后自动复检')"
                data-testid="exit-guard-recheck"
                @update:model-value="(val) => { form.checkOnNodeChange = val }"
              />
            </div>
            <div v-if="form.action === 'auto_failover'" class="eg-toggle-row">
              <div class="eg-toggle-copy">
                <span class="eg-toggle-label">{{ tr('无合规备选节点时自动熔断') }}</span>
                <span class="eg-toggle-desc">{{ hintText('所有备用节点均不合规时自动触发熔断以防泄漏', 'Trip the circuit breaker if no fallback node passes checks') }}</span>
              </div>
              <Toggle
                :model-value="form.circuitBreakOnFailoverExhausted"
                :label="tr('无合规备选节点时自动熔断')"
                data-testid="exit-guard-cb-exhausted"
                @update:model-value="(val) => { form.circuitBreakOnFailoverExhausted = val }"
              />
            </div>
          </div>
        </template>
      </div>

      <template #footer>
        <button type="button" class="btn" @click="editorOpen = false">{{ tr('取消') }}</button>
        <button type="button" class="btn primary" :disabled="busy" data-testid="exit-guard-save-rule" @click="saveRule">
          {{ tr('保存规则') }}
        </button>
      </template>
    </Modal>
  </div>
</template>

<style scoped>
.eg-panel {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.eg-inline-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.eg-note {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 16px;
  font-size: 12.5px;
  color: var(--text-2);
  border-top: 1px solid var(--separator);
}

.eg-rule-row {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  border-top: 1px solid var(--separator);
  min-width: 0;
}

.eg-rule-row:has(.menu) {
  z-index: 20;
}

.eg-panel.compact .eg-rule-row {
  align-items: flex-start;
}

.eg-rule-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.eg-rule-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.eg-status-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: none;
  background: var(--text-3);
}

.eg-status-dot.ok {
  background: var(--good);
}

.eg-status-dot.warn {
  background: var(--fair);
}

.eg-status-dot.bad {
  background: var(--poor);
}

.eg-rule-name {
  font-weight: 600;
  font-size: 13.5px;
  color: var(--text);
}

.eg-rule-row.disabled .eg-rule-main {
  opacity: 0.56;
}

.eg-status {
  font-size: 12px;
  font-weight: 500;
}

.eg-status.ok {
  color: var(--good-ink);
}

.eg-status.warn {
  color: var(--fair-ink);
}

.eg-status.bad {
  color: var(--poor-ink);
}

.eg-status.muted,
.eg-rule-action-label {
  font-size: 12px;
  color: var(--text-2);
}

.eg-rule-meta,
.eg-rule-obs {
  font-size: 12px;
  color: var(--text-2);
  word-break: break-word;
}

.eg-rule-actions {
  display: flex;
  align-items: center;
  flex-wrap: nowrap;
  gap: 8px;
  flex: none;
}

.eg-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.eg-preset-bar {
  display: flex;
  flex-direction: column;
}

.eg-field-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}

.eg-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 12.5px;
  color: var(--text-2);
}

.eg-field-hint {
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--text-2);
}

.eg-country-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(104px, 1fr));
  gap: 6px;
}

.eg-country-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  min-height: 34px;
  padding: 5px 10px;
  border: 1px solid var(--border);
  border-radius: var(--radius-xs);
  background: var(--surface-2);
  color: var(--text);
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.eg-country-btn:hover {
  border-color: var(--border-strong);
  background: var(--hover);
}

.eg-country-btn.active {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--accent-ink);
}

.eg-country-code {
  font-size: 11px;
  color: var(--text-3);
}

.eg-country-btn.active .eg-country-code {
  color: var(--accent-ink);
}

.eg-toggle-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--separator);
  border-radius: var(--radius-xs);
  background: var(--surface-2);
  overflow: hidden;
}

.eg-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 40px;
  padding: 7px 12px;
  border-top: 1px solid var(--separator);
}

.eg-toggle-row:first-child {
  border-top: 0;
}

.eg-toggle-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.eg-toggle-label {
  font-size: 13px;
  color: var(--text);
}

.eg-toggle-desc {
  font-size: 12px;
  line-height: 1.45;
  color: var(--text-2);
}

.eg-disclosure {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  padding: 10px 0 4px;
  border: 0;
  border-top: 1px solid var(--separator);
  background: transparent;
  color: var(--text-2);
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
}

.eg-disclosure:hover {
  color: var(--text);
}

.eg-chevron {
  transition: transform 0.15s ease;
}

.eg-chevron.open {
  transform: rotate(90deg);
}

.eg-error {
  margin: 0;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--poor-soft);
  color: var(--poor-ink);
  font-size: 12.5px;
}
</style>
