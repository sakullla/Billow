<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { tr } from '../lib/i18n'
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
import Modal from './Modal.vue'
import Toggle from './Toggle.vue'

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

function onScopeKindChange() {
  if (form.scopeKind === 'group') {
    if (!form.scopeGroup.trim()) form.scopeGroup = groupNames.value[0] ?? ''
  } else if (form.scopeKind === 'app_rule') {
    form.scopeGroup = inferGroupForAppRule(form.scopeRuleId)
  } else {
    form.scopeGroup = inferGroupForInbound(form.scopeInboundName)
  }
}

function onScopeRuleChange() {
  form.scopeGroup = inferGroupForAppRule(form.scopeRuleId)
}

function onScopeInboundChange() {
  form.scopeGroup = inferGroupForInbound(form.scopeInboundName)
}

// ── Rule editor modal ──
const editorOpen = ref(false)
const editorAdvancedOpen = ref(false)
const editingId = ref<string | null>(null)
const editorError = ref<string | null>(null)
const form = reactive({
  id: '',
  name: '',
  enabled: true,
  scopeKind: 'group' as 'group' | 'app_rule' | 'inbound',
  scopeGroup: '',
  scopeRuleId: '',
  scopeInboundName: '',
  countriesText: '',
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

function openCreate() {
  editingId.value = null
  editorError.value = null
  const fresh = defaultExitGuardRule({
    scope: { kind: 'group', group: groupNames.value[0] ?? '' },
  })
  loadForm(fresh)
  editorOpen.value = true
}

function openEdit(rule: ExitGuardRule) {
  editingId.value = rule.id
  editorError.value = null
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
  form.scopeInboundName =
    rule.scope.kind === 'inbound'
      ? rule.scope.inbound_name
      : rule.scope.kind === 'app_rule'
        ? (rule.scope.inbound_name ?? '')
        : ''
  form.countriesText = rule.allowedCountries.join(', ')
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
          inbound_name: form.scopeInboundName.trim() || null,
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

  const allowedCountries = form.countriesText
    .split(/[\s,，;；]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((s) => /^[A-Z]{2}$/.test(s))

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
              class="btn ghost small"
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
              class="btn ghost small"
              :disabled="busy"
              data-testid="exit-guard-check-now"
              @click="store.exitGuardCheckNow()"
            >
              {{ tr('巡检') }}
            </button>
            <button
              v-if="config.enabled && config.rules.length"
              type="button"
              class="btn ghost small"
              :disabled="busy"
              data-testid="exit-guard-pause-all"
              @click="globalPaused ? store.exitGuardResume() : store.exitGuardPause()"
            >
              {{ globalPaused ? tr('恢复') : tr('暂停 30 分钟') }}
            </button>
            <button
              type="button"
              class="btn small"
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

      <div v-for="rule in config.rules" :key="rule.id" class="eg-rule-row" :class="{ disabled: !rule.enabled }" :data-testid="`exit-guard-rule-${rule.id}`">
        <div class="eg-rule-main min0">
          <div class="eg-rule-head">
            <span class="eg-rule-name">{{ rule.name || rule.id }}</span>
            <span class="eg-status" :class="phaseTone(runtimeByRule.get(rule.id)?.phase)">
              {{ phaseLabel(runtimeByRule.get(rule.id)?.phase) }}
            </span>
            <span class="eg-rule-action-label">{{ actionLabel(rule.action) }}</span>
            <span v-if="rule.driftLock !== 'off'" class="eg-rule-action-label">· {{ driftLabel(rule.driftLock) }}</span>
          </div>
          <div class="eg-rule-meta">
            <span>{{ scopeSummary(rule) }}</span>
            <span v-if="rule.allowedCountries.length"> · {{ rule.allowedCountries.join('/') }}</span>
            <span v-if="rule.requiredAiServices.length"> · {{ rule.requiredAiServices.join(', ') }}</span>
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
          <button
            v-if="config.enabled && rule.enabled && runtimeByRule.get(rule.id)?.lastObservation?.ip"
            type="button"
            class="btn ghost small"
            :disabled="busy"
            @click="store.exitGuardAdoptBaseline(rule.id)"
          >
            {{ tr('采纳基线') }}
          </button>
          <button
            v-if="config.enabled && rule.enabled"
            type="button"
            class="btn ghost small"
            :disabled="busy"
            @click="runtimeByRule.get(rule.id)?.phase === 'paused'
              ? store.exitGuardResume(rule.id)
              : store.exitGuardPause(rule.id)"
          >
            {{ runtimeByRule.get(rule.id)?.phase === 'paused' ? tr('恢复') : tr('暂停') }}
          </button>
          <button
            type="button"
            class="icon-btn sm"
            :disabled="busy"
            :title="tr('编辑')"
            :aria-label="tr('编辑')"
            @click="openEdit(rule)"
          >
            <Icon name="edit" :size="14" />
          </button>
          <button
            type="button"
            class="icon-btn sm danger-text"
            :disabled="busy"
            :title="tr('删除')"
            :aria-label="tr('删除')"
            @click="deleteRule(rule.id)"
          >
            <Icon name="trash" :size="14" />
          </button>
          <Toggle
            :model-value="rule.enabled"
            :disabled="busy"
            :label="rule.name || rule.id"
            @update:model-value="(val) => toggleRuleEnabled(rule.id, val)"
          />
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

        <div class="eg-field-grid">
          <label class="eg-field">
            <span>{{ tr('规则名称') }}</span>
            <input v-model="form.name" class="input" type="text" :placeholder="tr('例如：AI 开发出口守护')" />
          </label>
          <label class="eg-field">
            <span>{{ tr('违规处置动作') }}</span>
            <select v-model="form.action" class="input">
              <option value="alert_only">{{ tr('仅告警') }}</option>
              <option value="circuit_break">{{ tr('熔断阻断') }}</option>
              <option value="auto_failover">{{ tr('自动切备') }}</option>
            </select>
          </label>
        </div>

        <datalist id="eg-group-list">
          <option v-for="g in groupNames" :key="g" :value="g" />
        </datalist>

        <div class="eg-field-grid">
          <label class="eg-field">
            <span>{{ tr('保护对象') }}</span>
            <select v-model="form.scopeKind" class="input" data-testid="exit-guard-scope-kind" @change="onScopeKindChange">
              <option value="group">{{ tr('策略组') }}</option>
              <option value="app_rule">{{ tr('应用规则') }}</option>
              <option value="inbound">{{ tr('自定义入口') }}</option>
            </select>
          </label>
          <label v-if="form.scopeKind === 'group'" class="eg-field">
            <span>{{ tr('目标策略组') }}</span>
            <input v-model="form.scopeGroup" class="input" list="eg-group-list" :placeholder="tr('输入或选择策略组')" />
          </label>
          <label v-else-if="form.scopeKind === 'app_rule'" class="eg-field">
            <span>{{ tr('目标应用规则') }}</span>
            <select v-model="form.scopeRuleId" class="input" data-testid="exit-guard-scope-rule" @change="onScopeRuleChange">
              <option value="">{{ tr('请选择应用规则') }}</option>
              <option v-for="item in appRuleOptions" :key="item.id" :value="item.id">{{ item.name }}</option>
            </select>
          </label>
          <label v-else class="eg-field">
            <span>{{ tr('目标本地入口') }}</span>
            <input
              v-model="form.scopeInboundName"
              class="input"
              list="eg-inbound-list"
              data-testid="exit-guard-scope-inbound"
              :placeholder="tr('输入或选择入口名称')"
              @change="onScopeInboundChange"
            />
            <datalist id="eg-inbound-list">
              <option v-for="name in inboundNames" :key="name" :value="name" />
            </datalist>
          </label>
        </div>

        <label v-if="form.scopeKind !== 'group'" class="eg-field" data-testid="exit-guard-scope-group-field">
          <span>{{ tr('关联策略组') }}</span>
          <input
            v-model="form.scopeGroup"
            class="input"
            list="eg-group-list"
            data-testid="exit-guard-scope-group-input"
            :placeholder="tr('自动匹配所选规则/入口绑定的策略组，也可手动指定')"
          />
        </label>

        <div class="eg-field-grid">
          <label class="eg-field">
            <span>{{ tr('允许国家/地区（ISO 代码）') }}</span>
            <input v-model="form.countriesText" class="input" type="text" placeholder="JP, US, SG" />
          </label>
          <div class="eg-field">
            <span>{{ tr('必需可用的 AI 服务') }}</span>
            <div class="eg-checks">
              <label class="eg-check"><input v-model="form.aiChatgpt" type="checkbox" /> ChatGPT</label>
              <label class="eg-check"><input v-model="form.aiClaude" type="checkbox" /> Claude</label>
              <label class="eg-check"><input v-model="form.aiGemini" type="checkbox" /> Gemini</label>
            </div>
          </div>
        </div>

        <div v-if="form.action === 'auto_failover'" class="eg-field-grid">
          <label class="eg-field">
            <span>{{ tr('备用策略组（可选）') }}</span>
            <input v-model="form.fallbackGroup" class="input" list="eg-group-list" :placeholder="tr('留空则使用当前组候选')" />
          </label>
          <label class="eg-field">
            <span>{{ tr('备用节点（逗号分隔）') }}</span>
            <input v-model="form.fallbackNodesText" class="input" :placeholder="tr('节点 A, 节点 B')" />
          </label>
        </div>

        <button
          type="button"
          class="eg-disclosure"
          :aria-expanded="editorAdvancedOpen"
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
            </label>
            <label class="eg-field">
              <span>{{ tr('最大 IP 风险阈值') }}</span>
              <select v-model="form.maxRisk" class="input">
                <option value="">{{ tr('不限制') }}</option>
                <option value="low">{{ tr('低风险') }}</option>
                <option value="medium">{{ tr('中风险') }}</option>
                <option value="high">{{ tr('高风险') }}</option>
              </select>
            </label>
            <label class="eg-field">
              <span>{{ tr('出口漂移锁定') }}</span>
              <select v-model="form.driftLock" class="input">
                <option value="off">{{ tr('关闭') }}</option>
                <option value="country">{{ tr('锁定国家') }}</option>
                <option value="exact_ip">{{ tr('锁定精确 IP') }}</option>
              </select>
            </label>
          </div>

          <div class="eg-toggles">
            <label class="eg-check"><input v-model="form.rejectDatacenter" type="checkbox" /> {{ tr('拒绝机房 IP') }}</label>
            <label class="eg-check"><input v-model="form.preCheckGate" type="checkbox" /> {{ tr('启动或切换节点前验放行') }}</label>
            <label class="eg-check"><input v-model="form.checkOnNodeChange" type="checkbox" /> {{ tr('切换节点后自动复检') }}</label>
            <label v-if="form.action === 'auto_failover'" class="eg-check">
              <input v-model="form.circuitBreakOnFailoverExhausted" type="checkbox" />
              {{ tr('无合规备选节点时自动熔断') }}
            </label>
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
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  border-top: 1px solid var(--separator);
  min-width: 0;
}

.eg-panel.compact .eg-rule-row {
  flex-direction: column;
  align-items: stretch;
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

.eg-rule-name {
  font-weight: 600;
  font-size: 13.5px;
  color: var(--text);
}

.eg-rule-row.disabled {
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

.eg-badge,
.eg-chip {
  font-size: 11px;
  line-height: 1.4;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--surface-2);
  color: var(--text-2);
}

.eg-badge.ok {
  background: var(--good-soft);
  color: var(--good-ink);
}

.eg-badge.warn {
  background: var(--fair-soft);
  color: var(--fair-ink);
}

.eg-badge.bad {
  background: var(--poor-soft);
  color: var(--poor-ink);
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
  flex-wrap: wrap;
  gap: 6px;
  flex: none;
}

.eg-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.eg-field-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}

.eg-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: 12.5px;
  color: var(--text-2);
}

.eg-checks,
.eg-toggles {
  display: flex;
  flex-wrap: wrap;
  gap: 10px 18px;
}

.eg-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text);
  cursor: pointer;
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
