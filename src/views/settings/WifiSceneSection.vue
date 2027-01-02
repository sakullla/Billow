<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import Icon from '../../components/Icon.vue'
import Segmented from '../../components/Segmented.vue'
import SelectField from '../../components/SelectField.vue'
import Toggle from '../../components/Toggle.vue'
import EditorDialog from '../../components/settings/EditorDialog.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import { tr } from '../../lib/i18n'
import { useStore } from '../../lib/store'
import {
  defaultNetworkContext,
  defaultWifiSceneCapabilities,
  type InterfaceMatchMode,
  type Mode,
  type NetworkContext,
  type SceneConditionKind,
  type SceneMatchCondition,
  type SceneNodeSelection,
  type SceneRule,
  type WifiSceneAction,
  type WifiSceneCapabilities,
  type WindowsNetworkCategory,
} from '../../lib/types'

/** Cross-platform multi-rule network scene automation (R11): shown on the Network page. */
defineProps<{ compact?: boolean }>()
const store = useStore()

const wifi = computed(() => store.wifiScene.value)
const wifiBusy = computed(() => Boolean(store.busy.wifiScene))
const wifiRefreshing = ref(false)
const ssidDraft = ref('')
const isIosOnDemand = computed(() => store.isIos.value || wifi.value.platform_mode === 'ios_on_demand')

const capabilities = computed<WifiSceneCapabilities>(
  () => wifi.value.capabilities ?? defaultWifiSceneCapabilities(isIosOnDemand.value ? 'ios_on_demand' : wifi.value.platform_mode),
)
const supportsFullRules = computed(() => capabilities.value.background_full_actions && !isIosOnDemand.value)
const isDesktopScene = computed(() => supportsFullRules.value && !store.isAndroid.value)
const isWindows = computed(() => store.isWindows.value && !store.snapshot.value.packet_tunnel)

const liveContext = ref<NetworkContext | null>(null)
const effectiveContext = computed<NetworkContext>(() => {
  const ctx = liveContext.value ?? wifi.value.network_context
  if (ctx) return ctx
  return {
    ...defaultNetworkContext(),
    ssid: wifi.value.current_ssid,
    network_kind: wifi.value.current_network_kind ?? 'unknown',
  }
})

const supportedConditions = computed<SceneConditionKind[]>(() => {
  if (!isDesktopScene.value) return capabilities.value.conditions
  const base = new Set<SceneConditionKind>(capabilities.value.conditions)
  const ordered: SceneConditionKind[] = [
    'wifi_ssid',
    'wired',
    'ipv4_gateway',
    'local_cidr',
    'interface_name',
    'dns_suffix',
    ...(isWindows.value ? (['windows_network_category'] as SceneConditionKind[]) : []),
    'composite',
    'default_fallback',
  ]
  for (const c of base) {
    if (!ordered.includes(c)) ordered.push(c)
  }
  return ordered.filter((c) => isWindows.value || c !== 'windows_network_category')
})

const singleConditionKinds = computed<SceneConditionKind[]>(() =>
  supportedConditions.value.filter((c) => c !== 'composite' && c !== 'default_fallback'),
)

const WIFI_ACTIONS = computed<{ id: WifiSceneAction; label: string }[]>(() => [
  { id: 'direct', label: tr('切换直连') },
  { id: 'disconnect', label: tr('断开连接') },
])

const rules = computed<SceneRule[]>(() => wifi.value.rules ?? [])

const savedBadge = computed(() => {
  if (wifi.value.enabled) return undefined
  if (rules.value.length) return tr('已保存 {0} 条规则', { 0: rules.value.length })
  if (wifi.value.trusted_ssids.length) return tr('已保存 {0} 个', { 0: wifi.value.trusted_ssids.length })
  return undefined
})

const needsPermission = computed(() =>
  !isIosOnDemand.value && (wifi.value.permission === 'denied' || wifi.value.permission === 'restricted'),
)

const wifiPermissionHint = computed(() => {
  if (wifi.value.permission === 'restricted') {
    return tr('当前系统环境暂无法探测 Wi-Fi 名称（如缺少 nmcli / iwgetid），Wi-Fi 场景将保持待命')
  }
  if (store.isMac.value) {
    return tr('macOS 14+ 需要为 Billow 开启定位权限才能读取当前 Wi-Fi 名称（SSID），授权前不会误判切换')
  }
  if (store.isAndroid.value) {
    return tr('读取当前 Wi-Fi 名称（SSID）需要定位权限，仅在开启场景自动化时按需申请')
  }
  return tr('缺少读取 Wi-Fi 名称（SSID）的权限，授权前保持当前代理状态不变')
})

const currentSsidTrusted = computed(() => {
  const ssid = wifi.value.current_ssid
  return Boolean(ssid && wifi.value.trusted_ssids.includes(ssid))
})

const networkKindLabel = computed(() => {
  switch (wifi.value.current_network_kind) {
    case 'wifi':
      return tr('Wi-Fi')
    case 'cellular':
      return tr('蜂窝网络')
    case 'wired':
      return tr('有线网络')
    case 'none':
      return tr('无网络')
    default:
      return ''
  }
})

function conditionLabel(kind: SceneConditionKind): string {
  switch (kind) {
    case 'wifi_ssid':
      return tr('指定 Wi-Fi')
    case 'cellular':
      return tr('蜂窝网络')
    case 'wired':
      return tr('有线网络')
    case 'default_fallback':
      return tr('默认回退')
    case 'ipv4_gateway':
      return tr('IPv4 默认网关')
    case 'local_cidr':
      return tr('本地子网（CIDR）')
    case 'interface_name':
      return tr('网卡 / VPN 名称')
    case 'dns_suffix':
      return tr('DNS 后缀')
    case 'windows_network_category':
      return tr('Windows 网络类别')
    case 'composite':
      return tr('组合条件')
    default:
      return kind
  }
}

function winCategoryLabel(cat: string): string {
  if (cat === 'public') return tr('公用网络')
  if (cat === 'private') return tr('专用网络')
  if (cat === 'domain') return tr('域网络')
  return cat
}

function conditionValuesSummary(kind: SceneConditionKind, vals: string[], ifaceMode?: InterfaceMatchMode): string {
  if (kind === 'wifi_ssid') return vals.length ? `Wi-Fi: ${vals.join(', ')}` : tr('未填写 Wi-Fi')
  if (kind === 'ipv4_gateway') return vals.length ? `${tr('网关')}: ${vals.join(', ')}` : conditionLabel(kind)
  if (kind === 'local_cidr') return vals.length ? `CIDR: ${vals.join(', ')}` : conditionLabel(kind)
  if (kind === 'interface_name') {
    const modeTag = ifaceMode === 'exact' ? tr('精确') : tr('包含')
    return vals.length ? `${tr('网卡')} (${modeTag}): ${vals.join(', ')}` : conditionLabel(kind)
  }
  if (kind === 'dns_suffix') return vals.length ? `DNS: ${vals.join(', ')}` : conditionLabel(kind)
  if (kind === 'windows_network_category') {
    return vals.length ? vals.map(winCategoryLabel).join(' / ') : conditionLabel(kind)
  }
  return conditionLabel(kind)
}

function modeLabel(mode: Mode): string {
  return mode === 'rule' ? tr('规则模式') : mode === 'global' ? tr('全局模式') : tr('直连模式')
}

function ruleSummary(rule: SceneRule): string {
  let cond: string
  if (rule.condition === 'composite') {
    const sub = rule.conditions ?? []
    const joiner = rule.match_all === false ? ' OR ' : ' AND '
    cond = sub.length
      ? sub.map((c) => conditionValuesSummary(c.kind, c.values, c.interface_match_mode)).join(joiner)
      : tr('组合条件')
  } else if (rule.condition === 'wifi_ssid') {
    cond = conditionValuesSummary('wifi_ssid', rule.ssids)
  } else {
    cond = conditionValuesSummary(rule.condition, rule.values ?? [], rule.interface_match_mode)
  }

  const parts: string[] = []
  if (rule.actions.disconnect) {
    parts.push(tr('断开代理'))
  } else {
    if (rule.actions.profile_id) {
      const profile = store.snapshot.value.profiles.find((p) => p.id === rule.actions.profile_id)
      parts.push(tr('切配置：{0}', { 0: profile?.name ?? rule.actions.profile_id }))
    }
    if (rule.actions.mode) {
      parts.push(modeLabel(rule.actions.mode))
    }
    if (rule.actions.node_selections?.length) {
      parts.push(
        rule.actions.node_selections.map((sel) => `${sel.group} → ${sel.node}`).join('、'),
      )
    }
  }
  return `${cond} · ${parts.length ? parts.join(' + ') : tr('未配置动作')}`
}

async function refreshNetworkContext() {
  if (!isDesktopScene.value) return
  try {
    const ctx = await store.fetchNetworkContext()
    if (ctx) liveContext.value = ctx
  } catch {
    /* ignore */
  }
}

async function refreshWifiScene() {
  if (wifiRefreshing.value) return
  wifiRefreshing.value = true
  try {
    await store.refreshWifiSceneStatus()
    await refreshNetworkContext()
  } finally {
    wifiRefreshing.value = false
  }
}

function mirroredSsidsOf(list: SceneRule[]): string[] {
  return Array.from(
    new Set(list.filter((r) => r.enabled && r.condition === 'wifi_ssid').flatMap((r) => r.ssids)),
  )
}

async function saveWifi(
  patch: Partial<{ enabled: boolean; trusted_ssids: string[]; action: WifiSceneAction; rules?: SceneRule[] }>,
) {
  const nextRules = patch.rules !== undefined ? patch.rules : wifi.value.rules
  const hasExplicitRules = Array.isArray(nextRules)
  await store.saveWifiSceneSettings({
    enabled: patch.enabled ?? wifi.value.enabled,
    trusted_ssids:
      patch.trusted_ssids ?? (hasExplicitRules ? mirroredSsidsOf(nextRules) : wifi.value.trusted_ssids),
    action: patch.action ?? wifi.value.action,
    ...(hasExplicitRules ? { rules: nextRules } : {}),
  })
}

// ── Quick trusted SSID helpers (shared by iOS & simple desktop workflow)
function addTrustedSsid(raw: string) {
  if (wifiBusy.value) return
  const cleaned = raw.trim()
  if (!cleaned) return
  if (wifi.value.trusted_ssids.includes(cleaned)) {
    ssidDraft.value = ''
    return
  }
  ssidDraft.value = ''
  const nextSsids = [...wifi.value.trusted_ssids, cleaned]
  if (isIosOnDemand.value) {
    const nextRules: SceneRule[] = [
      {
        id: 'ios-trusted-wifi',
        name: tr('信任 Wi-Fi'),
        enabled: true,
        condition: 'wifi_ssid',
        ssids: nextSsids,
        actions: { disconnect: true },
      },
    ]
    void saveWifi({ trusted_ssids: nextSsids, rules: nextRules })
    return
  }
  // Update or create the default trusted-Wi-Fi rule so quick-add and multi-rule stay in sync.
  const existing = [...rules.value]
  const legacyIdx = existing.findIndex((r) => r.id === 'legacy-trusted-wifi')
  if (legacyIdx >= 0) {
    const prev = existing[legacyIdx]!
    existing[legacyIdx] = { ...prev, ssids: [...prev.ssids, cleaned] }
    void saveWifi({ rules: existing, trusted_ssids: nextSsids })
  } else {
    const action: WifiSceneAction = wifi.value.action
    existing.push({
      id: existing.length === 0 ? 'legacy-trusted-wifi' : `scene-${Date.now()}`,
      name: tr('信任 Wi-Fi'),
      enabled: true,
      condition: 'wifi_ssid',
      ssids: [cleaned],
      actions: action === 'disconnect' ? { disconnect: true } : { mode: 'direct', disconnect: false },
    })
    void saveWifi({ rules: existing, trusted_ssids: nextSsids })
  }
}

function removeTrustedSsid(ssid: string) {
  if (wifiBusy.value) return
  const nextSsids = wifi.value.trusted_ssids.filter((item) => item !== ssid)
  if (isIosOnDemand.value) {
    const nextRules: SceneRule[] = nextSsids.length
      ? [
          {
            id: 'ios-trusted-wifi',
            name: tr('信任 Wi-Fi'),
            enabled: true,
            condition: 'wifi_ssid',
            ssids: nextSsids,
            actions: { disconnect: true },
          },
        ]
      : []
    void saveWifi({ trusted_ssids: nextSsids, rules: nextRules })
    return
  }
  const nextRules = rules.value
    .map((rule) =>
      rule.condition === 'wifi_ssid'
        ? { ...rule, ssids: rule.ssids.filter((item) => item !== ssid) }
        : rule,
    )
    .filter((rule) => rule.condition !== 'wifi_ssid' || rule.ssids.length > 0)
  void saveWifi({ trusted_ssids: nextSsids, rules: nextRules })
}

function changeLegacyAction(action: WifiSceneAction) {
  const existing = [...rules.value]
  const legacyIdx = existing.findIndex((r) => r.id === 'legacy-trusted-wifi')
  if (legacyIdx >= 0) {
    const prev = existing[legacyIdx]!
    existing[legacyIdx] = {
      ...prev,
      actions: action === 'disconnect' ? { disconnect: true } : { mode: 'direct', disconnect: false },
    }
    void saveWifi({ action, rules: existing })
  } else {
    void saveWifi({ action })
  }
}

function addCurrentWifiSsid() {
  if (wifiBusy.value || !wifi.value.current_ssid || currentSsidTrusted.value) return
  addTrustedSsid(wifi.value.current_ssid)
}

function requestWifiPermission() {
  void store.requestWifiScenePermission(!store.isAndroid.value)
}

// ── Multi-rule operations (R11)
function toggleRuleEnabled(id: string, enabled: boolean) {
  const next = rules.value.map((rule) => (rule.id === id ? { ...rule, enabled } : rule))
  void saveWifi({ rules: next })
}

function moveRule(index: number, delta: -1 | 1) {
  const target = index + delta
  if (target < 0 || target >= rules.value.length) return
  const next = [...rules.value]
  const [moved] = next.splice(index, 1)
  next.splice(target, 0, moved!)
  void saveWifi({ rules: next })
}

function deleteRule(id: string) {
  const next = rules.value.filter((rule) => rule.id !== id)
  // Explicitly pass `rules: []` when deleting the last rule (R11 backend contract).
  void saveWifi({ rules: next, trusted_ssids: mirroredSsidsOf(next) })
}

// ── Rule editor dialog
const ruleDialogOpen = ref(false)
const editingRuleId = ref<string | null>(null)
const draftName = ref('')
const draftCondition = ref<SceneConditionKind>('wifi_ssid')
const draftSsids = ref<string[]>([])
const draftSsidInput = ref('')
const draftValues = ref<string[]>([])
const draftValueInput = ref('')
const draftIfaceMode = ref<InterfaceMatchMode>('contains')
const draftMatchAll = ref(true)
const draftSubConditions = ref<SceneMatchCondition[]>([])
const draftSubKind = ref<SceneConditionKind>('ipv4_gateway')
const draftSubValue = ref('')
const draftSubIfaceMode = ref<InterfaceMatchMode>('contains')
const draftDisconnect = ref(false)
const draftProfileId = ref('')
const draftMode = ref<'' | Mode>('')
const draftNodeSelections = ref<SceneNodeSelection[]>([])
const draftNewGroup = ref('')
const draftNewNode = ref('')
const ruleError = ref<string | null>(null)
const initialRuleSnapshot = ref('')

const ruleDraftSnapshot = computed(() =>
  JSON.stringify({
    name: draftName.value,
    condition: draftCondition.value,
    ssids: draftSsids.value,
    ssidInput: draftSsidInput.value,
    values: draftValues.value,
    valueInput: draftValueInput.value,
    ifaceMode: draftIfaceMode.value,
    matchAll: draftMatchAll.value,
    subConditions: draftSubConditions.value,
    subKind: draftSubKind.value,
    subValue: draftSubValue.value,
    subIfaceMode: draftSubIfaceMode.value,
    disconnect: draftDisconnect.value,
    profileId: draftProfileId.value,
    mode: draftMode.value,
    nodeSelections: draftNodeSelections.value,
    newGroup: draftNewGroup.value,
    newNode: draftNewNode.value,
  }),
)
const ruleDirty = computed(() => ruleDraftSnapshot.value !== initialRuleSnapshot.value)

const conditionOptions = computed(() =>
  supportedConditions.value.map((cond) => ({ id: cond, label: conditionLabel(cond) })),
)
const conditionSelectOptions = computed(() =>
  supportedConditions.value.map((cond) => ({ value: cond, label: conditionLabel(cond) })),
)
const subConditionSelectOptions = computed(() =>
  singleConditionKinds.value.map((cond) => ({ value: cond, label: conditionLabel(cond) })),
)
const IFACE_MATCH_MODES = computed<{ id: InterfaceMatchMode; label: string }[]>(() => [
  { id: 'contains', label: tr('包含匹配') },
  { id: 'exact', label: tr('精确匹配') },
])
const COMPOSITE_LOGIC = computed<{ id: 'and' | 'or'; label: string }[]>(() => [
  { id: 'and', label: tr('同时满足 (AND)') },
  { id: 'or', label: tr('满足任一 (OR)') },
])
const WIN_CATEGORIES: { id: WindowsNetworkCategory; label: () => string }[] = [
  { id: 'public', label: () => tr('公用网络') },
  { id: 'private', label: () => tr('专用网络') },
  { id: 'domain', label: () => tr('域网络') },
]

const conditionNeedsValues = (kind: SceneConditionKind) =>
  kind === 'ipv4_gateway' ||
  kind === 'local_cidr' ||
  kind === 'interface_name' ||
  kind === 'dns_suffix' ||
  kind === 'windows_network_category'

function valuePlaceholder(kind: SceneConditionKind): string {
  switch (kind) {
    case 'ipv4_gateway':
      return '192.168.1.1'
    case 'local_cidr':
      return '192.168.10.0/24'
    case 'interface_name':
      return 'WLAN / utun / WireGuard'
    case 'dns_suffix':
      return 'corp.local'
    default:
      return ''
  }
}

interface LiveContextItem {
  kind: SceneConditionKind
  label: string
  value: string
  display: string
}

const liveContextItems = computed<LiveContextItem[]>(() => {
  const ctx = effectiveContext.value
  const items: LiveContextItem[] = []
  if (ctx.ssid) {
    items.push({ kind: 'wifi_ssid', label: 'Wi-Fi', value: ctx.ssid, display: ctx.ssid })
  }
  for (const gw of ctx.ipv4_gateways) {
    items.push({ kind: 'ipv4_gateway', label: tr('网关'), value: gw, display: gw })
  }
  for (const cidr of ctx.local_cidrs) {
    items.push({ kind: 'local_cidr', label: 'CIDR', value: cidr, display: cidr })
  }
  for (const iface of ctx.interface_names) {
    items.push({ kind: 'interface_name', label: tr('网卡'), value: iface, display: iface })
  }
  for (const suffix of ctx.dns_suffixes) {
    items.push({ kind: 'dns_suffix', label: 'DNS', value: suffix, display: suffix })
  }
  if (isWindows.value && ctx.windows_network_category) {
    items.push({
      kind: 'windows_network_category',
      label: tr('网络类别'),
      value: ctx.windows_network_category,
      display: winCategoryLabel(ctx.windows_network_category),
    })
  }
  return items
})

const liveContextSummary = computed(() => {
  const ctx = effectiveContext.value
  const parts: string[] = []
  if (ctx.ipv4_gateways.length) parts.push(`${tr('网关')} ${ctx.ipv4_gateways[0]}`)
  if (ctx.local_cidrs.length) parts.push(ctx.local_cidrs[0]!)
  if (ctx.interface_names.length) parts.push(ctx.interface_names[0]!)
  if (ctx.dns_suffixes.length) parts.push(`DNS ${ctx.dns_suffixes[0]}`)
  if (isWindows.value && ctx.windows_network_category) {
    parts.push(winCategoryLabel(ctx.windows_network_category))
  }
  return parts.join(' · ')
})

const profileOptions = computed(() => [
  { value: '', label: tr('保持当前配置') },
  ...store.snapshot.value.profiles.map((p) => ({ value: p.id, label: p.name })),
])
const modeOptions = computed(() => [
  { value: '', label: tr('保持当前模式') },
  { value: 'rule', label: tr('规则模式') },
  { value: 'global', label: tr('全局模式') },
  { value: 'direct', label: tr('直连模式') },
])
const manualGroups = computed(() =>
  store.nodeCatalog.value.filter((g) => !g.hidden && g.kind === 'manual'),
)
const groupOptions = computed(() => [
  { value: '', label: tr('选择代理组') },
  ...manualGroups.value.map((g) => ({ value: g.name, label: g.name })),
])
const nodesForDraftGroup = computed(() => {
  const group = manualGroups.value.find((g) => g.name === draftNewGroup.value)
  return group ? group.nodes.map((n) => ({ value: n.name, label: n.name })) : []
})

function openNewRule() {
  editingRuleId.value = null
  draftName.value = ''
  draftCondition.value = supportedConditions.value[0] ?? 'wifi_ssid'
  draftSsids.value = []
  draftSsidInput.value = ''
  draftValues.value = []
  draftValueInput.value = ''
  draftIfaceMode.value = 'contains'
  draftMatchAll.value = true
  draftSubConditions.value = []
  draftSubKind.value = 'ipv4_gateway'
  draftSubValue.value = ''
  draftSubIfaceMode.value = 'contains'
  draftDisconnect.value = false
  draftProfileId.value = ''
  draftMode.value = 'direct'
  draftNodeSelections.value = []
  draftNewGroup.value = ''
  draftNewNode.value = ''
  ruleError.value = null
  initialRuleSnapshot.value = ruleDraftSnapshot.value
  ruleDialogOpen.value = true
  void refreshNetworkContext()
}

function openEditRule(rule: SceneRule) {
  editingRuleId.value = rule.id
  draftName.value = rule.name
  draftCondition.value = rule.condition
  draftSsids.value = [...rule.ssids]
  draftSsidInput.value = ''
  draftValues.value = [...(rule.values ?? [])]
  draftValueInput.value = ''
  draftIfaceMode.value = rule.interface_match_mode ?? 'contains'
  draftMatchAll.value = rule.match_all !== false
  draftSubConditions.value = (rule.conditions ?? []).map((c) => ({
    kind: c.kind,
    values: [...c.values],
    ...(c.interface_match_mode ? { interface_match_mode: c.interface_match_mode } : {}),
  }))
  draftSubKind.value = 'ipv4_gateway'
  draftSubValue.value = ''
  draftSubIfaceMode.value = 'contains'
  draftDisconnect.value = Boolean(rule.actions.disconnect)
  draftProfileId.value = rule.actions.profile_id ?? ''
  draftMode.value = rule.actions.mode ?? ''
  draftNodeSelections.value = (rule.actions.node_selections ?? []).map((sel) => ({ ...sel }))
  draftNewGroup.value = ''
  draftNewNode.value = ''
  ruleError.value = null
  initialRuleSnapshot.value = ruleDraftSnapshot.value
  ruleDialogOpen.value = true
  void refreshNetworkContext()
}

function onChangeDraftCondition(next: SceneConditionKind) {
  if (next === draftCondition.value) return
  draftCondition.value = next
  draftValues.value = []
  draftValueInput.value = ''
  ruleError.value = null
}

function addDraftSsid(raw?: string) {
  const val = (raw ?? draftSsidInput.value).trim()
  if (!val) return
  if (!draftSsids.value.includes(val)) draftSsids.value = [...draftSsids.value, val]
  if (raw === undefined) draftSsidInput.value = ''
  ruleError.value = null
}

function addDraftValue(raw?: string) {
  const val = (raw ?? draftValueInput.value).trim()
  if (!val) return
  if (!draftValues.value.includes(val)) draftValues.value = [...draftValues.value, val]
  if (raw === undefined) draftValueInput.value = ''
  ruleError.value = null
}

function toggleWinCategory(cat: WindowsNetworkCategory) {
  if (draftValues.value.includes(cat)) {
    draftValues.value = draftValues.value.filter((v) => v !== cat)
  } else {
    draftValues.value = [...draftValues.value, cat]
  }
  ruleError.value = null
}

function addDraftSubCondition() {
  const kind = draftSubKind.value
  const needsVal = kind === 'wifi_ssid' || conditionNeedsValues(kind)
  const vals = draftSubValue.value
    .split(/[,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (needsVal && !vals.length) {
    ruleError.value = tr('请先填写子条件匹配值')
    return
  }
  draftSubConditions.value = [
    ...draftSubConditions.value,
    {
      kind,
      values: needsVal ? vals : [],
      ...(kind === 'interface_name' ? { interface_match_mode: draftSubIfaceMode.value } : {}),
    },
  ]
  draftSubValue.value = ''
  ruleError.value = null
}

function isLiveItemSelected(item: LiveContextItem): boolean {
  if (draftCondition.value === 'composite') {
    if (draftSubKind.value === item.kind) {
      const tokens = draftSubValue.value
        .split(/[,，;；]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      if (tokens.includes(item.value)) return true
    }
    return draftSubConditions.value.some((sub) => sub.kind === item.kind && sub.values.includes(item.value))
  }
  if (draftCondition.value !== item.kind) return false
  if (item.kind === 'wifi_ssid') return draftSsids.value.includes(item.value)
  return draftValues.value.includes(item.value)
}

function applyLiveContextItem(item: LiveContextItem) {
  ruleError.value = null
  if (draftCondition.value === 'composite') {
    if (draftSubKind.value !== item.kind) {
      draftSubKind.value = item.kind
      draftSubValue.value = item.value
      return
    }
    const tokens = draftSubValue.value
      .split(/[,，;；]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const next = tokens.includes(item.value)
      ? tokens.filter((v) => v !== item.value)
      : [...tokens, item.value]
    draftSubValue.value = next.join(', ')
    return
  }
  if (draftCondition.value !== item.kind) {
    draftCondition.value = item.kind
    draftValues.value = []
    draftValueInput.value = ''
    draftSsids.value = []
    draftSsidInput.value = ''
  }
  if (item.kind === 'wifi_ssid') {
    draftSsids.value = draftSsids.value.includes(item.value)
      ? draftSsids.value.filter((s) => s !== item.value)
      : [...draftSsids.value, item.value]
    return
  }
  if (item.kind === 'windows_network_category') {
    toggleWinCategory(item.value as WindowsNetworkCategory)
    return
  }
  draftValues.value = draftValues.value.includes(item.value)
    ? draftValues.value.filter((v) => v !== item.value)
    : [...draftValues.value, item.value]
}

function addDraftNodeSelection() {
  const group = draftNewGroup.value.trim()
  const node = draftNewNode.value.trim()
  if (!group || !node) return
  const next = draftNodeSelections.value.filter((sel) => sel.group !== group)
  next.push({ group, node })
  draftNodeSelections.value = next
  draftNewGroup.value = ''
  draftNewNode.value = ''
  ruleError.value = null
}

async function saveRuleDialog() {
  if (draftCondition.value === 'wifi_ssid' && draftSsidInput.value.trim()) addDraftSsid()
  if (conditionNeedsValues(draftCondition.value) && draftValueInput.value.trim()) addDraftValue()
  if (draftCondition.value === 'wifi_ssid' && draftSsids.value.length === 0) {
    ruleError.value = tr('请至少添加一个 Wi-Fi 名称（SSID）')
    return
  }
  if (conditionNeedsValues(draftCondition.value) && draftValues.value.length === 0) {
    ruleError.value = tr('请至少添加一个匹配值')
    return
  }
  if (draftCondition.value === 'composite' && draftSubConditions.value.length === 0) {
    ruleError.value = tr('组合条件请至少添加一条子条件')
    return
  }
  const hasAction =
    draftDisconnect.value ||
    Boolean(draftProfileId.value) ||
    Boolean(draftMode.value) ||
    draftNodeSelections.value.length > 0
  if (!hasAction) {
    ruleError.value = tr('请至少配置一个触发动作（切换配置、模式、节点或断开代理）')
    return
  }

  const rule: SceneRule = {
    id: editingRuleId.value ?? `scene-${Date.now()}`,
    name: draftName.value.trim() || conditionLabel(draftCondition.value),
    enabled: true,
    condition: draftCondition.value,
    ssids: draftCondition.value === 'wifi_ssid' ? [...draftSsids.value] : [],
    ...(conditionNeedsValues(draftCondition.value) ? { values: [...draftValues.value] } : {}),
    ...(draftCondition.value === 'interface_name' ? { interface_match_mode: draftIfaceMode.value } : {}),
    ...(draftCondition.value === 'composite'
      ? { conditions: draftSubConditions.value.map((c) => ({ ...c, values: [...c.values] })), match_all: draftMatchAll.value }
      : {}),
    actions: draftDisconnect.value
      ? { disconnect: true }
      : {
          disconnect: false,
          ...(draftProfileId.value ? { profile_id: draftProfileId.value } : { profile_id: null }),
          ...(draftMode.value ? { mode: draftMode.value } : { mode: null }),
          ...(draftNodeSelections.value.length ? { node_selections: [...draftNodeSelections.value] } : { node_selections: [] }),
        },
  }

  const existing = [...rules.value]
  const idx = editingRuleId.value ? existing.findIndex((r) => r.id === editingRuleId.value) : -1
  if (idx >= 0) {
    rule.enabled = existing[idx]!.enabled
    existing[idx] = rule
  } else {
    existing.push(rule)
  }

  ruleError.value = null
  await saveWifi({ rules: existing })
  ruleDialogOpen.value = false
}

onMounted(() => {
  void refreshWifiScene()
})
</script>

<template>
  <div class="sgroup-part" data-testid="wifi-scene-section">
    <SettingsRow
      :title="supportsFullRules ? tr('网络场景自动化') : tr('Wi-Fi 场景自动化')"
      :badge="savedBadge"
      setting="wifi-scene"
      data-testid="wifi-scene-row"
    >
      <template v-if="isIosOnDemand" #description>
        <span :data-testid="wifi.enabled ? 'wifi-scene-ios-note' : undefined">
          {{ tr('iOS 按需连接会在受信任 Wi-Fi 下断开 VPN，离开后自动恢复') }}
        </span>
      </template>
      <Toggle
        :model-value="wifi.enabled"
        :busy="wifiBusy"
        :label="tr('启用场景自动化')"
        data-testid="wifi-scene-toggle"
        @update:model-value="(on) => saveWifi({ enabled: on })"
      />
    </SettingsRow>

    <template v-if="wifi.enabled">
      <p
        v-if="capabilities.limitation_note"
        class="srow srow-info wifi-scene-note muted small"
        role="note"
        data-testid="wifi-scene-limitation"
      >
        <Icon name="info" :size="14" />
        <span>{{ tr(capabilities.limitation_note) }}</span>
      </p>

      <SettingsRow
        v-if="!isIosOnDemand && rules.length <= 1 && (!rules.length || rules[0]?.id === 'legacy-trusted-wifi')"
        :title="tr('接入受信任 Wi-Fi 时的动作')"
        :description="wifi.action === 'direct' ? tr('保持内核运行，离开后恢复原模式') : tr('离开后自动恢复连接')"
        :stacked="compact"
        data-testid="wifi-scene-action-row"
      >
        <Segmented
          :model-value="wifi.action"
          :options="WIFI_ACTIONS"
          size="sm"
          :disabled="wifiBusy"
          :label="tr('接入受信任 Wi-Fi 时的动作')"
          data-testid="wifi-scene-action"
          @update:model-value="changeLegacyAction"
        />
      </SettingsRow>

      <div class="srow srow-form wifi-ssid-block" data-testid="wifi-scene-ssids">
        <div class="wifi-current-bar">
          <p v-if="needsPermission" class="wifi-scene-note warn small" role="status" data-testid="wifi-scene-permission">
            <Icon name="alert" :size="14" />
            <span>{{ wifiPermissionHint }}</span>
          </p>
          <span v-else class="small wifi-current-label" data-testid="wifi-current-ssid">
            <span v-if="wifi.active && (wifi.active_rule_name || wifi.active_ssid)" class="wifi-scene-note ok" role="status" data-testid="wifi-scene-active">
              {{ wifi.active_ssid ? tr('已在 {0} 生效', { 0: wifi.active_ssid }) : tr('已触发规则：{0}', { 0: wifi.active_rule_name! }) }}
            </span>
            <template v-else-if="wifi.current_ssid">
              {{ tr('当前 Wi-Fi：') }} <strong class="mono">{{ wifi.current_ssid }}</strong>
            </template>
            <template v-else-if="networkKindLabel && !isIosOnDemand">
              {{ tr('当前网络：') }} <strong>{{ networkKindLabel }}</strong>
            </template>
            <template v-else-if="isIosOnDemand">
              {{ tr('受信任 Wi-Fi 名称（区分大小写）') }}
            </template>
            <template v-else>
              <span class="muted">{{ tr('当前未检测到 Wi-Fi 名称') }}</span>
            </template>
          </span>
          <div v-if="!isIosOnDemand" class="wifi-current-actions">
            <button
              v-if="wifi.permission === 'denied'"
              type="button"
              class="btn sm"
              :disabled="Boolean(store.busy.wifiScenePermission)"
              data-testid="wifi-scene-request-permission"
              @click="requestWifiPermission"
            >
              <span v-if="store.busy.wifiScenePermission" class="spinner xs" aria-hidden="true" />
              {{ store.isAndroid.value ? tr('申请定位权限') : tr('打开权限设置') }}
            </button>
            <button
              v-else-if="wifi.current_ssid && !currentSsidTrusted"
              type="button"
              class="btn ghost sm"
              :disabled="wifiBusy"
              data-testid="wifi-scene-add-current"
              @click="addCurrentWifiSsid"
            >
              {{ tr('添加当前 Wi-Fi') }}
            </button>
            <button
              type="button"
              class="icon-btn sm"
              :disabled="wifiRefreshing || wifiBusy"
              :title="tr('刷新当前网络状态')"
              :aria-label="tr('刷新当前网络状态')"
              data-testid="wifi-scene-refresh"
              @click="refreshWifiScene"
            >
              <Icon name="refresh" :size="14" :class="{ spin: wifiRefreshing }" />
            </button>
          </div>
        </div>

        <p v-if="isDesktopScene && liveContextSummary" class="muted small mono" data-testid="wifi-live-context">
          {{ tr('实时网络上下文：{0}', { 0: liveContextSummary }) }}
        </p>

        <p v-if="wifi.overridden" class="wifi-scene-note muted small" role="status" data-testid="wifi-scene-overridden">
          {{ tr('已手动切换，离开当前场景前不再自动调整') }}
        </p>

        <!-- Ordered multi-rule list on platforms supporting full scene rules (Desktop & Android) -->
        <div v-if="supportsFullRules" class="scene-rules-wrap" data-testid="wifi-scene-rules">
          <div class="scene-rules-head">
            <span class="small muted">{{ tr('场景规则（按顺序匹配第一条）') }}</span>
            <button
              type="button"
              class="btn sm tonal"
              :disabled="wifiBusy"
              data-testid="wifi-scene-rule-add"
              @click="openNewRule"
            >
              <Icon name="plus" :size="14" />{{ tr('新建规则') }}
            </button>
          </div>
          <ul v-if="rules.length" class="scene-rules-list">
            <li
              v-for="(rule, index) in rules"
              :key="rule.id"
              class="scene-rule-row"
              :class="{ active: wifi.active && wifi.active_rule_id === rule.id, disabled: !rule.enabled }"
              data-testid="wifi-scene-rule-item"
              :data-rule-id="rule.id"
            >
              <Toggle
                :model-value="rule.enabled"
                :disabled="wifiBusy"
                :label="rule.name"
                @update:model-value="(on) => toggleRuleEnabled(rule.id, on)"
              />
              <div class="scene-rule-main">
                <span class="scene-rule-name">
                  {{ rule.name }}
                  <span v-if="wifi.active && wifi.active_rule_id === rule.id" class="scene-rule-live">{{ tr('生效中') }}</span>
                </span>
                <span class="muted small scene-rule-desc">{{ ruleSummary(rule) }}</span>
              </div>
              <div class="scene-rule-actions">
                <button
                  type="button"
                  class="icon-btn xs"
                  :disabled="wifiBusy || index === 0"
                  :title="tr('上移')"
                  :aria-label="tr('上移')"
                  data-testid="wifi-scene-rule-up"
                  @click="moveRule(index, -1)"
                >
                  <Icon name="chevron-up" :size="13" />
                </button>
                <button
                  type="button"
                  class="icon-btn xs"
                  :disabled="wifiBusy || index === rules.length - 1"
                  :title="tr('下移')"
                  :aria-label="tr('下移')"
                  data-testid="wifi-scene-rule-down"
                  @click="moveRule(index, 1)"
                >
                  <Icon name="chevron-down" :size="13" />
                </button>
                <button
                  type="button"
                  class="icon-btn xs"
                  :disabled="wifiBusy"
                  :title="tr('编辑')"
                  :aria-label="tr('编辑')"
                  data-testid="wifi-scene-rule-edit"
                  @click="openEditRule(rule)"
                >
                  <Icon name="edit" :size="13" />
                </button>
                <button
                  type="button"
                  class="icon-btn xs danger-text"
                  :disabled="wifiBusy"
                  :title="tr('删除')"
                  :aria-label="tr('删除')"
                  data-testid="wifi-scene-rule-delete"
                  @click="deleteRule(rule.id)"
                >
                  <Icon name="x" :size="13" />
                </button>
              </div>
            </li>
          </ul>
        </div>

        <!-- Quick trusted Wi-Fi bar (always shown on iOS, and available for fast SSID adding on desktop/Android) -->
        <form class="wifi-ssid-form" @submit.prevent="addTrustedSsid(ssidDraft)">
          <input
            v-model="ssidDraft"
            class="input sm grow"
            spellcheck="false"
            autocomplete="off"
            autocapitalize="off"
            autocorrect="off"
            :placeholder="tr('受信任 Wi-Fi 名称')"
            :aria-label="tr('受信任 Wi-Fi 名称')"
            data-testid="wifi-ssid-input"
          />
          <button
            type="submit"
            class="btn sm"
            :disabled="!ssidDraft.trim() || wifiBusy || wifi.trusted_ssids.includes(ssidDraft.trim())"
            data-testid="wifi-ssid-add"
          >
            {{ tr('添加') }}
          </button>
        </form>

        <div v-if="wifi.trusted_ssids.length" class="wifi-ssid-chips" data-testid="wifi-ssid-list">
          <span
            v-for="ssid in wifi.trusted_ssids"
            :key="ssid"
            class="trusted-ssid"
            :class="{ active: wifi.active_ssid === ssid }"
            data-testid="wifi-ssid-item"
            :data-ssid="ssid"
          >
            <span class="mono">{{ ssid }}</span>
            <button
              type="button"
              class="icon-btn xs"
              :disabled="wifiBusy"
              :title="tr('移除')"
              :aria-label="tr('移除 {0}', { 0: ssid })"
              data-testid="wifi-ssid-remove"
              :data-ssid="ssid"
              @click="removeTrustedSsid(ssid)"
            >
              <Icon name="x" :size="12" />
            </button>
          </span>
        </div>
        <p v-else-if="!rules.length" class="muted small" data-testid="wifi-ssid-empty">{{ tr('添加受信任的网络或新建场景规则后生效') }}</p>
      </div>
    </template>

    <EditorDialog
      :open="ruleDialogOpen"
      :title="editingRuleId ? tr('编辑场景规则') : tr('新建场景规则')"
      :subtitle="tr('按列表顺序匹配，离开匹配网络后恢复进入前状态')"
      wide
      :dirty="ruleDirty"
      :saving="wifiBusy"
      save-testid="wifi-scene-rule-save"
      @save="saveRuleDialog"
      @close="ruleDialogOpen = false"
    >
      <div class="form-stack" data-testid="wifi-scene-rule-dialog">
        <label class="field">
          <span>{{ tr('规则名称') }}</span>
          <input
            v-model="draftName"
            class="input"
            :placeholder="tr('例如：公司网络 / 家庭 Wi-Fi')"
            data-testid="scene-rule-name"
          />
        </label>

        <div class="field">
          <span>{{ tr('触发条件') }}</span>
          <SelectField
            v-if="conditionOptions.length > 4"
            :model-value="draftCondition"
            :options="conditionSelectOptions"
            :sheet="compact"
            :label="tr('触发条件')"
            data-testid="scene-rule-condition"
            @update:model-value="(v) => onChangeDraftCondition(String(v) as SceneConditionKind)"
          />
          <Segmented
            v-else
            :model-value="draftCondition"
            :options="conditionOptions"
            size="sm"
            :label="tr('触发条件')"
            data-testid="scene-rule-condition"
            @update:model-value="onChangeDraftCondition"
          />
        </div>

        <div v-if="isDesktopScene && liveContextItems.length" class="scene-live-ctx small" data-testid="scene-rule-live-context">
          <div class="scene-live-ctx-head">
            <span class="muted">{{ tr('点击下方任意检测项即可精准填入') }}</span>
            <button
              type="button"
              class="icon-btn xs"
              :title="tr('刷新当前网络状态')"
              :aria-label="tr('刷新当前网络状态')"
              data-testid="scene-rule-refresh-ctx"
              @click="refreshNetworkContext"
            >
              <Icon name="refresh" :size="13" />
            </button>
          </div>
          <div class="wifi-ssid-chips">
            <button
              v-for="item in liveContextItems"
              :key="`${item.kind}:${item.value}`"
              type="button"
              class="chip-btn scene-ctx-chip"
              :class="{ active: isLiveItemSelected(item) }"
              :aria-pressed="isLiveItemSelected(item)"
              data-testid="scene-ctx-chip"
              :data-ctx-kind="item.kind"
              :data-ctx-value="item.value"
              @click="applyLiveContextItem(item)"
            >
              <span class="muted">{{ item.label }}</span>
              <span class="mono">{{ item.display }}</span>
            </button>
          </div>
        </div>

        <div v-if="draftCondition === 'wifi_ssid'" class="field">
          <span>{{ tr('匹配 Wi-Fi（SSID）') }}</span>
          <div class="wifi-ssid-form">
            <input
              v-model="draftSsidInput"
              class="input sm grow"
              spellcheck="false"
              :placeholder="tr('输入 Wi-Fi 名称')"
              data-testid="scene-rule-ssid-input"
              @keydown.enter.prevent="addDraftSsid()"
            />
            <button
              v-if="wifi.current_ssid && !draftSsids.includes(wifi.current_ssid)"
              type="button"
              class="btn ghost sm"
              @click="addDraftSsid(wifi.current_ssid)"
            >{{ tr('当前 Wi-Fi') }}</button>
            <button
              type="button"
              class="btn sm"
              :disabled="!draftSsidInput.trim()"
              data-testid="scene-rule-ssid-add"
              @click="addDraftSsid()"
            >{{ tr('添加') }}</button>
          </div>
          <div v-if="draftSsids.length" class="wifi-ssid-chips">
            <span v-for="ssid in draftSsids" :key="ssid" class="trusted-ssid">
              <span class="mono">{{ ssid }}</span>
              <button type="button" class="icon-btn xs" :aria-label="tr('移除 {0}', { 0: ssid })" @click="draftSsids = draftSsids.filter((s) => s !== ssid)">
                <Icon name="x" :size="12" />
              </button>
            </span>
          </div>
        </div>

        <div v-else-if="draftCondition === 'windows_network_category'" class="field" data-testid="scene-rule-win-cat">
          <span>{{ tr('Windows 网络类别') }}</span>
          <div class="wifi-ssid-chips">
            <button
              v-for="cat in WIN_CATEGORIES"
              :key="cat.id"
              type="button"
              class="chip-btn"
              :class="{ active: draftValues.includes(cat.id) }"
              :aria-pressed="draftValues.includes(cat.id)"
              :data-testid="`scene-rule-win-cat-${cat.id}`"
              @click="toggleWinCategory(cat.id)"
            >
              {{ cat.label() }}
            </button>
          </div>
        </div>

        <div v-else-if="conditionNeedsValues(draftCondition)" class="field" data-testid="scene-rule-values">
          <span>{{ conditionLabel(draftCondition) }}</span>
          <Segmented
            v-if="draftCondition === 'interface_name'"
            v-model="draftIfaceMode"
            :options="IFACE_MATCH_MODES"
            size="sm"
            :label="tr('网卡匹配方式')"
            data-testid="scene-rule-iface-mode"
          />
          <div class="wifi-ssid-form">
            <input
              v-model="draftValueInput"
              class="input sm mono grow"
              spellcheck="false"
              :placeholder="valuePlaceholder(draftCondition)"
              data-testid="scene-rule-value-input"
              @keydown.enter.prevent="addDraftValue()"
            />
            <button
              type="button"
              class="btn sm"
              :disabled="!draftValueInput.trim()"
              data-testid="scene-rule-value-add"
              @click="addDraftValue()"
            >{{ tr('添加') }}</button>
          </div>
          <div v-if="draftValues.length" class="wifi-ssid-chips">
            <span v-for="val in draftValues" :key="val" class="trusted-ssid">
              <span class="mono">{{ val }}</span>
              <button type="button" class="icon-btn xs" :aria-label="tr('移除 {0}', { 0: val })" @click="draftValues = draftValues.filter((v) => v !== val)">
                <Icon name="x" :size="12" />
              </button>
            </span>
          </div>
        </div>

        <div v-else-if="draftCondition === 'composite'" class="field" data-testid="scene-rule-composite">
          <div class="scene-rules-head">
            <span>{{ tr('组合子条件') }}</span>
            <Segmented
              :model-value="draftMatchAll ? 'and' : 'or'"
              :options="COMPOSITE_LOGIC"
              size="sm"
              :label="tr('组合逻辑')"
              data-testid="scene-rule-composite-logic"
              @update:model-value="(v) => { draftMatchAll = v === 'and' }"
            />
          </div>
          <div class="wifi-ssid-form">
            <SelectField
              :model-value="draftSubKind"
              :options="subConditionSelectOptions"
              :sheet="compact"
              size="sm"
              :label="tr('子条件类型')"
              data-testid="scene-rule-sub-kind"
              @update:model-value="(v) => { draftSubKind = String(v) as SceneConditionKind }"
            />
            <Segmented
              v-if="draftSubKind === 'interface_name'"
              v-model="draftSubIfaceMode"
              :options="IFACE_MATCH_MODES"
              size="sm"
              :label="tr('网卡匹配方式')"
              data-testid="scene-rule-sub-iface-mode"
            />
            <input
              v-if="draftSubKind === 'wifi_ssid' || conditionNeedsValues(draftSubKind)"
              v-model="draftSubValue"
              class="input sm mono grow"
              spellcheck="false"
              :placeholder="draftSubKind === 'windows_network_category' ? 'public, private, domain' : valuePlaceholder(draftSubKind) || tr('逗号分隔多个值')"
              data-testid="scene-rule-sub-value"
              @keydown.enter.prevent="addDraftSubCondition"
            />
            <button
              type="button"
              class="btn sm"
              data-testid="scene-rule-sub-add"
              @click="addDraftSubCondition"
            >{{ tr('添加') }}</button>
          </div>
          <div v-if="draftSubConditions.length" class="wifi-ssid-chips">
            <span v-for="(sub, idx) in draftSubConditions" :key="`${sub.kind}-${idx}`" class="trusted-ssid">
              <span class="small">{{ conditionValuesSummary(sub.kind, sub.values, sub.interface_match_mode) }}</span>
              <button type="button" class="icon-btn xs" :aria-label="tr('删除')" @click="draftSubConditions.splice(idx, 1)">
                <Icon name="x" :size="12" />
              </button>
            </span>
          </div>
        </div>

        <div class="scene-rule-toggle-row">
          <div class="grow">
            <div class="small strong">{{ tr('断开代理连接') }}</div>
            <div class="muted small">{{ tr('触发时暂停接管，离开后自动重连') }}</div>
          </div>
          <Toggle
            :model-value="draftDisconnect"
            :label="tr('断开代理连接')"
            data-testid="scene-rule-disconnect"
            @update:model-value="(on) => { draftDisconnect = on; ruleError = null }"
          />
        </div>

        <template v-if="!draftDisconnect">
          <label class="field">
            <span>{{ tr('切换配置（可选）') }}</span>
            <SelectField
              :model-value="draftProfileId"
              :options="profileOptions"
              :sheet="compact"
              :label="tr('切换配置')"
              data-testid="scene-rule-profile"
              @update:model-value="(v) => { draftProfileId = String(v); ruleError = null }"
            />
          </label>

          <label class="field">
            <span>{{ tr('切换出站模式（可选）') }}</span>
            <SelectField
              :model-value="draftMode"
              :options="modeOptions"
              :sheet="compact"
              :label="tr('切换出站模式')"
              data-testid="scene-rule-mode"
              @update:model-value="(v) => { draftMode = String(v) as '' | Mode; ruleError = null }"
            />
          </label>

          <div v-if="manualGroups.length" class="field">
            <span>{{ tr('指定代理组节点（可选）') }}</span>
            <div class="wifi-ssid-form">
              <SelectField
                :model-value="draftNewGroup"
                :options="groupOptions"
                :sheet="compact"
                size="sm"
                :label="tr('代理组')"
                @update:model-value="(v) => { draftNewGroup = String(v); draftNewNode = '' }"
              />
              <SelectField
                v-if="draftNewGroup"
                :model-value="draftNewNode"
                :options="[{ value: '', label: tr('选择节点') }, ...nodesForDraftGroup]"
                :sheet="compact"
                size="sm"
                :label="tr('目标节点')"
                @update:model-value="(v) => { draftNewNode = String(v) }"
              />
              <button
                type="button"
                class="btn sm"
                :disabled="!draftNewGroup || !draftNewNode"
                @click="addDraftNodeSelection"
              >{{ tr('添加') }}</button>
            </div>
            <div v-if="draftNodeSelections.length" class="wifi-ssid-chips">
              <span v-for="sel in draftNodeSelections" :key="sel.group" class="trusted-ssid">
                <span class="small">{{ sel.group }} → {{ sel.node }}</span>
                <button
                  type="button"
                  class="icon-btn xs"
                  :aria-label="tr('移除 {0}', { 0: sel.group })"
                  @click="draftNodeSelections = draftNodeSelections.filter((s) => s.group !== sel.group)"
                >
                  <Icon name="x" :size="12" />
                </button>
              </span>
            </div>
          </div>
        </template>

        <p v-if="ruleError" class="field-error small" role="alert" data-testid="scene-rule-error">
          <Icon name="alert" :size="13" /><span>{{ ruleError }}</span>
        </p>
      </div>
    </EditorDialog>
  </div>
</template>

<style scoped>
.wifi-scene-note {
  display: inline-flex;
  align-items: flex-start;
  gap: 6px;
  margin: 0;
}
.wifi-scene-note > svg {
  flex: none;
  margin-top: 2px;
}
.wifi-scene-note.ok {
  color: var(--good-ink);
}
.wifi-scene-note.warn {
  flex: 1 1 220px;
  color: var(--fair-ink);
}
.wifi-ssid-block {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 12px;
  padding-top: 8px;
}
.wifi-current-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.wifi-current-label {
  min-width: 0;
  overflow-wrap: anywhere;
}
.wifi-current-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-left: auto;
}
.scene-rules-wrap {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.scene-rules-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.scene-rules-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.scene-rule-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 0;
}
.scene-rule-row + .scene-rule-row {
  border-top: 1px solid var(--separator);
}
.scene-rule-row.disabled {
  opacity: 0.6;
}
.scene-rule-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}
.scene-rule-name {
  font-size: var(--text-md);
  font-weight: 560;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.scene-rule-live {
  font-size: var(--text-xs);
  color: var(--good-ink);
  font-weight: 600;
}
.scene-rule-desc {
  overflow-wrap: anywhere;
}
.scene-rule-actions {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  flex: none;
}
.scene-rule-toggle-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 4px 0;
}
.scene-live-ctx {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  background: var(--sunken);
}
.scene-live-ctx-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.scene-ctx-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.wifi-ssid-form {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.wifi-ssid-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.trusted-ssid {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding-left: 10px;
  max-width: 100%;
  overflow-wrap: anywhere;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  color: var(--text);
  font-size: var(--text-sm);
}
.trusted-ssid.active {
  background: var(--accent-soft);
  color: var(--accent-ink);
}
.trusted-ssid .icon-btn {
  flex: none;
}
.settings-phone .wifi-current-actions button,
.settings-phone .wifi-ssid-form > *,
.settings-phone .trusted-ssid .icon-btn {
  min-height: var(--touch-min);
}
.settings-phone .trusted-ssid .icon-btn,
.settings-phone .wifi-current-actions .icon-btn {
  min-width: var(--touch-min);
}
</style>
