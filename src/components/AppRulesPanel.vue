<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { locale, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  defaultAppRule,
  defaultSplitLaneRule,
  type ActiveRuntimeInstance,
  type AppRoutingConfig,
  type AppRule,
  type AppRuleAction,
  type AppRuleTargetType,
  type DefaultAppPolicy,
  type DesktopInstalledApp,
  type DesktopProcessEntry,
  type LanBypassWhitelistEntry,
  type RuntimeFilterLogic,
  type SplitLaneAction,
  type SplitLanePreset,
  type SplitLaneRule,
  type StaticAppProxy,
} from '../lib/types'
import Icon from './Icon.vue'
import Menu, { type MenuItem } from './Menu.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField, { type SelectOption } from './SelectField.vue'
import Toggle from './Toggle.vue'

const props = withDefaults(defineProps<{ compact?: boolean }>(), { compact: false })
const store = useStore()

const snap = computed(() => store.snapshot.value)
const config = computed(() => store.appRouting.value)
const degradations = computed(() => store.appRuleDegradations.value)
const presets = computed(() => store.splitLanePresets.value)
const busy = computed(() => Boolean(store.busy.appRouting))
const isRust = computed(() => snap.value.engine === 'rust')
const isWindows = computed(() => store.isWindows.value)
const isMobile = computed(() => store.isAndroid.value || store.isIos.value)
const isSandboxPacketTunnel = computed(() => snap.value.packet_tunnel && store.isMac.value)

const visibleGroups = computed(() =>
  store.nodeCatalog.value.filter((g) => !g.hidden && g.name !== 'GLOBAL'),
)
const allNodeItems = computed(() => {
  const seen = new Set<string>()
  const out: { name: string; group: string; nodeType: string }[] = []
  for (const g of store.nodeCatalog.value) {
    for (const n of g.nodes) {
      if (n.name && !seen.has(n.name)) {
        seen.add(n.name)
        out.push({ name: n.name, group: g.name, nodeType: n.node_type })
      }
    }
  }
  return out
})
const customNodeNames = computed(() =>
  store.customNodes.value.nodes.filter((n) => n.enabled).map((n) => n.name),
)
const staticProxyNames = computed(() =>
  (config.value.static_proxies ?? []).map((sp) => sp.name).filter(Boolean),
)

const query = ref('')
const editorAdvancedOpen = ref(false)
const globalMenuOpen = ref(false)
const globalMenuAnchor = ref<HTMLElement | null>(null)
const openRowMenuId = ref<string | null>(null)
const openRowMenuAnchor = ref<HTMLElement | null>(null)

const ACTION_OPTIONS = computed(() => [
  { id: 'proxy' as AppRuleAction, label: tr('代理') },
  { id: 'direct' as AppRuleAction, label: tr('直连') },
  { id: 'block' as AppRuleAction, label: tr('阻止') },
])

const INLINE_ACTION_OPTIONS = computed<SelectOption[]>(() => [
  { value: 'proxy', label: tr('代理') },
  { value: 'direct', label: tr('直连') },
  { value: 'block', label: tr('阻止') },
])

const DEFAULT_POLICY_OPTIONS = computed<SelectOption[]>(() => [
  { value: 'direct', label: tr('默认直连') },
  { value: 'proxy', label: tr('默认代理') },
  { value: 'block', label: tr('默认阻止') },
])

const TARGET_TYPE_OPTIONS = computed<SelectOption[]>(() => [
  { value: 'default', label: tr('跟随默认分流') },
  { value: 'group', label: tr('指定策略组') },
  { value: 'node', label: tr('指定具体节点') },
  { value: 'custom_node', label: tr('自建节点') },
  { value: 'static_node', label: tr('跨订阅静态节点') },
])

const FILTER_LOGIC_OPTIONS = computed(() => [
  { id: 'and' as RuntimeFilterLogic, label: tr('同时满足 (AND)') },
  { id: 'or' as RuntimeFilterLogic, label: tr('满足任一 (OR)') },
])

const QUIC_POLICY_OPTIONS = computed<SelectOption[]>(() => [
  { value: 'default', label: tr('跟随全局默认') },
  { value: 'allow', label: tr('允许 QUIC 走代理') },
  { value: 'block', label: tr('阻断 QUIC 回退 TCP') },
])

const LANE_ACTION_OPTIONS = computed<SelectOption[]>(() => [
  { value: 'direct', label: tr('受控直连') },
  { value: 'default_rules', label: tr('跟随默认分流') },
  { value: 'target', label: tr('指定备用目标') },
  { value: 'block', label: tr('阻止') },
])

const globalMenuItems = computed<MenuItem[]>(() => [
  {
    id: 'custom-new',
    label: tr('自定义新建'),
    icon: 'edit',
    testId: 'app-rules-add',
  },
  {
    id: 'drop-quic',
    label: tr('代理应用默认阻断 QUIC'),
    checked: config.value.drop_quic_by_default,
    divider: true,
    testId: 'app-rules-drop-quic',
  },
  {
    id: 'lan-whitelist',
    label: tr('内网 / NAS 直连白名单'),
    icon: 'shield',
    badge: config.value.lan_bypass_whitelist.length || undefined,
    testId: 'app-rules-lan-whitelist-btn',
  },
  {
    id: 'static-proxies',
    label: tr('跨订阅静态节点'),
    icon: 'pin',
    badge: (config.value.static_proxies ?? []).length || undefined,
    testId: 'app-rules-static-proxies-btn',
  },
])

function onGlobalMenuSelect(item: MenuItem) {
  globalMenuOpen.value = false
  if (item.id === 'custom-new') openCreateRule()
  else if (item.id === 'drop-quic') void toggleDropQuic(!config.value.drop_quic_by_default)
  else if (item.id === 'lan-whitelist') openLanWhitelist()
  else if (item.id === 'static-proxies') openStaticProxies()
}

function rowMenuItems(rule: AppRule): MenuItem[] {
  return [
    {
      id: 'edit',
      label: tr('编辑'),
      icon: 'edit',
      testId: `app-rule-edit-${rule.id}`,
    },
    {
      id: 'delete',
      label: tr('删除'),
      icon: 'trash',
      danger: true,
      divider: true,
      testId: `app-rule-delete-${rule.id}`,
    },
  ]
}

function toggleRowMenu(ruleId: string, event: MouseEvent) {
  if (openRowMenuId.value === ruleId) {
    closeRowMenu()
    return
  }
  const el = event.currentTarget instanceof HTMLElement ? event.currentTarget.closest<HTMLElement>('.menu-anchor') : null
  openRowMenuAnchor.value = el
  openRowMenuId.value = ruleId
}

function closeRowMenu() {
  openRowMenuId.value = null
  openRowMenuAnchor.value = null
}

function onRowMenuSelect(rule: AppRule, item: MenuItem) {
  closeRowMenu()
  if (item.id === 'edit') openEditRule(rule)
  else if (item.id === 'delete') void removeRule(rule.id)
}

function appInitial(name: string): string {
  const trimmed = name.trim()
  if (!trimmed) return 'A'
  return trimmed.slice(0, 1).toUpperCase()
}

function shortPathLabel(raw?: string | null): string {
  if (!raw) return ''
  const normalized = raw.replace(/\\/g, '/')
  const parts = normalized.split('/').filter(Boolean)
  if (parts.length <= 2) return raw
  return `${parts[parts.length - 2]}/${parts[parts.length - 1]}`
}

function ruleIcon(rule: AppRule): string | null {
  return store.resolveDesktopAppIcon({
    processNames: rule.process_names,
    processPaths: rule.process_paths,
    msixPackageFamilies: rule.msix_package_families,
  })
}

function processIcon(proc: DesktopProcessEntry): string | null {
  return store.resolveDesktopAppIcon({
    processName: proc.name,
    processPath: proc.path,
    packageFamily: proc.msix_package_family,
  })
}

function ruleExtrasSummary(rule: AppRule): string {
  const parts: string[] = []
  if (rule.split_lanes.length) parts.push(tr('{0} 条副通道', { 0: rule.split_lanes.length }))
  if (rule.cmdline_patterns.length || rule.cwd_prefixes.length) parts.push(tr('命令行/目录过滤'))
  if (rule.kill_switch && isWindows.value) parts.push(tr('持久化网络锁'))
  if (rule.allow_quic === true) parts.push(tr('允许 QUIC'))
  return parts.join(' · ')
}

function matchSummary(rule: AppRule): string {
  const parts: string[] = []
  if (rule.process_names.length) parts.push(rule.process_names.slice(0, 2).join(', '))
  if (rule.msix_package_families.length) parts.push(`MSIX: ${rule.msix_package_families[0]}`)
  if (rule.process_paths.length && !rule.process_names.length) {
    parts.push(shortPathLabel(rule.process_paths[0]))
  }
  if (rule.dir_prefixes.length) parts.push(`${tr('目录')}: ${shortPathLabel(rule.dir_prefixes[0])}`)
  return parts.join(' · ') || rule.id
}

function encodeTarget(targetType: AppRuleTargetType, target?: string | null): string {
  if (targetType === 'default' || !target?.trim()) return 'default:'
  return `${targetType}:${target.trim()}`
}

function decodeTarget(encoded: string): { target_type: AppRuleTargetType; target: string | null } {
  const idx = encoded.indexOf(':')
  if (idx <= 0) return { target_type: 'default', target: null }
  const type = encoded.slice(0, idx) as AppRuleTargetType
  const val = encoded.slice(idx + 1).trim()
  if (type === 'default' || !val) return { target_type: 'default', target: null }
  return { target_type: type, target: val }
}

const sharedTargetOptions = computed<SelectOption[]>(() => {
  const out: SelectOption[] = [
    { value: 'default:', label: tr('跟随默认分流') },
  ]
  for (const g of visibleGroups.value) {
    out.push({
      value: `group:${g.name}`,
      label: g.name,
      hint: tr('策略组'),
      groupName: g.name,
      groupIcon: g.icon,
      groupType: g.kind,
    })
  }
  for (const name of staticProxyNames.value) {
    out.push({
      value: `static_node:${name}`,
      label: name,
      hint: tr('静态节点'),
      icon: 'pin',
    })
  }
  for (const name of customNodeNames.value) {
    out.push({
      value: `custom_node:${name}`,
      label: name,
      hint: tr('自建节点'),
    })
  }
  for (const item of allNodeItems.value) {
    out.push({
      value: `node:${item.name}`,
      label: item.name,
      hint: item.nodeType || tr('节点'),
    })
  }
  return out
})

function inlineTargetOptionsFor(rule: AppRule): SelectOption[] {
  const currentVal = encodeTarget(rule.target_type, rule.target)
  const base = sharedTargetOptions.value
  if (currentVal === 'default:' || base.some((opt) => opt.value === currentVal)) {
    return base
  }
  return [
    ...base,
    {
      value: currentVal,
      label: rule.target?.trim() || currentVal,
      hint: tr('未找到'),
    },
  ]
}

const defaultTargetOptions = computed<SelectOption[]>(() => {
  const out: SelectOption[] = [
    { value: '', label: tr('默认分流') },
  ]
  const seen = new Set<string>([''])
  for (const g of visibleGroups.value) {
    if (!seen.has(g.name)) {
      seen.add(g.name)
      out.push({
        value: g.name,
        label: g.name,
        hint: tr('策略组'),
        groupName: g.name,
        groupIcon: g.icon,
        groupType: g.kind,
      })
    }
  }
  for (const name of staticProxyNames.value) {
    if (!seen.has(name)) {
      seen.add(name)
      out.push({ value: name, label: name, hint: tr('静态节点'), icon: 'pin' })
    }
  }
  for (const item of allNodeItems.value) {
    if (!seen.has(item.name)) {
      seen.add(item.name)
      out.push({ value: item.name, label: item.name, hint: item.nodeType || tr('节点') })
    }
  }
  const cur = config.value.default_target?.trim() ?? ''
  if (cur && !seen.has(cur)) {
    out.push({ value: cur, label: cur, hint: tr('未找到') })
  }
  return out
})

const filteredRules = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return config.value.rules
  return config.value.rules.filter((rule) => {
    const haystack = [
      rule.name,
      rule.target ?? '',
      rule.note ?? '',
      ...rule.process_names,
      ...rule.process_paths,
      ...rule.dir_prefixes,
      ...rule.msix_package_families,
      ...rule.cmdline_patterns,
      ...rule.cwd_prefixes,
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(q)
  })
})

const installedApps = ref<DesktopInstalledApp[]>([])
const runningProcesses = ref<DesktopProcessEntry[]>([])

const quickStartApps = computed(() =>
  installedApps.value.filter((app) => !app.protected).slice(0, 6),
)

async function loadInstalledAppsForIcons() {
  if (isMobile.value || isSandboxPacketTunnel.value) return
  try {
    const res = await store.listDesktopInstalledApps(false)
    if (res.supported) {
      installedApps.value = res.apps
    }
  } catch {
    // Best-effort icon & quick-start preload.
  }
}

onMounted(() => {
  void store.refreshAppRouting()
  void loadInstalledAppsForIcons()
})

function cloneConfig(): AppRoutingConfig {
  return JSON.parse(JSON.stringify(config.value)) as AppRoutingConfig
}

async function saveConfig(next: AppRoutingConfig): Promise<boolean> {
  const res = await store.setAppRouting(next)
  return Boolean(res)
}

async function toggleMaster(enabled: boolean) {
  const next = cloneConfig()
  next.enabled = enabled
  await saveConfig(next)
}

async function changeDefaultPolicy(policy: DefaultAppPolicy) {
  const next = cloneConfig()
  next.default_policy = policy
  if (policy !== 'proxy') next.default_target = null
  await saveConfig(next)
}

async function changeDefaultTarget(target: string) {
  const next = cloneConfig()
  next.default_target = target.trim() || null
  await saveConfig(next)
}

async function toggleDropQuic(drop: boolean) {
  const next = cloneConfig()
  next.drop_quic_by_default = drop
  await saveConfig(next)
}

async function toggleRuleEnabled(ruleId: string, enabled: boolean) {
  const next = cloneConfig()
  const target = next.rules.find((r) => r.id === ruleId)
  if (!target) return
  target.enabled = enabled
  await saveConfig(next)
}

async function inlineChangeAction(rule: AppRule, nextAction: AppRuleAction) {
  if (rule.action === nextAction) return
  const next = cloneConfig()
  const target = next.rules.find((r) => r.id === rule.id)
  if (!target) return
  target.action = nextAction
  if (nextAction !== 'proxy') {
    target.target_type = 'default'
    target.target = null
  }
  if (nextAction === 'direct') {
    target.kill_switch = false
  }
  await saveConfig(next)
}

async function inlineChangeTarget(rule: AppRule, encoded: string) {
  const decoded = decodeTarget(encoded)
  if (rule.target_type === decoded.target_type && (rule.target ?? null) === decoded.target) return
  const next = cloneConfig()
  const target = next.rules.find((r) => r.id === rule.id)
  if (!target) return
  target.target_type = decoded.target_type
  target.target = decoded.target
  if ((decoded.target ?? '').toUpperCase() === 'DIRECT') {
    target.kill_switch = false
  }
  await saveConfig(next)
}

async function removeRule(ruleId: string) {
  const next = cloneConfig()
  next.rules = next.rules.filter((r) => r.id !== ruleId)
  await saveConfig(next)
}

async function quickAddInstalledApp(app: DesktopInstalledApp) {
  if (app.protected || busy.value) return
  const next = cloneConfig()
  next.enabled = true
  const built = defaultAppRule({
    id: `app-rule-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    name: app.name || app.process_name,
    action: 'proxy',
    target_type: 'default',
    target: null,
    process_names: app.process_name ? [app.process_name] : [],
    process_paths: app.path ? [app.path] : [],
    msix_package_families: app.package_family ? [app.package_family] : [],
  })
  next.rules.push(built)
  await saveConfig(next)
}

function presetLabel(id: string): string {
  const item = presets.value.find((p) => p.id === id)
  if (!item) return id
  return locale.value === 'en' ? item.name_en : item.name_zh
}

function presetDesc(id: string): string {
  const item = presets.value.find((p) => p.id === id)
  if (!item) return ''
  return locale.value === 'en' ? item.description_en : item.description_zh
}

// ── Global LAN/NAS Bypass Whitelist Modal ──
const lanModalOpen = ref(false)
const lanDraft = ref<LanBypassWhitelistEntry[]>([])
const newLanCidr = ref('')
const newLanPorts = ref('')
const newLanNote = ref('')
const lanError = ref<string | null>(null)

function openLanWhitelist() {
  lanError.value = null
  lanDraft.value = config.value.lan_bypass_whitelist.map((entry) => ({
    cidr: entry.cidr,
    ports: entry.ports ? [...entry.ports] : [],
    note: entry.note ?? '',
  }))
  newLanCidr.value = ''
  newLanPorts.value = ''
  newLanNote.value = ''
  lanModalOpen.value = true
}

function addLanEntry() {
  lanError.value = null
  const cidr = newLanCidr.value.trim()
  if (!cidr) {
    lanError.value = tr('请输入内网 IP 或 CIDR')
    return
  }
  if (lanDraft.value.length >= 32) {
    lanError.value = tr('全局内网/NAS 直连白名单最多支持 32 条')
    return
  }
  const ports = newLanPorts.value
    .split(/[\s,，;；]+/)
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
  if (ports.includes(53) || ports.includes(853)) {
    lanError.value = tr('安全红线：禁止放行 DNS 端口 53 / 853')
    return
  }
  lanDraft.value.push({
    cidr,
    ...(ports.length ? { ports: [...new Set(ports)] } : {}),
    ...(newLanNote.value.trim() ? { note: newLanNote.value.trim() } : {}),
  })
  newLanCidr.value = ''
  newLanPorts.value = ''
  newLanNote.value = ''
}

function removeLanEntry(idx: number) {
  lanDraft.value.splice(idx, 1)
}

async function saveLanWhitelist() {
  lanError.value = null
  const next = cloneConfig()
  next.lan_bypass_whitelist = lanDraft.value.map((e) => ({ ...e }))
  const ok = await saveConfig(next)
  if (ok) lanModalOpen.value = false
  else lanError.value = store.lastRunError.value ?? tr('保存失败')
}

// ── Cross-Subscription Static Proxies Modal (R3) ──
const staticModalOpen = ref(false)
const staticDraft = ref<StaticAppProxy[]>([])
const editingStaticIndex = ref<number | null>(null)
const staticError = ref<string | null>(null)
const staticYamlOpen = ref(false)
const pinNodeName = ref('')
const pinAlias = ref('')
const staticForm = reactive({
  id: '',
  name: '',
  source_profile: '',
  raw_yaml: '',
})

const pinNodeOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const out: SelectOption[] = []
  for (const item of allNodeItems.value) {
    if (!seen.has(item.name)) {
      seen.add(item.name)
      out.push({
        value: item.name,
        label: item.name,
        hint: item.nodeType || item.group,
      })
    }
  }
  for (const name of customNodeNames.value) {
    if (!seen.has(name)) {
      seen.add(name)
      out.push({ value: name, label: name, hint: tr('自建节点') })
    }
  }
  return out
})

function resetStaticForm() {
  editingStaticIndex.value = null
  staticForm.id = ''
  staticForm.name = ''
  staticForm.source_profile = store.current.value?.name ?? ''
  staticForm.raw_yaml = ''
}

const STATIC_YAML_SENSITIVE_KEYS = new Set([
  'password',
  'uuid',
  'token',
  'auth',
  'auth-key',
  'auth_key',
  'auth-str',
  'auth_str',
  'obfs-password',
  'obfs_password',
  'private-key',
  'private_key',
  'preshared-key',
  'preshared_key',
  'pre-shared-key',
  'pre_shared_key',
  'psk',
  'secret',
  'secret-key',
  'secret_key',
  'authorization',
  'short-id',
  'short_id',
  'public-key',
  'public_key',
  'pbk',
  'sid',
  'pass',
  'key',
  'username',
  'user',
  'access-key',
  'access_key',
  'api-key',
  'api_key',
])

function stripYamlScalarQuotes(raw: string): string {
  const trimmed = raw.trim()
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1).trim()
  }
  return trimmed.replace(/\s+#.*$/, '').trim()
}

function maskStaticYamlSecrets(rawYaml: string): string {
  let maskBlockIndent: number | null = null
  const maskedLines = rawYaml.split(/\r?\n/).map((line) => {
    const trimmed = line.trim()
    const indent = line.length - line.trimStart().length

    if (maskBlockIndent !== null) {
      if (trimmed.length === 0) return line
      if (indent > maskBlockIndent) {
        const prefixMatch = line.match(/^(\s*(?:-\s+)?)/)
        return `${prefixMatch ? prefixMatch[1] : ''}••••••••`
      }
      maskBlockIndent = null
    }

    const kvMatch = line.match(/^(\s*(?:-\s+)?)(['"]?)([A-Za-z0-9_.-]+)\2(\s*:\s*)(.*)$/)
    if (kvMatch) {
      const [, lead, quote, key, sep, valPart] = kvMatch
      const keyLower = key!.toLowerCase()
      const valTrimmed = valPart!.trim()
      if (STATIC_YAML_SENSITIVE_KEYS.has(keyLower)) {
        if (valTrimmed.length === 0 || /^[|>][+-]?\d*$/.test(valTrimmed)) {
          maskBlockIndent = indent
          return `${lead}${quote}${key}${quote}${sep}••••••••`
        }
        if (!valTrimmed.startsWith('{') && !valTrimmed.startsWith('[')) {
          return `${lead}${quote}${key}${quote}${sep}••••••••`
        }
      }
    }

    let out = line
    if (out.includes('{') || out.includes(',')) {
      out = out.replace(
        /([{,]\s*)(['"]?)([A-Za-z0-9_.-]+)\2(\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,}\]]+)/g,
        (full, lead: string, quote: string, key: string, sep: string, val: string) => {
          if (!STATIC_YAML_SENSITIVE_KEYS.has(key.toLowerCase())) return full
          if (!val.trim()) return full
          return `${lead}${quote}${key}${quote}${sep}••••••••`
        },
      )
    }
    return out
  })

  return maskedLines
    .join(' ')
    .replace(/tskey-[A-Za-z0-9_-]+/gi, '••••••••')
    .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s@]+)@/g, '$1••••••••@')
    .replace(/\s+/g, ' ')
    .trim()
}

function summarizeStaticProxyYaml(rawYaml: string): string {
  let type = ''
  let server = ''
  let port = ''

  for (const line of rawYaml.split(/\r?\n/)) {
    const trimmed = line.trim().replace(/^-\s+/, '')
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('{')) continue
    const match = trimmed.match(/^(['"]?)([A-Za-z0-9_.-]+)\1\s*:\s*(.+)$/)
    if (!match) continue
    const key = match[2]!.toLowerCase()
    const val = stripYamlScalarQuotes(match[3]!)
    if (!val || val.startsWith('{') || val.startsWith('[')) continue
    if (key === 'type' && !type) type = val
    else if (key === 'server' && !server) server = val
    else if (key === 'port' && !port) port = val
    if (type && server && port) break
  }

  if (!type || !server || !port) {
    const flowRe = /(?:^|[{,\s])(['"]?)(type|server|port)\1\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,}\]\r\n]+)/gi
    let m: RegExpExecArray | null
    while ((m = flowRe.exec(rawYaml)) !== null) {
      const key = m[2]!.toLowerCase()
      const val = stripYamlScalarQuotes(m[3]!)
      if (!val) continue
      if (key === 'type' && !type) type = val
      else if (key === 'server' && !server) server = val
      else if (key === 'port' && !port) port = val
    }
  }

  const safeServer = server
    .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s@]+)@/g, '$1••••••••@')
    .replace(/^[^@\s]+@/, '••••••••@')
  const formattedHost =
    safeServer.includes(':') && !safeServer.startsWith('[') ? `[${safeServer}]` : safeServer
  const endpoint = safeServer ? (port ? `${formattedHost}:${port}` : formattedHost) : ''
  const parts = [type ? type.toUpperCase() : '', endpoint].filter(Boolean)
  if (parts.length > 0) {
    return parts.join(' · ')
  }

  return maskStaticYamlSecrets(rawYaml).slice(0, 120)
}

function syncStaticDraftFromConfig() {
  staticDraft.value = (config.value.static_proxies ?? []).map((sp) => ({
    id: sp.id,
    name: sp.name,
    source_profile: sp.source_profile ?? '',
    raw_yaml: sp.raw_yaml,
  }))
}

function openStaticProxies() {
  staticError.value = null
  syncStaticDraftFromConfig()
  resetStaticForm()
  staticYamlOpen.value = pinNodeOptions.value.length === 0
  pinAlias.value = ''
  pinNodeName.value = pinNodeOptions.value[0]?.value ? String(pinNodeOptions.value[0].value) : ''
  staticModalOpen.value = true
}

async function pinSelectedNode() {
  staticError.value = null
  const nodeName = pinNodeName.value.trim()
  if (!nodeName) return
  const alias = pinAlias.value.trim() || null
  const desiredName = alias || nodeName
  if (staticDraft.value.length >= 64) {
    staticError.value = tr('跨订阅静态节点最多支持 64 个')
    return
  }
  if (
    staticDraft.value.some(
      (sp) => sp.name.trim().toLowerCase() === desiredName.toLowerCase(),
    )
  ) {
    staticError.value = tr('静态节点名称「{0}」已存在', { 0: desiredName })
    return
  }
  const beforeIds = new Set((config.value.static_proxies ?? []).map((sp) => sp.id))
  const res = await store.snapshotStaticAppProxy(nodeName, alias, store.current.value?.name ?? null)
  if (!res) {
    staticError.value = store.lastRunError.value ?? tr('保存失败')
    return
  }
  const afterList = res.settings?.app_routing?.static_proxies ?? config.value.static_proxies ?? []
  const added =
    afterList.find((sp) => !beforeIds.has(sp.id)) ??
    afterList.find((sp) => sp.name.trim().toLowerCase() === desiredName.toLowerCase()) ??
    afterList.at(-1)
  if (added) {
    const cloned: StaticAppProxy = {
      id: added.id,
      name: added.name,
      source_profile: added.source_profile ?? '',
      raw_yaml: added.raw_yaml,
    }
    const existingIdx = staticDraft.value.findIndex(
      (sp) => sp.id === cloned.id || sp.name.trim().toLowerCase() === cloned.name.trim().toLowerCase(),
    )
    if (existingIdx >= 0) {
      staticDraft.value.splice(existingIdx, 1, cloned)
      if (editingStaticIndex.value === existingIdx) resetStaticForm()
    } else {
      staticDraft.value.push(cloned)
    }
  }
  const pinnedName = added?.name || desiredName
  pinAlias.value = ''
  if (editorOpen.value && form.target_type === 'static_node' && !form.target.trim()) {
    form.target = pinnedName
  }
}

function startEditStaticProxy(idx: number) {
  const item = staticDraft.value[idx]
  if (!item) return
  staticError.value = null
  editingStaticIndex.value = idx
  staticForm.id = item.id
  staticForm.name = item.name
  staticForm.source_profile = item.source_profile ?? ''
  staticForm.raw_yaml = item.raw_yaml
  staticYamlOpen.value = true
}

function commitStaticProxy() {
  staticError.value = null
  const name = staticForm.name.trim()
  const rawYaml = staticForm.raw_yaml.trim()
  if (!name) {
    staticError.value = tr('静态节点名称不能为空')
    return
  }
  if (!rawYaml) {
    staticError.value = tr('请输入单节点 Clash YAML 定义')
    return
  }
  const dupIdx = staticDraft.value.findIndex(
    (item, idx) => item.name.trim().toLowerCase() === name.toLowerCase() && idx !== editingStaticIndex.value,
  )
  if (dupIdx >= 0) {
    staticError.value = tr('静态节点名称「{0}」已存在', { 0: name })
    return
  }
  if (editingStaticIndex.value === null && staticDraft.value.length >= 64) {
    staticError.value = tr('跨订阅静态节点最多支持 64 个')
    return
  }
  const built: StaticAppProxy = {
    id: staticForm.id || `static-${Date.now().toString(36)}`,
    name,
    ...(staticForm.source_profile.trim() ? { source_profile: staticForm.source_profile.trim() } : {}),
    raw_yaml: rawYaml,
  }
  if (editingStaticIndex.value !== null && editingStaticIndex.value >= 0) {
    staticDraft.value.splice(editingStaticIndex.value, 1, built)
  } else {
    staticDraft.value.push(built)
  }
  resetStaticForm()
}

function removeStaticProxy(idx: number) {
  staticDraft.value.splice(idx, 1)
  if (editingStaticIndex.value === idx) {
    resetStaticForm()
  } else if (editingStaticIndex.value !== null && editingStaticIndex.value > idx) {
    editingStaticIndex.value -= 1
  }
}

async function saveStaticProxies() {
  staticError.value = null
  if (staticForm.name.trim() || staticForm.raw_yaml.trim()) {
    commitStaticProxy()
    if (staticError.value) return
  }
  const next = cloneConfig()
  next.static_proxies = staticDraft.value.map((sp) => ({ ...sp }))
  const ok = await saveConfig(next)
  if (ok) {
    if (
      editorOpen.value &&
      form.target_type === 'static_node' &&
      !next.static_proxies.some((sp) => sp.name === form.target.trim())
    ) {
      form.target = next.static_proxies.at(-1)?.name ?? ''
    }
    staticModalOpen.value = false
  } else {
    staticError.value = store.lastRunError.value ?? tr('保存失败')
  }
}

// ── Rule Editor Modal ──
const editorOpen = ref(false)
const editingRuleId = ref<string | null>(null)
const editorError = ref<string | null>(null)
const resolvePathInput = ref('')
const resolvingPath = ref(false)
const previewPresetId = ref<string | null>(null)

const form = reactive({
  id: '',
  name: '',
  enabled: true,
  action: 'proxy' as AppRuleAction,
  target_type: 'default' as AppRuleTargetType,
  target: '',
  fail_closed: false,
  kill_switch: false,
  processNamesText: '',
  processPathsText: '',
  dirPrefixesText: '',
  msixFamiliesText: '',
  cmdlinePatternsText: '',
  cwdPrefixesText: '',
  filter_logic: 'and' as RuntimeFilterLogic,
  inherit_children: true,
  allowQuicMode: 'default' as 'default' | 'allow' | 'block',
  bypass_tailscale: false,
  bypass_lan_whitelist: false,
  note: '',
  split_lanes: [] as SplitLaneRule[],
})

const editorTargetOptions = computed<SelectOption[]>(() => {
  const out: SelectOption[] = []
  const seen = new Set<string>()
  const add = (opt: SelectOption) => {
    const key = String(opt.value)
    if (seen.has(key)) return
    seen.add(key)
    out.push(opt)
  }

  if (form.target_type === 'group') {
    for (const g of visibleGroups.value) {
      add({ value: g.name, label: g.name, groupName: g.name, groupIcon: g.icon, groupType: g.kind })
    }
  } else if (form.target_type === 'node') {
    for (const item of allNodeItems.value) {
      add({ value: item.name, label: item.name, hint: item.nodeType || item.group })
    }
  } else if (form.target_type === 'custom_node') {
    for (const name of customNodeNames.value) {
      add({ value: name, label: name, hint: tr('自建节点') })
    }
  } else if (form.target_type === 'static_node') {
    for (const name of staticProxyNames.value) {
      add({ value: name, label: name, icon: 'pin', hint: tr('静态节点') })
    }
  }

  const cur = form.target.trim()
  if (cur && !seen.has(cur)) {
    out.push({ value: cur, label: cur, hint: tr('未找到') })
  }
  return out
})

const laneTargetOptions = computed<SelectOption[]>(() => {
  const out: SelectOption[] = []
  const seen = new Set<string>()
  for (const g of visibleGroups.value) {
    if (!seen.has(g.name)) {
      seen.add(g.name)
      out.push({
        value: g.name,
        label: g.name,
        hint: tr('策略组'),
        groupName: g.name,
        groupIcon: g.icon,
        groupType: g.kind,
      })
    }
  }
  for (const name of staticProxyNames.value) {
    if (!seen.has(name)) {
      seen.add(name)
      out.push({ value: name, label: name, hint: tr('静态节点'), icon: 'pin' })
    }
  }
  for (const item of allNodeItems.value) {
    if (!seen.has(item.name)) {
      seen.add(item.name)
      out.push({ value: item.name, label: item.name, hint: item.nodeType || tr('节点') })
    }
  }
  const cur = laneForm.target.trim()
  if (cur && !seen.has(cur)) {
    out.push({ value: cur, label: cur, hint: tr('未找到') })
  }
  return out
})

function onFormTargetTypeChange(nextType: AppRuleTargetType) {
  form.target_type = nextType
  if (nextType === 'default') {
    form.target = ''
    return
  }
  const validValues = new Set(editorTargetOptions.value.map((opt) => String(opt.value)))
  if (!validValues.has(form.target.trim())) {
    form.target = ''
  }
}

function splitLines(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\r\n,，;；]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  )
}

function splitPathLines(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\r\n]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  )
}

const formHasRuntimeFilters = computed(
  () => splitPathLines(form.cmdlinePatternsText).length > 0 || splitPathLines(form.cwdPrefixesText).length > 0,
)
const formTargetsDirect = computed(
  () => form.action === 'direct' || form.target.trim().toUpperCase() === 'DIRECT',
)
const formHasWfpIdentity = computed(
  () => splitPathLines(form.processPathsText).length > 0 || splitPathLines(form.msixFamiliesText).length > 0,
)
const formKillSwitchDisabledReason = computed(() => {
  if (formHasRuntimeFilters.value) return tr('含共享运行时命令行/CWD 过滤的规则禁止安装映像级持久化 WFP 锁')
  if (formTargetsDirect.value) return tr('DIRECT 目标规则禁止开启持久化 Kill Switch')
  if (!formHasWfpIdentity.value) {
    return tr('按应用持久化 WFP Kill Switch 必须配置程序完整路径或 MSIX PackageFamily')
  }
  return null
})

const killSwitchConfirmOpen = ref(false)
const killSwitchConfirmed = ref(false)
const killSwitchConfirmPendingSave = ref(false)

watch([formHasRuntimeFilters, formTargetsDirect, formHasWfpIdentity], ([hasRuntime, isDirect, hasIdentity]) => {
  if (hasRuntime || isDirect || !hasIdentity) {
    form.kill_switch = false
    killSwitchConfirmed.value = false
  }
})

function onKillSwitchToggle(next: boolean) {
  if (!next) {
    form.kill_switch = false
    killSwitchConfirmed.value = false
    return
  }
  if (formKillSwitchDisabledReason.value) {
    form.kill_switch = false
    return
  }
  if (killSwitchConfirmed.value) {
    form.kill_switch = true
    return
  }
  form.kill_switch = false
  killSwitchConfirmPendingSave.value = false
  killSwitchConfirmOpen.value = true
}

function confirmEnableKillSwitch() {
  killSwitchConfirmed.value = true
  form.kill_switch = true
  killSwitchConfirmOpen.value = false
  if (killSwitchConfirmPendingSave.value) {
    killSwitchConfirmPendingSave.value = false
    void submitRule()
  }
}

function cancelEnableKillSwitch() {
  form.kill_switch = false
  killSwitchConfirmOpen.value = false
  killSwitchConfirmPendingSave.value = false
}

function openCreateRule(prefill?: {
  processName?: string | null
  processPath?: string | null
  allowQuic?: boolean | null
}) {
  editingRuleId.value = null
  editorError.value = null
  const fresh = defaultAppRule({
    name: prefill?.processName?.trim() || '',
    process_names: prefill?.processName?.trim() ? [prefill.processName.trim()] : [],
    process_paths: prefill?.processPath?.trim() ? [prefill.processPath.trim()] : [],
    allow_quic: typeof prefill?.allowQuic === 'boolean' ? prefill.allowQuic : null,
  })
  loadRuleForm(fresh)
  editorOpen.value = true
}

function openEditRule(rule: AppRule) {
  editingRuleId.value = rule.id
  editorError.value = null
  loadRuleForm(rule)
  editorOpen.value = true
}

function loadRuleForm(rule: AppRule) {
  form.id = rule.id
  form.name = rule.name
  form.enabled = rule.enabled
  form.action = rule.action
  form.target_type = rule.target_type
  form.target = rule.target ?? ''
  form.fail_closed = rule.fail_closed
  form.kill_switch = rule.kill_switch
  killSwitchConfirmed.value = Boolean(rule.kill_switch)
  killSwitchConfirmOpen.value = false
  killSwitchConfirmPendingSave.value = false
  form.processNamesText = rule.process_names.join('\n')
  form.processPathsText = rule.process_paths.join('\n')
  form.dirPrefixesText = rule.dir_prefixes.join('\n')
  form.msixFamiliesText = rule.msix_package_families.join('\n')
  form.cmdlinePatternsText = rule.cmdline_patterns.join('\n')
  form.cwdPrefixesText = rule.cwd_prefixes.join('\n')
  form.filter_logic = rule.filter_logic
  form.inherit_children = rule.inherit_children
  form.allowQuicMode =
    rule.allow_quic === true ? 'allow' : rule.allow_quic === false ? 'block' : 'default'
  form.bypass_tailscale = rule.bypass_tailscale
  form.bypass_lan_whitelist = rule.bypass_lan_whitelist
  form.note = rule.note ?? ''
  form.split_lanes = rule.split_lanes.map((lane) => ({
    ...lane,
    child_processes: [...lane.child_processes],
    domains: [...lane.domains],
    presets: [...lane.presets],
  }))
  resolvePathInput.value = ''
  editingLaneIndex.value = null
  previewPresetId.value = null
  editorAdvancedOpen.value = Boolean(
    rule.dir_prefixes.length ||
      rule.cmdline_patterns.length ||
      rule.cwd_prefixes.length ||
      rule.split_lanes.length ||
      rule.kill_switch ||
      rule.fail_closed ||
      rule.allow_quic !== null ||
      rule.bypass_tailscale ||
      rule.bypass_lan_whitelist,
  )
}

function appendLine(current: string, value: string): string {
  const existing = splitPathLines(current)
  if (existing.includes(value)) return current
  return [...existing, value].join('\n')
}

async function resolveLocalAppFile() {
  const path = resolvePathInput.value.trim()
  if (!path || resolvingPath.value) return
  resolvingPath.value = true
  editorError.value = null
  try {
    const resolved = await store.resolveAppFile(path)
    if (!resolved) return
    if (resolved.protected && form.action !== 'direct') {
      editorError.value = tr('「{0}」属于受保护的 Billow 或内核组件，禁止配置为代理或阻止规则', {
        0: resolved.display_name,
      })
      return
    }
    if (!form.name.trim() && resolved.display_name) form.name = resolved.display_name
    if (resolved.kind === 'directory' && resolved.path) {
      form.dirPrefixesText = appendLine(form.dirPrefixesText, resolved.path)
    } else {
      if (resolved.process_name) form.processNamesText = appendLine(form.processNamesText, resolved.process_name)
      if (resolved.path) form.processPathsText = appendLine(form.processPathsText, resolved.path)
      if (resolved.package_family) {
        form.msixFamiliesText = appendLine(form.msixFamiliesText, resolved.package_family)
      }
    }
    resolvePathInput.value = ''
  } finally {
    resolvingPath.value = false
  }
}

// ── Split-lane management inside editor ──
const editingLaneIndex = ref<number | null>(null)
const laneForm = reactive({
  id: '',
  name: '',
  enabled: true,
  childProcessesText: '',
  domainsText: '',
  presets: [] as SplitLanePreset[],
  action: 'direct' as SplitLaneAction,
  target: '',
})

function startAddSplitLane(prefill?: { host?: string | null; processName?: string | null }) {
  if (form.split_lanes.length >= 16) {
    editorError.value = tr('每条应用规则最多配置 16 条副通道')
    return
  }
  editingLaneIndex.value = -1
  laneForm.id = `lane-${Date.now().toString(36)}`
  laneForm.name = prefill?.host || prefill?.processName || ''
  laneForm.enabled = true
  laneForm.childProcessesText = prefill?.processName?.trim() || ''
  laneForm.domainsText = prefill?.host?.trim() || ''
  laneForm.presets = []
  laneForm.action = 'direct'
  laneForm.target = ''
}

function startEditSplitLane(idx: number) {
  const lane = form.split_lanes[idx]
  if (!lane) return
  editingLaneIndex.value = idx
  laneForm.id = lane.id
  laneForm.name = lane.name
  laneForm.enabled = lane.enabled
  laneForm.childProcessesText = lane.child_processes.join(', ')
  laneForm.domainsText = lane.domains.join('\n')
  laneForm.presets = [...lane.presets]
  laneForm.action = lane.action
  laneForm.target = lane.target ?? ''
}

function toggleLanePreset(presetId: SplitLanePreset) {
  if (laneForm.presets.includes(presetId)) {
    laneForm.presets = laneForm.presets.filter((p) => p !== presetId)
  } else {
    laneForm.presets = [...laneForm.presets, presetId]
  }
}

function commitSplitLane() {
  editorError.value = null
  const child_processes = splitLines(laneForm.childProcessesText)
  const domains = splitLines(laneForm.domainsText)
  if (!child_processes.length && !domains.length && !laneForm.presets.length) {
    editorError.value = tr('副通道至少需要配置子进程名、域名或内置预设之一')
    return
  }
  if (laneForm.action === 'target' && !laneForm.target.trim()) {
    editorError.value = tr('请为副通道指定备用策略组或节点')
    return
  }
  const built: SplitLaneRule = defaultSplitLaneRule({
    id: laneForm.id || `lane-${Date.now().toString(36)}`,
    name:
      laneForm.name.trim() ||
      (laneForm.presets[0] ? presetLabel(laneForm.presets[0]) : '') ||
      child_processes[0] ||
      domains[0] ||
      tr('副通道'),
    enabled: laneForm.enabled,
    priority: editingLaneIndex.value != null && editingLaneIndex.value >= 0 ? editingLaneIndex.value : form.split_lanes.length,
    child_processes,
    domains,
    presets: [...laneForm.presets],
    action: laneForm.action,
    target: laneForm.action === 'target' ? laneForm.target.trim() : null,
  })
  if (editingLaneIndex.value != null && editingLaneIndex.value >= 0) {
    form.split_lanes.splice(editingLaneIndex.value, 1, built)
  } else {
    form.split_lanes.push(built)
  }
  form.split_lanes.forEach((lane, i) => {
    lane.priority = i
  })
  editingLaneIndex.value = null
}

function moveSplitLane(idx: number, delta: -1 | 1) {
  const next = idx + delta
  if (next < 0 || next >= form.split_lanes.length) return
  const [item] = form.split_lanes.splice(idx, 1)
  if (!item) return
  form.split_lanes.splice(next, 0, item)
  form.split_lanes.forEach((lane, i) => {
    lane.priority = i
  })
}

function removeSplitLane(idx: number) {
  form.split_lanes.splice(idx, 1)
  form.split_lanes.forEach((lane, i) => {
    lane.priority = i
  })
}

async function submitRule() {
  editorError.value = null
  const process_names = splitPathLines(form.processNamesText)
  const process_paths = splitPathLines(form.processPathsText)
  const dir_prefixes = splitPathLines(form.dirPrefixesText)
  const msix_package_families = splitPathLines(form.msixFamiliesText)
  const cmdline_patterns = splitPathLines(form.cmdlinePatternsText)
  const cwd_prefixes = splitPathLines(form.cwdPrefixesText)

  if (
    !process_names.length &&
    !process_paths.length &&
    !dir_prefixes.length &&
    !msix_package_families.length
  ) {
    editorError.value = tr('至少需要配置进程名称、程序路径、目录前缀或 MSIX 包名之一')
    return
  }
  for (const cwd of cwd_prefixes) {
    if (cwd.split(/[\\/]/).includes('..')) {
      editorError.value = tr('工作目录 (CWD) 前缀不允许包含 .. 路径穿越')
      return
    }
  }
  if (form.action === 'proxy' && form.target_type !== 'default' && !form.target.trim()) {
    editorError.value = tr('请选择或填写出站目标')
    return
  }
  if (
    form.action === 'proxy' &&
    form.target_type === 'static_node' &&
    !(config.value.static_proxies ?? []).some((sp) => sp.name === form.target.trim())
  ) {
    editorError.value = tr('所选跨订阅静态节点不存在，请先在「跨订阅静态节点」中添加')
    return
  }
  if (isWindows.value && form.kill_switch && !killSwitchConfirmed.value) {
    killSwitchConfirmPendingSave.value = true
    killSwitchConfirmOpen.value = true
    return
  }

  const built: AppRule = {
    id: editingRuleId.value ?? (form.id || `app-rule-${Date.now().toString(36)}`),
    name:
      form.name.trim() ||
      process_names[0] ||
      msix_package_families[0] ||
      process_paths[0] ||
      dir_prefixes[0] ||
      tr('应用规则'),
    enabled: form.enabled,
    action: form.action,
    target_type: form.action === 'proxy' ? form.target_type : 'default',
    target: form.action === 'proxy' && form.target_type !== 'default' ? form.target.trim() : null,
    fail_closed: form.fail_closed,
    kill_switch:
      isWindows.value &&
      !formHasRuntimeFilters.value &&
      !formTargetsDirect.value &&
      formHasWfpIdentity.value &&
      form.kill_switch,
    process_names,
    process_paths,
    dir_prefixes,
    msix_package_families,
    cmdline_patterns,
    cwd_prefixes,
    filter_logic: form.filter_logic,
    inherit_children: form.inherit_children,
    allow_quic: form.allowQuicMode === 'allow' ? true : form.allowQuicMode === 'block' ? false : null,
    bypass_tailscale: form.bypass_tailscale,
    bypass_lan_whitelist: form.bypass_lan_whitelist,
    split_lanes: form.split_lanes.map((lane, idx) => ({ ...lane, priority: idx })),
    note: form.note.trim(),
  }

  const next = cloneConfig()
  if (editingRuleId.value) {
    const idx = next.rules.findIndex((r) => r.id === editingRuleId.value)
    if (idx >= 0) next.rules[idx] = built
    else next.rules.push(built)
  } else {
    next.rules.push(built)
  }
  const ok = await saveConfig(next)
  if (ok) editorOpen.value = false
  else editorError.value = store.lastRunError.value ?? tr('保存应用规则失败')
}

// ── Installed Apps, Running Processes & Local File Picker Modal (with Batch Multi-Select) ──
interface PickerCandidate {
  key: string
  name: string
  subtitle: string
  icon?: string | null
  process_names: string[]
  process_paths: string[]
  dir_prefixes: string[]
  msix_package_families: string[]
  cmdline_patterns: string[]
  cwd_prefixes: string[]
}

const pickerOpen = ref(false)
const pickerMode = ref<'batch' | 'single'>('batch')
const pickerTab = ref<'apps' | 'processes' | 'file'>('apps')
const pickerSearch = ref('')
const pickerLoading = ref(false)
const pickerReason = ref<string | null>(null)
const selectedCandidates = ref<Map<string, PickerCandidate>>(new Map())
const batchAction = ref<AppRuleAction>('proxy')
const batchTargetEncoded = ref<string>('default:')
const expandedProcNames = ref<Set<string>>(new Set())
const pickerFilePath = ref('')
const pickerFileResolving = ref(false)
const pickerFileError = ref<string | null>(null)
const resolvedFileCandidates = ref<PickerCandidate[]>([])

const PICKER_TABS = computed(() => [
  { id: 'apps' as const, label: tr('已安装应用 ({0})', { 0: installedApps.value.length }) },
  { id: 'processes' as const, label: tr('运行中进程 ({0})', { 0: runningProcesses.value.length }) },
  { id: 'file' as const, label: tr('本地文件') },
])

async function openPicker(
  initialTab: 'apps' | 'processes' | 'file' = 'apps',
  mode: 'batch' | 'single' = 'batch',
) {
  pickerMode.value = mode
  pickerTab.value = initialTab
  pickerSearch.value = ''
  pickerReason.value = null
  pickerFilePath.value = ''
  pickerFileError.value = null
  resolvedFileCandidates.value = []
  selectedCandidates.value = new Map()
  batchAction.value = 'proxy'
  batchTargetEncoded.value = 'default:'
  expandedProcNames.value = new Set()
  pickerOpen.value = true
  pickerLoading.value = true
  try {
    const [appsRes, procRes] = await Promise.all([
      store.listDesktopInstalledApps(false),
      store.listDesktopProcesses(),
    ])
    installedApps.value = appsRes.apps
    runningProcesses.value = procRes.processes
    if (!appsRes.supported && !procRes.supported) {
      pickerReason.value = appsRes.reason || procRes.reason || 'platform'
    }
  } finally {
    pickerLoading.value = false
  }
}

const filteredInstalledApps = computed(() => {
  const q = pickerSearch.value.trim().toLowerCase()
  if (!q) return installedApps.value
  return installedApps.value.filter(
    (app) =>
      app.name.toLowerCase().includes(q) ||
      app.process_name.toLowerCase().includes(q) ||
      (app.package_family ?? '').toLowerCase().includes(q),
  )
})

const filteredRunningProcesses = computed(() => {
  const q = pickerSearch.value.trim().toLowerCase()
  if (!q) return runningProcesses.value
  return runningProcesses.value.filter(
    (proc) =>
      proc.name.toLowerCase().includes(q) ||
      (proc.path ?? '').toLowerCase().includes(q) ||
      (proc.active_instances ?? []).some(
        (inst) =>
          (inst.cmdline_sanitized ?? '').toLowerCase().includes(q) ||
          (inst.cwd ?? '').toLowerCase().includes(q),
      ),
  )
})

function isProcExpanded(proc: DesktopProcessEntry): boolean {
  if (expandedProcNames.value.has(proc.name)) return true
  const q = pickerSearch.value.trim().toLowerCase()
  if (!q) return false
  return (proc.active_instances ?? []).some(
    (inst) =>
      (inst.cmdline_sanitized ?? '').toLowerCase().includes(q) ||
      (inst.cwd ?? '').toLowerCase().includes(q),
  )
}

function toggleProcExpand(procName: string) {
  const next = new Set(expandedProcNames.value)
  if (next.has(procName)) next.delete(procName)
  else next.add(procName)
  expandedProcNames.value = next
}

function installedAppKey(app: DesktopInstalledApp): string {
  return `app:${app.name}|${app.process_name}|${app.package_family ?? ''}|${app.path ?? ''}`
}

function runningProcKey(proc: DesktopProcessEntry, inst?: ActiveRuntimeInstance): string {
  return inst ? `proc:${proc.name}#${inst.pid}` : `proc:${proc.name}`
}

function candidateFromApp(app: DesktopInstalledApp): PickerCandidate {
  return {
    key: installedAppKey(app),
    name: app.name || app.process_name,
    subtitle: app.process_name || shortPathLabel(app.path),
    icon: app.icon,
    process_names: app.process_name ? [app.process_name] : [],
    process_paths: app.path ? [app.path] : [],
    dir_prefixes: [],
    msix_package_families: app.package_family ? [app.package_family] : [],
    cmdline_patterns: [],
    cwd_prefixes: [],
  }
}

function candidateFromProcess(proc: DesktopProcessEntry, inst?: ActiveRuntimeInstance): PickerCandidate {
  const path = inst?.path ?? proc.path
  const msix = inst?.msix_package_family ?? proc.msix_package_family
  return {
    key: runningProcKey(proc, inst),
    name: inst ? `${proc.name} (${inst.pid})` : proc.name,
    subtitle: inst ? inst.cmdline_sanitized || shortPathLabel(path) || proc.name : shortPathLabel(path) || proc.name,
    icon: processIcon(proc),
    process_names: proc.name ? [proc.name] : [],
    process_paths: path ? [path] : [],
    dir_prefixes: [],
    msix_package_families: msix ? [msix] : [],
    cmdline_patterns: inst?.cmdline_sanitized ? [inst.cmdline_sanitized] : [],
    cwd_prefixes: inst?.cwd ? [inst.cwd] : [],
  }
}

function toggleCandidate(candidate: PickerCandidate) {
  const next = new Map(selectedCandidates.value)
  if (next.has(candidate.key)) next.delete(candidate.key)
  else next.set(candidate.key, candidate)
  selectedCandidates.value = next
}

function applySingleCandidateToEditor(candidate: PickerCandidate) {
  if (!editorOpen.value) {
    openCreateRule({
      processName: candidate.process_names[0] ?? null,
      processPath: candidate.process_paths[0] ?? null,
    })
  }
  if (!form.name.trim()) form.name = candidate.name
  for (const pn of candidate.process_names) form.processNamesText = appendLine(form.processNamesText, pn)
  for (const pp of candidate.process_paths) form.processPathsText = appendLine(form.processPathsText, pp)
  for (const dp of candidate.dir_prefixes) {
    form.dirPrefixesText = appendLine(form.dirPrefixesText, dp)
    editorAdvancedOpen.value = true
  }
  for (const mf of candidate.msix_package_families) {
    form.msixFamiliesText = appendLine(form.msixFamiliesText, mf)
  }
  for (const cl of candidate.cmdline_patterns) {
    form.cmdlinePatternsText = appendLine(form.cmdlinePatternsText, cl)
    editorAdvancedOpen.value = true
  }
  for (const cwd of candidate.cwd_prefixes) {
    form.cwdPrefixesText = appendLine(form.cwdPrefixesText, cwd)
    editorAdvancedOpen.value = true
  }
  pickerOpen.value = false
}

function onPickInstalledApp(app: DesktopInstalledApp) {
  if (app.protected) return
  const candidate = candidateFromApp(app)
  if (pickerMode.value === 'single') {
    applySingleCandidateToEditor(candidate)
    return
  }
  toggleCandidate(candidate)
}

function onPickRunningProcess(proc: DesktopProcessEntry, inst?: ActiveRuntimeInstance) {
  if (proc.protected || inst?.protected) return
  const candidate = candidateFromProcess(proc, inst)
  if (pickerMode.value === 'single') {
    applySingleCandidateToEditor(candidate)
    return
  }
  toggleCandidate(candidate)
}

async function resolvePickerFile() {
  const path = pickerFilePath.value.trim()
  if (!path || pickerFileResolving.value) return
  pickerFileResolving.value = true
  pickerFileError.value = null
  try {
    const resolved = await store.resolveAppFile(path)
    if (!resolved) {
      pickerFileError.value = store.lastRunError.value ?? tr('未找到')
      return
    }
    const effectiveAction = pickerMode.value === 'single' ? form.action : batchAction.value
    if (resolved.protected && effectiveAction !== 'direct') {
      pickerFileError.value = tr('「{0}」属于受保护的 Billow 或内核组件，禁止配置为代理或阻止规则', {
        0: resolved.display_name,
      })
      return
    }
    const candidate: PickerCandidate = {
      key: `file:${resolved.path || path}`,
      name: resolved.display_name || resolved.process_name || shortPathLabel(resolved.path || path),
      subtitle: resolved.path || resolved.package_family || resolved.process_name || path,
      icon: store.resolveDesktopAppIcon({
        processName: resolved.process_name,
        processPath: resolved.path,
        packageFamily: resolved.package_family,
      }),
      process_names: resolved.kind !== 'directory' && resolved.process_name ? [resolved.process_name] : [],
      process_paths: resolved.kind !== 'directory' && resolved.path ? [resolved.path] : [],
      dir_prefixes: resolved.kind === 'directory' && resolved.path ? [resolved.path] : [],
      msix_package_families: resolved.package_family ? [resolved.package_family] : [],
      cmdline_patterns: [],
      cwd_prefixes: [],
    }
    if (pickerMode.value === 'single') {
      applySingleCandidateToEditor(candidate)
      return
    }
    if (!resolvedFileCandidates.value.some((item) => item.key === candidate.key)) {
      resolvedFileCandidates.value.push(candidate)
    }
    const next = new Map(selectedCandidates.value)
    next.set(candidate.key, candidate)
    selectedCandidates.value = next
    pickerFilePath.value = ''
  } finally {
    pickerFileResolving.value = false
  }
}

async function commitBatchPicker() {
  if (!selectedCandidates.value.size || busy.value) return
  const decoded = batchAction.value === 'proxy' ? decodeTarget(batchTargetEncoded.value) : { target_type: 'default' as AppRuleTargetType, target: null }
  const next = cloneConfig()
  next.enabled = true
  const baseTs = Date.now().toString(36)
  let seq = 0
  for (const cand of selectedCandidates.value.values()) {
    next.rules.push(
      defaultAppRule({
        id: `app-rule-${baseTs}-${++seq}`,
        name: cand.name,
        action: batchAction.value,
        target_type: decoded.target_type,
        target: decoded.target,
        process_names: [...cand.process_names],
        process_paths: [...cand.process_paths],
        dir_prefixes: [...cand.dir_prefixes],
        msix_package_families: [...cand.msix_package_families],
        cmdline_patterns: [...cand.cmdline_patterns],
        cwd_prefixes: [...cand.cwd_prefixes],
      }),
    )
  }
  const ok = await saveConfig(next)
  if (ok) {
    pickerOpen.value = false
    selectedCandidates.value = new Map()
  }
}

function openCustomFromPicker() {
  pickerOpen.value = false
  openCreateRule()
}

// ── Consume cross-page AppRuleActionRequest (from ConnectionsView / ProcessTree) ──
watch(
  () => store.appRuleActionRequest.value,
  (req) => {
    if (!req) return
    store.clearAppRuleAction()
    if (req.mode === 'edit' && req.ruleId) {
      const existing = config.value.rules.find((r) => r.id === req.ruleId)
      if (existing) {
        openEditRule(existing)
        return
      }
    }
    if (req.mode === 'split_lane' && req.ruleId) {
      const existing = config.value.rules.find((r) => r.id === req.ruleId)
      if (existing) {
        openEditRule(existing)
        editorAdvancedOpen.value = true
        startAddSplitLane({ host: req.host, processName: req.processName })
        return
      }
    }
    openCreateRule({
      processName: req.processName,
      processPath: req.processPath,
      allowQuic: req.allowQuic,
    })
  },
  { immediate: true },
)
</script>

<template>
  <div class="app-rules-panel" :class="{ compact: props.compact }" data-testid="app-rules-panel">
    <!-- Mobile fallback notice -->
    <div v-if="isMobile" class="ar-strip info">
      <Icon name="info" :size="15" />
      <span class="min0 grow">{{ tr('精细应用规则与副通道仅适用于桌面端。') }}</span>
      <button
        v-if="store.isAndroid.value"
        type="button"
        class="btn ghost sm"
        @click="store.openPage('apps')"
      >
        {{ tr('前往 Android 应用访问控制') }}
      </button>
    </div>

    <template v-else>
      <!-- Compact single-line notices -->
      <div v-if="isSandboxPacketTunnel" class="ar-strip warn">
        <Icon name="alert" :size="15" />
        <span class="min0">{{ tr('macOS App Sandbox Packet Tunnel 模式不支持按进程识别，应用规则仅在桌面原生 TUN 模式下生效。') }}</span>
      </div>
      <div v-else-if="!snap.tun && config.enabled" class="ar-strip info" data-testid="app-rules-tun-hint">
        <Icon name="info" :size="15" />
        <span class="min0 grow">{{ tr('当前未开启 TUN，按应用分流将在开启桌面 TUN 后生效。') }}</span>
        <button type="button" class="btn ghost sm" @click="store.openSettings('tun')">
          {{ tr('前往 TUN 设置') }}
        </button>
      </div>
      <div v-if="!isRust && degradations.length" class="ar-strip warn ar-degrade-strip" data-testid="app-rules-degradations">
        <Icon name="alert" :size="15" />
        <div class="min0">
          <strong>{{ tr('Mihomo 内核降级提示（仅 Billow Rust 版支持完整特性）') }}</strong>
          <ul class="ar-degrade-list">
            <li v-for="(item, idx) in degradations" :key="idx">{{ item.message }}</li>
          </ul>
        </div>
      </div>

      <!-- Top single-line compact status bar -->
      <div class="card ar-bar" :class="{ 'is-off': !config.enabled }" data-testid="app-rules-status-bar">
        <template v-if="!config.enabled">
          <div class="ar-bar-off-main min0">
            <span class="ar-bar-title">{{ tr('启用应用分流') }}</span>
            <span class="ar-bar-sub">
              {{ config.rules.length
                ? tr('已配置 {0} 条规则', { 0: config.rules.length })
                : tr('按应用独立指定代理、直连或阻止') }}
            </span>
          </div>
          <Toggle
            :model-value="config.enabled"
            :disabled="busy"
            :label="tr('启用应用分流')"
            data-testid="app-rules-master-toggle"
            @update:model-value="toggleMaster"
          />
        </template>

        <template v-else>
          <div class="ar-bar-left min0">
            <div class="ar-bar-switch">
              <Toggle
                :model-value="config.enabled"
                :disabled="busy"
                :label="tr('启用应用分流')"
                data-testid="app-rules-master-toggle"
                @update:model-value="toggleMaster"
              />
              <span class="ar-bar-title">{{ tr('应用分流') }}</span>
              <span v-if="config.rules.length" class="ar-bar-count tabular">{{ config.rules.length }}</span>
            </div>

            <span class="ar-bar-sep" aria-hidden="true" />

            <div class="ar-bar-policy">
              <SelectField
                :model-value="config.default_policy"
                :options="DEFAULT_POLICY_OPTIONS"
                :sheet="compact"
                size="sm"
                :label="tr('未命中应用')"
                class="ar-policy-select"
                data-testid="app-rules-default-policy"
                @update:model-value="changeDefaultPolicy($event as DefaultAppPolicy)"
              />
              <SelectField
                v-if="config.default_policy === 'proxy'"
                :model-value="config.default_target ?? ''"
                :options="defaultTargetOptions"
                :sheet="compact"
                size="sm"
                node-names
                :label="tr('出站目标')"
                class="ar-policy-target"
                data-testid="app-rules-default-target"
                @update:model-value="changeDefaultTarget(String($event))"
              />
            </div>
          </div>

          <div class="ar-bar-right">
            <div v-if="config.rules.length" class="search ar-search-box">
              <Icon name="search" :size="14" />
              <input
                v-model="query"
                type="search"
                data-page-search
                :placeholder="tr('搜索应用或进程')"
                :aria-label="tr('搜索应用或进程')"
              />
              <button
                v-if="query"
                type="button"
                class="icon-btn xs"
                :aria-label="tr('清空')"
                @click="query = ''"
              >
                <Icon name="x" :size="12" />
              </button>
            </div>

            <button
              type="button"
              class="btn primary sm"
              :disabled="busy"
              data-testid="app-rules-pick-app"
              @click="openPicker('apps', 'batch')"
            >
              <Icon name="plus" :size="14" />{{ tr('添加应用') }}
            </button>

            <div ref="globalMenuAnchor" class="menu-anchor" @keydown.esc.stop.prevent="globalMenuOpen = false">
              <button
                type="button"
                class="icon-btn sm"
                aria-haspopup="menu"
                :aria-expanded="globalMenuOpen"
                :aria-label="tr('全局选项')"
                :title="tr('全局选项')"
                data-testid="app-rules-global-menu-btn"
                @click="globalMenuOpen = !globalMenuOpen"
              >
                <Icon name="more" :size="16" />
              </button>
              <Menu
                :open="globalMenuOpen"
                :items="globalMenuItems"
                :label="tr('全局选项')"
                :anchor="globalMenuAnchor"
                @select="onGlobalMenuSelect"
                @close="globalMenuOpen = false"
              />
            </div>
          </div>
        </template>
      </div>

      <!-- Airy onboarding when no rules yet -->
      <section v-if="!config.rules.length" class="ar-onboard" data-testid="app-rules-onboarding">
        <p class="ar-onboard-lead">
          {{ config.enabled
            ? tr('点击「添加应用」快速选择已安装应用或运行中进程')
            : tr('尚未添加应用规则，可从已安装应用、运行中进程或本地文件快速创建') }}
        </p>

        <div v-if="quickStartApps.length" class="ar-quick-grid" data-testid="app-rules-quick-apps">
          <button
            v-for="app in quickStartApps"
            :key="installedAppKey(app)"
            type="button"
            class="ar-quick-item"
            :disabled="busy"
            :title="app.path || app.process_name"
            @click="quickAddInstalledApp(app)"
          >
            <span class="ar-app-slot sm" aria-hidden="true">
              <img v-if="app.icon" :src="app.icon" alt="" class="ar-app-icon sm" />
              <span v-else class="ar-avatar sm">{{ appInitial(app.name) }}</span>
            </span>
            <span class="ar-quick-name ellipsis">{{ app.name }}</span>
            <Icon name="plus" :size="13" class="ar-quick-plus" />
          </button>
        </div>

        <div class="ar-onboard-actions">
          <button
            v-if="!config.enabled"
            type="button"
            class="btn sm"
            :disabled="busy"
            @click="openPicker('apps', 'batch')"
          >
            <Icon name="apps" :size="14" />{{ tr('选择已安装应用') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            :disabled="busy"
            @click="openPicker('processes', 'batch')"
          >
            {{ tr('选择运行中进程') }}
          </button>
          <button
            v-if="config.enabled"
            type="button"
            class="btn ghost sm"
            :disabled="busy"
            @click="openCreateRule()"
          >
            {{ tr('自定义新建') }}
          </button>
        </div>
      </section>

      <!-- Per-App Rules List (when enabled & rules exist) -->
      <div v-else-if="config.enabled" class="card ar-list-card" data-testid="app-rules-list">
        <div v-if="!filteredRules.length" class="ar-empty">
          <span>{{ tr('没有匹配的应用规则') }}</span>
          <button type="button" class="btn ghost sm" @click="query = ''">{{ tr('清空筛选') }}</button>
        </div>

        <div
          v-for="rule in filteredRules"
          :key="rule.id"
          class="ar-rule-row"
          :class="{ disabled: !rule.enabled }"
          :data-testid="`app-rule-row-${rule.id}`"
        >
          <div class="ar-rule-identity min0">
            <span class="ar-app-slot" aria-hidden="true">
              <img
                v-if="ruleIcon(rule)"
                :src="ruleIcon(rule)!"
                alt=""
                class="ar-app-icon"
                :data-testid="`app-rule-icon-${rule.id}`"
              />
              <span v-else class="ar-avatar">{{ appInitial(rule.name) }}</span>
            </span>
            <div class="ar-rule-info min0">
              <span class="ar-rule-name ellipsis">{{ rule.name }}</span>
              <span class="ar-rule-sub">
                <span class="mono">{{ matchSummary(rule) }}</span>
                <span v-if="ruleExtrasSummary(rule)" class="ar-rule-extras"> · {{ ruleExtrasSummary(rule) }}</span>
              </span>
            </div>
          </div>

          <div class="ar-rule-controls">
            <SelectField
              :model-value="rule.action"
              :options="INLINE_ACTION_OPTIONS"
              :sheet="compact"
              size="sm"
              :label="tr('处理方式')"
              class="ar-inline-action"
              :class="rule.action"
              :disabled="busy"
              :data-testid="`app-rule-inline-action-${rule.id}`"
              @update:model-value="inlineChangeAction(rule, $event as AppRuleAction)"
            />
            <SelectField
              v-if="rule.action === 'proxy'"
              :model-value="encodeTarget(rule.target_type, rule.target)"
              :options="inlineTargetOptionsFor(rule)"
              :sheet="compact"
              size="sm"
              node-names
              :label="tr('出站目标')"
              class="ar-inline-target"
              :disabled="busy"
              :data-testid="`app-rule-inline-target-${rule.id}`"
              @update:model-value="inlineChangeTarget(rule, String($event))"
            />
          </div>

          <div class="ar-rule-actions">
            <Toggle
              :model-value="rule.enabled"
              :disabled="busy"
              :label="rule.name"
              :data-testid="`app-rule-toggle-${rule.id}`"
              @update:model-value="(v) => toggleRuleEnabled(rule.id, v)"
            />
            <div class="menu-anchor" @keydown.esc.stop.prevent="closeRowMenu">
              <button
                type="button"
                class="icon-btn sm"
                :disabled="busy"
                aria-haspopup="menu"
                :aria-expanded="openRowMenuId === rule.id"
                :aria-label="tr('更多操作')"
                :title="tr('更多操作')"
                :data-testid="`app-rule-more-${rule.id}`"
                @click="toggleRowMenu(rule.id, $event)"
              >
                <Icon name="more" :size="16" />
              </button>
              <Menu
                :open="openRowMenuId === rule.id"
                :items="rowMenuItems(rule)"
                :label="rule.name"
                :anchor="openRowMenuId === rule.id ? openRowMenuAnchor : null"
                @select="(item) => onRowMenuSelect(rule, item)"
                @close="closeRowMenu"
              />
            </div>
          </div>
        </div>
      </div>
    </template>

    <!-- Rule Editor Modal -->
    <Modal
      v-if="editorOpen"
      :open="editorOpen"
      :title="editingRuleId ? tr('编辑应用规则') : tr('新建应用规则')"
      detent="tall"
      wide
      @close="editorOpen = false"
    >
      <div class="ar-form" data-testid="app-rule-editor-modal">
        <p v-if="editorError" class="ar-error" role="alert">{{ editorError }}</p>

        <!-- Quick app / process fill buttons -->
        <div class="ar-picker-bar">
          <button type="button" class="btn ghost sm" @click="openPicker('apps', 'single')">
            <Icon name="apps" :size="14" />{{ tr('选择已安装应用') }}
          </button>
          <button type="button" class="btn ghost sm" @click="openPicker('processes', 'single')">
            {{ tr('选择运行中进程') }}
          </button>
        </div>

        <!-- Block 1: App identity -->
        <div class="ar-grid">
          <label class="ar-field">
            <span>{{ tr('应用 / 规则名称') }}</span>
            <input v-model="form.name" class="input" type="text" :placeholder="tr('例如：Cursor')" />
          </label>
          <!-- Block 2: Action -->
          <div class="ar-field">
            <span>{{ tr('处理方式') }}</span>
            <Segmented
              :model-value="form.action"
              :options="ACTION_OPTIONS"
              size="sm"
              :label="tr('处理方式')"
              @update:model-value="(v) => (form.action = v)"
            />
          </div>
        </div>

        <label class="ar-field">
          <span>{{ tr('进程名称（每行一个）') }}</span>
          <textarea v-model="form.processNamesText" class="input ar-textarea mono" rows="2" placeholder="Cursor.exe" />
        </label>

        <!-- Block 3: Outbound target -->
        <div v-if="form.action === 'proxy'" class="ar-grid">
          <div class="ar-field">
            <span>{{ tr('出站目标') }}</span>
            <SelectField
              :model-value="form.target_type"
              :options="TARGET_TYPE_OPTIONS"
              :sheet="compact"
              :label="tr('出站目标')"
              data-testid="app-rule-target-type"
              @update:model-value="onFormTargetTypeChange($event as AppRuleTargetType)"
            />
          </div>
          <div v-if="form.target_type !== 'default'" class="ar-field">
            <span>{{ form.target_type === 'static_node' ? tr('静态节点') : tr('目标名称') }}</span>
            <div class="ar-inline-select" :data-testid="form.target_type === 'static_node' ? 'app-rule-static-target-row' : undefined">
              <SelectField
                :model-value="form.target"
                :options="editorTargetOptions"
                :sheet="compact"
                node-names
                :label="form.target_type === 'static_node' ? tr('静态节点') : tr('目标名称')"
                class="ar-flex-select"
                :data-testid="form.target_type === 'static_node' ? 'app-rule-static-target' : 'app-rule-target-select'"
                @update:model-value="form.target = String($event)"
              />
              <button
                v-if="form.target_type === 'static_node'"
                type="button"
                class="btn sm"
                data-testid="app-rule-manage-static-proxies"
                @click="openStaticProxies"
              >
                {{ tr('管理') }}
              </button>
            </div>
            <p v-if="form.target_type === 'static_node' && !staticProxyNames.length" class="ar-hint">
              {{ tr('尚未配置静态节点') }}
            </p>
          </div>
        </div>

        <!-- Collapsible advanced matching, runtime filters, safety flags & split-lanes -->
        <button
          type="button"
          class="ar-editor-disclosure"
          :aria-expanded="editorAdvancedOpen"
          data-testid="app-rule-advanced-toggle"
          @click="editorAdvancedOpen = !editorAdvancedOpen"
        >
          <span>{{ tr('高级匹配与策略（路径、命令行、副通道、网络锁）') }}</span>
          <Icon name="chevron-right" :size="14" class="ar-chevron" :class="{ open: editorAdvancedOpen }" />
        </button>

        <template v-if="editorAdvancedOpen">
          <div class="ar-resolve-box">
            <input
              v-model="resolvePathInput"
              class="input"
              type="text"
              :placeholder="tr('输入本地 .exe / .lnk / .msix / 目录路径并解析')"
            />
            <button
              type="button"
              class="btn sm"
              :disabled="!resolvePathInput.trim() || resolvingPath"
              data-testid="app-rule-resolve-btn"
              @click="resolveLocalAppFile"
            >
              {{ tr('解析路径') }}
            </button>
          </div>

          <div class="ar-grid">
            <label class="ar-field">
              <span>{{ tr('程序完整路径（每行一个）') }}</span>
              <textarea v-model="form.processPathsText" class="input ar-textarea mono" rows="2" />
            </label>
            <label class="ar-field">
              <span>{{ tr('目录前缀（每行一个）') }}</span>
              <textarea v-model="form.dirPrefixesText" class="input ar-textarea mono" rows="2" />
            </label>
          </div>

          <label v-if="isWindows" class="ar-field">
            <span>{{ tr('Windows MSIX PackageFamily') }}</span>
            <textarea v-model="form.msixFamiliesText" class="input ar-textarea mono" rows="2" placeholder="Microsoft.WindowsTerminal_8wekyb3d8bbwe" />
          </label>

          <!-- Shared runtime filters -->
          <div class="ar-section-head">
            <strong>{{ tr('共享运行时过滤（node / python / pwsh 等）') }}</strong>
            <Segmented
              :model-value="form.filter_logic"
              :options="FILTER_LOGIC_OPTIONS"
              size="sm"
              :label="tr('组合逻辑')"
              @update:model-value="(v) => (form.filter_logic = v)"
            />
          </div>
          <div class="ar-grid">
            <label class="ar-field">
              <span>{{ tr('命令行模式（* / ? 通配符）') }}</span>
              <textarea v-model="form.cmdlinePatternsText" class="input ar-textarea mono" rows="2" placeholder="*mcp-server*" />
            </label>
            <label class="ar-field">
              <span>{{ tr('工作目录 CWD 前缀') }}</span>
              <textarea v-model="form.cwdPrefixesText" class="input ar-textarea mono" rows="2" placeholder="C:\Users\dev\project" />
            </label>
          </div>

          <!-- QUIC policy & note -->
          <div class="ar-grid">
            <div class="ar-field">
              <span>{{ tr('QUIC 策略') }}</span>
              <SelectField
                :model-value="form.allowQuicMode"
                :options="QUIC_POLICY_OPTIONS"
                :sheet="compact"
                :label="tr('QUIC 策略')"
                @update:model-value="form.allowQuicMode = $event as 'default' | 'allow' | 'block'"
              />
            </div>
            <label class="ar-field">
              <span>{{ tr('备注（可选）') }}</span>
              <input v-model="form.note" class="input" type="text" />
            </label>
          </div>

          <!-- Behavior & safety flags using native Toggle -->
          <div class="ar-toggle-list">
            <div class="ar-toggle-row">
              <span>{{ tr('继承子进程') }}</span>
              <Toggle
                :model-value="form.inherit_children"
                :label="tr('继承子进程')"
                @update:model-value="form.inherit_children = $event"
              />
            </div>
            <div class="ar-toggle-row">
              <span>{{ tr('目标失效时阻断') }}</span>
              <Toggle
                :model-value="form.fail_closed"
                :label="tr('目标失效时阻断')"
                @update:model-value="form.fail_closed = $event"
              />
            </div>
            <div v-if="form.action === 'proxy'" class="ar-toggle-row">
              <span>{{ tr('放行 Tailscale 直连') }}</span>
              <Toggle
                :model-value="form.bypass_tailscale"
                :label="tr('放行 Tailscale 直连')"
                @update:model-value="form.bypass_tailscale = $event"
              />
            </div>
            <div v-if="form.action === 'proxy'" class="ar-toggle-row">
              <span>{{ tr('放行内网白名单') }}</span>
              <Toggle
                :model-value="form.bypass_lan_whitelist"
                :label="tr('放行内网白名单')"
                @update:model-value="form.bypass_lan_whitelist = $event"
              />
            </div>
            <div v-if="isWindows" class="ar-toggle-row" :title="formKillSwitchDisabledReason ?? undefined">
              <div class="min0">
                <span>{{ tr('按应用持久化网络锁') }}</span>
                <p v-if="formKillSwitchDisabledReason" class="ar-hint">{{ formKillSwitchDisabledReason }}</p>
              </div>
              <Toggle
                :model-value="form.kill_switch"
                :disabled="Boolean(formKillSwitchDisabledReason)"
                :label="tr('按应用持久化网络锁')"
                data-testid="app-rule-kill-switch-toggle"
                @update:model-value="onKillSwitchToggle"
              />
            </div>
          </div>

          <!-- Split-lanes (up to 16) -->
          <div v-if="form.action === 'proxy'" class="ar-split-section">
            <div class="ar-section-head">
              <strong>{{ tr('大流量副通道 ({0}/16)', { 0: form.split_lanes.length }) }}</strong>
              <button type="button" class="btn sm" data-testid="app-rule-add-split-lane" @click="startAddSplitLane()">
                {{ tr('添加副通道') }}
              </button>
            </div>

            <div v-for="(lane, idx) in form.split_lanes" :key="lane.id" class="ar-lane-row">
              <div class="min0">
                <div class="ar-rule-head">
                  <span class="ar-rule-name">{{ lane.name || lane.id }}</span>
                  <span class="ar-action-text muted">{{ lane.action === 'target' ? (lane.target || tr('备用目标')) : lane.action === 'default_rules' ? tr('默认分流') : lane.action === 'block' ? tr('阻止') : tr('直连') }}</span>
                  <span v-for="p in lane.presets" :key="p" class="ar-rule-extras">· {{ presetLabel(p) }}</span>
                </div>
                <div class="ar-rule-sub mono">
                  {{ [
                    lane.child_processes.length ? `${tr('子进程')}: ${lane.child_processes.join(', ')}` : '',
                    lane.domains.length ? `${tr('域名')}: ${lane.domains.slice(0, 3).join(', ')}` : '',
                  ].filter(Boolean).join(' · ') }}
                </div>
              </div>
              <div class="ar-rule-actions">
                <button type="button" class="btn ghost sm" :disabled="idx === 0" @click="moveSplitLane(idx, -1)">↑</button>
                <button type="button" class="btn ghost sm" :disabled="idx === form.split_lanes.length - 1" @click="moveSplitLane(idx, 1)">↓</button>
                <button type="button" class="icon-btn sm" :aria-label="tr('编辑')" @click="startEditSplitLane(idx)"><Icon name="edit" :size="14" /></button>
                <button type="button" class="icon-btn sm danger-text" :aria-label="tr('删除')" @click="removeSplitLane(idx)"><Icon name="trash" :size="14" /></button>
              </div>
            </div>

            <!-- Inline split-lane editor -->
            <div v-if="editingLaneIndex !== null" class="ar-lane-editor" data-testid="split-lane-editor">
              <div class="ar-grid">
                <label class="ar-field">
                  <span>{{ tr('副通道名称') }}</span>
                  <input v-model="laneForm.name" class="input" type="text" :placeholder="tr('例如：开发包下载')" />
                </label>
                <div class="ar-field">
                  <span>{{ tr('副通道出站') }}</span>
                  <SelectField
                    :model-value="laneForm.action"
                    :options="LANE_ACTION_OPTIONS"
                    :sheet="compact"
                    :label="tr('副通道出站')"
                    @update:model-value="laneForm.action = $event as SplitLaneAction"
                  />
                </div>
              </div>
              <div v-if="laneForm.action === 'target'" class="ar-field">
                <span>{{ tr('备用目标') }}</span>
                <SelectField
                  :model-value="laneForm.target"
                  :options="laneTargetOptions"
                  :sheet="compact"
                  node-names
                  :label="tr('备用目标')"
                  @update:model-value="laneForm.target = String($event)"
                />
              </div>
              <div class="ar-field">
                <span>{{ tr('内置高流量预设') }}</span>
                <div class="ar-preset-list">
                  <div v-for="preset in presets" :key="preset.id" class="ar-preset-item">
                    <div class="ar-preset-main min0">
                      <Toggle
                        :model-value="laneForm.presets.includes(preset.id as SplitLanePreset)"
                        :label="presetLabel(preset.id)"
                        :data-testid="`split-lane-preset-${preset.id}`"
                        @update:model-value="toggleLanePreset(preset.id as SplitLanePreset)"
                      />
                      <span class="ar-preset-name">{{ presetLabel(preset.id) }}</span>
                    </div>
                    <button
                      type="button"
                      class="btn ghost sm"
                      @click="previewPresetId = previewPresetId === preset.id ? null : preset.id"
                    >
                      {{ previewPresetId === preset.id ? tr('收起') : tr('预览 ({0})', { 0: preset.domains.length }) }}
                    </button>
                  </div>
                </div>
                <div v-if="previewPresetId" class="ar-preset-preview">
                  <div class="ar-hint">{{ presetDesc(previewPresetId) }}</div>
                  <div class="mono ar-preset-domains">
                    {{ (presets.find((p) => p.id === previewPresetId)?.domains ?? []).join(', ') }}
                  </div>
                </div>
              </div>
              <div class="ar-grid">
                <label class="ar-field">
                  <span>{{ tr('子进程名（逗号分隔）') }}</span>
                  <input v-model="laneForm.childProcessesText" class="input mono" placeholder="git.exe, cargo.exe" />
                </label>
                <label class="ar-field">
                  <span>{{ tr('域名（每行一条）') }}</span>
                  <textarea v-model="laneForm.domainsText" class="input ar-textarea mono" rows="2" placeholder="+.npmjs.org" />
                </label>
              </div>
              <div class="ar-rule-actions">
                <button type="button" class="btn sm" @click="editingLaneIndex = null">{{ tr('取消') }}</button>
                <button type="button" class="btn sm primary" data-testid="split-lane-commit" @click="commitSplitLane">
                  {{ tr('确认副通道') }}
                </button>
              </div>
            </div>
          </div>
        </template>
      </div>

      <template #footer>
        <button type="button" class="btn" @click="editorOpen = false">{{ tr('取消') }}</button>
        <button type="button" class="btn primary" :disabled="busy" data-testid="app-rule-save" @click="submitRule">
          {{ tr('保存规则') }}
        </button>
      </template>
    </Modal>

    <!-- Installed Apps, Running Processes & Local File Picker Modal -->
    <Modal
      v-if="pickerOpen"
      :open="pickerOpen"
      :title="tr('选择应用')"
      detent="tall"
      wide
      @close="pickerOpen = false"
    >
      <div class="ar-picker" :class="{ compact: props.compact }" data-testid="app-rule-picker-modal">
        <div class="ar-picker-toolbar">
          <Segmented
            :model-value="pickerTab"
            :options="PICKER_TABS"
            size="sm"
            :label="tr('应用来源')"
            @update:model-value="(v) => (pickerTab = v)"
          />
          <div v-if="pickerTab !== 'file'" class="search ar-picker-search">
            <Icon name="search" :size="14" />
            <input
              v-model="pickerSearch"
              type="search"
              :placeholder="tr('搜索名称或进程…')"
              :aria-label="tr('搜索名称或进程…')"
            />
          </div>
        </div>

        <template v-if="pickerTab === 'file'">
          <p v-if="pickerFileError" class="ar-error" role="alert">{{ pickerFileError }}</p>
          <div class="ar-resolve-box">
            <input
              v-model="pickerFilePath"
              class="input"
              type="text"
              :placeholder="tr('输入本地 .exe / .lnk / .msix / 目录路径并解析')"
              data-testid="picker-file-input"
              @keydown.enter.prevent="resolvePickerFile"
            />
            <button
              type="button"
              class="btn sm primary"
              :disabled="!pickerFilePath.trim() || pickerFileResolving"
              data-testid="picker-resolve-btn"
              @click="resolvePickerFile"
            >
              {{ tr('解析路径') }}
            </button>
          </div>
          <div v-if="resolvedFileCandidates.length" class="ar-picker-list">
            <button
              v-for="cand in resolvedFileCandidates"
              :key="cand.key"
              type="button"
              role="checkbox"
              :aria-checked="selectedCandidates.has(cand.key)"
              class="ar-picker-item"
              :class="{ selected: selectedCandidates.has(cand.key) }"
              @click="toggleCandidate(cand)"
            >
              <span class="ar-check-box" :class="{ checked: selectedCandidates.has(cand.key) }" aria-hidden="true">
                <Icon v-if="selectedCandidates.has(cand.key)" name="check" :size="12" :stroke="2.6" />
              </span>
              <span class="ar-app-slot sm" aria-hidden="true">
                <img v-if="cand.icon" :src="cand.icon" alt="" class="ar-app-icon sm" />
                <span v-else class="ar-avatar sm">{{ appInitial(cand.name) }}</span>
              </span>
              <span class="ar-picker-meta min0">
                <span class="ar-rule-name ellipsis">{{ cand.name }}</span>
                <span class="ar-rule-sub mono">{{ cand.subtitle }}</span>
              </span>
            </button>
          </div>
        </template>

        <p v-else-if="pickerLoading" class="ar-hint">{{ tr('正在读取列表…') }}</p>
        <p v-else-if="pickerReason" class="ar-hint">
          {{ pickerReason === 'sandbox' ? tr('当前沙盒模式不支持枚举系统进程') : tr('当前平台不支持枚举应用进程') }}
        </p>

        <div v-else-if="pickerTab === 'apps'" class="ar-picker-list">
          <div v-if="!filteredInstalledApps.length" class="ar-empty">
            <span>{{ tr('未找到匹配的应用') }}</span>
          </div>
          <button
            v-for="app in filteredInstalledApps"
            :key="installedAppKey(app)"
            type="button"
            :role="pickerMode === 'batch' ? 'checkbox' : undefined"
            :aria-checked="pickerMode === 'batch' ? selectedCandidates.has(installedAppKey(app)) : undefined"
            class="ar-picker-item"
            :class="{ selected: pickerMode === 'batch' && selectedCandidates.has(installedAppKey(app)) }"
            :disabled="app.protected"
            :title="app.path || app.package_family || app.process_name"
            :data-testid="`picker-app-${app.process_name || app.name}`"
            @click="onPickInstalledApp(app)"
          >
            <span
              v-if="pickerMode === 'batch'"
              class="ar-check-box"
              :class="{ checked: selectedCandidates.has(installedAppKey(app)) }"
              aria-hidden="true"
            >
              <Icon v-if="selectedCandidates.has(installedAppKey(app))" name="check" :size="12" :stroke="2.6" />
            </span>
            <span class="ar-app-slot sm" aria-hidden="true">
              <img v-if="app.icon" :src="app.icon" alt="" class="ar-app-icon sm" />
              <span v-else class="ar-avatar sm">{{ appInitial(app.name) }}</span>
            </span>
            <span class="ar-picker-meta min0">
              <span class="ar-rule-name ellipsis">{{ app.name }}</span>
              <span class="ar-rule-sub mono">{{ app.process_name || shortPathLabel(app.path) }}</span>
            </span>
            <span v-if="app.protected" class="ar-picker-tag warn">{{ tr('受保护') }}</span>
            <Icon v-else-if="pickerMode === 'single'" name="chevron-right" :size="14" class="ar-picker-arrow" />
          </button>
        </div>

        <div v-else class="ar-picker-list">
          <div v-if="!filteredRunningProcesses.length" class="ar-empty">
            <span>{{ tr('未找到匹配的进程') }}</span>
          </div>
          <div v-for="proc in filteredRunningProcesses" :key="proc.name" class="ar-proc-group">
            <div class="ar-proc-row">
              <button
                type="button"
                :role="pickerMode === 'batch' ? 'checkbox' : undefined"
                :aria-checked="pickerMode === 'batch' ? selectedCandidates.has(runningProcKey(proc)) : undefined"
                class="ar-picker-item"
                :class="{ selected: pickerMode === 'batch' && selectedCandidates.has(runningProcKey(proc)) }"
                :disabled="proc.protected"
                :title="proc.path || proc.msix_package_family || proc.name"
                @click="onPickRunningProcess(proc)"
              >
                <span
                  v-if="pickerMode === 'batch'"
                  class="ar-check-box"
                  :class="{ checked: selectedCandidates.has(runningProcKey(proc)) }"
                  aria-hidden="true"
                >
                  <Icon v-if="selectedCandidates.has(runningProcKey(proc))" name="check" :size="12" :stroke="2.6" />
                </span>
                <span class="ar-app-slot sm" aria-hidden="true">
                  <img v-if="processIcon(proc)" :src="processIcon(proc)!" alt="" class="ar-app-icon sm" />
                  <span v-else class="ar-avatar sm">{{ appInitial(proc.name) }}</span>
                </span>
                <span class="ar-picker-meta min0">
                  <span class="ar-rule-name ellipsis">{{ proc.name }}</span>
                  <span class="ar-rule-sub mono">{{ shortPathLabel(proc.path) || proc.name }}</span>
                </span>
                <span v-if="proc.protected" class="ar-picker-tag warn">{{ tr('受保护') }}</span>
                <span v-else-if="proc.is_shared_runtime" class="ar-picker-tag">{{ tr('共享运行时') }}</span>
                <Icon v-else-if="pickerMode === 'single'" name="chevron-right" :size="14" class="ar-picker-arrow" />
              </button>
              <button
                v-if="(proc.active_instances?.length ?? 0) > 0"
                type="button"
                class="btn ghost sm ar-expand-btn"
                :aria-expanded="isProcExpanded(proc)"
                :data-testid="`picker-expand-proc-${proc.name}`"
                @click="toggleProcExpand(proc.name)"
              >
                <Icon name="chevron-right" :size="13" class="ar-chevron" :class="{ open: isProcExpanded(proc) }" />
                {{ isProcExpanded(proc) ? tr('收起') : tr('展开') }} ({{ proc.active_instances!.length }})
              </button>
            </div>
            <template v-if="(proc.active_instances?.length ?? 0) > 0 && isProcExpanded(proc)">
              <button
                v-for="inst in proc.active_instances"
                :key="inst.pid"
                type="button"
                :role="pickerMode === 'batch' ? 'checkbox' : undefined"
                :aria-checked="pickerMode === 'batch' ? selectedCandidates.has(runningProcKey(proc, inst)) : undefined"
                class="ar-instance-item"
                :class="{ selected: pickerMode === 'batch' && selectedCandidates.has(runningProcKey(proc, inst)) }"
                :disabled="inst.protected"
                @click="onPickRunningProcess(proc, inst)"
              >
                <span
                  v-if="pickerMode === 'batch'"
                  class="ar-check-box"
                  :class="{ checked: selectedCandidates.has(runningProcKey(proc, inst)) }"
                  aria-hidden="true"
                >
                  <Icon v-if="selectedCandidates.has(runningProcKey(proc, inst))" name="check" :size="12" :stroke="2.6" />
                </span>
                <span class="ar-picker-meta min0">
                  <span class="ar-rule-sub mono">PID {{ inst.pid }} · {{ inst.cmdline_sanitized || inst.name }}</span>
                  <span v-if="inst.cwd" class="ar-rule-sub mono">{{ inst.cwd }}</span>
                </span>
                <span class="ar-picker-tag">{{ tr('按此实例') }}</span>
              </button>
            </template>
          </div>
        </div>

        <!-- Batch action & target bar -->
        <div v-if="pickerMode === 'batch'" class="ar-batch-bar" data-testid="picker-batch-bar">
          <span class="ar-batch-label">
            {{ selectedCandidates.size
              ? tr('已选 {0} 个应用', { 0: selectedCandidates.size })
              : tr('统一动作与出站目标') }}
          </span>
          <div class="ar-batch-controls">
            <Segmented
              :model-value="batchAction"
              :options="ACTION_OPTIONS"
              size="sm"
              :label="tr('处理方式')"
              data-testid="picker-batch-action"
              @update:model-value="(v) => (batchAction = v)"
            />
            <SelectField
              v-if="batchAction === 'proxy'"
              :model-value="batchTargetEncoded"
              :options="sharedTargetOptions"
              :sheet="compact"
              size="sm"
              node-names
              :label="tr('出站目标')"
              class="ar-batch-target"
              data-testid="picker-batch-target"
              @update:model-value="batchTargetEncoded = String($event)"
            />
          </div>
        </div>
      </div>

      <template #footer>
        <button
          v-if="pickerMode === 'batch'"
          type="button"
          class="btn ghost sm ar-footer-lead"
          data-testid="picker-custom-new"
          @click="openCustomFromPicker"
        >
          {{ tr('自定义新建') }}
        </button>
        <button type="button" class="btn" @click="pickerOpen = false">{{ tr('取消') }}</button>
        <button
          v-if="pickerMode === 'batch'"
          type="button"
          class="btn primary"
          :disabled="!selectedCandidates.size || busy"
          data-testid="picker-batch-commit"
          @click="commitBatchPicker"
        >
          {{ tr('批量添加（{0}）', { 0: selectedCandidates.size }) }}
        </button>
      </template>
    </Modal>

    <!-- Global LAN / NAS Whitelist Modal -->
    <Modal
      v-if="lanModalOpen"
      :open="lanModalOpen"
      :title="tr('全局内网 / NAS 直连白名单')"
      :subtitle="tr('最多 32 条私有网段；自动排除默认网关，严禁放行 53 / 853 端口')"
      detent="medium"
      wide
      @close="lanModalOpen = false"
    >
      <div class="ar-form" data-testid="lan-whitelist-modal">
        <p v-if="lanError" class="ar-error" role="alert">{{ lanError }}</p>
        <div class="ar-grid">
          <input v-model="newLanCidr" class="input mono" :placeholder="tr('私有 IP / CIDR，如 192.168.1.0/24')" />
          <input v-model="newLanPorts" class="input mono" :placeholder="tr('可选端口（逗号分隔，禁 53/853）')" />
          <input v-model="newLanNote" class="input" :placeholder="tr('备注（如 NAS）')" />
          <button type="button" class="btn sm primary" @click="addLanEntry">{{ tr('添加条目') }}</button>
        </div>

        <div v-for="(entry, idx) in lanDraft" :key="`${entry.cidr}-${idx}`" class="ar-picker-row">
          <div class="min0 mono">
            {{ entry.cidr }}
            <span v-if="entry.ports?.length"> : {{ entry.ports.join(',') }}</span>
            <span v-if="entry.note" class="ar-hint"> ({{ entry.note }})</span>
          </div>
          <button type="button" class="btn ghost sm" @click="removeLanEntry(idx)">{{ tr('移除') }}</button>
        </div>
      </div>

      <template #footer>
        <button type="button" class="btn" @click="lanModalOpen = false">{{ tr('取消') }}</button>
        <button type="button" class="btn primary" :disabled="busy" @click="saveLanWhitelist">{{ tr('保存白名单') }}</button>
      </template>
    </Modal>

    <!-- Cross-Subscription Static Proxies Modal (R3) -->
    <Modal
      v-if="staticModalOpen"
      :open="staticModalOpen"
      :title="tr('跨订阅静态节点')"
      :subtitle="tr('最多 64 个单节点快照；切换订阅后仍可供应用规则固定出站')"
      detent="tall"
      wide
      @close="staticModalOpen = false"
    >
      <div class="ar-form" :class="{ compact: props.compact }" data-testid="static-proxies-modal">
        <p v-if="staticError" class="ar-error" role="alert">{{ staticError }}</p>

        <!-- Primary one-click pin from active subscription -->
        <div v-if="pinNodeOptions.length" class="ar-pin-section" data-testid="static-proxy-pin-section">
          <div class="ar-pin-title">{{ tr('从当前订阅节点一键固定') }}</div>
          <div class="ar-pin-row">
            <SelectField
              v-model="pinNodeName"
              :options="pinNodeOptions"
              :sheet="compact"
              size="sm"
              node-names
              :label="tr('选择节点')"
              class="ar-pin-select"
              data-testid="static-proxy-pin-select"
            />
            <input
              v-model="pinAlias"
              class="input sm ar-pin-alias"
              type="text"
              :placeholder="tr('留空则沿用原节点名')"
              :aria-label="tr('静态节点别名（可选）')"
              data-testid="static-proxy-pin-alias"
            />
            <button
              type="button"
              class="btn sm primary"
              :disabled="!pinNodeName || busy"
              data-testid="static-proxy-pin-btn"
              @click="pinSelectedNode"
            >
              <Icon name="pin" :size="13" />{{ tr('固定为静态节点') }}
            </button>
          </div>
        </div>

        <!-- Saved static proxies list (always redacted summary) -->
        <div v-if="!staticDraft.length" class="ar-empty">
          <span>{{ tr('尚未添加跨订阅静态节点') }}</span>
        </div>
        <div v-for="(sp, idx) in staticDraft" :key="`${sp.id}-${idx}`" class="ar-picker-row">
          <div class="min0">
            <div class="ar-rule-head">
              <span class="ar-rule-name">{{ sp.name }}</span>
              <span v-if="sp.source_profile" class="ar-rule-extras">· {{ sp.source_profile }}</span>
            </div>
            <div class="ar-rule-sub mono" :data-testid="`static-proxy-summary-${idx}`">
              {{ summarizeStaticProxyYaml(sp.raw_yaml) }}
            </div>
          </div>
          <div class="ar-rule-actions">
            <button
              type="button"
              class="icon-btn sm"
              :title="tr('编辑')"
              :aria-label="tr('编辑')"
              @click="startEditStaticProxy(idx)"
            >
              <Icon name="edit" :size="14" />
            </button>
            <button
              type="button"
              class="icon-btn sm danger-text"
              :title="tr('移除')"
              :aria-label="tr('移除')"
              @click="removeStaticProxy(idx)"
            >
              <Icon name="trash" :size="14" />
            </button>
          </div>
        </div>

        <!-- Collapsible advanced manual YAML editor -->
        <button
          type="button"
          class="ar-editor-disclosure"
          :aria-expanded="staticYamlOpen"
          data-testid="static-proxy-yaml-toggle"
          @click="staticYamlOpen = !staticYamlOpen"
        >
          <span>{{ tr('手动导入 YAML（高级）') }}</span>
          <Icon name="chevron-right" :size="14" class="ar-chevron" :class="{ open: staticYamlOpen }" />
        </button>

        <template v-if="staticYamlOpen">
          <div class="ar-grid">
            <label class="ar-field">
              <span>{{ tr('静态节点名称') }}</span>
              <input
                v-model="staticForm.name"
                class="input"
                data-testid="static-proxy-name-input"
                :placeholder="tr('例如：JP-Static-01')"
              />
            </label>
            <label class="ar-field">
              <span>{{ tr('来源说明（可选）') }}</span>
              <input
                v-model="staticForm.source_profile"
                class="input"
                data-testid="static-proxy-source-input"
                :placeholder="tr('例如：主订阅快照')"
              />
            </label>
          </div>
          <label class="ar-field">
            <span>{{ tr('单节点 YAML（Clash proxies 条目对象）') }}</span>
            <textarea
              v-model="staticForm.raw_yaml"
              class="input ar-textarea mono"
              rows="4"
              data-testid="static-proxy-yaml-input"
              placeholder="name: JP-Static-01&#10;type: vless&#10;server: example.com&#10;port: 443"
            />
          </label>
          <div class="ar-rule-actions">
            <button
              v-if="editingStaticIndex !== null"
              type="button"
              class="btn sm"
              @click="resetStaticForm"
            >
              {{ tr('取消编辑') }}
            </button>
            <button
              type="button"
              class="btn sm"
              data-testid="static-proxy-commit-btn"
              @click="commitStaticProxy"
            >
              {{ editingStaticIndex !== null ? tr('更新静态节点') : tr('添加到列表') }}
            </button>
          </div>
        </template>
      </div>

      <template #footer>
        <button type="button" class="btn" @click="staticModalOpen = false">{{ tr('取消') }}</button>
        <button type="button" class="btn primary" :disabled="busy" data-testid="static-proxy-save-btn" @click="saveStaticProxies">
          {{ tr('保存静态节点') }}
        </button>
      </template>
    </Modal>

    <!-- Per-App Persistent WFP Kill Switch Risk Confirmation Modal (R8) -->
    <Modal
      v-if="killSwitchConfirmOpen"
      :open="killSwitchConfirmOpen"
      :title="tr('确认开启按应用持久化 WFP Kill Switch')"
      detent="auto"
      @close="cancelEnableKillSwitch"
    >
      <div class="ar-form" data-testid="app-rule-kill-switch-confirm-modal">
        <p class="ar-hint">
          {{ tr('开启后将通过 Windows 原生 WFP 注册持久化阻断规则（仅作用于当前规则配置的程序路径或 MSIX PackageFamily）。') }}
        </p>
        <p class="ar-hint">
          {{ tr('当 Billow 服务停止、意外崩溃、引擎离线、系统重启或绑定目标失效时，该应用将被持久化阻断联网以防止直连泄漏。') }}
        </p>
        <p class="ar-hint">
          {{ tr('如需紧急恢复联网，可在「设置 › TUN 与接管」点击「紧急解除网络锁」，或在管理员终端执行 billow-service unlock-all。') }}
        </p>
      </div>
      <template #footer>
        <button type="button" class="btn" data-testid="app-rule-kill-switch-cancel" @click="cancelEnableKillSwitch">
          {{ tr('取消') }}
        </button>
        <button type="button" class="btn primary" data-testid="app-rule-kill-switch-confirm" @click="confirmEnableKillSwitch">
          {{ tr('确认开启') }}
        </button>
      </template>
    </Modal>
  </div>
</template>

<style scoped>
.app-rules-panel {
  display: flex;
  flex-direction: column;
  gap: 14px;
  width: 100%;
  max-width: 1040px;
  min-width: 0;
}

/* Compact single-line notices */
.ar-strip {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 14px;
  border-radius: var(--radius-sm);
  font-size: 13px;
  line-height: 1.4;
  color: var(--text);
  background: var(--surface-2);
  min-width: 0;
}

.ar-strip.warn {
  background: var(--fair-soft);
}

.ar-degrade-strip {
  align-items: flex-start;
}

.ar-degrade-list {
  margin: 4px 0 0;
  padding-left: 18px;
  font-size: 12.5px;
  color: var(--text-2);
}

/* Top single-line compact status bar */
.ar-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  padding: 12px 16px;
  min-width: 0;
}

.ar-bar.is-off {
  flex-wrap: nowrap;
  padding: 14px 16px;
}

.ar-bar-off-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ar-bar-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
  white-space: nowrap;
}

.ar-bar-sub {
  font-size: 12.5px;
  color: var(--text-2);
}

.ar-bar-count {
  font-size: 12px;
  color: var(--text-3);
}

.ar-bar-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  flex: 1 1 auto;
}

.ar-bar-switch {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  flex: none;
}

.ar-bar-sep {
  width: 1px;
  height: 18px;
  background: var(--separator);
  flex: none;
}

.ar-bar-policy {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

.ar-bar:has(.menu),
.ar-list-card:has(.menu),
.ar-rule-row:has(.menu) {
  position: relative;
  z-index: var(--z-menu);
  overflow: visible;
}

.ar-bar-policy :deep(.ar-policy-select) {
  width: auto;
  min-width: 112px;
}

.ar-bar-policy :deep(.ar-policy-target) {
  width: auto;
  min-width: 132px;
  max-width: 210px;
}

.ar-bar-right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  flex: 0 1 auto;
  min-width: 0;
}

.ar-search-box {
  width: 184px;
  min-width: 136px;
  flex: 0 1 200px;
}

/* Airy onboarding section */
.ar-onboard {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 16px 4px 8px;
  min-width: 0;
}

.ar-onboard-lead {
  margin: 0;
  font-size: 13px;
  color: var(--text-2);
}

.ar-quick-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.ar-quick-item {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  max-width: 220px;
  min-height: 36px;
  padding: 6px 10px 6px 8px;
  border: 1px solid var(--card-border-subtle);
  border-radius: var(--radius-sm);
  background: var(--card-bg);
  color: var(--text);
  font-size: 13px;
  cursor: pointer;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease);
}

.ar-quick-item:hover:not(:disabled) {
  background: var(--hover);
  border-color: var(--accent-ring);
}

.ar-quick-name {
  min-width: 0;
  font-weight: 500;
}

.ar-quick-plus {
  color: var(--text-3);
  flex: none;
}

.ar-onboard-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

/* Rules list card */
.ar-list-card {
  padding: 0;
}

.ar-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  flex-wrap: wrap;
  gap: 10px;
  padding: 24px 16px;
  font-size: 13px;
  color: var(--text-2);
  text-align: center;
}

.ar-rule-row {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 11px 16px;
  min-width: 0;
  transition: background var(--dur-fast) var(--ease);
}

.ar-rule-row + .ar-rule-row {
  border-top: 1px solid var(--separator);
}

.ar-rule-row:hover {
  background: var(--hover);
}

.ar-rule-row:first-child {
  border-top-left-radius: var(--radius-card);
  border-top-right-radius: var(--radius-card);
}

.ar-rule-row:last-child {
  border-bottom-left-radius: var(--radius-card);
  border-bottom-right-radius: var(--radius-card);
}

.ar-rule-row.disabled .ar-rule-identity,
.ar-rule-row.disabled .ar-rule-controls {
  opacity: 0.52;
}

.ar-rule-identity {
  display: flex;
  align-items: center;
  gap: 12px;
  flex: 1 1 200px;
  min-width: 0;
}

.ar-app-slot {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  flex: none;
}

.ar-app-slot.sm {
  width: 24px;
  height: 24px;
}

.ar-app-icon {
  width: 28px;
  height: 28px;
  border-radius: 7px;
  object-fit: contain;
}

.ar-app-icon.sm {
  width: 22px;
  height: 22px;
  border-radius: 5px;
}

.ar-avatar {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: 7px;
  background: var(--surface-2);
  color: var(--text-2);
  font-size: 12px;
  font-weight: 600;
  flex: none;
}

.ar-avatar.sm {
  width: 22px;
  height: 22px;
  border-radius: 5px;
  font-size: 11px;
}

.ar-rule-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1 1 auto;
}

.ar-rule-head {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 6px;
}

.ar-rule-name {
  font-weight: 600;
  font-size: 13.5px;
  color: var(--text);
}

.ar-rule-sub {
  font-size: 12px;
  color: var(--text-2);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ar-rule-extras {
  color: var(--text-2);
  font-size: 12px;
}

.ar-rule-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 0 1 auto;
  min-width: 0;
}

.ar-rule-controls :deep(.ar-inline-action) {
  min-width: 92px;
  width: auto;
  flex: none;
}

.ar-rule-controls :deep(.ar-inline-action.proxy) {
  color: var(--accent-ink);
}

.ar-rule-controls :deep(.ar-inline-action.direct) {
  color: var(--good-ink);
}

.ar-rule-controls :deep(.ar-inline-action.block) {
  color: var(--fair-ink);
}

.ar-rule-controls :deep(.ar-inline-target) {
  width: auto;
  min-width: 140px;
  max-width: 210px;
}

.ar-rule-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: none;
}

.ar-action-text {
  font-size: 12px;
  font-weight: 500;
}

.ar-action-text.muted {
  color: var(--text-2);
}

/* Modal forms & controls */
.ar-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.ar-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px 12px;
}

.ar-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: 12.5px;
  color: var(--text-2);
  min-width: 0;
}

.ar-inline-select {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.ar-inline-select :deep(.ar-flex-select) {
  flex: 1 1 auto;
  width: auto;
  min-width: 0;
}

.ar-textarea {
  resize: vertical;
  min-height: 54px;
}

.ar-picker-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.ar-resolve-box {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.ar-resolve-box > .input {
  flex: 1 1 auto;
  min-width: 0;
}

.ar-resolve-box > .btn {
  flex: none;
  white-space: nowrap;
}

.ar-editor-disclosure {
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

.ar-editor-disclosure:hover {
  color: var(--text);
}

.ar-chevron {
  transition: transform var(--dur-fast) var(--ease);
}

.ar-chevron.open {
  transform: rotate(90deg);
}

.ar-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--separator);
  font-size: 13px;
}

.ar-toggle-list {
  display: flex;
  flex-direction: column;
  border-top: 1px solid var(--separator);
}

.ar-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 2px;
  border-bottom: 1px solid var(--separator);
  font-size: 13px;
  color: var(--text);
}

.ar-hint {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--text-2);
}

.ar-error {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--radius-xs);
  background: var(--poor-soft);
  color: var(--poor-ink);
  font-size: 12.5px;
}

.ar-split-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ar-lane-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 0;
  border-top: 1px solid var(--separator);
}

.ar-lane-editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 10px;
  border-top: 1px dashed var(--separator);
}

.ar-preset-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.ar-preset-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 4px 0;
}

.ar-preset-main {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.ar-preset-name {
  font-size: 13px;
  color: var(--text);
}

.ar-preset-preview {
  margin-top: 4px;
  padding: 8px 10px;
  border-radius: var(--radius-xs);
  background: var(--surface-2);
}

.ar-preset-domains {
  margin-top: 4px;
  font-size: 11.5px;
  color: var(--text);
  word-break: break-all;
}

/* Picker Modal */
.ar-picker {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.ar-picker-toolbar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.ar-picker-search {
  flex: 1 1 180px;
  min-width: 150px;
}

.ar-picker-list {
  display: flex;
  flex-direction: column;
  max-height: 360px;
  overflow: auto;
}

.ar-picker-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 4px;
  border-top: 1px solid var(--separator);
  min-width: 0;
}

.ar-proc-group {
  display: flex;
  flex-direction: column;
}

.ar-proc-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.ar-expand-btn {
  flex: none;
  white-space: nowrap;
}

.ar-picker-item {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: 1 1 auto;
  width: 100%;
  min-height: 40px;
  padding: 7px 10px;
  border: 0;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--text);
  text-align: left;
  cursor: pointer;
  transition: background var(--dur-fast) var(--ease);
  min-width: 0;
}

.ar-picker-item:hover:not(:disabled) {
  background: var(--hover);
}

.ar-picker-item.selected {
  background: var(--accent-soft);
}

.ar-picker-item:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

.ar-check-box {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  border-radius: 5px;
  border: 1.5px solid var(--border);
  background: transparent;
  color: var(--on-accent);
  flex: none;
  transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease);
}

.ar-check-box.checked {
  border-color: var(--accent);
  background: var(--accent);
}

.ar-picker-meta {
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ar-picker-tag {
  font-size: 11.5px;
  color: var(--text-2);
  flex: none;
}

.ar-picker-tag.warn {
  color: var(--fair-ink);
}

.ar-picker-arrow {
  color: var(--text-3);
  opacity: 0;
  flex: none;
  transition: opacity var(--dur-fast) var(--ease);
}

.ar-picker-item:hover:not(:disabled) .ar-picker-arrow {
  opacity: 1;
}

.ar-instance-item {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: 36px;
  padding: 6px 10px 6px 40px;
  border: 0;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--text-2);
  text-align: left;
  cursor: pointer;
}

.ar-instance-item:hover:not(:disabled) {
  background: var(--hover);
  color: var(--text);
}

.ar-instance-item.selected {
  background: var(--accent-soft);
  color: var(--text);
}

.ar-batch-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding-top: 12px;
  border-top: 1px solid var(--separator);
}

.ar-batch-label {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--text-2);
}

.ar-batch-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

.ar-batch-controls :deep(.ar-batch-target) {
  width: auto;
  min-width: 150px;
  max-width: 220px;
}

.ar-footer-lead {
  margin-right: auto;
}

/* Static proxies one-click pin */
.ar-pin-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--radius-sm);
  background: var(--surface-2);
}

.ar-pin-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
}

.ar-pin-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

.ar-pin-row :deep(.ar-pin-select) {
  flex: 1 1 200px;
  width: auto;
  min-width: 160px;
}

.ar-pin-alias {
  flex: 1 1 150px;
  min-width: 130px;
}

/* Responsive layout for narrow viewports (360 / 390 / 768px) */
@container main (max-width: 780px) {
  .ar-bar-sep {
    display: none;
  }

  .ar-rule-row {
    flex-wrap: wrap;
    row-gap: 10px;
  }

  .ar-rule-controls {
    order: 3;
    flex: 1 0 100%;
    padding-left: 40px;
  }

  .ar-rule-controls :deep(.ar-inline-target) {
    flex: 1 1 140px;
    min-width: 0;
    max-width: none;
  }
}

.app-rules-panel.compact .ar-bar-sep {
  display: none;
}

.app-rules-panel.compact .ar-bar-right {
  width: 100%;
}

.app-rules-panel.compact .ar-search-box {
  flex: 1 1 140px;
  width: auto;
}

.app-rules-panel.compact .ar-bar-policy :deep(.ar-policy-select),
.app-rules-panel.compact .ar-bar-policy :deep(.ar-policy-target) {
  min-height: var(--touch-min);
}

.app-rules-panel.compact .ar-rule-row {
  flex-wrap: wrap;
  row-gap: 10px;
}

.app-rules-panel.compact .ar-rule-controls {
  order: 3;
  flex: 1 0 100%;
  padding-left: 0;
}

.app-rules-panel.compact .ar-rule-controls :deep(.ar-inline-action) {
  min-height: var(--touch-min);
}

.app-rules-panel.compact .ar-rule-controls :deep(.ar-inline-target) {
  flex: 1 1 140px;
  min-width: 0;
  max-width: none;
  min-height: var(--touch-min);
}

.app-rules-panel.compact .ar-quick-item,
.app-rules-panel.compact .ar-rule-actions .icon-btn,
.app-rules-panel.compact .ar-bar-right .icon-btn {
  min-height: var(--touch-min);
}

.app-rules-panel.compact .ar-rule-actions .icon-btn,
.app-rules-panel.compact .ar-bar-right .icon-btn {
  min-width: var(--touch-min);
}

.ar-picker.compact .ar-picker-item,
.ar-picker.compact .ar-instance-item {
  min-height: var(--touch-min);
}

.ar-picker.compact .ar-batch-controls :deep(.ar-batch-target) {
  flex: 1 1 150px;
  min-width: 0;
  max-width: none;
  min-height: var(--touch-min);
}

.ar-form.compact .ar-pin-row :deep(.ar-pin-select),
.ar-form.compact .ar-pin-alias {
  min-height: var(--touch-min);
}
</style>
