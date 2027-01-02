<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import DnsImpactNotice from '../../components/DnsImpactNotice.vue'
import Icon from '../../components/Icon.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import EditorDialog from '../../components/settings/EditorDialog.vue'
import ListEditorDialog from '../../components/settings/ListEditorDialog.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import ResetSection from './ResetSection.vue'
import SnifferSection from './SnifferSection.vue'
import { locale, tr } from '../../lib/i18n'
import { listSummary, useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import { defaultDns, defaultFallbackFilter, isCidrEntry, type DnsSettings, type FallbackFilterSettings } from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
const bi = (zh: string, en: string) => (locale.value === 'en' ? en : zh)
const { current, save } = useSettingsSave()
const snap = computed(() => store.snapshot.value)
const dns = computed(() => current.value.dns)
const dnsOverrideOn = computed(() => snap.value.settings.dns_override)
const busy = computed(() => Boolean(store.busy.settings))
const isDesktopTakeover = computed(() => !store.isAndroid.value && !store.isIos.value && !snap.value.packet_tunnel)
const isWindowsTakeover = computed(() => isDesktopTakeover.value && store.isWindows.value)
const rustKernel = computed(() => store.displayedKernel.value.id === 'rust')

function saveDns(patch: Partial<DnsSettings>) {
  return save({ dns: { ...dns.value, ...patch } })
}

const MODES = [
  { id: 'fake-ip' as DnsSettings['enhanced_mode'], label: 'Fake-IP' },
  { id: 'redir-host' as DnsSettings['enhanced_mode'], label: 'Redir-Host' },
  { id: 'normal' as DnsSettings['enhanced_mode'], label: 'Normal' },
]
const modeHint = computed(() =>
  dns.value.enhanced_mode === 'fake-ip'
    ? tr('先返回虚拟地址，连接时再解析')
    : dns.value.enhanced_mode === 'redir-host'
      ? tr('返回真实 IP 并记录域名映射，兼容性更好')
      : tr('直接解析，不记录映射'),
)
const FILTER_MODES = computed(() => [
  { id: 'blacklist' as DnsSettings['fake_ip_filter_mode'], label: tr('黑名单') },
  { id: 'whitelist' as DnsSettings['fake_ip_filter_mode'], label: tr('白名单') },
  { id: 'rule' as DnsSettings['fake_ip_filter_mode'], label: tr('规则') },
])
const FILTER_MODE_HINTS = computed<Record<DnsSettings['fake_ip_filter_mode'], string>>(() => ({
  blacklist: tr('列表内返回真实 IP，其余返回虚拟地址'),
  whitelist: tr('仅列表内返回虚拟地址，其余返回真实 IP'),
  rule: tr('从上到下匹配，如 GEOSITE,cn,real-ip，最后写 MATCH,fake-ip'),
}))
const CACHE_ALGOS = [
  { id: 'lru' as DnsSettings['cache_algorithm'], label: 'LRU' },
  { id: 'arc' as DnsSettings['cache_algorithm'], label: 'ARC' },
]

// ── Server lists, each edited as lines.
type ListKey = 'nameserver' | 'default_nameserver' | 'fallback' | 'proxy_server_nameserver' | 'direct_nameserver' | 'fake_ip_filter'
interface ListDef {
  key: ListKey
  setting: string
  title: () => string
  hint: () => string
  empty: () => string
}
const PRIMARY_SERVER_LISTS: ListDef[] = [
  { key: 'nameserver', setting: 'dns-nameserver', title: () => tr('主 DNS 服务器'), hint: () => tr('默认用于解析所有域名，支持 DoH / DoT / DoQ'), empty: () => tr('未设置') },
  { key: 'default_nameserver', setting: 'dns-default-nameserver', title: () => tr('引导 DNS'), hint: () => tr('只用 IP 形式，用于解析 DoH 等服务器自身的域名'), empty: () => tr('未设置') },
]
const SECONDARY_SERVER_LISTS: ListDef[] = [
  { key: 'proxy_server_nameserver', setting: 'dns-proxy-nameserver', title: () => tr('节点域名解析'), hint: () => tr('解析代理节点服务器地址'), empty: () => tr('用主 DNS') },
  { key: 'direct_nameserver', setting: 'dns-direct-nameserver', title: () => tr('直连域名解析'), hint: () => tr('直连出站使用；留空则用主 DNS'), empty: () => tr('用主 DNS') },
  { key: 'fallback', setting: 'dns-fallback', title: () => tr('备用 DNS'), hint: () => tr('可选，海外服务器；留空则不启用'), empty: () => tr('不启用') },
]
const FAKE_IP_FILTER: ListDef = {
  key: 'fake_ip_filter',
  setting: 'dns-fake-ip-filter',
  title: () => tr('Fake-IP 过滤'),
  hint: () => tr('黑名单下这些域名返回真实 IP；白名单下仅这些域名返回 Fake-IP；规则模式下每行一条规则'),
  empty: () => tr('未设置'),
}
const editingList = ref<ListDef | null>(null)
const openList = (list: ListDef) => (editingList.value = list)
const closeList = () => (editingList.value = null)
const activeList = computed(() => {
  const list = editingList.value
  if (!list) return null
  return {
    title: list.title(),
    hint: list.hint(),
    items: dns.value[list.key],
    placeholder: list.key === 'fake_ip_filter'
      ? (dns.value.fake_ip_filter_mode === 'rule' ? 'GEOSITE,cn,real-ip\nMATCH,fake-ip' : '*.lan\n+.local')
      : list.key === 'default_nameserver' ? '223.5.5.5' : 'https://doh.pub/dns-query',
    linesOnly: list.key === 'fake_ip_filter' && dns.value.fake_ip_filter_mode === 'rule',
    setting: list.setting,
  }
})
async function saveList(items: string[]) {
  const target = editingList.value
  if (!target) return
  if (await saveDns({ [target.key]: items })) editingList.value = null
}

// ── Single fields: Fake-IP range, Fake-IP IPv6 range, and listen address save on blur / Enter / unmount with validation.
const fakeIpRange = ref(dns.value.fake_ip_range)
const fakeIpRange6 = ref(dns.value.fake_ip_range6 ?? '')
const listen = ref(dns.value.listen)
const focused = ref<'range' | 'range6' | 'listen' | null>(null)
const rangeError = ref<string | null>(null)
const range6Error = ref<string | null>(null)
const listenError = ref<string | null>(null)
watch(() => dns.value.fake_ip_range, (value) => {
  if (focused.value !== 'range' && !rangeError.value) fakeIpRange.value = value
})
watch(() => dns.value.fake_ip_range6, (value) => {
  if (focused.value !== 'range6' && !range6Error.value) fakeIpRange6.value = value ?? ''
})
watch(() => dns.value.listen, (value) => {
  if (focused.value !== 'listen' && !listenError.value) listen.value = value
})
const rangeDirty = computed(() => fakeIpRange.value.trim() !== dns.value.fake_ip_range)
const range6Dirty = computed(() => fakeIpRange6.value.trim() !== (dns.value.fake_ip_range6 ?? ''))
const listenDirty = computed(() => listen.value.trim() !== dns.value.listen)

function isValidIpv6Cidr(raw: string): boolean {
  const trimmed = raw.trim()
  return trimmed.includes(':') && trimmed.includes('/') && isCidrEntry(trimmed)
}

function isValidListenAddress(raw: string): boolean {
  const colon = raw.lastIndexOf(':')
  if (colon < 0) return false
  const hostPart = raw.slice(0, colon)
  const portPart = raw.slice(colon + 1)
  if (!/^\d+$/.test(portPart)) return false
  const port = Number(portPart)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false
  if (!hostPart) return true
  if (/\s/.test(hostPart)) return false
  return true
}

function commitRange(unmounting = false) {
  focused.value = null
  const value = fakeIpRange.value.trim()
  if (!value) {
    const msg = tr('Fake-IP 地址段不能为空，例如 198.18.0.1/16')
    rangeError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  if (!isCidrEntry(value)) {
    const msg = tr('Fake-IP 地址段格式无效，例如 198.18.0.1/16')
    rangeError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  rangeError.value = null
  fakeIpRange.value = value
  if (value !== dns.value.fake_ip_range) void saveDns({ fake_ip_range: value })
}
function commitRange6(unmounting = false) {
  focused.value = null
  const value = fakeIpRange6.value.trim()
  if (value && !isValidIpv6Cidr(value)) {
    const msg = bi(
      'Fake-IP IPv6 地址段格式无效，例如 fdfe:dcba:9876::1/64',
      'Invalid Fake-IP IPv6 range, e.g. fdfe:dcba:9876::1/64',
    )
    range6Error.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  range6Error.value = null
  fakeIpRange6.value = value
  if (value !== (dns.value.fake_ip_range6 ?? '')) void saveDns({ fake_ip_range6: value })
}
function commitListen(unmounting = false) {
  focused.value = null
  const value = listen.value.trim()
  if (value && !isValidListenAddress(value)) {
    const msg = tr('监听地址格式无效，请使用 主机:端口，例如 127.0.0.1:1053')
    listenError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  listenError.value = null
  listen.value = value
  if (value !== dns.value.listen) void saveDns({ listen: value })
}
onBeforeUnmount(() => {
  if (rangeDirty.value) commitRange(true)
  if (range6Dirty.value) commitRange6(true)
  if (listenDirty.value) commitListen(true)
})

// ── Key/value editors shared by 解析策略 and Hosts.
const splitTargets = (text: string) => text.split(/[,;\n]+/).map((item) => item.trim()).filter(Boolean)
/** `#` starts a comment only at the line start or after a space; DNS URLs may carry `#proxy` / `#h3=true`. */
const stripComment = (line: string) => line.replace(/(^|\s)#.*$/, '').trim()
function mapToRows(map: Record<string, string[]>): { key: string; val: string }[] {
  return Object.entries(map).map(([key, vals]) => ({ key, val: vals.join(', ') }))
}
function formatMapText(rows: { key: string; val: string }[]): string {
  return rows.map((row) => `${row.key} = ${row.val}`).join('\n')
}
function invalidLines(text: string, parse: (line: string) => Record<string, string[]>): number[] {
  const out: number[] = []
  text.split(/\r?\n/).forEach((line, index) => {
    if (stripComment(line) && !Object.keys(parse(line)).length) out.push(index + 1)
  })
  return out
}
function parsePolicyBatchText(text: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const rawLine of text.split(/\r?\n/)) {
    const line = stripComment(rawLine)
    if (!line) continue
    const eq = line.indexOf('=')
    let pattern = ''
    let rest = ''
    // Also read YAML pasted from a config: `'+.a.com': [1.1.1.1, 2.2.2.2]`.
    const yamlPair = /^(['"]?)(.+?)\1:\s+(.+)$/.exec(line)
    if (yamlPair && (eq < 0 || line.indexOf(': ') < eq)) {
      pattern = yamlPair[2]!
      rest = yamlPair[3]!
    } else if (eq > 0) {
      pattern = line.slice(0, eq).trim()
      rest = line.slice(eq + 1).trim()
    } else {
      const ws = line.search(/\s+/)
      if (ws > 0) {
        pattern = line.slice(0, ws).trim()
        rest = line.slice(ws + 1).trim()
      }
    }
    pattern = pattern.replace(/^(['"])(.*)\1$/, '$2').trim()
    const servers = splitTargets(rest.replace(/^\[(.*)\]$/, '$1')).map((item) => item.replace(/^(['"])(.*)\1$/, '$2'))
    if (pattern && servers.length) out[pattern] = servers
  }
  return out
}
function parseHostsBatchText(text: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  const ipLiteral = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)$/
  for (const rawLine of text.split(/\r?\n/)) {
    const line = stripComment(rawLine)
    if (!line) continue
    const eq = line.indexOf('=')
    if (eq > 0) {
      const domain = line.slice(0, eq).trim()
      const targets = splitTargets(line.slice(eq + 1))
      if (domain && targets.length) out[domain] = targets
      continue
    }
    const tokens = line.split(/\s+/).filter(Boolean)
    if (tokens.length >= 2 && ipLiteral.test(tokens[0]!)) {
      const ip = tokens[0]!
      for (const host of tokens.slice(1)) {
        const list = out[host] ?? []
        if (!list.includes(ip)) list.push(ip)
        out[host] = list
      }
    } else if (tokens.length >= 2) {
      const domain = tokens[0]!
      const targets = splitTargets(tokens.slice(1).join(','))
      if (domain && targets.length) out[domain] = targets
    }
  }
  return out
}

type KvKind = 'policy' | 'proxy_policy' | 'hosts'
const kvOpen = ref<KvKind | null>(null)
const kvRows = ref<{ key: string; val: string }[]>([])
const kvBatch = ref(false)
const kvBatchText = ref('')
const newKey = ref('')
const newVal = ref('')
const valInput = ref<HTMLInputElement | null>(null)
const kvBatchEl = ref<HTMLTextAreaElement | null>(null)
const kvEditor = ref<HTMLElement | null>(null)
const kvChecked = ref(false)
const kvIsPolicy = computed(() => kvOpen.value === 'policy' || kvOpen.value === 'proxy_policy')
const kvParse = computed(() => (kvIsPolicy.value ? parsePolicyBatchText : parseHostsBatchText))
const kvSaved = computed(() => {
  if (kvOpen.value === 'policy') return dns.value.nameserver_policy
  if (kvOpen.value === 'proxy_policy') return dns.value.proxy_server_nameserver_policy ?? {}
  return dns.value.hosts
})

function openKv(kind: KvKind) {
  const map =
    kind === 'policy'
      ? dns.value.nameserver_policy
      : kind === 'proxy_policy'
        ? (dns.value.proxy_server_nameserver_policy ?? {})
        : dns.value.hosts
  kvRows.value = mapToRows(map)
  kvBatchText.value = formatMapText(kvRows.value)
  kvBatch.value = false
  newKey.value = ''
  newVal.value = ''
  kvChecked.value = false
  kvOpen.value = kind
}
function buildKvMap(): Record<string, string[]> {
  if (kvBatch.value) return kvParse.value(kvBatchText.value)
  const out: Record<string, string[]> = {}
  const pending = newKey.value.trim() && newVal.value.trim() ? [{ key: newKey.value, val: newVal.value }] : []
  for (const row of [...kvRows.value, ...pending]) {
    const key = row.key.trim()
    const vals = splitTargets(row.val)
    if (key && vals.length) out[key] = vals
  }
  return out
}
const kvDraft = computed(() => buildKvMap())
const kvInvalid = computed(() => (kvBatch.value && kvOpen.value ? invalidLines(kvBatchText.value, kvParse.value) : []))
// Validate before either saving or changing views so incomplete rows never
// disappear when the list is converted to text (or vice versa).
function missingField(key: string, value: string) {
  if (!key.trim() && !value.trim()) return null
  if (!key.trim()) return 'key'
  return splitTargets(value).length ? null : 'val'
}
const incomplete = computed(() => {
  if (kvBatch.value) return null
  const field = missingField(newKey.value, newVal.value)
  if (field) return { index: -1, field, message: tr('待添加的条目填写不完整，请补全或清空后再保存') }
  for (const [index, row] of kvRows.value.entries()) {
    const missing = missingField(row.key, row.val)
    if (missing) return { index, field: missing, message: tr('第 {0} 条填写不完整，请补全或删除后再保存', { 0: index + 1 }) }
  }
  return null
})
const kvError = computed(() => kvChecked.value ? incomplete.value : null)
const kvDirty = computed(
  () =>
    JSON.stringify(kvDraft.value) !== JSON.stringify(kvSaved.value) ||
    kvInvalid.value.length > 0 ||
    Boolean(incomplete.value || newKey.value.trim() || newVal.value.trim()),
)
function kvReady() {
  kvChecked.value = true
  if (kvInvalid.value.length) {
    kvBatchEl.value?.focus()
    return false
  }
  if (!incomplete.value) return true
  void nextTick(() => kvEditor.value?.querySelector<HTMLInputElement>('[aria-invalid="true"]')?.focus())
  return false
}
function addKvRow() {
  const key = newKey.value.trim()
  const vals = splitTargets(newVal.value)
  if (!key || !vals.length) return
  const existing = kvRows.value.find((row) => row.key.trim() === key)
  if (existing) existing.val = vals.join(', ')
  else kvRows.value.push({ key, val: vals.join(', ') })
  newKey.value = ''
  newVal.value = ''
}
function onKeyEnter() {
  if (!newKey.value.trim()) return
  if (!newVal.value.trim()) {
    valInput.value?.focus()
    return
  }
  addKvRow()
}
function toggleKvBatch() {
  if (!kvReady()) return
  kvChecked.value = false
  if (kvBatch.value) {
    kvRows.value = mapToRows(kvParse.value(kvBatchText.value))
    kvBatch.value = false
  } else {
    addKvRow()
    kvBatchText.value = formatMapText(kvRows.value)
    kvBatch.value = true
  }
}
function addCnPolicyPreset() {
  if (kvInvalid.value.length) return
  const presetKey = 'geosite:cn,private'
  const presetVal = 'https://doh.pub/dns-query, 223.5.5.5'
  if (kvBatch.value) {
    const map = parsePolicyBatchText(kvBatchText.value)
    map[presetKey] = splitTargets(presetVal)
    kvBatchText.value = formatMapText(mapToRows(map))
    return
  }
  const existing = kvRows.value.find((row) => row.key.trim() === presetKey)
  if (existing) existing.val = presetVal
  else kvRows.value.push({ key: presetKey, val: presetVal })
}
async function saveKv() {
  const kind = kvOpen.value
  if (!kind || !kvReady()) return
  const map = buildKvMap()
  const saved = await saveDns(
    kind === 'policy'
      ? { nameserver_policy: map }
      : kind === 'proxy_policy'
        ? { proxy_server_nameserver_policy: map }
        : { hosts: map },
  )
  if (saved) kvOpen.value = null
}
const policyCount = computed(() => Object.keys(dns.value.nameserver_policy).length)
const proxyPolicyCount = computed(() => Object.keys(dns.value.proxy_server_nameserver_policy ?? {}).length)
const hostsCount = computed(() => Object.keys(dns.value.hosts).length)

// ── Fallback filter editor (R7)
const fallbackFilterOpen = ref(false)
const ffGeoip = ref(true)
const ffGeoipCode = ref('CN')
const ffIpCidr = ref('')
const ffDomain = ref('')
const ffGeosite = ref('')
const ffError = ref<{ field: 'geoip' | 'ipcidr'; message: string } | null>(null)

function parseLines(text: string): string[] {
  return [...new Set(text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean))]
}

const currentFallbackFilter = computed<FallbackFilterSettings>(() => ({
  ...defaultFallbackFilter(),
  ...(dns.value.fallback_filter ?? {}),
}))

const fallbackFilterSummary = computed(() => {
  const f = currentFallbackFilter.value
  const parts: string[] = []
  if (f.geoip) parts.push(`GeoIP (${f.geoip_code || 'CN'})`)
  const extra = f.ipcidr.length + f.domain.length + f.geosite.length
  if (extra > 0) parts.push(tr('{0} 条规则', { 0: extra }))
  return parts.length ? parts.join(' · ') : tr('不启用')
})

function openFallbackFilter() {
  const f = currentFallbackFilter.value
  ffGeoip.value = f.geoip
  ffGeoipCode.value = f.geoip_code || 'CN'
  ffIpCidr.value = f.ipcidr.join('\n')
  ffDomain.value = f.domain.join('\n')
  ffGeosite.value = f.geosite.join('\n')
  ffError.value = null
  fallbackFilterOpen.value = true
}

const fallbackFilterDraft = computed<FallbackFilterSettings>(() => ({
  geoip: ffGeoip.value,
  geoip_code: ffGeoipCode.value.trim().toUpperCase(),
  ipcidr: parseLines(ffIpCidr.value),
  domain: parseLines(ffDomain.value),
  geosite: parseLines(ffGeosite.value),
}))

const fallbackFilterDirty = computed(
  () => JSON.stringify(fallbackFilterDraft.value) !== JSON.stringify(currentFallbackFilter.value),
)

async function saveFallbackFilter() {
  const draft = fallbackFilterDraft.value
  if (draft.geoip && (!draft.geoip_code || !/^[A-Z]{2,8}$/.test(draft.geoip_code))) {
    ffError.value = { field: 'geoip', message: bi('GeoIP 国家代码格式无效，例如 CN', 'Invalid GeoIP country code, e.g. CN') }
    return
  }
  const badCidr = draft.ipcidr.find((item) => !isCidrEntry(item))
  if (badCidr) {
    ffError.value = {
      field: 'ipcidr',
      message: tr('{0}中的「{1}」不是有效的 IP 或网段，例如 192.168.0.0/16', {
        0: tr('备用过滤 IP CIDR'),
        1: badCidr,
      }),
    }
    return
  }
  ffError.value = null
  if (await saveDns({ fallback_filter: draft })) fallbackFilterOpen.value = false
}

const dnsDefaults = defaultDns()
const dnsAdvancedCount = computed(() => {
  const d = dns.value
  let count = 0
  if (JSON.stringify(d.proxy_server_nameserver) !== JSON.stringify(dnsDefaults.proxy_server_nameserver)) count += 1
  if (proxyPolicyCount.value > 0) count += 1
  if (d.direct_nameserver.length > 0) count += 1
  if (d.fallback.length > 0) count += 1
  if (JSON.stringify(currentFallbackFilter.value) !== JSON.stringify(dnsDefaults.fallback_filter)) count += 1
  if (policyCount.value > 0) count += 1
  if (d.respect_rules !== dnsDefaults.respect_rules) count += 1
  if (d.direct_nameserver_follow_policy !== dnsDefaults.direct_nameserver_follow_policy) count += 1
  if (d.use_hosts !== dnsDefaults.use_hosts) count += 1
  if (d.use_system_hosts !== dnsDefaults.use_system_hosts) count += 1
  if (hostsCount.value > 0) count += 1
  if (d.enhanced_mode === 'fake-ip') {
    if (d.fake_ip_range !== dnsDefaults.fake_ip_range) count += 1
    if ((d.fake_ip_range6 ?? '').trim() !== '') count += 1
    if (d.fake_ip_filter_mode !== dnsDefaults.fake_ip_filter_mode) count += 1
    if (JSON.stringify(d.fake_ip_filter) !== JSON.stringify(dnsDefaults.fake_ip_filter)) count += 1
  }
  if (d.listen.trim() !== '') count += 1
  if (d.ipv6 !== dnsDefaults.ipv6) count += 1
  if (d.prefer_h3 !== dnsDefaults.prefer_h3) count += 1
  if (d.cache_algorithm !== dnsDefaults.cache_algorithm) count += 1
  if (isWindowsTakeover.value && rustKernel.value && d.sync_nrpt) count += 1
  if (isDesktopTakeover.value && rustKernel.value && d.intercept_dot_doq_853) count += 1
  if (isDesktopTakeover.value && rustKernel.value && d.fail_closed) count += 1
  if (isDesktopTakeover.value && d.block_ipv6) count += 1
  return count
})
const dnsAdvancedSummary = computed(() =>
  dns.value.enhanced_mode === 'fake-ip'
    ? tr('备用 DNS、解析策略、Hosts、Fake-IP 等')
    : tr('备用 DNS、解析策略、Hosts 等'),
)

const reviewingDns = ref(false)
function toggleOverride(on: boolean) {
  const impact = snap.value.config_values.dns_impact
  if (impact?.invalid || (on && impact?.fingerprint)) {
    reviewingDns.value = true
    return
  }
  void save(impact ? { dns_override: on, dns_impact_guard: impact.fingerprint } : { dns_override: on })
}

/** Mirrors `defaultDns()`; sniffing has its own settings. */
const resetScope = computed(() => ({
  resets: [
    tr('域名映射模式'),
    tr('上游服务器'),
    tr('备用 DNS 过滤'),
    tr('域名解析策略'),
    tr('节点域名解析策略'),
    tr('遵循分流规则'),
    tr('直连遵循解析策略'),
    'Hosts',
    tr('Fake-IP 地址段与过滤'),
    tr('DNS 监听地址'),
    tr('IPv6 解析'),
    tr('DoH 优先 HTTP/3'),
    tr('缓存算法'),
    ...(isDesktopTakeover.value ? [tr('透明 DNS 与防泄漏增强')] : []),
  ],
  keeps: [tr('DNS 覆写开关'), tr('域名嗅探')],
}))
async function resetDns() {
  await save({ dns: defaultDns() }, tr('已恢复默认设置'))
}
</script>

<template>
  <div class="pane-root" data-testid="dns-settings">
    <SettingsSection>
      <SettingsRow :title="tr('DNS 覆写')" setting="dns-override" class="srow-master" :class="{ on: snap.settings.dns_override }">
        <template v-if="!dnsOverrideOn" #description>
          <span data-testid="dns-override-note">{{ tr('DNS 设置在开启覆写或 TUN 兜底时生效') }}</span>
        </template>
        <Toggle
          :model-value="snap.settings.dns_override"
          :busy="busy"
          :label="tr('DNS 覆写')"
          data-testid="dns-override"
          @update:model-value="toggleOverride"
        />
      </SettingsRow>
      <div class="sgroup-part" data-testid="dns-dependent">
        <SettingsRow :title="tr('域名映射模式')" :description="modeHint" setting="dns-mode" :stacked="compact">
          <Segmented
            :model-value="dns.enhanced_mode"
            :options="MODES"
            size="sm"
            :label="tr('增强模式')"
            :disabled="busy"
            data-testid="dns-enhanced-mode"
            @update:model-value="(mode) => saveDns({ enhanced_mode: mode })"
          />
        </SettingsRow>
        <SettingsRow
          v-for="list in PRIMARY_SERVER_LISTS"
          :key="list.key"
          nav
          :title="list.title()"
          :description="list.key === 'default_nameserver' ? tr('仅填 IP') : undefined"
          :value="listSummary(dns[list.key], list.empty())"
          :setting="list.setting"
          :data-testid="`open-${list.setting}`"
          @open="openList(list)"
        />
      </div>
    </SettingsSection>
    <!-- Sniffing feeds domain-based rules the same way DNS does, so it lives on this page (R7). -->
    <SettingsSection>
      <SnifferSection />
      <SettingsRow nav :title="tr('DNS 查询')" setting="dns-query" data-testid="open-dns-query" @open="store.openDnsQuery()" />
      <SettingsRow :title="tr('Fake-IP 缓存')" setting="dns-flush-fakeip">
        <button type="button" class="btn ghost sm" :aria-label="tr('清除 FakeIP 缓存')" :disabled="!snap.kernel_running || store.busy['flush:fakeip']" @click="store.flushCache('fakeip')">{{ tr('清除') }}</button>
      </SettingsRow>
      <SettingsRow :title="tr('DNS 缓存')" setting="dns-flush">
        <button type="button" class="btn ghost sm" :aria-label="tr('清除 DNS 缓存')" :disabled="!snap.kernel_running || store.busy['flush:dns']" @click="store.flushCache('dns')">{{ tr('清除') }}</button>
      </SettingsRow>
    </SettingsSection>

    <SettingsSection
      collapsible
      :custom-count="dnsAdvancedCount"
      :summary="dnsAdvancedSummary"
      data-testid="dns-advanced"
    >
      <div class="dns-adv-subhead" data-testid="dns-adv-group-upstream">{{ tr('上游与回退') }}</div>
      <SettingsRow
        v-for="list in SECONDARY_SERVER_LISTS"
        :key="list.key"
        nav
        :title="list.title()"
        :value="listSummary(dns[list.key], list.empty())"
        :setting="list.setting"
        :data-testid="`open-${list.setting}`"
        @open="openList(list)"
      />
      <SettingsRow
        nav
        :title="tr('节点域名解析策略')"
        :value="proxyPolicyCount ? tr('{0} 条', { 0: proxyPolicyCount }) : tr('未设置')"
        setting="dns-proxy-nameserver-policy"
        data-testid="open-dns-proxy-nameserver-policy"
        @open="openKv('proxy_policy')"
      />
      <SettingsRow
        nav
        :title="tr('备用 DNS 过滤')"
        :value="fallbackFilterSummary"
        setting="dns-fallback-filter"
        data-testid="open-dns-fallback-filter"
        @open="openFallbackFilter"
      />
      <SettingsRow
        nav
        :title="tr('域名解析策略')"
        :value="policyCount ? tr('{0} 条', { 0: policyCount }) : tr('未设置')"
        setting="dns-policy"
        data-testid="open-dns-policy"
        @open="openKv('policy')"
      />
      <SettingsRow :title="tr('遵循分流规则')" setting="dns-respect-rules">
        <Toggle :model-value="dns.respect_rules" :label="tr('遵循分流规则')" :disabled="busy" @update:model-value="(on) => saveDns({ respect_rules: on })" />
      </SettingsRow>
      <SettingsRow :title="tr('直连遵循解析策略')" setting="dns-direct-follow">
        <Toggle
          :model-value="dns.direct_nameserver_follow_policy"
          :label="tr('直连遵循解析策略')"
          :disabled="busy"
          data-testid="dns-direct-follow-policy"
          @update:model-value="(on) => saveDns({ direct_nameserver_follow_policy: on })"
        />
      </SettingsRow>

      <template v-if="dns.enhanced_mode === 'fake-ip'">
        <div class="dns-adv-subhead" data-testid="dns-adv-group-fakeip">Fake-IP</div>
        <SettingsRow :title="tr('Fake-IP 地址段')" :description="tr('不要与本地网络冲突')" setting="dns-fake-ip-range" :stacked="compact">
          <template #below>
            <span v-if="rangeError" id="dns-range-error" class="field-error small" role="alert" data-testid="dns-range-error">
              <Icon name="alert" :size="13" /><span>{{ rangeError }}</span>
            </span>
          </template>
          <div class="inline-field">
            <input
              v-model="fakeIpRange"
              class="input sm mono srow-input"
              spellcheck="false"
              :aria-label="tr('Fake-IP 地址段')"
              :aria-invalid="rangeError ? 'true' : undefined"
              :aria-describedby="rangeError ? 'dns-range-error' : undefined"
              data-testid="dns-fake-ip-range"
              @focus="focused = 'range'"
              @input="rangeError = null"
              @blur="commitRange()"
              @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
            />
            <button
              v-if="rangeDirty || rangeError"
              type="button"
              class="btn sm"
              :disabled="busy"
              data-testid="save-dns-range"
              @mousedown.prevent
              @click="commitRange()"
            >{{ tr('保存') }}</button>
          </div>
        </SettingsRow>
        <SettingsRow
          :title="tr('Fake-IP IPv6 地址段')"
          :description="tr('留空不启用')"
          setting="dns-fake-ip-range6"
          :stacked="compact"
        >
          <template #below>
            <span v-if="range6Error" id="dns-range6-error" class="field-error small" role="alert" data-testid="dns-range6-error">
              <Icon name="alert" :size="13" /><span>{{ range6Error }}</span>
            </span>
          </template>
          <div class="inline-field">
            <input
              v-model="fakeIpRange6"
              class="input sm mono srow-input wide"
              spellcheck="false"
              placeholder="fdfe:dcba:9876::1/64"
              :aria-label="tr('Fake-IP IPv6 地址段')"
              :aria-invalid="range6Error ? 'true' : undefined"
              :aria-describedby="range6Error ? 'dns-range6-error' : undefined"
              data-testid="dns-fake-ip-range6"
              @focus="focused = 'range6'"
              @input="range6Error = null"
              @blur="commitRange6()"
              @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
            />
            <button
              v-if="range6Dirty || range6Error"
              type="button"
              class="btn sm"
              :disabled="busy"
              data-testid="save-dns-range6"
              @mousedown.prevent
              @click="commitRange6()"
            >{{ tr('保存') }}</button>
          </div>
        </SettingsRow>
        <SettingsRow :title="tr('过滤列表模式')" :description="FILTER_MODE_HINTS[dns.fake_ip_filter_mode]" setting="dns-filter-mode" :stacked="compact">
          <Segmented
            :model-value="dns.fake_ip_filter_mode"
            :options="FILTER_MODES"
            size="sm"
            :label="tr('过滤列表模式')"
            :disabled="busy"
            data-testid="dns-filter-mode"
            @update:model-value="(mode) => saveDns({ fake_ip_filter_mode: mode })"
          />
        </SettingsRow>
        <SettingsRow
          nav
          :title="FAKE_IP_FILTER.title()"
          :value="listSummary(dns.fake_ip_filter, FAKE_IP_FILTER.empty())"
          setting="dns-fake-ip-filter"
          data-testid="open-dns-fake-ip-filter"
          @open="openList(FAKE_IP_FILTER)"
        />
      </template>

      <div class="dns-adv-subhead" data-testid="dns-adv-group-hosts">Hosts</div>
      <SettingsRow :title="tr('使用 hosts')" setting="dns-use-hosts">
        <Toggle :model-value="dns.use_hosts" :label="tr('使用 hosts')" :disabled="busy" @update:model-value="(on) => saveDns({ use_hosts: on })" />
      </SettingsRow>
      <SettingsRow :title="tr('读取系统 Hosts')" setting="dns-system-hosts">
        <Toggle
          :model-value="dns.use_system_hosts"
          :label="tr('读取系统 Hosts')"
          :disabled="busy"
          data-testid="dns-system-hosts"
          @update:model-value="(on) => saveDns({ use_system_hosts: on })"
        />
      </SettingsRow>
      <SettingsRow
        nav
        :title="tr('自定义 Hosts')"
        :value="hostsCount ? tr('{0} 条', { 0: hostsCount }) : tr('未设置')"
        setting="dns-hosts"
        data-testid="open-dns-hosts"
        @open="openKv('hosts')"
      />

      <div class="dns-adv-subhead" data-testid="dns-adv-group-cache">{{ tr('缓存与监听') }}</div>
      <SettingsRow :title="tr('DNS 监听地址')" setting="dns-listen" :stacked="compact">
        <template #below>
          <span v-if="listenError" id="dns-listen-error" class="field-error small" role="alert" data-testid="dns-listen-error">
            <Icon name="alert" :size="13" /><span>{{ listenError }}</span>
          </span>
        </template>
        <div class="inline-field">
          <input
            v-model="listen"
            class="input sm mono srow-input"
            spellcheck="false"
            :placeholder="tr('留空不监听')"
            :aria-label="tr('DNS 监听地址')"
            :aria-invalid="listenError ? 'true' : undefined"
            :aria-describedby="listenError ? 'dns-listen-error' : undefined"
            data-testid="dns-listen"
            @focus="focused = 'listen'"
            @input="listenError = null"
            @blur="commitListen()"
            @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
          />
          <button
            v-if="listenDirty || listenError"
            type="button"
            class="btn sm"
            :disabled="busy"
            data-testid="save-dns-listen"
            @mousedown.prevent
            @click="commitListen()"
          >{{ tr('保存') }}</button>
        </div>
      </SettingsRow>
      <SettingsRow :title="tr('IPv6 解析')" setting="dns-ipv6">
        <Toggle :model-value="dns.ipv6" :label="tr('IPv6 解析')" :disabled="busy" @update:model-value="(on) => saveDns({ ipv6: on })" />
      </SettingsRow>
      <SettingsRow :title="tr('DoH 优先 HTTP/3')" setting="dns-prefer-h3">
        <Toggle :model-value="dns.prefer_h3" :label="tr('DoH 优先 HTTP/3')" :disabled="busy" data-testid="dns-prefer-h3" @update:model-value="(on) => saveDns({ prefer_h3: on })" />
      </SettingsRow>
      <SettingsRow :title="tr('缓存算法')" setting="dns-cache-algorithm">
        <Segmented
          :model-value="dns.cache_algorithm"
          :options="CACHE_ALGOS"
          size="sm"
          :label="tr('缓存算法')"
          :disabled="busy"
          data-testid="dns-cache-algorithm"
          @update:model-value="(algo) => saveDns({ cache_algorithm: algo })"
        />
      </SettingsRow>
      <template v-if="isDesktopTakeover">
        <div class="dns-adv-subhead" data-testid="dns-adv-group-leak">{{ tr('透明 DNS 与防泄漏增强') }}</div>
        <SettingsRow
          v-if="isWindowsTakeover"
          :title="tr('同步 Windows NRPT 分流 DNS')"
          :description="rustKernel
            ? tr('自动同步企业 VPN 或 Tailscale 等系统分流 DNS 规则')
            : tr('仅 Billow Rust 内核支持系统 NRPT 分流同步')"
          setting="dns-sync-nrpt"
          data-testid="dns-sync-nrpt-row"
        >
          <span v-if="!rustKernel" class="small muted">{{ tr('Rust 专属') }}</span>
          <Toggle
            :model-value="rustKernel && Boolean(dns.sync_nrpt)"
            :label="tr('同步 Windows NRPT 分流 DNS')"
            :disabled="!rustKernel || busy"
            data-testid="dns-sync-nrpt"
            @update:model-value="(on) => rustKernel && saveDns({ sync_nrpt: on })"
          />
        </SettingsRow>
        <SettingsRow
          :title="tr('拦截 853 端口加密 DNS 旁路')"
          :description="rustKernel
            ? tr('在 TUN 层拦截 853 加密 DNS 旁路，确保 53/853 永不直连')
            : tr('仅 Billow Rust 内核支持 853 端口透明拦截')"
          setting="dns-intercept-853"
          data-testid="dns-intercept-853-row"
        >
          <span v-if="!rustKernel" class="small muted">{{ tr('Rust 专属') }}</span>
          <Toggle
            :model-value="rustKernel && Boolean(dns.intercept_dot_doq_853)"
            :label="tr('拦截 853 端口加密 DNS 旁路')"
            :disabled="!rustKernel || busy"
            data-testid="dns-intercept-853"
            @update:model-value="(on) => rustKernel && saveDns({ intercept_dot_doq_853: on })"
          />
        </SettingsRow>
        <SettingsRow
          :title="tr('严格 DNS 异常阻断')"
          :description="rustKernel
            ? tr('上游 DNS 不可达时直接阻断，绝不回退直连解析')
            : tr('仅 Billow Rust 内核支持上游异常严格阻断')"
          setting="dns-fail-closed"
          data-testid="dns-fail-closed-row"
        >
          <span v-if="!rustKernel" class="small muted">{{ tr('Rust 专属') }}</span>
          <Toggle
            :model-value="rustKernel && Boolean(dns.fail_closed)"
            :label="tr('严格 DNS 异常阻断')"
            :disabled="!rustKernel || busy"
            data-testid="dns-fail-closed"
            @update:model-value="(on) => rustKernel && saveDns({ fail_closed: on })"
          />
        </SettingsRow>
        <SettingsRow
          :title="isWindowsTakeover ? tr('三层 IPv6 防泄漏阻断') : tr('IPv6 防泄漏阻断')"
          :description="rustKernel
            ? (isWindowsTakeover
              ? tr('数据面阻断、屏蔽 AAAA 与 Windows WFP 联动，优先于 IPv6 白名单')
              : tr('数据面阻断与屏蔽 AAAA 联动，优先于 IPv6 白名单'))
            : (isWindowsTakeover
              ? tr('Mihomo 下通过禁用 IPv6、屏蔽 AAAA 与 Windows WFP 降级防护')
              : tr('Mihomo 下通过禁用 IPv6 与屏蔽 AAAA 降级防护'))"
          setting="dns-block-ipv6"
          data-testid="dns-block-ipv6-row"
        >
          <span v-if="!rustKernel" class="small muted">{{ tr('降级生效') }}</span>
          <Toggle
            :model-value="Boolean(dns.block_ipv6)"
            :label="isWindowsTakeover ? tr('三层 IPv6 防泄漏阻断') : tr('IPv6 防泄漏阻断')"
            :disabled="busy"
            data-testid="dns-block-ipv6"
            @update:model-value="(on) => saveDns({ block_ipv6: on })"
          />
        </SettingsRow>
      </template>
      <ResetSection name="dns" :title="tr('恢复 DNS 默认设置')" :resets="resetScope.resets" :keeps="resetScope.keeps" @confirm="resetDns" />
    </SettingsSection>

    <ListEditorDialog
      :open="Boolean(activeList)"
      :title="activeList?.title ?? ''"
      :subtitle="activeList?.hint"
      :items="activeList?.items ?? []"
      :placeholder="activeList?.placeholder"
      :lines-only="activeList?.linesOnly"
      :saving="busy"
      :testid="activeList?.setting"
      @save="saveList"
      @close="closeList"
    />

    <EditorDialog
      :open="Boolean(kvOpen)"
      :title="kvOpen === 'policy' ? tr('域名解析策略') : kvOpen === 'proxy_policy' ? tr('节点域名解析策略') : tr('自定义 Hosts')"
      :subtitle="kvBatch ? tr('每行一个') : tr('多个目标用逗号分隔')"
      wide
      :dirty="kvDirty"
      :saving="busy"
      :save-testid="kvOpen === 'policy' ? 'save-dns-policy' : kvOpen === 'proxy_policy' ? 'save-dns-proxy-policy' : 'save-dns-hosts'"
      @save="saveKv"
      @close="kvOpen = null"
    >
      <div ref="kvEditor" class="kv-editor" :data-testid="kvOpen === 'policy' ? 'dns-policy-card' : kvOpen === 'proxy_policy' ? 'dns-proxy-policy-card' : 'dns-hosts-editor'">
        <div class="kv-toolbar">
          <button
            v-if="kvOpen === 'policy'"
            type="button"
            class="btn ghost sm"
            :disabled="Boolean(kvInvalid.length)"
            :title="tr('国内域名分流')"
            data-testid="preset-cn-policy"
            @click="addCnPolicyPreset"
          >
            <Icon name="plus" :size="14" />{{ tr('国内分流预设') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            :data-testid="kvIsPolicy ? 'toggle-policy-batch' : 'toggle-host-batch'"
            :aria-pressed="kvBatch"
            @click="toggleKvBatch"
          >{{ kvBatch ? tr('列表视图') : tr('批量编辑') }}</button>
        </div>
        <template v-if="!kvBatch">
          <div class="kv-add-row">
            <input
              v-model="newKey"
              :aria-invalid="kvError?.index === -1 && kvError.field === 'key' || undefined"
              class="input sm mono kv-key"
              :placeholder="kvIsPolicy ? 'geosite:cn' : 'router.local'"
              :aria-label="kvIsPolicy ? tr('解析策略匹配规则') : tr('Hosts 域名')"
              :data-testid="kvIsPolicy ? 'policy-pattern-input' : 'host-domain-input'"
              @keydown.enter.prevent="onKeyEnter"
            />
            <input
              ref="valInput"
              v-model="newVal"
              :aria-invalid="kvError?.index === -1 && kvError.field === 'val' || undefined"
              class="input sm mono grow"
              :placeholder="kvIsPolicy ? tr('DNS 服务器') : tr('IP 或目标域名')"
              :aria-label="kvIsPolicy ? tr('解析策略 DNS 服务器') : tr('Hosts 目标地址')"
              :data-testid="kvIsPolicy ? 'policy-servers-input' : 'host-target-input'"
              @keydown.enter.prevent="addKvRow"
            />
            <button
              type="button"
              class="btn sm"
              :aria-label="tr('添加')"
              :disabled="!newKey.trim() || !splitTargets(newVal).length"
              :data-testid="kvIsPolicy ? 'add-policy-btn' : 'add-host-btn'"
              @click="addKvRow"
            >
              <Icon name="plus" :size="15" /><span>{{ tr('添加') }}</span>
            </button>
          </div>
          <p v-if="kvError?.index === -1" class="field-error small" role="alert" data-testid="kv-editor-error">
            <Icon name="alert" :size="13" /><span>{{ kvError.message }}</span>
          </p>
          <div v-if="kvRows.length" class="kv-list" :data-testid="kvIsPolicy ? 'policy-list' : 'hosts-list'">
            <div v-for="(row, index) in kvRows" :key="index" class="kv-row">
              <input
                v-model="row.key"
                class="input sm mono kv-key"
                :aria-label="tr('第 {0} 条', { 0: index + 1 })"
                :aria-invalid="kvError?.index === index && kvError.field === 'key' || undefined"
              />
              <input
                v-model="row.val"
                class="input sm mono grow"
                :aria-label="tr('第 {0} 条的值', { 0: index + 1 })"
                :aria-invalid="kvError?.index === index && kvError.field === 'val' || undefined"
              />
              <button type="button" class="icon-btn sm" :title="tr('删除')" :aria-label="tr('删除')" @click="kvRows.splice(index, 1)">
                <Icon name="x" :size="14" />
              </button>
              <p v-if="kvError?.index === index" class="field-error small" role="alert" data-testid="kv-editor-error">
                <Icon name="alert" :size="13" /><span>{{ kvError.message }}</span>
              </p>
            </div>
          </div>
          <p v-else-if="kvIsPolicy && !kvError" class="muted small kv-examples">
            {{ tr('匹配示例') }}<code>+.domain.com</code> · <code>geosite:cn</code> · <code>rule-set:name</code>
          </p>
        </template>
        <template v-else>
          <p v-if="kvIsPolicy" class="muted small kv-examples">
            <code>{{ tr('规则 = DNS1, DNS2') }}</code>
          </p>
          <p v-else class="muted small kv-examples">
            <code>{{ tr('域名 = IP1, IP2') }}</code> · <code>192.168.1.1 router.local</code>
          </p>
          <textarea
            ref="kvBatchEl"
            v-model="kvBatchText"
            :placeholder="kvIsPolicy ? 'geosite:cn,private = https://doh.pub/dns-query, 223.5.5.5' : 'router.local = 192.168.1.1'"
            class="input list-input mono editor-area"
            rows="10"
            spellcheck="false"
            :aria-label="kvIsPolicy ? tr('域名解析策略批量编辑') : tr('Hosts 批量编辑')"
            :aria-invalid="kvInvalid.length ? 'true' : undefined"
            :data-testid="kvIsPolicy ? 'policy-batch-textarea' : 'host-batch-textarea'"
            :aria-describedby="kvInvalid.length ? 'dns-batch-error' : undefined"
          />
          <p v-if="kvInvalid.length" id="dns-batch-error" class="field-error small" role="alert" :data-testid="kvIsPolicy ? 'policy-batch-invalid' : 'host-batch-invalid'">
            <Icon name="alert" :size="13" />
            {{ kvIsPolicy
              ? tr('第 {0} 行缺少“=”或 DNS 服务器，请修正或删除后再保存', { 0: kvInvalid.join('、') })
              : tr('第 {0} 行缺少目标地址，请修正或删除后再保存', { 0: kvInvalid.join('、') }) }}
          </p>
        </template>
      </div>
    </EditorDialog>

    <EditorDialog
      :open="fallbackFilterOpen"
      :title="tr('备用 DNS 过滤')"
      :subtitle="tr('符合以下条件时使用备用 DNS')"
      wide
      :dirty="fallbackFilterDirty"
      :saving="busy"
      save-testid="save-fallback-filter"
      @save="saveFallbackFilter"
      @close="fallbackFilterOpen = false"
    >
      <div class="fallback-filter-editor" data-testid="dns-fallback-filter-dialog">
        <div class="fallback-filter-row">
          <div class="grow">
            <div class="small strong">{{ tr('启用 GeoIP 过滤') }}</div>
            <div class="muted small">{{ bi('主 DNS 解析结果不属于指定国家时改用备用 DNS', 'Use fallback DNS when primary DNS answers fall outside the selected country') }}</div>
          </div>
          <Toggle
            :model-value="ffGeoip"
            :label="tr('启用 GeoIP 过滤')"
            data-testid="fallback-filter-geoip"
            @update:model-value="(on) => { ffGeoip = on; ffError = null }"
          />
        </div>
        <label v-if="ffGeoip" class="field">
          <span>{{ tr('GeoIP 国家代码') }}</span>
          <input
            v-model="ffGeoipCode"
            class="input sm mono"
            placeholder="CN"
            spellcheck="false"
            data-testid="fallback-filter-geoip-code"
            :aria-invalid="ffError?.field === 'geoip' || undefined"
            :aria-describedby="ffError?.field === 'geoip' ? 'fallback-filter-error' : undefined"
            @input="ffError = null"
          />
          <span v-if="ffError?.field === 'geoip'" id="fallback-filter-error" class="field-error small" role="alert" data-testid="fallback-filter-error">
            <Icon name="alert" :size="13" /><span>{{ ffError.message }}</span>
          </span>
        </label>
        <label class="field">
          <span>IP CIDR</span>
          <textarea
            v-model="ffIpCidr"
            class="input list-input mono"
            rows="3"
            spellcheck="false"
            placeholder="240.0.0.0/4&#10;0.0.0.0/32"
            data-testid="fallback-filter-ipcidr"
            :aria-invalid="ffError?.field === 'ipcidr' || undefined"
            :aria-describedby="ffError?.field === 'ipcidr' ? 'fallback-filter-error' : undefined"
            @input="ffError = null"
          />
          <span v-if="ffError?.field === 'ipcidr'" id="fallback-filter-error" class="field-error small" role="alert" data-testid="fallback-filter-error">
            <Icon name="alert" :size="13" /><span>{{ ffError.message }}</span>
          </span>
        </label>
        <label class="field">
          <span>{{ tr('域名') }}</span>
          <textarea
            v-model="ffDomain"
            class="input list-input mono"
            rows="3"
            spellcheck="false"
            placeholder="+.google.com&#10;+.github.com"
            data-testid="fallback-filter-domain"
            @input="ffError = null"
          />
        </label>
        <label class="field">
          <span>GeoSite</span>
          <textarea
            v-model="ffGeosite"
            class="input list-input mono"
            rows="2"
            spellcheck="false"
            placeholder="gfw"
            data-testid="fallback-filter-geosite"
            @input="ffError = null"
          />
        </label>
      </div>
    </EditorDialog>

    <DnsImpactNotice v-if="reviewingDns" enable @close="reviewingDns = false" />
  </div>
</template>

<style scoped>
.dns-adv-subhead {
  padding: 12px var(--row-pad-x) 4px;
  font-size: var(--text-xs);
  font-weight: 640;
  color: var(--text-3);
  letter-spacing: 0.02em;
}
.dns-adv-subhead:not(:first-of-type) {
  border-top: 1px solid var(--separator);
}
.kv-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 4px;
}

.kv-toolbar .btn:last-child {
  margin-left: auto;
}

.kv-examples {
  overflow-wrap: anywhere;
}

.kv-examples code:first-child {
  margin-left: 4px;
}

.fallback-filter-editor {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.fallback-filter-row {
  display: flex;
  align-items: center;
  gap: 12px;
}
</style>
