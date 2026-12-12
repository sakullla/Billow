<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import Modal from '../../components/Modal.vue'
import Segmented from '../../components/Segmented.vue'
import SelectField from '../../components/SelectField.vue'
import Toggle from '../../components/Toggle.vue'
import EditorDialog from '../../components/settings/EditorDialog.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import KillSwitchRow from './KillSwitchRow.vue'
import { tr } from '../../lib/i18n'
import { useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import type { WifiSceneAction } from '../../lib/types'

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const { current, save } = useSettingsSave()
const snap = computed(() => store.snapshot.value)
const settings = computed(() => snap.value.settings)
const config = computed(() => snap.value.config_values)
const busy = computed(() => Boolean(store.busy.settings))
const overridden = tr('已覆盖')
/** Android / iOS VPN and the macOS system VPN; desktop TUN keeps the Kill Switch on its own pane. */
const vpnTakeover = computed(() => store.isAndroid.value || store.isIos.value || snap.value.packet_tunnel)

type Flag = 'allow_lan' | 'ipv6' | 'tcp_concurrent'
function effective(key: Flag): boolean {
  return current.value[key] ?? config.value[key] ?? false
}

// ── 混合代理端口: saved on blur / Enter, with the error kept next to the field.
const effectiveMixedPort = computed(() => snap.value.mixed_port ?? settings.value.mixed_port ?? config.value.mixed_port ?? 7890)
const port = ref(settings.value.mixed_port ? String(settings.value.mixed_port) : '')
const portFocused = ref(false)
const portError = ref<string | null>(null)
const portInputEl = ref<HTMLInputElement | null>(null)
let lastSyncedPort: number | null | undefined = settings.value.mixed_port
watch(
  () => settings.value.mixed_port,
  (mixedPort) => {
    if (mixedPort === lastSyncedPort) return
    lastSyncedPort = mixedPort
    if (!portFocused.value && !portError.value) port.value = mixedPort ? String(mixedPort) : ''
  },
)
const savedPortText = computed(() => (current.value.mixed_port ? String(current.value.mixed_port) : ''))
const portDirty = computed(() => port.value.trim() !== savedPortText.value)
const PORT_RANGE_ERROR = computed(() => tr('混合端口必须是 1–65535 之间的整数'))

function onPortInput() {
  if (portError.value && port.value.trim() === savedPortText.value) portError.value = null
}

async function commitPort(silentInvalid = false, focusOnInvalid = false) {
  const text = port.value.trim()
  let value: number | null = null
  if (text) {
    const num = Number(text)
    if (!/^\d+$/.test(text) || !Number.isSafeInteger(num) || num < 1 || num > 65535) {
      if (!silentInvalid) {
        portError.value = PORT_RANGE_ERROR.value
        if (focusOnInvalid) {
          await nextTick()
          portInputEl.value?.focus({ preventScroll: true })
        }
      }
      return
    }
    value = num
  }
  portError.value = null
  if (value === current.value.mixed_port) {
    port.value = value ? String(value) : ''
    return
  }
  const previous = current.value.mixed_port
  lastSyncedPort = value
  const result = await save({ mixed_port: value })
  if (!result) {
    lastSyncedPort = previous
    portError.value = store.lastRunError.value ?? tr('混合端口未能保存')
    return
  }
  port.value = value ? String(value) : ''
}

onBeforeUnmount(() => {
  if (!portDirty.value) return
  const text = port.value.trim()
  if (text && (!/^\d+$/.test(text) || !Number.isSafeInteger(Number(text)) || Number(text) < 1 || Number(text) > 65535)) {
    store.toast(PORT_RANGE_ERROR.value, 'error')
    return
  }
  void commitPort(true)
})

// ── LAN sharing (R23): where to point other devices, and who may connect.
const lanOn = computed(() => effective('allow_lan'))
const lanAddress = ref<string | null>(null)
const lanRefreshing = ref(false)
async function refreshLanAddress() {
  if (lanRefreshing.value) return
  lanRefreshing.value = true
  try {
    lanAddress.value = await store.backend.lanAddress()
  } catch {
    lanAddress.value = null
  } finally {
    lanRefreshing.value = false
  }
}
watch(
  lanOn,
  (on) => {
    if (on) void refreshLanAddress()
  },
  { immediate: true },
)
const lanPort = computed(() => snap.value.mixed_port ?? settings.value.mixed_port ?? config.value.mixed_port ?? 7890)
const isMobile = computed(() => store.isAndroid.value || store.isIos.value)
/** SOCKS / HTTP listeners other devices can also use, with the value the kernel would bind (R34). */
const lanExtraPorts = computed(() => {
  if (isMobile.value) return []
  const s = settings.value
  const follow = (value: number | null) => (s.mixed_port || value === effectiveMixedPort.value ? null : value)
  const extra = [
    { label: 'SOCKS', port: s.socks_port ?? follow(config.value.socks_port) },
    { label: 'HTTP', port: s.http_port ?? follow(config.value.http_port) },
  ]
  return extra.filter((item): item is { label: string; port: number } => Boolean(item.port))
})
async function copyLanAddress() {
  if (!lanAddress.value) return
  await store.copyText(`${lanAddress.value}:${lanPort.value}`, tr('已复制局域网代理地址'))
}

// ── LAN proxy QR code modal (R7): lazily loads qrEncode.ts only when opened.
type LanQrScheme = 'http' | 'socks5'
const LAN_QR_SCHEMES: { id: LanQrScheme; label: string }[] = [
  { id: 'http', label: 'HTTP' },
  { id: 'socks5', label: 'SOCKS5' },
]
const lanQrOpen = ref(false)
const lanQrScheme = ref<LanQrScheme>('http')
const lanQrSize = ref(0)
const lanQrPath = ref('')
const lanQrBusy = ref(false)
const lanQrError = ref<string | null>(null)
let lanQrSeq = 0

function matrixToSvgPath(matrix: boolean[][]): string {
  const parts: string[] = []
  for (let y = 0; y < matrix.length; y += 1) {
    const row = matrix[y]!
    let x = 0
    while (x < row.length) {
      if (!row[x]) {
        x += 1
        continue
      }
      const start = x
      while (x < row.length && row[x]) x += 1
      parts.push(`M${start} ${y}h${x - start}v1h-${x - start}z`)
    }
  }
  return parts.join('')
}

const lanQrUri = computed(() => {
  if (!lanAddress.value) return ''
  return `${lanQrScheme.value}://${lanAddress.value}:${lanPort.value}`
})

async function renderLanQr() {
  const seq = ++lanQrSeq
  const uri = lanQrUri.value
  lanQrError.value = null
  if (!lanQrOpen.value || !uri) {
    lanQrSize.value = 0
    lanQrPath.value = ''
    lanQrBusy.value = false
    return
  }
  lanQrBusy.value = true
  try {
    const { encodeQrMatrix } = await import('../../lib/qrEncode')
    const matrix = await encodeQrMatrix(uri, { border: 2 })
    if (seq !== lanQrSeq) return
    lanQrSize.value = matrix.size
    lanQrPath.value = matrixToSvgPath(matrix.data)
  } catch (error) {
    if (seq !== lanQrSeq) return
    lanQrSize.value = 0
    lanQrPath.value = ''
    lanQrError.value = error instanceof Error ? error.message : tr('二维码生成失败')
  } finally {
    if (seq === lanQrSeq) lanQrBusy.value = false
  }
}

function openLanQr() {
  lanQrOpen.value = true
  if (!lanAddress.value) void refreshLanAddress()
}

async function copyLanQrUri() {
  if (!lanQrUri.value) return
  await store.copyText(lanQrUri.value, tr('已复制局域网代理链接'))
}

watch([lanQrOpen, lanQrUri], ([open]) => {
  if (!open) {
    lanQrSeq += 1
    lanQrSize.value = 0
    lanQrPath.value = ''
    lanQrError.value = null
    lanQrBusy.value = false
    return
  }
  void renderLanQr()
})

// ── Cross-platform Wi-Fi / SSID scene automation (R5)
const wifi = computed(() => store.wifiScene.value)
const wifiBusy = computed(() => Boolean(store.busy.wifiScene))
const wifiRefreshing = ref(false)
const ssidDraft = ref('')
const isIosOnDemand = computed(() => store.isIos.value || wifi.value.platform_mode === 'ios_on_demand')

const WIFI_ACTIONS = computed<{ id: WifiSceneAction; label: string }[]>(() => [
  { id: 'direct', label: tr('切换直连') },
  { id: 'disconnect', label: tr('断开连接') },
])

const wifiStatusBadge = computed(() => {
  if (wifi.value.active) return tr('场景生效中')
  if (wifi.value.overridden) return tr('已手动覆盖')
  if (wifi.value.enabled) return tr('已开启')
  if (wifi.value.trusted_ssids.length) return tr('已保存 {0} 个', { 0: wifi.value.trusted_ssids.length })
  return undefined
})

const wifiMasterDescription = computed(() =>
  isIosOnDemand.value
    ? tr('连入受信任 Wi-Fi 时按系统按需规则自动断开 VPN，离开自动恢复')
    : tr('连入受信任 Wi-Fi 时自动切直连或断开代理，离开后自动恢复'),
)

const wifiPermissionHint = computed(() => {
  if (wifi.value.permission === 'restricted') {
    return tr('当前系统环境暂无法探测 Wi-Fi 名称（如缺少 nmcli / iwgetid），Wi-Fi 场景将保持待命')
  }
  if (store.isMac.value) {
    return tr('macOS 14+ 需要为 Billow 开启定位权限才能读取当前 Wi-Fi 名称（SSID），授权前不会误判切换')
  }
  if (store.isAndroid.value) {
    return tr('读取当前 Wi-Fi 名称（SSID）需要定位权限，仅在开启 Wi-Fi 场景自动化时按需申请')
  }
  return tr('缺少读取 Wi-Fi 名称（SSID）的权限，授权前保持当前代理状态不变')
})

const currentSsidTrusted = computed(() => {
  const ssid = wifi.value.current_ssid
  return Boolean(ssid && wifi.value.trusted_ssids.includes(ssid))
})

async function refreshWifiScene() {
  if (wifiRefreshing.value) return
  wifiRefreshing.value = true
  try {
    await store.refreshWifiSceneStatus()
  } finally {
    wifiRefreshing.value = false
  }
}

async function saveWifi(patch: Partial<{ enabled: boolean; trusted_ssids: string[]; action: WifiSceneAction }>) {
  await store.saveWifiSceneSettings({
    enabled: patch.enabled ?? wifi.value.enabled,
    trusted_ssids: patch.trusted_ssids ?? wifi.value.trusted_ssids,
    action: patch.action ?? wifi.value.action,
  })
}

function addTrustedSsid(raw: string) {
  if (wifiBusy.value) return
  const cleaned = raw.trim()
  if (!cleaned) return
  if (wifi.value.trusted_ssids.includes(cleaned)) {
    ssidDraft.value = ''
    return
  }
  ssidDraft.value = ''
  void saveWifi({ trusted_ssids: [...wifi.value.trusted_ssids, cleaned] })
}

function removeTrustedSsid(ssid: string) {
  if (wifiBusy.value) return
  void saveWifi({ trusted_ssids: wifi.value.trusted_ssids.filter((item) => item !== ssid) })
}

function addCurrentWifiSsid() {
  if (wifiBusy.value || !wifi.value.current_ssid || currentSsidTrusted.value) return
  addTrustedSsid(wifi.value.current_ssid)
}

function requestWifiPermission() {
  void store.requestWifiScenePermission(!store.isAndroid.value)
}

onMounted(() => {
  void refreshWifiScene()
})

function splitAuth(entry: string | undefined): [string, string] {
  if (!entry) return ['', '']
  const at = entry.indexOf(':')
  return at < 0 ? [entry, ''] : [entry.slice(0, at), entry.slice(at + 1)]
}
const splitIps = (text: string) => text.split(/[\s,，;；]+/).map((item) => item.trim()).filter(Boolean)
const IP_ENTRY = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*)(?:\/\d{1,3})?$/i

const lanSummary = computed(() => {
  const auth = settings.value.lan_auth.length > 0
  const ips = settings.value.lan_allowed_ips.length
  if (!auth && !ips) return tr('任何设备，无需密码')
  const parts = []
  if (auth) parts.push(tr('需要密码'))
  if (ips) parts.push(tr('限 {0} 个地址', { 0: ips }))
  return parts.join(' · ')
})

const lanOpen = ref(false)
const lanUser = ref('')
const lanPass = ref('')
const lanPassVisible = ref(false)
const lanIps = ref('')
const lanError = ref<string | null>(null)
function openLan() {
  ;[lanUser.value, lanPass.value] = splitAuth(settings.value.lan_auth[0])
  lanIps.value = settings.value.lan_allowed_ips.join(', ')
  lanPassVisible.value = false
  lanError.value = null
  lanOpen.value = true
}
const lanDirty = computed(() => {
  const [user, pass] = splitAuth(settings.value.lan_auth[0])
  return (
    lanUser.value.trim() !== user ||
    lanPass.value !== pass ||
    splitIps(lanIps.value).join(',') !== settings.value.lan_allowed_ips.join(',')
  )
})
async function saveLan() {
  const user = lanUser.value.trim()
  const pass = lanPass.value
  if (Boolean(user) !== Boolean(pass)) {
    lanError.value = tr('用户名和密码需要同时填写；都留空则不需要认证')
    return
  }
  if (/[\s:]/.test(user) || /\s/.test(pass)) {
    lanError.value = tr('用户名不能含空格或冒号，密码不能含空格')
    return
  }
  const ips = splitIps(lanIps.value)
  const bad = ips.find((item) => !IP_ENTRY.test(item))
  if (bad) {
    lanError.value = tr('无法识别「{0}」，请填写 IP 或网段，例如 192.168.1.0/24', { 0: bad })
    return
  }
  lanError.value = null
  // Extra users from earlier versions or other tools stay; this form edits the first one.
  const rest = settings.value.lan_auth.slice(1)
  const saved = await save({ lan_auth: user ? [`${user}:${pass}`, ...rest] : rest, lan_allowed_ips: ips })
  if (saved) lanOpen.value = false
  else lanError.value = store.lastRunError.value ?? tr('操作没有完成')
}

// ── TCP keep-alive (desktop: mihomo always disables it on Android).
const KEEP_ALIVE = computed(() => [
  { value: '', label: tr('跟随配置') },
  { value: '15', label: tr('15 秒') },
  { value: '30', label: tr('30 秒') },
  { value: '60', label: tr('60 秒') },
  { value: '120', label: tr('120 秒（省电）') },
  { value: '0', label: tr('关闭') },
])
const profileKeepAlive = computed(() => {
  if (config.value.disable_keep_alive) return tr('配置中已关闭')
  return config.value.keep_alive_interval ? tr('配置中为 {0} 秒', { 0: config.value.keep_alive_interval }) : tr('配置未设置，默认 15 秒')
})

// ── Extra listeners, outbound interface and routing mark (R34), edited together.
type PortKey = 'socks_port' | 'http_port' | 'redir_port' | 'tproxy_port'
const PORT_FIELDS: { key: PortKey; label: () => string; hint: () => string }[] = [
  { key: 'socks_port', label: () => tr('SOCKS 端口'), hint: () => tr('单独的 SOCKS5 入站') },
  { key: 'http_port', label: () => tr('HTTP 端口'), hint: () => tr('单独的 HTTP 代理入站') },
  { key: 'redir_port', label: () => tr('redir 端口'), hint: () => tr('配合防火墙重定向使用') },
  { key: 'tproxy_port', label: () => tr('tproxy 端口'), hint: () => tr('配合 iptables / nftables TProxy 使用') },
]
/** mihomo implements redir on Linux and macOS, tproxy and routing marks on Linux only. */
const visiblePorts = computed(() =>
  PORT_FIELDS.filter((field) => {
    if (field.key === 'redir_port') return store.isLinux.value || store.isMac.value
    if (field.key === 'tproxy_port') return store.isLinux.value
    return !isMobile.value
  }),
)
const showRoutingMark = computed(() => store.isLinux.value)
const showNetBlock = computed(() => !isMobile.value)

type IfaceChoice = 'follow' | 'off' | 'custom'
const IFACE_CHOICES = computed<{ id: IfaceChoice; label: string }[]>(() => [
  { id: 'follow', label: tr('跟随配置') },
  { id: 'off', label: tr('不指定') },
  { id: 'custom', label: tr('指定') },
])
const NET_KEYS = ['socks_port', 'http_port', 'redir_port', 'tproxy_port', 'interface_name', 'routing_mark'] as const
const netCustomCount = computed(() => NET_KEYS.filter((key) => settings.value[key] != null).length)

const netOpen = ref(false)
const netText = ref<Record<PortKey | 'routing_mark' | 'interface_name', string>>({
  socks_port: '',
  http_port: '',
  redir_port: '',
  tproxy_port: '',
  routing_mark: '',
  interface_name: '',
})
const ifaceChoice = ref<IfaceChoice>('follow')
const netError = ref<string | null>(null)
const netSaved = computed(() => {
  const s = settings.value
  return {
    socks_port: s.socks_port,
    http_port: s.http_port,
    redir_port: s.redir_port,
    tproxy_port: s.tproxy_port,
    interface_name: s.interface_name,
    routing_mark: s.routing_mark,
  }
})
function openNet() {
  const value = netSaved.value
  const text = (item: number | null) => (item == null ? '' : String(item))
  netText.value = {
    socks_port: text(value.socks_port),
    http_port: text(value.http_port),
    redir_port: text(value.redir_port),
    tproxy_port: text(value.tproxy_port),
    routing_mark: text(value.routing_mark),
    interface_name: value.interface_name ?? '',
  }
  ifaceChoice.value = value.interface_name == null ? 'follow' : value.interface_name === '' ? 'off' : 'custom'
  netError.value = null
  netOpen.value = true
}
const numberOrNull = (text: string) => (text.trim() === '' ? null : Number(text.trim()))
const netDraft = computed(() => ({
  socks_port: numberOrNull(netText.value.socks_port),
  http_port: numberOrNull(netText.value.http_port),
  redir_port: numberOrNull(netText.value.redir_port),
  tproxy_port: numberOrNull(netText.value.tproxy_port),
  interface_name: ifaceChoice.value === 'follow' ? null : ifaceChoice.value === 'off' ? '' : netText.value.interface_name.trim(),
  routing_mark: numberOrNull(netText.value.routing_mark),
}))
const netDirty = computed(() => JSON.stringify(netDraft.value) !== JSON.stringify(netSaved.value))
/**
 * A saved port can come to equal the mixed port later, e.g. after switching to a profile
 * whose mixed-port differs. Saving does not re-check that case, so warn instead.
 */
const portClashes = computed(() => {
  const mixed = effectiveMixedPort.value
  const out: Partial<Record<PortKey, string>> = {}
  for (const field of PORT_FIELDS) {
    const saved = settings.value[field.key]
    if (saved && saved === mixed) out[field.key] = tr('与当前混合端口 {0} 相同，连接时会因端口被占用而失败；请改用其他端口或留空跟随配置', { 0: mixed })
  }
  return out
})
const clashCount = computed(() => Object.keys(portClashes.value).length)
const networkAdvancedCount = computed(() => {
  let count = showNetBlock.value ? netCustomCount.value : 0
  if (settings.value.ipv6 != null) count += 1
  if (settings.value.tcp_concurrent != null) count += 1
  if (!isMobile.value && settings.value.keep_alive_interval != null) count += 1
  return count
})
const networkAdvancedTitle = computed(() =>
  networkAdvancedCount.value
    ? `${tr('网络高级设置')} · ${tr('已自定义 {0} 项', { 0: networkAdvancedCount.value })}`
    : tr('网络高级设置'),
)
const networkAdvancedSummary = computed(() =>
  showNetBlock.value ? tr('更多端口与出口、IPv6、TCP 并发与保活') : tr('IPv6 与 TCP 并发'),
)
function configPort(key: PortKey): string {
  const c = config.value
  const value = { socks_port: c.socks_port, http_port: c.http_port, redir_port: c.redir_port, tproxy_port: c.tproxy_port }[key]
  if (key === 'http_port' && value != null && value === c.mixed_port && !settings.value.mixed_port) return tr('配置中的 port 已作为混合端口')
  return value == null ? tr('配置未设置') : value === 0 ? tr('配置中为关闭') : tr('配置中为 {0}', { 0: value })
}
function netValidationError(): string | null {
  const text = netText.value
  for (const field of PORT_FIELDS) {
    const raw = text[field.key].trim()
    if (raw && (!/^\d+$/.test(raw) || Number(raw) > 65535)) return tr('{0}必须是 1–65535 的整数，填 0 表示关闭', { 0: field.label() })
  }
  const mark = text.routing_mark.trim()
  if (mark && (!/^\d+$/.test(mark) || Number(mark) > 4294967295)) return tr('路由标记必须是非负整数，填 0 表示不设置')
  if (ifaceChoice.value === 'custom') {
    const name = text.interface_name.trim()
    if (!name) return tr('请填写出口网卡名称，或选择“跟随配置”')
    if (/\s/.test(name)) return tr('出口网卡名称不能包含空格')
  }
  const draft = netDraft.value
  const mixed = settings.value.mixed_port || config.value.mixed_port || 7890
  const taken: [string, number][] = [[tr('混合端口'), mixed]]
  for (const field of PORT_FIELDS) {
    const value = draft[field.key]
    if (!value) continue
    const other = taken.find(([, used]) => used === value)
    if (other) return tr('{0} {1} 与{2}重复，请换一个端口', { 0: field.label(), 1: value, 2: other[0] })
    taken.push([field.label(), value])
  }
  return null
}
async function saveNet() {
  const error = netValidationError()
  netError.value = error
  if (error) return
  const saved = await save({ ...netDraft.value })
  if (saved) netOpen.value = false
  else netError.value = store.lastRunError.value ?? tr('操作没有完成')
}
void props
</script>

<template>
  <SettingsSection :title="tr('代理端口')">
    <SettingsRow
      :title="tr('混合代理端口')"
      :badge="settings.mixed_port ? overridden : undefined"
      setting="mixed-port"
      class="port-setting-row"
      :class="{ 'has-error': Boolean(portError) }"
    >
      <template #description>
        <span data-testid="mixed-port-effective">{{ isMobile ? tr('HTTP 与 SOCKS5 共用 · 当前生效') : tr('HTTP 与 SOCKS5 共用，系统代理指向它 · 当前生效') }} {{ effectiveMixedPort }}</span>
      </template>
      <template #below>
        <span v-if="portError" id="mixed-port-error" class="field-error small" role="alert" data-testid="mixed-port-error">
          <Icon name="alert" :size="13" /><span>{{ portError }}</span>
        </span>
      </template>
      <div class="inline-field">
        <input
          ref="portInputEl"
          v-model="port"
          class="input sm mono srow-input short"
          inputmode="numeric"
          :placeholder="String(config.mixed_port ?? 7890)"
          :aria-label="tr('混合代理端口')"
          :aria-invalid="portError ? 'true' : undefined"
          :aria-describedby="portError ? 'mixed-port-error' : undefined"
          data-testid="mixed-port-input"
          @focus="portFocused = true"
          @input="onPortInput"
          @blur="portFocused = false; commitPort()"
          @keydown.enter.prevent="commitPort(false, true)"
        />
        <button
          v-if="portDirty || portError"
          type="button"
          class="btn primary sm"
          :disabled="busy"
          data-testid="save-port"
          @mousedown.prevent
          @click="commitPort(false, true)"
        >{{ tr('保存') }}</button>
      </div>
    </SettingsRow>
  </SettingsSection>

  <SettingsSection :title="tr('局域网共享')">
    <SettingsRow
      :title="tr('局域网连接')"
      :description="tr('允许同一网络的其他设备使用本机代理')"
      :badge="settings.allow_lan != null ? overridden : undefined"
      setting="allow-lan"
    >
      <Toggle :model-value="lanOn" :busy="busy" :label="tr('局域网连接')" @update:model-value="(on) => save({ allow_lan: on })" />
    </SettingsRow>
    <template v-if="lanOn">
      <div class="srow srow-info nested" data-testid="lan-block">
        <div class="srow-main">
          <span class="srow-title">{{ tr('在其他设备上填写') }}</span>
          <span class="srow-desc lan-addresses">
            <button
              v-if="lanAddress"
              type="button"
              class="copy-chip mono"
              :title="tr('复制')"
              data-testid="lan-address"
              @click="copyLanAddress"
            >{{ lanAddress }}:{{ lanPort }}<Icon name="copy" :size="12" /></button>
            <span v-else>{{ tr('本机局域网 IP 与端口') }} {{ lanPort }}</span>
            <button
              type="button"
              class="copy-chip lan-refresh"
              :disabled="lanRefreshing"
              :title="tr('刷新局域网地址')"
              :aria-label="tr('刷新局域网地址')"
              data-testid="lan-refresh"
              @click="refreshLanAddress"
            ><Icon name="refresh" :size="12" />{{ tr('刷新地址') }}</button>
            <button
              type="button"
              class="copy-chip lan-qr-btn"
              :title="tr('扫码配置局域网代理')"
              data-testid="lan-qr-open"
              @click="openLanQr"
            ><Icon name="grid" :size="12" />{{ tr('扫码配置') }}</button>
            <span v-for="extra in lanExtraPorts" :key="extra.label" class="copy-chip static mono" data-testid="lan-extra-address">
              {{ extra.label }} {{ lanAddress ?? tr('本机局域网 IP') }}:{{ extra.port }}
            </span>
          </span>
          <details class="lan-guide" data-testid="lan-guide">
            <summary class="lan-guide-summary">
              <Icon name="info" :size="13" />
              <span>{{ tr('使用步骤（含手机热点共享）') }}</span>
              <Icon name="chevron-down" :size="13" class="lan-guide-chevron" />
            </summary>
            <ol class="lan-guide-steps">
              <li>{{ tr('保持 Billow 已连接，并开启上方“局域网连接”。') }}</li>
              <li>{{ tr('让其他设备连上同一 Wi-Fi，或连接本机开启的个人热点（开启热点后可点“刷新地址”重新获取热点 IP）。') }}</li>
              <li>{{ tr('在其他设备的 Wi-Fi / 网络代理设置中选择“手动代理（HTTP / SOCKS5）”，服务器填 {0}，端口填 {1}；若开启了访问认证，一并填写用户名和密码。', { 0: lanAddress ?? tr('上方局域网 IP'), 1: lanPort }) }}</li>
            </ol>
            <p class="lan-guide-note">
              {{
                store.isIos.value
                  ? tr('关于个人热点共享：受 iOS 系统限制，热点流量默认不经过本机 VPN 扩展；连入热点的设备需按上述步骤填写代理地址。')
                  : tr('关于手机热点自动走代理：受 Android 系统限制，未 Root 设备开启的热点流量默认绕过系统 VPN，无法自动透明代理；连入热点的设备需按上述步骤填写代理地址。')
              }}
            </p>
          </details>
        </div>
      </div>
      <SettingsRow
        nav
        nested
        :title="tr('访问控制')"
        :description="tr('访问认证与允许的设备')"
        :value="lanSummary"
        :badge="settings.lan_auth.length ? tr('已开启') : undefined"
        setting="lan-access"
        data-testid="open-lan-access"
        @open="openLan"
      />
    </template>
  </SettingsSection>

  <SettingsSection :title="tr('Wi-Fi 场景自动化')" data-testid="wifi-scene-section">
    <SettingsRow
      :title="tr('启用 Wi-Fi 场景自动化')"
      :description="wifiMasterDescription"
      :badge="wifiStatusBadge"
      setting="wifi-scene"
      data-testid="wifi-scene-row"
    >
      <Toggle
        :model-value="wifi.enabled"
        :busy="wifiBusy"
        :label="tr('启用 Wi-Fi 场景自动化')"
        data-testid="wifi-scene-toggle"
        @update:model-value="(on) => saveWifi({ enabled: on })"
      />
    </SettingsRow>

    <template v-if="wifi.enabled">
      <SettingsRow
        v-if="!isIosOnDemand"
        nested
        :title="tr('接入受信任 Wi-Fi 时的动作')"
        :description="wifi.action === 'direct' ? tr('自动切换为直连模式，保持内核运行') : tr('自动断开代理连接，离开后自动恢复')"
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
          @update:model-value="(action) => saveWifi({ action })"
        />
      </SettingsRow>
      <div v-else class="srow srow-info wifi-scene-info-row" data-testid="wifi-scene-ios-note">
        <p class="wifi-scene-note muted small">
          <Icon name="info" :size="14" />
          <span>{{ tr('iOS 使用系统 NEOnDemandRule 按需规则，在受信任 Wi-Fi 下自动断开并在离开后重连。') }}</span>
        </p>
      </div>

      <div
        v-if="!isIosOnDemand && (wifi.permission === 'denied' || wifi.permission === 'restricted')"
        class="srow srow-info wifi-scene-info-row"
        data-testid="wifi-scene-permission"
      >
        <div class="wifi-perm-banner">
          <p class="wifi-scene-note warn small grow">
            <Icon name="alert" :size="14" />
            <span>{{ wifiPermissionHint }}</span>
          </p>
          <button
            v-if="wifi.permission === 'denied'"
            type="button"
            class="btn sm"
            :disabled="Boolean(store.busy.wifiScenePermission)"
            data-testid="wifi-scene-request-permission"
            @click="requestWifiPermission"
          >
            <span v-if="store.busy.wifiScenePermission" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="shield" :size="14" />
            {{ store.isAndroid.value ? tr('申请定位权限') : tr('打开权限设置') }}
          </button>
        </div>
      </div>

      <div class="srow srow-form wifi-ssid-block" data-testid="wifi-scene-ssids">
        <div class="wifi-current-bar">
          <span class="small wifi-current-label" data-testid="wifi-current-ssid">
            <template v-if="wifi.current_ssid">
              {{ tr('当前 Wi-Fi：') }}<strong class="mono">{{ wifi.current_ssid }}</strong>
            </template>
            <template v-else-if="isIosOnDemand">
              {{ tr('受信任 Wi-Fi 名称（区分大小写）') }}
            </template>
            <template v-else>
              <span class="muted">{{ tr('当前未检测到 Wi-Fi 名称') }}</span>
            </template>
          </span>
          <div class="wifi-current-actions">
            <button
              v-if="wifi.current_ssid"
              type="button"
              class="btn sm"
              :disabled="currentSsidTrusted || wifiBusy"
              data-testid="wifi-scene-add-current"
              @click="addCurrentWifiSsid"
            >
              <Icon :name="currentSsidTrusted ? 'check' : 'plus'" :size="13" />
              {{ currentSsidTrusted ? tr('已在列表中') : tr('添加当前 Wi-Fi') }}
            </button>
            <button
              v-if="!isIosOnDemand"
              type="button"
              class="icon-btn sm"
              :disabled="wifiRefreshing || wifiBusy"
              :title="tr('刷新当前 Wi-Fi')"
              :aria-label="tr('刷新当前 Wi-Fi')"
              data-testid="wifi-scene-refresh"
              @click="refreshWifiScene"
            >
              <Icon name="refresh" :size="14" :class="{ spin: wifiRefreshing }" />
            </button>
          </div>
        </div>

        <form class="wifi-ssid-form" @submit.prevent="addTrustedSsid(ssidDraft)">
          <input
            v-model="ssidDraft"
            class="input sm grow"
            spellcheck="false"
            autocomplete="off"
            :placeholder="tr('输入受信任 Wi-Fi 名称（SSID），按回车添加')"
            :aria-label="tr('受信任 Wi-Fi 名称')"
            data-testid="wifi-ssid-input"
          />
          <button
            type="submit"
            class="btn sm"
            :disabled="!ssidDraft.trim() || wifiBusy"
            data-testid="wifi-ssid-add"
          >
            <Icon name="plus" :size="14" />{{ tr('添加') }}
          </button>
        </form>

        <div v-if="wifi.trusted_ssids.length" class="wifi-ssid-chips" data-testid="wifi-ssid-list">
          <span
            v-for="ssid in wifi.trusted_ssids"
            :key="ssid"
            class="wifi-ssid-chip"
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
        <p v-else class="muted small" data-testid="wifi-ssid-empty">{{ tr('尚未添加受信任 Wi-Fi') }}</p>

        <p v-if="wifi.active && wifi.active_ssid" class="wifi-scene-note ok small" data-testid="wifi-scene-active">
          <Icon name="check" :size="13" />
          <span>{{ tr('已连入受信任 Wi-Fi「{0}」，场景规则生效中', { 0: wifi.active_ssid }) }}</span>
        </p>
        <p v-else-if="wifi.overridden" class="wifi-scene-note muted small" data-testid="wifi-scene-overridden">
          <Icon name="info" :size="13" />
          <span>{{ tr('检测到手动操作，当前 Wi-Fi 停留期间不再自动覆盖代理状态') }}</span>
        </p>
      </div>
    </template>
  </SettingsSection>

  <SettingsSection
    collapsible
    :open="clashCount > 0"
    :title="networkAdvancedTitle"
    :summary="networkAdvancedSummary"
    data-testid="network-advanced"
  >
    <!-- VPN platforms and the macOS system VPN keep the Kill Switch here; desktop TUN has it under TUN (R5). -->
    <KillSwitchRow v-if="vpnTakeover" setting="kill-switch-vpn" />
    <SettingsRow
      v-if="showNetBlock"
      nav
      :title="tr('更多端口与出口')"
      :description="tr('SOCKS / HTTP 端口、出口网卡与路由标记')"
      :value="clashCount ? tr('端口冲突') : netCustomCount ? tr('已自定义 {0} 项', { 0: netCustomCount }) : tr('跟随配置')"
      :class="{ 'srow-warn': clashCount > 0 }"
      setting="extra-ports"
      data-testid="open-extra-ports"
      @open="openNet"
    />
    <SettingsRow :title="'IPv6'" :description="tr('解析并连接 IPv6 地址')" :badge="settings.ipv6 != null ? overridden : undefined" setting="ipv6">
      <Toggle :model-value="effective('ipv6')" :busy="busy" label="IPv6" @update:model-value="(on) => save({ ipv6: on })" />
    </SettingsRow>
    <SettingsRow
      :title="tr('TCP 并发')"
      :description="tr('同时连接多个解析结果，取最快的一个')"
      :badge="settings.tcp_concurrent != null ? overridden : undefined"
      setting="tcp-concurrent"
    >
      <Toggle :model-value="effective('tcp_concurrent')" :busy="busy" :label="tr('TCP 并发')" @update:model-value="(on) => save({ tcp_concurrent: on })" />
    </SettingsRow>
    <!-- mihomo always disables TCP keep-alive on mobile platforms, so the choice would do nothing there. -->
    <SettingsRow
      v-if="!isMobile"
      :title="tr('TCP 保活')"
      :badge="settings.keep_alive_interval != null ? overridden : undefined"
      setting="keep-alive"
    >
      <template #description>{{ tr('空闲连接的心跳间隔；') }}{{ profileKeepAlive }}</template>
      <SelectField
        :model-value="settings.keep_alive_interval == null ? '' : String(settings.keep_alive_interval)"
        :options="KEEP_ALIVE"
        :sheet="compact"
        size="sm"
        :label="tr('TCP 保活')"
        data-testid="keep-alive-select"
        @update:model-value="(value) => save({ keep_alive_interval: value === '' ? null : Number(value) })"
      />
    </SettingsRow>
  </SettingsSection>

  <EditorDialog
    :open="lanOpen"
    :title="tr('局域网访问控制')"
    :subtitle="tr('本机访问始终免认证')"
    :dirty="lanDirty"
    :saving="busy"
    save-testid="save-lan"
    cancel-testid="undo-lan"
    @save="saveLan"
    @close="lanOpen = false"
  >
    <div class="form-stack">
      <div class="field">
        <span>{{ tr('访问认证') }}</span>
        <div class="field-pair">
          <input
            v-model="lanUser"
            class="input"
            autocomplete="off"
            spellcheck="false"
            :placeholder="tr('用户名')"
            :aria-label="tr('局域网访问用户名')"
            data-testid="lan-user"
          />
          <div class="input-with-action">
            <input
              v-model="lanPass"
              class="input"
              :type="lanPassVisible ? 'text' : 'password'"
              autocomplete="new-password"
              :placeholder="tr('密码')"
              :aria-label="tr('局域网访问密码')"
              data-testid="lan-pass"
            />
            <button
              type="button"
              class="icon-btn sm"
              :aria-pressed="lanPassVisible"
              :aria-label="lanPassVisible ? tr('隐藏密码') : tr('显示密码')"
              @click="lanPassVisible = !lanPassVisible"
            >
              <Icon :name="lanPassVisible ? 'eye-off' : 'eye'" :size="14" />
            </button>
          </div>
        </div>
        <p class="muted small">{{ tr('都留空则不需要密码') }}</p>
      </div>
      <label class="field">
        <span>{{ tr('允许的设备') }}</span>
        <input
          v-model="lanIps"
          class="input mono"
          spellcheck="false"
          :placeholder="lanAddress ? `${lanAddress.replace(/\.\d+$/, '.0')}/24` : '192.168.1.0/24'"
          :aria-label="tr('允许的设备')"
          data-testid="lan-ips"
        />
        <span class="muted small field-note">{{ tr('留空允许所有局域网设备；填 IP 或网段，逗号分隔') }}</span>
      </label>
      <p v-if="lanError" class="field-error small" role="alert" data-testid="lan-error">
        <Icon name="alert" :size="13" /><span>{{ lanError }}</span>
      </p>
    </div>
  </EditorDialog>

  <EditorDialog
    :open="netOpen"
    :title="tr('更多端口与出口')"
    :subtitle="tr('留空跟随配置；端口填 0 表示关闭')"
    :dirty="netDirty"
    :saving="busy"
    save-testid="save-net"
    cancel-testid="undo-net"
    @save="saveNet"
    @close="netOpen = false"
  >
    <div class="form-stack">
      <div class="form-grid">
        <label v-for="field in visiblePorts" :key="field.key" class="field">
          <span>{{ field.label() }}</span>
          <input
            v-model="netText[field.key]"
            class="input mono"
            inputmode="numeric"
            :placeholder="tr('跟随配置')"
            :aria-label="field.label()"
            :data-testid="`port-${field.key}`"
          />
          <span class="muted small field-note">{{ field.hint() }} · {{ configPort(field.key) }}</span>
          <span v-if="portClashes[field.key]" class="field-error small" role="alert" :data-testid="`port-clash-${field.key}`">
            <Icon name="alert" :size="13" /><span>{{ portClashes[field.key] }}</span>
          </span>
        </label>
      </div>
      <div class="field">
        <span>{{ tr('出口网卡') }}</span>
        <div class="inline-field">
          <Segmented v-model="ifaceChoice" :options="IFACE_CHOICES" size="sm" :label="tr('出口网卡')" data-testid="interface-choice" />
          <input
            v-if="ifaceChoice === 'custom'"
            v-model="netText.interface_name"
            class="input sm mono short"
            spellcheck="false"
            :placeholder="tr('例如 en0')"
            :aria-label="tr('出口网卡名称')"
            data-testid="interface-name"
          />
        </div>
        <span class="muted small field-note">
          {{ tr('让代理流量从指定网卡发出') }}{{ config.interface_name ? tr(' · 配置中为 {0}', { 0: config.interface_name }) : tr(' · 配置未设置') }}
        </span>
      </div>
      <label v-if="showRoutingMark" class="field">
        <span>{{ tr('路由标记') }}</span>
        <input
          v-model="netText.routing_mark"
          class="input mono short"
          inputmode="numeric"
          :placeholder="tr('跟随配置')"
          :aria-label="tr('路由标记')"
          data-testid="routing-mark"
        />
        <span class="muted small field-note">
          {{ tr('给出站连接打上 fwmark，配合策略路由；填 0 不设置') }}{{ config.routing_mark != null ? tr(' · 配置中为 {0}', { 0: config.routing_mark }) : '' }}
        </span>
      </label>
      <p v-if="netError" class="field-error small" role="alert" data-testid="net-error">
        <Icon name="alert" :size="13" /><span>{{ netError }}</span>
      </p>
    </div>
  </EditorDialog>

  <Modal
    :open="lanQrOpen"
    :title="tr('局域网代理扫码配置')"
    :subtitle="tr('同一局域网或热点下的其他设备可扫码快速填入代理地址')"
    @close="lanQrOpen = false"
  >
    <div class="lan-qr-body" data-testid="lan-qr-modal">
      <div class="lan-qr-scheme">
        <Segmented
          v-model="lanQrScheme"
          :options="LAN_QR_SCHEMES"
          size="sm"
          :label="tr('代理协议')"
          data-testid="lan-qr-scheme"
        />
      </div>

      <div v-if="!lanAddress" class="lan-qr-empty" data-testid="lan-qr-no-address">
        <p class="muted small">{{ tr('暂未获取到本机局域网 IP，请确认已连入 Wi-Fi 或开启热点后刷新。') }}</p>
        <button type="button" class="btn sm" :disabled="lanRefreshing" @click="refreshLanAddress">
          <Icon name="refresh" :size="14" :class="{ spin: lanRefreshing }" />{{ tr('刷新地址') }}
        </button>
      </div>
      <div v-else-if="lanQrError" class="field-error small" role="alert" data-testid="lan-qr-error">
        <Icon name="alert" :size="14" /><span>{{ lanQrError }}</span>
      </div>
      <div v-else class="lan-qr-stage">
        <div class="lan-qr-frame" data-testid="lan-qr-svg">
          <span v-if="lanQrBusy" class="spinner sm" aria-hidden="true" />
          <svg
            v-else-if="lanQrSize > 0 && lanQrPath"
            class="lan-qr-code"
            :viewBox="`0 0 ${lanQrSize} ${lanQrSize}`"
            shape-rendering="crispEdges"
            role="img"
            :aria-label="lanQrUri"
          >
            <rect width="100%" height="100%" fill="#ffffff" />
            <path :d="lanQrPath" fill="#000000" />
          </svg>
        </div>
        <div class="lan-qr-uri-row">
          <code class="mono small lan-qr-uri" data-testid="lan-qr-uri">{{ lanQrUri }}</code>
          <button
            type="button"
            class="btn sm"
            data-testid="lan-qr-copy"
            @click="copyLanQrUri"
          >
            <Icon name="copy" :size="13" />{{ tr('复制') }}
          </button>
        </div>
        <dl class="lan-qr-params small">
          <div>
            <dt>{{ tr('服务器') }}</dt>
            <dd class="mono">{{ lanAddress }}</dd>
          </div>
          <div>
            <dt>{{ tr('端口') }}</dt>
            <dd class="mono">{{ lanPort }}</dd>
          </div>
          <div>
            <dt>{{ tr('协议') }}</dt>
            <dd class="mono">{{ lanQrScheme.toUpperCase() }}</dd>
          </div>
        </dl>
        <p v-if="settings.lan_auth.length" class="wifi-scene-note muted small" data-testid="lan-qr-auth-note">
          <Icon name="lock" :size="13" /><span>{{ tr('已开启局域网访问认证，其他设备连接时请同时填写用户名与密码。') }}</span>
        </p>
      </div>
    </div>
    <template #footer>
      <button type="button" class="btn primary" @click="lanQrOpen = false">{{ tr('完成') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.wifi-scene-info-row {
  padding-top: 8px;
  padding-bottom: 10px;
}
.wifi-perm-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  width: 100%;
}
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
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--fair-soft);
  color: var(--fair-ink);
}
.wifi-ssid-block {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.wifi-current-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.wifi-current-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.wifi-ssid-form {
  display: flex;
  align-items: center;
  gap: 8px;
}
.wifi-ssid-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.wifi-ssid-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 6px 3px 10px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--border);
  background: var(--sunken);
  color: var(--text);
  font-size: var(--text-sm);
}
.wifi-ssid-chip.active {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--accent-ink);
}
.lan-qr-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.lan-qr-scheme {
  display: flex;
  justify-content: center;
}
.lan-qr-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
  padding: 20px 8px;
  text-align: center;
}
.lan-qr-stage {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}
.lan-qr-frame {
  display: grid;
  place-items: center;
  width: 212px;
  height: 212px;
  padding: 10px;
  border-radius: 12px;
  background: #ffffff;
  border: 1px solid var(--border);
}
.lan-qr-code {
  width: 100%;
  height: 100%;
  display: block;
}
.lan-qr-uri-row {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  border: 1px solid var(--border);
}
.lan-qr-uri {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
  user-select: text;
}
.lan-qr-params {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  width: 100%;
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
}
.lan-qr-params dt {
  color: var(--text-3);
  font-size: var(--text-xs);
}
.lan-qr-params dd {
  margin: 2px 0 0;
  color: var(--text);
  overflow-wrap: anywhere;
  user-select: text;
}
</style>
