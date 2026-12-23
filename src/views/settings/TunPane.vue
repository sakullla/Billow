<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import Menu, { type MenuItem } from '../../components/Menu.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import ListEditorDialog from '../../components/settings/ListEditorDialog.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import ResetSection from './ResetSection.vue'
import KillSwitchRow from './KillSwitchRow.vue'
import { locale, tr } from '../../lib/i18n'
import { serviceFailure, serviceFailureText, serviceProgressText } from '../../lib/serviceRepair'
import { listSummary, useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import {
  defaultDesktopAppSplit,
  defaultTun,
  isCidrEntry,
  type DesktopAppSplit,
  type DesktopAppSplitMode,
  type DesktopProcessList,
  type LinuxTunStatus,
  type TunSettings,
} from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
const bi = (zh: string, en: string) => (locale.value === 'en' ? en : zh)
const { current, save } = useSettingsSave()
const snap = computed(() => store.snapshot.value)
const tun = computed(() => current.value.tun)
const isAppleTunnel = computed(() => store.isIos.value || snap.value.packet_tunnel)
const showDesktopAppSplit = computed(() => !store.isAndroid.value && !store.isIos.value)
const rustKernel = computed(() => store.displayedKernel.value.id === 'rust')
const busy = computed(() => Boolean(store.busy.settings))

function saveTun(patch: Partial<TunSettings>) {
  return save({ tun: { ...tun.value, ...patch } })
}

// ── Desktop per-app / per-process split routing (R6)
const desktopSplit = computed<DesktopAppSplit>(() => current.value.desktop_app_split ?? defaultDesktopAppSplit())
const desktopSplitBusy = computed(() => Boolean(store.busy.desktopAppSplit) || busy.value)
const processList = ref<DesktopProcessList | null>(null)
const processLoading = ref(false)
const processError = ref<string | null>(null)
const processQuery = ref('')
const manualProcess = ref('')
const manualProcessError = ref<string | null>(null)

const SPLIT_MODES = computed<{ id: DesktopAppSplitMode; label: string }[]>(() => [
  { id: 'exclude', label: tr('排除模式（所选应用直连绕过）') },
  { id: 'include', label: tr('仅代理模式（仅所选应用走代理）') },
])

const splitSupported = computed(() => {
  if (!showDesktopAppSplit.value) return false
  if (snap.value.packet_tunnel) return false
  if (processList.value && !processList.value.supported) return false
  return true
})

const splitUnsupportedMessage = computed(() => {
  if (snap.value.packet_tunnel || processList.value?.reason === 'sandbox') {
    return tr('当前模式（macOS Packet Tunnel 沙盒）不支持按进程识别与分流')
  }
  return tr('当前平台不支持桌面进程分流')
})

const filteredProcesses = computed(() => {
  const list = processList.value?.processes ?? []
  const q = processQuery.value.trim().toLowerCase()
  if (!q) return list
  return list.filter(
    (entry) => entry.name.toLowerCase().includes(q) || (entry.path ?? '').toLowerCase().includes(q),
  )
})

const selectedProcessSet = computed(() => new Set(desktopSplit.value.processes.map((item) => item.toLowerCase())))

function isProcessSelected(name: string): boolean {
  return selectedProcessSet.value.has(name.toLowerCase())
}

async function refreshDesktopProcesses() {
  if (!showDesktopAppSplit.value || processLoading.value) return
  processLoading.value = true
  processError.value = null
  try {
    processList.value = await store.listDesktopProcesses()
  } catch (error) {
    processError.value = error instanceof Error ? error.message : String(error)
  } finally {
    processLoading.value = false
  }
}

async function updateDesktopSplit(patch: Partial<DesktopAppSplit>) {
  if (!splitSupported.value) return
  const next: DesktopAppSplit = {
    enabled: desktopSplit.value.enabled,
    mode: desktopSplit.value.mode,
    processes: [...desktopSplit.value.processes],
    ...patch,
  }
  await store.setDesktopAppSplit(next)
}

function toggleDesktopSplitEnabled(enabled: boolean) {
  if (!splitSupported.value) return
  void updateDesktopSplit({ enabled })
  if (enabled && !processList.value) void refreshDesktopProcesses()
}

function toggleDiscoveredProcess(name: string, isProtected: boolean) {
  if (isProtected || desktopSplitBusy.value) return
  const lower = name.toLowerCase()
  const exists = desktopSplit.value.processes.some((item) => item.toLowerCase() === lower)
  const next = exists
    ? desktopSplit.value.processes.filter((item) => item.toLowerCase() !== lower)
    : [...desktopSplit.value.processes, name]
  void updateDesktopSplit({ processes: next })
}

function addManualProcess() {
  const value = manualProcess.value.trim()
  if (!value) {
    manualProcessError.value = tr('手动输入进程名或完整路径')
    return
  }
  if (/[,()\r\n]/.test(value)) {
    manualProcessError.value = bi('进程名称或路径不能包含逗号或括号', 'Process name or path cannot contain commas or parentheses')
    return
  }
  if (desktopSplit.value.processes.some((item) => item.toLowerCase() === value.toLowerCase())) {
    manualProcess.value = ''
    manualProcessError.value = null
    return
  }
  manualProcessError.value = null
  manualProcess.value = ''
  void updateDesktopSplit({ processes: [...desktopSplit.value.processes, value] })
}

function removeSplitProcess(target: string) {
  if (desktopSplitBusy.value) return
  const next = desktopSplit.value.processes.filter((item) => item !== target)
  void updateDesktopSplit({ processes: next })
}

watch(
  () => [showDesktopAppSplit.value, desktopSplit.value.enabled, snap.value.packet_tunnel] as const,
  ([visible, enabled, packetTunnel]) => {
    if (visible && enabled && !packetTunnel && !processList.value) {
      void refreshDesktopProcesses()
    }
  },
  { immediate: true },
)

const STACKS = computed(() => [
  { id: '' as TunSettings['stack'], label: tr('默认') },
  { id: 'mixed' as TunSettings['stack'], label: 'Mixed' },
  { id: 'gvisor' as TunSettings['stack'], label: 'gVisor' },
  { id: 'system' as TunSettings['stack'], label: 'System' },
])
const STACK_HINTS = computed<Record<TunSettings['stack'], string>>(() => ({
  '': tr('跟随配置；配置未指定时用内核推荐的 Mips 自研协议栈（旧内核为 gVisor）'),
  mips: tr('Mips：mihomo 自研协议栈，新版内核的默认值'),
  mixed: tr('Mixed：TCP 走系统栈、UDP 走 gVisor；开着防火墙时需放行内核'),
  gvisor: tr('gVisor：用户态协议栈，隔离性好，不受系统防火墙影响'),
  system: tr('System：系统协议栈，占用最低；开着防火墙时需放行内核'),
}))

const strictRouteHint = computed(() => {
  if (!rustKernel.value) return tr('防止流量绕过 TUN 和 DNS 泄漏，但可能影响局域网访问')
  if (store.isLinux.value) return tr('开启自动路由后，如果 TUN 没有 IPv6 地址，系统会阻止 IPv6 外连')
  return tr('需要开启自动选择出口网卡；无法检测到物理出口时，TUN 启动失败')
})

const statusText = computed(() =>
  snap.value.tun
    ? tr('运行中，所有应用的流量都经过 Billow')
    : snap.value.tun_wanted
      ? tr('已记住开启，下次连接生效')
      : tr('接管不读系统代理的应用和命令行工具；首次开启需要系统授权'),
)

// ── Single fields: MTU and device name save on blur / Enter / unmount.
const mtu = ref(tun.value.mtu ? String(tun.value.mtu) : '')
const device = ref(tun.value.device)
const focused = ref<'mtu' | 'device' | null>(null)
const mtuError = ref<string | null>(null)
const deviceError = ref<string | null>(null)
watch(() => tun.value.mtu, (value) => {
  if (focused.value !== 'mtu' && !mtuError.value) mtu.value = value ? String(value) : ''
})
watch(() => tun.value.device, (value) => {
  if (focused.value !== 'device' && !deviceError.value) device.value = value
})
const mtuDirty = computed(() => mtu.value.trim() !== (tun.value.mtu ? String(tun.value.mtu) : ''))
const deviceDirty = computed(() => device.value.trim() !== tun.value.device)
function commitMtu(unmounting = false) {
  focused.value = null
  const raw = mtu.value.trim()
  const value = raw ? Number(raw) : 0
  const maxMtu = isAppleTunnel.value ? 9000 : 65535
  if (raw && (!/^\d+$/.test(raw) || !Number.isInteger(value) || (value !== 0 && (value < 576 || value > maxMtu)))) {
    const msg = isAppleTunnel.value
      ? tr('MTU 取值范围 576–9000（0 表示默认 9000）')
      : tr('MTU 需要是 576–65535 的整数；留空使用默认值')
    mtuError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  mtuError.value = null
  mtu.value = value ? String(value) : ''
  if (value !== tun.value.mtu) void saveTun({ mtu: value })
}
function commitDevice(unmounting = false) {
  focused.value = null
  const value = device.value.trim()
  if (value && /\s/.test(value)) {
    const msg = tr('网卡名称不能包含空格')
    deviceError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  if (value && store.isMac.value && !/^utun\d*$/i.test(value)) {
    const msg = tr('macOS 下网卡名称需要以 utun 开头（例如 utun8），或留空自动分配')
    deviceError.value = msg
    if (unmounting) store.toast(msg, 'error')
    return
  }
  deviceError.value = null
  device.value = value
  if (value !== tun.value.device) void saveTun({ device: value })
}
onBeforeUnmount(() => {
  if (mtuDirty.value) commitMtu(true)
  if (deviceDirty.value) commitDevice(true)
})

// ── List editors: DNS hijack and the two route lists (R32).
type ListKey = 'dns_hijack' | 'route_exclude_address' | 'route_address'
const editing = ref<ListKey | null>(null)
const ROUTES = computed(() => [
  {
    key: 'route_exclude_address' as const,
    setting: 'tun-route-exclude',
    title: tr('不走 TUN 的地址'),
    hint: tr('这些 IP 或网段绕过 TUN，例如局域网 192.168.0.0/16'),
    config: snap.value.config_values.tun_route_exclude_address,
  },
  {
    key: 'route_address' as const,
    setting: 'tun-route-include',
    title: tr('只让这些地址走 TUN'),
    hint: tr('只把这些 IP 或网段路由进 TUN，其余不接管'),
    config: snap.value.config_values.tun_route_address,
  },
])
const editor = computed(() => {
  const key = editing.value
  if (!key) return null
  if (key === 'dns_hijack') {
    return {
      title: tr('DNS 劫持'),
      subtitle: tr('把发往这些地址的 DNS 查询交给内核'),
      items: tun.value.dns_hijack,
      placeholder: 'any:53\ntcp://any:53',
      hint: undefined as string | undefined,
      validate: undefined as ((item: string) => boolean) | undefined,
      testid: 'tun-dns-hijack',
    }
  }
  const route = ROUTES.value.find((item) => item.key === key)!
  return {
    title: route.title,
    subtitle: route.hint,
    items: tun.value[key],
    placeholder: '192.168.0.0/16',
    hint: route.config?.length
      ? tr('留空则跟随配置：{0}', { 0: route.config.join('、') })
      : tr('留空则跟随配置（配置未设置）'),
    validate: isCidrEntry,
    testid: `tun-${key.replace(/_/g, '-')}`,
  }
})
async function saveList(items: string[]) {
  const key = editing.value
  if (!key) return
  if (key === 'dns_hijack') await saveTun({ dns_hijack: items })
  else await saveTun({ [key]: items.length ? items : null })
  editing.value = null
}
function routeValue(key: 'route_exclude_address' | 'route_address', config: string[] | null): string {
  const own = tun.value[key]
  if (own != null) return listSummary(own, tr('空'))
  return config?.length ? tr('跟随配置') : tr('未设置')
}

/** Mirrors `defaultTun()`: every field it rewrites, and the neighbours it leaves alone. */
const resetScope = computed(() =>
  isAppleTunnel.value
    ? {
        resets: [tr('不走 TUN 的地址'), 'MTU', tr('DNS 劫持')],
        keeps: [tr('VPN 断开时阻断网络'), ...(showDesktopAppSplit.value ? [tr('分应用 / 分进程分流')] : [])],
      }
    : {
        resets: [
          tr('自动设置路由'),
          tr('协议栈'),
          tr('严格路由'),
          tr('不走 TUN 的地址'),
          tr('只让这些地址走 TUN'),
          tr('自动选择出口网卡'),
          tr('DNS 劫持'),
          'MTU',
          tr('网卡名称'),
        ],
        keeps: [tr('TUN 开关'), 'Kill Switch', tr('分应用 / 分进程分流')],
      },
)
async function resetTun() {
  await save({ tun: defaultTun() }, tr('已恢复默认设置'))
}

const tunDefaults = defaultTun()
const tunAdvancedCount = computed(() => {
  const t = tun.value
  let count = 0
  if (!rustKernel.value && t.stack !== tunDefaults.stack) count += 1
  if (t.strict_route !== tunDefaults.strict_route) count += 1
  if (!store.isAndroid.value && t.route_exclude_address != null) count += 1
  if (!store.isAndroid.value && t.route_address != null) count += 1
  if (t.auto_detect_interface !== tunDefaults.auto_detect_interface) count += 1
  if (JSON.stringify(t.dns_hijack) !== JSON.stringify(tunDefaults.dns_hijack)) count += 1
  if (t.mtu !== tunDefaults.mtu && t.mtu !== 0) count += 1
  if (t.device.trim() !== '') count += 1
  return count
})
const tunAdvancedTitle = computed(() =>
  tunAdvancedCount.value
    ? `${tr('高级设置')} · ${tr('已自定义 {0} 项', { 0: tunAdvancedCount.value })}`
    : tr('高级设置'),
)
const tunAdvancedSummary = computed(() =>
  store.isAndroid.value
    ? tr('协议栈、严格路由、出口网卡、DNS 劫持、MTU 与网卡名称')
    : tr('协议栈、严格路由、路由范围、出口网卡、DNS 劫持、MTU 与网卡名称'),
)

// ── Windows optional background service mode (R4)
const showWinService = computed(() => store.isWindows.value && !store.snapshot.value.packet_tunnel)
const winServiceStatus = computed(() => {
  const status = store.winService.value
  if (!status) return null
  const version = (v: string | null) => v && /^\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?$/.test(v) ? v : null
  return {
    ...status,
    installed_version: version(status.installed_version),
    expected_version: version(status.expected_version),
    service_name: status.service_name === 'BillowRustKernelService' ? 'BillowRustKernelService' : 'BillowKernelService',
  }
})
const serviceError = computed(() => store.winServiceFailure.value)
const pendingService = computed(() => {
  const detail = winServiceStatus.value?.detail
  if (detail === 'service:Start:0') return 'starting'
  if (detail === 'service:Stop:0') return 'stopping'
  return null
})
const retryRepair = computed(() => serviceError.value?.action === 'repair')
const winServiceChecking = ref(false)
const winServiceBusy = computed(() => Boolean(store.busy.winService))
const winServiceMenuOpen = ref(false)
const winServiceMenuAnchor = ref<HTMLElement | null>(null)

async function refreshWinService() {
  if (!showWinService.value || winServiceChecking.value) return
  winServiceChecking.value = true
  try {
    await store.refreshWinServiceStatus()
  } finally {
    winServiceChecking.value = false
  }
}

const winServiceBadge = computed(() => {
  if (winServiceBusy.value) return undefined
  if (pendingService.value === 'starting') return tr('正在启动')
  if (pendingService.value === 'stopping') return tr('正在停止')
  const state = winServiceStatus.value?.state
  if (!state) return undefined
  switch (state) {
    case 'running':
      return tr('运行中')
    case 'stopped':
      return tr('已停止')
    case 'needs_repair':
      return tr('需要修复')
    case 'not_installed':
      return tr('未安装')
    default:
      return tr('不支持')
  }
})

const winServiceDescription = computed(() => {
  const status = winServiceStatus.value
  if (winServiceBusy.value) return ''
  if (pendingService.value === 'starting') return tr('服务正在启动，请稍后刷新状态。')
  if (pendingService.value === 'stopping') return tr('服务正在停止，请稍后刷新状态。')
  if (!status && serviceError.value) return tr('未能读取服务状态，请刷新后重试。')
  if (!status) {
    return tr('安装 Windows 系统服务托管内核，开启 TUN 免反复 UAC 弹窗；未安装时自动回退 UAC 提权')
  }
  if (status.detail?.startsWith('service:') && !serviceError.value) {
    return serviceFailureText(serviceFailure(status.detail))
  }
  switch (status.state) {
    case 'running':
      return tr('后台服务已就绪，代理连接状态请查看首页。')
    case 'stopped':
      return tr('后台服务已安装但未运行，可点击重启恢复免 UAC 托管')
    case 'needs_repair':
      return tr('后台服务未通过校验。')
    case 'not_installed':
      return tr('安装 Windows 系统服务托管内核，开启 TUN 免反复 UAC 弹窗；未安装时自动回退 UAC 提权')
    default:
      return tr('仅 Windows 平台支持后台服务模式')
  }
})

const winServiceMeta = computed(() => {
  const status = winServiceStatus.value
  if (!status || status.state === 'not_installed' || status.state === 'unsupported') return null
  const parts: string[] = [status.service_name]
  if (status.installed_version) {
    parts.push(`v${status.installed_version}`)
  }
  if (status.active_kernel_pid != null) {
    parts.push(`PID ${status.active_kernel_pid}`)
  }
  return parts.join(' · ')
})

const winServiceInstalled = computed(() => {
  const state = winServiceStatus.value?.state
  return state === 'running' || state === 'stopped' || state === 'needs_repair'
})

const showWinServiceMeta = computed(() =>
  Boolean(winServiceMeta.value && winServiceStatus.value?.state !== 'running'),
)

const winServiceMenuItems = computed<MenuItem[]>(() => {
  const disabled = winServiceBusy.value || winServiceChecking.value
  const items: MenuItem[] = []
  if (winServiceInstalled.value) {
    if (!retryRepair.value && winServiceStatus.value?.state !== 'needs_repair') {
      items.push({
        id: 'repair',
        label: tr('修复'),
        icon: 'shield',
        disabled,
        testId: 'win-service-repair',
      })
    }
    items.push({
      id: 'refresh',
      label: tr('刷新状态'),
      icon: 'refresh',
      disabled,
      testId: 'win-service-refresh',
    })
    items.push({
      id: 'uninstall',
      label: tr('卸载'),
      icon: 'trash',
      danger: true,
      divider: true,
      disabled,
      testId: 'win-service-uninstall',
    })
  } else {
    items.push({
      id: 'refresh',
      label: tr('刷新状态'),
      icon: 'refresh',
      disabled,
      testId: 'win-service-refresh',
    })
  }
  return items
})

function onWinServiceMenuSelect(item: MenuItem) {
  winServiceMenuOpen.value = false
  if (item.id === 'repair') void store.repairWinService()
  else if (item.id === 'uninstall') void store.uninstallWinService()
  else if (item.id === 'refresh') void refreshWinService()
}

const winServiceVersionMismatch = computed(() => {
  const status = winServiceStatus.value
  return Boolean(
    status?.state === 'needs_repair' &&
      status.installed_version &&
      status.expected_version &&
      status.installed_version !== status.expected_version,
  )
})

// ── Linux TUN permissions & graphical pkexec elevation (R4)
const linuxStatus = ref<LinuxTunStatus | null>(null)
const linuxChecking = ref(false)
const linuxError = ref<string | null>(null)
const showLinuxAuth = computed(() => store.isLinux.value && !store.snapshot.value.packet_tunnel)

async function refreshLinuxTunStatus() {
  if (!showLinuxAuth.value || linuxChecking.value) return
  linuxChecking.value = true
  linuxError.value = null
  try {
    linuxStatus.value = await store.linuxTunStatus()
  } catch (error) {
    linuxError.value = error instanceof Error ? error.message : String(error)
  } finally {
    linuxChecking.value = false
  }
}

async function authorizeLinux() {
  if (!showLinuxAuth.value || store.busy.linuxTun) return
  linuxError.value = null
  const updated = await store.authorizeLinuxTun()
  if (updated) {
    linuxStatus.value = updated
  } else if (store.lastRunError.value) {
    linuxError.value = store.lastRunError.value
  }
}

async function copyLinuxCommand() {
  const cmd = linuxStatus.value?.sudo_command
  if (!cmd) return
  await store.copyText(cmd, tr('已复制授权命令'))
}

const linuxAuthBadge = computed(() => {
  if (!linuxStatus.value) return undefined
  return linuxStatus.value.ready ? tr('权限已就绪') : tr('缺少网络权限')
})

const linuxAuthDescription = computed(() => {
  const status = linuxStatus.value
  if (!status) return tr('检查 /dev/net/tun 与内核网络能力，支持图形授权或复制终端命令')
  if (status.message) return tr(status.message)
  if (!status.tun_device_accessible) return tr('/dev/net/tun 不可访问')
  return status.ready
    ? tr('内核已具备 TUN 所需网络能力')
    : tr('当前内核缺少网络权限，请授权后再启用 TUN')
})

const tunDeniedHint = computed(() => {
  if (!showLinuxAuth.value || snap.value.tun) return null
  if (snap.value.failure_hint === 'tun' && snap.value.failure) return tr(snap.value.failure)
  return null
})

onMounted(() => {
  if (showWinService.value) void refreshWinService()
  if (showLinuxAuth.value) void refreshLinuxTunStatus()
})

watch(
  () => [showWinService.value, snap.value.engine] as const,
  ([visible], [wasVisible, prevEngine]) => {
    if (!visible) return
    if (!wasVisible || snap.value.engine !== prevEngine) {
      void refreshWinService()
    }
  },
)

watch(
  () => [showLinuxAuth.value, snap.value.engine, snap.value.failure_hint, snap.value.failure] as const,
  ([visible], [wasVisible, prevEngine, prevHint, prevFailure]) => {
    if (!visible) {
      linuxStatus.value = null
      return
    }
    if (!wasVisible || snap.value.engine !== prevEngine || (snap.value.failure_hint === 'tun' && (snap.value.failure_hint !== prevHint || snap.value.failure !== prevFailure))) {
      void refreshLinuxTunStatus()
    }
  },
)
</script>

<template>
  <div class="pane-root" data-testid="tun-settings">
    <div class="settings-cols">
      <div class="settings-col">
        <!-- Apple Packet Tunnel (iOS & macOS Packet Tunnel): expose only effective tunnel parameters (R6). -->
        <SettingsSection v-if="isAppleTunnel" :title="tr('Apple 隧道参数')" data-testid="apple-tunnel-section">
          <SettingsRow
            nav
            :title="tr('不走 TUN 的地址')"
            :description="tr('这些 IP 或网段绕过 TUN，例如局域网 192.168.0.0/16')"
            :badge="tun.route_exclude_address != null ? tr('已覆盖') : undefined"
            :value="routeValue('route_exclude_address', snap.config_values.tun_route_exclude_address)"
            setting="tun-route-exclude"
            data-testid="open-tun-route-exclude"
            @open="editing = 'route_exclude_address'"
          />
          <SettingsRow
            title="MTU"
            :description="tr('MTU 取值范围 576–9000（0 表示默认 9000）')"
            setting="tun-mtu"
          >
            <template #below>
              <span v-if="mtuError" id="tun-mtu-error" class="field-error small" role="alert" data-testid="tun-error"><Icon name="alert" :size="13" />{{ mtuError }}</span>
            </template>
            <div class="inline-field">
              <input
                v-model="mtu"
                class="input sm mono srow-input short"
                inputmode="numeric"
                placeholder="9000"
                aria-label="MTU"
                :aria-invalid="mtuError ? 'true' : undefined"
                :aria-describedby="mtuError ? 'tun-mtu-error' : undefined"
                data-testid="tun-mtu"
                @focus="focused = 'mtu'"
                @input="mtuError = null"
                @blur="commitMtu()"
                @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
              />
              <button
                v-if="mtuDirty || mtuError"
                type="button"
                class="btn primary sm"
                :disabled="busy"
                data-testid="save-tun-mtu"
                @mousedown.prevent
                @click="commitMtu()"
              >{{ tr('保存') }}</button>
            </div>
          </SettingsRow>
          <SettingsRow
            nav
            :title="tr('DNS 劫持')"
            :description="tr('把发往这些地址的 DNS 查询交给内核')"
            :value="listSummary(tun.dns_hijack, tr('未设置'))"
            setting="tun-dns-hijack"
            data-testid="open-tun-dns-hijack"
            @open="editing = 'dns_hijack'"
          />
        </SettingsSection>

        <template v-else>
        <SettingsSection>
          <SettingsRow :title="tr('启用 TUN')" setting="tun" class="srow-master" :class="{ on: snap.tun }">
            <template #description>{{ statusText }}</template>
            <Toggle :model-value="snap.tun" :busy="store.busy.tun || winServiceBusy" :label="tr('启用 TUN')" @update:model-value="store.setTun" />
          </SettingsRow>
          <SettingsRow
            v-if="showWinService"
            :title="tr('后台服务模式')"
            :description="winServiceDescription"
            :badge="winServiceBadge"
            setting="win-service"
            :stacked="compact"
            data-testid="win-service-row"
          >
            <template #below>
              <p v-if="store.winServiceStage.value" class="small" role="status" data-testid="win-service-progress">
                {{ serviceProgressText(store.winServiceStage.value) }}
              </p>
              <div v-else-if="serviceError" data-testid="win-service-failure">
                <p role="alert" class="field-error small">{{ serviceFailureText(serviceError) }}</p>
                <button
                  type="button"
                  class="btn sm"
                  data-testid="win-service-copy"
                  @click="store.copyText(store.winServiceHistory.value[0]!, tr('已复制脱敏诊断'))"
                >{{ tr('复制脱敏诊断') }}</button>
              </div>
              <p
                v-else-if="!pendingService && winServiceStatus?.state === 'needs_repair'"
                class="field-error small linux-tun-note"
                role="alert"
                data-testid="win-service-repair-hint"
              >
                <Icon name="alert" :size="13" />
                <span v-if="winServiceVersionMismatch">
                  {{ tr('当前服务版本为 {0}，主程序版本为 {1}，请修复后再托管内核', { 0: winServiceStatus.installed_version ?? '—', 1: winServiceStatus.expected_version || '—' }) }}
                </span>
                <span v-else>{{ tr('请点击「修复服务」以重新注册并校验后台服务') }}</span>
              </p>
              <p v-if="showWinServiceMeta && !winServiceBusy" class="muted small mono win-service-meta" data-testid="win-service-meta">
                {{ winServiceMeta }}
              </p>
              <details v-if="!winServiceBusy && store.winServiceHistory.value.length" class="small muted">
                <summary>{{ tr('近期服务错误记录') }}</summary>
                <p v-for="entry in store.winServiceHistory.value" :key="entry">{{ entry }}</p>
              </details>
            </template>
            <div class="linux-tun-actions" data-testid="win-service-actions">
              <button
                v-if="!winServiceInstalled && !retryRepair"
                type="button"
                class="btn primary sm"
                :disabled="winServiceBusy || winServiceChecking"
                data-testid="win-service-install"
                @click="store.installWinService()"
              >
                <span v-if="winServiceBusy" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="shield" :size="14" />{{ winServiceBusy ? tr('正在处理…') : tr('安装服务') }}
              </button>
              <button
                v-else-if="retryRepair || winServiceStatus?.state === 'needs_repair'"
                type="button"
                class="btn primary sm"
                :disabled="winServiceBusy || winServiceChecking"
                data-testid="win-service-repair"
                @click="store.repairWinService()"
              >
                <span v-if="winServiceBusy" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="shield" :size="14" />{{ retryRepair ? tr('重试修复') : tr('修复服务') }}
              </button>
              <button
                v-else
                type="button"
                class="btn sm"
                :disabled="winServiceBusy || winServiceChecking"
                data-testid="win-service-restart"
                @click="store.restartWinService()"
              >
                <span v-if="winServiceBusy" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="refresh" :size="14" />{{ tr('重启服务') }}
              </button>
              <div ref="winServiceMenuAnchor" class="menu-anchor">
                <button
                  type="button"
                  class="icon-btn sm menu-trigger"
                  :disabled="winServiceBusy"
                  :title="tr('更多操作')"
                  :aria-label="tr('更多操作')"
                  aria-haspopup="menu"
                  :aria-expanded="winServiceMenuOpen"
                  data-testid="win-service-more"
                  @click="winServiceMenuOpen = !winServiceMenuOpen"
                >
                  <Icon name="more" :size="15" />
                </button>
                <Menu
                  :open="winServiceMenuOpen"
                  :items="winServiceMenuItems"
                  :anchor="winServiceMenuAnchor"
                  :label="tr('后台服务模式')"
                  @select="onWinServiceMenuSelect"
                  @close="winServiceMenuOpen = false"
                />
              </div>
            </div>
          </SettingsRow>
          <SettingsRow
            v-if="showLinuxAuth"
            :title="tr('Linux TUN 权限授权')"
            :description="linuxAuthDescription"
            :badge="linuxAuthBadge"
            setting="tun-linux-auth"
            :stacked="compact"
            data-testid="linux-tun-auth"
          >
            <template #below>
              <p v-if="tunDeniedHint" class="field-error small linux-tun-note" role="alert" data-testid="linux-tun-denied">
                <Icon name="alert" :size="13" /><span>{{ tunDeniedHint }}</span>
              </p>
              <p v-if="linuxError" class="field-error small linux-tun-note" role="alert" data-testid="linux-tun-error">
                <Icon name="alert" :size="13" /><span>{{ tr(linuxError) }}</span>
              </p>
              <p v-else-if="linuxStatus && !linuxStatus.ready && !linuxStatus.pkexec_available" class="muted small linux-tun-note" data-testid="linux-tun-no-pkexec">
                <Icon name="info" :size="13" /><span>{{ tr('未找到 pkexec，请复制下方命令在终端中执行授权') }}</span>
              </p>
              <code v-if="linuxStatus?.sudo_command && !linuxStatus.ready" class="linux-tun-cmd mono small" data-testid="linux-tun-command">{{ linuxStatus.sudo_command }}</code>
            </template>
            <div class="linux-tun-actions">
              <button
                v-if="linuxStatus && !linuxStatus.ready && linuxStatus.pkexec_available"
                type="button"
                class="btn primary sm"
                :disabled="Boolean(store.busy.linuxTun) || linuxChecking"
                data-testid="linux-tun-authorize"
                @click="authorizeLinux"
              >
                <span v-if="store.busy.linuxTun" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="shield" :size="14" />{{ store.busy.linuxTun ? tr('正在授权…') : tr('图形授权') }}
              </button>
              <button
                v-if="linuxStatus?.sudo_command"
                type="button"
                class="btn sm"
                data-testid="linux-tun-copy-cmd"
                @click="copyLinuxCommand"
              >
                <Icon name="copy" :size="14" />{{ tr('复制授权命令') }}
              </button>
              <button
                type="button"
                class="icon-btn sm"
                :disabled="linuxChecking || Boolean(store.busy.linuxTun)"
                :title="tr('重新检测')"
                :aria-label="tr('重新检测')"
                data-testid="linux-tun-recheck"
                @click="refreshLinuxTunStatus"
              >
                <Icon name="refresh" :size="14" :class="{ spin: linuxChecking }" />
              </button>
            </div>
          </SettingsRow>
        </SettingsSection>

        <SettingsSection :title="tr('路由')">
          <SettingsRow :title="tr('自动设置路由')" :description="rustKernel ? tr('按路由范围安装系统路由；关闭后需自行配置') : tr('把全局流量路由到 TUN 网卡；关闭后需要自行配置路由')" setting="tun-auto-route">
            <Toggle :model-value="tun.auto_route" :label="tr('自动设置路由')" :disabled="busy" @update:model-value="(on) => saveTun({ auto_route: on })" />
          </SettingsRow>
        </SettingsSection>

        <SettingsSection collapsible :customized="tunAdvancedCount > 0" :title="tunAdvancedTitle" :summary="tunAdvancedSummary" data-testid="tun-advanced">
          <SettingsRow v-if="rustKernel" :title="tr('协议栈')" :description="tr('Billow Rust 使用内置用户态 IP 协议栈处理 TUN 数据包')" setting="tun-stack" />
          <SettingsRow v-else :title="tr('协议栈')" :description="STACK_HINTS[tun.stack]" setting="tun-stack" stacked>
            <Segmented
              :model-value="tun.stack"
              :options="STACKS"
              size="sm"
              :label="tr('协议栈')"
              :disabled="busy"
              data-testid="tun-stack"
              @update:model-value="(stack) => saveTun({ stack })"
            />
          </SettingsRow>
          <SettingsRow :title="tr('严格路由')" :description="strictRouteHint" setting="tun-strict-route">
            <Toggle :model-value="tun.strict_route" :label="tr('严格路由')" :disabled="busy" @update:model-value="(on) => saveTun({ strict_route: on })" />
          </SettingsRow>
          <template v-if="!store.isAndroid.value">
            <SettingsRow
              v-for="route in ROUTES"
              :key="route.key"
              nav
              :title="route.title"
              :description="route.hint"
              :badge="tun[route.key] != null ? tr('已覆盖') : undefined"
              :value="routeValue(route.key, route.config)"
              :setting="route.setting"
              :data-testid="`open-${route.setting}`"
              @open="editing = route.key"
            />
          </template>
          <SettingsRow :title="tr('自动选择出口网卡')" :description="tr('避免代理流量绕回 TUN 造成回环')" setting="tun-auto-detect">
            <Toggle
              :model-value="tun.auto_detect_interface"
              :label="tr('自动选择出口网卡')"
              :disabled="busy"
              @update:model-value="(on) => saveTun({ auto_detect_interface: on })"
            />
          </SettingsRow>
          <SettingsRow
            nav
            :title="tr('DNS 劫持')"
            :description="tr('把发往这些地址的 DNS 查询交给内核')"
            :value="listSummary(tun.dns_hijack, tr('未设置'))"
            setting="tun-dns-hijack"
            data-testid="open-tun-dns-hijack"
            @open="editing = 'dns_hijack'"
          />
          <SettingsRow title="MTU" :description="tr('一般保持默认；遇到大包问题可调小，例如 1400')" setting="tun-mtu">
            <template #below>
              <span v-if="mtuError" id="tun-mtu-error" class="field-error small" role="alert" data-testid="tun-error"><Icon name="alert" :size="13" />{{ mtuError }}</span>
            </template>
            <div class="inline-field">
              <input
                v-model="mtu"
                class="input sm mono srow-input short"
                inputmode="numeric"
                placeholder="1500"
                aria-label="MTU"
                :aria-invalid="mtuError ? 'true' : undefined"
                :aria-describedby="mtuError ? 'tun-mtu-error' : undefined"
                data-testid="tun-mtu"
                @focus="focused = 'mtu'"
                @input="mtuError = null"
                @blur="commitMtu()"
                @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
              />
              <button
                v-if="mtuDirty || mtuError"
                type="button"
                class="btn primary sm"
                :disabled="busy"
                data-testid="save-tun-mtu"
                @mousedown.prevent
                @click="commitMtu()"
              >{{ tr('保存') }}</button>
            </div>
          </SettingsRow>
          <SettingsRow :title="tr('网卡名称')" :description="tr('留空由内核决定（macOS 需为 utun 开头）')" setting="tun-device" :stacked="compact">
            <template #below>
              <span v-if="deviceError" id="tun-device-error" class="field-error small" role="alert" data-testid="tun-device-error"><Icon name="alert" :size="13" />{{ deviceError }}</span>
            </template>
            <div class="inline-field">
              <input
                v-model="device"
                class="input sm mono srow-input"
                :placeholder="tr('自动')"
                spellcheck="false"
                :aria-label="tr('网卡名称')"
                :aria-invalid="deviceError ? 'true' : undefined"
                :aria-describedby="deviceError ? 'tun-device-error' : undefined"
                data-testid="tun-device"
                @focus="focused = 'device'"
                @input="deviceError = null"
                @blur="commitDevice()"
                @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
              />
              <button
                v-if="deviceDirty || deviceError"
                type="button"
                class="btn primary sm"
                :disabled="busy"
                data-testid="save-tun-device"
                @mousedown.prevent
                @click="commitDevice()"
              >{{ tr('保存') }}</button>
            </div>
          </SettingsRow>
        </SettingsSection>

        </template>

        <!-- Right below the groups it resets; the protections and split routing after it are not touched. -->
        <ResetSection name="tun" :title="tr('恢复 TUN 默认设置')" :resets="resetScope.resets" :keeps="resetScope.keeps" @confirm="resetTun" />
      </div>
      <div class="settings-col">
        <SettingsSection v-if="!isAppleTunnel" :title="tr('断网保护')" data-testid="kill-switch-section">
          <KillSwitchRow setting="kill-switch" />
        </SettingsSection>

        <!-- Desktop per-app / per-process split routing (R6) -->
        <SettingsSection
          v-if="showDesktopAppSplit"
          :title="tr('分应用 / 分进程分流')"
          :description="tr('按进程名或路径排除直连，或仅代理指定应用')"
          data-testid="desktop-app-split-section"
        >
          <SettingsRow
            :title="tr('启用分应用 / 分进程分流')"
            :description="splitSupported ? tr('Billow 与内核进程会自动保护，不会被错误阻断或纳入循环') : splitUnsupportedMessage"
            setting="desktop-app-split"
            data-testid="desktop-app-split-row"
          >
            <template #below>
              <p
                v-if="!splitSupported"
                class="backup-note warn small app-split-note"
                role="status"
                data-testid="desktop-app-split-unsupported"
              >
                <Icon name="info" :size="13" />
                <span>{{ splitUnsupportedMessage }}</span>
              </p>
            </template>
            <Toggle
              :model-value="splitSupported && desktopSplit.enabled"
              :disabled="!splitSupported || desktopSplitBusy"
              :label="tr('启用分应用 / 分进程分流')"
              data-testid="desktop-app-split-toggle"
              @update:model-value="toggleDesktopSplitEnabled"
            />
          </SettingsRow>

          <template v-if="splitSupported && desktopSplit.enabled">
            <SettingsRow :title="bi('分流模式', 'Split mode')" stacked data-testid="desktop-app-split-mode-row">
              <Segmented
                :model-value="desktopSplit.mode"
                :options="SPLIT_MODES"
                size="sm"
                :label="bi('分流模式', 'Split mode')"
                :disabled="desktopSplitBusy"
                data-testid="desktop-app-split-mode"
                @update:model-value="(mode) => updateDesktopSplit({ mode })"
              />
            </SettingsRow>

            <div class="srow srow-info app-split-panel" data-testid="desktop-app-split-editor">
              <div class="app-split-selected" data-testid="desktop-app-split-list">
                <span v-if="!desktopSplit.processes.length" class="muted small">
                  {{ bi('尚未添加任何进程，可从下方运行中进程勾选或手动输入', 'No processes added yet. Pick from running processes below or enter manually.') }}
                </span>
                <span
                  v-for="proc in desktopSplit.processes"
                  :key="proc"
                  class="chip app-split-chip"
                  data-testid="desktop-app-split-item"
                  :data-process="proc"
                >
                  <span class="mono small">{{ proc }}</span>
                  <button
                    type="button"
                    class="icon-btn xs"
                    :disabled="desktopSplitBusy"
                    :aria-label="tr('删除 {0}', { 0: proc })"
                    data-testid="desktop-app-split-remove"
                    @click="removeSplitProcess(proc)"
                  >
                    <Icon name="x" :size="12" />
                  </button>
                </span>
              </div>

              <form class="app-split-manual" @submit.prevent="addManualProcess">
                <input
                  v-model="manualProcess"
                  class="input sm mono grow"
                  type="text"
                  spellcheck="false"
                  :placeholder="tr('手动输入进程名或完整路径')"
                  :aria-label="tr('手动输入进程名或完整路径')"
                  :disabled="desktopSplitBusy"
                  data-testid="desktop-app-split-manual-input"
                  @input="manualProcessError = null"
                />
                <button
                  type="submit"
                  class="btn sm"
                  :disabled="desktopSplitBusy || !manualProcess.trim()"
                  data-testid="desktop-app-split-add"
                >
                  <Icon name="plus" :size="14" />{{ tr('添加进程') }}
                </button>
              </form>
              <p v-if="manualProcessError" class="field-error small" role="alert" data-testid="desktop-app-split-manual-error">
                <Icon name="alert" :size="13" /><span>{{ manualProcessError }}</span>
              </p>

              <div class="app-split-picker" data-testid="desktop-app-split-picker">
                <div class="app-split-picker-head">
                  <span class="small muted">{{ tr('选择运行中进程') }}</span>
                  <span class="grow" />
                  <input
                    v-model="processQuery"
                    class="input sm app-split-search"
                    type="search"
                    :placeholder="bi('筛选进程', 'Filter processes')"
                    :aria-label="bi('筛选进程', 'Filter processes')"
                    data-testid="desktop-app-split-search"
                  />
                  <button
                    type="button"
                    class="btn ghost sm"
                    :disabled="processLoading || desktopSplitBusy"
                    data-testid="desktop-app-split-refresh"
                    @click="refreshDesktopProcesses"
                  >
                    <Icon name="refresh" :size="13" :class="{ spin: processLoading }" />{{ tr('刷新进程列表') }}
                  </button>
                </div>
                <p v-if="processError" class="field-error small" role="alert">
                  <Icon name="alert" :size="13" /><span>{{ processError }}</span>
                </p>
                <ul v-else-if="filteredProcesses.length" class="app-split-proc-list">
                  <li
                    v-for="proc in filteredProcesses"
                    :key="`${proc.name}|${proc.path ?? ''}`"
                    class="app-split-proc-row"
                  >
                    <button
                      type="button"
                      class="app-split-proc-btn"
                      :class="{ selected: isProcessSelected(proc.name), protected: proc.protected }"
                      :disabled="proc.protected || desktopSplitBusy"
                      :aria-pressed="isProcessSelected(proc.name)"
                      :data-testid="`desktop-process-${proc.name}`"
                      @click="toggleDiscoveredProcess(proc.name, proc.protected)"
                    >
                      <Icon
                        :name="proc.protected ? 'shield' : isProcessSelected(proc.name) ? 'check' : 'plus'"
                        :size="13"
                      />
                      <span class="app-split-proc-main">
                        <span class="mono small">{{ proc.name }}</span>
                        <span v-if="proc.path" class="muted small ellipsis app-split-proc-path" :title="proc.path">{{ proc.path }}</span>
                      </span>
                      <span v-if="proc.protected" class="srow-badge" data-testid="desktop-process-protected">{{ tr('已保护') }}</span>
                    </button>
                  </li>
                </ul>
                <p v-else class="muted small">
                  {{ processLoading ? tr('正在读取…') : bi('未找到匹配的运行中进程', 'No matching running processes found') }}
                </p>
              </div>
            </div>
          </template>
        </SettingsSection>
      </div>
    </div>

    <ListEditorDialog
      :open="Boolean(editor)"
      :title="editor?.title ?? ''"
      :subtitle="editor?.subtitle"
      :items="editor?.items ?? []"
      :placeholder="editor?.placeholder"
      :hint="editor?.hint"
      :validate="editor?.validate"
      :invalid-message="(item) => tr('{0}中的「{1}」不是有效的 IP 或网段，例如 192.168.0.0/16', { 0: editor?.title ?? '', 1: item })"
      :saving="busy"
      :testid="editor?.testid"
      @save="saveList"
      @close="editing = null"
    />
  </div>
</template>

<style scoped>
.linux-tun-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.linux-tun-note {
  display: inline-flex;
  align-items: flex-start;
  gap: 6px;
  margin-top: 6px;
}
.linux-tun-note > svg {
  flex: none;
  margin-top: 2px;
}
.linux-tun-cmd {
  display: block;
  margin-top: 6px;
  padding: 6px 8px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  border: 1px solid var(--border);
  overflow-wrap: anywhere;
  user-select: text;
}
.win-service-meta {
  margin-top: 6px;
  user-select: text;
}
.app-split-note {
  display: inline-flex;
  align-items: flex-start;
  gap: 6px;
  margin-top: 6px;
  color: var(--fair-ink);
}
.app-split-note > svg {
  flex: none;
  margin-top: 2px;
}
.app-split-panel {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 12px;
}
.app-split-selected {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.app-split-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding-right: 4px;
}
.app-split-manual {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.app-split-picker {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border-subtle);
}
.app-split-picker-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.app-split-search {
  width: 160px;
  max-width: 100%;
}
.app-split-proc-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 6px;
  max-height: 220px;
  overflow-y: auto;
}
.app-split-proc-btn {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  padding: 6px 9px;
  border-radius: var(--radius-control);
  border: 1px solid var(--card-border-subtle);
  background: var(--card-bg);
  color: var(--text);
  text-align: left;
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}
.app-split-proc-btn:hover:not(:disabled) {
  border-color: var(--accent-border);
  background: var(--accent-tint);
}
.app-split-proc-btn.selected {
  border-color: var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent-ink);
}
.app-split-proc-btn.protected {
  opacity: 0.68;
  cursor: not-allowed;
}
.app-split-proc-main {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}
.app-split-proc-path {
  font-size: max(var(--font-min), 11px);
}
</style>
