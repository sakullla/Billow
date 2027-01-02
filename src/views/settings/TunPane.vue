<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from '../../components/Icon.vue'
import Menu, { type MenuItem } from '../../components/Menu.vue'
import Segmented from '../../components/Segmented.vue'
import Toggle from '../../components/Toggle.vue'
import DesktopAppSplitDialog from '../../components/settings/DesktopAppSplitDialog.vue'
import ListEditorDialog from '../../components/settings/ListEditorDialog.vue'
import SettingsRow from '../../components/settings/SettingsRow.vue'
import SettingsSection from '../../components/settings/SettingsSection.vue'
import ResetSection from './ResetSection.vue'
import KillSwitchRow from './KillSwitchRow.vue'
import { tr } from '../../lib/i18n'
import { serviceFailure, serviceFailureText, serviceProgressText } from '../../lib/serviceRepair'
import { listSummary, useSettingsSave } from '../../lib/settings/save'
import { useStore } from '../../lib/store'
import {
  defaultDesktopAppSplit,
  defaultTun,
  isCidrEntry,
  type DesktopAppSplit,
  type LinuxTunStatus,
  type TunSettings,
} from '../../lib/types'

defineProps<{ compact?: boolean }>()
const store = useStore()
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

// ── Desktop per-app / per-process split routing (managed in place via modal from TUN settings)
const desktopSplit = computed<DesktopAppSplit>(() => current.value.desktop_app_split ?? defaultDesktopAppSplit())
const desktopSplitBusy = computed(() => Boolean(store.busy.desktopAppSplit) || busy.value)
const appSplitOpen = ref(false)

const splitSupported = computed(() => {
  if (!showDesktopAppSplit.value) return false
  if (snap.value.packet_tunnel) return false
  return true
})

const splitUnsupportedMessage = computed(() => {
  if (snap.value.packet_tunnel) {
    return tr('当前模式（macOS Packet Tunnel 沙盒）不支持按进程识别与分流')
  }
  return tr('当前平台不支持桌面进程分流')
})

const splitSummaryValue = computed(() => {
  if (!desktopSplit.value.enabled) return tr('已关闭')
  const count = desktopSplit.value.processes.length
  if (!count) return desktopSplit.value.mode === 'include' ? tr('仅代理（未选）') : tr('绕过（未选）')
  return desktopSplit.value.mode === 'include'
    ? tr('仅代理 {0} 项', { 0: count })
    : tr('绕过 {0} 项', { 0: count })
})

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
}

function openDesktopAppSplitDialog() {
  if (!splitSupported.value) return
  appSplitOpen.value = true
}

const STACKS = computed(() => [
  { id: '' as TunSettings['stack'], label: tr('默认') },
  { id: 'mixed' as TunSettings['stack'], label: 'Mixed' },
  { id: 'gvisor' as TunSettings['stack'], label: 'gVisor' },
  { id: 'system' as TunSettings['stack'], label: 'System' },
])
const STACK_HINTS = computed<Record<TunSettings['stack'], string>>(() => ({
  '': tr('跟随配置，未指定时由内核决定（新版为 Mips）'),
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
    ? ''
    : snap.value.tun_wanted
      ? tr('已记住开启，下次连接生效')
      : tr('首次开启需系统授权'),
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
      ? tr('576–9000，填 0 使用默认值 9000')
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

const appRoutingSummary = computed(() => {
  const cfg = store.appRouting.value
  if (!cfg.enabled) return tr('前往配置')
  return tr('{0} 条规则', { 0: cfg.rules.length })
})

function openAppRulesPage() {
  store.go({ page: 'rules', tab: 'apps' })
}

// ── List editors: DNS hijack, route lists and VPN exclude CIDRs (R32, R2).
type ListKey = 'dns_hijack' | 'route_exclude_address' | 'route_address' | 'vpn_exclude_cidrs'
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
  if (key === 'vpn_exclude_cidrs') {
    return {
      title: tr('VPN / 私网排除网段'),
      subtitle: tr('这些企业 VPN 或虚拟网卡网段将绕过 Billow TUN 直通原网卡'),
      items: tun.value.vpn_exclude_cidrs ?? [],
      placeholder: '10.10.0.0/16\n100.64.0.0/10',
      hint: tr('每行一个 CIDR 网段，配合自动排除活跃 VPN 虚拟网卡减少路由冲突'),
      validate: isCidrEntry,
      testid: 'tun-vpn-exclude-cidrs',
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
  const saved = key === 'dns_hijack'
    ? await saveTun({ dns_hijack: items })
    : key === 'vpn_exclude_cidrs'
      ? await saveTun({ vpn_exclude_cidrs: items })
      : await saveTun({ [key]: items.length ? items : null })
  if (saved) editing.value = null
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
          tr('VPN 共存路由排除'),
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
  if (t.auto_route !== tunDefaults.auto_route) count += 1
  if (t.strict_route !== tunDefaults.strict_route) count += 1
  if (!store.isAndroid.value && t.route_exclude_address != null) count += 1
  if (!store.isAndroid.value && t.route_address != null) count += 1
  if (!store.isAndroid.value && rustKernel.value && t.auto_exclude_vpn) count += 1
  if (!store.isAndroid.value && (t.vpn_exclude_cidrs?.length ?? 0) > 0) count += 1
  if (t.auto_detect_interface !== tunDefaults.auto_detect_interface) count += 1
  if (JSON.stringify(t.dns_hijack) !== JSON.stringify(tunDefaults.dns_hijack)) count += 1
  if (t.mtu !== tunDefaults.mtu && t.mtu !== 0) count += 1
  if (t.device.trim() !== '') count += 1
  return count
})
const tunAdvancedSummary = computed(() => tr('路由、协议栈、DNS 劫持与网卡'))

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
    return tr('安装后开启 TUN 无需 UAC 授权')
  }
  if (status.detail?.startsWith('service:') && !serviceError.value) {
    return serviceFailureText(serviceFailure(status.detail))
  }
  switch (status.state) {
    case 'running':
      return ''
    case 'stopped':
      return tr('重启服务后可免 UAC 授权')
    case 'needs_repair':
      return tr('后台服务未通过校验。')
    case 'not_installed':
      return tr('安装后开启 TUN 无需 UAC 授权')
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
    <!-- Apple Packet Tunnel (iOS & macOS Packet Tunnel): expose only effective tunnel parameters (R6). -->
    <SettingsSection>
      <div v-if="isAppleTunnel" class="sgroup-part" data-testid="apple-tunnel-section">
        <SettingsRow
          nav
          :title="tr('不走 TUN 的地址')"
          :badge="tun.route_exclude_address != null ? tr('已覆盖') : undefined"
          :value="routeValue('route_exclude_address', snap.config_values.tun_route_exclude_address)"
          setting="tun-route-exclude"
          data-testid="open-tun-route-exclude"
          @open="editing = 'route_exclude_address'"
        />
        <SettingsRow
          title="MTU"
          :description="tr('576–9000，填 0 使用默认值 9000')"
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
              class="btn sm"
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
          :value="listSummary(tun.dns_hijack, tr('未设置'))"
          setting="tun-dns-hijack"
          data-testid="open-tun-dns-hijack"
          @open="editing = 'dns_hijack'"
        />
      </div>
      <template v-else>
        <SettingsRow :title="tr('启用 TUN')" setting="tun" class="srow-master">
          <template v-if="statusText" #description>{{ statusText }}</template>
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
              class="btn sm"
              :disabled="winServiceBusy || winServiceChecking"
              data-testid="win-service-install"
              @click="store.installWinService()"
            >
              <span v-if="winServiceBusy" class="spinner xs" aria-hidden="true" />
              {{ winServiceBusy ? tr('正在处理…') : tr('安装服务') }}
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
        <div class="sgroup-part" data-testid="kill-switch-section">
          <KillSwitchRow setting="kill-switch" />
        </div>
      </template>
      <!-- Desktop per-app / per-process split routing (managed in place via modal) -->
      <div v-if="showDesktopAppSplit" class="sgroup-part" data-testid="desktop-app-split-section">
        <SettingsRow
          :title="tr('应用分流')"
          setting="desktop-app-split"
          data-testid="desktop-app-split-row"
        >
          <template #below>
            <p
              v-if="!splitSupported"
              class="small app-split-note"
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
            :label="tr('应用分流')"
            data-testid="desktop-app-split-toggle"
            @update:model-value="toggleDesktopSplitEnabled"
          />
        </SettingsRow>
        <SettingsRow
          v-if="splitSupported && desktopSplit.enabled"
          nav
          nested
          :title="tr('管理应用分流')"
          :value="splitSummaryValue"
          data-testid="desktop-app-split-open"
          @open="openDesktopAppSplitDialog"
        />
        <SettingsRow
          v-if="splitSupported"
          nav
          nested
          :title="tr('按应用分流规则')"
          :description="tr('在「规则 › 应用」按应用指定代理或直连')"
          :value="appRoutingSummary"
          setting="app-routing-entry"
          data-testid="open-app-rules-page"
          @open="openAppRulesPage"
        />
      </div>
      <ResetSection v-if="isAppleTunnel" name="tun" :title="tr('恢复 TUN 默认设置')" :resets="resetScope.resets" :keeps="resetScope.keeps" @confirm="resetTun" />
    </SettingsSection>
    <SettingsSection v-if="!isAppleTunnel" collapsible :custom-count="tunAdvancedCount" :summary="tunAdvancedSummary" data-testid="tun-advanced">
      <SettingsRow :title="tr('自动设置路由')" :description="tr('关闭后需手动配置路由')" setting="tun-auto-route">
        <Toggle :model-value="tun.auto_route" :label="tr('自动设置路由')" :disabled="busy" @update:model-value="(on) => saveTun({ auto_route: on })" />
      </SettingsRow>
      <SettingsRow v-if="rustKernel" :title="tr('协议栈')" setting="tun-stack">
        <span class="small muted">{{ tr('内置用户态 IP 协议栈') }}</span>
      </SettingsRow>
      <SettingsRow v-else :title="tr('协议栈')" :description="STACK_HINTS[tun.stack]" setting="tun-stack" :stacked="compact">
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
          :badge="tun[route.key] != null ? tr('已覆盖') : undefined"
          :value="routeValue(route.key, route.config)"
          :setting="route.setting"
          :data-testid="`open-${route.setting}`"
          @open="editing = route.key"
        />
        <SettingsRow
          :title="tr('自动排除活跃 VPN 虚拟网卡')"
          :description="rustKernel
            ? tr('自动识别并绕过 Tailscale / WireGuard / 企业 VPN 虚拟网卡路由，降低并存冲突')
            : tr('仅 Billow Rust 版原生支持自动识别 VPN 虚拟网卡；Mihomo 版请使用下方排除网段')"
          :badge="!rustKernel ? tr('Rust 专属') : undefined"
          setting="tun-auto-exclude-vpn"
          data-testid="tun-auto-exclude-vpn-row"
        >
          <Toggle
            :model-value="rustKernel && Boolean(tun.auto_exclude_vpn)"
            :label="tr('自动排除活跃 VPN 虚拟网卡')"
            :disabled="!rustKernel || busy"
            data-testid="tun-auto-exclude-vpn"
            @update:model-value="(on) => rustKernel && saveTun({ auto_exclude_vpn: on })"
          />
        </SettingsRow>
        <SettingsRow
          nav
          :title="tr('VPN / 私网排除网段')"
          :description="tr('自定义不走 TUN 的企业 VPN 或私有网段')"
          :value="listSummary(tun.vpn_exclude_cidrs, tr('未设置'))"
          setting="tun-vpn-exclude-cidrs"
          data-testid="open-tun-vpn-exclude-cidrs"
          @open="editing = 'vpn_exclude_cidrs'"
        />
      </template>
      <SettingsRow :title="tr('自动选择出口网卡')" :description="tr('关闭后可能造成流量回环')" setting="tun-auto-detect">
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
        :value="listSummary(tun.dns_hijack, tr('未设置'))"
        setting="tun-dns-hijack"
        data-testid="open-tun-dns-hijack"
        @open="editing = 'dns_hijack'"
      />
      <SettingsRow title="MTU" setting="tun-mtu">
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
            class="btn sm"
            :disabled="busy"
            data-testid="save-tun-mtu"
            @mousedown.prevent
            @click="commitMtu()"
          >{{ tr('保存') }}</button>
        </div>
      </SettingsRow>
      <SettingsRow :title="tr('网卡名称')" :description="store.isMac.value ? tr('需以 utun 开头') : undefined" setting="tun-device" :stacked="compact">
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
            class="btn sm"
            :disabled="busy"
            data-testid="save-tun-device"
            @mousedown.prevent
            @click="commitDevice()"
          >{{ tr('保存') }}</button>
        </div>
      </SettingsRow>
      <ResetSection name="tun" :title="tr('恢复 TUN 默认设置')" :resets="resetScope.resets" :keeps="resetScope.keeps" @confirm="resetTun" />
    </SettingsSection>

    <DesktopAppSplitDialog :open="appSplitOpen" @close="appSplitOpen = false" />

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
  border: 0;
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
</style>
