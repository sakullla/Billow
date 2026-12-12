<script setup lang="ts">import { t, tr } from './lib/i18n'

import { computed, defineAsyncComponent, nextTick, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import CommandPalette from './components/CommandPalette.vue'
import ConfigViewer from './components/ConfigViewer.vue'
import HotkeySection from './components/HotkeySection.vue'
import BrandMark from './components/BrandMark.vue'
import Icon from './components/Icon.vue'
import Modal from './components/Modal.vue'
import TitleBar from './components/TitleBar.vue'
import { createBackend, type Backend } from './lib/backend'
import { formatSpeed, formatSpeedCompact } from './lib/format'
import { looksLikeCustomNodeInput } from './lib/links'
import { getPaletteMeta } from './lib/palettes'
import {
  canScanNativeQr,
  extractImageFromClipboardData,
  importQrFromCamera,
  importQrFromClipboard,
  importQrFromClipboardEvent,
  importQrFromImage,
  type QrImportOutcome,
} from './lib/qrImport'
import { createStore, PAGES, resolvePage, setNativeSystemDark, STORE, type PageId, type SettingsTab, type Toast } from './lib/store'
import { closeTopLayer as dismissTopLayer, layerDepth, onLayerChange } from './lib/ui/focus'
import { haptic } from './lib/ui/haptics'
import { useHotkeys } from './lib/ui/hotkeys'
import { installInsets, onNativeSystemDark, readNativeSystemDark, syncSystemBars } from './lib/ui/insets'
import { detectChrome, isWindowDecorated, type WindowChrome } from './lib/ui/windowChrome'
import { getShortcut, pageShortcutCombo, SHORTCUTS, shortcutBindings, shortcutKeyLabel } from './lib/ui/shortcuts'
import AppsView from './views/AppsView.vue'
import ConnectionsView from './views/ConnectionsView.vue'
import HomeView from './views/HomeView.vue'
import LogsView from './views/LogsView.vue'
import ProfilesView from './views/ProfilesView.vue'
import ProxiesView from './views/ProxiesView.vue'
import ResourcesView from './views/ResourcesView.vue'
import RulesView from './views/RulesView.vue'
import SettingsView from './views/SettingsView.vue'

const props = defineProps<{ backend?: Backend; width?: number; chrome?: WindowChrome }>()
/** Custom title bar on Windows (undecorated) and macOS (overlay traffic lights). */
const chrome = ref<WindowChrome>(props.chrome !== undefined ? props.chrome : detectChrome())

const store = createStore(props.backend ?? createBackend())
provide(STORE, store)

// Diagnostics dialogs are their own chunks and load the first time they open (R9).
const DnsQueryDialog = defineAsyncComponent(() => import('./components/DnsQueryDialog.vue'))
const TrafficStatsDialog = defineAsyncComponent(() => import('./components/TrafficStatsDialog.vue'))
const NetworkCheckDialog = defineAsyncComponent(() => import('./components/NetworkCheckDialog.vue'))
const ExitIpSheet = defineAsyncComponent(() => import('./components/ExitIpSheet.vue'))
/** The DNS dialog stays mounted after its first open so it can animate closed and keep its state. */
const dnsQueryMounted = ref(false)
watch(
  () => store.dnsQueryOpen.value,
  (open) => {
    if (open) dnsQueryMounted.value = true
  },
  { immediate: true },
)

const width = ref(props.width ?? (typeof window !== 'undefined' ? window.innerWidth : 1024))
const compact = computed(() => width.value < 760)
const SIDEBAR_STORAGE_KEY = 'billow.sidebarCollapsed'
function readSidebarCollapsed(): boolean {
  try {
    return typeof localStorage !== 'undefined' && localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}
const sidebarCollapsed = ref(readSidebarCollapsed())
function toggleSidebar() {
  sidebarCollapsed.value = !sidebarCollapsed.value
  try {
    localStorage?.setItem(SIDEBAR_STORAGE_KEY, sidebarCollapsed.value ? '1' : '0')
  } catch {
    /* ignore storage quota errors */
  }
}
const snap = computed(() => store.snapshot.value)
const sideStatusWord = computed(() => {
  if (store.connecting.value) return snap.value.connected ? tr('断开中…') : tr('连接中…')
  return snap.value.connected ? tr('已连接') : tr('未连接')
})
const sideModeLabel = computed(() => {
  if (snap.value.mode === 'global') return tr('全局')
  if (snap.value.mode === 'direct') return tr('直连')
  return tr('规则')
})
const activeProfileName = computed(
  () => store.current.value?.name ?? (snap.value.custom_profile_active ? t('customNodes.standaloneActive') : null),
)
const sideMetaText = computed(() => {
  const profileName = activeProfileName.value
  return profileName ? `${sideModeLabel.value} · ${profileName}` : sideModeLabel.value
})

const views = {
  home: HomeView,
  proxies: ProxiesView,
  profiles: ProfilesView,
  connections: ConnectionsView,
  rules: RulesView,
  resources: ResourcesView,
  logs: LogsView,
  settings: SettingsView,
  apps: AppsView,
} as const
const view = computed(() => views[store.page.value])
const mobilePages = PAGES.filter((page) => page.mobile)
const navGroups = [
  { id: 'core', get label() { return tr('核心') }, pages: PAGES.filter((page) => page.group === 'core') },
  { id: 'tools', get label() { return tr('工具') }, pages: PAGES.filter((page) => page.group === 'tools') },
]
const settingsPage = PAGES.find((page) => page.id === 'settings')!
/** Sidebar order doubles as the mod+1 … mod+7 order. */
const sidebarPages = navGroups.flatMap((group) => group.pages)
const settingsKey = shortcutKeyLabel(getShortcut('settings').combo)

function pageKeyLabel(id: PageId): string | null {
  const combo = pageShortcutCombo(sidebarPages.findIndex((page) => page.id === id))
  return combo ? shortcutKeyLabel(combo) : null
}

/** Nav tooltip: the keycap always; the label and live count only when the rail hides them. */
function navTitle(item: { id: PageId; label: string }): string {
  const key = pageKeyLabel(item.id)
  const count = sidebarCollapsed.value && item.id === 'connections' && snap.value.connected ? `（${snap.value.connection_total}）` : ''
  return `${item.label}${count}${key ? ` (${key})` : ''}`
}
const TOOL_PAGES: readonly PageId[] = ['connections', 'rules', 'resources', 'logs', 'apps']

/** Connections/rules/resources/logs/apps live behind Settings on mobile, so Settings is the current tab there. */
function isTabCurrent(id: PageId): boolean {
  return store.page.value === id || (id === 'settings' && TOOL_PAGES.includes(store.page.value))
}

const hasConnectionReturn = computed(
  () => Boolean(store.connectionReturn.value && store.page.value === store.connectionReturn.value.targetPage),
)
const hasRuleReturn = computed(
  () => Boolean(store.ruleReturn.value && store.page.value === store.ruleReturn.value.targetPage),
)
/** Phones reach tool pages from Settings, so they get a visible way back besides the system gesture. */
const showBack = computed(
  () => compact.value && (TOOL_PAGES.includes(store.page.value) || hasConnectionReturn.value || hasRuleReturn.value),
)
/** Desktop shows a contextual return bar only when drilling from connection detail or rules into another page (R4, R5). */
const showDesktopConnectionReturn = computed(() => !compact.value && hasConnectionReturn.value)
const showDesktopRuleReturn = computed(() => !compact.value && !hasConnectionReturn.value && hasRuleReturn.value)
/** The page a back press returns to; mirrors the top of the non-reactive page stack. */
const backTo = ref<PageId | null>(null)
const backLabel = computed(() => {
  if (hasConnectionReturn.value) return tr('返回连接')
  if (hasRuleReturn.value) return tr('返回规则')
  if ((backTo.value ?? 'settings') === 'settings' && store.settingsTab.value === 'tools' && store.page.value !== 'apps') {
    return tr('工具')
  }
  return PAGES.find((page) => page.id === backTo.value)?.label ?? tr('设置')
})
const backTitle = computed(() => PAGES.find((page) => page.id === store.page.value)?.label ?? '')
/**
 * Phone main pages (and the settings root) open with a large title; once it
 * scrolls away a compact glass title bar takes over, like a UINavigationBar.
 * Secondary pages keep their own back bar instead.
 */
const largeTitlePage = computed(() => {
  if (!compact.value || showBack.value) return false
  const page = store.page.value
  if (page === 'settings') return store.settingsTab.value === 'home'
  return mobilePages.some((item) => item.id === page)
})
const largeTitleLabel = computed(() => PAGES.find((page) => page.id === store.page.value)?.label ?? '')
const titleCollapsed = computed(() => largeTitlePage.value && pastLargeTitle.value)

function goBack() {
  const previous = hasConnectionReturn.value ? 'connections' : hasRuleReturn.value ? 'rules' : backTo.value
  if (store.isIos.value) {
    const target = previous ?? (showBack.value ? 'settings' : null)
    if (target === null) return
    const index = pageStack.lastIndexOf(target)
    pageStack.splice(index < 0 ? 0 : index)
    backTo.value = pageStack.at(-1) ?? null
    ignorePageHistory = target !== store.page.value
    store.go(target)
    return
  }
  if (historyReady && previous != null && guardActive && layerDepth() === 0) {
    window.history.back()
    return
  }
  if (previous != null && pageStack[pageStack.length - 1] === previous) {
    pageStack.pop()
    backTo.value = pageStack[pageStack.length - 1] ?? null
  }
  ignorePageHistory = true
  store.go(previous ?? 'settings')
}
provide('connectionBack', goBack)
provide('ruleBack', goBack)

// ── System bars & theme-color meta follow the effective theme & palette ──
// Android reports the OS night mode natively: its WebView keeps a stale prefers-color-scheme.
const nativeDark = typeof window !== 'undefined' ? readNativeSystemDark() : null
const prefersDark = ref(nativeDark ?? (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches === true))
const darkTheme = computed(() => store.theme.value === 'dark' || (store.theme.value === 'system' && prefersDark.value))
watch(
  [darkTheme, store.palette, store.theme],
  ([dark, palette, theme]) => {
    const meta = getPaletteMeta(palette)
    const content = dark ? meta.dark.bg : meta.light.bg
    syncSystemBars(dark, content, theme === 'system')
    document.querySelectorAll('meta[name="theme-color"]').forEach((metaEl) => {
      metaEl.setAttribute('content', content)
    })
  },
  { immediate: true },
)
let darkQuery: MediaQueryList | null = null
let nativeSchemeKnown = nativeDark !== null
let releaseNativeScheme: (() => void) | null = null
function onSchemeChange(event: MediaQueryListEvent) {
  if (!nativeSchemeKnown) prefersDark.value = event.matches
}
function onNativeScheme(dark: boolean) {
  nativeSchemeKnown = true
  prefersDark.value = dark
  setNativeSystemDark(dark)
}

// Add-profile dialog
const addTab = ref<'url' | 'file'>('url')
const addTabUrlBtn = ref<HTMLButtonElement | null>(null)
const addTabFileBtn = ref<HTMLButtonElement | null>(null)
const addModalSubtitle = computed(() => tr('支持订阅链接（含 billow:// / clash://）、节点分享链接列表与 Clash / Mihomo YAML 文件'))
const url = ref('')
const dragging = ref(false)
const addErrorCleared = ref(true)
const qrBusy = ref(false)
const qrError = ref<string | null>(null)
const installBusy = ref(false)
const paletteOpen = ref(false)
const helpOpen = ref(false)

function onAddTabKeydown(event: KeyboardEvent) {
  if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight' && event.key !== 'Home' && event.key !== 'End') return
  event.preventDefault()
  const next: 'url' | 'file' =
    event.key === 'Home' ? 'url' : event.key === 'End' ? 'file' : addTab.value === 'url' ? 'file' : 'url'
  addTab.value = next
  void nextTick(() => {
    ;(next === 'url' ? addTabUrlBtn.value : addTabFileBtn.value)?.focus({ preventScroll: true })
  })
}

async function onConfirmInstall() {
  if (installBusy.value) return
  installBusy.value = true
  try {
    await store.confirmInstall()
  } finally {
    installBusy.value = false
  }
}
const paletteKey = shortcutKeyLabel(getShortcut('palette').combo)
const sidebarKey = shortcutKeyLabel(getShortcut('sidebar').combo)
const nativeQrAvailable = ref(canScanNativeQr())
const showCameraScan = computed(() => nativeQrAvailable.value || store.isAndroid.value || store.isIos.value)
const showClipboardScan = computed(() => !store.isAndroid.value && !store.isIos.value)
provide('openShortcuts', () => {
  helpOpen.value = true
})

watch(
  () => store.adding.value,
  (open) => {
    if (open) {
      nativeQrAvailable.value = canScanNativeQr()
      addErrorCleared.value = true
      qrError.value = null
      dragging.value = false
    }
  },
)

watch(addTab, () => {
  addErrorCleared.value = true
  qrError.value = null
  dragging.value = false
})

const urlLooksLikeNode = computed(() => looksLikeCustomNodeInput(url.value))

function handoffCustomNodeImport(raw = url.value) {
  const value = raw.trim()
  if (!value) return
  store.customNodeImportRequest.value = value
  url.value = ''
  store.adding.value = false
  store.go('profiles')
}

function openCustomNodeSetting() {
  store.adding.value = false
  store.openSettings('general', 'custom-nodes')
}

async function submitUrl() {
  const value = url.value.trim()
  if (!value) return
  qrError.value = null
  if (/^(billow|clash):\/\//i.test(value)) {
    addErrorCleared.value = false
    const res = await store.stageInstallLink(value)
    if (res?.pending_url) {
      url.value = ''
      store.adding.value = false
    }
    return
  }
  if (looksLikeCustomNodeInput(value)) {
    if (store.customNodesVisible.value) handoffCustomNodeImport(value)
    return
  }
  addErrorCleared.value = false
  const before = snap.value.profiles.length
  await store.addSubscription(value)
  if (snap.value.profiles.length > before) {
    url.value = ''
    store.adding.value = false
    store.toast(
      tr('已添加订阅，点击即可启用'),
      'success',
      store.page.value !== 'profiles'
        ? { label: tr('查看配置'), onClick: () => store.go('profiles') }
        : undefined,
    )
    const added = snap.value.profiles[snap.value.profiles.length - 1]
    if (!snap.value.active_id && added) void store.enable(added.id)
  }
}

function formatQrOutcomeError(outcome: Exclude<QrImportOutcome, { status: 'ok' }>): string | null {
  switch (outcome.status) {
    case 'cancelled':
      return null
    case 'denied':
      return outcome.source === 'camera'
        ? tr('未获得相机权限，请在系统设置中允许访问相机，或改为从图片识别')
        : tr('无法读取剪贴板图片，请直接粘贴截图或选择本地图片')
    case 'unavailable':
      return outcome.source === 'camera'
        ? tr('当前设备不支持相机扫码，请改为从图片识别')
        : tr('无法读取剪贴板图片，请直接粘贴截图或选择本地图片')
    case 'not_found':
      if (outcome.source === 'clipboard') {
        return store.isMac.value
          ? tr('剪贴板中没有图片，也可直接按 ⌘V 粘贴截图')
          : tr('剪贴板中没有图片，也可直接按 Ctrl+V 粘贴截图')
      }
      return tr('图片中未识别到二维码')
    case 'too_large':
      return tr('图片体积超过限制，请选择更小的二维码图片')
    case 'unsupported':
      return outcome.reason === 'invalid_install_link'
        ? tr('二维码中的导入链接格式无效')
        : tr('二维码内容不是受支持的订阅链接或节点分享链接')
    case 'error':
      return tr('二维码识别失败：{0}', { 0: outcome.message || tr('操作没有完成') })
  }
}

async function handleAddQrOutcome(outcome: QrImportOutcome) {
  if (outcome.status !== 'ok') {
    const message = formatQrOutcomeError(outcome)
    if (message) qrError.value = message
    return
  }
  qrError.value = null
  if (outcome.route.kind === 'nodes') {
    if (store.customNodesVisible.value) {
      handoffCustomNodeImport(outcome.route.raw)
    } else {
      url.value = outcome.route.raw
      addTab.value = 'url'
      addErrorCleared.value = true
    }
    return
  }
  const installLink =
    outcome.route.kind === 'install-link'
      ? outcome.route.raw
      : `billow://install-config?url=${encodeURIComponent(outcome.route.url)}`
  addErrorCleared.value = true
  const res = await store.stageInstallLink(installLink)
  if (res?.pending_url) {
    url.value = ''
    store.adding.value = false
  } else if (res?.input_error) {
    qrError.value = tr(res.input_error)
  }
}

async function scanAddQrCamera() {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    await handleAddQrOutcome(await importQrFromCamera())
  } finally {
    qrBusy.value = false
  }
}

async function scanAddQrImageFile(file: File) {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    await handleAddQrOutcome(await importQrFromImage(file))
  } finally {
    qrBusy.value = false
  }
}

function onAddQrFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (file) void scanAddQrImageFile(file)
}

async function scanAddQrClipboard() {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    await handleAddQrOutcome(await importQrFromClipboard())
  } finally {
    qrBusy.value = false
  }
}

async function onAddPaste(event: ClipboardEvent) {
  if (qrBusy.value) return
  if (!extractImageFromClipboardData(event.clipboardData)) return
  event.preventDefault()
  qrBusy.value = true
  qrError.value = null
  try {
    const outcome = await importQrFromClipboardEvent(event)
    if (outcome) await handleAddQrOutcome(outcome)
  } finally {
    qrBusy.value = false
  }
}

function onToastMouseLeave(id: number, event: MouseEvent) {
  const el = event.currentTarget as HTMLElement | null
  if (el && document.activeElement && el.contains(document.activeElement)) return
  store.resumeToast(id)
}

function onToastFocusOut(id: number, event: FocusEvent) {
  const el = event.currentTarget as HTMLElement | null
  const next = event.relatedTarget as Node | null
  if (el && next && el.contains(next)) return
  if (el?.matches?.(':hover')) return
  store.resumeToast(id)
}

function runToastAction(item: Toast) {
  const action = item.action
  store.dismissToast(item.id)
  action?.onClick()
}

async function pasteUrl() {
  try {
    const text = await navigator.clipboard.readText()
    if (text) {
      url.value = text.trim()
      addErrorCleared.value = true
    }
  } catch {
    store.toast(tr('无法读取剪贴板，请手动粘贴'), 'error')
  }
}

async function addFile(file: File | undefined) {
  if (!file) return
  addErrorCleared.value = false
  const before = snap.value.profiles.length
  await store.addLocal(file.name.replace(/\.(ya?ml|txt)$/i, ''), await file.text())
  if (snap.value.profiles.length > before) {
    store.adding.value = false
    store.toast(
      tr('已导入 {0}', { 0: file.name }),
      'success',
      store.page.value !== 'profiles'
        ? { label: tr('查看配置'), onClick: () => store.go('profiles') }
        : undefined,
    )
    const added = snap.value.profiles[snap.value.profiles.length - 1]
    if (!snap.value.active_id && added) void store.enable(added.id)
  }
}

function onFile(event: Event) {
  const input = event.target as HTMLInputElement
  void addFile(input.files?.[0])
  input.value = ''
}

const zoomEvents = ['touchstart', 'touchmove', 'gesturestart', 'gesturechange'] as const

function preventMobileZoom(event: Event) {
  if ((!compact.value && !store.isIos.value && !store.isAndroid.value) || !event.cancelable) return
  if ('touches' in event && (event as TouchEvent).touches.length < 2) return
  event.preventDefault()
}

function onDrop(event: DragEvent) {
  dragging.value = false
  const file = event.dataTransfer?.files?.[0]
  if (!file) return
  if (file.type.startsWith('image/')) {
    void scanAddQrImageFile(file)
    return
  }
  void addFile(file)
}

// ── Command palette ──
const isAndroid = computed(() => store.isAndroid.value)
watch(
  [compact, store.isIos, store.isAndroid],
  ([small, ios, android]) => {
    document.documentElement.classList.toggle('compact', small)
    document.documentElement.toggleAttribute('data-ios', ios)
    document.documentElement.toggleAttribute('data-ios-compact', small && ios)
    document.documentElement.toggleAttribute('data-mobile-gestures', small || ios || android)
  },
  { immediate: true },
)

function onPaletteNavigate(page: string) {
  paletteOpen.value = false
  store.go(resolvePage(page))
}

/** Tray menu targets: a page id, or the add-profile dialog. */
function onTrayNavigate(target: string) {
  if (target === 'add-profile') {
    store.adding.value = true
    return
  }
  store.go(resolvePage(target))
}

function onPaletteSettings(tab: string, focus?: string) {
  paletteOpen.value = false
  store.openSettings(tab as SettingsTab, focus)
}

function onPaletteProfile(id: string) {
  paletteOpen.value = false
  const target = snap.value.profiles.find((item) => item.id === id)
  if (!target) return
  if (target.current) {
    store.go('profiles')
    return
  }
  if (!store.busy[`enable:${id}`]) void store.enable(id)
}

function onPaletteGroup(group: string) {
  paletteOpen.value = false
  store.go('proxies', group)
}

function onPaletteNode(group: string, node: string) {
  paletteOpen.value = false
  const targetGroup = snap.value.node_catalog.find((item) => item.name === group)
  if (targetGroup?.now === node) {
    store.go('proxies', group)
    return
  }
  void store.selectNode(group, node).then((res) => {
    if (res) store.toast(tr('已切换「{0}」至 {1}', { 0: group, 1: node }), 'success')
  })
}

function onPaletteAction(id: string) {
  paletteOpen.value = false
  switch (id) {
    case 'connect':
      void store.connect()
      break
    case 'disconnect':
      void store.disconnect()
      break
    case 'test-all':
      void store.testAll()
      break
    case 'refresh-profiles':
      void store.refreshAll()
      break
    case 'add-profile':
      store.adding.value = true
      break
    case 'mode-rule':
      void store.setMode('rule')
      break
    case 'mode-global':
      void store.setMode('global')
      break
    case 'mode-direct':
      void store.setMode('direct')
      break
    case 'toggle-system-proxy':
      void store.setSystemProxy(!snap.value.system_proxy)
      break
    case 'toggle-tun':
      void store.setTun(!snap.value.tun)
      break
    case 'toggle-sidebar':
      if (!compact.value) toggleSidebar()
      break
    case 'copy-proxy-env':
      void store.copyProxyEnv()
      break
    case 'toggle-theme':
      store.cycleTheme()
      break
    case 'cycle-palette':
      store.cyclePalette()
      break
    case 'open-logs':
      store.go('logs')
      break
    case 'open-config':
      store.openConfig()
      break
    case 'flush-fakeip':
      void store.flushCache('fakeip')
      break
    case 'flush-dns':
      void store.flushCache('dns')
      break
    case 'dns-query':
      // Opens after the palette has released focus, like the shortcut sheet.
      void nextTick(() => {
        store.openDnsQuery()
      })
      break
    case 'traffic-stats':
      // Opens TrafficStatsDialog directly after the palette releases focus (R7).
      void nextTick(() => {
        store.openTrafficStats()
      })
      break
    case 'service-check':
      void nextTick(() => {
        store.openNetworkCheck('services')
      })
      break
    case 'leak-test':
      void nextTick(() => {
        store.openNetworkCheck('leak')
      })
      break
    case 'query-exit-ip':
      // Opens the in-place sheet over the current page; never jumps to Home (R7).
      void nextTick(() => {
        store.openExitIpSheet()
      })
      break
    case 'open-shortcuts':
      void nextTick(() => {
        helpOpen.value = true
      })
      break
  }
}

// ── Shortcuts ──
/** Every dialog, palette and menu registers in the shared layer stack. */
function layerOpen(): boolean {
  return layerDepth() > 0
}

function currentSearch(): HTMLInputElement | null {
  return document.querySelector<HTMLInputElement>('.main [data-page-search]')
}

function focusSearch() {
  const input = currentSearch()
  if (!input) return
  input.focus({ preventScroll: true })
  input.select?.()
}

/** Escape clears the focused search field; overlays and menus own their own Escape. */
function clearSearch() {
  const element = document.activeElement
  if (!(element instanceof HTMLInputElement)) return
  if (element.type !== 'search' && !element.hasAttribute('data-page-search')) return
  if (!element.value) return
  element.value = ''
  element.dispatchEvent(new Event('input', { bubbles: true }))
}

const paletteCombo = getShortcut('palette').combo
useHotkeys(
  shortcutBindings(
    {
      palette: () => {
        paletteOpen.value = !paletteOpen.value
      },
      sidebar: () => {
        if (!compact.value) toggleSidebar()
      },
      settings: () => store.go('settings'),
      search: focusSearch,
      escape: clearSearch,
      help: () => {
        helpOpen.value = true
      },
    },
    { allowInInput: ['escape'] },
  )
    .concat(
      sidebarPages.flatMap((page, index) => {
        const combo = pageShortcutCombo(index)
        return combo ? [{ combo, handler: () => store.go(page.id), allowInInput: true }] : []
      }),
    )
    .map((binding) => ({
      ...binding,
      allowInOverlay: binding.combo === paletteCombo,
      when:
        binding.combo === paletteCombo
          ? () => !layerOpen() || (paletteOpen.value && layerDepth() === 1)
          : () => !layerOpen(),
    })),
)

// ── Scroll memory (R25) ──
const mainEl = ref<HTMLElement | null>(null)
const mainScrolled = ref(false)
/** The page's large title has scrolled away; phones then show the small centered title bar. */
const pastLargeTitle = ref(false)
const LARGE_TITLE_HEIGHT = 44
const scrollPositions = new Map<PageId, number>()

function syncScrollState() {
  const top = mainEl.value?.scrollTop ?? 0
  mainScrolled.value = top > 8
  pastLargeTitle.value = top > LARGE_TITLE_HEIGHT
}

function onMainScroll() {
  syncScrollState()
}

function scrollMainToTop(smooth = true) {
  const main = mainEl.value
  if (!main || main.scrollTop <= 0) return
  const reduceMotion =
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true
  if (smooth && !reduceMotion && typeof main.scrollTo === 'function') {
    main.scrollTo({ top: 0, behavior: 'smooth' })
  } else {
    main.scrollTop = 0
  }
}

async function restorePageScroll(page: PageId) {
  await nextTick()
  if (store.page.value !== page) return
  const main = mainEl.value
  if (!main) return
  // A group target owns the landing position on the proxy page (D2). If the
  // requested group does not exist, fall back to the top instead of the old offset.
  if (page === 'proxies' && store.focusGroup.value) {
    const target = document.querySelector(`[data-group-card="${CSS.escape(store.focusGroup.value)}"]`)
    if (target) {
      syncScrollState()
      return
    }
    main.scrollTop = 0
    syncScrollState()
    return
  }
  main.scrollTop = scrollPositions.get(page) ?? 0
  syncScrollState()
}

watch(
  () => store.page.value,
  (next, prev) => {
    if (mainEl.value && prev) scrollPositions.set(prev, mainEl.value.scrollTop)
    if (prev) recordPageHistory(prev, next)
    backTo.value = pageStack[pageStack.length - 1] ?? null
    void restorePageScroll(next)
  },
)

let lastWidth = width.value

function onResize() {
  const nextWidth = props.width ?? window.innerWidth
  if (props.width == null) width.value = nextWidth
  // Width changes invalidate saved offsets of inactive pages while preserving the active scroll position.
  if (nextWidth === lastWidth) return
  lastWidth = nextWidth
  scrollPositions.clear()
}

// ── Android back bridge (R30) ──
// Tauri Android forwards hardware back to the WebView history. The app keeps one
// sentinel entry above the current URL while it has something back should do (an
// open layer or an earlier page). Each pop consumes the sentinel and the popstate
// handler decides from the shared layer stack and an explicit page stack:
//   - layer open: dismiss the topmost layer and re-arm the sentinel, no navigation;
//   - otherwise: move to the previous app page, re-arming the sentinel while more
//     pages remain;
//   - neither: leave the sentinel consumed so the platform handles the next back.
// `popstate.state` is deliberately ignored: it describes the entry we landed on,
// not the guard we popped.
interface BillowHistoryState {
  billow: 'base' | 'guard'
}

let historyReady = false
let ignorePageHistory = false
let guardActive = false
let releaseLayerWatch: (() => void) | null = null
let releaseInsets: (() => void) | null = null
let releaseTray: (() => void) | null = null
let unmounted = false
const MAX_PAGE_HISTORY = 100
const pageStack: PageId[] = []

function rememberPage(page: PageId) {
  if (pageStack.length === MAX_PAGE_HISTORY) pageStack.shift()
  pageStack.push(page)
}

function pushHistory(state: BillowHistoryState) {
  try {
    window.history?.pushState(state, '')
  } catch {
    /* webview without history support */
  }
}

function replaceHistory(state: BillowHistoryState) {
  try {
    window.history?.replaceState(state, '')
  } catch {
    /* webview without history support */
  }
}

/** Keep exactly one sentinel above the current URL while the app can go back. */
function ensureGuard() {
  if (!historyReady || guardActive || store.isIos.value) return
  guardActive = true
  pushHistory({ billow: 'guard' })
}

function recordPageHistory(prev: PageId, next: PageId) {
  if (!historyReady || ignorePageHistory) {
    ignorePageHistory = false
    return
  }
  if (prev !== next) rememberPage(prev)
  ensureGuard()
}

/**
 * Phone settings drill into kernel/TUN/DNS sub-pages. Entering one records a
 * `settings` step so system back returns to the settings list first.
 */
watch(
  () => store.settingsTab.value,
  (next, prev) => {
    if (!compact.value || store.page.value !== 'settings' || !historyReady) return
    if (prev === 'home' && next !== 'home') {
      rememberPage('settings')
      ensureGuard()
    }
  },
)

/** Phone settings sub-page back: consume the recorded step when it is on top, else just switch. */
function settingsBack() {
  if (store.isIos.value) {
    if (pageStack.at(-1) === 'settings') pageStack.pop()
    backTo.value = pageStack.at(-1) ?? null
    store.settingsTab.value = 'home'
    return
  }
  if (historyReady && guardActive && pageStack[pageStack.length - 1] === 'settings') {
    window.history.back()
    return
  }
  store.settingsTab.value = 'home'
}
provide('settingsBack', settingsBack)

const iosSwipeProgress = ref(0)

function hasIosBackDestination(): boolean {
  if (layerDepth() > 0) return true
  if (store.page.value === 'settings' && store.settingsTab.value !== 'home') return true
  return hasConnectionReturn.value || hasRuleReturn.value || backTo.value !== null || showBack.value
}

function onIosBackProgress(event: Event) {
  if (!historyReady || !store.isIos.value || !hasIosBackDestination()) {
    iosSwipeProgress.value = 0
    return
  }
  const detail = (event as CustomEvent<{ progress?: number }>).detail
  const progress = Number(detail?.progress ?? 0)
  iosSwipeProgress.value = Number.isFinite(progress) ? Math.max(0, Math.min(1, progress)) : 0
}

function onIosBackCancel() {
  iosSwipeProgress.value = 0
}

function onIosBack() {
  iosSwipeProgress.value = 0
  if (!historyReady || !store.isIos.value) return
  if (layerDepth() > 0) {
    haptic('light')
    dismissTopLayer()
  } else if (store.page.value === 'settings' && store.settingsTab.value !== 'home') {
    haptic('light')
    settingsBack()
  } else {
    const hasDestination = hasConnectionReturn.value || hasRuleReturn.value || backTo.value !== null || showBack.value
    if (hasDestination) haptic('light')
    goBack()
  }
}

function selectMobileTab(id: PageId) {
  if (isTabCurrent(id)) {
    // Native UITabBarController convention: tapping the active tab pops to its root or scrolls to top.
    if (id === 'settings' && (TOOL_PAGES.includes(store.page.value) || store.settingsTab.value !== 'home')) {
      if (store.isIos.value) haptic('light')
      store.settingsTab.value = 'home'
      if (store.page.value !== 'settings') store.go('settings')
      else scrollMainToTop(true)
      return
    }
    if ((mainEl.value?.scrollTop ?? 0) > 0) {
      if (store.isIos.value) haptic('light')
      scrollMainToTop(true)
    }
    return
  }
  if (store.isIos.value) haptic('selection')
  store.go(id)
}

/** Layer depth is the single source of truth; never infer it from popstate state. */
function handleLayerDepth(depth: number) {
  if (depth > 0) ensureGuard()
}

function onPopState() {
  if (!historyReady) return
  // The sentinel (or, when exhausted, the base entry) was popped.
  guardActive = false
  if (layerDepth() > 0) {
    // Re-arm before closing when more app history exists (or another layer sits
    // underneath), so a second back is routed by the app rather than a page entry.
    if (pageStack.length > 0 || layerDepth() > 1) ensureGuard()
    dismissTopLayer()
    return
  }
  const previous = pageStack.pop()
  backTo.value = pageStack[pageStack.length - 1] ?? null
  if (previous === 'settings' && store.page.value === 'settings' && store.settingsTab.value !== 'home') {
    store.settingsTab.value = 'home'
    if (pageStack.length > 0 || layerDepth() > 0) ensureGuard()
    return
  }
  if (previous != null) {
    ignorePageHistory = true
    store.go(previous)
    if (pageStack.length > 0 || layerDepth() > 0) ensureGuard()
    return
  }
  // Nothing app-owned is left; let the system handle the next back.
}

function initHistory() {
  if (typeof window === 'undefined' || !window.history) return
  replaceHistory({ billow: 'base' })
  historyReady = true
  // Do not arm a sentinel at the root: with no pages or layers, back belongs to
  // the platform. Navigation and layer opens arm it through ensureGuard().
  if (pageStack.length > 0 || layerDepth() > 0) ensureGuard()
}

/**
 * Suppress WebView browser chrome menus (`Back / Reload`) on non-editable surfaces
 * while preserving native Cut/Copy/Paste inside inputs, CodeMirror, or selected text.
 */
function onGlobalContextMenu(event: MouseEvent) {
  if (event.defaultPrevented) return
  const target = event.target
  if (target instanceof Element) {
    if (target.closest('input, textarea, [contenteditable="true"], .cm-editor')) return
  }
  const selected = typeof window !== 'undefined' ? window.getSelection?.()?.toString().trim() : ''
  if (selected) return
  event.preventDefault()
}

onMounted(async () => {
  if (chrome.value === 'windows') {
    void isWindowDecorated().then((decorated) => {
      if (!unmounted && decorated) chrome.value = null
    })
  }
  releaseInsets = installInsets()
  void store.backend.onTrayNavigate?.(onTrayNavigate).then((stop) => {
    if (unmounted) stop()
    else releaseTray = stop
  })
  darkQuery = window.matchMedia?.('(prefers-color-scheme: dark)') ?? null
  darkQuery?.addEventListener?.('change', onSchemeChange)
  releaseNativeScheme = onNativeSystemDark(onNativeScheme)
  if (nativeDark !== null) setNativeSystemDark(nativeDark)
  window.addEventListener('resize', onResize)
  window.addEventListener('popstate', onPopState)
  document.addEventListener('contextmenu', onGlobalContextMenu)
  for (const event of zoomEvents) document.addEventListener(event, preventMobileZoom, { capture: true, passive: false })
  window.addEventListener('billow-ios-back', onIosBack)
  window.addEventListener('billow-ios-back-progress', onIosBackProgress)
  window.addEventListener('billow-ios-back-cancel', onIosBackCancel)
  releaseLayerWatch = onLayerChange(handleLayerDepth)
  await store.start()
  if (!unmounted) initHistory()
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  window.removeEventListener('popstate', onPopState)
  document.removeEventListener('contextmenu', onGlobalContextMenu)
  for (const event of zoomEvents) document.removeEventListener(event, preventMobileZoom, true)
  window.removeEventListener('billow-ios-back', onIosBack)
  window.removeEventListener('billow-ios-back-progress', onIosBackProgress)
  window.removeEventListener('billow-ios-back-cancel', onIosBackCancel)
  document.documentElement.classList.remove('compact')
  document.documentElement.removeAttribute('data-mobile-gestures')
  document.documentElement.removeAttribute('data-ios')
  document.documentElement.removeAttribute('data-ios-compact')
  releaseLayerWatch?.()
  releaseLayerWatch = null
  releaseInsets?.()
  releaseInsets = null
  unmounted = true
  releaseTray?.()
  releaseTray = null
  darkQuery?.removeEventListener?.('change', onSchemeChange)
  releaseNativeScheme?.()
  releaseNativeScheme = null
  if (nativeSchemeKnown) setNativeSystemDark(null)
  store.stop()
})

defineExpose({ store })
</script>

<template>
  <div
    class="shell"
    :class="[
      {
        compact,
        'is-scrolled': compact && mainScrolled,
        'title-collapsed': titleCollapsed,
        'sidebar-collapsed': !compact && sidebarCollapsed,
      },
      chrome ? `chrome chrome-${chrome}` : null,
    ]"
  >
    <div v-if="compact" class="mobile-status-veil" aria-hidden="true" />
    <div v-if="compact" class="mobile-bottom-veil" aria-hidden="true" />
    <!-- Collapsed large title: the page's h1 stays the accessible heading. -->
    <div
      v-if="largeTitlePage"
      class="mobile-nav-bar"
      :class="{ visible: titleCollapsed }"
      data-testid="mobile-nav-bar"
      aria-hidden="true"
      @click="scrollMainToTop(true)"
    >
      <span class="mobile-nav-bar-title">{{ largeTitleLabel }}</span>
    </div>
    <div
      v-if="compact && iosSwipeProgress > 0"
      class="ios-edge-back"
      :class="{ ready: iosSwipeProgress >= 0.66 }"
      :style="{ '--swipe-p': String(iosSwipeProgress) }"
      data-testid="ios-edge-back"
      aria-hidden="true"
    >
      <Icon name="chevron-left" :size="18" :stroke="2.4" />
    </div>
    <aside v-if="!compact" class="sidebar" :class="{ collapsed: sidebarCollapsed }">
      <!-- macOS: the traffic lights sit here; the strip still moves the window. -->
      <div v-if="chrome === 'macos'" class="sidebar-drag" data-tauri-drag-region />
      <div class="brand" :data-tauri-drag-region="chrome ? '' : undefined">
        <BrandMark />
        <span class="brand-name">Billow</span>
        <div class="brand-actions" @mousedown.stop>
          <button
            type="button"
            class="icon-btn sm sidebar-toggle"
            :aria-expanded="!sidebarCollapsed"
            :aria-label="sidebarCollapsed ? tr('展开侧边栏') : tr('收起侧边栏')"
            :title="`${sidebarCollapsed ? tr('展开侧边栏') : tr('收起侧边栏')} (${sidebarKey})`"
            data-testid="sidebar-toggle"
            @click="toggleSidebar"
          >
            <Icon :name="sidebarCollapsed ? 'panel-left-open' : 'panel-left-close'" :size="16" />
          </button>
        </div>
      </div>
      <button
        type="button"
        class="side-search"
        :title="sidebarCollapsed ? tr('搜索与命令 ({0})', { 0: paletteKey }) : tr('搜索页面、设置与快捷动作')"
        :aria-label="tr('搜索与命令')"
        data-testid="open-palette"
        @click="paletteOpen = true"
      >
        <Icon name="search" :size="15" />
        <span class="side-search-label">{{ tr('搜索与命令') }}</span>
        <kbd class="palette-kbd">{{ paletteKey }}</kbd>
      </button>
      <nav class="nav" :aria-label="tr('主导航')">
        <div
          v-for="group in navGroups"
          :key="group.id"
          class="nav-group"
          :class="`nav-group-${group.id}`"
          role="group"
          :aria-label="group.label"
        >
          <p class="nav-group-label">{{ group.label }}</p>
          <button
            v-for="item in group.pages"
            :key="item.id"
            type="button"
            class="nav-item"
            :class="{ active: store.page.value === item.id }"
            :aria-current="store.page.value === item.id ? 'page' : undefined"
            :aria-label="sidebarCollapsed ? item.label : undefined"
            :title="navTitle(item)"
            :data-page="item.id"
            @click="store.go(item.id)"
          >
            <Icon :name="item.icon" />
            <span class="nav-item-label">{{ item.label }}</span>
            <span v-if="item.id === 'connections' && snap.connected" class="nav-count">{{ snap.connection_total }}</span>
          </button>
        </div>
      </nav>
      <div class="side-foot">
        <button
          type="button"
          class="nav-item"
          :class="{ active: store.page.value === settingsPage.id }"
          :aria-current="store.page.value === settingsPage.id ? 'page' : undefined"
          :aria-label="sidebarCollapsed ? settingsPage.label : undefined"
          :title="`${settingsPage.label}${sidebarCollapsed && store.appUpdate.offer.value ? tr('（有更新）') : ''} (${settingsKey})`"
          :data-page="settingsPage.id"
          @click="store.go(settingsPage.id)"
        >
          <Icon :name="settingsPage.icon" />
          <span class="nav-item-label">{{ settingsPage.label }}</span>
          <span v-if="store.appUpdate.offer.value" class="tag nav-update-tag">{{ tr('更新') }}</span>
        </button>
        <div
          class="side-status"
          :class="{ on: snap.connected && !store.connecting.value, pending: store.connecting.value }"
          :title="sidebarCollapsed ? `${sideStatusWord}${snap.connected ? ` · ${sideMetaText} · ↓${formatSpeed(snap.download ?? 0)} ↑${formatSpeed(snap.upload ?? 0)}` : ''}` : undefined"
          data-testid="side-status"
        >
          <div
            class="side-status-body"
            :class="{ clickable: store.page.value !== 'home' }"
            :role="store.page.value !== 'home' ? 'button' : undefined"
            :tabindex="store.page.value !== 'home' ? 0 : undefined"
            :aria-label="store.page.value !== 'home' ? tr('返回首页') : undefined"
            @click="store.page.value !== 'home' && store.go('home')"
            @keydown.enter.prevent="store.page.value !== 'home' && store.go('home')"
            @keydown.space.prevent="store.page.value !== 'home' && store.go('home')"
          >
            <div class="side-status-head">
              <span>{{ sideStatusWord }}</span>
            </div>
            <template v-if="snap.connected">
              <div class="side-rates mono">
                <span class="down" :title="tr('下载 {0}', { 0: formatSpeed(snap.download ?? 0) })"><Icon name="down" :size="11" /><em class="side-rate-num">{{ formatSpeedCompact(snap.download ?? 0) }}</em><small class="side-rate-unit" aria-hidden="true">/s</small></span>
                <span class="up" :title="tr('上传 {0}', { 0: formatSpeed(snap.upload ?? 0) })"><Icon name="up" :size="11" /><em class="side-rate-num">{{ formatSpeedCompact(snap.upload ?? 0) }}</em><small class="side-rate-unit" aria-hidden="true">/s</small></span>
              </div>
              <div
                class="side-status-meta ellipsis"
                :title="sideMetaText"
                data-testid="side-status-meta"
              >
                <span class="side-mode-badge">{{ sideModeLabel }}</span>
                <span v-if="activeProfileName" class="side-profile-name ellipsis">{{ activeProfileName }}</span>
              </div>
            </template>
            <div v-else class="side-rates muted ellipsis">{{ activeProfileName ?? tr('还没有配置') }}</div>
          </div>
          <button
            v-if="store.hasProfiles.value"
            type="button"
            class="side-power"
            :disabled="store.connecting.value"
            :aria-label="snap.connected ? tr('断开') : tr('连接')"
            :title="sidebarCollapsed ? tr('{0}（点击{1}）', { 0: sideStatusWord, 1: snap.connected ? tr('断开') : tr('连接') }) : (snap.connected ? tr('断开') : tr('连接'))"
            data-testid="side-power"
            @click="store.toggleConnection()"
          >
            <span v-if="store.connecting.value" class="spinner sm" />
            <Icon v-else name="power" :size="16" :stroke="2.2" />
          </button>
          <Icon v-else-if="sidebarCollapsed" name="power" :size="16" class="muted" aria-hidden="true" />
        </div>
      </div>
    </aside>

    <TitleBar v-if="chrome" :chrome="chrome" :brand="compact" />

    <main ref="mainEl" class="main" :data-page="store.page.value" @scroll.passive="onMainScroll">
      <div v-if="showBack" class="back-bar">
        <button
          type="button"
          class="back-btn"
          data-testid="page-back"
          :data-connection-return="hasConnectionReturn ? 'true' : undefined"
          :data-rule-return="hasRuleReturn ? 'true' : undefined"
          @click="goBack"
        >
          <Icon name="chevron-left" :size="19" :stroke="2.2" />
          <span>{{ backLabel }}</span>
        </button>
        <span v-if="backTitle" class="back-bar-title ellipsis" aria-hidden="true">{{ backTitle }}</span>
        <span class="back-bar-spacer" aria-hidden="true" />
      </div>
      <div v-else-if="showDesktopConnectionReturn" class="back-bar context-return-bar">
        <button type="button" class="back-btn" data-testid="connection-return" @click="goBack">
          <Icon name="chevron-left" :size="18" />
          <span>{{ tr('返回连接') }}</span>
        </button>
      </div>
      <div v-else-if="showDesktopRuleReturn" class="back-bar context-return-bar">
        <button type="button" class="back-btn" data-testid="rule-return" @click="goBack">
          <Icon name="chevron-left" :size="18" />
          <span>{{ tr('返回规则') }}</span>
        </button>
      </div>
      <!-- Kill Switch block (R5): only exists while the network is held closed. -->
      <div
        v-if="store.loaded.value && store.page.value === 'home' && store.killSwitchBlock.value.blocking"
        class="banner error kill-switch-banner"
        role="alert"
        data-testid="kill-switch-banner"
      >
        <Icon name="shield" :size="16" />
        <div class="grow min0">
          <div>{{ tr('Kill Switch 正在阻断网络') }}</div>
          <div class="small kill-switch-reason">
            {{ store.killSwitchBlock.value.reason ? tr(store.killSwitchBlock.value.reason) : tr('内核异常退出，已阻断全部流量以防真实 IP 泄漏') }}
          </div>
        </div>
        <button
          type="button"
          class="btn sm"
          :disabled="Boolean(store.busy.restoreNetwork)"
          data-testid="kill-switch-restore"
          @click="store.restoreNetwork()"
        >
          {{ tr('恢复网络') }}
        </button>
      </div>
      <component :is="view" v-if="store.loaded.value" :compact="compact" />
      <div
        v-else
        class="page home app-skeleton"
        role="status"
        aria-busy="true"
        aria-live="polite"
        data-testid="app-loading-skeleton"
      >
        <span class="sr-only">{{ tr('正在加载应用状态') }}</span>
        <div class="app-skeleton-hero card" aria-hidden="true">
          <div class="app-skeleton-hero-top">
            <span class="sk-bar sk-pill" />
            <span class="sk-bar sk-pill sm" />
          </div>
          <div class="app-skeleton-hero-main">
            <div class="sk-lines">
              <span class="sk-bar sk-lg sk-w-40" />
              <span class="sk-bar sk-w-60" />
            </div>
            <span class="sk-bar sk-power" />
          </div>
          <div class="app-skeleton-hero-foot">
            <span class="sk-bar sk-w-25" />
            <span class="sk-bar sk-w-30" />
          </div>
        </div>
        <div class="app-skeleton-bento" aria-hidden="true">
          <div class="sk-card">
            <span class="sk-bar sk-w-35" />
            <span class="sk-bar sk-w-80" />
            <span class="sk-bar sk-w-55" />
          </div>
          <div class="sk-card">
            <span class="sk-bar sk-w-40" />
            <span class="sk-bar sk-w-60" />
            <span class="sk-bar sk-w-45" />
          </div>
        </div>
      </div>
    </main>

    <nav v-if="compact" class="tabbar" :aria-label="tr('主导航')">
      <button
        v-for="item in mobilePages"
        :key="item.id"
        type="button"
        class="tab"
        :class="{ active: isTabCurrent(item.id) }"
        :aria-current="isTabCurrent(item.id) ? 'page' : undefined"
        :data-page="item.id"
        @click="selectMobileTab(item.id)"
      >
        <span class="tab-icon-wrap">
          <Icon :name="item.icon" :size="22" :stroke="isTabCurrent(item.id) ? 2.15 : 1.75" />
        </span>
        <span class="tab-label">{{ item.label }}</span>
      </button>
      <button
        v-if="!isAndroid && !store.isIos.value"
        type="button"
        class="tab tab-palette"
        :aria-label="tr('搜索与命令')"
        :title="tr('搜索与命令 ({0})', { 0: paletteKey })"
        data-testid="open-palette"
        @click="paletteOpen = true"
      >
        <span class="tab-icon-wrap">
          <Icon name="search" :size="20" :stroke="1.9" />
        </span>
        <span class="tab-label">{{ tr('命令') }}</span>
      </button>
    </nav>

    <CommandPalette
      :open="paletteOpen"
      :compact="compact"
      :packet-tunnel="store.snapshot.value.packet_tunnel"
      :platform="store.isIos.value ? 'ios' : isAndroid ? 'android' : 'desktop'"
      :connected="store.connected.value"
      :kernel-running="snap.kernel_running"
      :has-profiles="store.hasProfiles.value"
      :system-proxy="snap.system_proxy"
      :tun="snap.tun"
      :profiles="snap.profiles"
      :node-catalog="snap.node_catalog"
      :current-page="store.page.value"
      :mode="snap.mode"
      :sidebar-collapsed="sidebarCollapsed"
      @navigate="onPaletteNavigate"
      @open-settings="onPaletteSettings"
      @action="onPaletteAction"
      @select-profile="onPaletteProfile"
      @open-group="onPaletteGroup"
      @select-node="onPaletteNode"
      @close="paletteOpen = false"
    />

    <ConfigViewer v-if="store.configView.value" />

    <DnsQueryDialog
      v-if="dnsQueryMounted"
      :open="store.dnsQueryOpen.value"
      :running="snap.kernel_running"
      :query="store.dnsQuery"
      :compact="compact"
      @close="store.dnsQueryOpen.value = false"
    />

    <TrafficStatsDialog
      v-if="store.trafficStatsOpen.value"
      @close="store.trafficStatsOpen.value = false"
    />

    <NetworkCheckDialog
      v-if="store.networkCheck.value"
      @close="store.closeNetworkCheck()"
    />

    <ExitIpSheet
      v-if="store.exitIpSheetOpen.value"
      @close="store.closeExitIpSheet()"
    />

    <Modal :open="helpOpen" :title="tr('快捷键')" @close="helpOpen = false">
      <div class="shortcut-sheet" :class="{ 'has-global': !isAndroid && !store.isIos.value }">
        <section class="shortcut-group">
          <header class="shortcut-group-head">
            <h3>{{ tr('应用内') }}</h3>
            <p class="muted small">{{ tr('在应用内生效，输入框会保留自己的按键') }}</p>
          </header>
          <dl class="shortcut-list">
            <div v-for="shortcut in SHORTCUTS" :key="shortcut.id" class="shortcut-row" :title="shortcut.description">
              <dt><kbd class="palette-kbd">{{ shortcutKeyLabel(shortcut.combo) }}</kbd></dt>
              <dd>{{ shortcut.label }}</dd>
            </div>
          </dl>
        </section>
        <HotkeySection v-if="!isAndroid && !store.isIos.value" />
      </div>
    </Modal>

    <Modal :open="store.adding.value" :title="tr('添加配置')" :subtitle="addModalSubtitle" @close="store.adding.value = false">
      <div
        class="add-modal-drop"
        :class="{ 'drop-over': dragging && addTab === 'url' }"
        @dragover.prevent="dragging = true"
        @dragleave.self="dragging = false"
        @drop.prevent="onDrop"
        @paste="onAddPaste"
      >
        <div class="tabs-inline" role="tablist" @keydown="onAddTabKeydown">
          <button
            ref="addTabUrlBtn"
            type="button"
            role="tab"
            :tabindex="addTab === 'url' ? 0 : -1"
            :class="{ active: addTab === 'url' }"
            :aria-selected="addTab === 'url'"
            @click="addTab = 'url'"
          >
            <Icon name="link" :size="16" /> {{ tr('订阅链接') }} </button>
          <button
            ref="addTabFileBtn"
            type="button"
            role="tab"
            :tabindex="addTab === 'file' ? 0 : -1"
            :class="{ active: addTab === 'file' }"
            :aria-selected="addTab === 'file'"
            @click="addTab = 'file'"
          >
            <Icon name="file" :size="16" /> {{ tr('本地文件') }} </button>
        </div>
        <div class="add-qr-actions" data-testid="add-qr-actions">
          <button
            v-if="showCameraScan"
            type="button"
            class="btn ghost sm"
            :disabled="qrBusy"
            data-testid="add-qr-camera"
            @click="scanAddQrCamera"
          >
            <Icon name="locate" :size="14" /> {{ tr('相机扫码') }}
          </button>
          <label
            class="btn ghost sm add-qr-file-btn"
            :class="{ disabled: qrBusy }"
            data-testid="add-qr-image"
          >
            <Icon name="grid" :size="14" /> {{ tr('从图片识别') }}
            <input
              type="file"
              accept="image/*"
              class="sr-only"
              :disabled="qrBusy"
              data-testid="add-qr-file"
              @change="onAddQrFile"
            />
          </label>
          <button
            v-if="showClipboardScan"
            type="button"
            class="btn ghost sm"
            :disabled="qrBusy"
            :title="tr('从剪贴板识别二维码')"
            data-testid="add-qr-clipboard"
            @click="scanAddQrClipboard"
          >
            <Icon name="clipboard" :size="14" /> {{ tr('粘贴二维码截图') }}
          </button>
          <span v-if="qrBusy" class="muted small add-qr-busy" data-testid="add-qr-busy">
            <span class="spinner xs" aria-hidden="true" /> {{ tr('正在识别二维码…') }}
          </span>
        </div>
        <p v-if="qrError" class="field-error small" role="alert" data-testid="add-qr-error">{{ qrError }}</p>
        <form v-if="addTab === 'url'" class="stack" data-testid="add-url" @submit.prevent="submitUrl">
          <label class="field">
            <span>{{ tr('订阅地址') }}</span>
            <div class="input-group">
              <!-- Phones open the sheet without the keyboard; paste or tap the field to type. -->
              <input
                v-model="url"
                type="text"
                inputmode="url"
                enterkeyhint="go"
                placeholder="https://…"
                autocomplete="off"
                spellcheck="false"
                :autofocus="!compact"
                @input="addErrorCleared = true; qrError = null"
              />
              <button type="button" class="btn ghost" :title="tr('从剪贴板粘贴')" data-testid="paste-url" @click="pasteUrl"><Icon name="clipboard" :size="16" />{{ tr('粘贴') }}</button>
            </div>
          </label>
          <p v-if="snap.input_error && !addErrorCleared" class="field-error" role="alert">{{ tr(snap.input_error) }}</p>
          <div v-if="urlLooksLikeNode" class="add-node-notice" data-testid="add-node-detected" role="status">
            <Icon name="sparkles" :size="16" />
            <div class="add-node-notice-body">
              <strong>{{ tr('识别为自建节点链接') }}</strong>
              <p class="muted small">
                {{
                  store.customNodesVisible.value
                    ? tr('这不是订阅地址，将转入自建节点导入并自动预填内容。')
                    : tr('自建节点功能当前已关闭，开启后即可导入并管理单个节点链接。')
                }}
              </p>
            </div>
          </div>
          <template v-if="urlLooksLikeNode && store.customNodesVisible.value">
            <button type="submit" class="btn primary block" data-testid="add-to-custom-nodes">
              {{ tr('转入自建节点导入') }}
            </button>
          </template>
          <template v-else-if="urlLooksLikeNode">
            <button type="button" class="btn primary block" data-testid="add-enable-custom-nodes" @click="openCustomNodeSetting">
              {{ tr('前往开启') }}
            </button>
          </template>
          <template v-else>
            <p class="muted small">{{ compact ? tr('添加后会下载订阅内容，并读取流量与到期信息。') : tr('添加后会下载订阅内容，并读取流量与到期信息；也可直接拖入 YAML 文件。') }}</p>
            <button type="submit" class="btn primary block" :disabled="!url.trim() || store.busy.add">
              <span v-if="store.busy.add" class="spinner sm" /> {{ tr('添加订阅') }} </button>
          </template>
        </form>
        <div v-else class="stack">
          <label
            class="dropzone"
            :class="{ over: dragging }"
            @dragover.prevent="dragging = true"
            @dragleave="dragging = false"
            @drop.prevent="onDrop"
          >
            <Icon name="download" :size="28" />
            <strong>{{ compact ? tr('选择 YAML 配置文件') : tr('拖入 YAML 配置文件') }}</strong>
            <span class="muted small">{{ compact ? tr('支持 .yaml / .yml / .txt 文件') : tr('或点击选择文件') }}</span>
            <input type="file" accept=".yaml,.yml,.txt,text/yaml" class="sr-only" @change="onFile" />
          </label>
          <p v-if="snap.input_error && !addErrorCleared" class="field-error" role="alert">{{ tr(snap.input_error) }}</p>
        </div>
      </div>
    </Modal>

    <Modal
      :open="Boolean(snap.pending_url)"
      :title="tr('导入订阅')"
      :subtitle="tr('来自外部链接的订阅，确认后才会添加')"
      :before-close="() => !installBusy"
      @close="store.cancelInstall()"
    >
      <div class="stack-sm">
        <div v-if="snap.pending_name" class="field" data-testid="pending-install-name">
          <span class="muted small">{{ tr('配置名称') }}</span>
          <strong>{{ snap.pending_name }}</strong>
        </div>
        <p class="url-box mono" data-testid="pending-install-url">{{ snap.pending_url }}</p>
        <p v-if="snap.input_error" class="field-error small" role="alert" data-testid="pending-install-error">{{ tr(snap.input_error) }}</p>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="installBusy" data-testid="cancel-install" @click="store.cancelInstall()">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn primary"
          :disabled="installBusy"
          :aria-busy="installBusy || undefined"
          data-testid="confirm-install"
          @click="onConfirmInstall"
        >
          <span v-if="installBusy" class="spinner sm" aria-hidden="true" /> {{ tr('添加') }}
        </button>
      </template>
    </Modal>
  </div>

  <div class="toasts" data-toast-layer aria-live="polite">
    <TransitionGroup name="toast">
      <div
        v-for="item in store.toasts.value"
        :key="item.id"
        class="toast"
        :class="[item.tone, { 'has-action': Boolean(item.action) }]"
        :role="item.tone === 'error' ? 'alert' : 'status'"
        :title="tr('点击关闭')"
        @mouseenter="store.pauseToast(item.id)"
        @mouseleave="onToastMouseLeave(item.id, $event)"
        @focusin="store.pauseToast(item.id)"
        @focusout="onToastFocusOut(item.id, $event)"
        @click="store.dismissToast(item.id)"
      >
        <Icon :name="item.tone === 'error' ? 'alert' : item.tone === 'success' ? 'check' : 'info'" :size="16" />
        <span class="grow">{{ item.text }}</span>
        <button
          v-if="item.action"
          type="button"
          class="toast-action"
          data-testid="toast-action"
          @click.stop="runToastAction(item)"
        >
          {{ item.action.label }}
        </button>
        <button
          type="button"
          class="toast-close"
          :aria-label="tr('关闭')"
          data-testid="toast-close"
          @click.stop="store.dismissToast(item.id)"
        >
          <Icon name="x" :size="14" />
        </button>
      </div>
    </TransitionGroup>
  </div>
</template>

<style scoped>
.add-qr-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.add-qr-file-btn {
  cursor: pointer;
}

.add-qr-file-btn.disabled {
  opacity: 0.5;
  pointer-events: none;
}

.add-qr-busy {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.kill-switch-banner {
  margin: var(--space-4) var(--page-pad-x, 24px) 0;
}

.kill-switch-reason {
  font-weight: 450;
  opacity: 0.9;
}
</style>
