<script setup lang="ts">
import { computed, inject, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import EmptyState from '../components/EmptyState.vue'
import Icon from '../components/Icon.vue'
import { highlightTokens } from '../lib/search'
import {
  categoryOf,
  entryById,
  groupedCategories,
  paneOf,
  searchSettings,
  visibleCategories,
  visiblePanes,
  type CategoryId,
  type SettingsCategory,
  type SettingsEntry,
} from '../lib/settings/catalog'
import { t, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import { haptic } from '../lib/ui/haptics'
import PaneStack from './settings/PaneStack.vue'
import ToolsView from './ToolsView.vue'

/**
 * Settings shell (v5):
 * - Desktop: header with inline search, a grouped source list on the left
 *   (连接 / 应用 / 系统) and the selected category on the right.
 * - Phone: search, a tools grid, then grouped category rows that show their
 *   current value, drilling into one single-purpose page each.
 */
const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const kernel = store.displayedKernel
const product = computed(() => store.app.value?.edition === 'rust' ? 'Billow Rust' : 'Billow')
/** Only append the kernel version when it actually differs from the app version (avoids "0.1.5 · 0.1.5"). */
const distinctKernelVersion = computed(() => {
  const kVer = kernel.value.version?.trim()
  if (!kVer) return null
  const appVer = store.app.value?.version?.trim()
  if (appVer && kVer.replace(/^v/i, '') === appVer.replace(/^v/i, '')) return null
  return kVer
})

const platform = computed(() => ({
  android: store.isAndroid.value,
  ios: store.isIos.value,
  packetTunnel: store.snapshot.value.packet_tunnel,
  windows:
    store.app.value?.platform === 'windows' || (typeof navigator !== 'undefined' && /Windows/i.test(navigator.userAgent)),
  linux: store.isLinux.value,
  mac: store.isMac.value,
  compact: Boolean(props.compact),
  edition: store.app.value?.edition ?? null,
  autostartAvailable: store.app.value ? store.app.value.autostart != null : undefined,
  debugLogging: (snap.value.settings.log_level ?? snap.value.config_values.log_level ?? 'info') === 'debug',
}))
const categories = computed(() => visibleCategories(platform.value))
const groups = computed(() => groupedCategories(platform.value))

/** Phone root is the category list; desktop always shows a category. */
const atRoot = computed(() => props.compact && store.settingsTab.value === 'home')
const atTools = computed(() => props.compact && store.settingsTab.value === 'tools')
const active = computed<SettingsCategory>(() => {
  const cat = categoryOf(store.settingsTab.value)
  if (!cat.when || cat.when(platform.value)) return cat
  return categories.value[0]!
})
const activePanes = computed(() => visiblePanes(active.value, platform.value).map((item) => item.id))
const activeSubPane = computed<CategoryId>(() => {
  const tab = paneOf(store.settingsTab.value as CategoryId).id
  const list = activePanes.value
  return list.includes(tab) ? tab : list[0]!
})

const subSearchOpen = ref(false)
const subSearchInputEl = ref<HTMLInputElement | null>(null)

function openCategory(id: CategoryId) {
  if (props.compact && store.isIos.value) haptic('light')
  query.value = ''
  subSearchOpen.value = false
  store.settingsFocus.value = null
  store.settingsTab.value = id
  void nextTick(scrollToTop)
}

function openTools() {
  if (props.compact && store.isIos.value) haptic('light')
  query.value = ''
  subSearchOpen.value = false
  store.settingsFocus.value = null
  store.settingsTab.value = 'tools'
  void nextTick(scrollToTop)
}

function openApps() {
  if (store.isIos.value) haptic('light')
  store.go('apps')
}

function toggleSubSearch() {
  if (subSearchOpen.value) {
    subSearchOpen.value = false
    query.value = ''
    return
  }
  subSearchOpen.value = true
  void nextTick(() => subSearchInputEl.value?.focus())
}

function onSettingsBack() {
  if (store.isIos.value) haptic('light')
  query.value = ''
  subSearchOpen.value = false
  settingsBack()
}

function selectSubPane(id: CategoryId) {
  store.settingsFocus.value = null
  store.settingsTab.value = id
}

const languageLabel = computed(() => {
  const lang = store.language.value
  if (lang === 'en') return 'English'
  if (lang === 'zh-CN') return tr('简体中文')
  return t('language.system')
})

/** Current value per category on the phone list (port, DNS override, timeout, theme, version...). */
function summary(id: CategoryId): string {
  const s = snap.value
  switch (id) {
    case 'general':
      return languageLabel.value
    case 'appearance':
      return store.theme.value === 'dark' ? tr('深色') : store.theme.value === 'light' ? tr('浅色') : tr('自动')
    case 'stats':
      return store.app.value?.traffic_history ? tr('记录中') : tr('未记录')
    case 'proxy': {
      const on: string[] = []
      if (s.system_proxy) on.push(tr('系统代理'))
      if (s.tun) on.push('TUN')
      return on.length ? on.join(' · ') : tr('已关闭')
    }
    case 'network':
      return `:${s.mixed_port ?? s.settings.mixed_port ?? s.config_values.mixed_port ?? 7890}`
    case 'dns':
      return s.settings.dns_override ? tr('已覆写') : tr('跟随配置')
    case 'nodes':
      return s.settings.test_timeout_ms ? `${s.settings.test_timeout_ms} ms` : tr('默认')
    case 'kernel': {
      const { ready, version } = kernel.value
      if (ready === null) return tr('正在读取…')
      if (!ready) return tr('未安装')
      return version ?? tr('已安装')
    }
    case 'about':
      return store.app.value?.version ? `v${store.app.value.version}` : ''
    default:
      return ''
  }
}

// ── Overview: the key current values at a glance on phone and desktop (R7.1).
type OverviewItem = { id: string; label: string; value: string; target: CategoryId | null }
const modeLabel = computed(() => {
  const mode = snap.value.mode
  if (mode === 'global') return tr('全局')
  if (mode === 'direct') return tr('直连')
  return tr('规则')
})
/** Desktop: system proxy / TUN; Android and the macOS system VPN: the VPN; iOS: the tunnel session. */
const takeoverValue = computed(() => {
  const s = snap.value
  if (store.isIos.value) return s.connected ? 'VPN' : tr('VPN 未开启')
  if (store.isAndroid.value || s.packet_tunnel) return s.vpn ? 'VPN' : tr('VPN 未开启')
  return summary('proxy')
})
const overview = computed<OverviewItem[]>(() => {
  const desktopTakeover = categories.value.some((category) => category.id === 'proxy')
  return [
    { id: 'mode', label: tr('模式'), value: modeLabel.value, target: null },
    { id: 'takeover', label: tr('接管'), value: takeoverValue.value, target: desktopTakeover ? 'proxy' : null },
    { id: 'port', label: tr('端口'), value: summary('network'), target: 'network' },
    { id: 'dns', label: 'DNS', value: summary('dns'), target: 'dns' },
    { id: 'theme', label: tr('主题'), value: summary('appearance'), target: 'appearance' },
    { id: 'version', label: tr('版本'), value: summary('about') || '—', target: 'about' },
  ]
})
function openOverview(item: OverviewItem) {
  if (item.target) openCategory(item.target)
}

const appSummary = computed(() => {
  const s = snap.value
  if (s.app_mode === 'include' && s.included.length) return tr('仅 {0} 个应用', { 0: s.included.length })
  return s.excluded.length ? tr('绕过 {0} 个', { 0: s.excluded.length }) : tr('全部应用')
})

// ── Phone tools grid: one tap to each tool, each tile with a live one-line state.
/** Rules tile: whether rules route at all in the current mode, and how many custom rules are on (no extra request). */
const rulesValue = computed(() => {
  const mode = snap.value.mode
  if (mode === 'global') return tr('全局模式不分流')
  if (mode === 'direct') return tr('直连模式不分流')
  const custom = store.visualRules.value.rules.filter((rule) => rule.enabled).length
  return custom ? tr('{0} 条自定义规则', { 0: custom }) : tr('按规则分流')
})
type ToolTile = { id: string; label: string; icon: string; tone: string; value: string; open: () => void }
const tools = computed<ToolTile[]>(() => {
  const s = snap.value
  const offline = tr('连接后可用')
  const exitIp = !s.connected ? offline : store.exitIpBusy.value ? tr('查询中…') : store.exitIp.value?.ip ?? tr('按需查询')
  const list: ToolTile[] = [
    { id: 'connections', label: tr('连接'), icon: 'activity', tone: 'blue', value: s.connected ? tr('{0} 个活动', { 0: s.connection_total }) : tr('未连接'), open: () => store.go('connections') },
    { id: 'logs', label: tr('日志'), icon: 'terminal', tone: 'amber', value: s.logs.length ? tr('{0} 条', { 0: s.logs.length }) : tr('暂无'), open: () => store.go('logs') },
    { id: 'rules', label: tr('规则'), icon: 'route', tone: 'violet', value: rulesValue.value, open: () => store.go('rules') },
    { id: 'resources', label: tr('资源'), icon: 'database', tone: 'green', value: s.kernel_running ? tr('规则集与代理集') : offline, open: () => store.go('resources') },
    { id: 'exit-ip', label: tr('出口 IP'), icon: 'locate', tone: 'teal', value: exitIp, open: () => store.openExitIpSheet() },
    { id: 'network-check', label: tr('网络检测'), icon: 'shield', tone: 'indigo', value: s.connected ? tr('可用性与泄漏') : offline, open: () => store.openNetworkCheck('services') },
    { id: 'dns-query', label: tr('DNS 查询'), icon: 'search', tone: 'blue', value: s.kernel_running ? tr('解析域名') : offline, open: () => store.openDnsQuery() },
    { id: 'traffic-stats', label: tr('流量统计'), icon: 'bar-chart', tone: 'green', value: store.app.value?.traffic_history ? tr('记录中') : tr('未记录'), open: () => store.openTrafficStats() },
  ]
  if (store.isAndroid.value) {
    list.push({ id: 'apps', label: tr('应用访问控制'), icon: 'apps', tone: 'orange', value: appSummary.value, open: () => store.go('apps') })
  }
  return list
})
function openToolTile(tile: ToolTile) {
  if (store.isIos.value) haptic('light')
  tile.open()
}

// ── Search: every row is indexed, a result jumps to the row and highlights it.
const query = ref('')
const results = computed(() => searchSettings(query.value, platform.value))
const searching = computed(() => query.value.trim().length > 0)
function resultTitle(tab: CategoryId): string {
  const category = categoryOf(tab)
  return category.panes.length > 1 ? `${category.label()} · ${paneOf(tab).label()}` : category.label()
}
const resultGroups = computed(() => {
  const groups: { id: CategoryId; title: string; entries: SettingsEntry[] }[] = []
  for (const entry of results.value) {
    let group = groups.find((item) => item.id === entry.tab)
    if (!group) {
      group = { id: entry.tab, title: resultTitle(entry.tab), entries: [] }
      groups.push(group)
    }
    group.entries.push(entry)
  }
  return groups
})
function pick(entry: SettingsEntry) {
  query.value = ''
  subSearchOpen.value = false
  if (entry.opensNetworkCheck) {
    store.openNetworkCheck(entry.opensNetworkCheck)
    return
  }
  store.settingsTab.value = entry.tab
  store.settingsFocus.value = entry.id
}
function onSearchKey(event: KeyboardEvent) {
  if (event.key === 'Enter' && results.value[0]) {
    event.preventDefault()
    pick(results.value[0])
  } else if (event.key === 'Escape' && (query.value || subSearchOpen.value)) {
    event.preventDefault()
    event.stopPropagation()
    query.value = ''
    subSearchOpen.value = false
  }
}

const content = ref<HTMLElement | null>(null)

// Desktop source list: arrow keys move between categories like a native sidebar.
const navEl = ref<HTMLElement | null>(null)
function onNavKeydown(event: KeyboardEvent) {
  const keys = ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End']
  if (!keys.includes(event.key)) return
  const el = navEl.value
  if (!el) return
  const tabs = [...el.querySelectorAll<HTMLButtonElement>('.settings-tab')]
  if (!tabs.length) return
  const currentIndex = tabs.indexOf(document.activeElement as HTMLButtonElement)
  if (currentIndex < 0) return
  event.preventDefault()
  const forward = event.key === 'ArrowDown' || event.key === 'ArrowRight'
  const nextIndex =
    event.key === 'Home'
      ? 0
      : event.key === 'End'
        ? tabs.length - 1
        : (currentIndex + (forward ? 1 : -1) + tabs.length) % tabs.length
  const nextTab = tabs[nextIndex]
  nextTab?.focus()
  nextTab?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' })
}

function scrollToTop() {
  const main = document.querySelector('.main')
  if (main) main.scrollTop = 0
}

function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true
}

function flashRow(target: HTMLElement) {
  let fold = target.closest('details')
  while (fold) {
    if (!fold.open) fold.open = true
    fold = fold.parentElement?.closest('details') ?? null
  }
  target.scrollIntoView?.({ block: 'center', behavior: prefersReducedMotion() ? 'auto' : 'smooth' })
  target.classList.remove('srow-flash')
  void target.offsetWidth
  target.classList.add('srow-flash')
  clearTimeout(flashTimer)
  flashTimer = setTimeout(() => target.classList.remove('srow-flash'), 1800)
}

let flashTimer: ReturnType<typeof setTimeout> | undefined
/** Scroll a row into view, unfolding any inner advanced group first, or highlight & explain its prerequisite toggle. */
async function revealSetting(id: string) {
  await nextTick()
  await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()))
  const target = content.value?.querySelector<HTMLElement>(`[data-setting="${CSS.escape(id)}"]`)
  if (target) {
    flashRow(target)
    store.settingsFocus.value = null
    return
  }
  const entry = entryById(id)
  if (entry?.requires) {
    const prereq = content.value?.querySelector<HTMLElement>(`[data-setting="${CSS.escape(entry.requires.setting)}"]`)
    if (prereq) flashRow(prereq)
    store.toast(entry.requires.hint(), 'info')
  }
  store.settingsFocus.value = null
}
watch(
  () => [store.settingsFocus.value, store.settingsTab.value] as const,
  ([focus, tab]) => {
    if (focus) {
      void revealSetting(focus)
    } else if (
      active.value.layout === 'stack' &&
      tab !== 'home' &&
      tab !== active.value.id &&
      tab !== activePanes.value[0] &&
      activePanes.value.includes(tab as CategoryId)
    ) {
      void nextTick(() => {
        const block = content.value?.querySelector<HTMLElement>(`[data-pane="${CSS.escape(tab)}"]`)
        block?.scrollIntoView?.({ block: 'start', behavior: prefersReducedMotion() ? 'auto' : 'smooth' })
      })
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => clearTimeout(flashTimer))

/** Phone sub-pages go back through the app history when possible (App provides it). */
const settingsBack = inject<() => void>('settingsBack', () => (store.settingsTab.value = 'home'))
</script>

<template>
  <!-- ───────── Phone: search, tools grid, grouped categories ───────── -->
  <div v-if="compact" class="page settings settings-phone" :class="{ 'settings-root': atRoot }">
    <template v-if="atRoot">
      <header class="page-head settings-phone-head">
        <h1>{{ tr('设置') }}</h1>
        <p class="settings-version-pill mono">{{ product }} {{ store.app.value?.version ?? '' }}<template v-if="distinctKernelVersion"> · {{ distinctKernelVersion }}</template></p>
      </header>
      <label class="settings-search">
        <Icon name="search" :size="16" />
        <input
          v-model="query"
          type="search"
          data-page-search
          :placeholder="tr('搜索设置')"
          :aria-label="tr('搜索设置')"
          data-testid="settings-search"
          @keydown="onSearchKey"
        />
        <button
          v-if="query"
          type="button"
          class="icon-btn xs"
          :aria-label="tr('清空搜索')"
          data-testid="clear-settings-search"
          @click.prevent="query = ''"
        >
          <Icon name="x" :size="13" />
        </button>
      </label>

      <div v-if="searching" ref="content" class="settings-results" data-testid="settings-results">
        <template v-if="resultGroups.length">
          <section v-for="group in resultGroups" :key="group.id" class="sgroup">
            <header class="sgroup-head"><h3>{{ group.title }}</h3></header>
            <div class="sgroup-card">
              <button v-for="entry in group.entries" :key="entry.id" type="button" class="srow srow-nav" :data-result="entry.id" @click="pick(entry)">
                <div class="srow-main">
                  <span class="srow-title">
                    <template v-for="(part, idx) in highlightTokens(entry.title(), query)" :key="idx">
                      <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                    </template>
                  </span>
                  <span v-if="entry.description" class="srow-desc">
                    <template v-for="(part, idx) in highlightTokens(entry.description(), query)" :key="idx">
                      <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                    </template>
                  </span>
                </div>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
            </div>
          </section>
        </template>
        <EmptyState
          v-else
          compact
          variant="no-match"
          :title="tr('没有找到“{0}”相关的设置', { 0: query.trim() })"
          :description="tr('换一个关键词，或清空搜索查看全部分类。')"
        >
          <template #action>
            <button type="button" class="btn ghost sm" data-testid="reset-settings-search" @click="query = ''">{{ tr('清空搜索') }}</button>
          </template>
        </EmptyState>
      </div>

      <template v-else>
        <section class="sgroup settings-overview" data-testid="settings-overview" :aria-label="tr('概览')">
          <div class="settings-overview-grid">
            <component
              :is="item.target ? 'button' : 'div'"
              v-for="item in overview"
              :key="item.id"
              :type="item.target ? 'button' : undefined"
              class="settings-overview-item"
              :data-overview="item.id"
              @click="openOverview(item)"
            >
              <span class="settings-overview-label">{{ item.label }}</span>
              <span class="settings-overview-value" :class="{ mono: item.id === 'port' || item.id === 'version' }">{{ item.value }}</span>
            </component>
          </div>
        </section>

        <section class="sgroup settings-tools">
          <header class="sgroup-head">
            <h3 class="grow">{{ tr('工具') }}</h3>
            <button type="button" class="settings-tools-all" data-testid="open-tools" @click="openTools()">
              {{ tr('全部') }}<Icon name="chevron-right" :size="13" />
            </button>
          </header>
          <div class="settings-tool-grid" data-testid="settings-tool-grid">
            <button
              v-for="tile in tools"
              :key="tile.id"
              type="button"
              class="settings-tool-tile"
              :data-tool="tile.id"
              :data-testid="`tile-${tile.id}`"
              @click="openToolTile(tile)"
            >
              <span class="cat-icon" :class="tile.tone"><Icon :name="tile.icon" :size="16" /></span>
              <span class="settings-tool-label">{{ tile.label }}</span>
              <span class="settings-tool-value" :class="{ mono: tile.id === 'exit-ip' && Boolean(store.exitIp.value?.ip) && snap.connected }">{{ tile.value }}</span>
            </button>
          </div>
        </section>

        <section v-for="group in groups" :key="group.id" class="sgroup" :data-group="group.id">
          <header class="sgroup-head"><h3>{{ group.label }}</h3></header>
          <div class="sgroup-card">
            <template v-for="category in group.items" :key="category.id">
              <button
                type="button"
                class="srow srow-nav srow-cat"
                :data-testid="`open-${category.id}`"
                @click="openCategory(category.id)"
              >
                <span class="cat-icon" :class="category.tone"><Icon :name="category.icon" :size="16" /></span>
                <div class="srow-main">
                  <span class="srow-title">{{ category.label() }}</span>
                  <span class="srow-desc">{{ category.description(platform) }}</span>
                </div>
                <span v-if="category.id === 'about' && store.appUpdate.offer.value" class="tag accent sm">{{ tr('更新') }}</span>
                <span v-else-if="summary(category.id)" class="srow-value">{{ summary(category.id) }}</span>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
              <button
                v-if="category.id === 'network' && store.isAndroid.value"
                type="button"
                class="srow srow-nav srow-cat"
                data-testid="open-apps"
                @click="openApps()"
              >
                <span class="cat-icon green"><Icon name="apps" :size="16" /></span>
                <div class="srow-main"><span class="srow-title">{{ tr('应用访问控制') }}</span></div>
                <span class="srow-value">{{ appSummary }}</span>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
            </template>
          </div>
        </section>
        <p class="settings-foot">{{ tr('跨平台代理客户端 · GPL-3.0') }}</p>
      </template>
    </template>

    <template v-else>
      <header class="settings-subhead">
        <button type="button" class="back-btn" data-testid="settings-back" @click="onSettingsBack">
          <Icon name="chevron-left" :size="19" :stroke="2.2" /><span>{{ tr('设置') }}</span>
        </button>
        <h1 class="ellipsis">{{ atTools ? tr('工具') : active.label() }}</h1>
        <button
          type="button"
          class="icon-btn sm settings-subhead-search"
          :class="{ active: subSearchOpen || searching }"
          :aria-label="tr('搜索设置')"
          :aria-expanded="subSearchOpen || searching"
          data-testid="mobile-subpage-search-toggle"
          @click="toggleSubSearch"
        >
          <Icon :name="subSearchOpen || searching ? 'x' : 'search'" :size="16" />
        </button>
      </header>
      <label v-if="subSearchOpen || searching" class="settings-search settings-sub-search">
        <Icon name="search" :size="16" />
        <input
          ref="subSearchInputEl"
          v-model="query"
          type="search"
          data-page-search
          :placeholder="tr('搜索设置')"
          :aria-label="tr('搜索设置')"
          data-testid="settings-search"
          @keydown="onSearchKey"
        />
        <button
          v-if="query"
          type="button"
          class="icon-btn xs"
          :aria-label="tr('清空搜索')"
          data-testid="clear-settings-search"
          @click.prevent="query = ''"
        >
          <Icon name="x" :size="13" />
        </button>
      </label>
      <div v-if="searching" class="settings-results" data-testid="settings-results">
        <template v-if="resultGroups.length">
          <section v-for="group in resultGroups" :key="group.id" class="sgroup">
            <header class="sgroup-head"><h3>{{ group.title }}</h3></header>
            <div class="sgroup-card">
              <button v-for="entry in group.entries" :key="entry.id" type="button" class="srow srow-nav" :data-result="entry.id" @click="pick(entry)">
                <div class="srow-main">
                  <span class="srow-title">
                    <template v-for="(part, idx) in highlightTokens(entry.title(), query)" :key="idx">
                      <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                    </template>
                  </span>
                  <span v-if="entry.description" class="srow-desc">
                    <template v-for="(part, idx) in highlightTokens(entry.description(), query)" :key="idx">
                      <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                    </template>
                  </span>
                </div>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
            </div>
          </section>
        </template>
        <EmptyState
          v-else
          compact
          variant="no-match"
          :title="tr('没有找到“{0}”相关的设置', { 0: query.trim() })"
          :description="tr('换一个关键词，或清空搜索查看全部分类。')"
        >
          <template #action>
            <button type="button" class="btn ghost sm" data-testid="reset-settings-search" @click="query = ''">{{ tr('清空搜索') }}</button>
          </template>
        </EmptyState>
      </div>
      <div v-else ref="content">
        <ToolsView v-if="atTools" embedded :compact="compact" />
        <PaneStack
          v-else
          :key="active.id"
          :panes="activePanes"
          :layout="active.layout"
          :active-pane="activeSubPane"
          :compact="compact"
          @select="selectSubPane"
        />
      </div>
    </template>
  </div>

  <!-- ───────── Desktop: header search + grouped source list + selected category ───────── -->
  <div v-else class="page settings settings-desktop">
    <header class="page-head settings-head">
      <div>
        <h1>{{ tr('设置') }}</h1>
        <p class="muted small">{{ searching ? tr('搜索全部设置项') : active.description(platform) }}</p>
      </div>
      <label class="settings-search settings-head-search">
        <Icon name="search" :size="15" />
        <input
          v-model="query"
          type="search"
          data-page-search
          :placeholder="tr('搜索设置')"
          :aria-label="tr('搜索设置')"
          data-testid="settings-search"
          @keydown="onSearchKey"
        />
        <kbd v-if="!query" class="search-kbd" aria-hidden="true">/</kbd>
        <button
          v-else
          type="button"
          class="icon-btn xs"
          :aria-label="tr('清空搜索')"
          data-testid="clear-settings-search"
          @click.prevent="query = ''"
        >
          <Icon name="x" :size="13" />
        </button>
      </label>
    </header>

    <div class="settings-layout">
      <nav
        ref="navEl"
        class="settings-source-list"
        :aria-label="tr('设置分类')"
        data-testid="settings-tabs"
        @keydown="onNavKeydown"
      >
        <dl class="settings-source-overview" data-testid="settings-overview" :aria-label="tr('概览')">
          <div
            v-for="item in overview"
            :key="item.id"
            class="settings-source-overview-item"
            :data-overview="item.id"
          >
            <dt>{{ item.label }}</dt>
            <dd :class="{ mono: item.id === 'port' || item.id === 'version' }" :title="item.value">{{ item.value }}</dd>
          </div>
        </dl>
        <div v-for="group in groups" :key="group.id" class="settings-source-group" :data-group="group.id">
          <p class="settings-source-caption">{{ group.label }}</p>
          <template v-for="category in group.items" :key="category.id">
            <button
              type="button"
              class="settings-tab"
              :class="{ active: !searching && active.id === category.id }"
              :aria-current="!searching && active.id === category.id ? 'page' : undefined"
              :data-value="category.id"
              :data-testid="`open-${category.id}`"
              @click="openCategory(category.id)"
            >
              <span class="cat-icon sm" :class="category.tone"><Icon :name="category.icon" :size="13" /></span>
              <span class="settings-tab-label">{{ category.label() }}</span>
              <span v-if="category.id === 'about' && store.appUpdate.offer.value" class="tag accent sm">{{ tr('更新') }}</span>
            </button>
            <button
              v-if="category.id === 'network' && store.isAndroid.value"
              type="button"
              class="settings-tab"
              data-testid="open-apps"
              @click="store.go('apps')"
            >
              <span class="cat-icon sm green"><Icon name="apps" :size="13" /></span>
              <span class="settings-tab-label">{{ tr('应用访问控制') }}</span>
            </button>
          </template>
        </div>
      </nav>

      <div ref="content" class="settings-content">
        <template v-if="searching">
          <header class="settings-pane-head">
            <div>
              <h2>{{ tr('搜索结果') }}</h2>
              <p class="muted">{{ results.length ? tr('找到 {0} 项', { 0: results.length }) : tr('没有找到“{0}”相关的设置', { 0: query.trim() }) }}</p>
            </div>
          </header>
          <div class="settings-results" data-testid="settings-results">
            <template v-if="resultGroups.length">
              <section v-for="group in resultGroups" :key="group.id" class="sgroup">
                <header class="sgroup-head"><h3>{{ group.title }}</h3></header>
                <div class="sgroup-card">
                  <button v-for="entry in group.entries" :key="entry.id" type="button" class="srow srow-nav" :data-result="entry.id" @click="pick(entry)">
                    <div class="srow-main">
                      <span class="srow-title">
                        <template v-for="(part, idx) in highlightTokens(entry.title(), query)" :key="idx">
                          <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                        </template>
                      </span>
                      <span v-if="entry.description" class="srow-desc">
                        <template v-for="(part, idx) in highlightTokens(entry.description(), query)" :key="idx">
                          <mark v-if="part.hit">{{ part.text }}</mark><template v-else>{{ part.text }}</template>
                        </template>
                      </span>
                    </div>
                    <Icon name="chevron-right" :size="16" class="srow-chevron" />
                  </button>
                </div>
              </section>
            </template>
            <EmptyState
              v-else
              compact
              variant="no-match"
              :title="tr('没有找到匹配的设置')"
              :description="tr('换一个关键词，或清空搜索查看全部分类。')"
            >
              <template #action>
                <button type="button" class="btn ghost sm" data-testid="reset-settings-search" @click="query = ''">{{ tr('清空搜索') }}</button>
              </template>
            </EmptyState>
          </div>
        </template>
        <template v-else>
          <header class="settings-pane-head settings-category-head">
            <h2>{{ active.label() }}</h2>
          </header>
          <PaneStack
            :key="active.id"
            :panes="activePanes"
            :layout="active.layout"
            :active-pane="activeSubPane"
            :compact="compact"
            @select="selectSubPane"
          />
        </template>
      </div>
    </div>
  </div>
</template>

<style scoped>
.settings-subhead-search {
  justify-self: end;
}
.settings-subhead-search.active {
  color: var(--accent-ink);
  background: var(--accent-soft);
}
</style>
