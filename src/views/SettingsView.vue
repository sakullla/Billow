<script setup lang="ts">
import { computed, inject, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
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
import { tailscaleSummaryOf } from '../lib/tailscaleStage'
import { WEB_SESSION } from '../lib/webSession'
import { vDragScroll } from '../lib/ui/dragScroll'
import { haptic } from '../lib/ui/haptics'
import PaneStack from './settings/PaneStack.vue'
import ToolsView from './ToolsView.vue'

/**
 * Settings shell:
 * - Desktop: centered single-column workspace (max 780px) with aligned header
 *   + search, unified flagship frosted horizontal category bar (6–7 categories,
 *   preserving vDragScroll), and full-width grouped cards without duplicate titles.
 * - Phone: unified flagship grouped settings root with theme-aware category
 *   icons, clean single-line root rows with live values, single Android Apps
 *   entry, single-title frosted subpages, and Tools & Diagnostics drill-down.
 */
const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const webSession = inject(WEB_SESSION, null)
const snap = computed(() => store.snapshot.value)
const kernel = store.displayedKernel

const platform = computed(() => ({
  server: webSession?.isServerMode.value,
  android: store.isAndroid.value,
  ios: store.isIos.value,
  packetTunnel: store.snapshot.value.packet_tunnel,
  windows:
    store.app.value?.platform === 'windows' || (!webSession?.isServerMode.value && typeof navigator !== 'undefined' && /Windows/i.test(navigator.userAgent)),
  linux: store.isLinux.value,
  mac: store.isMac.value,
  compact: Boolean(props.compact),
  edition: store.app.value?.edition ?? null,
  autostartAvailable: store.app.value ? store.app.value.autostart != null : undefined,
  debugLogging: (snap.value.settings.log_level ?? snap.value.config_values.log_level ?? 'info') === 'debug',
  tailscaleEnabled: store.tailscaleFeatureEnabled.value,
}))
const categories = computed(() => visibleCategories(platform.value))
const groups = computed(() => groupedCategories(platform.value))

/** Live Tailscale stage for the category pill and the phone row (shared stage model, ADR-1). */
const tailscale = computed(() => tailscaleSummaryOf(store, Boolean(webSession?.isServerMode.value)))
function categoryState(id: CategoryId): { label: string; on: boolean; warn: boolean } | null {
  if (id !== 'tailscale' || tailscale.value.kind === 'none') return null
  const { tone, label } = tailscale.value
  return { label, on: tone === 'good', warn: tone === 'warn' || tone === 'poor' }
}

/** Phone root lists grouped categories + Tools entry; desktop always shows a category. */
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
  if (store.settingsTab.value !== 'tools') {
    store.settingsTab.value = 'tools'
    void nextTick(scrollToTop)
  }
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
    case 'network': {
      const port = tr('端口 {0}', { 0: s.mixed_port ?? s.settings.mixed_port ?? s.config_values.mixed_port ?? 7890 })
      const parts = [port]
      if (s.settings.dns_override) parts.push('DNS')
      return parts.join(' · ')
    }
    case 'tailscale':
      return tailscale.value.label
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

const appSummary = computed(() => {
  const s = snap.value
  if (s.app_mode === 'include' && s.included.length) return tr('仅 {0} 个应用', { 0: s.included.length })
  return s.excluded.length ? tr('绕过 {0} 个', { 0: s.excluded.length }) : tr('全部应用')
})

const toolsSummary = computed(() =>
  snap.value.connected
    ? tr('{0} 个活动连接', { 0: snap.value.connection_total })
    : tr('连接 · 诊断 · 统计'),
)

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
  if (!store.tailscaleFeatureEnabled.value && entry.tab === 'tailscale') {
    store.settingsTab.value = 'general'
    store.settingsFocus.value = 'tailscale-feature'
    store.toast(entry.requires?.hint() ?? tr('请先开启「Tailscale」'), 'info')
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

// Desktop single-row horizontal category bar: arrow keys, wheel scrolling, overflow fades & active-tab scrollIntoView.
const navEl = ref<HTMLElement | null>(null)
const navOverflowLeft = ref(false)
const navOverflowRight = ref(false)
let navResizeObserver: ResizeObserver | null = null

function updateNavOverflow() {
  const el = navEl.value
  if (!el) {
    navOverflowLeft.value = false
    navOverflowRight.value = false
    return
  }
  const maxScroll = el.scrollWidth - el.clientWidth
  navOverflowLeft.value = el.scrollLeft > 2
  navOverflowRight.value = maxScroll > 2 && el.scrollLeft < maxScroll - 2
}

function scrollActiveTabIntoView() {
  const el = navEl.value
  if (!el) return
  const activeTab = el.querySelector<HTMLElement>('.settings-tab.active')
  activeTab?.scrollIntoView?.({
    block: 'nearest',
    inline: 'nearest',
    behavior: prefersReducedMotion() ? 'auto' : 'smooth',
  })
  updateNavOverflow()
}

function onNavWheel(event: WheelEvent) {
  const el = navEl.value
  if (!el || el.scrollWidth <= el.clientWidth + 1) return
  const delta = Math.abs(event.deltaX) > Math.abs(event.deltaY) ? event.deltaX : event.deltaY
  if (!delta) return
  const maxScroll = el.scrollWidth - el.clientWidth
  const next = Math.max(0, Math.min(maxScroll, el.scrollLeft + delta))
  if (next !== el.scrollLeft) {
    el.scrollLeft = next
    updateNavOverflow()
    event.preventDefault()
  }
}

function bindNavResizeObserver(el: HTMLElement | null) {
  navResizeObserver?.disconnect()
  navResizeObserver = null
  if (el && typeof ResizeObserver !== 'undefined') {
    navResizeObserver = new ResizeObserver(() => updateNavOverflow())
    navResizeObserver.observe(el)
  }
  updateNavOverflow()
}

watch(navEl, (el) => {
  bindNavResizeObserver(el)
})

onMounted(() => {
  bindNavResizeObserver(navEl.value)
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', updateNavOverflow)
  }
})

onBeforeUnmount(() => {
  navResizeObserver?.disconnect()
  navResizeObserver = null
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', updateNavOverflow)
  }
})

watch(
  [() => active.value.id, searching, () => categories.value.length, () => store.language.value],
  () => {
    void nextTick(scrollActiveTabIntoView)
  },
  { flush: 'post' },
)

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

/**
 * The inline save-error alert is on screen on desktop and on phone category sub-pages.
 * While it is, settings save failures show only there (no duplicate toast); leaving
 * Settings clears it so failures elsewhere never leave a stale alert (R9).
 */
const saveErrorInline = computed(() => !props.compact || (!atRoot.value && !atTools.value && !searching.value))
watch(saveErrorInline, (visible) => {
  store.settingsSaveErrorInline.value = visible
  if (!visible) store.settingsSaveError.value = null
}, { immediate: true })
onBeforeUnmount(() => {
  store.settingsSaveErrorInline.value = false
  store.settingsSaveError.value = null
})

/** Phone sub-pages go back through the app history when possible (App provides it). */
const settingsBack = inject<() => void>('settingsBack', () => (store.settingsTab.value = 'home'))
</script>

<template>
  <!-- ───────── Phone: authentic iOS/Android grouped settings + Tools & Diagnostics drill-down ───────── -->
  <div v-if="compact" class="page settings settings-phone" :class="{ 'settings-root': atRoot }">
    <template v-if="atRoot">
      <header class="page-head settings-phone-head">
        <h1>{{ tr('设置') }}</h1>
        <button
          v-if="webSession?.canLogout.value"
          type="button"
          class="btn ghost sm"
          :disabled="webSession.loggingOut.value"
          data-testid="mobile-web-logout"
          @click="webSession.logout()"
        >
          <Icon name="log-out" :size="15" />
          <span>{{ tr('退出登录') }}</span>
        </button>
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
                <span class="cat-icon"><Icon navigation :name="category.icon" :size="20" /></span>
                <div class="srow-main">
                  <span class="srow-title">{{ category.label() }}</span>
                </div>
                <span v-if="category.id === 'kernel' && store.appUpdate.offer.value" class="tag accent sm">{{ tr('更新') }}</span>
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
                <span class="cat-icon"><Icon navigation name="apps" :size="20" /></span>
                <div class="srow-main"><span class="srow-title">{{ tr('应用访问控制') }}</span></div>
                <span class="srow-value">{{ appSummary }}</span>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
              <button
                v-if="category.id === 'kernel'"
                type="button"
                class="srow srow-nav srow-cat"
                data-testid="open-tools"
                @click="openTools"
              >
                <span class="cat-icon"><Icon navigation name="activity" :size="20" /></span>
                <div class="srow-main"><span class="srow-title">{{ tr('工具与诊断') }}</span></div>
                <span class="srow-value">{{ toolsSummary }}</span>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
            </template>
          </div>
        </section>
      </template>
    </template>

    <template v-else-if="atTools">
      <header class="settings-subhead">
        <button type="button" class="back-btn" data-testid="settings-back" @click="onSettingsBack">
          <Icon name="chevron-left" :size="19" :stroke="2.2" /><span>{{ tr('设置') }}</span>
        </button>
        <h1 class="ellipsis">{{ tr('工具与诊断') }}</h1>
        <span aria-hidden="true" />
      </header>
      <ToolsView embedded :compact="compact" />
    </template>

    <template v-else>
      <header class="settings-subhead">
        <button type="button" class="back-btn" data-testid="settings-back" @click="onSettingsBack">
          <Icon name="chevron-left" :size="19" :stroke="2.2" /><span>{{ tr('设置') }}</span>
        </button>
        <h1 class="ellipsis">{{ active.label() }}</h1>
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
        <p v-if="store.settingsSaveError.value" class="field-error settings-save-error" role="alert" data-testid="settings-save-error">
          <Icon name="alert" :size="14" />
          <span class="grow">{{ store.settingsSaveError.value }}</span>
          <button type="button" class="link-btn" data-testid="settings-save-error-dismiss" @click="store.settingsSaveError.value = null">{{ tr('关闭') }}</button>
        </p>
        <PaneStack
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

  <!-- ───────── Desktop: flat centered single-column workspace + horizontal native category bar ───────── -->
  <div v-else class="page settings settings-desktop">
    <header class="page-head settings-head">
      <div class="settings-head-title">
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

    <div
      class="settings-nav-shell"
      :class="{ 'overflow-left': navOverflowLeft, 'overflow-right': navOverflowRight }"
    >
      <nav
        ref="navEl"
        v-drag-scroll
        class="settings-nav-bar"
        :aria-label="tr('设置分类')"
        data-testid="settings-tabs"
        @keydown="onNavKeydown"
        @scroll.passive="updateNavOverflow"
        @wheel="onNavWheel"
      >
        <template v-for="category in categories" :key="category.id">
          <button
            type="button"
            class="settings-tab"
            :class="{ active: !searching && active.id === category.id }"
            :aria-current="!searching && active.id === category.id ? 'page' : undefined"
            :data-value="category.id"
            :data-testid="`open-${category.id}`"
            @click="openCategory(category.id)"
          >
            <Icon navigation :name="category.icon" :size="17" :stroke="!searching && active.id === category.id ? 2 : 1.75" />
            <span class="settings-tab-label">{{ category.label() }}</span>
            <span v-if="category.id === 'kernel' && store.appUpdate.offer.value" class="tag accent sm">{{ tr('更新') }}</span>
            <span
              v-else-if="categoryState(category.id)"
              class="settings-subtab-state"
              :class="{ on: categoryState(category.id)!.on, warn: categoryState(category.id)!.warn }"
              :data-testid="`pane-status-${category.id}`"
            >{{ categoryState(category.id)!.label }}</span>
          </button>
          <button
            v-if="category.id === 'network' && store.isAndroid.value"
            type="button"
            class="settings-tab"
            data-testid="open-apps"
            @click="store.go('apps')"
          >
            <Icon navigation name="apps" :size="17" />
            <span class="settings-tab-label">{{ tr('应用访问控制') }}</span>
          </button>
        </template>
      </nav>
    </div>

    <div ref="content" class="settings-content">
      <p v-if="store.settingsSaveError.value" class="field-error settings-save-error" role="alert" data-testid="settings-save-error">
        <Icon name="alert" :size="14" />
        <span class="grow">{{ store.settingsSaveError.value }}</span>
        <button type="button" class="link-btn" data-testid="settings-save-error-dismiss" @click="store.settingsSaveError.value = null">{{ tr('关闭') }}</button>
      </p>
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
  </div>
</template>

<style scoped>
.settings-save-error {
  align-items: center;
  margin: 0 0 var(--space-3);
  padding: 8px 12px;
  border-radius: var(--radius-control);
  background: var(--poor-soft);
}
.settings-subhead-search {
  justify-self: end;
  min-width: var(--touch-min);
  min-height: var(--touch-min);
}
.settings-subhead-search.active {
  color: var(--accent-ink);
  background: var(--accent-soft);
}
</style>
