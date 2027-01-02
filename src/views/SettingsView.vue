<script setup lang="ts">
import { computed, inject, nextTick, onBeforeUnmount, provide, ref, watch } from 'vue'
import EmptyState from '../components/EmptyState.vue'
import HighlightText from '../components/HighlightText.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import { splitQueryTokens } from '../lib/search'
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
import { tr } from '../lib/i18n'
import { PAGES, type PageId } from '../lib/navigation'
import { useStore } from '../lib/store'
import { tailscaleSummaryOf } from '../lib/tailscaleStage'
import { WEB_SESSION } from '../lib/webSession'
import { vDragScroll } from '../lib/ui/dragScroll'
import { haptic } from '../lib/ui/haptics'
import PaneStack from './settings/PaneStack.vue'

/**
 * Settings shell. Wide windows show the categories on the left and the chosen one
 * on the right. Phones go step by step: the root lists the pages without a tab bar
 * item, then the same categories with their current values; a category is a page
 * of its own with a way back.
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

/** The desktop list keeps the catalog order, so it opens on its first entry; a gap separates the groups. */
const navGroups = computed(() => {
  const found: SettingsCategory[][] = []
  for (const category of categories.value) {
    const last = found.at(-1)
    if (last?.[0]?.group === category.group) last.push(category)
    else found.push([category])
  }
  return found
})

/** Phone root lists the page entries and grouped categories; desktop always shows a category. */
const atRoot = computed(() => props.compact && store.settingsTab.value === 'home')
const active = computed<SettingsCategory>(() => {
  const cat = categoryOf(store.settingsTab.value)
  if (!cat.when || cat.when(platform.value)) return cat
  // Where the tunnel is all there is, a link to the system proxy means the tunnel.
  return (cat.id === 'proxy' && categories.value.find((item) => item.id === 'tun')) || categories.value[0]!
})
const activePanes = computed(() => visiblePanes(active.value, platform.value).map((item) => item.id))

const subpage = computed(() => props.compact && !atRoot.value)
const subSearchOpen = ref(false)
const page = ref<HTMLElement | null>(null)
/** The page header owns the field on the root and on desktop, the phone sub-page has its own. */
const searchInput = () => page.value?.querySelector<HTMLInputElement>('[data-page-search]') ?? null
const searchToggle = ref<HTMLButtonElement | null>(null)

function openCategory(id: CategoryId) {
  if (props.compact && store.isIos.value) haptic('light')
  query.value = ''
  subSearchOpen.value = false
  store.settingsFocus.value = null
  store.settingsTab.value = id
  void nextTick(() => setScrollPosition(0))
}

/** Pages without a tab bar item, one tap away on the phone root. */
const SHORTCUTS = (['activity', 'rules', 'diagnostics'] as const).map((id) => PAGES.find((page) => page.id === id)!)

function openShortcut(page: PageId) {
  if (store.isIos.value) haptic('light')
  store.openPage(page)
}

function openApps() {
  if (store.isIos.value) haptic('light')
  store.go('apps')
}

function toggleSubSearch() {
  if (subSearchOpen.value || searching.value) {
    subSearchOpen.value = false
    query.value = ''
    return
  }
  subSearchOpen.value = true
  void nextTick(() => searchInput()?.focus({ preventScroll: true }))
}

function onSettingsBack() {
  if (store.isIos.value) haptic('light')
  query.value = ''
  subSearchOpen.value = false
  settingsBack()
}

// Show routing state, the installed engine and items that need attention.
function summary(id: CategoryId): string {
  const s = snap.value
  switch (id) {
    case 'proxy':
      return s.system_proxy ? tr('已开启') : ''
    case 'tun':
      return s.tun ? tr('已开启') : ''
    case 'network':
      return tr('端口 {0}', { 0: s.mixed_port ?? s.settings.mixed_port ?? s.config_values.mixed_port ?? 7890 })
    case 'dns':
      return s.settings.dns_override ? tr('已覆写') : ''
    case 'tailscale':
      return tailscale.value.label
    case 'developer': {
      const parts: string[] = []
      if (store.mcpStatus.value.httpRunning) parts.push('MCP')
      const activeShims = store.cliShims.value.shims.filter((item) => item.enabled).length
      if (!webSession?.isServerMode.value && activeShims > 0) parts.push(`${activeShims} CLI`)
      const activeInbounds = (s.settings.custom_inbounds ?? []).filter((item) => item.enabled).length
      if (activeInbounds > 0) parts.push(tr('{0} 个入口', { 0: activeInbounds }))
      if (!webSession?.isServerMode.value && platform.value.windows && s.settings.wsl_proxy?.enabled) {
        parts.push('WSL 2')
      }
      return parts.slice(0, 2).join(' · ')
    }
    case 'kernel': {
      const { ready, label, version } = kernel.value
      if (ready === false) return tr('未安装')
      return version ? label + ' ' + version : label
    }
    case 'about':
      if (store.appUpdate.status.value === 'ready') return tr('更新已就绪')
      return store.appUpdate.needsAction.value ? tr('有可用更新') : ''
    default:
      return ''
  }
}

const appSummary = computed(() => {
  const s = snap.value
  if (s.app_mode === 'include') return s.included.length ? tr('仅 {0} 个应用', { 0: s.included.length }) : tr('全部应用')
  return s.excluded.length ? tr('绕过 {0} 个', { 0: s.excluded.length }) : tr('全部应用')
})

// ── Search: every row is indexed, a result jumps to the row and highlights it.
const query = ref('')
const results = computed(() => searchSettings(query.value, platform.value))
const searching = computed(() => query.value.trim().length > 0)
const terms = computed(() => splitQueryTokens(query.value))
// Keep the current form (including any open details and draft values) behind
// search. A cancelled search should take the user back to the same row.
let scrollBeforeSearch = 0
watch(() => subSearchOpen.value || searching.value, (active) => {
  if (active) scrollBeforeSearch = document.querySelector('.main')?.scrollTop ?? 0
  else if (!store.settingsFocus.value) void nextTick(() => setScrollPosition(scrollBeforeSearch))
})
watch(searching, (active) => {
  if (active) setScrollPosition(0)
  else if (subSearchOpen.value) void nextTick(() => setScrollPosition(scrollBeforeSearch))
})

function matchedDescription(entry: SettingsEntry, title: string) {
  const lowerTitle = title.toLowerCase()
  const description = entry.description?.() ?? ''
  const lower = description.toLowerCase()
  return terms.value.some((term) => !lowerTitle.includes(term) && lower.includes(term)) ? description : ''
}

function clearSearch() {
  query.value = ''
  void nextTick(() => searchInput()?.focus({ preventScroll: true }))
}

function resultTitle(tab: CategoryId): string {
  const category = categoryOf(tab)
  return category.panes.length > 1 ? `${category.label()} · ${paneOf(tab).label()}` : category.label()
}
interface SettingsMatch {
  entry: SettingsEntry
  title: string
  description: string
}
const resultGroups = computed(() => {
  const groups: { id: CategoryId; title: string; entries: SettingsMatch[] }[] = []
  for (const entry of results.value) {
    let group = groups.find((item) => item.id === entry.tab)
    if (!group) {
      group = { id: entry.tab, title: resultTitle(entry.tab), entries: [] }
      groups.push(group)
    }
    const title = entry.title()
    group.entries.push({ entry, title, description: matchedDescription(entry, title) })
  }
  return groups
})
async function pick(entry: SettingsEntry) {
  query.value = ''
  subSearchOpen.value = false
  if (entry.opensNetworkCheck) {
    store.openNetworkCheck(entry.opensNetworkCheck)
    return
  }
  if (!store.tailscaleFeatureEnabled.value && entry.tab === 'tailscale') {
    await store.setTailscaleFeatureEnabled(true, { silent: true })
    store.toast(tr('已开启 Tailscale 并进入设置'), 'info')
  }
  store.settingsTab.value = entry.tab
  store.settingsFocus.value = entry.id
}
function onSearchKey(event: KeyboardEvent) {
  if (event.isComposing || event.target !== searchInput()) return
  if (event.key === 'Enter' && results.value[0]) {
    event.preventDefault()
    pick(results.value[0])
  } else if (event.key === 'Escape' && (query.value || subSearchOpen.value)) {
    event.preventDefault()
    event.stopPropagation()
    query.value = ''
    if (subSearchOpen.value) {
      subSearchOpen.value = false
      void nextTick(() => searchToggle.value?.focus({ preventScroll: true }))
    }
  }
}

const content = ref<HTMLElement | null>(null)

/** Arrow keys move the focus along the category list; Enter or a click opens one. */
const nav = ref<HTMLElement | null>(null)
function onNavKeydown(event: KeyboardEvent) {
  const keys = ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End']
  if (!keys.includes(event.key)) return
  const el = nav.value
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
}

// In a narrow window the list is one row that scrolls sideways.
watch(() => active.value.id, () => {
  const row = nav.value
  const item = row?.querySelector<HTMLElement>('[aria-current="page"]')
  if (!row || !item || row.scrollWidth <= row.clientWidth) return
  const [outer, inner] = [row.getBoundingClientRect(), item.getBoundingClientRect()]
  row.scrollLeft += inner.left + inner.width / 2 - outer.left - outer.width / 2
}, { flush: 'post' })

function setScrollPosition(top: number) {
  const main = document.querySelector('.main')
  if (main) main.scrollTop = top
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
  if (typeof window !== 'undefined' && !window.matchMedia?.('(pointer: coarse)').matches && document.activeElement === searchInput()) {
    const selector = 'button:not(:disabled), input:not(:disabled), select:not(:disabled), summary, [tabindex="0"]'
    const control = target.matches(selector) ? target : target.querySelector<HTMLElement>(selector)
    control?.focus({ preventScroll: true })
  }
  content.value?.querySelector('.srow-flash')?.classList.remove('srow-flash')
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
  if (store.settingsFocus.value !== id) return
  const target = content.value?.querySelector<HTMLElement>(`[data-setting="${CSS.escape(id)}"]`)
  if (target) {
    flashRow(target)
    store.settingsFocus.value = null
    return
  }
  const entry = entryById(id)
  if (id === 'tailscale-peers' && store.tailscaleFeatureEnabled.value) {
    // Only the Rust kernel reports its devices; the page itself is the closest place.
    const page = content.value?.querySelector<HTMLElement>('[data-setting="tailscale"]')
    if (page) flashRow(page)
    store.toast(tr('Tailscale 设备列表需使用 Billow Rust 内核'), 'info')
  } else if (entry?.requires) {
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
      activePanes.value.length > 1 &&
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
const saveErrorInline = computed(() => !atRoot.value)
provide('settingsSaveError', store.settingsSaveError)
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
const backLabel = inject('settingsBackLabel', computed(() => tr('设置')))

/** Tile colours of the phone overview; ids are settings categories and tool pages. */
const CATEGORY_TONES: Record<string, string> = {
  activity: 'accent',
  rules: 'violet',
  diagnostics: 'cyan',
  general: 'neutral',
  appearance: 'pink',
  proxy: 'accent',
  tun: 'good',
  network: 'cyan',
  dns: 'amber',
  nodes: 'violet',
  tailscale: 'neutral',
  developer: 'accent',
  kernel: 'violet',
  backup: 'cyan',
  about: 'neutral',
}
</script>

<template>
  <div ref="page" class="page settings" :class="{ 'settings-desktop': !compact, 'settings-phone': compact, 'settings-root': atRoot }">
    <header v-if="subpage" class="settings-subhead">
      <button
        type="button"
        class="back-btn"
        data-testid="settings-back"
        :aria-label="backLabel"
        @click="onSettingsBack"
      >
        <Icon name="chevron-left" :size="19" :stroke="2.2" />
        <span class="ellipsis">{{ backLabel }}</span>
      </button>
      <h1 class="ellipsis">{{ active.label() }}</h1>
      <button
        ref="searchToggle"
        type="button"
        class="icon-btn sm settings-subhead-search"
        :class="{ active: subSearchOpen || searching }"
        :aria-label="subSearchOpen || searching ? tr('关闭搜索') : tr('搜索设置')"
        :aria-expanded="subSearchOpen || searching"
        data-testid="mobile-subpage-search-toggle"
        @click="toggleSubSearch"
      >
        <Icon :name="subSearchOpen || searching ? 'x' : 'search'" :size="16" />
      </button>
      <label v-if="subSearchOpen || searching" class="settings-search search settings-sub-search">
        <Icon name="search" :size="15" />
        <input
          v-model="query"
          type="search"
          data-page-search
          :placeholder="tr('搜索设置')"
          :aria-label="tr('搜索设置')"
          data-testid="settings-search"
          autocomplete="off"
          spellcheck="false"
          @keydown="onSearchKey"
        />
        <span v-if="searching" class="page-header-count" aria-live="polite">{{ results.length }}</span>
        <button
          v-if="query"
          type="button"
          class="icon-btn sm"
          :aria-label="tr('清空搜索')"
          data-testid="clear-settings-search"
          @click.prevent="clearSearch"
        >
          <Icon name="x" :size="14" />
        </button>
      </label>
    </header>
    <PageHeader
      v-else
      v-model:search="query"
      :title="tr('设置')"
      :search-placeholder="tr('搜索设置')"
      :search-count="searching ? String(results.length) : undefined"
      search-test-id="settings-search"
      @keydown="onSearchKey"
    >
      <template v-if="atRoot && webSession?.canLogout.value" #actions>
        <button
          type="button"
          class="btn ghost sm"
          :disabled="webSession.loggingOut.value"
          data-testid="mobile-web-logout"
          @click="webSession.logout()"
        >
          <Icon name="log-out" :size="15" />
          <span>{{ tr('退出登录') }}</span>
        </button>
      </template>
    </PageHeader>

    <template v-if="atRoot && !searching">
      <section class="sgroup" data-group="tools" :aria-label="tr('工具')">
        <div class="sgroup-card">
          <div class="tool-shortcuts">
            <button
              v-for="item in SHORTCUTS"
              :key="item.id"
              type="button"
              class="tool-shortcut"
              :data-tool="item.id"
              @click="openShortcut(item.id)"
            >
              <span class="cat-icon icon-tile tool-tile" :class="`tone-${CATEGORY_TONES[item.id]}`"><Icon navigation :name="item.icon" :size="20" /></span>
              <span class="tool-shortcut-label">{{ item.label }}</span>
            </button>
          </div>
        </div>
      </section>
      <section v-for="group in groups" :key="group.id" class="sgroup" :data-group="group.id" :aria-label="group.label">
        <div class="sgroup-card">
          <template v-for="category in group.items" :key="category.id">
            <button
              type="button"
              class="srow srow-nav srow-cat"
              :data-testid="`open-${category.id}`"
              @click="openCategory(category.id)"
            >
              <span class="cat-icon icon-tile" :class="`tone-${CATEGORY_TONES[category.id] ?? 'accent'}`"><Icon navigation :name="category.icon" :size="17" /></span>
              <div class="srow-main">
                <span class="srow-title">{{ category.label() }}</span>
              </div>
              <span
                v-if="summary(category.id)"
                class="srow-value"
                :class="{ 'settings-update': category.id === 'about', 'settings-alert': (category.id === 'kernel' && kernel.ready === false) || categoryState(category.id)?.warn }"
              >{{ summary(category.id) }}</span>
              <Icon name="chevron-right" :size="16" class="srow-chevron" />
            </button>
          </template>
          <button
            v-if="group.id === 'connection' && store.isAndroid.value"
            type="button"
            class="srow srow-nav srow-cat"
            data-testid="open-apps"
            @click="openApps()"
          >
            <span class="cat-icon icon-tile tone-violet"><Icon name="apps" :size="17" /></span>
            <div class="srow-main"><span class="srow-title">{{ tr('应用访问控制') }}</span></div>
            <span class="srow-value">{{ appSummary }}</span>
            <Icon name="chevron-right" :size="16" class="srow-chevron" />
          </button>
        </div>
      </section>
    </template>
    <div v-else class="settings-layout">
      <nav v-if="!compact" ref="nav" v-drag-scroll class="settings-nav" :aria-label="tr('设置分类')" data-testid="settings-tabs" @keydown="onNavKeydown">
        <div v-for="group in navGroups" :key="group[0]!.id" class="settings-nav-group">
          <button
            v-for="category in group"
            :key="category.id"
            type="button"
            class="settings-tab"
            :class="{ active: !searching && active.id === category.id }"
            :aria-current="!searching && active.id === category.id ? 'page' : undefined"
            :data-value="category.id"
            :title="category.description(platform)"
            :data-testid="`open-${category.id}`"
            @click="openCategory(category.id)"
          >
            <Icon navigation :name="category.icon" :size="16" />
            <span class="settings-tab-label">{{ category.label() }}</span>
            <span v-if="category.id === 'about' && (searching || active.id !== 'about') && store.appUpdate.needsAction.value" class="settings-tab-state accent">
              {{ store.appUpdate.status.value === 'ready' ? tr('重启') : tr('更新') }}
            </span>
            <span
              v-else-if="categoryState(category.id) && (searching || active.id !== category.id || tailscale.kind === 'conflict' || tailscale.kind === 'coexist')"
              class="settings-tab-state"
              :class="{ on: categoryState(category.id)!.on, warn: categoryState(category.id)!.warn }"
              :data-testid="`pane-status-${category.id}`"
            >{{ categoryState(category.id)!.label }}</span>
          </button>
          <button
            v-if="group[0]!.group === 'connection' && store.isAndroid.value"
            type="button"
            class="settings-tab"
            data-testid="open-apps"
            @click="store.go('apps')"
          >
            <Icon navigation name="apps" :size="16" />
            <span class="settings-tab-label">{{ tr('应用访问控制') }}</span>
          </button>
        </div>
      </nav>
      <div ref="content" class="settings-content">
        <p v-if="store.settingsSaveError.value" class="field-error settings-save-error" role="alert" data-testid="settings-save-error">
          <Icon name="alert" :size="14" />
          <span class="grow">{{ store.settingsSaveError.value }}</span>
          <button type="button" class="link-btn" data-testid="settings-save-error-dismiss" @click="store.settingsSaveError.value = null">{{ tr('关闭') }}</button>
        </p>
        <div v-if="searching" class="settings-results" data-testid="settings-results">
          <section v-for="group in resultGroups" :key="group.id" class="sgroup">
            <header class="sgroup-head"><h3>{{ group.title }}</h3></header>
            <div class="sgroup-card">
              <button v-for="{ entry, title, description } in group.entries" :key="entry.id" type="button" class="srow srow-nav" :data-result="entry.id" @click="pick(entry)">
                <span class="srow-main">
                  <span class="srow-title"><HighlightText :text="title" :query="query" /></span>
                  <span v-if="description" class="srow-desc">
                    <HighlightText :text="description" :query="query" />
                  </span>
                </span>
                <Icon name="chevron-right" :size="16" class="srow-chevron" />
              </button>
            </div>
          </section>
          <EmptyState
            v-if="!resultGroups.length"
            compact
            variant="no-match"
            :title="tr('没有找到“{0}”相关的设置', { 0: query.trim() })"
          >
            <template #action>
              <button type="button" class="btn ghost sm" data-testid="reset-settings-search" @click="clearSearch">{{ tr('清空搜索') }}</button>
            </template>
          </EmptyState>
        </div>
        <PaneStack
          v-if="!atRoot"
          v-show="!searching"
          :key="active.id"
          :panes="activePanes"
          :compact="compact"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.settings-save-error {
  align-items: center;
  margin: 0;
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
