<script setup lang="ts">import { tr } from '../lib/i18n'

import { computed, inject, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch, type Ref } from 'vue'
import EmptyState from '../components/EmptyState.vue'
import Icon from '../components/Icon.vue'
import LargeTitleHeader from '../components/LargeTitleHeader.vue'
import type { MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import PageToolbar from '../components/PageToolbar.vue'
import Segmented from '../components/Segmented.vue'
import { useStore } from '../lib/store'
import type { AppMode, InstalledApp } from '../lib/types'

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const mobileBackBar = inject<Ref<boolean> | null>('mobileBackBar', null)
const backBarTargetExists = ref(
  typeof document !== 'undefined' && Boolean(document.getElementById('mobile-back-actions')),
)
watch(
  () => [props.compact, mobileBackBar?.value] as const,
  () => {
    backBarTargetExists.value =
      typeof document !== 'undefined' && Boolean(document.getElementById('mobile-back-actions'))
  },
  { flush: 'post' },
)
const useMobileBackActions = computed(() =>
  Boolean(props.compact && mobileBackBar?.value && backBarTargetExists.value),
)

const MODES: { id: AppMode; label: string }[] = [
  { id: 'exclude', get label() { return tr('绕过选中应用') } },
  { id: 'include', get label() { return tr('仅代理选中应用') } },
]

// ── Drafts: each mode keeps its own list; edits commit in one batch ──
const mode = ref<AppMode>(snap.value.app_mode)
const drafts = ref<Record<AppMode, Set<string>>>({
  exclude: new Set(snap.value.excluded),
  include: new Set(snap.value.included),
})
const selected = computed(() => drafts.value[mode.value])
const saving = ref<'idle' | 'pending' | 'saved'>('idle')
let commitTimer: ReturnType<typeof setTimeout> | null = null
let revision = 0
let pending = 0
let saves = Promise.resolve()

/** Reconnecting the VPN per tap would stall the phone; wait for a pause in edits. */
const COMMIT_DELAY = 700

function scheduleCommit(delay = COMMIT_DELAY) {
  revision++
  saving.value = 'pending'
  if (commitTimer) clearTimeout(commitTimer)
  commitTimer = setTimeout(() => void commit(), delay)
}

function commit() {
  if (commitTimer) clearTimeout(commitTimer)
  commitTimer = null
  const version = revision
  const savedMode = mode.value
  const packages = [...selected.value]
  pending++
  saves = saves.then(async () => {
    try {
      const result = await store.setAppRules(savedMode, packages)
      if (version === revision) {
        if (result) {
          saving.value = 'saved'
        } else {
          // Roll back unsaved draft to the authoritative snapshot so UI never drifts from kernel state.
          mode.value = snap.value.app_mode
          drafts.value = {
            exclude: new Set(snap.value.excluded),
            include: new Set(snap.value.included),
          }
          reorder()
          saving.value = 'idle'
        }
      }
    } finally {
      pending--
    }
  })
  return saves
}

function setMode(next: AppMode) {
  if (next === mode.value) return
  if (commitTimer) void commit()
  mode.value = next
  reorder()
  scheduleCommit(0)
}

function toggle(app: InstalledApp) {
  const next = new Set(selected.value)
  if (next.has(app.package_name)) next.delete(app.package_name)
  else next.add(app.package_name)
  drafts.value = { ...drafts.value, [mode.value]: next }
  scheduleCommit()
}

// ── Filtering and a stable order ──
const query = ref('')
const showSystem = ref(false)
const onlySelected = ref(false)
const needle = computed(() => query.value.trim().toLowerCase())

/**
 * Selected apps lead the list, but only as of the last reorder (open, mode or
 * filter change). Re-sorting on every tap would move the row under the finger.
 */
const pinned = ref<Set<string>>(new Set(selected.value))
function reorder() {
  pinned.value = new Set(drafts.value[mode.value])
}
watch([needle, showSystem, onlySelected], reorder)

const visible = computed(() => {
  const term = needle.value
  return snap.value.installed
    .filter((app) => !onlySelected.value || selected.value.has(app.package_name))
    .filter((app) => showSystem.value || !app.system || selected.value.has(app.package_name))
    .filter((app) => !term || app.name.toLowerCase().includes(term) || app.package_name.toLowerCase().includes(term))
    .sort((a, b) => Number(pinned.value.has(b.package_name)) - Number(pinned.value.has(a.package_name)))
})
// Mount only the page viewport so app icon textures and DOM do not grow with scrolling.
const listElement = ref<HTMLElement | null>(null)
const pageOffset = ref(0)
const pageHeight = ref(600)
const APP_ROW = 72
let pageScroller: HTMLElement | null = null
let scrollFrame = 0
const rowStart = computed(() => Math.min(Math.max(0, Math.floor(pageOffset.value / APP_ROW) - 4), Math.max(0, visible.value.length - 1)))
const rowEnd = computed(() => Math.min(visible.value.length, rowStart.value + Math.ceil(pageHeight.value / APP_ROW) + 8))
const rendered = computed(() => visible.value.slice(rowStart.value, rowEnd.value))
function measurePage() {
  scrollFrame = 0
  if (!listElement.value || !pageScroller) return
  pageOffset.value = Math.max(0, pageScroller.getBoundingClientRect().top - listElement.value.getBoundingClientRect().top)
  pageHeight.value = pageScroller.clientHeight || 600
}
function pageScroll() {
  if (!scrollFrame) scrollFrame = requestAnimationFrame(measurePage)
}
watch(visible, () => void nextTick(measurePage))
watch(listElement, (element) => {
  pageScroller?.removeEventListener('scroll', pageScroll)
  pageScroller = element?.closest<HTMLElement>('.main') ?? null
  pageScroller?.addEventListener('scroll', pageScroll, { passive: true })
  measurePage()
})
watch([needle, showSystem, onlySelected, mode], () => {
  pageOffset.value = 0
  if (pageScroller) pageScroller.scrollTop = 0
})
const systemCount = computed(() => snap.value.installed.filter((app) => app.system).length)

// ── Bulk actions ──
type BulkKind = 'all' | 'invert' | 'clear'
const bulkConfirm = ref<BulkKind | null>(null)
const menuItems = computed<MenuItem[]>(() => [
  { id: 'all', label: needle.value ? tr('全选搜索结果') : tr('全选'), icon: 'check', disabled: !visible.value.length },
  { id: 'invert', get label() { return tr('反选') }, icon: 'refresh', disabled: !visible.value.length },
  { id: 'clear', get label() { return tr('清空选择') }, icon: 'x', disabled: !selected.value.size, danger: true },
  { id: 'import', get label() { return tr('从剪贴板导入') }, icon: 'clipboard' },
  { id: 'export', get label() { return tr('复制包名列表') }, icon: 'copy', disabled: !selected.value.size },
])

const bulkConfirmTitle = computed(() => {
  if (bulkConfirm.value === 'clear') return tr('清空已选应用？')
  if (bulkConfirm.value === 'all') return needle.value ? tr('全选当前搜索结果？') : tr('全选当前列表？')
  if (bulkConfirm.value === 'invert') return tr('反选当前列表？')
  return ''
})

const bulkConfirmDescription = computed(() => {
  const vpnNote = snap.value.vpn ? tr('确认后 VPN 会短暂重连以应用新规则。') : ''
  if (bulkConfirm.value === 'clear') {
    return `${tr('这会清除当前模式下已选的 {0} 个应用。', { 0: selected.value.size })}${vpnNote ? ` ${vpnNote}` : ''}`
  }
  if (bulkConfirm.value === 'all') {
    return `${tr('这会选中当前可见的 {0} 个应用。', { 0: visible.value.length })}${vpnNote ? ` ${vpnNote}` : ''}`
  }
  if (bulkConfirm.value === 'invert') {
    return `${tr('这会切换当前可见 {0} 个应用的选中状态。', { 0: visible.value.length })}${vpnNote ? ` ${vpnNote}` : ''}`
  }
  return ''
})

function applyBulkAction(kind: BulkKind) {
  bulkConfirm.value = null
  const next = new Set(selected.value)
  if (kind === 'all') visible.value.forEach((app) => next.add(app.package_name))
  else if (kind === 'invert') visible.value.forEach((app) => (next.has(app.package_name) ? next.delete(app.package_name) : next.add(app.package_name)))
  else if (kind === 'clear') next.clear()
  drafts.value = { ...drafts.value, [mode.value]: next }
  if (next.size === 0) onlySelected.value = false
  reorder()
  scheduleCommit(0)
}

async function onMenu(item: MenuItem) {
  if (item.id === 'all' || item.id === 'invert' || item.id === 'clear') {
    bulkConfirm.value = item.id
    return
  }
  const next = new Set(selected.value)
  if (item.id === 'export') {
    await store.copyText([...selected.value].join('\n'), tr('已复制 {0} 个包名', { 0: selected.value.size }))
    return
  } else if (item.id === 'import') {
    try {
      const text = await navigator.clipboard.readText()
      // One package per line, or comma/space separated; anything that is not a package name is ignored.
      const names = text.split(/[\s,;]+/).filter((name) => /^[a-zA-Z][\w]*(\.[\w]+)+$/.test(name))
      if (!names.length) {
        store.toast(tr('剪贴板里没有应用包名'), 'error')
        return
      }
      names.forEach((name) => next.add(name))
      store.toast(tr('已导入 {0} 个应用', { 0: names.length }), 'success')
    } catch {
      store.toast(tr('无法读取剪贴板'), 'error')
      return
    }
  }
  drafts.value = { ...drafts.value, [mode.value]: next }
  reorder()
  scheduleCommit(0)
}

function resetAppFilters() {
  query.value = ''
  onlySelected.value = false
}

// ── Summary ──
const summary = computed(() => {
  const count = selected.value.size
  if (mode.value === 'include') return count ? tr('只有 {0} 个应用经过 VPN', { 0: count }) : tr('还没有选择应用，目前所有应用都经过 VPN')
  return count ? tr('{0} 个应用绕过 VPN，其余都经过 VPN', { 0: count }) : tr('所有应用都经过 VPN')
})
const hint = computed(() =>
  mode.value === 'include'
    ? tr('适合只想让少数应用（如浏览器、Telegram）走代理')
    : tr('适合银行、支付、游戏等需要直连的应用'),
)

// ── Icons: native bridge, loaded lazily as rows scroll into view ──
const icons = shallowRef<Record<string, string>>({})
const bridge = typeof window !== 'undefined' ? (window as Window & { BillowApps?: { icon(pkg: string): string } }).BillowApps : undefined
let disposed = false
let iconTimer: ReturnType<typeof setTimeout> | null = null
const iconQueue: string[] = []

function drainIcons() {
  iconTimer = null
  if (disposed || !bridge) return
  const pkg = iconQueue.shift()
  if (!pkg) return
  try {
    const url = bridge.icon(pkg)
    if (url) icons.value = { ...icons.value, [pkg]: url }
  } catch { /* letter avatar stays */ }
  if (iconQueue.length) iconTimer = setTimeout(drainIcons, 16)
}

function loadIcon(pkg: string) {
  if (disposed || !bridge || pkg in icons.value) return
  icons.value = { ...icons.value, [pkg]: '' }
  iconQueue.push(pkg)
  // One icon per turn; do not enqueue a timer for every visible/recycled row.
  if (iconTimer === null) iconTimer = setTimeout(drainIcons, 16)
}

function observe(element: unknown) {
  if (element instanceof HTMLElement && element.dataset.app) loadIcon(element.dataset.app)
}

watch(rendered, (rows) => {
  const keep = new Set(rows.map((row) => row.package_name))
  icons.value = Object.fromEntries(Object.entries(icons.value).filter(([pkg]) => keep.has(pkg)))
  for (let i = iconQueue.length - 1; i >= 0; i--) {
    if (!keep.has(iconQueue[i])) iconQueue.splice(i, 1)
  }
})

const AVATAR_HUES = [210, 260, 160, 20, 330, 190, 40]
function avatarHue(name: string): number {
  let hash = 0
  for (const char of name) hash = (hash * 31 + char.charCodeAt(0)) >>> 0
  return AVATAR_HUES[hash % AVATAR_HUES.length]
}

onMounted(() => {
  reorder()
  pageScroller = listElement.value?.closest<HTMLElement>('.main') ?? null
  pageScroller?.addEventListener('scroll', pageScroll, { passive: true })
  window.addEventListener('resize', pageScroll)
  measurePage()
})
onBeforeUnmount(() => {
  disposed = true
  pageScroller?.removeEventListener('scroll', pageScroll)
  window.removeEventListener('resize', pageScroll)
  if (scrollFrame) cancelAnimationFrame(scrollFrame)
  if (iconTimer !== null) clearTimeout(iconTimer)
  iconQueue.length = 0
  icons.value = {}
  // Leaving with a pending batch still saves it.
  if (commitTimer) {
    clearTimeout(commitTimer)
    void commit()
  }
})

// Another surface (or a restart) changed the rules: follow it unless edits are pending.
watch(
  [() => snap.value.app_mode, () => snap.value.excluded, () => snap.value.included],
  ([nextMode, excluded, included]) => {
    if (commitTimer || pending) return
    mode.value = nextMode
    drafts.value = { exclude: new Set(excluded), include: new Set(included) }
  },
)
</script>

<template>
  <div class="page apps">
    <Teleport v-if="useMobileBackActions && saving !== 'idle'" to="#mobile-back-actions">
      <span class="muted small apps-saving" aria-live="polite" data-testid="apps-saving">
        <span v-if="saving === 'pending'" class="spinner xs" aria-hidden="true" />
        <Icon v-else name="check" :size="13" />
        {{ saving === 'pending' ? (snap.vpn ? tr('正在应用') : tr('正在保存')) : tr('已保存') }}
      </span>
    </Teleport>

    <LargeTitleHeader :title="tr('应用访问控制')">
      <template #subtitle>
        <span aria-live="polite" data-testid="apps-summary">{{ summary }}</span>
      </template>
      <template v-if="!useMobileBackActions && saving !== 'idle'" #actions>
        <span class="muted small apps-saving" aria-live="polite" data-testid="apps-saving">
          <span v-if="saving === 'pending'" class="spinner xs" aria-hidden="true" />
          <Icon v-else name="check" :size="13" />
          {{ saving === 'pending' ? (snap.vpn ? tr('正在应用') : tr('正在保存')) : tr('已保存') }}
        </span>
      </template>
    </LargeTitleHeader>

    <section class="card apps-mode">
      <Segmented :model-value="mode" :options="MODES" :label="tr('访问控制模式')" data-testid="apps-mode" @update:model-value="setMode" />
      <p class="muted small">{{ hint }}{{ snap.vpn ? tr('；修改后 VPN 会短暂重连') : '' }}</p>
    </section>

    <PageToolbar
      v-model="query"
      class="apps-toolbar"
      :placeholder="tr('搜索应用或包名')"
      :count="needle ? `${visible.length}/${snap.installed.length}` : undefined"
      :menu-items="menuItems"
      :menu-label="tr('批量操作')"
      search-test-id="apps-search"
      @select="onMenu"
    >
      <template v-if="selected.size > 0 || onlySelected || systemCount" #filters>
        <button
          v-if="selected.size > 0 || onlySelected"
          type="button"
          class="chip-btn"
          :class="{ active: onlySelected }"
          :aria-pressed="onlySelected"
          data-testid="apps-selected-filter"
          @click="onlySelected = !onlySelected"
        > {{ tr('已选') }} {{ selected.size }} </button>
        <button
          v-if="systemCount"
          type="button"
          class="chip-btn"
          :class="{ active: showSystem }"
          :aria-pressed="showSystem"
          data-testid="apps-system"
          @click="showSystem = !showSystem"
        > {{ tr('系统应用') }} </button>
      </template>
    </PageToolbar>

    <EmptyState
      v-if="!snap.installed.length"
      variant="no-data"
      icon="apps"
      :title="tr('没有读取到已安装的应用')"
      :description="tr('请在系统设置中允许 Billow 读取应用列表，然后重新打开此页。')"
    />
    <EmptyState
      v-else-if="!visible.length"
      compact
      variant="no-match"
      :title="tr('没有匹配的应用')"
      :description="onlySelected && !selected.size ? tr('当前模式下还没有选中的应用。') : tr('换一个关键词或筛选条件试试。')"
    >
      <template #action>
        <button v-if="onlySelected || query" type="button" class="btn ghost sm" data-testid="apps-reset-filters" @click="resetAppFilters">{{ tr('重置筛选') }}</button>
        <button v-if="!showSystem && systemCount && !onlySelected" type="button" class="btn ghost sm" @click="showSystem = true">{{ tr('包含系统应用') }}</button>
      </template>
    </EmptyState>

    <ul v-else ref="listElement" class="card list-card app-list" data-testid="app-list">
      <li v-if="rowStart" aria-hidden="true" :style="{ height: `${rowStart * APP_ROW}px` }" />
      <li v-for="app in rendered" :key="app.package_name">
        <button
          :ref="observe"
          type="button"
          role="checkbox"
          class="app-row"
          :aria-checked="selected.has(app.package_name)"
          :data-app="app.package_name"
          @click="toggle(app)"
        >
          <img v-if="icons[app.package_name]" class="app-icon" :src="icons[app.package_name]" alt="" />
          <span v-else class="app-icon letter" :style="{ '--hue': avatarHue(app.name) }" aria-hidden="true">{{ app.name.slice(0, 1).toUpperCase() }}</span>
          <span class="app-text">
            <span class="app-name-row">
              <strong class="ellipsis">{{ app.name }}</strong>
              <span v-if="app.system" class="tag sm app-sys-tag">{{ tr('系统') }}</span>
            </span>
            <span class="muted small mono ellipsis">{{ app.package_name }}</span>
          </span>
          <span class="check-box" aria-hidden="true"><Icon v-if="selected.has(app.package_name)" name="check" :size="14" :stroke="2.6" /></span>
        </button>
      </li>
      <li v-if="rowEnd < visible.length" aria-hidden="true" :style="{ height: `${(visible.length - rowEnd) * APP_ROW}px` }" />
    </ul>

    <Modal :open="Boolean(bulkConfirm)" :title="bulkConfirmTitle" @close="bulkConfirm = null">
      <p>{{ bulkConfirmDescription }}</p>
      <template #footer>
        <button type="button" class="btn ghost" @click="bulkConfirm = null">{{ tr('取消') }}</button>
        <button
          type="button"
          class="btn"
          :class="bulkConfirm === 'clear' ? 'danger' : 'primary'"
          data-testid="confirm-apps-bulk"
          @click="bulkConfirm && applyBulkAction(bulkConfirm)"
        >
          {{ bulkConfirm === 'clear' ? tr('确认清空') : tr('确认执行') }}
        </button>
      </template>
    </Modal>
  </div>
</template>

<style scoped>
.apps-saving {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: var(--radius-pill);
  background: var(--surface-2);
  border: 1px solid var(--card-border-subtle);
  white-space: nowrap;
}

.app-name-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  max-width: 100%;
}

.app-name-row > strong {
  flex: 0 1 auto;
  min-width: 0;
}

.app-sys-tag {
  flex: none;
  margin-left: 0;
}

:global(.apps-toolbar .chip-btn) {
  height: 36px;
}

@media (hover: hover) {
  :global(.app-row:hover) {
    background: var(--hover);
  }
}

:global(.app-row:active) {
  background: var(--hover);
}
</style>
