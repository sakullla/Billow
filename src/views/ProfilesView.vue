<script setup lang="ts">
import { computed, defineAsyncComponent, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { parseHttpUrl } from '../lib/httpUrl'
import {
  detectClipboardImport,
  dismissClipboardImport,
  parseCompositeKeywords,
  type ClipboardImportCandidate,
} from '../components/AddProfileDialog.vue'
import ContextMenu from '../components/ContextMenu.vue'
import CustomNodeEditModal from '../components/CustomNodeEditModal.vue'
import CustomNodeImportModal from '../components/CustomNodeImportModal.vue'
import CustomNodesPanel, { dropMark } from '../components/CustomNodesPanel.vue'
import EmptyState from '../components/EmptyState.vue'
import GroupedList from '../components/GroupedList.vue'
import Icon from '../components/Icon.vue'
import QrPreview from '../components/QrPreview.vue'
import LandingRulesModal from '../components/LandingRulesModal.vue'
import ListRow from '../components/ListRow.vue'
import Menu, { type MenuInfo, type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import PageHeader, { type PageTab } from '../components/PageHeader.vue'
import RuleTargetWarnings from '../components/RuleTargetWarnings.vue'
import { provideTabHeader } from '../components/resources/tabHeader'
import { useUnsavedGuard } from '../components/resources/unsaved'
import UnsavedDialog from '../components/resources/UnsavedDialog.vue'
import Segmented from '../components/Segmented.vue'
import SelectField from '../components/SelectField.vue'
import SubscriptionUsage from '../components/SubscriptionUsage.vue'
import Toggle from '../components/Toggle.vue'
import YamlEditor from '../components/YamlEditor.vue'
import { exportedText } from '../lib/exports'
import { daysLeft, formatBytes, formatDate, formatRelative, hostOf, redactSecretUrl } from '../lib/format'
import { t, tr } from '../lib/i18n'
import { computeLineDiff } from '../lib/lineDiff'
import { takeProfileEdit, useProfileRecovery } from '../lib/profileRecovery'
import { encodeQrMatrix, matrixToSvgPath } from '../lib/qrEncode'
import {
  extractImageFromClipboardData,
  importQrFromClipboardEvent,
  importQrFromImage,
  type QrImportOutcome,
} from '../lib/qrImport'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { provideTabMemory, type ProfilesTab } from '../lib/navigation'
import { useStore, type ProfilesActionRequest } from '../lib/store'
import { hasOpenOverlay, isEditableElement } from '../lib/ui/focus'
import { subscriptionUserAgent } from '../lib/subscription'
import {
  lowQuotaMessage,
  parseInfoNodeQuota,
  resetDaysText,
  resolveProfileExpireSeconds,
} from '../lib/subscriptionQuota'
import type {
  CompositeConfig,
  CompositeDedupStrategy,
  CustomNode,
  FullOverridePreview,
  OverridePreview,
  ProfileItem,
} from '../lib/types'
import { shortcutKeyLabel } from '../lib/ui/shortcuts'
import { mergeOverrideAppend } from '../lib/yaml/mergeOverride'
import { overrideLanguage, scriptTemplate, yamlTemplate, type OverrideLanguage } from '../lib/yaml/script'

const OverrideLibraryModal = defineAsyncComponent(() => import('../components/OverrideLibraryModal.vue'))
const ProxySetForm = defineAsyncComponent(() => import('../components/resources/ProxySetForm.vue'))
const ResourcesView = defineAsyncComponent(() => import('./ResourcesView.vue'))
const SnapshotsModal = defineAsyncComponent(() => import('../components/SnapshotsModal.vue'))
const REORDER_MIME = 'application/x-billow-reorder'

const findShortcut = shortcutKeyLabel('mod+f').replace(/\s+/g, '')
const saveShortcut = shortcutKeyLabel('mod+s').replace(/\s+/g, '')

const props = defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)
const recovery = useProfileRecovery(store)

function recover(profile: ProfileItem) {
  const { action } = recovery.value[profile.id]!
  if (profile.kind === 'local') return void openYaml(profile, 'content')
  if (profile.kind === 'composite') return void store.resyncCompositeProfile(profile.id)
  if (action === 'retry') void store.update(profile.id)
  else if (action === 'logs') store.go('logs')
  else if (action === 'override') void openYaml(profile, 'override')
  else openEdit(profile, action === 'key')
}

function recoveryLabel(profile: ProfileItem) {
  if (profile.kind === 'local') return tr('编辑配置文件')
  if (profile.kind === 'composite') return tr('重新合成')
  return recovery.value[profile.id]!.label
}

function recoveryTestId(id: string) {
  const action = recovery.value[id]!.action
  const updated = store.profileUpdates[id]?.state === 'failure'
  if (action === 'retry') return updated ? 'retry-update' : 'retry-failure'
  if (action === 'key') return updated ? 'age-fix-update' : 'age-fix'
  return `recovery-${action}`
}

provideTabMemory()

const ordered = computed(() => snap.value.profiles)
const profileQuery = ref('')
const profileNeedle = computed(() => profileQuery.value.trim().toLowerCase())
const profileQueryTokens = computed(() => splitQueryTokens(profileQuery.value))
const searchExpanded = ref(false)
type ProfileTypeFilter = 'all' | 'subscription' | 'local' | 'composite' | 'failed'
const profileTypeFilter = ref<ProfileTypeFilter>('all')
const profilesEmpty = computed(() => !snap.value.profiles.length)

function isProfileFailed(profile: ProfileItem): boolean {
  return Boolean(
    recovery.value[profile.id]?.reason ||
      profile.override_error ||
      (profile.kind === 'composite' && profile.composite?.missing_members?.length),
  )
}

const profileTypeOptions = computed<{ id: ProfileTypeFilter; label: string; count: number }[]>(() => {
  const profiles = ordered.value
  const subs = profiles.filter((p) => p.kind === 'subscription').length
  const locals = profiles.filter((p) => p.kind === 'local').length
  const composites = profiles.filter((p) => p.kind === 'composite').length
  const failed = profiles.filter(isProfileFailed).length
  const options: { id: ProfileTypeFilter; label: string; count: number }[] = [
    { id: 'all', label: tr('全部'), count: profiles.length },
  ]
  if (subs > 0) options.push({ id: 'subscription', label: tr('订阅'), count: subs })
  if (locals > 0) options.push({ id: 'local', label: tr('本地'), count: locals })
  if (composites > 0) options.push({ id: 'composite', label: tr('组合'), count: composites })
  if (failed > 0) options.push({ id: 'failed', label: tr('异常'), count: failed })
  return options
})

/** A handful of healthy profiles needs no filter (R4). */
const showTypeFilter = computed(
  () => profileTypeOptions.value.length > 2 && (ordered.value.length > 6 || ordered.value.some(isProfileFailed)),
)
/** Hide the search bar for <= 4 healthy profiles until `/` or a filter needs it (R6). */
const showProfileSearch = computed(
  () =>
    snap.value.profiles.length > 4 ||
    Boolean(profileQuery.value) ||
    profileTypeFilter.value !== 'all' ||
    showTypeFilter.value ||
    searchExpanded.value,
)
const typeFilterOpen = ref(false)
const typeFilterAnchor = ref<HTMLElement | null>(null)
const typeFilterItems = computed<MenuItem[]>(() => profileTypeOptions.value.map((option) => ({
  id: option.id,
  label: option.label,
  badge: option.count,
  checked: profileTypeFilter.value === option.id,
  exclusive: true,
  testId: `profile-filter-${option.id}`,
})))
const typeFilterLabel = computed(() =>
  profileTypeFilter.value === 'all'
    ? tr('筛选')
    : profileTypeOptions.value.find((option) => option.id === profileTypeFilter.value)?.label ?? tr('筛选'),
)

function selectTypeFilter(item: MenuItem) {
  typeFilterOpen.value = false
  profileTypeFilter.value = item.id as ProfileTypeFilter
}

watch([profileTypeOptions, showTypeFilter], ([options, visible]) => {
  if (!visible || !options.some((opt) => opt.id === profileTypeFilter.value)) {
    profileTypeFilter.value = 'all'
    typeFilterOpen.value = false
  }
})

const filteredProfiles = computed(() => {
  const type = profileTypeFilter.value
  const tokens = profileQueryTokens.value
  return ordered.value.filter((profile) => {
    if (type === 'subscription' && profile.kind !== 'subscription') return false
    if (type === 'local' && profile.kind !== 'local') return false
    if (type === 'composite' && profile.kind !== 'composite') return false
    if (type === 'failed' && !isProfileFailed(profile)) return false
    if (!tokens.length) return true
    const host = profile.kind === 'subscription' ? hostOf(profile.source) : ''
    return matchesTokens(`${profile.name} ${host}`, tokens)
  })
})
/** The active profile always comes first, so only the others have an order to change. */
const reorderableIds = computed(() => {
  if (profileNeedle.value || profileTypeFilter.value !== 'all') return []
  const ids = ordered.value.filter((item) => !item.current).map((item) => item.id)
  return ids.length > 1 ? ids : []
})
const draggingProfileId = ref<string | null>(null)
const dragOverProfileId = ref<string | null>(null)
/** Which edge of the card under the pointer the dragged one lands on. */
const dropClass = ref('')

const overrideLibraryProfileId = ref<string | null>(null)
const snapshotsOpen = ref(false)
const snapshotsProfileId = ref<string | null>(null)

const enabledOverrideLibraryCount = computed(
  () => store.overrideLibrary.value.filter((item) => item.enabled).length,
)
const overrideLibraryAttentionCount = computed(
  () => store.overrideLibrary.value.filter((item) => item.needs_script_confirmation || Boolean(item.failure)).length,
)

function openOverrideLibrary(profileId?: string | null) {
  menuFor.value = null
  overrideLibraryProfileId.value = profileId ?? store.current.value?.id ?? null
  switchTab('overrides')
}

function openVisualRules(profileId?: string | null) {
  menuFor.value = null
  store.openRulesAction('custom', { profileId: profileId ?? store.current.value?.id ?? null })
}

function openSnapshots(profileId?: string | null) {
  menuFor.value = null
  snapshotsProfileId.value = profileId ?? null
  snapshotsOpen.value = true
}

function boundOverrideCount(profile: ProfileItem): number {
  const ids = profile.override_ids ?? []
  if (!ids.length) return 0
  const valid = new Set(store.overrideLibrary.value.filter((item) => !item.global).map((item) => item.id))
  return ids.filter((id) => valid.has(id)).length
}

function profileVisualRuleCount(profile: ProfileItem): number {
  return store.visualRules.value.rules.filter(
    (rule) =>
      rule.enabled &&
      (rule.scope.kind === 'global' || (rule.scope.kind === 'profile' && rule.scope.profile_id === profile.id)),
  ).length
}

function profileUpdatedLabel(profile: ProfileItem): string {
  if (profile.kind === 'subscription') {
    return profile.last_success_ms
      ? tr('更新于 {0}', { 0: formatRelative(profile.last_success_ms) })
      : tr('尚未更新')
  }
  return tr('更新于 {0}', { 0: formatRelative(profile.updated_ms ?? profile.last_success_ms) })
}

/** Put a profile where another one is. */
async function placeProfile(sourceId: string, targetId: string | undefined) {
  if (store.busy['reorder:profiles']) return
  const ids = snap.value.profiles.map((item) => item.id)
  const from = ids.indexOf(sourceId)
  const to = targetId ? ids.indexOf(targetId) : -1
  if (from < 0 || to < 0 || from === to) return
  ids.splice(to, 0, ...ids.splice(from, 1))
  await store.reorderProfiles(ids)
}

function moveProfile(id: string, delta: -1 | 1) {
  void placeProfile(id, reorderableIds.value[reorderableIds.value.indexOf(id) + delta])
}

function isReorderDrag(event: DragEvent): boolean {
  if (draggingProfileId.value !== null) return true
  const types = event.dataTransfer?.types
  if (!types) return false
  return Array.from(types).includes(REORDER_MIME)
}

function onProfileDragStart(event: DragEvent, id: string) {
  if (!reorderableIds.value.includes(id)) return
  draggingProfileId.value = id
  event.dataTransfer?.setData(REORDER_MIME, `profile:${id}`)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function onProfileDragOver(event: DragEvent, targetId: string) {
  if (!reorderableIds.value.includes(targetId) || !isReorderDrag(event)) return
  event.preventDefault()
  event.stopPropagation()
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  dragOverProfileId.value = targetId
  dropClass.value = dropMark(event, reorderableIds.value, draggingProfileId.value, targetId)
}

async function onProfileDrop(event: DragEvent, targetId: string) {
  if (!reorderableIds.value.includes(targetId) || !isReorderDrag(event)) return
  event.preventDefault()
  event.stopPropagation()
  const payload = event.dataTransfer?.getData(REORDER_MIME) || ''
  const sourceId =
    draggingProfileId.value ||
    (payload.startsWith('profile:') ? payload.slice('profile:'.length) : '')
  draggingProfileId.value = null
  dragOverProfileId.value = null
  pageDragging.value = false
  await placeProfile(sourceId, targetId)
}

function onProfileDragEnd() {
  draggingProfileId.value = null
  dragOverProfileId.value = null
  pageDragging.value = false
}
const subscriptions = computed(() => snap.value.profiles.filter((item) => item.kind === 'subscription').length)

const qrError = ref<string | null>(null)
const pageDragging = ref(false)
const moreMenuOpen = ref(false)
const qrBusy = ref(false)

/** Everything that waits for the user behind ···; override issues sit on the 覆写 tab (R4). */
const profilesAttentionCount = computed(() => failedSubscriptionIds.value.length)
const profilesMoreLabel = computed(() => {
  if (qrBusy.value) return tr('正在识别二维码…')
  return profilesAttentionCount.value > 0
    ? tr('更多操作，{0} 项需要处理', { 0: profilesAttentionCount.value })
    : tr('更多操作')
})
const profilesMoreItems = computed<MenuItem[]>(() => {
  void moreMenuOpen.value
  const items: MenuItem[] = []
  const hasRetry = failedSubscriptionIds.value.length > 0 && !store.busy.refreshAll
  if (hasRetry) {
    items.push({
      id: 'retry-failed',
      label: tr('重试失败'),
      icon: 'refresh',
      badge: failedSubscriptionIds.value.length,
      warn: true,
      testId: 'retry-failed-profiles',
    })
  }
  items.push({
    id: 'snapshots',
    label: tr('快照'),
    icon: 'clock',
    divider: items.length > 0,
    testId: 'open-snapshots',
  })
  if (!store.proxySetsVisible.value) {
    items.push({ id: 'proxy-set', label: tr('添加代理集'), icon: 'plus', testId: 'add-first-proxy-set' })
  }
  return items
})

const customImportOpen = ref(false)
const customImportInitial = ref('')
const customEditOpen = ref(false)
const editingCustomNode = ref<CustomNode | null>(null)
const landingRulesOpen = ref(false)
const showCustomTab = computed(
  () => store.customNodesVisible.value && (store.hasCustomNodes.value || store.customProfileActive.value),
)
const activeTab = computed<ProfilesTab>(() => {
  const tab = store.tabs.profiles
  const hidden = (tab === 'nodes' && !showCustomTab.value) || (tab === 'providers' && !store.proxySetsVisible.value)
  return hidden ? 'subscriptions' : tab
})

function switchTab(next: ProfilesTab, onSwitched?: () => void) {
  store.setTab('profiles', next, onSwitched)
}

/** The first proxy set is added from ···; its tab appears with it. */
const proxySetOpen = ref(false)
async function closeProxySet() {
  proxySetOpen.value = false
  // The form has to be gone before the switch, or it would ask about its text.
  await nextTick()
  if (store.proxySetsVisible.value) switchTab('providers')
}
const tabs = computed<PageTab[]>(() => {
  const list: PageTab[] = [
    { id: 'subscriptions', label: tr('订阅'), testId: 'profiles-tab-subscriptions' },
    {
      id: 'overrides',
      label: tr('覆写'),
      count: enabledOverrideLibraryCount.value || undefined,
      alert: overrideLibraryAttentionCount.value ? tr('{0} 条覆写需要处理', { 0: overrideLibraryAttentionCount.value }) : undefined,
      testId: 'profiles-tab-overrides',
    },
  ]
  if (store.proxySetsVisible.value) list.push({ id: 'providers', label: tr('代理集'), testId: 'profiles-tab-providers' })
  if (showCustomTab.value) list.push({ id: 'nodes', label: tr('自建节点'), testId: 'profiles-tab-custom' })
  return list
})
const header = provideTabHeader(() =>
  activeTab.value === 'subscriptions'
    ? {
        query: profileQuery,
        placeholder: () => tr('名称或域名'),
        label: () => tr('筛选配置名称或域名'),
        testId: 'profile-search',
        count: () =>
          (profileNeedle.value || profileTypeFilter.value !== 'all') && filteredProfiles.value.length
            ? `${filteredProfiles.value.length} / ${ordered.value.length}`
            : undefined,
        hidden: () => !showProfileSearch.value,
      }
    : null,
)
watch(
  activeTab,
  (tab) => {
    if (tab === 'overrides' && !overrideLibraryProfileId.value) {
      overrideLibraryProfileId.value = store.current.value?.id ?? snap.value.profiles[0]?.id ?? null
    }
  },
  { immediate: true },
)

watch(
  () => store.hasCustomNodes.value,
  (has, prev) => {
    if (has && !prev && store.customNodesVisible.value) switchTab('nodes')
  },
)
watch(
  () => store.customProfileActive.value,
  (active) => {
    if (active) switchTab('nodes')
  },
)

const overlayActiveCount = computed(() =>
  store.customNodes.value.overlay_enabled && !store.customProfileActive.value
    ? store.enabledCustomNodes.value.length
    : 0,
)

function profileSubtitle(profile: ProfileItem): string {
  if (profile.kind === 'composite') return tr('组合配置')
  if (profile.kind === 'local') return tr('本地文件')
  const host = hostOf(profile.source)
  if (host && host.toLowerCase() !== profile.name.trim().toLowerCase()) return host
  return tr('远程订阅')
}

/** Progress sits beside the name; failures are named with their reason further down. */
function profileStatus(profile: ProfileItem) {
  const update = store.profileUpdates[profile.id]
  if (
    store.busy[`update:${profile.id}`] ||
    store.busy[`composite:resync:${profile.id}`] ||
    update?.state === 'updating'
  ) return { id: 'updating', label: tr('更新中') }
  const fresh = update?.state === 'success' && Date.now() - (update.attemptedMs ?? 0) < 60_000
  if (fresh && !recovery.value[profile.id]?.reason && !profile.override_error) return { id: 'success', label: tr('已更新') }
  return null
}
/** Fallback pseudo-node quota shared with HomeView for the active profile (R6). */
const activeInfoQuota = computed(() => parseInfoNodeQuota(store.current.value, store.nodeCatalog.value))
const activeInfoQuotaView = computed(() => {
  const info = activeInfoQuota.value
  const current = store.current.value
  if (!info || !current) return null
  const percent = info.usage?.percent ?? null
  const expireSeconds = resolveProfileExpireSeconds(current, info)
  let expiry: { date: string; state: 'expired' | 'expiring' | 'valid'; text: string } | null = null
  if (expireSeconds != null) {
    const left = daysLeft(expireSeconds)
    const date = formatDate(current.expire ? expireSeconds : expireSeconds - 1)
    if (left < 0) expiry = { date, state: 'expired', text: date + ' · ' + tr('已过期') }
    else if (left === 1) expiry = { date, state: 'expiring', text: tr('{0} 到期 · 剩 1 天', { 0: date }) }
    else if (left <= 7) expiry = { date, state: 'expiring', text: tr('{0} 到期 · 剩 {1} 天', { 0: date, 1: left }) }
    else expiry = { date, state: 'valid', text: tr('{0} 到期', { 0: date }) }
  } else if (info.expire?.value) {
    expiry = { date: info.expire.value, state: 'valid', text: tr('{0} 到期', { 0: info.expire.value }) }
  }
  const notice = lowQuotaMessage(percent)
  const resetText = info.resetDays ? resetDaysText(info.resetDays.value) : null
  const danger = expiry?.state === 'expired' || (percent ?? 0) >= 98
  const warn = !danger && (percent ?? 0) >= 85
  return { info, percent, expiry, notice, resetText, danger, warn }
})

const profileRows = computed(() => filteredProfiles.value.map((profile) => {
  const hasHeaderQuota = Boolean(profile.expire || (profile.total ?? 0) > 0)
  const hasInfoQuota = Boolean(profile.current && !hasHeaderQuota && activeInfoQuotaView.value)
  return {
    profile,
    status: profileStatus(profile),
    updatedLabel: profileUpdatedLabel(profile),
    boundOverrides: boundOverrideCount(profile),
    hasHeaderQuota,
    hasInfoQuota,
  }
}))
/** The active profile stands on its own above the rest. */
const profileGroups = computed(() => {
  const current = profileRows.value.filter((row) => row.profile.current)
  const others = profileRows.value.filter((row) => !row.profile.current)
  return [
    { id: 'current', title: undefined, rows: current },
    { id: 'others', title: current.length ? tr('其他配置') : undefined, rows: others },
  ].filter((group) => group.rows.length)
})

function openCustomImport(initial = '') {
  customImportInitial.value = initial
  customImportOpen.value = true
}

async function consumeCustomNodeImportRequest(raw: string | null) {
  const value = raw?.trim()
  if (!value) return
  store.customNodeImportRequest.value = null
  if (!store.customNodesVisible.value) {
    await store.setCustomNodesFeatureEnabled(true)
  }
  openCustomImport(value)
}

watch(
  () => store.customNodeImportRequest.value,
  (value) => {
    void consumeCustomNodeImportRequest(value)
  },
  { immediate: true },
)

function openCustomAdd() {
  editingCustomNode.value = null
  customEditOpen.value = true
}

function openCustomEdit(node: CustomNode) {
  editingCustomNode.value = node
  customEditOpen.value = true
}

async function importLocalFile(file: File | undefined) {
  if (!file) return
  const before = snap.value.profiles.length
  await store.addLocal(file.name.replace(/\.(ya?ml|txt)$/i, ''), await file.text())
  if (snap.value.profiles.length > before) {
    store.toast(tr('已导入 {0}', { 0: file.name }), 'success')
    const added = snap.value.profiles[snap.value.profiles.length - 1]
    if (!snap.value.active_id && added) void store.enable(added.id)
  }
}

function onPageDragOver(event: DragEvent) {
  if (isReorderDrag(event)) {
    dragOverProfileId.value = null
    return
  }
  event.preventDefault()
  pageDragging.value = true
}

function onPageDragLeave(event: DragEvent) {
  const current = event.currentTarget as HTMLElement | null
  const next = event.relatedTarget as Node | null
  if (!next || !current?.contains(next)) {
    pageDragging.value = false
  }
}

function onPageDrop(event: DragEvent) {
  pageDragging.value = false
  if (isReorderDrag(event)) return
  const file = event.dataTransfer?.files?.[0]
  if (!file) return
  if (file.type.startsWith('image/')) {
    void scanQrImageFile(file)
    return
  }
  void importLocalFile(file)
}

/** Pictures dropped or pasted on the page; scanning itself lives in 添加. */
function formatQrOutcomeError(outcome: Exclude<QrImportOutcome, { status: 'ok' }>): string | null {
  switch (outcome.status) {
    case 'cancelled':
      return null
    case 'denied':
    case 'unavailable':
      return tr('无法读取剪贴板图片，请直接粘贴截图或选择本地图片')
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

async function handleQrOutcome(outcome: QrImportOutcome) {
  if (outcome.status !== 'ok') {
    const message = formatQrOutcomeError(outcome)
    if (message) {
      qrError.value = message
      store.toast(message, 'error')
    }
    return
  }
  qrError.value = null
  if (outcome.route.kind === 'nodes') {
    if (!store.customNodesVisible.value) {
      await store.setCustomNodesFeatureEnabled(true)
    }
    openCustomImport(outcome.route.raw)
    return
  }
  const installLink =
    outcome.route.kind === 'install-link'
      ? outcome.route.raw
      : `billow://install-config?url=${encodeURIComponent(outcome.route.url)}`
  const res = await store.stageInstallLink(installLink)
  if (!res?.pending_url && res?.input_error) {
    qrError.value = tr(res.input_error)
  }
}

async function scanQrImageFile(file: File) {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    await handleQrOutcome(await importQrFromImage(file))
  } finally {
    qrBusy.value = false
  }
}

function onProfilesMoreSelect(item: MenuItem) {
  moreMenuOpen.value = false
  if (item.id === 'retry-failed') void store.refreshAll(failedSubscriptionIds.value)
  else if (item.id === 'snapshots') openSnapshots()
  else if (item.id === 'proxy-set') proxySetOpen.value = true
}

// One-shot clipboard import detection (R3): runs once on mount, zero polling, silent on error.
const clipboardCandidate = ref<ClipboardImportCandidate | null>(null)
const clipboardImporting = ref(false)
let clipboardSeq = 0

const clipboardBannerLabel = computed(() => {
  const kind = clipboardCandidate.value?.kind
  if (kind === 'install-link') return tr('检测到剪贴板中的安装链接')
  if (kind === 'nodes') return tr('检测到剪贴板中的节点链接')
  return tr('检测到剪贴板中的订阅链接')
})

async function checkClipboardOnce() {
  if (hasOpenModal()) return
  const seq = ++clipboardSeq
  const existingUrls = snap.value.profiles
    .filter((item) => item.kind === 'subscription')
    .map((item) => item.source)
  const detected = await detectClipboardImport(store, existingUrls)
  if (seq !== clipboardSeq) return
  clipboardCandidate.value = detected
}

function dismissClipboardBanner() {
  if (clipboardCandidate.value) {
    dismissClipboardImport(store, clipboardCandidate.value.raw)
  }
  clipboardCandidate.value = null
}

async function importClipboardCandidate() {
  const candidate = clipboardCandidate.value
  if (!candidate || clipboardImporting.value) return
  dismissClipboardImport(store, candidate.raw)
  clipboardCandidate.value = null
  if (candidate.kind === 'nodes') {
    if (!store.customNodesVisible.value) {
      await store.setCustomNodesFeatureEnabled(true)
    }
    openCustomImport(candidate.raw)
    return
  }
  clipboardImporting.value = true
  try {
    if (candidate.kind === 'install-link') {
      await store.stageInstallLink(candidate.raw)
      return
    }
    const before = snap.value.profiles.length
    const res = await store.addSubscription(candidate.url)
    if (snap.value.profiles.length > before) {
      store.toast(tr('已添加订阅，点击即可启用'), 'success')
      const added = snap.value.profiles[snap.value.profiles.length - 1]
      if (!snap.value.active_id && added) void store.enable(added.id)
    } else if (res?.input_error) {
      store.toast(tr(res.input_error), 'error')
    }
  } finally {
    clipboardImporting.value = false
  }
}

// Remote subscription QR share modal (R3)
const qrShareProfile = ref<ProfileItem | null>(null)
const qrShareConfirmed = ref(false)
const qrShareRevealUrl = ref(false)
const qrShareSize = ref(0)
const qrSharePath = ref('')
const qrShareLoading = ref(false)
const qrShareError = ref<string | null>(null)
let qrShareSeq = 0

function openSubQrShare(profile: ProfileItem) {
  menuFor.value = null
  qrShareSeq += 1
  qrShareProfile.value = profile
  qrShareConfirmed.value = false
  qrShareRevealUrl.value = false
  qrShareSize.value = 0
  qrSharePath.value = ''
  qrShareLoading.value = false
  qrShareError.value = null
}

function closeSubQrShare() {
  qrShareSeq += 1
  qrShareProfile.value = null
  qrShareConfirmed.value = false
  qrShareRevealUrl.value = false
  qrShareSize.value = 0
  qrSharePath.value = ''
  qrShareLoading.value = false
  qrShareError.value = null
}

async function confirmShowSubQr() {
  const profile = qrShareProfile.value
  if (!profile || !profile.source.trim() || qrShareLoading.value) return
  const seq = ++qrShareSeq
  qrShareRevealUrl.value = false
  qrShareConfirmed.value = true
  qrShareLoading.value = true
  qrShareError.value = null
  try {
    const matrix = await encodeQrMatrix(profile.source, { border: 2 })
    if (seq !== qrShareSeq) return
    qrShareSize.value = matrix.size
    qrSharePath.value = matrixToSvgPath(matrix.data)
  } catch (error) {
    if (seq !== qrShareSeq) return
    qrShareError.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (seq === qrShareSeq) qrShareLoading.value = false
  }
}

// Export profile YAML (R3)
async function exportProfileYaml(profile: ProfileItem) {
  menuFor.value = null
  const savedPath = await store.exportProfileYaml(profile.id)
  if (savedPath) store.toast(exportedText(savedPath), 'success')
}

// Composite profile create/edit modal (R8)
const compositeModalOpen = ref(false)
const compositeEditingId = ref<string | null>(null)
const compositeMissingMembers = ref<string[]>([])
const compositeForm = reactive<{
  name: string
  memberIds: string[]
  includeCustomNodes: boolean
  includeKeywords: string
  excludeKeywords: string
  dedup: CompositeDedupStrategy
  autoResync: boolean
}>({
  name: '',
  memberIds: [],
  includeCustomNodes: false,
  includeKeywords: '',
  excludeKeywords: '',
  dedup: 'prefix_source',
  autoResync: true,
})
const compositeModalError = ref<string | null>(null)
const compositeMoreOpen = ref(false)
const compositeInitial = ref('')

const compositeMemberCandidates = computed(() =>
  snap.value.profiles.filter((item) => item.kind !== 'composite' && item.id !== compositeEditingId.value),
)

const COMPOSITE_DEDUP_OPTIONS = computed(() => [
  { value: 'prefix_source', label: tr('添加来源前缀') },
  { value: 'append_index', label: tr('追加序号') },
  { value: 'keep_first', label: tr('仅保留首个') },
])

function openCompositeEditor(profile: ProfileItem | null) {
  menuFor.value = null
  compositeModalError.value = null
  if (profile && profile.kind === 'composite') {
    const cfg = profile.composite
    const validIds = new Set(snap.value.profiles.filter((p) => p.kind !== 'composite').map((p) => p.id))
    compositeEditingId.value = profile.id
    compositeForm.name = profile.name
    compositeForm.memberIds = (cfg?.member_ids ?? []).filter((id) => validIds.has(id))
    compositeForm.includeCustomNodes = Boolean(cfg?.include_custom_nodes)
    compositeForm.includeKeywords = (cfg?.include_keywords ?? []).join(', ')
    compositeForm.excludeKeywords = (cfg?.exclude_keywords ?? []).join(', ')
    compositeForm.dedup = cfg?.dedup ?? 'prefix_source'
    compositeForm.autoResync = cfg?.auto_resync !== false
    compositeMissingMembers.value = [...(cfg?.missing_members ?? [])]
  } else {
    compositeEditingId.value = null
    compositeForm.name = ''
    compositeForm.memberIds = []
    compositeForm.includeCustomNodes = false
    compositeForm.includeKeywords = ''
    compositeForm.excludeKeywords = ''
    compositeForm.dedup = 'prefix_source'
    compositeForm.autoResync = true
    compositeMissingMembers.value = []
  }
  // Options that already differ from the defaults stay in sight.
  compositeMoreOpen.value = Boolean(
    compositeForm.includeKeywords || compositeForm.excludeKeywords ||
    compositeForm.dedup !== 'prefix_source' || !compositeForm.autoResync,
  )
  compositeInitial.value = JSON.stringify(compositeForm)
  compositeModalOpen.value = true
}

function closeCompositeEditor() {
  if (store.busy['composite:save']) return
  compositeModalOpen.value = false
  compositeModalError.value = null
}

const compositeGuard = useUnsavedGuard(store, {
  dirty: () => compositeModalOpen.value && JSON.stringify(compositeForm) !== compositeInitial.value,
  busy: () => Boolean(store.busy['composite:save']),
  discard: closeCompositeEditor,
})

function requestCompositeClose() {
  if (compositeGuard.request()) closeCompositeEditor()
}

function toggleCompositeFormMember(id: string) {
  compositeModalError.value = null
  if (compositeForm.memberIds.includes(id)) {
    compositeForm.memberIds = compositeForm.memberIds.filter((item) => item !== id)
  } else {
    compositeForm.memberIds = [...compositeForm.memberIds, id]
  }
}

async function saveCompositeModal() {
  if (store.busy['composite:save']) return
  const cleanName = compositeForm.name.trim()
  if (!cleanName) {
    compositeModalError.value = tr('请填写配置名称')
    return
  }
  if (compositeForm.memberIds.length === 0 && !compositeForm.includeCustomNodes) {
    compositeModalError.value = tr('选择成员配置')
    return
  }
  compositeModalError.value = null
  const config: CompositeConfig = {
    member_ids: [...compositeForm.memberIds],
    include_custom_nodes: compositeForm.includeCustomNodes,
    include_keywords: parseCompositeKeywords(compositeForm.includeKeywords),
    exclude_keywords: parseCompositeKeywords(compositeForm.excludeKeywords),
    dedup: compositeForm.dedup,
    auto_resync: compositeForm.autoResync,
  }
  const result = await store.saveCompositeProfile({
    id: compositeEditingId.value,
    name: cleanName,
    config,
  })
  if (!result) {
    compositeModalError.value = store.lastRunError.value ?? tr('操作没有完成')
    return
  }
  compositeModalOpen.value = false
  compositeModalError.value = null
}

// Consume cross-page command palette actions (R3, R4, R8)
function consumeProfilesAction(request: ProfilesActionRequest | null) {
  if (!request) return
  store.clearProfilesAction()
  if (request.action === 'visual-rules') {
    openVisualRules(request.profileId ?? null)
  } else if (request.action === 'override-library') {
    openOverrideLibrary(request.profileId ?? null)
  } else if (request.action === 'snapshots') {
    switchTab('subscriptions', () => openSnapshots(request.profileId ?? null))
  } else if (request.action === 'custom-nodes') {
    if (!store.customNodesVisible.value) {
      store.openSettings('general', 'custom-nodes')
    } else if (store.hasCustomNodes.value || store.customProfileActive.value) {
      switchTab('nodes')
    } else {
      openCustomImport()
    }
  } else if (request.action === 'composite') {
    const existing = request.profileId
      ? snap.value.profiles.find((p) => p.id === request.profileId && p.kind === 'composite')
      : null
    switchTab('subscriptions', () => openCompositeEditor(existing ?? null))
  }
}

function hasOpenModal(): boolean {
  if (
    store.adding.value ||
    Boolean(editing.value) ||
    Boolean(yaml.value) ||
    Boolean(removing.value) ||
    Boolean(qrShareProfile.value) ||
    compositeModalOpen.value ||
    customImportOpen.value ||
    customEditOpen.value ||
    landingRulesOpen.value ||
    snapshotsOpen.value ||
    yamlGuard.asking.value ||
    editGuard.asking.value ||
    Boolean(languageSwitch.value)
  ) {
    return true
  }
  return typeof document !== 'undefined' && Boolean(document.querySelector('[role="dialog"]'))
}

async function onPagePaste(event: ClipboardEvent) {
  if (event.defaultPrevented || qrBusy.value || activeTab.value !== 'subscriptions' || hasOpenModal()) return
  if (!extractImageFromClipboardData(event.clipboardData)) return
  event.preventDefault()
  qrBusy.value = true
  qrError.value = null
  try {
    const outcome = await importQrFromClipboardEvent(event)
    if (outcome) await handleQrOutcome(outcome)
  } finally {
    qrBusy.value = false
  }
}

// Card menu — the shared Menu owns keyboard navigation and focus restore (R27, R30).
const menuFor = ref<string | null>(null)

function closeProfileMenu(restoreFocus = false) {
  const id = menuFor.value
  if (restoreFocus && id) {
    document.querySelector<HTMLElement>(`[data-menu-trigger="${id}"]`)?.focus({ preventScroll: true })
  }
  menuFor.value = null
}

function intervalText(hours: number): string {
  const preset = INTERVALS.find((item) => item.hours === hours)
  if (preset) return preset.label
  return hours % 24 === 0 ? tr('每 {0} 天', { 0: hours / 24 }) : tr('每 {0} 小时', { 0: hours })
}

/** What the card leaves out: source, update history, size, schedule and what is applied on top (R4). */
function profileInfo(profile: ProfileItem): MenuInfo[] {
  const info: MenuInfo[] = [{ id: 'source', text: tr('来源：{0}', { 0: profileSubtitle(profile) }) }]
  if (profile.kind === 'subscription') {
    const { success, attempt, reason } = recovery.value[profile.id]!
    info.push({ id: 'success', text: success })
    if (reason) info.push({ id: 'attempt', text: attempt })
    if (profile.total != null && profile.used != null && profile.total > 0) {
      info.push({ id: 'remaining', text: tr('剩余 {0}', { 0: formatBytes(Math.max(0, profile.total - profile.used)) }) })
    }
  } else {
    info.push({ id: 'success', text: tr('更新于 {0}', { 0: formatRelative(profile.updated_ms ?? profile.last_success_ms) }) })
  }
  // Rows only name an expiry that is near.
  const quota = profile.current ? activeInfoQuotaView.value : null
  if (profile.expire) info.push({ id: 'expiry', text: tr('{0} 到期', { 0: formatDate(profile.expire) }) })
  else if (quota?.expiry) info.push({ id: 'expiry', text: tr('{0} 到期', { 0: quota.expiry.date }) })
  if (quota?.resetText) info.push({ id: 'reset', text: quota.resetText })
  if (profile.proxy_count) info.push({ id: 'nodes', text: tr('节点数：{0}', { 0: profile.proxy_count }) })
  if (profile.kind === 'subscription') info.push({ id: 'interval', text: tr('自动更新：{0}', { 0: intervalText(profile.interval_hours) }) })
  if (profile.override_text.trim()) info.push({ id: 'override', text: tr('已设置本配置覆写') })
  const bound = boundOverrideCount(profile)
  if (bound > 0) info.push({ id: 'override-library', text: tr('关联覆写库：{0} 条', { 0: bound }) })
  const rules = profileVisualRuleCount(profile)
  if (rules > 0) info.push({ id: 'rules', text: tr('生效分流规则：{0} 条', { 0: rules }) })
  if (profile.age_recipients.length) info.push({ id: 'age', text: tr('订阅内容使用 age 私钥解密') })
  if (profile.current && overlayActiveCount.value > 0) {
    info.push({ id: 'overlay', text: tr('已叠加 {0} 个自建节点到当前订阅', { 0: overlayActiveCount.value }) })
  }
  return info
}

function menuItems(profile: ProfileItem): MenuItem[] {
  const items: MenuItem[] = []
  // Card clicks are pointer-only; the menu gives keyboard and screen-reader users the same switch.
  if (!profile.current) items.push({ id: 'enable', get label() { return tr('启用此配置') }, icon: 'check' })
  if (profile.kind === 'subscription') {
    items.push({
      id: 'update',
      get label() { return tr('更新订阅') },
      icon: 'refresh',
      disabled: Boolean(store.busy[`update:${profile.id}`]),
      testId: `update-profile-${profile.id}`,
    })
  } else if (profile.kind === 'composite') {
    items.push({
      id: 'resync-composite',
      get label() { return tr('重新合成') },
      icon: 'refresh',
      disabled: Boolean(store.busy[`composite:resync:${profile.id}`]),
      testId: `menu-resync-composite-${profile.id}`,
    })
  }

  // Group 1: Edit & Config
  const editGroupStart = items.length
  if (profile.kind === 'composite') {
    items.push({
      id: 'edit-composite',
      get label() { return tr('编辑组合源') },
      icon: 'layers',
      testId: `edit-composite-${profile.id}`,
    })
  }
  items.push(
    { id: 'edit', get label() { return tr('编辑信息') }, icon: 'edit' },
    { id: 'content', get label() { return tr('编辑配置文件') }, icon: 'code' },
    { id: 'override', get label() { return tr('编辑本配置覆写') }, icon: 'layers' },
  )
  Object.defineProperty(items[editGroupStart]!, 'groupLabel', {
    get: () => tr('编辑与配置'),
    enumerable: true,
    configurable: true,
  })

  // Group 2: Rules & Snapshots
  items.push(
    { id: 'override-library', get label() { return tr('关联覆写库') }, icon: 'sliders', get groupLabel() { return tr('规则与快照') } },
    { id: 'visual-rules', get label() { return tr('分流规则') }, icon: 'route' },
    { id: 'snapshots', get label() { return tr('快照') }, icon: 'clock' },
  )
  // Quiet entry: only the profile that runs has a final config worth reading.
  if (profile.current) items.push({ id: 'effective', get label() { return tr('查看生效配置') }, icon: 'file' })
  // Only profiles that hide timed-out nodes offer the way back (R6).
  if (profile.auto_hide_timeouts) {
    items.push({
      id: 'restore-hidden',
      get label() { return tr('恢复自动隐藏的节点') },
      icon: 'refresh',
      disabled: Boolean(store.busy[`restoreHidden:${profile.id}`]),
      testId: `restore-hidden-${profile.id}`,
    })
  }

  // Group 3: Manage & Share (secondary export/duplicate/QR actions fold into an inline submenu)
  const manageGroupStart = items.length
  if (profile.kind === 'subscription') {
    items.push({ id: 'copy', get label() { return tr('复制链接') }, icon: 'copy' })
  }
  const exportShareChildren: MenuItem[] = [
    {
      id: 'export-yaml',
      get label() { return tr('导出 YAML') },
      icon: 'download',
      testId: `export-yaml-${profile.id}`,
    },
    {
      id: 'duplicate',
      get label() { return tr('复制配置副本') },
      icon: 'copy',
      disabled: Boolean(store.busy[`duplicate:${profile.id}`]),
      testId: `duplicate-profile-${profile.id}`,
    },
  ]
  if (profile.kind === 'subscription') {
    exportShareChildren.push({
      id: 'share-qr',
      get label() { return tr('分享订阅二维码') },
      icon: 'grid',
      testId: `share-profile-qr-${profile.id}`,
    })
  }
  items.push({
    id: 'export-share',
    get label() { return tr('导出与分享') },
    icon: 'upload',
    testId: `export-share-${profile.id}`,
    children: exportShareChildren,
  })
  const index = reorderableIds.value.indexOf(profile.id)
  if (index >= 0) {
    const busy = Boolean(store.busy['reorder:profiles'])
    items.push({
      id: 'reorder',
      get label() { return tr('调整顺序') },
      inlineItems: [
        {
          id: 'move-up',
          get label() { return tr('上移') },
          icon: 'up',
          disabled: index === 0 || busy,
          testId: `move-profile-up-${profile.id}`,
        },
        {
          id: 'move-down',
          get label() { return tr('下移') },
          icon: 'down',
          disabled: index === reorderableIds.value.length - 1 || busy,
          testId: `move-profile-down-${profile.id}`,
        },
      ],
    })
  }
  Object.defineProperty(items[manageGroupStart]!, 'groupLabel', {
    get: () => tr('管理与分享'),
    enumerable: true,
    configurable: true,
  })

  items.push({ id: 'remove', get label() { return tr('删除') }, icon: 'trash', danger: true, divider: true })
  return items
}

function selectMenuItem(profile: ProfileItem, item: MenuItem) {
  menuFor.value = null
  if (item.id === 'enable') activate(profile)
  else if (item.id === 'update') void store.update(profile.id)
  else if (item.id === 'edit-composite') openCompositeEditor(profile)
  else if (item.id === 'resync-composite') void store.resyncCompositeProfile(profile.id)
  else if (item.id === 'edit') openEdit(profile)
  else if (item.id === 'content') void openYaml(profile, 'content')
  else if (item.id === 'override') void openYaml(profile, 'override')
  else if (item.id === 'override-library') openOverrideLibrary(profile.id)
  else if (item.id === 'visual-rules') openVisualRules(profile.id)
  else if (item.id === 'snapshots') openSnapshots(profile.id)
  else if (item.id === 'effective') openEffective()
  else if (item.id === 'duplicate') void store.duplicateProfile(profile.id)
  else if (item.id === 'export-yaml') void exportProfileYaml(profile)
  else if (item.id === 'copy') void copyLink(profile)
  else if (item.id === 'share-qr') openSubQrShare(profile)
  else if (item.id === 'restore-hidden') void restoreHidden(profile)
  else if (item.id === 'move-up') moveProfile(profile.id, -1)
  else if (item.id === 'move-down') moveProfile(profile.id, 1)
  else if (item.id === 'remove') removing.value = profile
}

// Edit info
type EditFieldKey = 'name' | 'url' | 'interval' | 'age' | 'userAgent' | 'auto'
const EDIT_FIELD_ORDER: readonly EditFieldKey[] = ['name', 'url', 'interval', 'age', 'userAgent', 'auto']
const EDIT_FIELD_LABELS = computed<Record<EditFieldKey, string>>(() => ({
  name: tr('名称'),
  url: tr('订阅链接'),
  interval: tr('自动更新'),
  age: tr('age 私钥'),
  userAgent: 'User-Agent',
  auto: tr('更新后自动测速'),
}))
const AGE_KEY_FORMAT_ERROR = computed(() => tr('age 私钥格式不正确：每行一个以 AGE-SECRET-KEY-1 开头的私钥，# 开头的行视为注释'))

const editingId = ref<string | null>(null)
const editingFallback = ref<ProfileItem | null>(null)
const editing = computed<ProfileItem | null>(() => {
  if (!editingId.value) return null
  return snap.value.profiles.find((item) => item.id === editingId.value) ?? editingFallback.value
})
const inheritedUserAgent = computed(() => subscriptionUserAgent(store.kernel.value.version, snap.value.settings.subscription_user_agent))
const form = ref({ name: '', url: '', userAgent: '', interval: 0, autoTest: false, autoHide: false, hideThreshold: 3 })
const HIDE_THRESHOLDS = Array.from({ length: 10 }, (_, index) => index + 1)

/** Stored auto options of a profile; older hosts omit them (R6). */
function autoOptionsOf(profile: ProfileItem) {
  const threshold = Math.round(Number(profile.hide_threshold ?? 3))
  return {
    autoTest: Boolean(profile.auto_test),
    autoHide: Boolean(profile.auto_hide_timeouts),
    hideThreshold: Number.isFinite(threshold) ? Math.min(10, Math.max(1, threshold)) : 3,
  }
}

async function restoreHidden(profile: ProfileItem) {
  const result = await store.restoreAutoHidden(profile.id)
  if (result) store.toast(tr('已恢复自动隐藏的节点'), 'success')
}
const nameInput = ref<HTMLInputElement | null>(null)
const urlInput = ref<HTMLInputElement | null>(null)
const uaInput = ref<HTMLInputElement | null>(null)
/**
 * age identities for encrypted subscriptions (age 私钥). The backend only returns
 * public keys, so the field starts empty: typing replaces the key, 「清除」 removes it,
 * leaving it untouched keeps the current one.
 */
const ageKey = ref('')
const ageEditing = ref(false)
const ageClear = ref(false)
const ageInput = ref<HTMLTextAreaElement | null>(null)
/** Opened from an age failure: the dialog lands on the key field instead of the close button. */
const ageFocus = ref(false)
/** age key and User-Agent are rarely touched; they fold away under 「高级」 unless set or needed right now. */
const advancedOpen = ref(false)
const savingEdit = ref(false)
const saveAttemptFailed = ref(false)
const fieldErrors = reactive<Partial<Record<EditFieldKey, string>>>({})
const savedFields = reactive<Partial<Record<EditFieldKey, boolean>>>({})
const sessionAgeSecretSaved = ref(false)
const initialNeedsAgeRefresh = ref(false)

/** Obvious paste mistakes are named before the backend's strict check. */
const ageHint = computed(() => {
  const text = ageKey.value.trim()
  if (!text) return null
  if (/^age1[0-9a-z]+$/m.test(text) && !/AGE-SECRET-KEY-1/i.test(text)) {
    return tr('这是公钥（age1…），请填写对应的私钥 AGE-SECRET-KEY-1…')
  }
  if (/-----BEGIN AGE ENCRYPTED FILE-----/.test(text)) return tr('这是加密后的内容，请填写解密用的私钥')
  return null
})

const ageErrorMessage = computed(() => fieldErrors.age ?? ageHint.value)

function cleanProfileName(raw: string): string {
  return raw.trim().replace(/[/\\\r\n]/g, '').slice(0, 80)
}

function validateSubscriptionUrl(raw: string): string | null {
  const url = raw.trim()
  if (!url) return tr('请填写订阅链接')
  return parseHttpUrl(url) ? null : tr('请输入以 http:// 或 https:// 开头的有效订阅链接')
}

function validateAgeInput(raw: string): string | null {
  if (ageHint.value) return ageHint.value
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
  if (!lines.length) return null
  if (lines.some((line) => !/^AGE-SECRET-KEY-1[0-9A-Z]{58}$/.test(line))) {
    return AGE_KEY_FORMAT_ERROR.value
  }
  return null
}

function validateUserAgentInput(raw: string): string | null {
  if (raw.length > 256 || /[^\x20-\x7e]/.test(raw)) {
    return tr('User-Agent 只能包含可打印的 ASCII 字符，长度不能超过 256，不能含换行')
  }
  return null
}

function shortKey(key: string): string {
  return key.length > 22 ? `${key.slice(0, 12)}…${key.slice(-8)}` : key
}

function ageFailure(profile: ProfileItem): boolean {
  return profile.kind === 'subscription' && recovery.value[profile.id]?.action === 'key'
}
const INTERVALS = [
  { hours: 0, get label() { return tr('不自动更新') } },
  { hours: 6, get label() { return tr('每 6 小时') } },
  { hours: 12, get label() { return tr('每 12 小时') } },
  { hours: 24, get label() { return tr('每天') } },
  { hours: 72, get label() { return tr('每 3 天') } },
  { hours: 168, get label() { return tr('每周') } },
]

function clearEditTracking() {
  for (const key of EDIT_FIELD_ORDER) {
    delete fieldErrors[key]
    delete savedFields[key]
  }
  saveAttemptFailed.value = false
}

function isFieldDirty(key: EditFieldKey, base: ProfileItem | null = editing.value): boolean {
  if (!base) return false
  if (key === 'name') return cleanProfileName(form.value.name) !== base.name
  if (base.kind !== 'subscription') return false
  if (key === 'url') return form.value.url.trim() !== base.source
  if (key === 'interval') return form.value.interval !== base.interval_hours
  if (key === 'age') return Boolean(ageKey.value.trim()) || (ageClear.value && base.age_recipients.length > 0)
  if (key === 'userAgent') return form.value.userAgent.trim() !== base.user_agent
  if (key === 'auto') {
    const stored = autoOptionsOf(base)
    // Hiding depends on the automatic test, so it reads as off whenever the test is off.
    const autoHide = form.value.autoTest && form.value.autoHide
    return (
      form.value.autoTest !== stored.autoTest ||
      autoHide !== stored.autoHide ||
      (autoHide && form.value.hideThreshold !== stored.hideThreshold)
    )
  }
  return false
}

const editDirty = computed(() =>
  Boolean(editing.value) && EDIT_FIELD_ORDER.some((key) => isFieldDirty(key)),
)
const showSaveAndUpdate = computed(
  () =>
    editing.value?.kind === 'subscription' &&
    (isFieldDirty('url') || isFieldDirty('userAgent') || isFieldDirty('age')),
)

function editFieldStatus(key: EditFieldKey): 'saved' | 'failed' | 'pending' | null {
  if (!saveAttemptFailed.value) return null
  if (fieldErrors[key]) return 'failed'
  if (isFieldDirty(key)) return 'pending'
  if (savedFields[key]) return 'saved'
  return null
}

const partialSaveGroups = computed(() => {
  if (!saveAttemptFailed.value) return { saved: [] as string[], failed: [] as string[], pending: [] as string[] }
  const saved: string[] = []
  const failed: string[] = []
  const pending: string[] = []
  for (const key of EDIT_FIELD_ORDER) {
    const status = editFieldStatus(key)
    const label = EDIT_FIELD_LABELS.value[key]
    if (status === 'saved') saved.push(label)
    else if (status === 'failed') failed.push(label)
    else if (status === 'pending') pending.push(label)
  }
  return { saved, failed, pending }
})

function onEditFieldChange(key: EditFieldKey) {
  delete fieldErrors[key]
}

async function focusEditField(key: EditFieldKey) {
  if (key === 'age' || key === 'userAgent') {
    advancedOpen.value = true
    if (key === 'age' && !ageClear.value) ageEditing.value = true
  }
  await nextTick()
  let target: HTMLElement | null = null
  if (key === 'name') target = nameInput.value
  else if (key === 'url') target = urlInput.value
  else if (key === 'interval') {
    target = document.querySelector<HTMLElement>('[data-testid="profile-interval-field"] button')
  } else if (key === 'age') target = ageInput.value
  else if (key === 'userAgent') target = uaInput.value
  else if (key === 'auto') target = document.querySelector<HTMLElement>('[data-testid="profile-auto-test"]')
  target?.scrollIntoView?.({ block: 'nearest' })
  target?.focus({ preventScroll: true })
}

function openEdit(profile: ProfileItem, focusAge = false) {
  menuFor.value = null
  clearEditTracking()
  editingFallback.value = profile
  editingId.value = profile.id
  form.value = {
    name: profile.name,
    url: profile.source,
    userAgent: profile.user_agent,
    interval: profile.interval_hours,
    ...autoOptionsOf(profile),
  }
  ageKey.value = ''
  ageClear.value = false
  ageEditing.value = focusAge || profile.age_recipients.length === 0
  ageFocus.value = focusAge
  advancedOpen.value = focusAge || Boolean(profile.user_agent)
  sessionAgeSecretSaved.value = false
  initialNeedsAgeRefresh.value = ageFailure(profile) || !(profile.has_content ?? !!profile.last_success_ms)
}

function closeEdit() {
  if (savingEdit.value) return
  editingId.value = null
  editingFallback.value = null
  clearEditTracking()
}

const editGuard = useUnsavedGuard(store, {
  dirty: () => editDirty.value,
  busy: () => savingEdit.value,
  discard: closeEdit,
})

function requestEditClose() {
  if (editGuard.request()) closeEdit()
}

function changeAgeKey() {
  ageEditing.value = true
  ageClear.value = false
  delete fieldErrors.age
  void nextTick(() => ageInput.value?.focus())
}

async function saveEdit(updateAfter = false) {
  if (savingEdit.value) return
  const profile = editing.value
  if (!profile) return

  // Validate the whole form before submitting anything, including modified advanced options (R2).
  const preErrors: Partial<Record<EditFieldKey, string>> = {}
  if (!cleanProfileName(form.value.name)) {
    preErrors.name = tr('请填写配置名称')
  }
  if (profile.kind === 'subscription') {
    if (isFieldDirty('url', profile) || !form.value.url.trim()) {
      const urlErr = validateSubscriptionUrl(form.value.url)
      if (urlErr) preErrors.url = urlErr
    }
    if (isFieldDirty('age', profile) && !ageClear.value) {
      const ageErr = validateAgeInput(ageKey.value)
      if (ageErr) preErrors.age = ageErr
    }
    if (isFieldDirty('userAgent', profile)) {
      const uaErr = validateUserAgentInput(form.value.userAgent)
      if (uaErr) preErrors.userAgent = uaErr
    }
  }

  for (const key of EDIT_FIELD_ORDER) delete fieldErrors[key]
  const firstInvalid = EDIT_FIELD_ORDER.find((key) => Boolean(preErrors[key]))
  if (firstInvalid) {
    Object.assign(fieldErrors, preErrors)
    if (preErrors.age || preErrors.userAgent) advancedOpen.value = true
    await focusEditField(firstInvalid)
    return
  }

  const id = profile.id
  savingEdit.value = true
  try {
    if (isFieldDirty('name')) {
      const expectedName = cleanProfileName(form.value.name)
      const result = await store.rename(id, form.value.name)
      const after = result?.profiles.find((item) => item.id === id)
      if (!result || result.input_error || after?.name !== expectedName) {
        fieldErrors.name = result?.input_error || store.lastRunError.value || tr('名称未能保存')
        saveAttemptFailed.value = true
        await focusEditField('name')
        return
      }
      savedFields.name = true
    }

    if (profile.kind === 'subscription' && isFieldDirty('url')) {
      const expectedUrl = form.value.url.trim()
      const result = await store.setSource(id, form.value.url)
      const after = result?.profiles.find((item) => item.id === id)
      if (!result || result.input_error || after?.source !== expectedUrl) {
        fieldErrors.url = result?.input_error || store.lastRunError.value || tr('订阅链接未能保存')
        saveAttemptFailed.value = true
        await focusEditField('url')
        return
      }
      savedFields.url = true
    }

    if (profile.kind === 'subscription' && isFieldDirty('interval')) {
      const expectedHours = Math.min(form.value.interval, 24 * 30)
      const result = await store.setInterval(id, form.value.interval)
      const after = result?.profiles.find((item) => item.id === id)
      if (!result || result.input_error || after?.interval_hours !== expectedHours) {
        fieldErrors.interval = result?.input_error || store.lastRunError.value || tr('自动更新间隔未能保存')
        saveAttemptFailed.value = true
        await focusEditField('interval')
        return
      }
      savedFields.interval = true
    }

    if (profile.kind === 'subscription' && isFieldDirty('age')) {
      const clearing = ageClear.value
      const result = await store.setAgeKey(id, clearing ? '' : ageKey.value)
      if (!result || result.input_error) {
        fieldErrors.age = result?.input_error || store.lastRunError.value || tr('age 私钥未能保存')
        saveAttemptFailed.value = true
        advancedOpen.value = true
        await focusEditField('age')
        return
      }
      savedFields.age = true
      if (clearing) {
        ageClear.value = false
        ageKey.value = ''
        ageEditing.value = true
      } else {
        sessionAgeSecretSaved.value = true
        ageKey.value = ''
        ageClear.value = false
        ageEditing.value = false
      }
    }

    if (profile.kind === 'subscription' && isFieldDirty('userAgent')) {
      const expectedUa = form.value.userAgent.trim()
      const result = await store.setUserAgent(id, form.value.userAgent)
      const after = result?.profiles.find((item) => item.id === id)
      if (!result || result.input_error || after?.user_agent !== expectedUa) {
        fieldErrors.userAgent = result?.input_error || store.lastRunError.value || tr('User-Agent 未能保存')
        saveAttemptFailed.value = true
        advancedOpen.value = true
        await focusEditField('userAgent')
        return
      }
      savedFields.userAgent = true
    }

    if (profile.kind === 'subscription' && isFieldDirty('auto')) {
      const autoTest = form.value.autoTest
      const autoHide = autoTest && form.value.autoHide
      const threshold = autoHide ? form.value.hideThreshold : autoOptionsOf(profile).hideThreshold
      const result = await store.setProfileAutoOptions(id, autoTest, autoHide, threshold)
      const after = result?.profiles.find((item) => item.id === id)
      if (!result || result.input_error || !after || Boolean(after.auto_test) !== autoTest || Boolean(after.auto_hide_timeouts) !== autoHide) {
        fieldErrors.auto = result?.input_error || store.lastRunError.value || tr('自动测速选项未能保存')
        saveAttemptFailed.value = true
        await focusEditField('auto')
        return
      }
      savedFields.auto = true
    }

    const needAgeRefresh = sessionAgeSecretSaved.value && initialNeedsAgeRefresh.value
    editGuard.keep()
    editingId.value = null
    editingFallback.value = null
    clearEditTracking()
    // A new key or explicit save-and-update triggers an immediate subscription refresh.
    if (needAgeRefresh) {
      store.toast(tr('已保存，正在用新私钥更新订阅'), 'success')
      void store.update(id)
      return
    }
    if (updateAfter && profile.kind === 'subscription') {
      store.toast(tr('已保存，正在更新订阅'), 'success')
      void store.update(id)
      return
    }
    store.toast(tr('已保存'), 'success')
  } finally {
    savingEdit.value = false
    if (
      saveAttemptFailed.value &&
      (editFieldStatus('age') === 'failed' ||
        editFieldStatus('age') === 'pending' ||
        editFieldStatus('userAgent') === 'failed' ||
        editFieldStatus('userAgent') === 'pending')
    ) {
      advancedOpen.value = true
    }
  }
}

// YAML editors
interface YamlDraft {
  profile: ProfileItem
  mode: 'content' | 'override'
  text: string
  dirty: boolean
  /** Override only: YAML merge or a `main(config)` script. */
  language: OverrideLanguage
}

const OVERRIDE_LANGUAGES: { id: OverrideLanguage; label: string }[] = [
  { id: 'yaml', label: 'YAML' },
  { id: 'javascript', label: 'JavaScript' },
]
const TEMPLATES = computed<Record<OverrideLanguage, string>>(() => ({
  yaml: yamlTemplate(),
  javascript: scriptTemplate(),
}))

const yaml = ref<YamlDraft | null>(null)
const syntaxOpen = ref(false)
const languageSwitch = ref<OverrideLanguage | null>(null)
const preview = ref<(OverridePreview & { error: string | null }) | null>(null)
const previewBaseYaml = ref<string | null>(null)
const previewForText = ref<string | null>(null)
const previewMode = ref<'diff' | 'full'>('diff')
const previewing = ref(false)
// Full override pipeline preview (R4): raw -> global -> profile -> inline -> visual rules
const fullPipelinePreview = ref<FullOverridePreview | null>(null)
const fullPipelineError = ref<string | null>(null)
const fullPipelineLoading = ref(false)
const fullPipelineForText = ref<string | null>(null)
const fullPipelineStage = ref<string>('')
const fullPipelineViewMode = ref<'diff' | 'full'>('full')
const savingYaml = ref(false)
const yamlError = ref<string | null>(null)
const editorErrorRef = ref<HTMLElement | null>(null)
const yamlGuard = useUnsavedGuard(store, {
  dirty: () => Boolean(yaml.value?.dirty),
  busy: () => savingYaml.value,
  discard: () => { yaml.value = null },
})
const editorRef = ref<InstanceType<typeof YamlEditor> | null>(null)

const PREVIEW_MODES: { id: 'diff' | 'full'; label: string }[] = [
  { id: 'diff', get label() { return tr('差异') } },
  { id: 'full', get label() { return tr('完整 YAML') } },
]

const previewStale = computed(() =>
  Boolean(preview.value && yaml.value && previewForText.value !== null && previewForText.value !== yaml.value.text),
)

const fullPipelineStale = computed(() =>
  Boolean(
    (fullPipelinePreview.value || fullPipelineError.value) &&
      yaml.value &&
      fullPipelineForText.value !== null &&
      fullPipelineForText.value !== yaml.value.text,
  ),
)

const activePipelineStageIndex = computed(() => {
  const stages = fullPipelinePreview.value?.stages ?? []
  if (!stages.length) return -1
  const found = stages.findIndex((s) => s.stage === fullPipelineStage.value)
  return found >= 0 ? found : stages.length - 1
})

const activePipelineStage = computed(() => {
  const stages = fullPipelinePreview.value?.stages ?? []
  const idx = activePipelineStageIndex.value
  return idx >= 0 ? stages[idx] ?? null : null
})

const previousPipelineStage = computed(() => {
  const stages = fullPipelinePreview.value?.stages ?? []
  const idx = activePipelineStageIndex.value
  return idx > 0 ? stages[idx - 1] ?? null : null
})

const canDiffPipelineStage = computed(() =>
  Boolean(
    activePipelineStage.value &&
      previousPipelineStage.value &&
      !activePipelineStage.value.truncated &&
      !previousPipelineStage.value.truncated,
  ),
)

const activePipelineDiff = computed(() => {
  if (!canDiffPipelineStage.value || !activePipelineStage.value || !previousPipelineStage.value) return null
  return computeLineDiff(previousPipelineStage.value.yaml_preview, activePipelineStage.value.yaml_preview)
})

const previewDiff = computed(() => {
  if (!preview.value || preview.value.error || previewBaseYaml.value == null) return null
  return computeLineDiff(previewBaseYaml.value, preview.value.yaml)
})

async function openYaml(profile: ProfileItem, mode: 'content' | 'override') {
  menuFor.value = null
  yamlError.value = null
  yamlGuard.keep()
  const text = mode === 'content' ? await store.backend.content(profile.id) : profile.override_text
  preview.value = null
  previewBaseYaml.value = null
  previewForText.value = null
  previewMode.value = 'diff'
  fullPipelinePreview.value = null
  fullPipelineError.value = null
  fullPipelineForText.value = null
  fullPipelineStage.value = ''
  fullPipelineViewMode.value = 'full'
  syntaxOpen.value = false
  yaml.value = { profile, mode, text, dirty: false, language: overrideLanguage(text) }
}

/** Another page (system proxy bypass or Home error banner) opens or appends to the 覆写 editor. */
async function consumeOverrideRequest(request: { id: string; append: string } | null) {
  if (!request) return
  store.overrideRequest.value = null
  const profile = snap.value.profiles.find((item) => item.id === request.id)
  if (!profile) return
  await openYaml(profile, 'override')
  if (!request.append) return
  const draft = yaml.value
  if (!draft) return
  if (draft.language === 'javascript') {
    yamlError.value = tr('当前覆写是脚本，请在 main 中用 config.rules.unshift(...) 加入这些规则：\n') + request.append
    return
  }
  const merged = mergeOverrideAppend(draft.text, request.append)
  if (!merged.changed) {
    store.toast(tr('该规则已在覆写列表中'), 'info')
    return
  }
  draft.text = merged.text
  draft.dirty = true
}

watch(
  () => store.overrideRequest.value,
  (request) => {
    if (request) void consumeOverrideRequest(request)
  },
  { immediate: true },
)

/** Switching form keeps work: an empty or untouched template is swapped silently, anything else asks first. */
function chooseLanguage(next: OverrideLanguage) {
  const draft = yaml.value
  if (!draft || draft.language === next) return
  const text = draft.text.trim()
  if (!text || text === TEMPLATES.value[draft.language].trim()) {
    applyLanguage(next)
    return
  }
  languageSwitch.value = next
}

function applyLanguage(next: OverrideLanguage) {
  const draft = yaml.value
  languageSwitch.value = null
  if (!draft) return
  draft.language = next
  draft.text = TEMPLATES.value[next]
  draft.dirty = true
  preview.value = null
  fullPipelinePreview.value = null
  fullPipelineError.value = null
  void nextTick(() => editorRef.value?.focus())
}

function insertTemplate() {
  const draft = yaml.value
  if (!draft) return
  draft.text = TEMPLATES.value[draft.language]
  draft.dirty = true
  void nextTick(() => editorRef.value?.focus())
}

/** Run the unsaved 覆写 against the profile and show the merged result (and script logs). */
async function runPreview() {
  const draft = yaml.value
  if (!draft || previewing.value) return
  const submittedText = draft.text
  fullPipelinePreview.value = null
  fullPipelineError.value = null
  previewing.value = true
  try {
    const [result, baseContent] = await Promise.all([
      store.backend.previewOverride(draft.profile.id, submittedText),
      previewBaseYaml.value != null
        ? Promise.resolve(previewBaseYaml.value)
        : store.backend.content(draft.profile.id).catch(() => null),
    ])
    if (yaml.value === draft) {
      previewBaseYaml.value = baseContent
      previewForText.value = submittedText
      preview.value = { ...result, error: null }
      if (baseContent == null) previewMode.value = 'full'
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    if (yaml.value === draft) {
      previewForText.value = submittedText
      preview.value = { yaml: '', logs: [], error: message }
    }
  } finally {
    previewing.value = false
  }
}

/** Run read-only full override pipeline preview across all layers (R4). */
async function runFullPipelinePreview() {
  const draft = yaml.value
  if (!draft || fullPipelineLoading.value) return
  const submittedText = draft.text
  preview.value = null
  fullPipelineLoading.value = true
  fullPipelineError.value = null
  try {
    const result = await store.previewFullOverridePipeline(draft.profile.id, submittedText)
    if (yaml.value === draft) {
      fullPipelinePreview.value = result
      fullPipelineForText.value = submittedText
      const preferred =
        result.error_stage ||
        result.stages[result.stages.length - 1]?.stage ||
        ''
      fullPipelineStage.value = preferred
      fullPipelineViewMode.value = 'full'
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    if (yaml.value === draft) {
      fullPipelinePreview.value = null
      fullPipelineForText.value = submittedText
      fullPipelineError.value = message
    }
  } finally {
    fullPipelineLoading.value = false
  }
}

async function copyFullPipelineYaml() {
  const text = activePipelineStage.value?.yaml_preview || fullPipelinePreview.value?.final_yaml
  if (!text) return
  await store.copyText(text, tr('已复制预览结果'))
}

async function copyPreviewYaml() {
  if (!preview.value?.yaml) return
  await store.copyText(preview.value.yaml, tr('已复制预览结果'))
}

const yamlLines = computed(() => (yaml.value ? yaml.value.text.split('\n').length : 0))

function onYamlInput(text: string) {
  if (!yaml.value) return
  yaml.value.text = text
  yaml.value.dirty = true
  // Pasting or typing `function main(` turns the draft into a script without a mode click.
  if (yaml.value.mode === 'override' && overrideLanguage(text) === 'javascript') yaml.value.language = 'javascript'
}

/** Names the override can point at: the groups and nodes of the profile it applies to. */
const knownNames = computed(() => {
  if (!yaml.value?.profile.current) return {}
  return store.catalogNames.value
})

function requestYamlClose() {
  if (yamlGuard.request()) yaml.value = null
}

/** The editor keeps its own caret and history (R27). */
async function keepEditing() {
  yamlGuard.keep()
  await nextTick()
  editorRef.value?.focus()
}

// Effective config lives in the app-wide viewer; the editor link opens its YAML tab.
function openEffective(tab?: 'overview' | 'yaml') {
  menuFor.value = null
  store.openConfig(tab)
}

async function saveYaml() {
  if (!yaml.value || savingYaml.value) return
  const { profile, mode, text } = yaml.value
  yamlError.value = null
  savingYaml.value = true
  try {
    if (mode === 'content') {
      const result = await store.saveContent(profile.id, text)
      const reason = result ? result.input_error : store.lastRunError.value ?? tr('配置没有保存')
      if (reason) {
        yamlError.value = reason
        await nextTick()
        editorErrorRef.value?.scrollIntoView?.({ block: 'nearest' })
        return
      }
      yaml.value = null
      return
    }
    const result = await store.saveOverride(profile.id, text)
    const after = result?.profiles.find((item) => item.id === profile.id)
    const reason = result ? after?.override_error ?? null : store.lastRunError.value ?? tr('覆写没有保存')
    if (reason) {
      yamlError.value = reason
      await nextTick()
      editorErrorRef.value?.scrollIntoView?.({ block: 'nearest' })
      return
    }
    if (!after?.current) {
      yaml.value = null
      store.toast(tr('覆写已保存，启用该配置时生效'), 'success')
      return
    }
    // Keep the editor open (and its undo stack intact) until applying the override succeeds.
    const applied = await store.applyOverride(profile.id)
    const failure = applied?.profiles.find((item) => item.id === profile.id)
    const applyErr = !applied
      ? store.lastRunError.value ?? tr('覆写应用失败')
      : failure?.override_error || failure?.failure || null
    if (applyErr) {
      yamlError.value = applyErr
      await nextTick()
      editorErrorRef.value?.scrollIntoView?.({ block: 'nearest' })
      return
    }
    yaml.value = null
    store.toast(tr('覆写已保存并生效'), 'success')
  } finally {
    savingYaml.value = false
  }
}

// Delete
const removing = ref<ProfileItem | null>(null)
async function confirmRemove() {
  const profile = removing.value
  if (!profile) return
  await store.remove(profile.id)
  removing.value = null
}

async function copyLink(profile: ProfileItem) {
  menuFor.value = null
  await store.copyText(profile.source, tr('订阅链接已复制'))
}

function updating(profile: ProfileItem): boolean {
  return Boolean(store.busy[profile.kind === 'composite' ? `composite:resync:${profile.id}` : `update:${profile.id}`])
}

function updateLabel(profile: ProfileItem): string {
  return profile.kind === 'composite' ? tr('重新合成') : tr('更新订阅')
}

function updateOne(profile: ProfileItem) {
  if (profile.kind === 'composite') void store.resyncCompositeProfile(profile.id)
  else void store.update(profile.id)
}

function activate(profile: ProfileItem) {
  if (profile.current || store.busy[`enable:${profile.id}`]) return
  void store.enable(profile.id)
}

function onCardClick(profile: ProfileItem) {
  if (typeof window !== 'undefined' && window.getSelection?.()?.toString().trim()) return
  activate(profile)
}

const ctxMenu = ref<{ x: number; y: number; profile: ProfileItem } | null>(null)

function openProfileContextMenu(event: MouseEvent, profile: ProfileItem) {
  if (
    props.compact ||
    store.isAndroid.value ||
    store.isIos.value ||
    (typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true)
  ) {
    return
  }
  event.preventDefault()
  menuFor.value = null
  ctxMenu.value = { x: event.clientX, y: event.clientY, profile }
}

// A background change (WebDAV sync, another window) can remove the profile while its menu is open.
// Runs before the render, so the menu never reads a profile that is gone.
watch(
  () => snap.value.profiles,
  (profiles) => {
    const id = ctxMenu.value?.profile.id
    if (id && !profiles.some((item) => item.id === id)) ctxMenu.value = null
  },
)

function onProfileContextSelect(item: MenuItem) {
  const profile = ctxMenu.value?.profile
  ctxMenu.value = null
  if (!profile) return
  selectMenuItem(profile, item)
}

const refreshBannerDismissed = ref(false)
const visualRuleWarningDismissed = ref(false)
watch(
  () => store.busy.refreshAll,
  (busy) => {
    if (busy) refreshBannerDismissed.value = false
  },
  { immediate: true },
)
watch(
  () => store.visualRuleWarnings.value.length,
  (count) => {
    if (count > 0) visualRuleWarningDismissed.value = false
  },
)

function onProfilesWindowFocus() {
  if (activeTab.value === 'subscriptions' && !hasOpenModal()) {
    void checkClipboardOnce()
  }
}

function onProfilesVisibilityChange() {
  if (
    typeof document !== 'undefined' &&
    document.visibilityState === 'visible' &&
    activeTab.value === 'subscriptions' &&
    !hasOpenModal()
  ) {
    void checkClipboardOnce()
  }
}

function onProfilesKeydown(event: KeyboardEvent) {
  if (
    event.key !== '/' ||
    event.ctrlKey ||
    event.metaKey ||
    event.altKey ||
    event.isComposing ||
    event.repeat ||
    event.defaultPrevented ||
    activeTab.value !== 'subscriptions' ||
    profilesEmpty.value ||
    hasOpenOverlay() ||
    hasOpenModal() ||
    isEditableElement(event.target)
  ) {
    return
  }
  event.preventDefault()
  searchExpanded.value = true
  void nextTick(() => {
    const input = document.querySelector<HTMLInputElement>('.page.profiles [data-page-search]')
    input?.focus({ preventScroll: true })
    input?.select?.()
  })
}

/** An empty field that only `/` brought up goes away again. */
function onHeaderFocusout(event: FocusEvent) {
  if ((event.target as HTMLElement).matches('[data-page-search]') && !profileQuery.value.trim()) searchExpanded.value = false
}

function onHeaderEsc(event: KeyboardEvent) {
  const target = event.target as HTMLElement
  if (target.matches('[data-page-search]') && !profileQuery.value.trim()) target.blur()
}

onMounted(() => {
  window.addEventListener('keydown', onProfilesKeydown, true)
  window.addEventListener('paste', onPagePaste)
  window.addEventListener('focus', onProfilesWindowFocus)
  document.addEventListener('visibilitychange', onProfilesVisibilityChange)
  const request = takeProfileEdit(store)
  if (request) {
    const profile = snap.value.profiles.find((item) => item.id === request.id)
    if (profile) openEdit(profile, request.focusAge)
  } else {
    void checkClipboardOnce()
  }
})

onBeforeUnmount(() => {
  clipboardSeq += 1
  qrShareSeq += 1
  window.removeEventListener('keydown', onProfilesKeydown, true)
  window.removeEventListener('paste', onPagePaste)
  window.removeEventListener('focus', onProfilesWindowFocus)
  document.removeEventListener('visibilitychange', onProfilesVisibilityChange)
})

/** The page banner reports progress and results; the entry only says that a run is on. */
const updateAllLabel = computed(() => {
  const progress = store.refreshProgress.value
  if (store.busy.refreshAll) return tr('正在更新 {0}/{1}', { 0: Math.min(progress.done + 1, Math.max(progress.total, 1)), 1: progress.total })
  return tr('全部更新')
})
/** A phone header has room for the figures only; the banner below says the rest. */
const updateAllText = computed(() => {
  if (!props.compact || !store.busy.refreshAll) return updateAllLabel.value
  const { done, total } = store.refreshProgress.value
  return `${done}/${total}`
})

const failedSubscriptionIds = computed(() =>
  snap.value.profiles
    .filter((item) => item.kind === 'subscription' && store.profileUpdates[item.id]?.state === 'failure')
    .map((item) => item.id),
)

const refreshProgressPct = computed(() => {
  const { done, total } = store.refreshProgress.value
  if (total <= 0) return 0
  return Math.min(100, Math.round((done / total) * 100))
})

const refreshBannerFailedCount = computed(() =>
  store.busy.refreshAll
    ? store.refreshProgress.value.failed
    : Math.min(store.refreshProgress.value.failed, failedSubscriptionIds.value.length),
)

const refreshSucceededCount = computed(() =>
  Math.max(0, store.refreshProgress.value.done - refreshBannerFailedCount.value),
)

const showRefreshBanner = computed(() => {
  const { done, total } = store.refreshProgress.value
  if (activeTab.value !== 'subscriptions' || total <= 0) return false
  if (store.busy.refreshAll) return true
  return !refreshBannerDismissed.value && done >= total
})

type TopBannerKind = 'qr-error' | 'refresh' | 'visual-rule-warnings' | 'clipboard'
const activeTopBanner = computed<TopBannerKind | null>(() => {
  if (qrError.value) return 'qr-error'
  if (showRefreshBanner.value) return 'refresh'
  if (store.visualRuleWarnings.value.length > 0 && !visualRuleWarningDismissed.value) {
    return 'visual-rule-warnings'
  }
  if (clipboardCandidate.value) return 'clipboard'
  return null
})

// Last in setup: an immediate request (palette or Rules → this page) touches refs declared all over this script.
watch(
  () => store.profilesActionRequest.value,
  (request) => {
    if (request) consumeProfilesAction(request)
  },
  { immediate: true },
)
</script>

<template>
  <div
    class="page profiles"
    :class="{ 'drop-active': pageDragging }"
    @dragover="onPageDragOver"
    @dragleave="onPageDragLeave"
    @drop.prevent="onPageDrop"
    @paste="onPagePaste"
  >
    <Teleport to="body">
      <div v-if="pageDragging" class="drop-banner" aria-hidden="true">
        <Icon name="download" :size="16" />
        <span>{{ tr('释放即可导入 YAML 配置文件') }}</span>
      </div>
    </Teleport>
    <PageHeader
      :title="tr('配置')"
      :tabs="tabs"
      :tab="activeTab"
      :tabs-label="tr('配置视图切换')"
      panel-id="profiles-panel"
      v-bind="header.searchProps.value"
      @update:tab="switchTab($event as ProfilesTab)"
      @focusout="onHeaderFocusout"
      @keydown.esc="onHeaderEsc"
    >
      <template v-if="activeTab === 'subscriptions' && showTypeFilter" #tools>
        <div ref="typeFilterAnchor" class="menu-anchor" @keydown.esc.stop.prevent="typeFilterOpen = false">
          <button
            type="button"
            class="btn ghost sm profiles-filter-btn"
            :class="{ active: profileTypeFilter !== 'all' }"
            :title="tr('按类型筛选')"
            :aria-label="`${tr('按类型筛选')} · ${profileTypeOptions.find((option) => option.id === profileTypeFilter)?.label}`"
            aria-haspopup="menu"
            :aria-expanded="typeFilterOpen"
            data-testid="profile-type-filter"
            @click="typeFilterOpen = !typeFilterOpen"
          >
            <Icon v-if="compact && profileTypeFilter === 'all'" name="sliders" :size="18" />
            <template v-else>{{ typeFilterLabel }}</template>
          </button>
          <Menu
            :open="typeFilterOpen"
            :items="typeFilterItems"
            :label="tr('按类型筛选')"
            :anchor="typeFilterAnchor"
            @select="selectTypeFilter"
            @close="typeFilterOpen = false"
          />
        </div>
      </template>
      <template #actions>
        <div :ref="(el) => { header.actions.value = el as HTMLElement | null }" class="tab-actions" />
        <template v-if="activeTab === 'subscriptions'">
          <button
            v-if="subscriptions > 0"
            type="button"
            class="btn ghost sm"
            :disabled="Boolean(store.busy.refreshAll)"
            :aria-busy="Boolean(store.busy.refreshAll) || undefined"
            :aria-label="updateAllLabel"
            data-testid="update-all-profiles"
            @click="store.refreshAll()"
          >
            <span v-if="store.busy.refreshAll" class="spinner xs" aria-hidden="true" />
            {{ updateAllText }}
          </button>
          <div class="menu-anchor" @keydown.esc.stop.prevent="moreMenuOpen = false">
            <button
              type="button"
              class="icon-btn menu-trigger profiles-more-btn"
              :title="profilesMoreLabel"
              :aria-label="profilesMoreLabel"
              :aria-busy="qrBusy || undefined"
              aria-haspopup="menu"
              :aria-expanded="moreMenuOpen"
              data-testid="profiles-more-trigger"
              @click="moreMenuOpen = !moreMenuOpen"
            >
              <span v-if="qrBusy" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="more" :size="16" />
              <span
                v-if="profilesAttentionCount > 0"
                class="menu-trigger-badge mono warn"
                data-testid="profiles-more-badge"
                aria-hidden="true"
              >{{ profilesAttentionCount }}</span>
            </button>
            <Menu
              :open="moreMenuOpen"
              :items="profilesMoreItems"
              :label="tr('更多操作')"
              @select="onProfilesMoreSelect"
              @close="moreMenuOpen = false"
            />
          </div>
          <button
            v-if="!profilesEmpty"
            type="button"
            class="btn primary sm"
            :class="{ 'profiles-icon-action': compact }"
            data-testid="add-profile"
            :title="compact ? tr('添加') : undefined"
            :aria-label="compact ? tr('添加') : undefined"
            @click="store.adding.value = true"
          >
            <Icon name="plus" :size="compact ? 18 : 15" /><template v-if="!compact"> {{ tr('添加') }} </template>
          </button>
        </template>
      </template>
    </PageHeader>
    <div id="profiles-panel" class="tab-panel" role="tabpanel" :aria-labelledby="`profiles-panel-tab-${activeTab}`">
    <p v-if="activeTab === 'subscriptions' && !profilesEmpty && !store.current.value" class="muted small profiles-note">
      {{ store.customProfileActive.value ? t('customNodes.standaloneActive') : tr('同一时间启用一份') }}
    </p>

    <template v-if="activeTab === 'subscriptions'">

    <div
      v-if="activeTopBanner === 'qr-error'"
      class="banner danger small profiles-qr-error"
      role="alert"
      data-testid="profiles-qr-error"
    >
      <Icon name="alert" :size="15" />
      <span class="grow">{{ qrError }}</span>
      <button
        type="button"
        class="icon-btn sm"
        :aria-label="tr('关闭')"
        :title="tr('关闭')"
        data-testid="profiles-qr-error-dismiss"
        @click="qrError = null"
      >
        <Icon name="x" :size="14" />
      </button>
    </div>

    <div
      v-else-if="activeTopBanner === 'refresh'"
      class="profiles-refresh-banner"
      :class="{
        running: store.busy.refreshAll,
        warn: !store.busy.refreshAll && refreshBannerFailedCount > 0,
        ok: !store.busy.refreshAll && refreshBannerFailedCount === 0,
      }"
      role="status"
      aria-live="polite"
      data-testid="profiles-refresh-banner"
    >
      <div class="profiles-refresh-row">
        <div class="profiles-refresh-main grow min0">
          <span v-if="store.busy.refreshAll" class="spinner xs" aria-hidden="true" />
          <Icon
            v-else
            :name="refreshBannerFailedCount > 0 ? 'alert' : 'check'"
            :size="15"
            aria-hidden="true"
          />
          <span class="profiles-refresh-text small">
            <template v-if="store.busy.refreshAll">
              {{ tr('已更新') }}
              <span class="mono">{{ store.refreshProgress.value.done }}/{{ store.refreshProgress.value.total }}</span>
              <template v-if="store.refreshProgress.value.failed > 0">
                · {{ tr('{0} 个更新失败', { 0: store.refreshProgress.value.failed }) }}
              </template>
            </template>
            <template v-else-if="refreshBannerFailedCount > 0">
              {{
                tr('更新完成：{0}/{1}，{2} 个订阅失败', {
                  0: refreshSucceededCount,
                  1: store.refreshProgress.value.total,
                  2: refreshBannerFailedCount,
                })
              }}
            </template>
            <template v-else>
              {{ tr('全部订阅已更新') }} ·
              {{ tr('已完成 {0}/{1}', { 0: refreshSucceededCount, 1: store.refreshProgress.value.total }) }}
            </template>
          </span>
        </div>
        <div v-if="!store.busy.refreshAll" class="profiles-refresh-actions">
          <button
            v-if="failedSubscriptionIds.length"
            type="button"
            class="btn ghost sm danger-text"
            data-testid="refresh-banner-retry"
            @click="store.refreshAll(failedSubscriptionIds)"
          >
            <Icon name="refresh" :size="14" />
            {{ tr('重试失败') }}
          </button>
          <button
            type="button"
            class="icon-btn sm"
            :aria-label="tr('关闭')"
            :title="tr('关闭')"
            data-testid="refresh-banner-dismiss"
            @click="refreshBannerDismissed = true"
          >
            <Icon name="x" :size="14" />
          </button>
        </div>
      </div>
      <div
        v-if="store.busy.refreshAll"
        class="profiles-refresh-track"
        role="progressbar"
        aria-valuemin="0"
        aria-valuemax="100"
        :aria-valuenow="refreshProgressPct"
        data-testid="profiles-refresh-progress"
      >
        <span class="profiles-refresh-fill" :style="{ width: `${refreshProgressPct}%` }" />
      </div>
    </div>

    <div
      v-else-if="activeTopBanner === 'visual-rule-warnings'"
      class="banner warn small profiles-vr-warning"
      role="status"
      data-testid="profiles-visual-rule-warnings"
    >
      <Icon name="alert" :size="15" />
      <span class="grow">
        {{ tr('有 {0} 条可视化分流规则的目标在当前配置中不存在，已改用 DIRECT。', { 0: store.visualRuleWarnings.value.length }) }}
      </span>
      <button type="button" class="btn ghost sm" @click="openVisualRules()">
        {{ tr('查看规则') }}
      </button>
      <button
        type="button"
        class="icon-btn sm"
        :aria-label="tr('关闭')"
        :title="tr('关闭')"
        data-testid="profiles-vr-warning-dismiss"
        @click="visualRuleWarningDismissed = true"
      >
        <Icon name="x" :size="14" />
      </button>
    </div>

    <div
      v-else-if="activeTopBanner === 'clipboard' && clipboardCandidate"
      class="profiles-clipboard-banner"
      role="status"
      data-testid="profiles-clipboard-banner"
    >
      <div class="profiles-clipboard-main min0">
        <Icon name="clipboard" :size="15" />
        <div class="profiles-clipboard-text min0">
          <strong class="small">{{ clipboardBannerLabel }}</strong>
          <span class="muted small mono ellipsis" data-testid="profiles-clipboard-preview">{{ clipboardCandidate.preview }}</span>
        </div>
      </div>
      <div class="profiles-clipboard-actions">
        <button
          type="button"
          class="btn tonal sm"
          :disabled="clipboardImporting || store.busy.add"
          data-testid="profiles-clipboard-import"
          @click="importClipboardCandidate"
        >
          {{ tr('一键导入') }}
        </button>
        <button
          type="button"
          class="btn ghost sm"
          data-testid="profiles-clipboard-dismiss"
          @click="dismissClipboardBanner"
        >
          {{ tr('忽略') }}
        </button>
      </div>
    </div>

    <EmptyState
      v-if="profilesEmpty"
      variant="no-data"
      icon="layers"
      :title="tr('还没有配置')"
      :description="tr('添加机场订阅链接，或导入本地 Clash / Mihomo 配置文件。')"
    >
      <template #action>
        <button type="button" class="btn primary sm" data-testid="add-profile" @click="store.adding.value = true"><Icon name="plus" :size="15" /> {{ tr('添加配置') }}</button>
      </template>
    </EmptyState>
    <EmptyState
      v-else-if="snap.profiles.length && !filteredProfiles.length"
      compact
      variant="no-match"
      :title="tr('没有匹配的配置')"
      :description="tr('换一个名称或域名关键词试试。')"
      data-testid="profiles-no-match"
    >
      <template #action>
        <button type="button" class="btn ghost sm" data-testid="clear-profile-filter" @click="profileQuery = ''; profileTypeFilter = 'all'">{{ tr('清空筛选') }}</button>
      </template>
    </EmptyState>

    <template v-else>
    <GroupedList v-for="group in profileGroups" :key="group.id" :title="group.title" :data-testid="`profiles-${group.id}`">
      <article
        v-for="{ profile, status, updatedLabel, boundOverrides, hasHeaderQuota, hasInfoQuota } in group.rows"
        :key="profile.id"
        class="profile"
        :class="[
          {
            current: profile.current,
            busy: store.busy[`enable:${profile.id}`],
            dragging: draggingProfileId === profile.id,
          },
          dragOverProfileId === profile.id ? dropClass : '',
        ]"
        :draggable="reorderableIds.includes(profile.id)"
        :data-profile="profile.id"
        :aria-labelledby="'profile-name-' + profile.id"
        :aria-current="profile.current ? 'true' : undefined"
        :aria-busy="store.busy[`enable:${profile.id}`] || undefined"
        @click="onCardClick(profile)"
        @contextmenu="openProfileContextMenu($event, profile)"
        @dragstart="onProfileDragStart($event, profile.id)"
        @dragover="onProfileDragOver($event, profile.id)"
        @drop="onProfileDrop($event, profile.id)"
        @dragend="onProfileDragEnd"
      >
        <template v-if="profile.current">
          <header class="profile-head">
            <div class="profile-name">
              <strong :id="'profile-name-' + profile.id" :title="profile.name">{{ profile.name }}</strong>
              <span class="profile-active-tag">{{ tr('使用中') }}</span>
              <span
                v-if="status"
                class="profile-status"
                :data-status="status.id"
                :data-update-state="status.id"
                aria-live="polite"
                data-testid="profile-status"
              >{{ status.label }}</span>
            </div>
            <div class="profile-actions">
              <button
                v-if="!compact && profile.kind !== 'local'"
                type="button"
                class="icon-btn sm"
                :title="updateLabel(profile)"
                :aria-label="updateLabel(profile)"
                :aria-describedby="'profile-name-' + profile.id"
                :aria-busy="updating(profile) || undefined"
                :disabled="updating(profile)"
                :data-testid="profile.kind === 'composite' ? `resync-composite-${profile.id}` : undefined"
                @click.stop="updateOne(profile)"
              >
                <span v-if="updating(profile)" class="spinner sm" aria-hidden="true" />
                <Icon v-else name="refresh" :size="15" />
              </button>
              <div class="menu-anchor" @click.stop @keydown.esc.stop.prevent="closeProfileMenu(true)">
                <button
                  type="button"
                  class="icon-btn"
                  :aria-label="tr('更多操作')"
                  aria-haspopup="menu"
                  :aria-expanded="menuFor === profile.id"
                  :aria-describedby="'profile-name-' + profile.id"
                  :data-menu-trigger="profile.id"
                  @click="menuFor = menuFor === profile.id ? null : profile.id"
                >
                  <Icon name="more" />
                </button>
                <Menu
                  :open="menuFor === profile.id"
                  :items="menuItems(profile)"
                  :info="profileInfo(profile)"
                  :label="tr('配置操作')"
                  @select="(item) => selectMenuItem(profile, item)"
                  @close="closeProfileMenu(false)"
                />
              </div>
            </div>
          </header>
          <p class="profile-meta">
            <span class="profile-source ellipsis" data-testid="profile-source">{{ profileSubtitle(profile) }}</span>
            <span v-if="profile.proxy_count" data-testid="profile-node-count">{{ tr('{0} 个节点', { 0: profile.proxy_count }) }}</span>
            <span data-testid="profile-updated">{{ updatedLabel }}</span>
            <button
              v-if="boundOverrides > 0"
              type="button"
              class="link-btn profile-override-link"
              data-testid="profile-override-count"
              :title="tr('管理覆写')"
              @click.stop="openOverrideLibrary(profile.id)"
            >{{ boundOverrides === 1 ? tr('1 项覆写') : tr('{0} 项覆写', { 0: boundOverrides }) }}</button>
          </p>
          <SubscriptionUsage v-if="hasHeaderQuota" :profile="profile" quota-notice />
          <div
            v-else-if="hasInfoQuota && activeInfoQuotaView"
            class="usage profile-info-usage"
            data-testid="profile-info-quota"
          >
            <div
              v-if="activeInfoQuotaView.percent != null"
              class="usage-bar"
              role="progressbar"
              :aria-label="tr('订阅流量用量')"
              aria-valuemin="0"
              aria-valuemax="100"
              :aria-valuenow="Math.round(activeInfoQuotaView.percent)"
            >
              <span
                :style="{ width: `${activeInfoQuotaView.percent > 0 ? Math.max(activeInfoQuotaView.percent, 1.5) : 0}%` }"
                :class="{ danger: activeInfoQuotaView.danger, warn: activeInfoQuotaView.warn }"
              />
            </div>
            <div class="usage-text">
              <span v-if="activeInfoQuotaView.info.usage" class="mono">
                <strong>{{ activeInfoQuotaView.info.usage.used }}</strong> / {{ activeInfoQuotaView.info.usage.total }}
              </span>
              <span v-else-if="activeInfoQuotaView.info.remaining" class="mono">
                {{ tr('剩余 {0}', { 0: activeInfoQuotaView.info.remaining.value }) }}
              </span>
              <span v-else>{{ tr('不限流量') }}</span>
              <span
                v-if="activeInfoQuotaView.notice"
                :class="(activeInfoQuotaView.percent ?? 0) >= 98 ? 'text-error' : 'text-warn'"
                data-testid="profile-quota-low"
              >{{ activeInfoQuotaView.notice }}</span>
              <span
                v-if="activeInfoQuotaView.expiry"
                :class="{
                  'text-error': activeInfoQuotaView.expiry.state === 'expired',
                  'text-warn': activeInfoQuotaView.expiry.state === 'expiring',
                }"
                :data-status="activeInfoQuotaView.expiry.state"
                :title="activeInfoQuotaView.expiry.date"
                data-testid="profile-expiry"
              >{{ activeInfoQuotaView.expiry.text }}</span>
              <span v-else-if="activeInfoQuotaView.resetText && !activeInfoQuotaView.notice">
                {{ activeInfoQuotaView.resetText }}
              </span>
            </div>
          </div>
        </template>
        <ListRow v-else :title="profile.name" clickable :disabled="store.busy[`enable:${profile.id}`]">
          <template #subtitle>
            <SubscriptionUsage v-if="compact && hasHeaderQuota" :profile="profile" quota-notice near-expiry plain />
            <span class="profile-row-meta">
              <span class="profile-source" data-testid="profile-source">{{ profileSubtitle(profile) }}</span>
              <template v-if="profile.proxy_count">
                <span class="profile-meta-sep" aria-hidden="true">·</span>
                <span data-testid="profile-node-count">{{ tr('{0} 个节点', { 0: profile.proxy_count }) }}</span>
              </template>
              <span class="profile-meta-sep" aria-hidden="true">·</span>
              <span data-testid="profile-updated">{{ updatedLabel }}</span>
            </span>
          </template>
          <template v-if="status || (!compact && hasHeaderQuota)" #value>
            <span
              v-if="status"
              class="profile-status"
              :data-status="status.id"
              :data-update-state="status.id"
              aria-live="polite"
              data-testid="profile-status"
            >{{ status.label }}</span>
            <SubscriptionUsage v-if="!compact && hasHeaderQuota" :profile="profile" quota-notice near-expiry plain />
          </template>
          <template v-if="!compact" #reveal>
            <span class="profile-switch-hint" data-testid="profile-switch-hint" aria-hidden="true">{{ tr('启用') }}</span>
            <button
              v-if="!compact && profile.kind !== 'local'"
              type="button"
              class="icon-btn sm"
              :title="updateLabel(profile)"
              :aria-label="updateLabel(profile)"
              :aria-describedby="'profile-name-' + profile.id"
              :aria-busy="updating(profile) || undefined"
              :disabled="updating(profile)"
              :data-testid="profile.kind === 'composite' ? `resync-composite-${profile.id}` : undefined"
              @click.stop="updateOne(profile)"
            >
              <span v-if="updating(profile)" class="spinner sm" aria-hidden="true" />
              <Icon v-else name="refresh" :size="15" />
            </button>
          </template>
          <template #actions>
            <span v-if="store.busy[`enable:${profile.id}`]" role="status">
              <span class="spinner xs" aria-hidden="true" />
              <span class="sr-only">{{ tr('正在启用') }}</span>
            </span>
            <div class="menu-anchor" @click.stop @keydown.esc.stop.prevent="closeProfileMenu(true)">
              <button
                type="button"
                class="icon-btn"
                :aria-label="tr('更多操作')"
                aria-haspopup="menu"
                :aria-expanded="menuFor === profile.id"
                :aria-describedby="'profile-name-' + profile.id"
                :data-menu-trigger="profile.id"
                @click="menuFor = menuFor === profile.id ? null : profile.id"
              >
                <Icon name="more" />
              </button>
              <Menu
                :open="menuFor === profile.id"
                :items="menuItems(profile)"
                :info="profileInfo(profile)"
                :label="tr('配置操作')"
                @select="(item) => selectMenuItem(profile, item)"
                @close="closeProfileMenu(false)"
              />
            </div>
          </template>
        </ListRow>

        <p
          v-if="profile.kind === 'composite' && profile.composite?.missing_members?.length"
          class="small profile-notice warn"
          role="status"
          data-testid="composite-missing-members"
        >
          <Icon name="alert" :size="13" />
          <span class="grow min0">{{ tr('部分成员配置已删除或缺失：{0}', { 0: profile.composite.missing_members.join('、') }) }}</span>
          <button
            type="button"
            class="btn ghost sm"
            :data-testid="`edit-composite-missing-${profile.id}`"
            @click.stop="openCompositeEditor(profile)"
          >{{ tr('编辑组合源') }}</button>
        </p>
        <p
          v-if="recovery[profile.id]?.reason && store.profileUpdates[profile.id]?.state !== 'updating'"
          class="small profile-notice"
          :data-update-state="store.profileUpdates[profile.id]?.state === 'failure' ? 'failure' : undefined"
          role="alert"
        >
          <Icon name="alert" :size="13" />
          <span class="grow min0">
            <strong v-if="profile.kind === 'subscription'" data-testid="profile-status" data-status="failed">{{ tr('更新失败') }}</strong>
            {{ tr(recovery[profile.id]!.reason!) }}
            <span v-if="profile.kind === 'subscription'" class="profile-notice-note">{{ recovery[profile.id]!.version }}</span>
          </span>
          <button
            v-if="!(profile.override_error && recovery[profile.id]?.action === 'override')"
            type="button"
            class="btn ghost sm"
            :data-testid="recoveryTestId(profile.id)"
            :disabled="store.busy[`update:${profile.id}`]"
            @click.stop="recover(profile)"
          >
            {{ recoveryLabel(profile) }}
          </button>
        </p>
        <p v-if="profile.override_error" class="small profile-notice" role="alert">
          <Icon name="alert" :size="13" />
          <span class="grow min0">
            <strong data-status="override">{{ tr('覆写有误') }}</strong>
            {{ profile.override_error }}
          </span>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="override-fix"
            @click.stop="openYaml(profile, 'override')"
          > {{ tr('修改覆写') }} </button>
        </p>
      </article>
    </GroupedList>
    </template>

    </template>

    <OverrideLibraryModal
      v-else-if="activeTab === 'overrides'"
      embedded
      :open="activeTab === 'overrides'"
      :profile-id="overrideLibraryProfileId"
      :compact="compact"
    />

    <ResourcesView v-else-if="activeTab === 'providers'" scope="proxy" :compact="compact" />

    <CustomNodesPanel
      v-else
      :compact="compact"
      @open-import="openCustomImport"
      @open-add="openCustomAdd"
      @open-edit="openCustomEdit"
      @open-rules="landingRulesOpen = true"
    />
    </div>

    <Modal
      :open="Boolean(editing)"
      :title="tr('编辑配置信息')"
      detent="medium"
      :before-close="() => editGuard.request()"
      :initial-focus="ageFocus ? () => ageInput : undefined"
      @close="closeEdit"
    >
      <form v-if="editing" id="profile-edit-form" class="pf-form" novalidate @submit.prevent="saveEdit()">
        <div
          v-if="saveAttemptFailed && (partialSaveGroups.saved.length || partialSaveGroups.pending.length)"
          class="banner warn small edit-save-summary"
          role="status"
          aria-live="polite"
          data-testid="edit-save-summary"
        >
          <Icon name="alert" :size="15" />
          <div class="grow edit-save-summary-body">
            <span v-if="partialSaveGroups.saved.length">{{ tr('已保存：') }}{{ partialSaveGroups.saved.join('、') }}</span>
            <span v-if="partialSaveGroups.failed.length">{{ tr('保存失败：') }}{{ partialSaveGroups.failed.join('、') }}</span>
            <span v-if="partialSaveGroups.pending.length">{{ tr('待保存：') }}{{ partialSaveGroups.pending.join('、') }}</span>
            <span class="muted">{{ tr('修正后再次点击保存，将仅提交尚未保存的修改。') }}</span>
          </div>
        </div>

        <section class="pf-group" data-testid="profile-edit-basic">
          <div class="pf-card">
            <label class="pf-field">
              <span class="pf-label-row">
                <span class="pf-label">{{ tr('名称') }}</span>
                <span v-if="editFieldStatus('name') === 'saved'" class="plain-tag" data-testid="field-state-name"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
                <span v-else-if="editFieldStatus('name') === 'failed'" class="tag danger sm" data-testid="field-state-name"><Icon name="alert" :size="11" />{{ tr('保存失败') }}</span>
                <span v-else-if="editFieldStatus('name') === 'pending'" class="tag warn sm" data-testid="field-state-name"><Icon name="clock" :size="11" />{{ tr('待保存') }}</span>
              </span>
              <input
                ref="nameInput"
                v-model="form.name"
                class="pf-input"
                type="text"
                maxlength="80"
                data-testid="profile-edit-name"
                :aria-invalid="fieldErrors.name ? 'true' : undefined"
                :aria-describedby="fieldErrors.name ? 'edit-name-error' : undefined"
                @input="onEditFieldChange('name')"
              />
              <p v-if="fieldErrors.name" id="edit-name-error" class="field-error pf-error" role="alert" data-testid="field-error-name">
                <Icon name="alert" :size="13" />
                <span>{{ fieldErrors.name }}</span>
              </p>
            </label>
            <label v-if="editing.kind === 'subscription'" class="pf-field">
              <span class="pf-label-row">
                <span class="pf-label">{{ tr('订阅链接') }}</span>
                <span v-if="editFieldStatus('url') === 'saved'" class="plain-tag" data-testid="field-state-url"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
                <span v-else-if="editFieldStatus('url') === 'failed'" class="tag danger sm" data-testid="field-state-url"><Icon name="alert" :size="11" />{{ tr('保存失败') }}</span>
                <span v-else-if="editFieldStatus('url') === 'pending'" class="tag warn sm" data-testid="field-state-url"><Icon name="clock" :size="11" />{{ tr('待保存') }}</span>
              </span>
              <input
                ref="urlInput"
                v-model="form.url"
                class="pf-input mono"
                type="url"
                spellcheck="false"
                data-testid="profile-edit-url"
                :aria-invalid="fieldErrors.url ? 'true' : undefined"
                :aria-describedby="fieldErrors.url ? 'edit-url-error' : undefined"
                @input="onEditFieldChange('url')"
              />
              <p v-if="fieldErrors.url" id="edit-url-error" class="field-error pf-error" role="alert" data-testid="field-error-url">
                <Icon name="alert" :size="13" />
                <span>{{ fieldErrors.url }}</span>
              </p>
            </label>
          </div>
          <p v-if="editing.kind === 'local'" class="pf-help">{{ tr('本地配置不会自动更新，内容可在「编辑配置文件」中修改。') }}</p>
        </section>
        <template v-if="editing.kind === 'subscription'">
          <section class="pf-group" data-testid="profile-edit-update">
            <h3 class="pf-group-title">{{ tr('更新') }}</h3>
            <div class="pf-card">
              <div class="pf-row" data-testid="profile-interval-field">
                <span class="pf-row-text">
                  <span class="pf-row-title">{{ tr('自动更新') }}</span>
                  <span v-if="editFieldStatus('interval') === 'saved'" class="plain-tag" data-testid="field-state-interval"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
                  <span v-else-if="editFieldStatus('interval') === 'failed'" class="tag danger sm" data-testid="field-state-interval"><Icon name="alert" :size="11" />{{ tr('保存失败') }}</span>
                  <span v-else-if="editFieldStatus('interval') === 'pending'" class="tag warn sm" data-testid="field-state-interval"><Icon name="clock" :size="11" />{{ tr('待保存') }}</span>
                </span>
                <SelectField
                  :model-value="form.interval"
                  :options="INTERVALS.map((option) => ({ value: option.hours, label: option.label }))"
                  :sheet="compact"
                  :label="tr('自动更新')"
                  class="field-select pf-select"
                  @update:model-value="(value) => { form.interval = Number(value); onEditFieldChange('interval') }"
                />
              </div>
              <!-- Subscription auto test and timeout hiding (R6); both default off. -->
              <div class="pf-row" data-testid="profile-auto-field">
                <span class="pf-row-text">
                  <span class="pf-row-title">
                    {{ tr('更新后自动测速') }}
                    <span v-if="editFieldStatus('auto') === 'saved'" class="plain-tag" data-testid="field-state-auto"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
                    <span v-else-if="editFieldStatus('auto') === 'failed'" class="tag danger sm" data-testid="field-state-auto"><Icon name="alert" :size="11" />{{ tr('保存失败') }}</span>
                    <span v-else-if="editFieldStatus('auto') === 'pending'" class="tag warn sm" data-testid="field-state-auto"><Icon name="clock" :size="11" />{{ tr('待保存') }}</span>
                  </span>
                  <span class="pf-row-desc">{{ tr('正在使用这个订阅时测速一次，未连接时跳过') }}</span>
                </span>
                <Toggle
                  :model-value="form.autoTest"
                  :label="tr('更新后自动测速')"
                  data-testid="profile-auto-test"
                  @update:model-value="(on) => { form.autoTest = on; onEditFieldChange('auto') }"
                />
              </div>
              <div class="pf-row sub" :class="{ off: !form.autoTest }">
                <span class="pf-row-text">
                  <span class="pf-row-title">{{ tr('隐藏连续超时的节点') }}</span>
                  <span class="pf-row-desc">
                    {{ form.autoTest ? tr('只在代理页隐藏，可随时恢复；当前选中的节点不会隐藏') : tr('需先开启自动测速') }}
                  </span>
                </span>
                <Toggle
                  :model-value="form.autoTest && form.autoHide"
                  :disabled="!form.autoTest"
                  :label="tr('自动隐藏连续超时节点')"
                  data-testid="profile-auto-hide"
                  @update:model-value="(on) => { form.autoHide = on; onEditFieldChange('auto') }"
                />
              </div>
              <div v-if="form.autoTest && form.autoHide" class="pf-row sub" data-testid="profile-hide-threshold-row">
                <span class="pf-row-text">
                  <span class="pf-row-title">{{ tr('连续超时次数') }}</span>
                </span>
                <SelectField
                  :model-value="form.hideThreshold"
                  :options="HIDE_THRESHOLDS.map((value) => ({ value, label: tr('{0} 次', { 0: value }) }))"
                  :sheet="compact"
                  :label="tr('连续超时次数')"
                  class="field-select pf-select"
                  data-testid="profile-hide-threshold"
                  @update:model-value="(value) => { form.hideThreshold = Number(value); onEditFieldChange('auto') }"
                />
              </div>
            </div>
            <p v-if="fieldErrors.interval" id="edit-interval-error" class="field-error pf-error" role="alert" data-testid="field-error-interval">
              <Icon name="alert" :size="13" />
              <span>{{ fieldErrors.interval }}</span>
            </p>
            <p v-if="fieldErrors.auto" class="field-error pf-error" role="alert" data-testid="field-error-auto">
              <Icon name="alert" :size="13" />
              <span>{{ fieldErrors.auto }}</span>
            </p>
          </section>
          <details class="pf-group pf-fold" data-testid="profile-advanced" :open="advancedOpen || undefined" @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open">
            <summary class="pf-group-title pf-fold-summary">
              <Icon name="chevron-right" :size="13" class="pf-fold-chevron" />
              <span class="grow">{{ tr('高级') }}</span>
              <span v-if="editing.age_recipients.length && !ageClear" class="plain-tag">{{ tr('已配置私钥') }}</span>
              <span v-if="form.userAgent.trim()" class="plain-tag">{{ tr('已自定义 UA') }}</span>
            </summary>
            <div class="pf-card">
              <div class="pf-field age-field" data-testid="age-field">
                <span class="pf-label-row">
                  <span class="pf-label">{{ tr('age 私钥') }}</span>
                  <span v-if="editFieldStatus('age') === 'saved'" class="plain-tag" data-testid="field-state-age"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
                  <span v-else-if="editFieldStatus('age') === 'failed'" class="tag danger sm" data-testid="field-state-age"><Icon name="alert" :size="11" />{{ tr('保存失败') }}</span>
                  <span v-else-if="editFieldStatus('age') === 'pending'" class="tag warn sm" data-testid="field-state-age"><Icon name="clock" :size="11" />{{ tr('待保存') }}</span>
                </span>
                <div v-if="editing.age_recipients.length && !ageEditing" class="age-status" :class="{ clearing: ageClear }" data-testid="age-status">
                  <Icon :name="ageClear ? 'trash' : 'shield'" :size="15" />
                  <span class="grow min0">
                    <template v-if="ageClear">{{ tr('保存后将清除私钥，加密订阅将无法更新') }}</template>
                    <template v-else> {{ tr('已配置') }} {{ editing.age_recipients.length }} {{ tr('个 ·') }} <span class="mono" :title="editing.age_recipients.join('\n')">{{ editing.age_recipients.map(shortKey).join('、') }}</span>
                    </template>
                  </span>
                  <template v-if="ageClear">
                    <button type="button" class="btn ghost sm" data-testid="age-undo-clear" @click="ageClear = false; onEditFieldChange('age')">{{ tr('撤销') }}</button>
                  </template>
                  <template v-else>
                    <button type="button" class="btn ghost sm" data-testid="age-change" @click="changeAgeKey">{{ tr('更换') }}</button>
                    <button type="button" class="btn ghost sm danger-text" data-testid="age-clear" @click="ageClear = true; onEditFieldChange('age')">{{ tr('清除') }}</button>
                  </template>
                </div>
                <template v-else>
                  <textarea
                    ref="ageInput"
                    v-model="ageKey"
                    class="age-input pf-input mono"
                    rows="2"
                    spellcheck="false"
                    autocomplete="off"
                    autocapitalize="off"
                    :placeholder="tr('AGE-SECRET-KEY-1…  订阅内容经 age 加密时填写，可多行')"
                    :aria-invalid="ageErrorMessage ? 'true' : undefined"
                    :aria-describedby="ageErrorMessage ? 'edit-age-error age-help' : 'age-help'"
                    data-testid="age-input"
                    @input="onEditFieldChange('age')"
                  />
                  <button
                    v-if="editing.age_recipients.length"
                    type="button"
                    class="btn ghost sm age-cancel"
                    @click="ageEditing = false; ageKey = ''; onEditFieldChange('age')"
                  > {{ tr('保留原私钥') }} </button>
                </template>
                <p
                  v-if="ageErrorMessage"
                  id="edit-age-error"
                  class="field-error pf-error"
                  role="alert"
                  :data-testid="ageHint ? 'age-hint' : 'field-error-age'"
                >
                  <Icon name="alert" :size="13" />
                  <span>{{ ageErrorMessage }}</span>
                </p>
                <p id="age-help" class="pf-help">{{ tr('私钥只保存在本机，用于在更新时解密订阅；界面只显示对应的公钥。') }}</p>
              </div>
              <label class="pf-field">
                <span class="pf-label-row">
                  <span class="pf-label">User-Agent</span>
                  <span v-if="editFieldStatus('userAgent') === 'saved'" class="plain-tag" data-testid="field-state-userAgent"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
                  <span v-else-if="editFieldStatus('userAgent') === 'failed'" class="tag danger sm" data-testid="field-state-userAgent"><Icon name="alert" :size="11" />{{ tr('保存失败') }}</span>
                  <span v-else-if="editFieldStatus('userAgent') === 'pending'" class="tag warn sm" data-testid="field-state-userAgent"><Icon name="clock" :size="11" />{{ tr('待保存') }}</span>
                </span>
                <input
                  ref="uaInput"
                  v-model="form.userAgent"
                  class="pf-input mono"
                  type="text"
                  maxlength="256"
                  :placeholder="inheritedUserAgent"
                  spellcheck="false"
                  autocomplete="off"
                  data-testid="profile-user-agent"
                  :aria-invalid="fieldErrors.userAgent ? 'true' : undefined"
                  :aria-describedby="fieldErrors.userAgent ? 'edit-ua-error profile-user-agent-help' : 'profile-user-agent-help'"
                  @input="onEditFieldChange('userAgent')"
                />
                <p v-if="fieldErrors.userAgent" id="edit-ua-error" class="field-error pf-error" role="alert" data-testid="field-error-userAgent">
                  <Icon name="alert" :size="13" />
                  <span>{{ fieldErrors.userAgent }}</span>
                </p>
                <p id="profile-user-agent-help" class="pf-help">{{ tr('留空使用默认值，下次更新订阅时生效。') }}</p>
              </label>
            </div>
          </details>
        </template>
        <button type="submit" hidden aria-hidden="true" tabindex="-1" />
      </form>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="savingEdit" @click="requestEditClose">{{ tr('取消') }}</button>
        <button
          v-if="showSaveAndUpdate"
          type="button"
          class="btn ghost"
          :disabled="savingEdit"
          data-testid="save-and-update-profile"
          @click="saveEdit(true)"
        >
          <Icon name="refresh" :size="14" />
          {{ tr('保存并更新') }}
        </button>
        <button
          type="submit"
          form="profile-edit-form"
          class="btn primary"
          :aria-disabled="savingEdit || undefined"
          :aria-busy="savingEdit || undefined"
          data-testid="save-profile-edit"
          @click.prevent="saveEdit(false)"
        >
          <span v-if="savingEdit" class="spinner xs" aria-hidden="true" />
          {{ savingEdit ? tr('保存中') : tr('保存') }}
        </button>
      </template>
    </Modal>

    <Modal
      :open="Boolean(yaml)"
      wide
      detent="tall"
      :title="yaml ? (yaml.mode === 'content' ? tr('编辑 · {0}', { 0: yaml.profile.name }) : tr('覆写 · {0}', { 0: yaml.profile.name })) : ''"
      :subtitle="yaml ? (yaml.mode === 'content'
        ? (yaml.profile.kind === 'subscription' ? tr('订阅更新时会覆盖这里的修改；长期修改请使用覆写') : tr('保存后立即替换这份配置'))
        : yaml.language === 'yaml'
          ? tr('以 YAML 深度合并到配置之上，订阅更新后依然保留')
          : tr('用 JavaScript 的 main(config) 修改配置并返回，订阅更新后依然保留')) : ''"
      :before-close="() => yamlGuard.request()"
      @close="yaml = null"
    >
      <template v-if="yaml">
        <div v-if="yaml.mode === 'override'" class="override-bar">
        <Segmented
          :model-value="yaml.language"
          :options="OVERRIDE_LANGUAGES"
          size="sm"
          :label="tr('覆写类型')"
          data-testid="override-language"
          @update:model-value="chooseLanguage"
        />
        <button
          type="button"
          class="btn ghost sm"
          :aria-expanded="syntaxOpen"
          data-testid="override-syntax"
          @click="syntaxOpen = !syntaxOpen"
        >
          <Icon name="info" :size="14" />{{ tr('语法') }} </button>
        <button v-if="!yaml.text.trim()" type="button" class="btn ghost sm" data-testid="override-template" @click="insertTemplate">
          <Icon name="plus" :size="14" />{{ tr('插入示例') }} </button>
        <span class="grow" />
        <button
          type="button"
          class="btn ghost sm"
          :disabled="fullPipelineLoading"
          data-testid="override-full-pipeline-preview"
          @click="runFullPipelinePreview"
        >
          <span v-if="fullPipelineLoading" class="spinner xs" /><Icon v-else name="layers" :size="14" />{{ tr('全链路预览') }}
        </button>
        <button
          type="button"
          class="btn sm"
          :disabled="previewing || !yaml.text.trim()"
          data-testid="override-preview"
          @click="runPreview"
        >
          <span v-if="previewing" class="spinner xs" /><Icon v-else name="play" :size="14" />{{ tr('预览结果') }} </button>
      </div>
      <div v-if="yaml.mode === 'override' && syntaxOpen" class="override-syntax small" data-testid="override-syntax-help">
        <template v-if="yaml.language === 'yaml'">
          <dl>
            <div><dt><code>{{ tr('key: 值') }}</code></dt><dd>{{ tr('深度合并：对象逐层合并，列表与其他值直接替换') }}</dd></div>
            <div><dt><code>+rules:</code></dt><dd>{{ tr('插入到原列表最前面（规则优先匹配）') }}</dd></div>
            <div><dt><code>rules+:</code></dt><dd>{{ tr('追加到原列表末尾') }}</dd></div>
            <div><dt><code>dns!:</code></dt><dd>{{ tr('整体替换该对象，不与原配置合并') }}</dd></div>
            <div><dt><code>&lt;+.a.com&gt;:</code></dt><dd>{{ tr('键名本身以 + 开头或结尾时用尖括号包裹，也可写') }} <code>+&lt;+.a.com&gt;</code></dd></div>
            <div><dt><code>prepend-rules:</code></dt><dd>{{ tr('兼容 Clash Verge 写法（rules / proxies / proxy-groups 的 prepend- 与 append-）') }}</dd></div>
          </dl>
        </template>
        <template v-else>
          <dl>
            <div><dt><code>main(config, profileName)</code></dt><dd>{{ tr('入口函数，修改 config 后返回；未返回时沿用修改后的 config') }}</dd></div>
            <div><dt><code>console.log()</code></dt><dd>{{ tr('输出显示在“预览结果”中') }}</dd></div>
            <div><dt>{{ tr('运行环境') }}</dt><dd>{{ tr('独立沙箱，没有网络、文件与定时器；超过 10 秒自动中止') }}</dd></div>
            <div><dt>{{ tr('补全') }}</dt><dd>{{ tr('输入') }} <code>config.</code> {{ tr('列出配置项，Ctrl+Space 列出常用片段，Tab 接受并跳到下一处') }}</dd></div>
          </dl>
        </template>
      </div>
      <YamlEditor
        ref="editorRef"
        class="editor"
        :class="{ 'with-preview': preview || fullPipelinePreview || fullPipelineError }"
        :model-value="yaml.text"
        :names="knownNames"
        :override="yaml.mode === 'override'"
        :language="yaml.mode === 'override' ? yaml.language : 'yaml'"
        :label="yaml.mode === 'content' ? tr('配置文件') : tr('覆写')"
        :placeholder="yaml.mode === 'override'
          ? (yaml.language === 'yaml' ? tr('# 只写需要改的部分，例如：\n+rules:\n  - DOMAIN-SUFFIX,corp.example,DIRECT') : '// function main(config) { … return config }')
          : ''"
        :aria-invalid="yamlError ? 'true' : undefined"
        @update:model-value="onYamlInput"
        @save="saveYaml"
      />
      <section v-if="preview" class="override-preview" data-testid="override-preview-panel" aria-live="polite">
        <header>
          <strong class="small">{{ preview.error ? tr('无法应用') : tr('合并结果') }}</strong>
          <span v-if="previewStale" class="tag warn sm" data-testid="override-preview-stale">{{ tr('预览已过期') }}</span>
          <span v-else-if="!preview.error" class="muted small">{{ tr('保存前的预览，不影响当前连接') }}</span>
          <span class="grow" />
          <button
            v-if="previewStale"
            type="button"
            class="btn ghost xs"
            :disabled="previewing"
            data-testid="override-preview-refresh"
            @click="runPreview"
          >
            <Icon name="refresh" :size="13" />{{ tr('刷新') }}
          </button>
          <Segmented
            v-if="!preview.error && previewBaseYaml != null"
            v-model="previewMode"
            :options="PREVIEW_MODES"
            size="sm"
            :label="tr('预览视图')"
            data-testid="override-preview-mode"
          />
          <button
            v-if="!preview.error && preview.yaml"
            type="button"
            class="btn ghost xs"
            data-testid="override-preview-copy"
            @click="copyPreviewYaml"
          >
            <Icon name="copy" :size="13" />{{ tr('复制') }}
          </button>
          <button type="button" class="icon-btn sm" :title="tr('关闭预览')" :aria-label="tr('关闭预览')" @click="preview = null">
            <Icon name="x" :size="14" />
          </button>
        </header>
        <p v-if="preview.error" class="field-error small" role="alert"><Icon name="alert" :size="13" /> {{ tr(preview.error) }}</p>
        <RuleTargetWarnings :warnings="preview.rule_warnings" />
        <ul v-if="preview.steps?.length" class="preview-steps-list" data-testid="override-preview-steps">
          <li v-for="(step, idx) in preview.steps" :key="`${step.source_id}-${idx}`" class="preview-step-row small">
            <div class="preview-step-head">
              <strong>{{ step.name }}</strong>
              <span class="plain-tag mono">{{ step.kind }}</span>
              <span v-if="step.skipped_reason" class="tag warn sm">{{ step.skipped_reason }}</span>
              <span v-if="step.error" class="tag danger sm">{{ step.error }}</span>
            </div>
            <ol v-if="step.logs.length" class="override-logs mono small">
              <li v-for="(line, lIdx) in step.logs" :key="lIdx">{{ line }}</li>
            </ol>
          </li>
        </ul>
        <ol v-else-if="preview.logs.length" class="override-logs mono small" :aria-label="tr('脚本输出')">
          <li v-for="(line, index) in preview.logs" :key="index">{{ line }}</li>
        </ol>
        <template v-if="!preview.error">
          <div v-if="previewMode === 'diff' && previewDiff" class="override-diff" data-testid="override-preview-diff">
            <div v-if="!previewDiff.lines.length" class="override-diff-empty muted small">
              {{ tr('合并结果与原配置一致，没有行级变更。') }}
            </div>
            <template v-else>
              <div class="override-diff-stats small mono">
                <span class="diff-stat-add">+{{ previewDiff.added }}</span>
                <span class="diff-stat-del">-{{ previewDiff.removed }}</span>
              </div>
              <pre class="override-diff-lines mono small"><div
                v-for="(line, idx) in previewDiff.lines"
                :key="idx"
                class="diff-line"
                :class="line.kind"
              ><span class="diff-sign" aria-hidden="true">{{ line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : line.kind === 'hunk' ? '⋮' : ' ' }}</span><span class="diff-text">{{ line.text }}</span></div></pre>
              <p v-if="previewDiff.truncated" class="muted small override-diff-truncated">
                {{ tr('差异较长，已截断显示；可切换至「完整 YAML」查看全部内容。') }}
              </p>
            </template>
          </div>
          <YamlEditor v-else class="editor preview-editor readonly" :model-value="preview.yaml" readonly :label="tr('合并结果')" />
        </template>
      </section>
      <section
        v-if="fullPipelinePreview || fullPipelineError"
        class="override-preview full-pipeline-preview"
        data-testid="full-pipeline-preview-panel"
        aria-live="polite"
      >
        <header>
          <strong class="small">{{ tr('完整生效链路预览') }}</strong>
          <span v-if="fullPipelineStale" class="tag warn sm" data-testid="full-pipeline-stale">{{ tr('预览已过期') }}</span>
          <span class="grow" />
          <button
            v-if="fullPipelineStale"
            type="button"
            class="btn ghost xs"
            :disabled="fullPipelineLoading"
            data-testid="full-pipeline-refresh"
            @click="runFullPipelinePreview"
          >
            <Icon name="refresh" :size="13" />{{ tr('刷新') }}
          </button>
          <Segmented
            v-if="canDiffPipelineStage"
            v-model="fullPipelineViewMode"
            :options="PREVIEW_MODES"
            size="sm"
            :label="tr('预览视图')"
            data-testid="full-pipeline-mode"
          />
          <button
            v-if="fullPipelinePreview"
            type="button"
            class="btn ghost xs"
            data-testid="full-pipeline-copy"
            @click="copyFullPipelineYaml"
          >
            <Icon name="copy" :size="13" />{{ tr('复制') }}
          </button>
          <button
            type="button"
            class="icon-btn sm"
            :title="tr('关闭预览')"
            :aria-label="tr('关闭预览')"
            @click="fullPipelinePreview = null; fullPipelineError = null"
          >
            <Icon name="x" :size="14" />
          </button>
        </header>
        <p v-if="fullPipelineError" class="field-error small" role="alert" data-testid="full-pipeline-error">
          <Icon name="alert" :size="13" /> {{ tr(fullPipelineError) }}
        </p>
        <template v-else-if="fullPipelinePreview">
          <RuleTargetWarnings :warnings="fullPipelinePreview.rule_warnings" />
          <div class="pipeline-stage-tabs" role="tablist" data-testid="pipeline-stage-tabs">
            <button
              v-for="stage in fullPipelinePreview.stages"
              :key="stage.stage"
              type="button"
              role="tab"
              class="pipeline-stage-tab"
              :class="{
                active: activePipelineStage?.stage === stage.stage,
                error: Boolean(stage.error),
              }"
              :aria-selected="activePipelineStage?.stage === stage.stage"
              :data-testid="`pipeline-stage-${stage.stage}`"
              @click="fullPipelineStage = stage.stage"
            >
              <span>{{ tr(stage.label) }}</span>
              <span v-if="stage.error" class="tag danger sm">{{ tr('阶段出错') }}</span>
              <span v-else-if="stage.added_lines || stage.removed_lines" class="mono pipeline-stage-delta">
                <template v-if="stage.added_lines">+{{ stage.added_lines }}</template>
                <template v-if="stage.removed_lines"> -{{ stage.removed_lines }}</template>
              </span>
            </button>
          </div>

          <div v-if="activePipelineStage" class="pipeline-stage-detail" data-testid="pipeline-stage-detail">
            <div class="pipeline-stage-meta small muted">
              <span class="mono">{{ activePipelineStage.counts.proxies }} {{ tr('节点') }}</span>
              <span class="mono">{{ activePipelineStage.counts.proxy_groups }} {{ tr('代理组') }}</span>
              <span class="mono">{{ activePipelineStage.counts.rules }} {{ tr('规则') }}</span>
              <span class="mono">{{ activePipelineStage.counts.lines }} {{ tr('行') }}</span>
              <span class="pipeline-keys">
                {{ tr('变更键') }}:
                <template v-if="activePipelineStage.changed_keys.length">
                  <span v-for="key in activePipelineStage.changed_keys" :key="key" class="plain-tag mono">{{ key }}</span>
                </template>
                <span v-else>{{ tr('无变更') }}</span>
              </span>
            </div>

            <p v-if="activePipelineStage.error" class="field-error small" role="alert">
              <Icon name="alert" :size="13" /> {{ tr(activePipelineStage.error) }}
            </p>

            <ul v-if="activePipelineStage.steps.length" class="preview-steps-list">
              <li v-for="(step, idx) in activePipelineStage.steps" :key="`${step.source_id}-${idx}`" class="preview-step-row small">
                <div class="preview-step-head">
                  <strong>{{ step.name }}</strong>
                  <span class="plain-tag mono">{{ step.kind }}</span>
                  <span v-if="step.skipped_reason" class="tag warn sm">{{ step.skipped_reason }}</span>
                  <span v-if="step.error" class="tag danger sm">{{ step.error }}</span>
                </div>
                <ol v-if="step.logs.length" class="override-logs mono small" :aria-label="tr('脚本日志')">
                  <li v-for="(line, lIdx) in step.logs" :key="lIdx">{{ line }}</li>
                </ol>
              </li>
            </ul>

            <p v-if="activePipelineStage.truncated" class="banner warn small" role="status" data-testid="pipeline-truncated-banner">
              <Icon name="alert" :size="13" />
              <span>{{ tr('当前预览已按上限截断（共 {0} 行）', { 0: activePipelineStage.total_lines }) }}</span>
            </p>

            <div v-if="fullPipelineViewMode === 'diff' && activePipelineDiff" class="override-diff" data-testid="pipeline-stage-diff">
              <div v-if="!activePipelineDiff.lines.length" class="override-diff-empty muted small">
                {{ tr('无变更') }}
              </div>
              <template v-else>
                <div class="override-diff-stats small mono">
                  <span class="diff-stat-add">+{{ activePipelineDiff.added }}</span>
                  <span class="diff-stat-del">-{{ activePipelineDiff.removed }}</span>
                </div>
                <pre class="override-diff-lines mono small"><div
                  v-for="(line, idx) in activePipelineDiff.lines"
                  :key="idx"
                  class="diff-line"
                  :class="line.kind"
                ><span class="diff-sign" aria-hidden="true">{{ line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : line.kind === 'hunk' ? '⋮' : ' ' }}</span><span class="diff-text">{{ line.text }}</span></div></pre>
              </template>
            </div>
            <pre v-else class="pipeline-yaml-code mono small" data-testid="pipeline-stage-yaml">{{ activePipelineStage.yaml_preview }}</pre>
          </div>
        </template>
      </section>
        <p v-if="yamlError" ref="editorErrorRef" class="field-error editor-error" role="alert">{{ tr(yamlError) }}</p>
      </template>
      <template #footer>
        <template v-if="yaml">
          <span class="muted small grow editor-meta">
            <span>{{ yamlLines }} {{ tr('行') }}{{ yaml.dirty ? tr(' · 未保存') : '' }}</span>
            <span class="editor-hint">{{ tr('· Ctrl+Space 补全 · Tab 接受 ·') }} {{ findShortcut }} {{ tr('查找 ·') }} {{ saveShortcut }} {{ tr('保存') }}</span>
            <template v-if="yaml.profile.current">
              <span aria-hidden="true">·</span>
              <button
                type="button"
                class="link-btn"
                data-testid="open-effective"
                @click="openEffective('yaml')"
              >{{ tr('查看生效配置') }}</button>
            </template>
          </span>
          <button type="button" class="btn ghost" data-testid="cancel-editor" @click="requestYamlClose">{{ tr('取消') }}</button>
          <button type="button" class="btn primary" :disabled="savingYaml || store.busy.content || store.busy.override" :aria-busy="savingYaml || undefined" @click="saveYaml">
            <span v-if="savingYaml" class="spinner xs" aria-hidden="true" />
            {{ yaml.mode === 'override' && yaml.profile.current ? tr('保存并生效') : tr('保存') }}
          </button>
        </template>
      </template>
    </Modal>

    <Modal
      :open="Boolean(languageSwitch)"
      :title="languageSwitch ? tr('切换为 {0} 覆写？', { 0: languageSwitch === 'javascript' ? 'JavaScript' : 'YAML' }) : ''"
      @close="languageSwitch = null"
    >
      <p>{{ tr('两种写法不能混用，切换后当前内容会被示例替换。需要保留的话，可以先复制出来。') }}</p>
      <template #footer>
        <button type="button" class="btn ghost" @click="languageSwitch = null">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" data-testid="confirm-language" @click="languageSwitch && applyLanguage(languageSwitch)">{{ tr('替换内容') }}</button>
      </template>
    </Modal>

    <UnsavedDialog
      :open="yamlGuard.asking.value"
      :message="tr('关闭后，这次对「{0}」的修改不会保存。', { 0: yaml?.profile.name ?? '' })"
      discard-test-id="discard-edits"
      @keep="keepEditing"
      @discard="yamlGuard.discard"
    />
    <UnsavedDialog
      :open="editGuard.asking.value"
      :message="tr('关闭后，这次对「{0}」的信息修改不会保存。', { 0: editing?.name ?? '' })"
      keep-test-id="keep-profile-edit"
      discard-test-id="discard-profile-edit"
      @keep="editGuard.keep"
      @discard="editGuard.discard"
    />
    <UnsavedDialog
      :open="compositeGuard.asking.value"
      :message="tr('关闭后，这次对「{0}」的修改不会保存。', { 0: compositeForm.name.trim() || tr('组合配置') })"
      keep-test-id="keep-composite"
      discard-test-id="discard-composite"
      @keep="compositeGuard.keep"
      @discard="compositeGuard.discard"
    />

    <Modal :open="Boolean(removing)" :title="tr('删除配置')" @close="removing = null">
      <div v-if="removing" class="stack-sm">
        <p>{{ tr('确定删除「') }}{{ removing.name }}{{ tr('」？此操作无法撤销。') }}</p>
        <div
          v-if="removing.current || removing.override_text.trim()"
          class="banner warn small"
          role="alert"
          data-testid="remove-profile-impact"
        >
          <Icon name="alert" :size="15" />
          <div class="grow stack-xs">
            <span v-if="removing.current">{{ tr('此配置正在使用中，删除后会停止当前配置并断开现有连接。') }}</span>
            <span v-if="removing.override_text.trim()">{{ tr('此配置包含自定义覆写内容，删除后覆写规则也会一并清除。') }}</span>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="removing = null">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" data-testid="confirm-remove-profile" @click="confirmRemove">{{ tr('删除') }}</button>
      </template>
    </Modal>

    <!-- Subscription QR share modal with credential risk confirmation & masking (R3) -->
    <Modal
      :open="Boolean(qrShareProfile)"
      :title="tr('分享订阅二维码')"
      :subtitle="qrShareProfile?.name ?? ''"
      @close="closeSubQrShare"
    >
      <div v-if="qrShareProfile" class="stack sub-qr-modal" data-testid="sub-qr-modal">
        <div class="banner warn small" role="alert" data-testid="sub-qr-warning">
          <Icon name="alert" :size="15" />
          <span>{{ tr('订阅链接包含个人凭据或令牌，请勿向他人公开或截图外传') }}</span>
        </div>

        <div v-if="qrShareConfirmed" class="sub-qr-canvas-wrap" data-testid="sub-qr-result">
          <div v-if="qrShareLoading" class="muted small">
            <span class="spinner xs" aria-hidden="true" /> {{ tr('正在加载') }}
          </div>
          <p v-else-if="qrShareError" class="field-error small" role="alert">
            <Icon name="alert" :size="14" /> {{ qrShareError }}
          </p>
          <QrPreview
            v-else-if="qrSharePath && qrShareSize > 0"
            :size="qrShareSize"
            :path="qrSharePath"
            :label="qrShareProfile.name"
            data-testid="sub-share-qr-svg"
          />
        </div>

        <div class="sub-qr-url">
          <p class="mono small" data-testid="sub-qr-url">
            <span class="sr-only">{{ tr('订阅链接') }}</span>
            {{ qrShareRevealUrl ? qrShareProfile.source : redactSecretUrl(qrShareProfile.source) }}
          </p>
          <button
            type="button"
            class="icon-btn"
            :aria-label="qrShareRevealUrl ? tr('隐藏敏感字段') : tr('显示敏感字段')"
            :title="qrShareRevealUrl ? tr('隐藏敏感字段') : tr('显示敏感字段')"
            :aria-pressed="qrShareRevealUrl"
            data-testid="sub-qr-toggle-secret"
            @click="qrShareRevealUrl = !qrShareRevealUrl"
          >
            <Icon :name="qrShareRevealUrl ? 'eye-off' : 'eye'" :size="16" />
          </button>
        </div>
      </div>
      <template #footer>
        <button
          v-if="qrShareProfile"
          type="button"
          class="btn"
          :class="qrShareConfirmed ? 'primary' : 'ghost'"
          data-testid="sub-qr-copy-link"
          @click="copyLink(qrShareProfile)"
        >
          {{ tr('复制链接') }}
        </button>
        <button
          v-if="!qrShareConfirmed"
          type="button"
          class="btn primary"
          data-testid="confirm-show-sub-qr"
          @click="confirmShowSubQr"
        >{{ tr('确认显示二维码') }}</button>
      </template>
    </Modal>

    <!-- Composite profile create/edit modal (R8) -->
    <Modal
      :open="compositeModalOpen"
      :title="compositeEditingId ? tr('编辑组合源') : tr('创建组合配置')"
      detent="medium"
      :before-close="() => compositeGuard.request()"
      @close="closeCompositeEditor"
    >
      <form id="composite-profile-form" class="pf-form" data-testid="composite-modal-form" novalidate @submit.prevent="saveCompositeModal">
        <div
          v-if="compositeMissingMembers.length"
          class="banner warn small"
          role="status"
          data-testid="composite-modal-missing"
        >
          <Icon name="alert" :size="15" />
          <span>{{ tr('部分成员配置已删除或缺失：{0}', { 0: compositeMissingMembers.join('、') }) }}</span>
        </div>

        <section class="pf-group">
          <div class="pf-card">
            <label class="pf-field">
              <span class="pf-label">{{ tr('名称') }}</span>
              <input
                v-model="compositeForm.name"
                type="text"
                class="pf-input"
                maxlength="80"
                :placeholder="tr('组合配置')"
                data-testid="composite-modal-name"
                @input="compositeModalError = null"
              />
            </label>
          </div>
        </section>

        <section class="pf-group">
          <h3 class="pf-group-title">{{ tr('选择成员配置') }}</h3>
          <div class="pf-card">
            <div class="pf-field">
              <div v-if="compositeMemberCandidates.length" class="composite-modal-members" data-testid="composite-modal-members">
                <label
                  v-for="item in compositeMemberCandidates"
                  :key="item.id"
                  class="composite-modal-member"
                >
                  <input
                    type="checkbox"
                    :checked="compositeForm.memberIds.includes(item.id)"
                    :data-testid="`composite-modal-member-${item.id}`"
                    @change="toggleCompositeFormMember(item.id)"
                  />
                  <span class="grow min0 ellipsis">{{ item.name }}</span>
                  <span class="muted small mono">{{ item.proxy_count }} {{ tr('节点') }}</span>
                </label>
              </div>
              <p v-else class="pf-help">{{ tr('还没有配置') }}</p>
            </div>
            <div class="pf-row">
              <span class="pf-row-text">
                <span class="pf-row-title">{{ tr('纳入启用的自建节点') }}</span>
              </span>
              <Toggle
                :model-value="compositeForm.includeCustomNodes"
                :label="tr('纳入启用的自建节点')"
                data-testid="composite-modal-custom"
                @update:model-value="(on) => { compositeForm.includeCustomNodes = on; compositeModalError = null }"
              />
            </div>
          </div>
        </section>

        <details class="pf-group pf-fold" data-testid="composite-modal-more" :open="compositeMoreOpen || undefined" @toggle="compositeMoreOpen = ($event.target as HTMLDetailsElement).open">
          <summary class="pf-group-title pf-fold-summary">
            <Icon name="chevron-right" :size="13" class="pf-fold-chevron" />
            <span class="grow">{{ tr('更多选项') }}</span>
          </summary>
          <div class="pf-card">
            <label class="pf-field">
              <span class="pf-label">{{ tr('包含关键词（逗号或换行分隔）') }}</span>
              <input
                v-model="compositeForm.includeKeywords"
                type="text"
                class="pf-input"
                placeholder="HK, JP, SG"
                spellcheck="false"
                data-testid="composite-modal-include"
                @input="compositeModalError = null"
              />
            </label>
            <label class="pf-field">
              <span class="pf-label">{{ tr('排除关键词（逗号或换行分隔）') }}</span>
              <input
                v-model="compositeForm.excludeKeywords"
                type="text"
                class="pf-input"
                placeholder="expire, traffic"
                spellcheck="false"
                data-testid="composite-modal-exclude"
                @input="compositeModalError = null"
              />
            </label>
            <div class="pf-row">
              <span class="pf-row-text">
                <span class="pf-row-title">{{ tr('重名节点去重策略') }}</span>
              </span>
              <SelectField
                :model-value="compositeForm.dedup"
                :options="COMPOSITE_DEDUP_OPTIONS"
                :sheet="compact"
                size="sm"
                :label="tr('重名节点去重策略')"
                class="field-select pf-select"
                data-testid="composite-modal-dedup"
                @update:model-value="(value) => { compositeForm.dedup = value as CompositeDedupStrategy }"
              />
            </div>
            <div class="pf-row">
              <span class="pf-row-text">
                <span class="pf-row-title">{{ tr('成员订阅刷新后自动重新合成') }}</span>
              </span>
              <Toggle
                :model-value="compositeForm.autoResync"
                :label="tr('成员订阅刷新后自动重新合成')"
                data-testid="composite-modal-auto-resync"
                @update:model-value="(on) => { compositeForm.autoResync = on }"
              />
            </div>
          </div>
        </details>

        <p v-if="compositeModalError" class="field-error pf-error" role="alert" data-testid="composite-modal-error">
          <Icon name="alert" :size="13" />
          <span>{{ tr(compositeModalError) }}</span>
        </p>
        <button type="submit" hidden aria-hidden="true" tabindex="-1" />
      </form>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="store.busy['composite:save']" @click="requestCompositeClose">
          {{ tr('取消') }}
        </button>
        <button
          type="submit"
          form="composite-profile-form"
          class="btn primary"
          :disabled="store.busy['composite:save']"
          data-testid="composite-modal-save"
          @click.prevent="saveCompositeModal"
        >
          <span v-if="store.busy['composite:save']" class="spinner xs" aria-hidden="true" />
          {{ compositeEditingId ? tr('保存') : tr('创建组合配置') }}
        </button>
      </template>
    </Modal>

    <ContextMenu
      :open="Boolean(ctxMenu)"
      :x="ctxMenu?.x ?? 0"
      :y="ctxMenu?.y ?? 0"
      :items="ctxMenu ? menuItems(ctxMenu.profile) : []"
      :info="ctxMenu ? profileInfo(ctxMenu.profile) : undefined"
      :label="tr('配置操作')"
      @select="onProfileContextSelect"
      @close="ctxMenu = null"
    />

    <CustomNodeImportModal
      :open="customImportOpen"
      :initial-text="customImportInitial"
      :compact="compact"
      @close="customImportOpen = false"
      @switch-to-form="customImportOpen = false; openCustomAdd()"
    />

    <CustomNodeEditModal
      :open="customEditOpen"
      :node="editingCustomNode"
      :compact="compact"
      @close="customEditOpen = false"
    />

    <LandingRulesModal
      :open="landingRulesOpen"
      :compact="compact"
      @close="landingRulesOpen = false"
    />

    <ProxySetForm v-if="proxySetOpen" open :item="null" :compact="compact" @close="closeProxySet" />

    <SnapshotsModal
      v-if="snapshotsOpen"
      :open="snapshotsOpen"
      :profile-id="snapshotsProfileId"
      :compact="compact"
      @close="snapshotsOpen = false"
    />
  </div>
</template>

<style scoped>
/* ── Edit dialog: grouped list form (基本信息 / 更新 / 高级). One field anatomy
   everywhere: caption label, borderless control on the card, caption help, inline error. ── */
.pf-form {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.pf-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.pf-group-title {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
  padding: 0 4px;
  font-size: var(--type-footnote, 13px);
  font-weight: 600;
  color: var(--text-3);
}

.pf-card {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  border: 0;
  border-radius: 0;
  background: transparent;
}

/* Flat horizontal hairline dividers inside modals (no nested bordered cards, R1/R4). */
.pf-card > :is(.pf-field, .pf-row):not(:first-child) {
  border-top: 1px solid var(--separator, var(--border));
}

.pf-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 4px;
  min-width: 0;
  transition: background var(--dur-fast) var(--ease);
}

.pf-label-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 18px;
}

.pf-label {
  font-size: var(--type-footnote, 13px);
  font-weight: 560;
  color: var(--text-3);
}

.pf-input {
  width: 100%;
  min-width: 0;
  height: var(--chip-h);
  padding: 0;
  border: 0;
  border-radius: 0;
  outline: 0;
  background: transparent;
  box-shadow: none;
  color: var(--text);
  font: inherit;
  font-size: var(--type-body, 15px);
}

.pf-input.mono {
  font-size: var(--type-secondary, 14px);
}

textarea.pf-input {
  height: auto;
  min-height: 52px;
  padding: 4px 0;
  line-height: 1.5;
  resize: vertical;
  word-break: break-all;
}

.pf-input:focus,
.pf-input:focus-visible {
  border: 0;
  outline: 0;
  background: transparent;
  box-shadow: none;
}

.pf-field:focus-within,
.pf-row:focus-within {
  background: color-mix(in srgb, var(--accent) 4%, transparent);
  box-shadow: inset 2px 0 0 var(--accent);
}

.pf-input[aria-invalid='true'] {
  border: 0;
  box-shadow: none;
}

.pf-field:has(.pf-input[aria-invalid='true']) {
  box-shadow: inset 2px 0 0 var(--poor);
}

.pf-help {
  margin: 0;
  padding: 0 4px;
  font-size: var(--type-caption, 12px);
  line-height: 1.45;
  color: var(--text-3);
}

.pf-field .pf-help,
.pf-field .pf-error {
  padding: 0;
}

.pf-error {
  margin: 0;
  padding: 0 4px;
  font-size: var(--type-footnote, 13px);
}

/* Switch and select rows: title + caption on the left, control on the right. */
.pf-row {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: var(--row-min-h, 48px);
  padding: 9px 4px;
  transition: opacity var(--dur-fast) var(--ease);
}

/* Options that depend on the automatic test sit one step in. */
.pf-row.sub {
  padding-left: 18px;
}

.pf-row.off .pf-row-text {
  opacity: 0.55;
}

.pf-row-text {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.pf-row-title {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: var(--type-body, 15px);
  color: var(--text);
}

.pf-row-desc {
  font-size: var(--type-caption, 12px);
  line-height: 1.4;
  color: var(--text-3);
}

.pf-select {
  flex: none;
  width: auto;
  min-width: 120px;
  max-width: 55%;
}

.pf-fold > .pf-fold-summary {
  min-height: 28px;
  cursor: pointer;
  list-style: none;
  border-radius: 6px;
}

.pf-fold > .pf-fold-summary::-webkit-details-marker {
  display: none;
}

.pf-fold-chevron {
  transition: transform var(--dur-fast) var(--ease);
}

.pf-fold[open] .pf-fold-chevron {
  transform: rotate(90deg);
}

.pf-fold > .pf-card {
  margin-top: 0;
}

.age-field .age-status {
  margin: 2px 0;
}

@media (prefers-reduced-motion: reduce) {
  .pf-field,
  .pf-row,
  .pf-fold-chevron {
    transition: none;
  }
}

.profiles-refresh-banner {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: var(--space-2) 0;
  color: var(--text);
}
.profiles-refresh-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.profiles-refresh-main {
  display: flex;
  align-items: center;
  gap: 8px;
}

.profiles-refresh-banner.ok .profiles-refresh-main > .icon {
  color: var(--good);
}

.profiles-refresh-banner.warn .profiles-refresh-main > .icon {
  color: var(--poor);
}

.profiles-refresh-text {
  line-height: 1.4;
}

.profiles-refresh-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: none;
}

.profiles-refresh-track {
  height: 4px;
  border-radius: 999px;
  background: var(--sunken);
  overflow: hidden;
}

.profiles-refresh-fill {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: var(--accent);
  transition: width var(--dur-base, 180ms) var(--ease);
}

@media (prefers-reduced-motion: reduce) {
  .profiles-refresh-fill {
    transition: none;
  }
}

.override-diff {
  border: 0;
  border-radius: var(--radius-control);
  background: var(--sunken);
  overflow: hidden;
}

.override-diff-stats {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 5px 10px;
}

.diff-stat-add {
  color: var(--good-ink);
  font-weight: 600;
}

.diff-stat-del {
  color: var(--poor-ink);
  font-weight: 600;
}

.override-diff-lines {
  margin: 0;
  padding: 6px 0;
  max-height: min(36vh, 300px);
  overflow: auto;
  line-height: 1.55;
}

.diff-line {
  display: flex;
  gap: 6px;
  padding: 0 10px;
  white-space: pre-wrap;
  word-break: break-all;
}

.diff-line.add {
  background: color-mix(in srgb, var(--good) 14%, transparent);
  color: var(--good-ink);
}

.diff-line.remove {
  background: color-mix(in srgb, var(--poor) 14%, transparent);
  color: var(--poor-ink);
}

.diff-line.hunk {
  color: var(--text-3);
  justify-content: center;
  padding: 2px 10px;
}

.diff-sign {
  flex: none;
  width: 12px;
  user-select: none;
  opacity: 0.78;
}

.override-diff-empty,
.override-diff-truncated {
  padding: 10px 12px;
  margin: 0;
  text-align: center;
}

.profiles-more-btn .menu-trigger-badge {
  position: absolute;
  top: -2px;
  right: -4px;
}

/* The solid round button of a phone header. */
.page-header-actions .btn.profiles-icon-action {
  position: relative;
  width: 36px;
  height: 36px;
  min-width: 36px;
  min-height: 36px;
  margin-left: 4px;
  padding: 0;
  border-radius: var(--radius-pill);
}

.profiles-icon-action::after {
  content: '';
  position: absolute;
  /* Measured from inside the border. */
  inset: -5px;
}

.profiles-qr-error {
  align-items: center;
}

.preview-steps-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.preview-step-row {
  padding: 6px 0;
}

.preview-step-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.profiles-clipboard-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  border-radius: var(--radius-control);
  border: 0;
  background: color-mix(in srgb, var(--accent-soft) 55%, var(--surface));
}

.profiles-clipboard-main {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: 1 1 220px;
  color: var(--accent-ink, var(--accent));
}

.profiles-clipboard-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  color: var(--text);
}

.profiles-clipboard-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: none;
}

.sub-qr-modal {
  gap: 12px;
}

.sub-qr-url {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--text-2);
}

.sub-qr-url p {
  flex: 1;
  min-width: 0;
  margin: 0;
  word-break: break-all;
  max-height: 7em;
  overflow-y: auto;
}

.sub-qr-canvas-wrap {
  display: grid;
  justify-items: center;
}

.composite-modal-members {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 160px;
  overflow-y: auto;
}

.composite-modal-member {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 2px;
  font-size: var(--type-footnote, 13px);
  cursor: pointer;
}

.pipeline-stage-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.pipeline-stage-tab {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 28px;
  padding: 2px 10px;
  border-radius: var(--radius-pill, 999px);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-2);
  font: inherit;
  font-size: var(--type-caption, 12px);
  cursor: pointer;
}

.pipeline-stage-tab.active {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--accent-ink, var(--accent));
  font-weight: 600;
}

.pipeline-stage-tab.error {
  border-color: var(--poor);
}

.pipeline-stage-delta {
  font-size: max(var(--font-min), 11px);
  opacity: 0.85;
}

.pipeline-stage-detail {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pipeline-stage-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.pipeline-keys {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
}

.pipeline-yaml-code {
  margin: 0;
  padding: 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  max-height: min(36vh, 300px);
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
