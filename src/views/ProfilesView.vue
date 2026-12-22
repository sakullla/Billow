<script lang="ts">
const refreshResultWindow = new WeakMap<object, number>()
</script>

<script setup lang="ts">import { t, tr } from '../lib/i18n'

import { computed, defineAsyncComponent, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import {
  detectClipboardImport,
  dismissClipboardImport,
  parseCompositeKeywords,
  type ClipboardImportCandidate,
} from '../components/AddProfileDialog.vue'
import ContextMenu from '../components/ContextMenu.vue'
import CustomNodeEditModal from '../components/CustomNodeEditModal.vue'
import CustomNodeImportModal from '../components/CustomNodeImportModal.vue'
import CustomNodesPanel from '../components/CustomNodesPanel.vue'
import EmptyState from '../components/EmptyState.vue'
import Icon from '../components/Icon.vue'
import LandingRulesModal from '../components/LandingRulesModal.vue'
import Menu, { type MenuItem } from '../components/Menu.vue'
import Modal from '../components/Modal.vue'
import Segmented from '../components/Segmented.vue'
import SelectField from '../components/SelectField.vue'
import Toggle from '../components/Toggle.vue'
import YamlEditor from '../components/YamlEditor.vue'
import { daysLeft, formatBytes, formatDate, formatRelative, hostOf, redactSecretUrl, usagePercent } from '../lib/format'
import { computeLineDiff } from '../lib/lineDiff'
import { takeProfileEdit, useProfileRecovery } from '../lib/profileRecovery'
import { encodeQrMatrix } from '../lib/qrEncode'
import {
  canScanNativeQr,
  extractImageFromClipboardData,
  importQrFromCamera,
  importQrFromClipboard,
  importQrFromClipboardEvent,
  importQrFromImage,
  type QrImportOutcome,
} from '../lib/qrImport'
import { matchesTokens, splitQueryTokens } from '../lib/search'
import { useStore, type ProfilesActionRequest } from '../lib/store'
import { subscriptionUserAgent } from '../lib/subscription'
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
const VisualRulesModal = defineAsyncComponent(() => import('../components/VisualRulesModal.vue'))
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
  if (action === 'retry') void store.update(profile.id)
  else if (action === 'logs') store.go('logs')
  else if (action === 'override') void openYaml(profile, 'override')
  else openEdit(profile, action === 'key')
}

function recoveryTestId(id: string) {
  const action = recovery.value[id]!.action
  const updated = store.profileUpdates[id]?.state === 'failure'
  if (action === 'retry') return updated ? 'retry-update' : 'retry-failure'
  if (action === 'key') return updated ? 'age-fix-update' : 'age-fix'
  return `recovery-${action}`
}

const ordered = computed(() => snap.value.profiles)
const profileQuery = ref('')
const profileNeedle = computed(() => profileQuery.value.trim().toLowerCase())
const profileQueryTokens = computed(() => splitQueryTokens(profileQuery.value))
/** No profiles and no custom nodes: the empty state is the page's one call to action. */
const profilesEmpty = computed(() => !snap.value.profiles.length && !store.hasCustomNodes.value)
const filteredProfiles = computed(() => {
  if (!profileQueryTokens.value.length) return ordered.value
  return ordered.value.filter((profile) => {
    const host = profile.kind === 'subscription' ? hostOf(profile.source) : ''
    return matchesTokens(`${profile.name} ${host}`, profileQueryTokens.value)
  })
})
const canReorderProfiles = computed(() => snap.value.profiles.length > 1 && !profileNeedle.value)
const draggingProfileId = ref<string | null>(null)
const dragOverProfileId = ref<string | null>(null)

const overrideLibraryOpen = ref(false)
const overrideLibraryProfileId = ref<string | null>(null)
const visualRulesOpen = ref(false)
const visualRulesProfileId = ref<string | null>(null)
const snapshotsOpen = ref(false)
const snapshotsProfileId = ref<string | null>(null)

const enabledOverrideLibraryCount = computed(
  () => store.overrideLibrary.value.filter((item) => item.enabled).length,
)
const overrideLibraryAttention = computed(() =>
  store.overrideLibrary.value.some((item) => item.needs_script_confirmation || Boolean(item.failure)),
)
const enabledVisualRulesCount = computed(
  () => store.visualRules.value.rules.filter((rule) => rule.enabled).length,
)

function openOverrideLibrary(profileId?: string | null) {
  menuFor.value = null
  overrideLibraryProfileId.value = profileId ?? store.current.value?.id ?? null
  overrideLibraryOpen.value = true
}

function openVisualRules(profileId?: string | null) {
  menuFor.value = null
  visualRulesProfileId.value = profileId ?? store.current.value?.id ?? null
  visualRulesOpen.value = true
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

async function moveProfile(index: number, delta: -1 | 1) {
  if (!canReorderProfiles.value || store.busy['reorder:profiles']) return
  const ids = snap.value.profiles.map((p) => p.id)
  const nextIndex = index + delta
  if (nextIndex < 0 || nextIndex >= ids.length) return
  const [moved] = ids.splice(index, 1)
  ids.splice(nextIndex, 0, moved!)
  await store.reorderProfiles(ids)
}

function isReorderDrag(event: DragEvent): boolean {
  if (draggingProfileId.value !== null) return true
  const types = event.dataTransfer?.types
  if (!types) return false
  return Array.from(types).includes(REORDER_MIME)
}

function onProfileDragStart(event: DragEvent, id: string) {
  if (!canReorderProfiles.value) return
  draggingProfileId.value = id
  event.dataTransfer?.setData(REORDER_MIME, `profile:${id}`)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function onProfileDragOver(event: DragEvent, targetId: string) {
  if (!canReorderProfiles.value || !isReorderDrag(event)) return
  event.preventDefault()
  event.stopPropagation()
  dragOverProfileId.value = targetId
}

async function onProfileDrop(event: DragEvent, targetId: string) {
  if (!canReorderProfiles.value || !isReorderDrag(event)) return
  event.preventDefault()
  event.stopPropagation()
  const payload = event.dataTransfer?.getData(REORDER_MIME) || ''
  const sourceId =
    draggingProfileId.value ||
    (payload.startsWith('profile:') ? payload.slice('profile:'.length) : '')
  draggingProfileId.value = null
  dragOverProfileId.value = null
  pageDragging.value = false
  if (!sourceId || sourceId === targetId) return
  const ids = snap.value.profiles.map((p) => p.id)
  const from = ids.indexOf(sourceId)
  const to = ids.indexOf(targetId)
  if (from < 0 || to < 0) return
  const [moved] = ids.splice(from, 1)
  ids.splice(to, 0, moved!)
  await store.reorderProfiles(ids)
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
const qrFileInput = ref<HTMLInputElement | null>(null)
const showClipboardScan = computed(() => !store.isAndroid.value && !store.isIos.value)

const showToolsInHeader = computed(() => !props.compact && snap.value.profiles.length > 0)
const profilesMoreWarn = computed(() =>
  showToolsInHeader.value
    ? failedSubscriptionIds.value.length > 0
    : overrideLibraryAttention.value ||
      store.visualRuleWarnings.value.length > 0 ||
      failedSubscriptionIds.value.length > 0,
)
const profilesMoreBadgeCount = computed(() =>
  showToolsInHeader.value
    ? failedSubscriptionIds.value.length
    : enabledOverrideLibraryCount.value + enabledVisualRulesCount.value,
)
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
  if (!showToolsInHeader.value) {
    items.push(
      {
        id: 'override-library',
        label: tr('覆写库'),
        icon: 'layers',
        badge: enabledOverrideLibraryCount.value > 0 ? enabledOverrideLibraryCount.value : undefined,
        warn: overrideLibraryAttention.value,
        divider: hasRetry,
        testId: 'open-override-library',
      },
      {
        id: 'visual-rules',
        label: tr('分流规则'),
        icon: 'route',
        badge: enabledVisualRulesCount.value > 0 ? enabledVisualRulesCount.value : undefined,
        warn: store.visualRuleWarnings.value.length > 0,
        testId: 'open-visual-rules',
      },
      {
        id: 'snapshots',
        label: tr('快照'),
        icon: 'clock',
        testId: 'open-snapshots',
      },
    )
  }
  items.push({
    id: 'create-composite',
    label: tr('创建组合配置'),
    icon: 'layers',
    divider: showToolsInHeader.value && hasRetry,
    testId: 'open-create-composite',
  })
  const hasCamera = canScanNativeQr() || store.isAndroid.value || store.isIos.value
  if (hasCamera) {
    items.push({
      id: 'camera',
      label: tr('相机扫码'),
      icon: 'locate',
      disabled: qrBusy.value,
      divider: true,
      testId: 'profiles-qr-camera',
    })
  }
  items.push({
    id: 'image',
    label: tr('从图片识别'),
    icon: 'grid',
    disabled: qrBusy.value,
    divider: !hasCamera,
    testId: 'profiles-qr-image',
  })
  if (showClipboardScan.value) {
    items.push({
      id: 'clipboard',
      label: tr('从剪贴板识别二维码'),
      icon: 'clipboard',
      disabled: qrBusy.value,
      testId: 'profiles-qr-clipboard',
    })
  }
  return items
})

const customImportOpen = ref(false)
const customImportInitial = ref('')
const customEditOpen = ref(false)
const editingCustomNode = ref<CustomNode | null>(null)
const landingRulesOpen = ref(false)
const activeTab = ref<'profiles' | 'custom'>(store.customProfileActive.value ? 'custom' : 'profiles')
const showCustomTabs = computed(
  () => store.customNodesVisible.value && (store.hasCustomNodes.value || store.customProfileActive.value),
)

watch(
  () => store.hasCustomNodes.value,
  (has, prev) => {
    if (has && !prev && store.customNodesVisible.value) {
      activeTab.value = 'custom'
    } else if (!has && !store.customProfileActive.value) {
      activeTab.value = 'profiles'
    }
  },
)
watch(
  () => store.customProfileActive.value,
  (active) => {
    if (active) activeTab.value = 'custom'
  },
)
watch(
  () => store.customNodesVisible.value,
  (visible) => {
    if (!visible) activeTab.value = 'profiles'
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

type ProfileStatus = { id: 'updating' | 'failed' | 'override' | 'expired' | 'expiring'; label: string; tone: string }

/** One status tag per card: the most urgent state wins (R5). */
function profileStatus(profile: ProfileItem): ProfileStatus | null {
  const update = store.profileUpdates[profile.id]?.state
  if (store.busy[`update:${profile.id}`] || update === 'updating') return { id: 'updating', label: tr('更新中'), tone: 'accent' }
  if (recovery.value[profile.id]?.reason) {
    return { id: 'failed', label: tr('更新失败'), tone: 'danger' }
  }
  if (profile.override_error) return { id: 'override', label: tr('覆写有误'), tone: 'danger' }
  if (profile.expire) {
    const left = daysLeft(profile.expire)
    if (left < 0) return { id: 'expired', label: tr('已过期'), tone: 'danger' }
    if (left <= 7) return { id: 'expiring', label: tr('即将到期'), tone: 'warn' }
  }
  return null
}

function openCustomImport(initial = '') {
  customImportInitial.value = initial
  customImportOpen.value = true
}

function consumeCustomNodeImportRequest(raw: string | null) {
  const value = raw?.trim()
  if (!value) return
  store.customNodeImportRequest.value = null
  if (!store.customNodesVisible.value) {
    store.openSettings('general', 'custom-nodes')
    return
  }
  openCustomImport(value)
}

watch(
  () => store.customNodeImportRequest.value,
  (value) => {
    consumeCustomNodeImportRequest(value)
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
  if (isReorderDrag(event)) return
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

async function scanQrCamera() {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    await handleQrOutcome(await importQrFromCamera())
  } finally {
    qrBusy.value = false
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

function onQrFileChange(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (file) void scanQrImageFile(file)
}

async function scanQrClipboard() {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    await handleQrOutcome(await importQrFromClipboard())
  } finally {
    qrBusy.value = false
  }
}

function onProfilesMoreSelect(item: MenuItem) {
  moreMenuOpen.value = false
  if (item.id === 'retry-failed') void store.refreshAll(failedSubscriptionIds.value)
  else if (item.id === 'override-library') openOverrideLibrary()
  else if (item.id === 'visual-rules') openVisualRules()
  else if (item.id === 'snapshots') openSnapshots()
  else if (item.id === 'create-composite') openCompositeEditor(null)
  else if (item.id === 'camera') void scanQrCamera()
  else if (item.id === 'image') qrFileInput.value?.click()
  else if (item.id === 'clipboard') void scanQrClipboard()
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
    if (store.customNodesVisible.value) openCustomImport(candidate.raw)
    else store.openSettings('general', 'custom-nodes')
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
  if (savedPath) {
    store.toast(tr('配置 YAML 已导出'), 'success')
  } else if (!store.lastRunError.value) {
    store.toast(tr('导出配置 YAML 失败'), 'error')
  }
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
  compositeModalOpen.value = true
}

function closeCompositeEditor() {
  if (store.busy['composite:save']) return
  compositeModalOpen.value = false
  compositeModalError.value = null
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

// Consume cross-page command palette actions (R3, R8)
function consumeProfilesAction(request: ProfilesActionRequest | null) {
  if (!request) return
  store.clearProfilesAction()
  if (request.action === 'visual-rules') {
    activeTab.value = 'profiles'
    openVisualRules(request.profileId ?? null)
  } else if (request.action === 'override-library') {
    activeTab.value = 'profiles'
    openOverrideLibrary(request.profileId ?? null)
  } else if (request.action === 'snapshots') {
    activeTab.value = 'profiles'
    openSnapshots(request.profileId ?? null)
  } else if (request.action === 'custom-nodes') {
    if (!store.customNodesVisible.value) {
      store.openSettings('general', 'custom-nodes')
    } else if (store.hasCustomNodes.value || store.customProfileActive.value) {
      activeTab.value = 'custom'
    } else {
      openCustomImport()
    }
  } else if (request.action === 'composite') {
    activeTab.value = 'profiles'
    const existing = request.profileId
      ? snap.value.profiles.find((p) => p.id === request.profileId && p.kind === 'composite')
      : null
    openCompositeEditor(existing ?? null)
  }
}

watch(
  () => store.profilesActionRequest.value,
  (request) => {
    if (request) consumeProfilesAction(request)
  },
  { immediate: true },
)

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
    overrideLibraryOpen.value ||
    visualRulesOpen.value ||
    snapshotsOpen.value ||
    dismissCustomNodesOpen.value ||
    discardOpen.value ||
    editDiscardOpen.value ||
    Boolean(languageSwitch.value)
  ) {
    return true
  }
  return typeof document !== 'undefined' && Boolean(document.querySelector('[role="dialog"]'))
}

async function onPagePaste(event: ClipboardEvent) {
  if (event.defaultPrevented || qrBusy.value || activeTab.value !== 'profiles' || hasOpenModal()) return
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

function menuItems(profile: ProfileItem): MenuItem[] {
  const items: MenuItem[] = []
  // Card clicks are pointer-only; the menu gives keyboard and screen-reader users the same switch.
  if (!profile.current) items.push({ id: 'enable', get label() { return tr('启用此配置') }, icon: 'check' })

  // Group 1: Edit & Config
  const editGroupStart = items.length
  if (profile.kind === 'composite') {
    items.push(
      {
        id: 'edit-composite',
        get label() { return tr('编辑组合源') },
        icon: 'layers',
        testId: `edit-composite-${profile.id}`,
      },
      {
        id: 'resync-composite',
        get label() { return tr('重新合成') },
        icon: 'refresh',
        disabled: Boolean(store.busy[`composite:resync:${profile.id}`]),
        testId: `menu-resync-composite-${profile.id}`,
      },
    )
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
      disabled: Boolean(store.busy[`exportProfile:${profile.id}`]),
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
  if (canReorderProfiles.value) {
    const index = snap.value.profiles.findIndex((item) => item.id === profile.id)
    if (index >= 0) {
      items.push({
        id: 'reorder',
        get label() { return tr('调整顺序') },
        inlineItems: [
          {
            id: 'move-up',
            get label() { return tr('上移') },
            icon: 'up',
            disabled: index <= 0 || Boolean(store.busy['reorder:profiles']),
            testId: `move-profile-up-${profile.id}`,
          },
          {
            id: 'move-down',
            get label() { return tr('下移') },
            icon: 'down',
            disabled: index >= snap.value.profiles.length - 1 || Boolean(store.busy['reorder:profiles']),
            testId: `move-profile-down-${profile.id}`,
          },
        ],
      })
    }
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
  else if (item.id === 'move-up') {
    const idx = snap.value.profiles.findIndex((p) => p.id === profile.id)
    if (idx > 0) void moveProfile(idx, -1)
  } else if (item.id === 'move-down') {
    const idx = snap.value.profiles.findIndex((p) => p.id === profile.id)
    if (idx >= 0 && idx < snap.value.profiles.length - 1) void moveProfile(idx, 1)
  } else if (item.id === 'remove') removing.value = profile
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
const editDiscardOpen = ref(false)
const dismissCustomNodesOpen = ref(false)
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
  if (!/^https?:\/\//i.test(url) || /[\s\x00-\x1f\x7f]/.test(url)) {
    return tr('请输入以 http:// 或 https:// 开头的有效订阅链接')
  }
  try {
    const parsed = new URL(url)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return tr('请输入以 http:// 或 https:// 开头的有效订阅链接')
    }
    const host = parsed.hostname
    if (!host || (!host.includes('.') && host !== 'localhost' && !host.startsWith('['))) {
      return tr('请输入有效的订阅链接域名或地址')
    }
    return null
  } catch {
    return tr('请输入以 http:// 或 https:// 开头的有效订阅链接')
  }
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
  editDiscardOpen.value = false
  editingId.value = null
  editingFallback.value = null
  clearEditTracking()
}

async function discardEditChanges() {
  if (savingEdit.value) return
  editDiscardOpen.value = false
  await nextTick()
  closeEdit()
}

function beforeEditClose(): boolean {
  if (savingEdit.value) return false
  if (editDirty.value) {
    editDiscardOpen.value = true
    return false
  }
  return true
}

function requestEditClose() {
  if (savingEdit.value) return
  if (editDirty.value) {
    editDiscardOpen.value = true
    return
  }
  closeEdit()
}

function confirmDismissCustomNodes() {
  dismissCustomNodesOpen.value = false
  void store.setCustomNodesFeatureEnabled(false)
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
    editDiscardOpen.value = false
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
const discardOpen = ref(false)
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
  discardOpen.value = false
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

/** Ask before dropping unsaved YAML; the editor keeps its own caret and history (R27). */
function beforeYamlClose() {
  if (!yaml.value?.dirty) return true
  discardOpen.value = true
  return false
}

function requestYamlClose() {
  if (!yaml.value) return
  if (yaml.value.dirty) {
    discardOpen.value = true
    return
  }
  yaml.value = null
}

async function keepEditing() {
  discardOpen.value = false
  await nextTick()
  editorRef.value?.focus()
}

async function discardChanges() {
  discardOpen.value = false
  await nextTick()
  yaml.value = null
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

function activate(profile: ProfileItem) {
  if (profile.current || store.busy[`enable:${profile.id}`]) return
  void store.enable(profile.id)
}

function onCardClick(profile: ProfileItem) {
  if (typeof window !== 'undefined' && window.getSelection?.()?.toString().trim()) return
  activate(profile)
}

function onCardKeydown(event: KeyboardEvent, profile: ProfileItem) {
  if (event.key !== 'Enter' && event.key !== ' ') return
  const target = event.target as HTMLElement | null
  if (target && target !== event.currentTarget && target.closest('button, a, input, select, textarea, [role="menuitem"], [role="button"]')) {
    return
  }
  event.preventDefault()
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

function onProfileContextSelect(item: MenuItem) {
  const profile = ctxMenu.value?.profile
  ctxMenu.value = null
  if (!profile) return
  selectMenuItem(profile, item)
}

const REFRESH_RESULT_MS = 4000
const showRefreshResult = ref(false)
const refreshBannerDismissed = ref(false)
let refreshResetTimer: ReturnType<typeof setTimeout> | null = null

function clearRefreshResetTimer() {
  if (refreshResetTimer) {
    clearTimeout(refreshResetTimer)
    refreshResetTimer = null
  }
}

function scheduleRefreshResultReset(durationMs = REFRESH_RESULT_MS) {
  clearRefreshResetTimer()
  showRefreshResult.value = true
  refreshResetTimer = setTimeout(() => {
    refreshResetTimer = null
    showRefreshResult.value = false
  }, durationMs)
}

watch(
  () => [store.busy.refreshAll, store.refreshProgress.value.done, store.refreshProgress.value.total] as const,
  ([busy, done, total], prev) => {
    if (busy) {
      clearRefreshResetTimer()
      refreshResultWindow.delete(store)
      showRefreshResult.value = false
      refreshBannerDismissed.value = false
      return
    }
    if (total > 0 && done >= total) {
      const wasBusy = prev?.[0] === true
      if (wasBusy) {
        refreshResultWindow.set(store, Date.now() + REFRESH_RESULT_MS)
        scheduleRefreshResultReset(REFRESH_RESULT_MS)
        return
      }
      const expiresAt = refreshResultWindow.get(store)
      if (expiresAt === undefined) {
        refreshResultWindow.set(store, Date.now() + REFRESH_RESULT_MS)
        scheduleRefreshResultReset(REFRESH_RESULT_MS)
        return
      }
      const remaining = expiresAt - Date.now()
      if (remaining > 0) {
        scheduleRefreshResultReset(remaining)
      } else {
        showRefreshResult.value = false
      }
    }
  },
  { immediate: true },
)

onMounted(() => {
  window.addEventListener('paste', onPagePaste)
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
  window.removeEventListener('paste', onPagePaste)
  clearRefreshResetTimer()
})

/** "正在更新 x/y" while running, then a brief summary before returning to "全部更新" (R4). */
const updateAllLabel = computed(() => {
  const progress = store.refreshProgress.value
  if (store.busy.refreshAll) return tr('正在更新 {0}/{1}', { 0: Math.min(progress.done + 1, Math.max(progress.total, 1)), 1: progress.total })
  if (showRefreshResult.value && progress.total && progress.done >= progress.total) {
    return progress.failed ? tr('已完成 {0}/{1} · {2} 个失败', { 0: progress.done, 1: progress.total, 2: progress.failed }) : tr('已完成 {0}/{1}', { 0: progress.done, 1: progress.total })
  }
  return tr('全部更新')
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
  if (activeTab.value !== 'profiles' || total <= 0) return false
  if (store.busy.refreshAll) return true
  return !refreshBannerDismissed.value && done >= total
})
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
    <div v-if="pageDragging" class="drop-banner" aria-hidden="true">
      <Icon name="download" :size="16" />
      <span>{{ tr('释放即可导入 YAML 配置文件') }}</span>
    </div>
    <header class="page-head">
      <div class="min0">
        <h1>{{ tr('配置') }}</h1>
        <p v-if="activeTab === 'custom'" class="muted small meta-line">
          <span>{{ t('customNodes.count', { count: store.customNodes.value.nodes.length, enabled: store.enabledCustomNodes.value.length }) }}</span>
          <span v-if="store.customProfileActive.value">{{ t('customNodes.standaloneActive') }}</span>
          <span v-else-if="store.customNodes.value.overlay_enabled">{{ tr('已叠加到当前订阅') }}</span>
          <span v-else>{{ tr('已暂停叠加') }}</span>
        </p>
        <p v-else class="muted small meta-line">
          <span>{{ snap.profiles.length }} {{ tr('份配置') }}</span>
          <span v-if="store.current.value" class="ellipsis">{{ tr('使用中') }} · {{ store.current.value.name }}</span>
          <span v-else-if="store.customProfileActive.value">{{ t('customNodes.standaloneActive') }}</span>
          <span v-else>{{ tr('同一时间启用一份') }}</span>
        </p>
      </div>
      <div v-if="activeTab === 'profiles'" class="head-actions">
        <!-- Page-level tools: visible with readable labels on desktop; on compact/empty they live in the ··· menu without duplication. -->
        <nav
          v-if="showToolsInHeader"
          class="profiles-head-tools"
          :aria-label="tr('配置工具')"
          data-testid="profiles-tools"
        >
          <button type="button" class="btn ghost sm profiles-tool" :class="{ warn: overrideLibraryAttention }" :title="tr('覆写库')" data-testid="profiles-tool-override-library" @click="openOverrideLibrary()">
            <Icon name="layers" :size="14" />
            <span class="profiles-tool-label">{{ tr('覆写库') }}</span>
            <span v-if="enabledOverrideLibraryCount > 0" class="profiles-tool-count mono">{{ enabledOverrideLibraryCount }}</span>
          </button>
          <button type="button" class="btn ghost sm profiles-tool" :class="{ warn: store.visualRuleWarnings.value.length > 0 }" :title="tr('分流规则')" data-testid="profiles-tool-visual-rules" @click="openVisualRules()">
            <Icon name="route" :size="14" />
            <span class="profiles-tool-label">{{ tr('分流规则') }}</span>
            <span v-if="enabledVisualRulesCount > 0" class="profiles-tool-count mono">{{ enabledVisualRulesCount }}</span>
          </button>
          <button type="button" class="btn ghost sm profiles-tool" :title="tr('快照')" data-testid="profiles-tool-snapshots" @click="openSnapshots()">
            <Icon name="clock" :size="14" />
            <span class="profiles-tool-label">{{ tr('快照') }}</span>
          </button>
        </nav>
        <button
          v-if="subscriptions"
          type="button"
          class="btn ghost sm"
          :class="{ 'profiles-icon-action': compact }"
          data-testid="update-all-profiles"
          :disabled="store.busy.refreshAll"
          :aria-busy="store.busy.refreshAll || undefined"
          :title="compact ? updateAllLabel : undefined"
          :aria-label="compact ? updateAllLabel : undefined"
          @click="store.refreshAll()"
        >
          <span v-if="store.busy.refreshAll" class="spinner sm" aria-hidden="true" />
          <Icon v-else name="refresh" :size="15" />
          <template v-if="!compact">{{ updateAllLabel }}</template>
        </button>
        <div class="menu-anchor" @keydown.esc.stop.prevent="moreMenuOpen = false">
          <button
            type="button"
            class="btn ghost sm menu-trigger profiles-more-btn"
            :class="{ 'has-warn': profilesMoreWarn }"
            :title="qrBusy ? tr('正在识别二维码…') : tr('更多操作')"
            :aria-label="qrBusy ? tr('正在识别二维码…') : tr('更多操作')"
            :aria-busy="qrBusy || undefined"
            aria-haspopup="menu"
            :aria-expanded="moreMenuOpen"
            data-testid="profiles-more-trigger"
            @click="moreMenuOpen = !moreMenuOpen"
          >
            <span v-if="qrBusy" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="more" :size="15" />
            <span
              v-if="profilesMoreBadgeCount > 0"
              class="menu-trigger-badge mono"
              :class="{ warn: profilesMoreWarn }"
              data-testid="profiles-more-badge"
              aria-hidden="true"
            >{{ profilesMoreBadgeCount }}</span>
            <span
              v-if="profilesMoreWarn"
              class="menu-trigger-dot"
              data-testid="profiles-more-warn-dot"
              aria-hidden="true"
            />
          </button>
          <Menu
            :open="moreMenuOpen"
            :items="profilesMoreItems"
            :label="tr('更多操作')"
            @select="onProfilesMoreSelect"
            @close="moreMenuOpen = false"
          />
          <input
            ref="qrFileInput"
            type="file"
            accept="image/*"
            hidden
            data-testid="profiles-qr-file"
            @change="onQrFileChange"
          />
        </div>
        <!-- With no profiles the empty state carries the one solid 添加配置; the header add steps back (R1). -->
        <button
          type="button"
          class="btn sm"
          :class="[profilesEmpty ? 'tonal' : 'primary', { 'profiles-icon-action': compact }]"
          data-testid="add-profile"
          :title="compact ? tr('添加') : undefined"
          :aria-label="compact ? tr('添加') : undefined"
          @click="store.adding.value = true"
        >
          <Icon name="plus" :size="15" /><template v-if="!compact"> {{ tr('添加') }} </template></button>
      </div>
    </header>

    <div
      v-if="showCustomTabs || (activeTab === 'profiles' && (snap.profiles.length > 1 || profileQuery))"
      class="profiles-nav-row"
      data-testid="profiles-toolbar"
    >
      <div
        v-if="showCustomTabs"
        class="profiles-tabs"
        role="tablist"
        :aria-label="tr('配置视图切换')"
        data-testid="profiles-tabs"
      >
        <button
          type="button"
          role="tab"
          class="profiles-tab"
          :class="{ active: activeTab === 'profiles' }"
          :aria-selected="activeTab === 'profiles'"
          data-testid="profiles-tab-subscriptions"
          @click="activeTab = 'profiles'"
        >
          <span>{{ tr('订阅配置') }}</span>
          <span class="profiles-tab-count mono">{{ snap.profiles.length }}</span>
        </button>
        <button
          type="button"
          role="tab"
          class="profiles-tab"
          :class="{ active: activeTab === 'custom' }"
          :aria-selected="activeTab === 'custom'"
          data-testid="profiles-tab-custom"
          @click="activeTab = 'custom'"
        >
          <span>{{ tr('自建节点') }}</span>
          <span class="profiles-tab-count mono">{{ store.customNodes.value.nodes.length }}</span>
        </button>
      </div>

      <div
        v-if="activeTab === 'profiles' && (snap.profiles.length > 1 || profileQuery)"
        class="profiles-search-wrap"
      >
        <div class="search profiles-search">
          <Icon name="search" :size="15" />
          <input
            v-model="profileQuery"
            type="search"
            :placeholder="tr('筛选配置名称或域名')"
            data-testid="profile-search"
            data-page-search
          />
          <kbd v-if="!compact && !profileQuery" class="search-kbd" aria-hidden="true">/</kbd>
          <button
            v-if="profileQuery"
            type="button"
            class="icon-btn sm"
            :aria-label="tr('清空筛选')"
            data-testid="clear-profile-search"
            @click="profileQuery = ''"
          >
            <Icon name="x" :size="14" />
          </button>
        </div>
        <span v-if="profileNeedle && filteredProfiles.length > 0" class="toolbar-count small" data-testid="profile-match-count" aria-live="polite">
          {{ tr('匹配 {0} / {1}', { 0: filteredProfiles.length, 1: ordered.length }) }}
        </span>
      </div>
    </div>

    <template v-if="activeTab === 'profiles'">

    <div
      v-if="clipboardCandidate"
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
          class="btn primary sm"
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

    <div
      v-if="store.visualRuleWarnings.value.length > 0"
      class="banner warn small profiles-vr-warning"
      role="status"
      data-testid="profiles-visual-rule-warnings"
    >
      <Icon name="alert" :size="15" />
      <span class="grow">
        {{ tr('有 {0} 条可视化分流规则引用的策略组在当前配置中不存在，已被安全跳过。', { 0: store.visualRuleWarnings.value.length }) }}
      </span>
      <button type="button" class="btn ghost sm" @click="openVisualRules()">
        {{ tr('查看规则') }}
      </button>
    </div>

    <div
      v-if="showRefreshBanner"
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
      v-if="qrError"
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

    <EmptyState
      v-if="profilesEmpty"
      variant="no-data"
      icon="layers"
      :title="tr('还没有配置')"
      :description="tr('添加机场订阅链接，或导入本地 Clash / Mihomo 配置文件。')"
    >
      <template #action>
        <button type="button" class="btn primary sm" @click="store.adding.value = true"><Icon name="plus" :size="15" /> {{ tr('添加配置') }}</button>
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
        <button type="button" class="btn ghost sm" data-testid="clear-profile-filter" @click="profileQuery = ''">{{ tr('清空筛选') }}</button>
      </template>
    </EmptyState>

    <div v-else-if="filteredProfiles.length" class="profile-grid" :class="{ single: filteredProfiles.length === 1 }">
      <article
        v-for="profile in filteredProfiles"
        :key="profile.id"
        class="card profile"
        :class="{
          current: profile.current,
          failed: recovery[profile.id]?.reason || profile.override_error,
          busy: store.busy[`enable:${profile.id}`],
          'drag-over': dragOverProfileId === profile.id,
        }"
        :draggable="canReorderProfiles"
        :data-profile="profile.id"
        tabindex="0"
        :aria-current="profile.current ? 'true' : undefined"
        @click="onCardClick(profile)"
        @keydown="onCardKeydown($event, profile)"
        @contextmenu="openProfileContextMenu($event, profile)"
        @dragstart="onProfileDragStart($event, profile.id)"
        @dragover="onProfileDragOver($event, profile.id)"
        @drop="onProfileDrop($event, profile.id)"
        @dragend="onProfileDragEnd"
      >
        <header class="profile-head">
          <span class="sub-icon"><Icon :name="profile.kind === 'composite' ? 'layers' : profile.kind === 'local' ? 'file' : 'link'" /></span>
          <div class="grow min0">
            <div class="profile-name">
              <strong :title="profile.name">{{ profile.name }}</strong>
              <span v-if="profile.current" class="tag accent profile-active-tag">{{ tr('使用中') }}</span>
              <span v-else class="profile-switch-hint" data-testid="profile-switch-hint" aria-hidden="true">{{ tr('点击启用') }}</span>
            </div>
            <p class="profile-source ellipsis" data-testid="profile-source">
              {{ profileSubtitle(profile) }}
            </p>
          </div>
          <span
            v-if="profileStatus(profile)"
            class="tag sm profile-status"
            :class="profileStatus(profile)!.tone"
            :data-status="profileStatus(profile)!.id"
            data-testid="profile-status"
          >{{ profileStatus(profile)!.label }}</span>
          <span v-if="store.busy[`enable:${profile.id}`]" class="spinner sm" />
          <button
            v-if="profile.kind === 'subscription'"
            type="button"
            class="icon-btn"
            :title="store.busy[`update:${profile.id}`] ? tr('更新中') : tr('更新订阅')"
            :aria-label="store.busy[`update:${profile.id}`] ? tr('更新中') : tr('更新订阅')"
            :aria-busy="store.busy[`update:${profile.id}`] || undefined"
            :disabled="store.busy[`update:${profile.id}`]"
            @click.stop="store.update(profile.id)"
          >
            <span v-if="store.busy[`update:${profile.id}`]" class="spinner sm" aria-hidden="true" />
            <Icon v-else name="refresh" />
          </button>
          <button
            v-else-if="profile.kind === 'composite'"
            type="button"
            class="icon-btn"
            :title="store.busy[`composite:resync:${profile.id}`] ? tr('更新中') : tr('重新合成')"
            :aria-label="tr('重新合成')"
            :aria-busy="store.busy[`composite:resync:${profile.id}`] || undefined"
            :disabled="store.busy[`composite:resync:${profile.id}`]"
            :data-testid="`resync-composite-${profile.id}`"
            @click.stop="store.resyncCompositeProfile(profile.id)"
          >
            <span v-if="store.busy[`composite:resync:${profile.id}`]" class="spinner sm" aria-hidden="true" />
            <Icon v-else name="refresh" />
          </button>
          <div class="menu-anchor" @click.stop @keydown.esc.stop.prevent="closeProfileMenu(true)">
            <button
              type="button"
              class="icon-btn"
              :aria-label="tr('更多操作')"
              aria-haspopup="menu"
              :aria-expanded="menuFor === profile.id"
              :data-menu-trigger="profile.id"
              @click="menuFor = menuFor === profile.id ? null : profile.id"
            >
              <Icon name="more" />
            </button>
            <Menu
              :open="menuFor === profile.id"
              :items="menuItems(profile)"
              :label="tr('配置操作')"
              @select="(item) => selectMenuItem(profile, item)"
              @close="closeProfileMenu(false)"
            />
          </div>
        </header>

        <div v-if="usagePercent(profile.used, profile.total) != null || profile.expire" class="usage">
          <div v-if="usagePercent(profile.used, profile.total) != null" class="usage-bar">
            <span
              :style="{ width: `${(usagePercent(profile.used, profile.total) ?? 0) > 0 ? Math.max(usagePercent(profile.used, profile.total) ?? 0, 1.5) : 0}%` }"
              :class="{
                danger: (usagePercent(profile.used, profile.total) ?? 0) >= 98 || (Boolean(profile.expire) && daysLeft(profile.expire!) < 0),
                warn: (usagePercent(profile.used, profile.total) ?? 0) > 85 && (usagePercent(profile.used, profile.total) ?? 0) < 98 && (!profile.expire || daysLeft(profile.expire) >= 0),
              }"
            />
          </div>
          <div class="usage-text small">
            <span v-if="usagePercent(profile.used, profile.total) != null" class="mono">
              {{ formatBytes(profile.used) }} / {{ formatBytes(profile.total) }}
              <span v-if="profile.total != null && profile.used != null && profile.total > 0" class="muted"> {{ tr('· 剩 {0}', { 0: formatBytes(Math.max(0, profile.total - profile.used)) }) }}
              </span>
            </span>
            <span v-else class="muted">{{ tr('不限流量') }}</span>
            <span
              v-if="profile.expire"
              :class="{
                'text-error': daysLeft(profile.expire) < 0,
                'text-warn': daysLeft(profile.expire) >= 0 && daysLeft(profile.expire) <= 7,
              }"
            >
              {{
                daysLeft(profile.expire) < 0
                  ? tr('已过期')
                  : daysLeft(profile.expire) <= 14
                    ? tr('{0} 到期 · 剩 {1} 天', { 0: formatDate(profile.expire), 1: daysLeft(profile.expire) })
                    : tr('{0} 到期', { 0: formatDate(profile.expire) })
              }}
            </span>
          </div>
        </div>

        <footer class="profile-foot small muted">
          <span>
            <Icon name="clock" :size="13" />
            {{ profile.kind === 'subscription' ? recovery[profile.id]!.success : formatRelative(profile.updated_ms ?? profile.last_success_ms) }}
          </span>
          <span v-if="profile.kind === 'subscription' && recovery[profile.id]?.reason">{{ recovery[profile.id]!.attempt }}</span>
          <span v-if="profile.proxy_count"><Icon name="globe" :size="13" />{{ profile.proxy_count }} {{ tr('节点') }}</span>
          <span v-if="profile.interval_hours"><Icon name="refresh" :size="13" />{{ profile.interval_hours >= 24 && profile.interval_hours % 24 === 0 ? tr('{0} 天', { 0: profile.interval_hours / 24 }) : tr('{0} 时', { 0: profile.interval_hours }) }}</span>
          <span v-if="profile.kind === 'composite'" class="tag accent sm" data-testid="profile-composite-tag">{{ tr('组合配置') }}</span>
          <button
            v-if="profile.override_text.trim()"
            type="button"
            class="tag tag-btn"
            :title="tr('点击编辑覆写')"
            data-testid="quick-override"
            @click.stop="openYaml(profile, 'override')"
          > {{ tr('覆写') }} </button>
          <button
            v-if="boundOverrideCount(profile) > 0"
            type="button"
            class="tag tag-btn accent"
            :title="tr('点击管理此配置关联的覆写库条目')"
            data-testid="profile-override-library-badge"
            @click.stop="openOverrideLibrary(profile.id)"
          >
            {{ tr('覆写库 +{0}', { 0: boundOverrideCount(profile) }) }}
          </button>
          <span v-if="profile.age_recipients.length" class="tag" :title="tr('订阅内容使用 age 私钥解密')"><Icon name="shield" :size="11" />age</span>
          <span
            v-if="profile.current && overlayActiveCount > 0"
            class="tag accent sm profile-overlay-tag"
            :title="tr('已叠加 {0} 个自建节点到当前订阅', { 0: overlayActiveCount })"
            data-testid="profile-overlay-badge"
          >
            <Icon name="layers" :size="11" />+{{ overlayActiveCount }} {{ tr('自建') }}
          </span>
        </footer>
        <p
          v-if="profile.kind === 'composite' && profile.composite?.missing_members?.length"
          class="banner warn small profile-composite-warning"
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
          class="field-error small profile-inline-error"
          :data-update-state="store.profileUpdates[profile.id]?.state === 'failure' ? 'failure' : undefined"
          role="alert"
        >
          <Icon name="alert" :size="13" />
          <span class="grow min0">
            {{ tr(recovery[profile.id]!.reason!) }}
            <strong v-if="profile.kind === 'subscription'">{{ recovery[profile.id]!.version }}</strong>
          </span>
          <button
            v-if="profile.kind === 'subscription' && !(profile.override_error && recovery[profile.id]?.action === 'override')"
            type="button"
            class="btn ghost sm"
            :data-testid="recoveryTestId(profile.id)"
            :disabled="store.busy[`update:${profile.id}`]"
            @click.stop="recover(profile)"
          >
            {{ recovery[profile.id]!.label }}
          </button>
        </p>
        <p v-if="profile.override_error" class="field-error small profile-inline-error">
          <Icon name="alert" :size="13" />
          <span class="grow min0">{{ profile.override_error }}</span>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="override-fix"
            @click.stop="openYaml(profile, 'override')"
          > {{ tr('修改覆写') }} </button>
        </p>
        <div
          v-if="store.profileUpdates[profile.id]?.state === 'updating' || (store.profileUpdates[profile.id]?.state === 'success' && !recovery[profile.id]?.reason && !profile.override_error)"
          class="profile-update small"
          :data-update-state="store.profileUpdates[profile.id]?.state"
          aria-live="polite"
        >
          <template v-if="store.profileUpdates[profile.id]?.state === 'updating'">
            <span class="muted">{{ tr('更新中') }}</span>
          </template>
          <template v-else-if="store.profileUpdates[profile.id]?.state === 'success'">
            <span class="text-ok"><Icon name="check" :size="13" /> {{ tr('已更新') }}</span>
          </template>
        </div>
      </article>
    </div>

      <section
        v-if="store.customNodesVisible.value && !store.hasCustomNodes.value && !store.customProfileActive.value"
        class="card custom-nodes-entry"
        data-testid="custom-nodes-entry"
      >
        <div class="custom-entry-main grow min0">
          <div class="custom-entry-icon" aria-hidden="true">
            <Icon name="layers" :size="16" />
          </div>
          <div class="custom-entry-body grow min0">
            <div class="custom-panel-title-row">
              <h2>{{ t('customNodes.title') }}</h2>
            </div>
            <p class="muted small ellipsis">{{ t('customNodes.subtitle') }}</p>
          </div>
        </div>
        <div class="custom-entry-actions">
          <button
            type="button"
            class="btn ghost sm"
            data-testid="add-custom-node-manual"
            @click="openCustomAdd"
          >
            <Icon name="plus" :size="14" /> {{ tr('手动添加') }}
          </button>
          <button
            type="button"
            class="btn tonal sm"
            data-testid="add-custom-node-entry"
            @click="openCustomImport()"
          >
            <Icon name="link" :size="14" /> {{ t('customNodes.import') }}
          </button>
          <button
            type="button"
            class="icon-btn sm"
            :title="tr('关闭自建节点')"
            :aria-label="tr('关闭自建节点')"
            data-testid="dismiss-custom-nodes"
            @click="dismissCustomNodesOpen = true"
          >
            <Icon name="x" :size="14" />
          </button>
        </div>
      </section>
    </template>

    <CustomNodesPanel
      v-else
      :compact="compact"
      @open-import="openCustomImport"
      @open-add="openCustomAdd"
      @open-edit="openCustomEdit"
      @open-rules="landingRulesOpen = true"
    />

    <Modal
      :open="Boolean(editing)"
      :title="tr('编辑配置信息')"
      detent="medium"
      :before-close="beforeEditClose"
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
          <h3 class="pf-group-title">{{ tr('基本信息') }}</h3>
          <div class="pf-card">
            <label class="pf-field">
              <span class="pf-label-row">
                <span class="pf-label">{{ tr('名称') }}</span>
                <span v-if="editFieldStatus('name') === 'saved'" class="tag ok sm" data-testid="field-state-name"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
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
                <span v-if="editFieldStatus('url') === 'saved'" class="tag ok sm" data-testid="field-state-url"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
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
                  <span v-if="editFieldStatus('interval') === 'saved'" class="tag ok sm" data-testid="field-state-interval"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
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
                    <span v-if="editFieldStatus('auto') === 'saved'" class="tag ok sm" data-testid="field-state-auto"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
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
              <span v-if="editing.age_recipients.length && !ageClear" class="tag sm">{{ tr('已配置私钥') }}</span>
              <span v-if="form.userAgent.trim()" class="tag accent sm">{{ tr('已自定义 UA') }}</span>
            </summary>
            <div class="pf-card">
              <div class="pf-field age-field" data-testid="age-field">
                <span class="pf-label-row">
                  <span class="pf-label">{{ tr('age 私钥') }}</span>
                  <span v-if="editFieldStatus('age') === 'saved'" class="tag ok sm" data-testid="field-state-age"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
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
                  <span v-if="editFieldStatus('userAgent') === 'saved'" class="tag ok sm" data-testid="field-state-userAgent"><Icon name="check" :size="11" />{{ tr('已保存') }}</span>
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
      :before-close="beforeYamlClose"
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
        <ul v-if="preview.steps?.length" class="preview-steps-list" data-testid="override-preview-steps">
          <li v-for="(step, idx) in preview.steps" :key="`${step.source_id}-${idx}`" class="preview-step-row small">
            <div class="preview-step-head">
              <strong>{{ step.name }}</strong>
              <span class="tag sm mono">{{ step.kind }}</span>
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
                  <span v-for="key in activePipelineStage.changed_keys" :key="key" class="tag sm mono">{{ key }}</span>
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
                  <span class="tag sm mono">{{ step.kind }}</span>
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

    <Modal :open="discardOpen" :title="tr('放弃未保存的修改？')" @close="keepEditing">
      <p>{{ tr('关闭后，这次对「') }}{{ yaml?.profile.name }}{{ tr('」的修改不会保存。') }}</p>
      <template #footer>
        <button type="button" class="btn ghost" data-testid="keep-editing" @click="keepEditing">{{ tr('继续编辑') }}</button>
        <button type="button" class="btn danger" data-testid="discard-edits" @click="discardChanges">{{ tr('放弃修改') }}</button>
      </template>
    </Modal>

    <Modal :open="editDiscardOpen" :title="tr('放弃未保存的修改？')" @close="editDiscardOpen = false">
      <p>{{ tr('关闭后，这次对「{0}」的信息修改不会保存。', { 0: editing?.name ?? '' }) }}</p>
      <template #footer>
        <button type="button" class="btn ghost" @click="editDiscardOpen = false">{{ tr('继续编辑') }}</button>
        <button type="button" class="btn danger" data-testid="discard-profile-edit" @click="discardEditChanges">{{ tr('放弃修改') }}</button>
      </template>
    </Modal>

    <Modal :open="dismissCustomNodesOpen" :title="tr('关闭自建节点功能？')" @close="dismissCustomNodesOpen = false">
      <p>{{ tr('关闭后会隐藏自建节点入口并停止叠加自建节点，已保存的节点数据会保留，随时可在设置中重新开启。') }}</p>
      <template #footer>
        <button type="button" class="btn ghost" @click="dismissCustomNodesOpen = false">{{ tr('取消') }}</button>
        <button type="button" class="btn danger" data-testid="confirm-dismiss-custom-nodes" @click="confirmDismissCustomNodes">{{ tr('确认关闭') }}</button>
      </template>
    </Modal>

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

        <div class="sub-qr-url-card">
          <div class="sub-qr-url-head">
            <span class="pf-label">{{ tr('订阅链接') }}</span>
            <button
              type="button"
              class="link-btn small"
              data-testid="sub-qr-toggle-secret"
              @click="qrShareRevealUrl = !qrShareRevealUrl"
            >
              <Icon :name="qrShareRevealUrl ? 'eye-off' : 'eye'" :size="13" />
              {{ qrShareRevealUrl ? tr('隐藏敏感字段') : tr('显示敏感字段') }}
            </button>
          </div>
          <p class="url-box mono small sub-qr-url-text" data-testid="sub-qr-url">
            {{ qrShareRevealUrl ? qrShareProfile.source : redactSecretUrl(qrShareProfile.source) }}
          </p>
        </div>

        <div v-if="!qrShareConfirmed" class="sub-qr-confirm-box">
          <button
            type="button"
            class="btn primary"
            data-testid="confirm-show-sub-qr"
            @click="confirmShowSubQr"
          >
            <Icon name="grid" :size="14" />{{ tr('确认显示二维码') }}
          </button>
        </div>

        <div v-else class="sub-qr-canvas-wrap" data-testid="sub-qr-result">
          <div v-if="qrShareLoading" class="muted small">
            <span class="spinner xs" aria-hidden="true" /> {{ tr('正在加载') }}
          </div>
          <p v-else-if="qrShareError" class="field-error small" role="alert">
            <Icon name="alert" :size="14" /> {{ qrShareError }}
          </p>
          <div v-else-if="qrSharePath && qrShareSize > 0" class="sub-qr-frame">
            <svg
              class="sub-qr-svg"
              :viewBox="`0 0 ${qrShareSize} ${qrShareSize}`"
              role="img"
              :aria-label="qrShareProfile.name"
              shape-rendering="crispEdges"
              data-testid="sub-share-qr-svg"
            >
              <rect width="100%" height="100%" fill="#ffffff" />
              <path :d="qrSharePath" fill="#000000" />
            </svg>
          </div>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn ghost" @click="closeSubQrShare">{{ tr('关闭') }}</button>
        <button
          v-if="qrShareProfile"
          type="button"
          class="btn primary"
          data-testid="sub-qr-copy-link"
          @click="copyLink(qrShareProfile)"
        >
          <Icon name="copy" :size="14" />{{ tr('复制链接') }}
        </button>
      </template>
    </Modal>

    <!-- Composite profile create/edit modal (R8) -->
    <Modal
      :open="compositeModalOpen"
      :title="compositeEditingId ? tr('编辑组合源') : tr('创建组合配置')"
      detent="medium"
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

        <section class="pf-group">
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
        </section>

        <p v-if="compositeModalError" class="field-error pf-error" role="alert" data-testid="composite-modal-error">
          <Icon name="alert" :size="13" />
          <span>{{ tr(compositeModalError) }}</span>
        </p>
        <button type="submit" hidden aria-hidden="true" tabindex="-1" />
      </form>
      <template #footer>
        <button type="button" class="btn ghost" :disabled="store.busy['composite:save']" @click="closeCompositeEditor">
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

    <OverrideLibraryModal
      v-if="overrideLibraryOpen"
      :open="overrideLibraryOpen"
      :profile-id="overrideLibraryProfileId"
      :compact="compact"
      @close="overrideLibraryOpen = false"
    />

    <VisualRulesModal
      v-if="visualRulesOpen"
      :open="visualRulesOpen"
      :profile-id="visualRulesProfileId"
      :compact="compact"
      @close="visualRulesOpen = false"
    />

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
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card, 16px);
  background: color-mix(in srgb, var(--surface-2) 78%, var(--surface));
  box-shadow: var(--card-highlight);
}

/* Hairlines inset to the text column, like the app's grouped lists. */
.pf-card > * + * {
  background-image: linear-gradient(var(--separator, var(--border)), var(--separator, var(--border)));
  background-position: right top;
  background-repeat: no-repeat;
  background-size: calc(100% - 16px) 0.5px;
}

.pf-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 11px 14px 11px 16px;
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
  height: 30px;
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
  padding: 9px 14px 9px 16px;
  transition: opacity var(--dur-fast) var(--ease);
}

/* Options that depend on the automatic test sit one step in. */
.pf-row.sub {
  padding-left: 30px;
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

/* ── Subscription cards (Unified Modern Flagship elevated cards) ── */
.profile-grid {
  gap: 14px;
}

.card.profile {
  position: relative;
  gap: 13px;
  padding: 16px 17px;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card, 16px);
  background: var(--card-bg);
  box-shadow: var(--card-shadow), var(--card-highlight);
  overflow: visible;
  transition: border-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

@media (hover: hover) {
  .card.profile:hover:not(.current) {
    transform: translateY(-1px);
    border-color: var(--border-input);
    box-shadow: var(--shadow-md), var(--card-highlight);
  }
}

.card.profile.current {
  background: linear-gradient(
    158deg,
    color-mix(in srgb, var(--accent-soft) 56%, var(--surface)) 0%,
    var(--card-bg) 62%
  );
  border-color: var(--accent-border);
  box-shadow:
    0 0 0 1px color-mix(in srgb, var(--accent) 22%, transparent),
    var(--card-shadow),
    var(--card-highlight);
}

.card.profile.current::before {
  content: '';
  position: absolute;
  left: 0;
  top: var(--radius-card, 16px);
  bottom: var(--radius-card, 16px);
  width: 3px;
  border-radius: 0 3px 3px 0;
  background: var(--accent);
}

.card.profile.failed:not(.current) {
  border-color: color-mix(in srgb, var(--poor) 38%, var(--card-border));
  box-shadow: var(--card-shadow), var(--card-highlight);
}

.profile .sub-icon {
  width: 36px;
  height: 36px;
  border-radius: 11px;
  border: 1px solid var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent-ink);
  box-shadow: var(--card-highlight);
}

.profile:not(.current) .sub-icon {
  border-color: var(--card-border-subtle);
  background: var(--surface-2);
  color: var(--text-2);
  box-shadow: none;
}

.profile .profile-name strong {
  font-size: var(--type-title-3, 16.5px);
  font-weight: 650;
  letter-spacing: -0.015em;
}

.profile-source {
  margin: 2px 0 0;
  font-size: var(--type-footnote, 12.5px);
  color: var(--text-3);
}

.profile-status {
  flex: none;
}

.profile-head .icon-btn {
  position: relative;
  flex: none;
  width: 34px;
  height: 34px;
  border-radius: var(--radius-control);
  color: var(--text-2);
}

.profile-head .icon-btn:hover:not(:disabled) {
  background: var(--hover);
  color: var(--text);
}

:global(.compact .profile-head) {
  gap: 8px;
}

:global(.compact .profile-head .icon-btn) {
  width: 34px;
  height: 34px;
  min-width: 34px;
  min-height: 34px;
}

:global(.compact .profile-head .icon-btn::after) {
  content: '';
  position: absolute;
  inset: -5px;
}

.profile .usage {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 10px 12px;
  border-radius: 12px;
  border: 1px solid var(--card-border-subtle);
  background: color-mix(in srgb, var(--surface-2) 72%, transparent);
}

.card.profile.current .usage {
  background: color-mix(in srgb, var(--surface) 64%, transparent);
  border-color: color-mix(in srgb, var(--accent-border) 50%, var(--card-border-subtle));
}

.profile .usage-bar {
  height: 7px;
  border-radius: var(--radius-pill);
  background: var(--control-track);
}

.profile .usage-bar span {
  background: var(--flow-gradient);
}

.profile .usage-bar span.warn {
  background: var(--flow-gradient-warn);
}

.profile .usage-bar span.danger {
  background: var(--poor);
}

.profile .usage-text {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 6px 12px;
  margin-top: 0;
  font-size: var(--type-footnote, 12.5px);
  font-variant-numeric: tabular-nums;
}

.profile .usage-text .text-warn {
  color: var(--fair-ink);
  font-weight: 620;
}

.profile .usage-text .text-error {
  color: var(--poor-ink);
  font-weight: 640;
}

.profile-foot {
  gap: 7px 12px;
  color: var(--text-3);
  font-size: var(--type-caption, 11.5px);
  font-variant-numeric: tabular-nums;
}

.profile-inline-error {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--poor-soft);
  border: 1px solid color-mix(in srgb, var(--poor) 22%, transparent);
}

.profile-inline-error strong {
  display: block;
  color: var(--text);
}

.profile-inline-error .btn,
.profile-update .btn {
  flex: none;
  margin-left: 0;
}

/* ── Page-level tools: secondary buttons in the header tool area (desktop) ── */
.profiles-head-tools {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding-right: 8px;
  margin-right: 2px;
  border-right: 1px solid var(--border);
}

.profiles-tool {
  position: relative;
  gap: 6px;
}

.profiles-tool .icon {
  color: var(--text-3);
}

.profiles-tool.warn {
  border-color: color-mix(in srgb, var(--fair) 34%, var(--card-border));
}

.profiles-tool.warn .icon {
  color: var(--fair-ink, var(--fair));
}

/* Keep tool labels readable on all desktop widths (1024px+); tighten spacing on narrower viewports instead of hiding text. */
@media (max-width: 1100px) {
  .profiles-head-tools {
    gap: 4px;
    padding-right: 6px;
  }
  .profiles-tool {
    padding-inline: 8px;
  }
}

.profiles-tool-count {
  min-width: 18px;
  padding: 0 5px;
  border-radius: var(--radius-pill, 999px);
  background: var(--accent-soft);
  color: var(--accent-ink, var(--accent));
  font-size: var(--type-caption, 11.5px);
  font-variant-numeric: tabular-nums;
  line-height: 18px;
  text-align: center;
}

@media (prefers-reduced-motion: reduce) {
  .card.profile,
  .pf-field,
  .pf-row,
  .pf-fold-chevron,
  .profiles-tool {
    transition: none;
  }
  .card.profile:hover:not(.current) {
    transform: none;
  }
}

.profiles-refresh-banner {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 15px;
  border-radius: var(--radius-card);
  border: 1px solid var(--card-border);
  background: var(--card-bg);
  box-shadow: var(--card-shadow), var(--card-highlight);
  color: var(--text);
}

.profiles-refresh-banner.running {
  border-color: color-mix(in srgb, var(--accent) 32%, var(--border));
  background: color-mix(in srgb, var(--accent-soft) 55%, var(--surface));
}

.profiles-refresh-banner.ok {
  border-color: color-mix(in srgb, var(--good) 35%, var(--border));
  background: color-mix(in srgb, var(--good) 8%, var(--surface));
}

.profiles-refresh-banner.warn {
  border-color: color-mix(in srgb, var(--poor) 38%, var(--border));
  background: color-mix(in srgb, var(--poor) 8%, var(--surface));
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
  border: 1px solid var(--border);
  border-radius: var(--radius-control);
  background: var(--sunken);
  overflow: hidden;
}

.override-diff-stats {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 5px 10px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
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

.profiles-more-btn {
  position: relative;
  min-width: 34px;
  padding: 0 9px;
  gap: 5px;
}

.profiles-more-btn .menu-trigger-dot {
  top: -2px;
  right: -2px;
  box-shadow: 0 0 0 2px var(--bg);
}

/* Compact: title block and icon actions share one row; the title truncates first. */
:global(.compact .page.profiles .page-head) {
  flex-wrap: nowrap;
  align-items: center;
  column-gap: 10px;
}

:global(.compact .page.profiles .page-head > .min0) {
  flex: 1 1 auto;
  min-width: 0;
}

:global(.compact .page.profiles .page-head .meta-line) {
  flex-wrap: nowrap;
  overflow: hidden;
  white-space: nowrap;
}

:global(.compact .page.profiles .page-head .head-actions) {
  flex: none;
  flex-wrap: nowrap;
  justify-content: flex-end;
  gap: 6px;
}

:global(.compact .page.profiles .page-head .head-actions .btn) {
  min-width: var(--touch-min, 44px);
  min-height: var(--touch-min, 44px);
  padding: 0;
  justify-content: center;
}

.profiles-qr-error {
  align-items: center;
}

.head-actions .btn.has-warn {
  border-color: color-mix(in srgb, var(--fair) 55%, var(--border));
}

.profile[draggable="true"] {
  cursor: grab;
}

.profile.drag-over {
  border-color: var(--accent);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 22%, transparent);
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
  padding: 6px 8px;
  border-radius: var(--radius-control);
  border: 1px solid var(--border);
  background: var(--sunken);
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
  padding: 11px 14px;
  border-radius: var(--radius-card);
  border: 1px solid var(--accent-border);
  background: color-mix(in srgb, var(--accent-soft) 55%, var(--surface));
  box-shadow: var(--card-shadow), var(--card-highlight);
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

.profile-composite-warning {
  margin: 0;
  align-items: center;
}

.sub-qr-modal {
  gap: 12px;
}

.sub-qr-url-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.sub-qr-url-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.sub-qr-url-text {
  margin: 0;
  word-break: break-all;
}

.sub-qr-confirm-box {
  display: flex;
  justify-content: center;
  padding: 14px 10px;
  border-radius: var(--radius-card);
  border: 1px dashed var(--border-input);
  background: var(--sunken);
}

.sub-qr-canvas-wrap {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 16px;
  border-radius: var(--radius-card);
  background: var(--sunken);
  border: 1px solid var(--border);
}

.sub-qr-frame {
  padding: 10px;
  border-radius: 12px;
  background: #ffffff;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.08);
  line-height: 0;
}

.sub-qr-svg {
  width: 196px;
  height: 196px;
  display: block;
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
  font-size: 11px;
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
  border: 1px solid var(--border);
  background: var(--sunken);
  max-height: min(36vh, 300px);
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
