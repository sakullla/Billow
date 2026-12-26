<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import SelectField from './SelectField.vue'
import Toggle from './Toggle.vue'
import SettingsRow from './settings/SettingsRow.vue'
import SettingsSection from './settings/SettingsSection.vue'
import { formatRelative } from '../lib/format'
import { t, tr } from '../lib/i18n'
import { useStore } from '../lib/store'
import {
  BACKUP_CATEGORIES,
  type BackupCategory,
  type BackupDiffSummary,
  type CategoryDiff,
  type CategorySource,
  type ProfileNameConflictPolicy,
  type RemoteBackup,
  type RemoteBackupDetail,
  type SyncConflictResolution,
  type WebdavSettings,
} from '../lib/types'

/**
 * 备份与恢复 (R38, R7): a local file next to the other exports, and a WebDAV
 * folder where uploading and restoring only happen when the user presses a
 * button (R45). Every restore decrypts & previews first, then confirms once
 * with sensitive-data guidance.
 */
defineProps<{ compact?: boolean }>()

const store = useStore()

const ENCRYPTED_NAMES_KEY = 'billow.backupEncryptedNames'
const MAX_ENCRYPTED_NAME_CACHE = 100

function loadCachedEncryptedNames(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(ENCRYPTED_NAMES_KEY)
    if (!raw) return {}
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) return {}
    const out: Record<string, boolean> = {}
    for (const item of list) {
      if (typeof item === 'string' && item) out[item] = true
    }
    return out
  } catch {
    return {}
  }
}

function saveCachedEncryptedNames(map: Record<string, boolean>) {
  try {
    const names = Object.entries(map)
      .filter(([, encrypted]) => encrypted)
      .map(([name]) => name)
      .slice(-MAX_ENCRYPTED_NAME_CACHE)
    if (names.length) localStorage.setItem(ENCRYPTED_NAMES_KEY, JSON.stringify(names))
    else localStorage.removeItem(ENCRYPTED_NAMES_KEY)
  } catch {
    /* storage unavailable */
  }
}

const fileInput = ref<HTMLInputElement | null>(null)
const passphraseInputEl = ref<HTMLInputElement | null>(null)
const exporting = ref(false)
const exported = ref<string | null>(null)
const copiedPath = ref(false)
const localError = ref<string | null>(null)
let copiedPathTimer: ReturnType<typeof setTimeout> | null = null

// Optional passphrase encryption for local export and WebDAV upload (R9); never persisted.
const encryptEnabled = ref(false)
const encryptPassphrase = ref('')
const encryptConfirm = ref('')
const showEncryptPassphrase = ref(false)
const encryptError = ref<string | null>(null)
const webdavEncryptError = ref<string | null>(null)
const encryptedRemote = ref<Record<string, boolean>>(loadCachedEncryptedNames())

function rememberRemoteEncrypted(name: string, encrypted: boolean) {
  const next = { ...encryptedRemote.value }
  if (encrypted) next[name] = true
  else delete next[name]
  encryptedRemote.value = next
  saveCachedEncryptedNames(next)
}

function isRemoteEncrypted(item: RemoteBackup): boolean {
  return Boolean(item.encrypted || encryptedRemote.value[item.name])
}

const encryptValidationError = computed(() => {
  if (!encryptEnabled.value) return null
  if (encryptConfirm.value && encryptPassphrase.value !== encryptConfirm.value) {
    return t('backup.encrypt.mismatch')
  }
  return null
})

const encryptPassphraseReady = computed(
  () => Boolean(encryptEnabled.value && encryptPassphrase.value && encryptPassphrase.value === encryptConfirm.value),
)

function clearEncryptErrors() {
  encryptError.value = null
  webdavEncryptError.value = null
}

function onToggleEncrypt(on: boolean) {
  encryptEnabled.value = on
  clearEncryptErrors()
  if (!on) {
    encryptPassphrase.value = ''
    encryptConfirm.value = ''
    showEncryptPassphrase.value = false
  }
}

function focusPassphraseInput() {
  const el = passphraseInputEl.value
  if (!el) return
  el.scrollIntoView?.({ block: 'center', behavior: 'auto' })
  el.focus()
}

function resolveWritePassphrase(
  source: 'local' | 'webdav',
): { ok: true; passphrase: string | null } | { ok: false } {
  if (!encryptEnabled.value) {
    clearEncryptErrors()
    return { ok: true, passphrase: null }
  }
  if (!encryptPassphrase.value) {
    const msg = t('backup.encrypt.required')
    encryptError.value = msg
    if (source === 'webdav') {
      webdavEncryptError.value = msg
      store.toast(msg, 'error')
    }
    return { ok: false }
  }
  if (encryptPassphrase.value !== encryptConfirm.value) {
    const msg = t('backup.encrypt.mismatch')
    encryptError.value = msg
    if (source === 'webdav') {
      webdavEncryptError.value = msg
      store.toast(msg, 'error')
    }
    return { ok: false }
  }
  clearEncryptErrors()
  return { ok: true, passphrase: encryptPassphrase.value }
}

type PendingRestore =
  | {
      kind: 'local'
      name: string
      file: File
      text: string
      encrypted?: boolean
      passphrase?: string | null
      detail?: RemoteBackupDetail | null
    }
  | {
      kind: 'remote'
      name: string
      device?: string
      modified?: string | null
      size?: number | null
      encrypted?: boolean
      passphrase?: string | null
      detail?: RemoteBackupDetail | null
    }
const pending = ref<PendingRestore | null>(null)
const restoring = ref(false)
const probingRestoreName = ref<string | null>(null)

// Selective category restore & diff preview (R7)
type RestoreMode = 'full' | 'selective'
const restoreMode = ref<RestoreMode>('full')
const restoreCategories = ref<BackupCategory[]>([...BACKUP_CATEGORIES])
const restoreProfileConflict = ref<ProfileNameConflictPolicy>('overwrite')
const pendingDiff = ref<BackupDiffSummary | null>(null)
const pendingDiffLoading = ref(false)
const pendingDiffError = ref<string | null>(null)
let pendingDiffTicket = 0

function categoryLabel(category: BackupCategory): string {
  switch (category) {
    case 'profiles':
      return tr('配置列表')
    case 'override_library':
      return tr('覆写库')
    case 'visual_rules':
      return tr('可视化规则')
    case 'custom_nodes':
      return tr('自建节点')
    case 'app_settings':
      return tr('应用设置')
  }
}

function categoryDiffSummaryText(cat: CategoryDiff): string {
  if (!cat.changed) return tr('无变更')
  return tr('新增 {0} · 变更 {1} · 移除 {2}', {
    0: cat.added.length,
    1: cat.modified.length,
    2: cat.removed.length,
  })
}

function toggleRestoreCategory(category: BackupCategory) {
  if (restoreCategories.value.includes(category)) {
    restoreCategories.value = restoreCategories.value.filter((item) => item !== category)
  } else {
    restoreCategories.value = [...restoreCategories.value, category]
  }
}

function diffForCategory(summary: BackupDiffSummary | null | undefined, category: BackupCategory): CategoryDiff | null {
  return summary?.categories.find((item) => item.category === category) ?? null
}

const restoreCategoryError = computed(() =>
  restoreMode.value === 'selective' && restoreCategories.value.length === 0
    ? tr('请至少选择一个要恢复的分类')
    : null,
)

watch(pending, async (target) => {
  const ticket = ++pendingDiffTicket
  restoreMode.value = 'full'
  restoreCategories.value = [...BACKUP_CATEGORIES]
  restoreProfileConflict.value = 'overwrite'
  pendingDiff.value = null
  pendingDiffError.value = null
  if (!target) {
    pendingDiffLoading.value = false
    return
  }
  pendingDiffLoading.value = true
  try {
    const diff =
      target.kind === 'local'
        ? await store.diffBackupText(target.text, target.passphrase ?? null)
        : await store.diffRemoteBackup(target.name, target.passphrase ?? null)
    if (ticket !== pendingDiffTicket) return
    pendingDiff.value = diff
    const changed = diff.categories.filter((c) => c.changed).map((c) => c.category)
    if (changed.length > 0) {
      restoreCategories.value = changed
    }
  } catch (error) {
    if (ticket !== pendingDiffTicket) return
    pendingDiffError.value = reason(error)
  } finally {
    if (ticket === pendingDiffTicket) pendingDiffLoading.value = false
  }
})

type DecryptPrompt =
  | {
      kind: 'local'
      name: string
      file: File
      text: string
      detail: RemoteBackupDetail | null
      error: string | null
    }
  | {
      kind: 'remote'
      name: string
      device?: string
      modified?: string | null
      size?: number | null
      detail: RemoteBackupDetail | null
      error: string | null
    }
const decryptPrompt = ref<DecryptPrompt | null>(null)
const decryptPassphrase = ref('')
const showDecryptPassphrase = ref(false)
const decrypting = ref(false)

const emptyWebdav = (): WebdavSettings => ({ url: '', username: '', password: '', folder: null, available: false })
const savedAccount = ref<WebdavSettings>(emptyWebdav())
const form = ref<WebdavSettings>(emptyWebdav())
const available = ref(false)
const editingAccount = ref(true)
const showPassword = ref(false)
const testing = ref(false)
const uploading = ref(false)
const listing = ref(false)
const testError = ref<string | null>(null)
const listError = ref<string | null>(null)
const uploaded = ref<string | null>(null)
const remote = ref<RemoteBackup[]>([])
const listed = ref(false)

/**
 * One WebDAV dialog at a time: the account details, forgetting the account,
 * a cloud backup's details, or deleting a cloud backup. Nothing here touches
 * the cloud without a confirmation (R45).
 */
type WebdavDialog =
  | { kind: 'account' }
  | { kind: 'clear-account'; error: string | null }
  | { kind: 'delete-all'; error: string | null }
  | {
      kind: 'backup'
      item: RemoteBackup
      detail: RemoteBackupDetail | null
      error: string | null
      unlocked: boolean
      passphrase: string | null
      unlockError: string | null
      unlocking: boolean
    }
  | { kind: 'delete-backup'; item: RemoteBackup; error: string | null }
const dialog = ref<WebdavDialog | null>(null)
const dialogBusy = ref(false)
const detailPassword = ref(false)
const detailUnlockPassphrase = ref('')
const showDetailUnlockPassphrase = ref(false)
const hasAccount = computed(() => Boolean(savedAccount.value.url || savedAccount.value.username || savedAccount.value.password || form.value.url || form.value.username || form.value.password))
const draftDirty = computed(
  () =>
    form.value.url.trim() !== savedAccount.value.url.trim() ||
    form.value.username.trim() !== savedAccount.value.username.trim() ||
    form.value.password !== savedAccount.value.password,
)

// ── WebDAV bidirectional auto-sync & conflict resolution (R6)
const sync = computed(() => store.syncStatus.value)
const syncBusy = computed(() => Boolean(store.busy.webdavSync) || sync.value.phase === 'syncing')
const SYNC_INTERVALS = computed(() => [
  { value: '5', label: tr('5 分钟') },
  { value: '15', label: tr('15 分钟') },
  { value: '30', label: tr('30 分钟') },
  { value: '60', label: tr('60 分钟') },
])
const syncMaxRemoteDraft = ref(String(sync.value.max_remote || 10))
watch(
  () => sync.value.max_remote,
  (next) => {
    syncMaxRemoteDraft.value = String(next || 10)
  },
)
const syncPassphraseInput = ref('')
const showSyncPassphrase = ref(false)
const syncPassphraseError = ref<string | null>(null)
const conflictModalOpen = ref(false)
const conflictPassphrase = ref('')
const showConflictPassphrase = ref(false)
const conflictError = ref<string | null>(null)
const conflictNeedsPassphraseOverride = ref(false)
const conflictMergeOpen = ref(false)
const conflictMergeChoices = ref<Record<BackupCategory, CategorySource>>({
  profiles: 'local',
  override_library: 'local',
  visual_rules: 'local',
  custom_nodes: 'local',
  app_settings: 'local',
})
const conflictProfilePolicy = ref<ProfileNameConflictPolicy>('keep_copy')

function resetConflictMergeChoices() {
  const diff = sync.value.conflict?.diff
  const next: Record<BackupCategory, CategorySource> = {
    profiles: 'local',
    override_library: 'local',
    visual_rules: 'local',
    custom_nodes: 'local',
    app_settings: 'local',
  }
  if (diff) {
    for (const cat of diff.categories) {
      if (cat.changed && cat.added.length > 0 && cat.removed.length === 0 && cat.modified.length === 0) {
        next[cat.category] = 'remote'
      }
    }
  }
  conflictMergeChoices.value = next
  conflictProfilePolicy.value = 'keep_copy'
  conflictMergeOpen.value = false
}

function setConflictCategorySource(category: BackupCategory, source: CategorySource) {
  conflictMergeChoices.value = { ...conflictMergeChoices.value, [category]: source }
}

const syncOptionsNeeded = computed(() =>
  Boolean(
    sync.value.enabled &&
      ((sync.value.encrypted && !sync.value.passphrase_stored) || !sync.value.secret_store_available),
  ),
)
const syncOptionsOpen = ref(syncOptionsNeeded.value)
const syncOptionsManual = ref(false)
watch(
  () => [sync.value.enabled, syncOptionsNeeded.value] as const,
  ([enabled, needed], prev) => {
    const wasEnabled = prev?.[0] ?? false
    if (!enabled) {
      syncOptionsManual.value = false
      syncOptionsOpen.value = false
      return
    }
    if (!wasEnabled) {
      syncOptionsManual.value = false
      syncOptionsOpen.value = needed
      return
    }
    if (needed) {
      syncOptionsOpen.value = true
    } else if (!syncOptionsManual.value) {
      syncOptionsOpen.value = false
    }
  },
  { immediate: true },
)
function onSyncOptionsSummaryClick() {
  syncOptionsManual.value = true
}
function onSyncOptionsToggle(event: Event) {
  syncOptionsOpen.value = (event.target as HTMLDetailsElement).open
}
const syncOptionsSummary = computed(() => {
  const parts = [
    tr('每 {0} 分钟', { 0: sync.value.interval_mins || 15 }),
    tr('保留 {0} 份', { 0: sync.value.max_remote || 10 }),
  ]
  if (!sync.value.secret_store_available) {
    parts.push(tr('无系统凭据库'))
  } else if (sync.value.encrypted) {
    parts.push(sync.value.passphrase_stored ? tr('口令已托管') : tr('待设置口令'))
  }
  return parts.join(' · ')
})

/**
 * Rust `resolve_webdav_sync_conflict_inner` reads the OS keystore only when
 * `webdav_sync_encrypted` is enabled (`sync.encrypted === true`). Require an
 * explicit passphrase whenever the remote revision is encrypted and either no
 * passphrase is stored or encrypted auto-sync is turned off, and also reveal
 * the input after a failed encrypted `use_remote` attempt so a rotated remote
 * passphrase can be entered directly.
 */
const conflictPassphraseRequired = computed(() =>
  Boolean(sync.value.conflict?.remote_encrypted && (!sync.value.passphrase_stored || !sync.value.encrypted)),
)
const showConflictPassphraseField = computed(() =>
  Boolean(
    sync.value.conflict?.remote_encrypted &&
      (conflictPassphraseRequired.value || conflictNeedsPassphraseOverride.value),
  ),
)

const secretStoreBackendLabel = computed(() => {
  switch (sync.value.secret_store_backend) {
    case 'keychain':
      return tr('系统钥匙串 (Keychain)')
    case 'windows_credential_manager':
      return tr('Windows 凭据管理器')
    case 'android_keystore':
      return 'Android KeyStore'
    case 'secret_service':
      return tr('系统 Secret Service')
    default:
      return tr('系统凭据库')
  }
})

const syncPhaseLabel = computed(() => {
  switch (sync.value.phase) {
    case 'syncing':
      return tr('同步中…')
    case 'synced':
      return tr('已同步')
    case 'conflict':
      return tr('存在冲突')
    case 'error':
      return tr('同步异常')
    default:
      return sync.value.enabled ? tr('待同步') : tr('已关闭')
  }
})

const syncPhaseClass = computed(() => {
  if (sync.value.phase === 'synced') return 'ok'
  if (sync.value.phase === 'conflict') return 'warn'
  if (sync.value.phase === 'error') return 'bad'
  return ''
})

const syncMasterDescription = computed(() => {
  if (!available.value && !sync.value.enabled) {
    return tr('请先在上方配置并测试可用的 WebDAV 连接')
  }
  if (sync.value.phase === 'conflict') {
    return tr('检测到本机与云端同时变更，自动同步已暂停，请手动选择保留版本')
  }
  if (sync.value.last_synced_ms) {
    return tr('上次同步：{0}（版本 r{1}）', {
      0: formatRelative(sync.value.last_synced_ms),
      1: sync.value.last_synced_rev,
    })
  }
  if (sync.value.enabled) {
    return tr('本机配置变更后自动去抖上传，并按周期检查云端更新')
  }
  return tr('开启后将在多设备间自动双向同步，不包含 WebDAV 密码、流量历史与本地快照')
})

const secretStoreBadge = computed(() => {
  if (!sync.value.secret_store_available) return tr('无系统凭据库')
  if (sync.value.passphrase_stored) return tr('口令已托管')
  if (sync.value.encrypted) return tr('待设置口令')
  return undefined
})

const secretStoreDescription = computed(() => {
  if (!sync.value.secret_store_available) {
    return (
      sync.value.secret_store_reason ||
      tr('当前系统没有可用的安全凭据库，无法无值守保存加密同步口令；请改用手动加密备份')
    )
  }
  return tr('加密同步口令由 {0} 安全托管，绝不明文落盘或写入日志', {
    0: secretStoreBackendLabel.value,
  })
})

async function onToggleAutoSync(enabled: boolean) {
  await store.setWebdavSyncSettings(
    enabled,
    sync.value.interval_mins || 15,
    sync.value.max_remote || 10,
    sync.value.encrypted,
  )
}

async function onChangeSyncInterval(raw: string | number) {
  const mins = Number(raw) || 15
  await store.setWebdavSyncSettings(
    sync.value.enabled,
    mins,
    sync.value.max_remote || 10,
    sync.value.encrypted,
  )
}

async function commitSyncMaxRemote() {
  const parsed = Number(syncMaxRemoteDraft.value)
  const clamped = Number.isFinite(parsed) ? Math.min(30, Math.max(3, Math.floor(parsed))) : 10
  syncMaxRemoteDraft.value = String(clamped)
  if (clamped === sync.value.max_remote) return
  await store.setWebdavSyncSettings(
    sync.value.enabled,
    sync.value.interval_mins || 15,
    clamped,
    sync.value.encrypted,
  )
}

async function onToggleAutoSyncEncrypt(encrypted: boolean) {
  syncPassphraseError.value = null
  await store.setWebdavSyncSettings(
    sync.value.enabled,
    sync.value.interval_mins || 15,
    sync.value.max_remote || 10,
    encrypted,
  )
}

async function saveSyncPassphrase() {
  const value = syncPassphraseInput.value
  if (!value) {
    syncPassphraseError.value = tr('请输入加密同步口令')
    return
  }
  syncPassphraseError.value = null
  const updated = await store.setWebdavSyncPassphrase(value)
  if (updated) {
    syncPassphraseInput.value = ''
    showSyncPassphrase.value = false
  }
}

async function clearSyncPassphrase() {
  syncPassphraseError.value = null
  await store.clearWebdavSyncPassphrase()
}

async function onTriggerSyncNow() {
  const status = await store.triggerWebdavSync()
  if (status?.phase === 'conflict') {
    openConflictModal()
  }
}

function openConflictModal() {
  conflictError.value = null
  conflictPassphrase.value = ''
  showConflictPassphrase.value = false
  conflictNeedsPassphraseOverride.value = false
  resetConflictMergeChoices()
  conflictModalOpen.value = true
}

function closeConflictModal() {
  if (syncBusy.value) return
  conflictModalOpen.value = false
  conflictPassphrase.value = ''
  showConflictPassphrase.value = false
  conflictNeedsPassphraseOverride.value = false
  conflictMergeOpen.value = false
  conflictError.value = null
}

function resolutionUsesRemote(resolution: SyncConflictResolution): boolean {
  if (resolution === 'use_remote') return true
  if (resolution === 'keep_local') return false
  return Object.values(resolution.merge_by_category.categories ?? {}).includes('remote')
}

async function resolveConflict(resolution: SyncConflictResolution) {
  const info = sync.value.conflict
  if (!info || syncBusy.value) return
  const needsRemote = resolutionUsesRemote(resolution)
  if (needsRemote && conflictPassphraseRequired.value && !conflictPassphrase.value) {
    conflictError.value = tr('云端同步副本已加密，请先输入解密口令')
    return
  }
  conflictError.value = null
  const updated = await store.resolveWebdavSyncConflict(
    resolution,
    conflictPassphrase.value ? conflictPassphrase.value : null,
  )
  if (updated && updated.phase !== 'conflict') {
    conflictModalOpen.value = false
    conflictPassphrase.value = ''
    showConflictPassphrase.value = false
    conflictNeedsPassphraseOverride.value = false
    conflictMergeOpen.value = false
  } else {
    if (needsRemote && info.remote_encrypted) {
      conflictNeedsPassphraseOverride.value = true
    }
    if (store.lastRunError.value) {
      conflictError.value = store.lastRunError.value
    }
  }
}

function resolveConflictByMerge() {
  void resolveConflict({
    merge_by_category: {
      categories: { ...conflictMergeChoices.value },
      profile_conflict: conflictProfilePolicy.value,
    },
  })
}

onBeforeUnmount(() => {
  encryptPassphrase.value = ''
  encryptConfirm.value = ''
  decryptPassphrase.value = ''
  detailUnlockPassphrase.value = ''
  syncPassphraseInput.value = ''
  conflictPassphrase.value = ''
  if (copiedPathTimer) {
    clearTimeout(copiedPathTimer)
    copiedPathTimer = null
  }
})

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

onMounted(async () => {
  void store.refreshSyncStatus()
  try {
    const info = await store.backend.webdavSettings()
    savedAccount.value = { ...info }
    form.value = { ...info }
    available.value = info.available
    // Verified accounts open in summary mode so upload & cloud backups stay above the fold.
    editingAccount.value = !info.available
    if (info.available) await refreshList()
  } catch (error) {
    testError.value = reason(error)
    editingAccount.value = true
  }
})

const canTest = computed(() => Boolean(form.value.url.trim()))

/** Short human-readable endpoint for the collapsed account summary row. */
const endpointLabel = computed(() => {
  const raw = savedAccount.value.url.trim()
  if (!raw) return '—'
  try {
    const parsed = new URL(raw)
    const path = parsed.pathname.replace(/\/+$/, '')
    return path && path !== '/' ? `${parsed.host}${path}` : parsed.host
  } catch {
    return raw.replace(/^https?:\/\//i, '').replace(/\/+$/, '')
  }
})

async function onExport() {
  if (exporting.value) return
  const resolved = resolveWritePassphrase('local')
  if (!resolved.ok) return
  exporting.value = true
  localError.value = null
  copiedPath.value = false
  try {
    const path = await store.exportBackup(resolved.passphrase)
    if (path) exported.value = path
  } finally {
    exporting.value = false
  }
}

async function copyExportedPath() {
  if (!exported.value) return
  const ok = await store.copyText(exported.value, t('backup.pathCopied'))
  if (ok) {
    copiedPath.value = true
    if (copiedPathTimer) clearTimeout(copiedPathTimer)
    copiedPathTimer = setTimeout(() => {
      copiedPath.value = false
    }, 1800)
  }
}

function pickFile() {
  localError.value = null
  fileInput.value?.click()
}

async function onFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  // Let the same file be picked again after a cancelled confirmation.
  input.value = ''
  if (!file) return
  localError.value = null
  let text: string
  try {
    text = await file.text()
  } catch (error) {
    localError.value = t('backup.readError', { reason: reason(error) })
    return
  }
  let inspected: RemoteBackupDetail | null = null
  try {
    inspected = await store.inspectBackupText(text)
  } catch {
    inspected = null
  }
  if (inspected?.encrypted) {
    decryptPassphrase.value = ''
    showDecryptPassphrase.value = false
    decryptPrompt.value = {
      kind: 'local',
      name: file.name,
      file,
      text,
      detail: inspected,
      error: null,
    }
    return
  }
  pending.value = {
    kind: 'local',
    name: file.name,
    file,
    text,
    encrypted: false,
    detail: inspected,
  }
}

function startEditAccount() {
  form.value = { ...savedAccount.value }
  testError.value = null
  showPassword.value = false
  editingAccount.value = true
}

function cancelEditAccount() {
  form.value = { ...savedAccount.value }
  testError.value = null
  showPassword.value = false
  if (available.value) editingAccount.value = false
}

async function refreshList() {
  listing.value = true
  listError.value = null
  try {
    const items = await store.backend.listRemoteBackups()
    remote.value = items
    listed.value = true
    for (const item of items) {
      if (item.encrypted && !encryptedRemote.value[item.name]) {
        rememberRemoteEncrypted(item.name, true)
      }
    }
  } catch (error) {
    listError.value = reason(error)
    remote.value = []
  } finally {
    listing.value = false
  }
}

function openAccountDetails() {
  detailPassword.value = false
  dialog.value = { kind: 'account' }
}

function editFromDetails() {
  dialog.value = null
  startEditAccount()
}

async function copyText(text: string) {
  await store.copyText(text, t('backup.webdav.copied'))
}

function askClearAccount() {
  dialog.value = { kind: 'clear-account', error: null }
}

/**
 * Forget the account on this device. With `withCloud` every Billow backup in
 * the cloud folder is deleted first; if that fails the account is kept so the
 * user can fix it and try again.
 */
async function confirmClearAccount(withCloud = false) {
  const target = dialog.value
  if (!target || target.kind !== 'clear-account' || dialogBusy.value) return
  dialogBusy.value = true
  try {
    if (withCloud) {
      try {
        await store.backend.deleteAllRemoteBackups()
      } catch (error) {
        dialog.value = { kind: 'clear-account', error: reason(error) }
        return
      }
    }
    const cleared = await store.backend.clearWebdav()
    savedAccount.value = { ...cleared }
    form.value = { ...cleared }
    available.value = false
    editingAccount.value = true
    showPassword.value = false
    testError.value = null
    uploaded.value = null
    remote.value = []
    encryptedRemote.value = {}
    saveCachedEncryptedNames({})
    listed.value = false
    listError.value = null
    dialog.value = null
    store.toast(withCloud ? t('backup.webdav.clearedWithCloud') : t('backup.webdav.cleared'), 'success')
  } catch (error) {
    testError.value = reason(error)
    dialog.value = null
  } finally {
    dialogBusy.value = false
  }
}

async function openBackupDetails(item: RemoteBackup) {
  uploaded.value = null
  detailUnlockPassphrase.value = ''
  showDetailUnlockPassphrase.value = false
  dialog.value = {
    kind: 'backup',
    item,
    detail: null,
    error: null,
    unlocked: false,
    passphrase: null,
    unlockError: null,
    unlocking: false,
  }
  try {
    const detail = await store.inspectRemoteBackup(item.name)
    rememberRemoteEncrypted(item.name, detail.encrypted)
    // Only fill the dialog that is still showing this backup.
    if (dialog.value?.kind === 'backup' && dialog.value.item.name === item.name) {
      dialog.value = {
        kind: 'backup',
        item,
        detail,
        error: null,
        unlocked: !detail.encrypted,
        passphrase: null,
        unlockError: null,
        unlocking: false,
      }
    }
  } catch (error) {
    if (dialog.value?.kind === 'backup' && dialog.value.item.name === item.name) {
      dialog.value = {
        kind: 'backup',
        item,
        detail: null,
        error: reason(error),
        unlocked: false,
        passphrase: null,
        unlockError: null,
        unlocking: false,
      }
    }
  }
}

async function unlockBackupDetails() {
  const current = dialog.value
  if (!current || current.kind !== 'backup' || current.unlocking) return
  if (!detailUnlockPassphrase.value) {
    dialog.value = { ...current, unlockError: t('backup.encrypt.required') }
    return
  }
  const passphrase = detailUnlockPassphrase.value
  dialog.value = { ...current, unlocking: true, unlockError: null }
  try {
    const detail = await store.inspectRemoteBackup(current.item.name, passphrase)
    rememberRemoteEncrypted(current.item.name, detail.encrypted)
    if (dialog.value?.kind === 'backup' && dialog.value.item.name === current.item.name) {
      dialog.value = {
        ...dialog.value,
        detail,
        unlocked: true,
        passphrase,
        unlockError: null,
        unlocking: false,
      }
      detailUnlockPassphrase.value = ''
    }
  } catch (error) {
    if (dialog.value?.kind === 'backup' && dialog.value.item.name === current.item.name) {
      dialog.value = { ...dialog.value, unlockError: reason(error), unlocking: false }
    }
  }
}

function askDeleteBackup(item: RemoteBackup) {
  uploaded.value = null
  dialog.value = { kind: 'delete-backup', item, error: null }
}

function restoreFromDetails(item: RemoteBackup) {
  const current = dialog.value
  const detail = current?.kind === 'backup' ? current.detail : null
  const passphrase = current?.kind === 'backup' && current.unlocked ? current.passphrase : null
  dialog.value = null
  detailUnlockPassphrase.value = ''
  void askRestore({
    kind: 'remote',
    name: item.name,
    device: item.device,
    modified: item.modified,
    size: item.size,
    encrypted: detail?.encrypted ?? isRemoteEncrypted(item),
    passphrase,
    detail: detail && (!detail.encrypted || passphrase) ? detail : null,
  })
}

async function confirmDeleteBackup() {
  const target = dialog.value
  if (!target || target.kind !== 'delete-backup' || dialogBusy.value) return
  dialogBusy.value = true
  try {
    await store.backend.deleteRemoteBackup(target.item.name)
    remote.value = remote.value.filter((entry) => entry.name !== target.item.name)
    rememberRemoteEncrypted(target.item.name, false)
    dialog.value = null
    store.toast(t('backup.webdav.deleted'), 'success')
    await refreshList()
  } catch (error) {
    dialog.value = { ...target, error: reason(error) }
  } finally {
    dialogBusy.value = false
  }
}

function askDeleteAll() {
  uploaded.value = null
  dialog.value = { kind: 'delete-all', error: null }
}

async function confirmDeleteAll() {
  if (dialog.value?.kind !== 'delete-all' || dialogBusy.value) return
  dialogBusy.value = true
  try {
    const count = await store.backend.deleteAllRemoteBackups()
    remote.value = []
    encryptedRemote.value = {}
    saveCachedEncryptedNames({})
    dialog.value = null
    store.toast(t('backup.webdav.deletedAll', { count }), 'success')
    await refreshList()
  } catch (error) {
    dialog.value = { kind: 'delete-all', error: reason(error) }
  } finally {
    dialogBusy.value = false
  }
}

function closeDialog() {
  if (!dialogBusy.value) {
    dialog.value = null
    detailUnlockPassphrase.value = ''
    showDetailUnlockPassphrase.value = false
  }
}

function platformLabel(value: string): string {
  const known: Record<string, string> = { desktop: t('backup.platform.desktop'), android: 'Android', ios: 'iOS' }
  return known[value.toLowerCase()] ?? value
}

function formatCreated(ms: number): string {
  if (!ms) return '—'
  const date = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

async function restorePreviousWebdav(previous: WebdavSettings) {
  try {
    await store.backend.setWebdav(previous.url, previous.username, previous.password)
    const restored = await store.backend.testWebdav().catch(() => null)
    available.value = Boolean(restored?.available)
  } catch {
    available.value = false
  }
}

async function onTest() {
  if (testing.value) return
  testing.value = true
  testError.value = null
  const previous = { ...savedAccount.value }
  try {
    const saved = await store.backend.setWebdav(form.value.url, form.value.username, form.value.password)
    form.value.folder = saved.folder
    const result = await store.backend.testWebdav()
    if (result.available) {
      savedAccount.value = { ...form.value, folder: saved.folder, available: true }
      available.value = true
      testError.value = null
      editingAccount.value = false
      showPassword.value = false
      await refreshList()
    } else {
      testError.value = result.error
      if (previous.available) {
        // Restore and re-verify previous credentials so backend webdavVerified and frontend available stay in sync.
        await restorePreviousWebdav(previous)
      } else {
        available.value = false
        remote.value = []
      }
    }
  } catch (error) {
    testError.value = reason(error)
    if (previous.available) {
      await restorePreviousWebdav(previous)
    } else {
      available.value = false
    }
  } finally {
    testing.value = false
  }
}

async function onUpload() {
  if (uploading.value || !available.value || (editingAccount.value && draftDirty.value)) return
  const resolved = resolveWritePassphrase('webdav')
  if (!resolved.ok) return
  uploading.value = true
  testError.value = null
  try {
    const name = await store.backend.uploadBackup(resolved.passphrase)
    if (resolved.passphrase) {
      rememberRemoteEncrypted(name, true)
    }
    uploaded.value = name
    await refreshList()
  } catch (error) {
    testError.value = reason(error)
  } finally {
    uploading.value = false
  }
}

async function askRestore(item: Extract<PendingRestore, { kind: 'remote' }>) {
  if (probingRestoreName.value || restoring.value) return
  uploaded.value = null
  if (item.passphrase) {
    pending.value = item
    return
  }
  if (item.encrypted || encryptedRemote.value[item.name]) {
    decryptPassphrase.value = ''
    showDecryptPassphrase.value = false
    decryptPrompt.value = {
      kind: 'remote',
      name: item.name,
      device: item.device,
      modified: item.modified,
      size: item.size,
      detail: item.detail ?? null,
      error: null,
    }
    return
  }
  if (item.detail) {
    pending.value = item
    return
  }
  // Probe remote backup before showing the danger confirm dialog so encrypted legacy files go straight to decrypt.
  probingRestoreName.value = item.name
  try {
    let inspected: RemoteBackupDetail | null = null
    try {
      inspected = await store.inspectRemoteBackup(item.name)
      rememberRemoteEncrypted(item.name, inspected.encrypted)
    } catch {
      inspected = null
    }
    if (inspected?.encrypted) {
      decryptPassphrase.value = ''
      showDecryptPassphrase.value = false
      decryptPrompt.value = {
        kind: 'remote',
        name: item.name,
        device: item.device ?? inspected.device,
        modified: item.modified,
        size: item.size ?? inspected.size,
        detail: inspected,
        error: null,
      }
      return
    }
    pending.value = {
      ...item,
      encrypted: false,
      detail: inspected,
    }
  } finally {
    probingRestoreName.value = null
  }
}

function closeDecryptPrompt() {
  if (decrypting.value) return
  decryptPrompt.value = null
  decryptPassphrase.value = ''
  showDecryptPassphrase.value = false
}

async function submitDecrypt() {
  const target = decryptPrompt.value
  if (!target || decrypting.value) return
  if (!decryptPassphrase.value) {
    decryptPrompt.value = { ...target, error: t('backup.encrypt.required') }
    return
  }
  const passphrase = decryptPassphrase.value
  decrypting.value = true
  decryptPrompt.value = { ...target, error: null }
  try {
    const detail =
      target.kind === 'local'
        ? await store.inspectBackupText(target.text, passphrase)
        : await store.inspectRemoteBackup(target.name, passphrase)
    if (target.kind === 'remote') {
      rememberRemoteEncrypted(target.name, detail.encrypted)
    }
    decryptPrompt.value = null
    decryptPassphrase.value = ''
    showDecryptPassphrase.value = false
    pending.value =
      target.kind === 'local'
        ? {
            kind: 'local',
            name: target.name,
            file: target.file,
            text: target.text,
            encrypted: true,
            passphrase,
            detail,
          }
        : {
            kind: 'remote',
            name: target.name,
            device: target.device ?? detail.device,
            modified: target.modified,
            size: target.size ?? detail.size,
            encrypted: true,
            passphrase,
            detail,
          }
  } catch (error) {
    decryptPrompt.value = { ...target, error: reason(error) }
  } finally {
    decrypting.value = false
  }
}

async function confirmRestore() {
  const target = pending.value
  if (!target || restoring.value) return
  if (restoreMode.value === 'selective' && restoreCategories.value.length === 0) return
  restoring.value = true
  try {
    const categories = restoreMode.value === 'selective' ? [...restoreCategories.value] : undefined
    const profileConflict = restoreMode.value === 'selective' ? restoreProfileConflict.value : undefined
    if (target.kind === 'local') {
      if (categories) {
        await store.restoreBackup(target.text, target.passphrase, categories, profileConflict)
      } else {
        await store.restoreBackup(target.text, target.passphrase)
      }
    } else {
      const restored = await store.restoreRemoteBackup(target.name, target.passphrase, categories, profileConflict)
      if (!restored) return
    }
    pending.value = null
    exported.value = null
  } finally {
    restoring.value = false
  }
}

function formatModified(value: string | null | undefined): string {
  if (!value) return ''
  const time = Date.parse(value)
  return Number.isNaN(time) ? value : formatRelative(time)
}

function formatExactTime(value: string | null | undefined): string {
  if (!value) return ''
  const time = Date.parse(value)
  if (Number.isNaN(time)) return ''
  const date = new Date(time)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formatSize(size: number | null): string {
  if (size == null) return '—'
  if (size < 1024) return `${size} B`
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`
  return `${(size / 1024 / 1024).toFixed(1)} MB`
}

function backupTitle(item: RemoteBackup): string {
  if (item.device && item.device.trim()) return item.device.trim()
  return item.name.replace(/^billow-backup-(?:enc-)?/, '').replace(/\.json$/i, '') || item.name
}
</script>

<template>
  <div class="settings-cols">
    <div class="settings-col">
      <SettingsSection :title="t('backup.local.title')" data-testid="backup-settings">
        <SettingsRow :title="t('backup.export')" :description="t('backup.local.detail')" setting="backup-file">
          <button
            type="button"
            class="btn sm backup-row-btn"
            data-testid="backup-export"
            :disabled="exporting"
            @click="onExport"
          >
            <span v-if="exporting" class="spinner xs" aria-hidden="true" />
            <Icon v-else name="download" :size="15" />{{ exporting ? t('backup.exporting') : t('backup.exportShort') }}
          </button>
        </SettingsRow>
        <SettingsRow :title="t('backup.importTitle')" :description="t('backup.importDetail')">
          <button
            type="button"
            class="btn sm backup-row-btn"
            data-testid="backup-import"
            :disabled="restoring"
            @click="pickFile"
          >
            <Icon name="upload" :size="15" />{{ t('backup.importShort') }}
          </button>
        </SettingsRow>
        <SettingsRow
          :title="t('backup.encrypt.toggle')"
          :description="t('backup.encrypt.hint')"
          data-testid="backup-encrypt-row"
        >
          <Toggle
            :model-value="encryptEnabled"
            :label="t('backup.encrypt.toggle')"
            data-testid="backup-encrypt-toggle"
            @update:model-value="onToggleEncrypt"
          />
        </SettingsRow>
        <div v-if="encryptEnabled" class="srow srow-form backup-grid backup-encrypt-form" data-testid="backup-encrypt-fields">
          <label class="field">
            <span>{{ t('backup.encrypt.passphrase') }}</span>
            <div class="input-with-action">
              <input
                ref="passphraseInputEl"
                v-model="encryptPassphrase"
                class="input"
                :type="showEncryptPassphrase ? 'text' : 'password'"
                autocomplete="new-password"
                :placeholder="t('backup.encrypt.passphrasePlaceholder')"
                data-testid="backup-passphrase"
                @input="clearEncryptErrors"
              />
              <button
                type="button"
                class="icon-btn xs"
                :title="showEncryptPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                :aria-label="showEncryptPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                :aria-pressed="showEncryptPassphrase"
                data-testid="backup-toggle-passphrase"
                @click="showEncryptPassphrase = !showEncryptPassphrase"
              >
                <Icon :name="showEncryptPassphrase ? 'eye-off' : 'eye'" :size="15" />
              </button>
            </div>
          </label>
          <label class="field">
            <span>{{ t('backup.encrypt.confirm') }}</span>
            <input
              v-model="encryptConfirm"
              class="input"
              :type="showEncryptPassphrase ? 'text' : 'password'"
              autocomplete="new-password"
              :placeholder="t('backup.encrypt.confirmPlaceholder')"
              data-testid="backup-passphrase-confirm"
              @input="clearEncryptErrors"
            />
          </label>
          <p
            v-if="encryptError || encryptValidationError"
            class="field-error small backup-note backup-toolbar"
            role="alert"
            data-testid="backup-encrypt-error"
          >
            <Icon name="alert" :size="14" /><span>{{ encryptError || encryptValidationError }}</span>
          </p>
        </div>
        <div v-if="exported || localError" class="srow srow-info backup-feedback-row">
          <div v-if="exported" class="backup-banner ok small" data-testid="backup-exported">
            <Icon name="check" :size="14" />
            <span class="ellipsis" :title="exported">{{ t('backup.exported', { path: exported }) }}</span>
            <button
              type="button"
              class="icon-btn xs"
              :title="copiedPath ? t('backup.pathCopied') : t('backup.copyPath')"
              :aria-label="t('backup.copyPath')"
              data-testid="backup-copy-path"
              @click="copyExportedPath"
            >
              <Icon :name="copiedPath ? 'check' : 'copy'" :size="13" />
            </button>
          </div>
          <p v-if="localError" class="field-error small backup-note" role="alert" data-testid="backup-error">
            <Icon name="alert" :size="14" /><span>{{ localError }}</span>
          </p>
        </div>
        <template #footnote>
          <span class="backup-note" data-testid="backup-warning">
            <Icon name="shield" :size="13" /><span>{{ t('backup.warning') }}</span>
          </span>
        </template>
      </SettingsSection>
      <input
        ref="fileInput"
        class="sr-only"
        type="file"
        accept="application/json,.json"
        tabindex="-1"
        aria-hidden="true"
        data-testid="backup-file"
        @change="onFile"
      />
    </div>
    <div class="settings-col">
      <SettingsSection title="WebDAV" :description="t('backup.webdav.detail')" data-testid="backup-webdav">
        <template #action>
          <span
            class="tag backup-status"
            :class="available ? 'ok' : ''"
            aria-live="polite"
            data-testid="webdav-status"
          >{{ available ? t('backup.webdav.available') : t('backup.webdav.unavailable') }}</span>
        </template>

        <!-- Verified & collapsed: compact account summary + primary upload action above the fold. -->
        <div v-if="available && !editingAccount" class="srow backup-account-bar" data-setting="webdav" data-testid="webdav-summary">
          <span class="backup-row-icon accent" aria-hidden="true"><Icon name="globe" :size="15" /></span>
          <div class="srow-main">
            <span class="srow-title ellipsis" :title="savedAccount.url">{{ endpointLabel }}</span>
            <span v-if="savedAccount.username" class="srow-desc ellipsis">{{ savedAccount.username }}</span>
          </div>
          <div class="backup-summary-actions">
            <button
              type="button"
              class="btn sm"
              data-testid="webdav-details"
              @click="openAccountDetails"
            >
              <Icon name="info" :size="14" />{{ t('backup.webdav.details') }}
            </button>
            <button
              type="button"
              class="btn sm"
              data-testid="webdav-edit"
              @click="startEditAccount"
            >
              <Icon name="edit" :size="14" />{{ t('backup.webdav.edit') }}
            </button>
            <button
              type="button"
              class="btn sm primary"
              data-testid="webdav-upload"
              :disabled="uploading"
              @click="onUpload"
            >
              <span v-if="uploading" class="spinner xs" aria-hidden="true" />
              <Icon v-else name="upload" :size="15" />{{ uploading ? t('backup.webdav.uploading') : t('backup.webdav.upload') }}
            </button>
          </div>
        </div>

        <!-- Account form: open by default until verified, or when user chooses to edit (draft until tested). -->
        <form v-else class="srow srow-form backup-grid" data-setting="webdav" @submit.prevent="onTest">
          <label class="field backup-url">
            <span>{{ t('backup.webdav.url') }}</span>
            <input
              v-model.trim="form.url"
              class="input"
              type="url"
              inputmode="url"
              spellcheck="false"
              autocomplete="off"
              autocapitalize="off"
              :placeholder="t('backup.webdav.urlPlaceholder')"
              data-testid="webdav-url"
              @input="testError = null"
            />
          </label>
          <label class="field">
            <span>{{ t('backup.webdav.username') }}</span>
            <input
              v-model.trim="form.username"
              class="input"
              type="text"
              spellcheck="false"
              autocomplete="username"
              autocapitalize="off"
              data-testid="webdav-username"
              @input="testError = null"
            />
          </label>
          <label class="field">
            <span>{{ t('backup.webdav.password') }}</span>
            <div class="input-with-action">
              <input
                v-model="form.password"
                class="input"
                :type="showPassword ? 'text' : 'password'"
                autocomplete="current-password"
                data-testid="webdav-password"
                @input="testError = null"
              />
              <button
                type="button"
                class="icon-btn xs"
                :title="showPassword ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                :aria-label="showPassword ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                :aria-pressed="showPassword"
                data-testid="webdav-toggle-password"
                @click="showPassword = !showPassword"
              >
                <Icon :name="showPassword ? 'eye-off' : 'eye'" :size="15" />
              </button>
            </div>
          </label>
          <div class="backup-toolbar">
            <div class="grow min0" aria-live="polite">
              <p v-if="testError" class="field-error small" role="alert" data-testid="webdav-error">
                <Icon name="alert" :size="14" /><span>{{ testError }}</span>
              </p>
              <p v-else-if="uploaded" class="backup-note ok small" data-testid="webdav-uploaded">
                <Icon name="check" :size="14" /><span class="ellipsis">{{ t('backup.webdav.uploaded', { name: uploaded }) }}</span>
              </p>
              <p v-else-if="available && draftDirty" class="muted small">{{ tr('账号已修改，点击「测试连接」验证并保存，或取消修改') }}</p>
              <p v-else-if="!available" class="muted small">{{ t('backup.webdav.needTest') }}</p>
            </div>
            <div class="backup-actions">
              <button
                v-if="hasAccount"
                type="button"
                class="btn ghost sm danger-text"
                data-testid="webdav-clear"
                @click="askClearAccount"
              >
                <Icon name="trash" :size="14" />{{ t('backup.webdav.clear') }}
              </button>
              <button
                v-if="available"
                type="button"
                class="btn ghost sm"
                data-testid="webdav-collapse"
                @click="cancelEditAccount"
              >
                {{ draftDirty ? tr('取消修改') : t('backup.webdav.done') }}
              </button>
              <button
                type="button"
                class="btn sm"
                data-testid="webdav-test"
                :disabled="testing || !canTest"
                @click="onTest"
              >
                <span v-if="testing" class="spinner xs" aria-hidden="true" />
                {{ testing ? t('backup.webdav.testing') : t('backup.webdav.test') }}
              </button>
              <button
                type="button"
                class="btn sm"
                :class="{ primary: available && !draftDirty }"
                data-testid="webdav-upload"
                :disabled="!available || draftDirty || uploading"
                @click="onUpload"
              >
                <span v-if="uploading" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="upload" :size="15" />{{ uploading ? t('backup.webdav.uploading') : t('backup.webdav.upload') }}
              </button>
            </div>
          </div>
        </form>

        <!-- Inline status banner when summary bar is collapsed and user uploads or hits an error. -->
        <div v-if="available && !editingAccount && (testError || uploaded)" class="srow srow-info backup-feedback-row" aria-live="polite">
          <p v-if="testError" class="field-error small backup-note" role="alert" data-testid="webdav-error">
            <Icon name="alert" :size="14" /><span>{{ testError }}</span>
          </p>
          <div v-else-if="uploaded" class="backup-banner ok small" data-testid="webdav-uploaded">
            <Icon name="check" :size="14" />
            <span class="ellipsis" :title="uploaded">{{ t('backup.webdav.uploaded', { name: uploaded }) }}</span>
          </div>
        </div>

        <div v-if="available && !encryptEnabled" class="srow srow-info backup-feedback-row">
          <p class="backup-note warn small" data-testid="webdav-plain-warning">
            <Icon name="alert" :size="14" /><span>{{ t('backup.encrypt.plainWarning') }}</span>
          </p>
        </div>
        <div v-else-if="available && encryptEnabled" class="srow srow-info backup-feedback-row" data-testid="webdav-encrypt-status">
          <div v-if="webdavEncryptError || encryptValidationError" class="backup-encrypt-inline">
            <p class="field-error small backup-note grow" role="alert" data-testid="webdav-encrypt-error">
              <Icon name="alert" :size="14" /><span>{{ webdavEncryptError || encryptValidationError }}</span>
            </p>
            <button type="button" class="btn ghost sm" data-testid="webdav-focus-passphrase" @click="focusPassphraseInput">
              {{ tr('填写口令') }}
            </button>
          </div>
          <div v-else class="backup-encrypt-inline">
            <p class="backup-note small muted grow">
              <Icon name="lock" :size="14" />
              <span>{{ encryptPassphraseReady ? tr('已开启备份加密，上传时将使用上方口令加密') : tr('已开启备份加密，请先在上方填写并确认口令') }}</span>
            </p>
            <button v-if="!encryptPassphraseReady" type="button" class="btn ghost sm" data-testid="webdav-focus-passphrase" @click="focusPassphraseInput">
              {{ tr('填写口令') }}
            </button>
          </div>
        </div>

        <!-- Cloud backups only appear once the account works; restoring always asks first. -->
        <template v-if="available || listed">
          <div class="srow backup-cloud-head">
            <div class="srow-main">
              <span class="srow-title">
                {{ t('backup.webdav.list') }}
                <span v-if="listed && remote.length" class="backup-count">{{ remote.length }}</span>
              </span>
            </div>
            <button
              v-if="listed && remote.length"
              type="button"
              class="icon-btn sm danger-text"
              data-testid="webdav-delete-all"
              :disabled="!available || listing"
              :title="t('backup.webdav.deleteAll')"
              :aria-label="t('backup.webdav.deleteAll')"
              @click="askDeleteAll"
            >
              <Icon name="trash" :size="14" />
            </button>
            <button
              type="button"
              class="icon-btn sm"
              data-testid="webdav-refresh"
              :disabled="!available || listing"
              :title="t('backup.webdav.refresh')"
              :aria-label="t('backup.webdav.refresh')"
              @click="refreshList"
            >
              <Icon name="refresh" :size="14" :class="{ spin: listing }" />
            </button>
          </div>
          <p v-if="listError" class="srow field-error small" role="alert" data-testid="webdav-list-error">
            <Icon name="alert" :size="14" /><span>{{ listError }}</span>
          </p>
          <div v-if="listing && !remote.length" class="srow muted small backup-loading" data-testid="webdav-loading">
            <span class="spinner xs" aria-hidden="true" />
            <span>{{ t('backup.webdav.loading') }}</span>
          </div>
          <ul v-else-if="listed" class="backup-list" data-testid="webdav-list">
            <li v-if="!remote.length" class="srow backup-empty">
              <div class="srow-main">
                <span class="muted small">{{ t('backup.webdav.empty') }}</span>
                <span class="backup-empty-hint">{{ t('backup.webdav.emptyHint') }}</span>
              </div>
            </li>
            <li v-for="(item, index) in remote" :key="item.name" class="srow backup-row" data-testid="webdav-item">
              <div class="backup-row-head">
                <span class="backup-row-icon" :class="{ latest: index === 0 }" aria-hidden="true">
                  <Icon :name="isRemoteEncrypted(item) ? 'lock' : 'file'" :size="15" />
                </span>
                <div class="srow-main">
                  <span class="srow-title backup-item-title" :title="item.name">
                    <span class="ellipsis">{{ backupTitle(item) }}</span>
                    <span v-if="index === 0" class="srow-badge">{{ t('backup.webdav.latest') }}</span>
                    <span v-if="isRemoteEncrypted(item)" class="srow-badge accent" data-testid="webdav-item-encrypted">{{ t('backup.encrypt.badge') }}</span>
                  </span>
                  <span class="srow-desc backup-item-meta" :title="item.name">
                    <template v-if="item.modified">
                      <span>{{ formatModified(item.modified) }}</span>
                      <span v-if="!compact && formatExactTime(item.modified)" class="backup-item-exact"> · {{ formatExactTime(item.modified) }}</span>
                    </template>
                    <template v-if="item.size != null">
                      <template v-if="item.modified"> · </template>{{ formatSize(item.size) }}
                    </template>
                  </span>
                </div>
              </div>
              <div class="backup-row-actions">
                <div class="backup-row-tools">
                  <button
                    type="button"
                    class="icon-btn sm"
                    data-testid="webdav-item-details"
                    :title="t('backup.webdav.backupDetails')"
                    :aria-label="t('backup.webdav.backupDetails')"
                    @click="openBackupDetails(item)"
                  >
                    <Icon name="info" :size="14" />
                  </button>
                  <button
                    type="button"
                    class="icon-btn sm danger-text"
                    data-testid="webdav-item-delete"
                    :title="t('backup.webdav.deleteBackup')"
                    :aria-label="t('backup.webdav.deleteBackup')"
                    @click="askDeleteBackup(item)"
                  >
                    <Icon name="trash" :size="14" />
                  </button>
                </div>
                <button
                  type="button"
                  class="btn sm backup-row-btn"
                  data-testid="webdav-restore"
                  :disabled="probingRestoreName === item.name || restoring || syncBusy"
                  @click="askRestore({ kind: 'remote', name: item.name, device: item.device, modified: item.modified, size: item.size, encrypted: isRemoteEncrypted(item) })"
                >
                  <span v-if="probingRestoreName === item.name" class="spinner xs" aria-hidden="true" />
                  {{ t('backup.webdav.restore') }}
                </button>
              </div>
            </li>
          </ul>
        </template>
      </SettingsSection>

      <SettingsSection
        :title="tr('WebDAV 自动云同步')"
        :description="tr('定时双向同步配置、覆写库、规则与收藏，双端冲突自动暂停保护')"
        data-testid="webdav-auto-sync-section"
      >
        <template #action>
          <span
            class="tag backup-status"
            :class="syncPhaseClass"
            aria-live="polite"
            data-testid="webdav-sync-phase"
          >{{ syncPhaseLabel }}</span>
        </template>

        <SettingsRow
          :title="tr('启用 WebDAV 自动同步')"
          :description="syncMasterDescription"
          setting="webdav-auto-sync"
          data-testid="webdav-auto-sync-row"
        >
          <Toggle
            :model-value="sync.enabled"
            :disabled="(!available && !sync.enabled) || syncBusy"
            :busy="syncBusy"
            :label="tr('启用 WebDAV 自动同步')"
            data-testid="webdav-sync-toggle"
            @update:model-value="onToggleAutoSync"
          />
        </SettingsRow>

        <div
          v-if="sync.phase === 'conflict' && sync.conflict"
          class="srow srow-info backup-feedback-row"
          data-testid="webdav-sync-conflict-banner"
        >
          <div class="backup-encrypt-inline">
            <p class="backup-note warn small grow" role="alert">
              <Icon name="alert" :size="14" />
              <span>{{ tr('本机与云端（{0} · r{1}）存在同步冲突，自动同步已暂停', { 0: sync.conflict.remote_device || tr('其他设备'), 1: sync.conflict.remote_rev }) }}</span>
            </p>
            <button
              type="button"
              class="btn primary sm"
              data-testid="webdav-sync-open-conflict"
              @click="openConflictModal"
            >
              {{ tr('解决冲突') }}
            </button>
          </div>
        </div>

        <div v-if="sync.last_error && sync.phase !== 'syncing'" class="srow srow-info backup-feedback-row">
          <p class="field-error small backup-note" role="alert" data-testid="webdav-sync-error">
            <Icon name="alert" :size="14" /><span>{{ sync.last_error }}</span>
          </p>
        </div>

        <template v-if="sync.enabled">
          <SettingsRow
            :title="tr('立即双向同步')"
            :description="sync.local_dirty ? tr('检测到本机有未同步更改') : tr('立即比对本机与云端状态并执行同步')"
            data-testid="webdav-sync-actions-row"
          >
            <div class="backup-summary-actions">
              <button
                v-if="sync.phase === 'conflict' && sync.conflict"
                type="button"
                class="btn sm"
                data-testid="webdav-sync-resolve-btn"
                @click="openConflictModal"
              >
                {{ tr('处理冲突') }}
              </button>
              <button
                type="button"
                class="btn sm primary"
                :disabled="!available || syncBusy || restoring"
                data-testid="webdav-sync-now"
                @click="onTriggerSyncNow"
              >
                <span v-if="syncBusy" class="spinner xs" aria-hidden="true" />
                <Icon v-else name="refresh" :size="14" />{{ syncBusy ? tr('同步中…') : tr('立即同步') }}
              </button>
            </div>
          </SettingsRow>

          <details
            class="sync-options-fold"
            :class="{ customized: sync.encrypted || !sync.secret_store_available }"
            data-testid="webdav-sync-options"
            :open="syncOptionsOpen"
            @toggle="onSyncOptionsToggle"
          >
            <summary
              class="srow srow-nav sgroup-fold-summary"
              data-testid="webdav-sync-options-summary"
              @click="onSyncOptionsSummaryClick"
            >
              <span class="sgroup-fold-icon" aria-hidden="true">
                <Icon name="sliders" :size="15" />
              </span>
              <div class="srow-main">
                <span class="srow-title">{{ tr('同步选项') }}</span>
                <span class="srow-desc">{{ syncOptionsSummary }}</span>
              </div>
              <span class="sgroup-fold-indicator" aria-hidden="true">
                <Icon name="chevron-right" :size="15" class="sgroup-fold-chevron" />
              </span>
            </summary>

            <SettingsRow
              :title="tr('检查周期')"
              :description="tr('后台定期检查云端更新的时间间隔')"
              data-testid="webdav-sync-interval-row"
            >
              <SelectField
                :model-value="String(sync.interval_mins || 15)"
                :options="SYNC_INTERVALS"
                :sheet="compact"
                size="sm"
                :disabled="syncBusy"
                :label="tr('检查周期')"
                data-testid="webdav-sync-interval"
                @update:model-value="onChangeSyncInterval"
              />
            </SettingsRow>

            <SettingsRow
              :title="tr('云端保留份数')"
              :description="tr('自动同步副本保留上限（3–30 份），超限自动清理最旧副本，不影响手动备份')"
              data-testid="webdav-sync-max-row"
            >
              <input
                v-model="syncMaxRemoteDraft"
                class="input sm mono srow-input short"
                type="number"
                min="3"
                max="30"
                inputmode="numeric"
                :disabled="syncBusy"
                :aria-label="tr('云端保留份数')"
                data-testid="webdav-sync-max-remote"
                @change="commitSyncMaxRemote"
                @blur="commitSyncMaxRemote"
              />
            </SettingsRow>

            <SettingsRow
              :title="tr('加密自动同步')"
              :description="secretStoreDescription"
              :badge="secretStoreBadge"
              :stacked="compact"
              data-testid="webdav-sync-encrypt-row"
            >
              <template #below>
                <p
                  v-if="!sync.secret_store_available"
                  class="backup-note warn small sync-sub-note"
                  data-testid="webdav-sync-no-keystore"
                >
                  <Icon name="alert" :size="13" />
                  <span>{{ tr('当前系统无可用安全凭据库，Billow 拒绝明文保存同步口令；请使用手动加密备份。') }}</span>
                </p>
                <div
                  v-else-if="sync.encrypted"
                  class="sync-passphrase-box"
                  data-testid="webdav-sync-passphrase-box"
                >
                  <form class="backup-unlock-row" @submit.prevent="saveSyncPassphrase">
                    <div class="input-with-action grow">
                      <input
                        v-model="syncPassphraseInput"
                        class="input sm"
                        :type="showSyncPassphrase ? 'text' : 'password'"
                        autocomplete="new-password"
                        :placeholder="sync.passphrase_stored ? tr('输入新口令以更新系统凭据') : tr('输入自动同步加密口令')"
                        :aria-label="tr('自动同步加密口令')"
                        data-testid="webdav-sync-passphrase-input"
                        @input="syncPassphraseError = null"
                      />
                      <button
                        type="button"
                        class="icon-btn xs"
                        :title="showSyncPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                        :aria-label="showSyncPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                        @click="showSyncPassphrase = !showSyncPassphrase"
                      >
                        <Icon :name="showSyncPassphrase ? 'eye-off' : 'eye'" :size="14" />
                      </button>
                    </div>
                    <button
                      type="submit"
                      class="btn sm"
                      :disabled="syncBusy"
                      data-testid="webdav-sync-passphrase-save"
                    >
                      <Icon name="lock" :size="13" />{{ sync.passphrase_stored ? tr('更新口令') : tr('保存口令') }}
                    </button>
                    <button
                      v-if="sync.passphrase_stored"
                      type="button"
                      class="btn ghost sm danger-text"
                      :disabled="syncBusy"
                      data-testid="webdav-sync-passphrase-clear"
                      @click="clearSyncPassphrase"
                    >
                      {{ tr('清除口令') }}
                    </button>
                  </form>
                  <p v-if="syncPassphraseError" class="field-error small backup-note" role="alert" data-testid="webdav-sync-passphrase-error">
                    <Icon name="alert" :size="13" /><span>{{ syncPassphraseError }}</span>
                  </p>
                </div>
              </template>
              <Toggle
                :model-value="sync.encrypted"
                :disabled="(!sync.secret_store_available && !sync.encrypted) || syncBusy"
                :label="tr('加密自动同步')"
                data-testid="webdav-sync-encrypt-toggle"
                @update:model-value="onToggleAutoSyncEncrypt"
              />
            </SettingsRow>
          </details>
        </template>
      </SettingsSection>
    </div>
  </div>

  <Modal
    :open="conflictModalOpen && Boolean(sync.conflict)"
    :title="tr('解决 WebDAV 同步冲突')"
    :subtitle="tr('本机与云端同时发生变更，请选择保留哪一侧版本')"
    :before-close="() => !syncBusy"
    @close="closeConflictModal"
  >
    <div v-if="sync.conflict" class="backup-confirm" data-testid="webdav-sync-conflict-modal">
      <p class="small">{{ tr('为避免覆盖未同步更改，自动同步已暂停。请选择以本机版本覆盖云端，或采用云端版本。') }}</p>
      <dl class="backup-detail-list">
        <div>
          <dt>{{ tr('云端设备') }}</dt>
          <dd data-testid="webdav-conflict-device">{{ sync.conflict.remote_device || '—' }}</dd>
        </div>
        <div>
          <dt>{{ tr('云端版本') }}</dt>
          <dd class="mono" data-testid="webdav-conflict-rev">r{{ sync.conflict.remote_rev }}</dd>
        </div>
        <div>
          <dt>{{ tr('云端文件') }}</dt>
          <dd>
            <span class="mono backup-detail-value">{{ sync.conflict.remote_file }}</span>
            <span v-if="sync.conflict.remote_encrypted" class="srow-badge accent">{{ t('backup.encrypt.badge') }}</span>
          </dd>
        </div>
        <div>
          <dt>{{ tr('更新时间') }}</dt>
          <dd>{{ formatCreated(sync.conflict.remote_updated_ms) }}</dd>
        </div>
        <div>
          <dt>{{ tr('内容指纹') }}</dt>
          <dd class="mono small">
            {{ tr('本机') }} {{ sync.conflict.local_hash.slice(0, 8) }} · {{ tr('云端') }} {{ sync.conflict.remote_hash.slice(0, 8) }}
          </dd>
        </div>
      </dl>

      <div v-if="sync.conflict.diff" class="backup-diff-box" data-testid="webdav-conflict-diff">
        <div class="backup-diff-head">
          <strong class="small">{{ tr('差异摘要') }}</strong>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="webdav-conflict-toggle-merge"
            @click="conflictMergeOpen = !conflictMergeOpen"
          >
            {{ tr('按分类合并') }}
          </button>
        </div>
        <ul class="backup-diff-list">
          <li
            v-for="cat in sync.conflict.diff.categories"
            :key="cat.category"
            class="backup-diff-row"
            :data-testid="`webdav-conflict-diff-${cat.category}`"
          >
            <div class="backup-diff-main">
              <span class="small strong">{{ categoryLabel(cat.category) }}</span>
              <span class="muted small">{{ categoryDiffSummaryText(cat) }}</span>
              <span v-if="cat.name_conflicts.length" class="small backup-diff-conflict">
                {{ tr('同名冲突：{0}', { 0: cat.name_conflicts.join('、') }) }}
              </span>
            </div>
            <div v-if="conflictMergeOpen" class="backup-merge-choice" :data-testid="`conflict-cat-${cat.category}`">
              <button
                type="button"
                class="chip-btn"
                :class="{ active: conflictMergeChoices[cat.category] === 'local' }"
                :data-testid="`conflict-cat-${cat.category}-local`"
                @click="setConflictCategorySource(cat.category, 'local')"
              >{{ tr('保留本机') }}</button>
              <button
                type="button"
                class="chip-btn"
                :class="{ active: conflictMergeChoices[cat.category] === 'remote' }"
                :data-testid="`conflict-cat-${cat.category}-remote`"
                @click="setConflictCategorySource(cat.category, 'remote')"
              >{{ tr('采用云端') }}</button>
            </div>
          </li>
        </ul>
        <div
          v-if="conflictMergeOpen && conflictMergeChoices.profiles === 'remote'"
          class="backup-policy-row"
          data-testid="conflict-profile-policy"
        >
          <span class="small muted">{{ tr('同名配置策略') }}</span>
          <div class="backup-merge-choice">
            <button
              type="button"
              class="chip-btn"
              :class="{ active: conflictProfilePolicy === 'overwrite' }"
              data-testid="conflict-policy-overwrite"
              @click="conflictProfilePolicy = 'overwrite'"
            >{{ tr('覆盖同名配置') }}</button>
            <button
              type="button"
              class="chip-btn"
              :class="{ active: conflictProfilePolicy === 'keep_copy' }"
              data-testid="conflict-policy-keep-copy"
              @click="conflictProfilePolicy = 'keep_copy'"
            >{{ tr('保留本机并另存副本') }}</button>
          </div>
        </div>
      </div>

      <label
        v-if="showConflictPassphraseField"
        class="field"
      >
        <span>{{ tr('云端解密口令（采用云端时需要）') }}</span>
        <div class="input-with-action">
          <input
            v-model="conflictPassphrase"
            class="input"
            :type="showConflictPassphrase ? 'text' : 'password'"
            autocomplete="off"
            :placeholder="t('backup.encrypt.passphrasePlaceholder')"
            data-testid="webdav-conflict-passphrase"
            @input="conflictError = null"
          />
          <button
            type="button"
            class="icon-btn xs"
            :title="showConflictPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
            :aria-label="showConflictPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
            @click="showConflictPassphrase = !showConflictPassphrase"
          >
            <Icon :name="showConflictPassphrase ? 'eye-off' : 'eye'" :size="15" />
          </button>
        </div>
      </label>

      <p class="backup-note small muted">
        <Icon name="shield" :size="14" />
        <span>{{ tr('恢复前将自动创建一份本地保护快照以便回退') }}</span>
      </p>
      <p v-if="conflictError" class="field-error small backup-note" role="alert" data-testid="webdav-conflict-error">
        <Icon name="alert" :size="14" /><span>{{ conflictError }}</span>
      </p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="syncBusy" @click="closeConflictModal">
        {{ t('backup.confirm.cancel') }}
      </button>
      <span class="grow" />
      <button
        v-if="conflictMergeOpen"
        type="button"
        class="btn primary"
        :disabled="syncBusy"
        data-testid="webdav-conflict-merge"
        @click="resolveConflictByMerge"
      >
        <span v-if="syncBusy" class="spinner xs" aria-hidden="true" />
        {{ tr('按分类合并') }}
      </button>
      <template v-else>
        <button
          type="button"
          class="btn"
          :disabled="syncBusy"
          data-testid="webdav-conflict-use-remote"
          @click="resolveConflict('use_remote')"
        >
          <span v-if="syncBusy" class="spinner xs" aria-hidden="true" />
          {{ tr('采用云端（先留本机快照）') }}
        </button>
        <button
          type="button"
          class="btn primary"
          :disabled="syncBusy"
          data-testid="webdav-conflict-keep-local"
          @click="resolveConflict('keep_local')"
        >
          <span v-if="syncBusy" class="spinner xs" aria-hidden="true" />
          {{ tr('保留本机并覆盖云端') }}
        </button>
      </template>
    </template>
  </Modal>

  <Modal
    :open="dialog?.kind === 'account'"
    :title="t('backup.webdav.accountTitle')"
    @close="closeDialog"
  >
    <dl v-if="dialog?.kind === 'account'" class="backup-detail-list" data-testid="webdav-account-details">
      <div>
        <dt>{{ t('backup.webdav.url') }}</dt>
        <dd>
          <span class="mono backup-detail-value" data-testid="webdav-detail-url">{{ savedAccount.url || '—' }}</span>
          <button
            v-if="savedAccount.url"
            type="button"
            class="icon-btn xs"
            :title="t('backup.copyPath')"
            :aria-label="t('backup.copyPath')"
            @click="copyText(savedAccount.url)"
          >
            <Icon name="copy" :size="13" />
          </button>
        </dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.folder') }}</dt>
        <dd><span class="mono backup-detail-value" data-testid="webdav-detail-folder">{{ savedAccount.folder || '—' }}</span></dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.username') }}</dt>
        <dd><span class="backup-detail-value" data-testid="webdav-detail-username">{{ savedAccount.username || t('backup.webdav.none') }}</span></dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.password') }}</dt>
        <dd>
          <span class="mono backup-detail-value" data-testid="webdav-detail-password">{{
            !savedAccount.password ? t('backup.webdav.none') : detailPassword ? savedAccount.password : '•'.repeat(Math.min(savedAccount.password.length, 12))
          }}</span>
          <button
            v-if="savedAccount.password"
            type="button"
            class="icon-btn xs"
            :title="detailPassword ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
            :aria-label="detailPassword ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
            :aria-pressed="detailPassword"
            data-testid="webdav-detail-toggle-password"
            @click="detailPassword = !detailPassword"
          >
            <Icon :name="detailPassword ? 'eye-off' : 'eye'" :size="13" />
          </button>
        </dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.state') }}</dt>
        <dd>
          <span class="tag" :class="available ? 'ok' : ''">{{ available ? t('backup.webdav.available') : t('backup.webdav.unavailable') }}</span>
        </dd>
      </div>
      <div v-if="listed">
        <dt>{{ t('backup.webdav.list') }}</dt>
        <dd>{{ t('backup.webdav.count', { count: remote.length }) }}</dd>
      </div>
    </dl>
    <template #footer>
      <button type="button" class="btn ghost danger-text" data-testid="webdav-detail-clear" @click="askClearAccount">
        <Icon name="trash" :size="14" />{{ t('backup.webdav.clear') }}
      </button>
      <span class="grow" />
      <button type="button" class="btn" data-testid="webdav-detail-edit" @click="editFromDetails">
        <Icon name="edit" :size="14" />{{ t('backup.webdav.edit') }}
      </button>
      <button type="button" class="btn primary" @click="closeDialog">{{ t('backup.webdav.close') }}</button>
    </template>
  </Modal>

  <Modal
    :open="dialog?.kind === 'clear-account'"
    :title="t('backup.webdav.clearTitle')"
    :before-close="() => !dialogBusy"
    @close="closeDialog"
  >
    <div v-if="dialog?.kind === 'clear-account'" class="backup-confirm">
      <p>{{ t('backup.webdav.clearBody') }}</p>
      <p class="backup-note small muted"><Icon name="info" :size="14" /><span>{{ t('backup.webdav.clearKeepsCloud') }}</span></p>
      <p v-if="savedAccount.folder" class="backup-note warn small"><Icon name="alert" :size="14" /><span>{{ t('backup.webdav.clearCloudHint') }}</span></p>
      <p v-if="dialog.error" class="field-error small backup-note" role="alert" data-testid="webdav-clear-error">
        <Icon name="alert" :size="14" /><span>{{ dialog.error }}</span>
      </p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="dialogBusy" @click="closeDialog">{{ t('backup.confirm.cancel') }}</button>
      <span class="grow" />
      <button
        v-if="savedAccount.folder"
        type="button"
        class="btn danger"
        data-testid="webdav-clear-with-cloud"
        :disabled="dialogBusy"
        @click="confirmClearAccount(true)"
      >
        {{ t('backup.webdav.clearWithCloud') }}
      </button>
      <button type="button" class="btn" data-testid="webdav-clear-confirm" :disabled="dialogBusy" @click="confirmClearAccount(false)">
        <span v-if="dialogBusy" class="spinner xs" aria-hidden="true" />{{ t('backup.webdav.clearOnly') }}
      </button>
    </template>
  </Modal>

  <Modal
    :open="dialog?.kind === 'backup'"
    :title="t('backup.webdav.backupDetails')"
    :subtitle="dialog?.kind === 'backup' ? dialog.item.name : undefined"
    @close="closeDialog"
  >
    <div v-if="dialog?.kind === 'backup'" class="backup-confirm" data-testid="webdav-backup-details">
      <div v-if="!dialog.detail && !dialog.error" class="muted small backup-loading">
        <span class="spinner xs" aria-hidden="true" /><span>{{ t('backup.webdav.reading') }}</span>
      </div>
      <p v-else-if="dialog.error" class="field-error small backup-note" role="alert" data-testid="webdav-detail-error">
        <Icon name="alert" :size="14" /><span>{{ dialog.error }}</span>
      </p>
      <template v-else-if="dialog.detail">
        <dl class="backup-detail-list">
          <div>
            <dt>{{ t('backup.webdav.device') }}</dt>
            <dd>{{ dialog.detail.device || dialog.item.device || '—' }}</dd>
          </div>
          <div>
            <dt>{{ t('backup.webdav.platform') }}</dt>
            <dd>{{ platformLabel(dialog.detail.platform) }}</dd>
          </div>
          <div>
            <dt>{{ t('backup.webdav.appVersion') }}</dt>
            <dd class="mono">{{ dialog.detail.app_version || '—' }}</dd>
          </div>
          <div>
            <dt>{{ t('backup.webdav.created') }}</dt>
            <dd>{{ formatCreated(dialog.detail.created_ms) }}</dd>
          </div>
          <div>
            <dt>{{ t('backup.webdav.size') }}</dt>
            <dd>
              <span>{{ formatSize(dialog.detail.size) }}</span>
              <span v-if="dialog.detail.encrypted" class="srow-badge accent" data-testid="webdav-detail-encrypted">{{ t('backup.encrypt.badge') }}</span>
            </dd>
          </div>
        </dl>
        <div v-if="dialog.detail.encrypted && !dialog.unlocked" class="backup-confirm-card" data-testid="webdav-detail-locked">
          <p class="backup-note small muted">
            <Icon name="shield" :size="14" /><span>{{ t('backup.encrypt.lockedDetail') }}</span>
          </p>
          <form class="backup-unlock-row" @submit.prevent="unlockBackupDetails">
            <div class="input-with-action grow">
              <input
                v-model="detailUnlockPassphrase"
                class="input sm"
                :type="showDetailUnlockPassphrase ? 'text' : 'password'"
                autocomplete="off"
                :placeholder="t('backup.encrypt.passphrasePlaceholder')"
                :aria-label="t('backup.encrypt.passphrase')"
                data-testid="webdav-detail-passphrase"
              />
              <button
                type="button"
                class="icon-btn xs"
                :title="showDetailUnlockPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                :aria-label="showDetailUnlockPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
                @click="showDetailUnlockPassphrase = !showDetailUnlockPassphrase"
              >
                <Icon :name="showDetailUnlockPassphrase ? 'eye-off' : 'eye'" :size="14" />
              </button>
            </div>
            <button
              type="submit"
              class="btn sm"
              :disabled="dialog.unlocking"
              data-testid="webdav-detail-unlock"
            >
              <span v-if="dialog.unlocking" class="spinner xs" aria-hidden="true" />
              {{ dialog.unlocking ? t('backup.encrypt.decrypting') : t('backup.encrypt.unlock') }}
            </button>
          </form>
          <p v-if="dialog.unlockError" class="field-error small backup-note" role="alert" data-testid="webdav-detail-unlock-error">
            <Icon name="alert" :size="14" /><span>{{ dialog.unlockError }}</span>
          </p>
        </div>
        <div v-else class="backup-confirm-card">
          <div class="backup-confirm-head small">
            <span class="backup-confirm-device">{{ t('backup.webdav.profiles', { count: dialog.detail.profiles.length }) }}</span>
          </div>
          <ul class="backup-profile-list" data-testid="webdav-detail-profiles">
            <li v-if="!dialog.detail.profiles.length" class="muted small">{{ t('backup.webdav.noProfiles') }}</li>
            <li v-for="(entry, index) in dialog.detail.profiles" :key="index" class="small">
              <Icon :name="entry.kind === 'subscription' ? 'globe' : 'file'" :size="13" />
              <span class="ellipsis">{{ entry.name }}</span>
              <span class="muted">{{ entry.kind === 'subscription' ? t('backup.webdav.kindSubscription') : t('backup.webdav.kindLocal') }}</span>
              <span v-if="entry.active" class="srow-badge">{{ t('backup.webdav.activeProfile') }}</span>
            </li>
          </ul>
        </div>
      </template>
    </div>
    <template #footer>
      <template v-if="dialog?.kind === 'backup'">
        <button type="button" class="btn ghost danger-text" data-testid="webdav-detail-delete" @click="askDeleteBackup(dialog.item)">
          <Icon name="trash" :size="14" />{{ t('backup.webdav.delete') }}
        </button>
        <span class="grow" />
        <button type="button" class="btn ghost" @click="closeDialog">{{ t('backup.webdav.close') }}</button>
        <button
          type="button"
          class="btn primary"
          data-testid="webdav-detail-restore"
          :disabled="Boolean(dialog.error) || syncBusy"
          @click="restoreFromDetails(dialog.item)"
        >
          {{ t('backup.webdav.restore') }}
        </button>
      </template>
    </template>
  </Modal>

  <Modal
    :open="dialog?.kind === 'delete-backup'"
    :title="t('backup.webdav.deleteTitle')"
    :before-close="() => !dialogBusy"
    @close="closeDialog"
  >
    <div v-if="dialog?.kind === 'delete-backup'" class="backup-confirm">
      <p>{{ t('backup.webdav.deleteBody') }}</p>
      <div class="backup-confirm-card" data-testid="webdav-delete-file">
        <p class="backup-confirm-file small">
          <Icon name="file" :size="14" /><span class="ellipsis mono" :title="dialog.item.name">{{ dialog.item.name }}</span>
        </p>
      </div>
      <p v-if="dialog.error" class="field-error small backup-note" role="alert" data-testid="webdav-delete-error">
        <Icon name="alert" :size="14" /><span>{{ dialog.error }}</span>
      </p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="dialogBusy" @click="closeDialog">{{ t('backup.confirm.cancel') }}</button>
      <button type="button" class="btn danger" data-testid="webdav-delete-confirm" :disabled="dialogBusy" @click="confirmDeleteBackup">
        <span v-if="dialogBusy" class="spinner xs" aria-hidden="true" />{{ dialogBusy ? t('backup.webdav.deleting') : t('backup.webdav.delete') }}
      </button>
    </template>
  </Modal>

  <Modal
    :open="dialog?.kind === 'delete-all'"
    :title="t('backup.webdav.deleteAllTitle')"
    :before-close="() => !dialogBusy"
    @close="closeDialog"
  >
    <div v-if="dialog?.kind === 'delete-all'" class="backup-confirm">
      <p>{{ t('backup.webdav.deleteAllBody', { count: remote.length }) }}</p>
      <div class="backup-confirm-card">
        <p class="backup-confirm-file small">
          <Icon name="globe" :size="14" /><span class="ellipsis mono" :title="savedAccount.folder ?? ''">{{ savedAccount.folder }}</span>
        </p>
      </div>
      <p class="backup-note small muted"><Icon name="info" :size="14" /><span>{{ t('backup.webdav.deleteAllScope') }}</span></p>
      <p v-if="dialog.error" class="field-error small backup-note" role="alert" data-testid="webdav-delete-all-error">
        <Icon name="alert" :size="14" /><span>{{ dialog.error }}</span>
      </p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="dialogBusy" @click="closeDialog">{{ t('backup.confirm.cancel') }}</button>
      <button type="button" class="btn danger" data-testid="webdav-delete-all-confirm" :disabled="dialogBusy" @click="confirmDeleteAll">
        <span v-if="dialogBusy" class="spinner xs" aria-hidden="true" />{{ dialogBusy ? t('backup.webdav.deleting') : t('backup.webdav.deleteAll') }}
      </button>
    </template>
  </Modal>

  <Modal
    :open="Boolean(decryptPrompt)"
    :title="t('backup.encrypt.decryptTitle')"
    :before-close="() => !decrypting"
    @close="closeDecryptPrompt"
  >
    <form v-if="decryptPrompt" class="backup-confirm" data-testid="backup-decrypt-modal" @submit.prevent="submitDecrypt">
      <p>{{ t('backup.encrypt.decryptBody') }}</p>
      <div class="backup-confirm-card">
        <div class="backup-confirm-head small">
          <span class="srow-badge">{{ decryptPrompt.kind === 'remote' ? t('backup.confirm.sourceRemote') : t('backup.confirm.sourceLocal') }}</span>
          <span class="srow-badge accent">{{ t('backup.encrypt.badge') }}</span>
          <span v-if="decryptPrompt.detail?.device" class="backup-confirm-device ellipsis">{{ decryptPrompt.detail.device }}</span>
        </div>
        <p class="backup-confirm-file small">
          <Icon name="file" :size="14" /><span class="ellipsis mono" :title="decryptPrompt.name">{{ t('backup.confirm.file', { name: decryptPrompt.name }) }}</span>
        </p>
      </div>
      <label class="field">
        <span>{{ t('backup.encrypt.passphrase') }}</span>
        <div class="input-with-action">
          <input
            v-model="decryptPassphrase"
            class="input"
            :type="showDecryptPassphrase ? 'text' : 'password'"
            autocomplete="off"
            :placeholder="t('backup.encrypt.passphrasePlaceholder')"
            data-testid="backup-decrypt-passphrase"
          />
          <button
            type="button"
            class="icon-btn xs"
            :title="showDecryptPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
            :aria-label="showDecryptPassphrase ? t('backup.webdav.hidePassword') : t('backup.webdav.showPassword')"
            @click="showDecryptPassphrase = !showDecryptPassphrase"
          >
            <Icon :name="showDecryptPassphrase ? 'eye-off' : 'eye'" :size="15" />
          </button>
        </div>
      </label>
      <p v-if="decryptPrompt.error" class="field-error small backup-note" role="alert" data-testid="backup-decrypt-error">
        <Icon name="alert" :size="14" /><span>{{ decryptPrompt.error }}</span>
      </p>
    </form>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="backup-decrypt-cancel" :disabled="decrypting" @click="closeDecryptPrompt">
        {{ t('backup.confirm.cancel') }}
      </button>
      <button
        type="button"
        class="btn primary"
        data-testid="backup-decrypt-submit"
        :disabled="decrypting"
        @click="submitDecrypt"
      >
        <span v-if="decrypting" class="spinner xs" aria-hidden="true" />
        {{ decrypting ? t('backup.encrypt.decrypting') : t('backup.encrypt.decryptAction') }}
      </button>
    </template>
  </Modal>

  <Modal :open="Boolean(pending)" :title="t('backup.confirm.title')" :before-close="() => !restoring" @close="pending = null">
    <div v-if="pending" class="backup-confirm">
      <p>{{ t('backup.confirm.body') }}</p>
      <div class="backup-confirm-card" data-testid="backup-confirm-file">
        <div class="backup-confirm-head small">
          <span class="srow-badge">{{ pending.kind === 'remote' ? t('backup.confirm.sourceRemote') : t('backup.confirm.sourceLocal') }}</span>
          <span v-if="pending.encrypted" class="srow-badge accent" data-testid="backup-confirm-encrypted">{{ t('backup.encrypt.badge') }}</span>
          <span v-if="pending.kind === 'remote' && pending.device" class="backup-confirm-device ellipsis">{{ pending.device }}</span>
          <span v-if="pending.kind === 'remote' && pending.modified" class="muted">{{ formatModified(pending.modified) }}</span>
          <span v-if="pending.kind === 'remote' && pending.size != null" class="muted">{{ formatSize(pending.size) }}</span>
        </div>
        <p class="backup-confirm-file small">
          <Icon name="file" :size="14" /><span class="ellipsis mono" :title="pending.name">{{ t('backup.confirm.file', { name: pending.name }) }}</span>
        </p>
        <p v-if="pending.detail?.profiles.length" class="muted small" data-testid="backup-confirm-profiles">
          {{ t('backup.webdav.profiles', { count: pending.detail.profiles.length }) }}: {{ pending.detail.profiles.map((p) => p.name).join('、') }}
        </p>
      </div>

      <div class="backup-restore-mode-bar" data-testid="backup-restore-mode">
        <button
          type="button"
          class="chip-btn"
          :class="{ active: restoreMode === 'full' }"
          data-testid="backup-restore-mode-full"
          @click="restoreMode = 'full'"
        >{{ tr('全量恢复') }}</button>
        <button
          type="button"
          class="chip-btn"
          :class="{ active: restoreMode === 'selective' }"
          data-testid="backup-restore-mode-selective"
          @click="restoreMode = 'selective'"
        >{{ tr('按项选择恢复') }}</button>
      </div>

      <div v-if="pendingDiffLoading || pendingDiff || pendingDiffError || restoreMode === 'selective'" class="backup-diff-box" data-testid="backup-restore-diff">
        <div v-if="pendingDiffLoading" class="muted small backup-loading">
          <span class="spinner xs" aria-hidden="true" />
          <span>{{ tr('正在读取…') }}</span>
        </div>
        <template v-else>
          <p v-if="pendingDiffError" class="field-error small" role="alert" data-testid="backup-restore-diff-error">
            <Icon name="alert" :size="13" /><span>{{ pendingDiffError }}</span>
          </p>
          <ul v-if="pendingDiff || restoreMode === 'selective'" class="backup-diff-list">
            <li
              v-for="cat in BACKUP_CATEGORIES"
              :key="cat"
              class="backup-diff-row"
              :data-testid="`backup-restore-cat-${cat}`"
            >
              <label v-if="restoreMode === 'selective'" class="backup-cat-check">
                <input
                  type="checkbox"
                  :checked="restoreCategories.includes(cat)"
                  :data-testid="`restore-category-${cat}`"
                  @change="toggleRestoreCategory(cat)"
                />
                <span class="small strong">{{ categoryLabel(cat) }}</span>
              </label>
              <span v-else class="small strong">{{ categoryLabel(cat) }}</span>
              <div class="backup-diff-main">
                <span v-if="diffForCategory(pendingDiff, cat)" class="muted small">
                  {{ categoryDiffSummaryText(diffForCategory(pendingDiff, cat)!) }}
                </span>
                <span v-if="diffForCategory(pendingDiff, cat)?.name_conflicts.length" class="small backup-diff-conflict">
                  {{ tr('同名冲突：{0}', { 0: diffForCategory(pendingDiff, cat)!.name_conflicts.join('、') }) }}
                </span>
              </div>
            </li>
          </ul>
          <div
            v-if="restoreMode === 'selective' && restoreCategories.includes('profiles')"
            class="backup-policy-row"
            data-testid="restore-profile-conflict"
          >
            <span class="small muted">{{ tr('同名配置策略') }}</span>
            <div class="backup-merge-choice">
              <button
                type="button"
                class="chip-btn"
                :class="{ active: restoreProfileConflict === 'overwrite' }"
                data-testid="restore-policy-overwrite"
                @click="restoreProfileConflict = 'overwrite'"
              >{{ tr('覆盖同名配置') }}</button>
              <button
                type="button"
                class="chip-btn"
                :class="{ active: restoreProfileConflict === 'keep_copy' }"
                data-testid="restore-policy-keep-copy"
                @click="restoreProfileConflict = 'keep_copy'"
              >{{ tr('保留本机并另存副本') }}</button>
            </div>
          </div>
          <p v-if="restoreCategoryError" class="field-error small" role="alert" data-testid="backup-restore-category-error">
            <Icon name="alert" :size="13" /><span>{{ restoreCategoryError }}</span>
          </p>
        </template>
      </div>

      <p class="backup-note small muted" data-testid="backup-snapshot-note">
        <Icon name="shield" :size="14" /><span>{{ tr('恢复前将自动创建一份本地保护快照以便回退') }}</span>
      </p>
      <p class="backup-note warn small" data-testid="backup-confirm-warning">
        <Icon name="alert" :size="14" /><span>{{ t('backup.confirm.sensitive') }}</span>
      </p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" data-testid="backup-confirm-cancel" :disabled="restoring" @click="pending = null">
        {{ t('backup.confirm.cancel') }}
      </button>
      <button
        type="button"
        class="btn danger"
        data-testid="backup-confirm-restore"
        :disabled="restoring || (pending?.kind === 'remote' && syncBusy) || Boolean(restoreCategoryError)"
        @click="confirmRestore"
      >
        <span v-if="restoring" class="spinner xs" aria-hidden="true" />
        {{ restoring ? t('backup.importing') : t('backup.confirm.restore') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.backup-row-btn {
  min-width: 72px;
  justify-content: center;
}
.backup-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  align-self: center;
  flex: none;
}
.backup-account-bar {
  flex-wrap: wrap;
  gap: 12px;
  min-height: 62px;
}
.backup-summary-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  margin-left: auto;
}
.backup-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  justify-content: flex-end;
  margin-left: auto;
}
.backup-grid {
  display: grid;
  gap: 12px;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  align-items: start;
}
.backup-url,
.backup-toolbar {
  grid-column: 1 / -1;
}
.backup-feedback-row {
  padding-top: 8px;
  padding-bottom: 10px;
}
.backup-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-width: 0;
  padding: 7px 10px;
  border-radius: var(--radius-control);
}
.backup-banner > svg {
  flex: none;
}
.backup-banner > span {
  flex: 1;
  min-width: 0;
}
.backup-banner.ok {
  background: var(--good-soft);
  border: 1px solid color-mix(in srgb, var(--good) 24%, transparent);
  color: var(--good-ink);
}
.backup-note {
  display: inline-flex;
  gap: 6px;
  align-items: flex-start;
  margin: 0;
}
.backup-note > svg {
  flex: none;
  margin-top: 2px;
}
.backup-note > span {
  flex: 1;
  min-width: 0;
}
.backup-note.ok {
  color: var(--good-ink);
}
.backup-note.warn {
  display: flex;
  padding: 9px 11px;
  border-radius: var(--radius-control);
  background: var(--fair-soft);
  border: 1px solid color-mix(in srgb, var(--fair) 26%, transparent);
  color: var(--fair-ink);
}
.backup-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding-top: 2px;
}
.backup-cloud-head {
  min-height: 46px;
  padding-top: 8px;
  padding-bottom: 8px;
  background: color-mix(in srgb, var(--surface-2) 72%, transparent);
}
.backup-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  height: 18px;
  padding: 0 6px;
  border-radius: var(--radius-pill);
  background: var(--control-track);
  color: var(--text-2);
  font-size: var(--text-xs);
  font-weight: 620;
  font-variant-numeric: tabular-nums;
}
.backup-loading {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 52px;
}
.backup-empty {
  min-height: 56px;
}
.backup-empty-hint {
  font-size: var(--text-xs);
  color: var(--text-3);
}
.backup-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.backup-row {
  display: flex;
  align-items: center;
  gap: 12px;
  transition: background var(--dur-fast) var(--ease);
}
.backup-row:hover {
  background: var(--hover);
}
.backup-row-head {
  display: flex;
  align-items: center;
  gap: 12px;
  flex: 1;
  min-width: 0;
}
.backup-row-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
}
.backup-encrypt-inline {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  flex-wrap: wrap;
}
.backup-row-icon {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--card-border-subtle);
  color: var(--text-2);
  flex: none;
}
.backup-row-icon.accent,
.backup-row-icon.latest {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent-ink);
}
.backup-item-title {
  flex-wrap: nowrap;
  min-width: 0;
}
.backup-item-title > .ellipsis {
  min-width: 0;
}
.backup-item-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0 2px;
  font-variant-numeric: tabular-nums;
}
.backup-row-tools {
  display: flex;
  align-items: center;
  gap: 2px;
  flex: none;
}
.backup-detail-list {
  display: grid;
  gap: 10px;
  margin: 0 0 4px;
}
.backup-detail-list > div {
  display: grid;
  grid-template-columns: 96px minmax(0, 1fr);
  gap: 12px;
  align-items: center;
}
.backup-detail-list dt {
  color: var(--text-3);
  font-size: var(--text-xs);
}
.backup-detail-list dd {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  margin: 0;
}
.backup-detail-value {
  min-width: 0;
  overflow-wrap: anywhere;
  user-select: text;
}
.backup-profile-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 220px;
  overflow: auto;
}
.backup-profile-list > li {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.backup-profile-list > li > svg {
  flex: none;
}
.backup-profile-list > li > .ellipsis {
  min-width: 0;
}
.backup-confirm {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.backup-confirm-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  border: 1px solid var(--card-border);
  background: var(--surface-2);
}
.backup-confirm-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 8px;
}
.backup-confirm-device {
  font-weight: 620;
  color: var(--text);
}
.backup-confirm-file {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
  color: var(--text-2);
}
.backup-confirm-file > svg {
  flex: none;
}
.backup-confirm-file > span {
  flex: 1;
  min-width: 0;
}
.backup-unlock-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.srow-badge.accent {
  background: var(--accent-soft);
  color: var(--accent-ink);
}
.sync-sub-note {
  margin-top: 8px;
}
.sync-passphrase-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 8px;
}
.tag.warn {
  background: var(--fair-soft);
  color: var(--fair-ink);
}
.tag.bad {
  background: var(--poor-soft);
  color: var(--poor-ink);
}
@media (max-width: 560px) {
  .backup-grid {
    grid-template-columns: minmax(0, 1fr);
  }
  .backup-summary-actions {
    width: 100%;
    justify-content: flex-end;
    padding-top: 2px;
  }
  .backup-summary-actions > .btn {
    flex: 1;
    justify-content: center;
  }
  .backup-actions {
    width: 100%;
  }
  .backup-actions > .btn {
    flex: 1;
    justify-content: center;
  }
  .backup-item-exact {
    display: none;
  }
  .backup-row {
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
  }
  .backup-row-actions {
    width: 100%;
    justify-content: space-between;
    padding-left: 46px;
  }
  .backup-row-actions .backup-row-btn {
    min-width: 84px;
  }
}
.backup-restore-mode-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.backup-diff-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-control);
  background: var(--surface-2);
  border: 1px solid var(--card-border-subtle);
}
.backup-diff-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.backup-diff-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.backup-diff-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  flex-wrap: wrap;
  padding-top: 6px;
  border-top: 1px solid var(--separator);
}
.backup-diff-row:first-child {
  padding-top: 0;
  border-top: 0;
}
.backup-diff-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1 1 160px;
}
.backup-cat-check {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  cursor: pointer;
  flex: none;
}
.backup-diff-conflict {
  color: var(--fair-ink);
}
.backup-merge-choice {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.backup-policy-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
  border-top: 1px solid var(--separator);
}
</style>
