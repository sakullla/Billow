<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Toggle from './Toggle.vue'
import SettingsRow from './settings/SettingsRow.vue'
import SettingsSection from './settings/SettingsSection.vue'
import { formatRelative } from '../lib/format'
import { t } from '../lib/i18n'
import { useStore } from '../lib/store'
import type { RemoteBackup, RemoteBackupDetail, WebdavSettings } from '../lib/types'

/**
 * 备份与恢复 (R38): a local file next to the other exports, and a WebDAV
 * folder where uploading and restoring only happen when the user presses a
 * button (R45). Every restore is confirmed first and names the sensitive data
 * the file carries.
 */
defineProps<{ compact?: boolean }>()

const store = useStore()

const fileInput = ref<HTMLInputElement | null>(null)
const exporting = ref(false)
const exported = ref<string | null>(null)
const copiedPath = ref(false)
const localError = ref<string | null>(null)

// Optional passphrase encryption for local export and WebDAV upload (R9); never persisted.
const encryptEnabled = ref(false)
const encryptPassphrase = ref('')
const encryptConfirm = ref('')
const showEncryptPassphrase = ref(false)
const encryptError = ref<string | null>(null)
const encryptedRemote = ref<Record<string, boolean>>({})

const encryptValidationError = computed(() => {
  if (!encryptEnabled.value) return null
  if (encryptConfirm.value && encryptPassphrase.value !== encryptConfirm.value) {
    return t('backup.encrypt.mismatch')
  }
  return null
})

function onToggleEncrypt(on: boolean) {
  encryptEnabled.value = on
  encryptError.value = null
  if (!on) {
    encryptPassphrase.value = ''
    encryptConfirm.value = ''
    showEncryptPassphrase.value = false
  }
}

function resolveWritePassphrase(): { ok: true; passphrase: string | null } | { ok: false } {
  if (!encryptEnabled.value) {
    encryptError.value = null
    return { ok: true, passphrase: null }
  }
  if (!encryptPassphrase.value) {
    encryptError.value = t('backup.encrypt.required')
    return { ok: false }
  }
  if (encryptPassphrase.value !== encryptConfirm.value) {
    encryptError.value = t('backup.encrypt.mismatch')
    return { ok: false }
  }
  encryptError.value = null
  return { ok: true, passphrase: encryptPassphrase.value }
}

type PendingRestore =
  | {
      kind: 'local'
      name: string
      file: File
      text?: string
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

const form = ref<WebdavSettings>({ url: '', username: '', password: '', folder: null, available: false })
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
const hasAccount = computed(() => Boolean(form.value.url || form.value.username || form.value.password))

onBeforeUnmount(() => {
  encryptPassphrase.value = ''
  encryptConfirm.value = ''
  decryptPassphrase.value = ''
  detailUnlockPassphrase.value = ''
})

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

onMounted(async () => {
  try {
    const info = await store.backend.webdavSettings()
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
  const raw = form.value.url.trim()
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
  const resolved = resolveWritePassphrase()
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
  try {
    await navigator.clipboard?.writeText(exported.value)
    copiedPath.value = true
    store.toast(t('backup.pathCopied'), 'success')
    setTimeout(() => {
      copiedPath.value = false
    }, 1800)
  } catch {
    // Clipboard may be unavailable in restricted contexts; title tooltip still exposes the path.
  }
}

function pickFile() {
  localError.value = null
  fileInput.value?.click()
}

function onFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  // Let the same file be picked again after a cancelled confirmation.
  input.value = ''
  if (file) pending.value = { kind: 'local', name: file.name, file }
}

/** Save the account first so the test uses exactly what is on screen. */
async function saveAccount(): Promise<boolean> {
  try {
    const saved = await store.backend.setWebdav(form.value.url, form.value.username, form.value.password)
    // Any change makes a previous test result stale.
    available.value = saved.available
    form.value.folder = saved.folder
    return saved.available
  } catch (error) {
    testError.value = reason(error)
    available.value = false
    return false
  }
}

async function refreshList() {
  listing.value = true
  listError.value = null
  try {
    remote.value = await store.backend.listRemoteBackups()
    listed.value = true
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
  editingAccount.value = true
}

async function copyText(text: string) {
  try {
    await navigator.clipboard?.writeText(text)
    store.toast(t('backup.webdav.copied'), 'success')
  } catch {
    // The value stays visible and selectable when the clipboard is unavailable.
  }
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
        await saveAccount()
        await store.backend.deleteAllRemoteBackups()
      } catch (error) {
        dialog.value = { kind: 'clear-account', error: reason(error) }
        return
      }
    }
    const cleared = await store.backend.clearWebdav()
    form.value = { ...cleared }
    available.value = false
    editingAccount.value = true
    showPassword.value = false
    testError.value = null
    uploaded.value = null
    remote.value = []
    encryptedRemote.value = {}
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
    encryptedRemote.value = { ...encryptedRemote.value, [item.name]: detail.encrypted }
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
    encryptedRemote.value = { ...encryptedRemote.value, [current.item.name]: detail.encrypted }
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
  askRestore({
    kind: 'remote',
    name: item.name,
    device: item.device,
    modified: item.modified,
    size: item.size,
    encrypted: detail?.encrypted,
    passphrase,
    detail: passphrase ? detail : null,
  })
}

async function confirmDeleteBackup() {
  const target = dialog.value
  if (!target || target.kind !== 'delete-backup' || dialogBusy.value) return
  dialogBusy.value = true
  try {
    await store.backend.deleteRemoteBackup(target.item.name)
    remote.value = remote.value.filter((entry) => entry.name !== target.item.name)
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
    await saveAccount()
    const count = await store.backend.deleteAllRemoteBackups()
    remote.value = []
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

async function onTest() {
  if (testing.value) return
  testing.value = true
  testError.value = null
  try {
    await saveAccount()
    const result = await store.backend.testWebdav()
    available.value = result.available
    testError.value = result.error
    if (result.available) {
      editingAccount.value = false
      showPassword.value = false
      await refreshList()
    } else {
      remote.value = []
    }
  } catch (error) {
    available.value = false
    testError.value = reason(error)
  } finally {
    testing.value = false
  }
}

async function onUpload() {
  if (uploading.value || !available.value) return
  const resolved = resolveWritePassphrase()
  if (!resolved.ok) return
  uploading.value = true
  testError.value = null
  try {
    await saveAccount()
    const name = await store.backend.uploadBackup(resolved.passphrase)
    if (resolved.passphrase) {
      encryptedRemote.value = { ...encryptedRemote.value, [name]: true }
    }
    uploaded.value = name
    await refreshList()
  } catch (error) {
    testError.value = reason(error)
  } finally {
    uploading.value = false
  }
}

async function onAccountChange() {
  testError.value = null
  await saveAccount()
  uploaded.value = null
  if (!available.value) {
    remote.value = []
    listed.value = false
  }
}

function askRestore(item: PendingRestore) {
  uploaded.value = null
  if (
    item.kind === 'remote' &&
    !item.passphrase &&
    (item.encrypted || encryptedRemote.value[item.name])
  ) {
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
  pending.value = item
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
      encryptedRemote.value = { ...encryptedRemote.value, [target.name]: detail.encrypted }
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
  restoring.value = true
  try {
    if (target.kind === 'local') {
      if (target.text !== undefined) {
        await store.restoreBackup(target.text, target.passphrase)
      } else {
        let text: string
        try {
          text = await target.file.text()
        } catch (error) {
          pending.value = null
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
          pending.value = null
          decryptPassphrase.value = ''
          showDecryptPassphrase.value = false
          decryptPrompt.value = {
            kind: 'local',
            name: target.name,
            file: target.file,
            text,
            detail: inspected,
            error: null,
          }
          return
        }
        await store.restoreBackup(text)
      }
    } else if (target.passphrase) {
      await store.restoreRemoteBackup(target.name, target.passphrase)
    } else {
      let inspected: RemoteBackupDetail | null = null
      try {
        inspected = await store.inspectRemoteBackup(target.name)
        encryptedRemote.value = { ...encryptedRemote.value, [target.name]: inspected.encrypted }
      } catch {
        inspected = null
      }
      if (inspected?.encrypted) {
        pending.value = null
        decryptPassphrase.value = ''
        showDecryptPassphrase.value = false
        decryptPrompt.value = {
          kind: 'remote',
          name: target.name,
          device: target.device ?? inspected.device,
          modified: target.modified,
          size: target.size ?? inspected.size,
          detail: inspected,
          error: null,
        }
        return
      }
      await store.restoreRemoteBackup(target.name)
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
  return item.name.replace(/^billow-backup-/, '').replace(/\.json$/i, '') || item.name
}
</script>

<template>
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
            v-model="encryptPassphrase"
            class="input"
            :type="showEncryptPassphrase ? 'text' : 'password'"
            autocomplete="new-password"
            :placeholder="t('backup.encrypt.passphrasePlaceholder')"
            data-testid="backup-passphrase"
            @input="encryptError = null"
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
          @input="encryptError = null"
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
        <span class="srow-title ellipsis" :title="form.url">{{ endpointLabel }}</span>
        <span v-if="form.username" class="srow-desc ellipsis">{{ form.username }}</span>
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
          @click="editingAccount = true"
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

    <!-- Account form: open by default until verified, or when user chooses to edit. -->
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
          @change="onAccountChange"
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
          @change="onAccountChange"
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
            @change="onAccountChange"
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
            @click="editingAccount = false"
          >
            {{ t('backup.webdav.done') }}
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
            :class="{ primary: available }"
            data-testid="webdav-upload"
            :disabled="!available || uploading"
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
          <span class="backup-row-icon" :class="{ latest: index === 0 }" aria-hidden="true">
            <Icon name="file" :size="15" />
          </span>
          <div class="srow-main">
            <span class="srow-title backup-item-title" :title="item.name">
              <span class="ellipsis">{{ backupTitle(item) }}</span>
              <span v-if="index === 0" class="srow-badge">{{ t('backup.webdav.latest') }}</span>
              <span v-if="encryptedRemote[item.name]" class="srow-badge accent" data-testid="webdav-item-encrypted">{{ t('backup.encrypt.badge') }}</span>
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
            @click="askRestore({ kind: 'remote', name: item.name, device: item.device, modified: item.modified, size: item.size })"
          >
            {{ t('backup.webdav.restore') }}
          </button>
        </li>
      </ul>
    </template>
  </SettingsSection>

  <Modal
    v-if="dialog?.kind === 'account'"
    :title="t('backup.webdav.accountTitle')"
    @close="closeDialog"
  >
    <dl class="backup-detail-list" data-testid="webdav-account-details">
      <div>
        <dt>{{ t('backup.webdav.url') }}</dt>
        <dd>
          <span class="mono backup-detail-value" data-testid="webdav-detail-url">{{ form.url || '—' }}</span>
          <button
            v-if="form.url"
            type="button"
            class="icon-btn xs"
            :title="t('backup.copyPath')"
            :aria-label="t('backup.copyPath')"
            @click="copyText(form.url)"
          >
            <Icon name="copy" :size="13" />
          </button>
        </dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.folder') }}</dt>
        <dd><span class="mono backup-detail-value" data-testid="webdav-detail-folder">{{ form.folder || '—' }}</span></dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.username') }}</dt>
        <dd><span class="backup-detail-value" data-testid="webdav-detail-username">{{ form.username || t('backup.webdav.none') }}</span></dd>
      </div>
      <div>
        <dt>{{ t('backup.webdav.password') }}</dt>
        <dd>
          <span class="mono backup-detail-value" data-testid="webdav-detail-password">{{
            !form.password ? t('backup.webdav.none') : detailPassword ? form.password : '•'.repeat(Math.min(form.password.length, 12))
          }}</span>
          <button
            v-if="form.password"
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
    v-if="dialog?.kind === 'clear-account'"
    :title="t('backup.webdav.clearTitle')"
    :before-close="() => !dialogBusy"
    @close="closeDialog"
  >
    <div class="backup-confirm">
      <p>{{ t('backup.webdav.clearBody') }}</p>
      <p class="backup-note small muted"><Icon name="info" :size="14" /><span>{{ t('backup.webdav.clearKeepsCloud') }}</span></p>
      <p v-if="form.folder" class="backup-note warn small"><Icon name="alert" :size="14" /><span>{{ t('backup.webdav.clearCloudHint') }}</span></p>
      <p v-if="dialog.error" class="field-error small backup-note" role="alert" data-testid="webdav-clear-error">
        <Icon name="alert" :size="14" /><span>{{ dialog.error }}</span>
      </p>
    </div>
    <template #footer>
      <button type="button" class="btn ghost" :disabled="dialogBusy" @click="closeDialog">{{ t('backup.confirm.cancel') }}</button>
      <span class="grow" />
      <button
        v-if="form.folder"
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
    v-if="dialog?.kind === 'backup'"
    :title="t('backup.webdav.backupDetails')"
    :subtitle="dialog.item.name"
    @close="closeDialog"
  >
    <div class="backup-confirm" data-testid="webdav-backup-details">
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
      <button type="button" class="btn ghost danger-text" data-testid="webdav-detail-delete" @click="askDeleteBackup(dialog.item)">
        <Icon name="trash" :size="14" />{{ t('backup.webdav.delete') }}
      </button>
      <span class="grow" />
      <button type="button" class="btn ghost" @click="closeDialog">{{ t('backup.webdav.close') }}</button>
      <button
        type="button"
        class="btn primary"
        data-testid="webdav-detail-restore"
        :disabled="Boolean(dialog.error)"
        @click="restoreFromDetails(dialog.item)"
      >
        {{ t('backup.webdav.restore') }}
      </button>
    </template>
  </Modal>

  <Modal
    v-if="dialog?.kind === 'delete-backup'"
    :title="t('backup.webdav.deleteTitle')"
    :before-close="() => !dialogBusy"
    @close="closeDialog"
  >
    <div class="backup-confirm">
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
    v-if="dialog?.kind === 'delete-all'"
    :title="t('backup.webdav.deleteAllTitle')"
    :before-close="() => !dialogBusy"
    @close="closeDialog"
  >
    <div class="backup-confirm">
      <p>{{ t('backup.webdav.deleteAllBody', { count: remote.length }) }}</p>
      <div class="backup-confirm-card">
        <p class="backup-confirm-file small">
          <Icon name="globe" :size="14" /><span class="ellipsis mono" :title="form.folder ?? ''">{{ form.folder }}</span>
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
    v-if="decryptPrompt"
    :title="t('backup.encrypt.decryptTitle')"
    :before-close="() => !decrypting"
    @close="closeDecryptPrompt"
  >
    <form class="backup-confirm" data-testid="backup-decrypt-modal" @submit.prevent="submitDecrypt">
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

  <Modal v-if="pending" :title="t('backup.confirm.title')" :before-close="() => !restoring" @close="pending = null">
    <div class="backup-confirm">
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
        :disabled="restoring"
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
  background: var(--surface-2);
}
.backup-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  height: 18px;
  padding: 0 6px;
  border-radius: var(--radius-pill);
  background: var(--sunken);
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
  transition: background var(--dur-fast) var(--ease);
}
.backup-row:hover {
  background: var(--hover);
}
.backup-row-icon {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--sunken);
  color: var(--text-2);
  flex: none;
}
.backup-row-icon.accent,
.backup-row-icon.latest {
  background: var(--accent-soft);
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
  border: 1px solid var(--border);
  background: var(--sunken);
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
}
</style>
