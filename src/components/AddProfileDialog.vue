<script lang="ts">
import { redactSecretUrl } from '../lib/format'
import { classifyQrContent } from '../lib/qrImport'

export interface ClipboardImportCandidate {
  kind: 'subscription' | 'install-link' | 'nodes'
  raw: string
  url: string
  preview: string
}

const dismissedClipboardByStore = new WeakMap<object, Set<string>>()

function dismissedSetFor(store: object): Set<string> {
  let set = dismissedClipboardByStore.get(store)
  if (!set) {
    set = new Set<string>()
    dismissedClipboardByStore.set(store, set)
  }
  return set
}

export function dismissClipboardImport(store: object, raw: string): void {
  const key = raw.trim()
  if (key) dismissedSetFor(store).add(key)
}

export function isClipboardImportDismissed(store: object, raw: string): boolean {
  const key = raw.trim()
  return Boolean(key && dismissedSetFor(store).has(key))
}

function formatNodesClipboardPreview(raw: string): string {
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
  const first = lines[0] ?? ''
  if (first.includes('://')) {
    const redacted = redactSecretUrl(first)
    return lines.length > 1 ? `${redacted} (+${lines.length - 1})` : redacted
  }
  return '•••'
}

export async function detectClipboardImport(
  store: object,
  existingSubscriptionUrls: readonly string[] = [],
): Promise<ClipboardImportCandidate | null> {
  if (typeof navigator === 'undefined' || typeof navigator.clipboard?.readText !== 'function') {
    return null
  }
  let raw: string
  try {
    // A read during navigation can open WebKit's Paste prompt before it rejects.
    // Only auto-detect with an existing grant. Explicit paste stays available.
    const permission = await navigator.permissions?.query({ name: 'clipboard-read' as PermissionName })
    if (permission?.state !== 'granted') return null
    raw = await navigator.clipboard.readText()
  } catch {
    return null
  }
  const trimmed = raw.trim()
  if (!trimmed || isClipboardImportDismissed(store, trimmed)) return null
  const route = classifyQrContent(trimmed)
  if (route.kind === 'unsupported') return null
  if (route.kind === 'subscription') {
    if (existingSubscriptionUrls.some((existing) => existing.trim() === route.url)) {
      return null
    }
    return {
      kind: 'subscription',
      raw: trimmed,
      url: route.url,
      preview: redactSecretUrl(route.url),
    }
  }
  if (route.kind === 'install-link') {
    return {
      kind: 'install-link',
      raw: trimmed,
      url: route.url,
      preview: redactSecretUrl(route.url),
    }
  }
  return {
    kind: 'nodes',
    raw: trimmed,
    url: '',
    preview: formatNodesClipboardPreview(trimmed),
  }
}

export function parseCompositeKeywords(raw: string): string[] {
  return raw
    .split(/[\n,，]+/)
    .map((item) => item.trim())
    .filter(Boolean)
}
</script>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { tr } from '../lib/i18n'
import { looksLikeCustomNodeInput } from '../lib/links'
import {
  canScanNativeQr,
  extractImageFromClipboardData,
  importQrFromCamera,
  importQrFromClipboard,
  importQrFromClipboardEvent,
  importQrFromImage,
  type QrImportOutcome,
} from '../lib/qrImport'
import { useStore } from '../lib/store'
import type { CompositeConfig, CompositeDedupStrategy } from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Segmented from './Segmented.vue'
import SelectField from './SelectField.vue'
import Toggle from './Toggle.vue'

/**
 * The one way in for new configurations: a link (subscription, billow:// /
 * clash:// install link or node share links, told apart automatically), a local
 * YAML file, or a QR code. Opened by `store.adding` from every entry point.
 */
defineProps<{ compact?: boolean }>()
const store = useStore()
const snap = computed(() => store.snapshot.value)

type AddKind = 'url' | 'file' | 'qr' | 'composite'
const KINDS = computed<{ id: AddKind; label: string; icon: string }[]>(() => [
  { id: 'url', label: tr('链接'), icon: 'link' },
  { id: 'file', label: tr('文件'), icon: 'file' },
  { id: 'qr', label: tr('扫码'), icon: 'locate' },
  { id: 'composite', label: tr('组合配置'), icon: 'layers' },
])

const addTab = ref<AddKind>('url')
const url = ref('')
const dragging = ref(false)
const addErrorCleared = ref(true)
const qrBusy = ref(false)
const qrError = ref<string | null>(null)
const nativeQrAvailable = ref(canScanNativeQr())
const showCameraScan = computed(() => nativeQrAvailable.value || store.isAndroid.value || store.isIos.value)
const showClipboardScan = computed(() => !store.isAndroid.value && !store.isIos.value)
const subtitle = computed(() => tr('订阅链接、节点分享链接、YAML 文件或二维码'))

const clipboardCandidate = ref<ClipboardImportCandidate | null>(null)
let clipboardSeq = 0

const clipboardLabel = computed(() => {
  const kind = clipboardCandidate.value?.kind
  if (kind === 'install-link') return tr('检测到剪贴板中的安装链接')
  if (kind === 'nodes') return tr('检测到剪贴板中的节点链接')
  return tr('检测到剪贴板中的订阅链接')
})

async function checkClipboardOnce() {
  const seq = ++clipboardSeq
  const existingUrls = snap.value.profiles
    .filter((item) => item.kind === 'subscription')
    .map((item) => item.source)
  const detected = await detectClipboardImport(store, existingUrls)
  if (seq !== clipboardSeq || !store.adding.value) return
  clipboardCandidate.value = detected
}

function dismissClipboardBanner() {
  if (clipboardCandidate.value) {
    dismissClipboardImport(store, clipboardCandidate.value.raw)
  }
  clipboardCandidate.value = null
}

async function importFromClipboardCandidate() {
  const candidate = clipboardCandidate.value
  if (!candidate) return
  dismissClipboardImport(store, candidate.raw)
  clipboardCandidate.value = null
  if (candidate.kind === 'nodes') {
    if (store.customNodesVisible.value) {
      handoffCustomNodeImport(candidate.raw)
    } else {
      url.value = candidate.raw
      addTab.value = 'url'
      addErrorCleared.value = true
    }
    return
  }
  addTab.value = 'url'
  url.value = candidate.kind === 'install-link' ? candidate.raw : candidate.url
  await submitUrl()
}

// Composite profile creation state (R8)
const compositeName = ref('')
const compositeMemberIds = ref<string[]>([])
const compositeIncludeCustom = ref(false)
const compositeIncludeKeywords = ref('')
const compositeExcludeKeywords = ref('')
const compositeDedup = ref<CompositeDedupStrategy>('prefix_source')
const compositeAutoResync = ref(true)
const compositeError = ref<string | null>(null)

const compositeMemberCandidates = computed(() =>
  snap.value.profiles.filter((item) => item.kind !== 'composite'),
)

const DEDUP_OPTIONS = computed(() => [
  { value: 'prefix_source', label: tr('添加来源前缀') },
  { value: 'append_index', label: tr('追加序号') },
  { value: 'keep_first', label: tr('仅保留首个') },
])

function resetCompositeForm() {
  compositeName.value = ''
  compositeMemberIds.value = []
  compositeIncludeCustom.value = false
  compositeIncludeKeywords.value = ''
  compositeExcludeKeywords.value = ''
  compositeDedup.value = 'prefix_source'
  compositeAutoResync.value = true
  compositeError.value = null
}

function pruneCompositeMemberIds(): string[] {
  const validIds = new Set(compositeMemberCandidates.value.map((item) => item.id))
  const next = compositeMemberIds.value.filter((id) => validIds.has(id))
  if (next.length !== compositeMemberIds.value.length) {
    compositeMemberIds.value = next
  }
  return next
}

function toggleCompositeMember(id: string) {
  compositeError.value = null
  const idx = compositeMemberIds.value.indexOf(id)
  if (idx >= 0) {
    compositeMemberIds.value = compositeMemberIds.value.filter((item) => item !== id)
  } else {
    compositeMemberIds.value = [...compositeMemberIds.value, id]
  }
}

async function submitComposite() {
  if (store.busy['composite:save']) return
  const validMemberIds = pruneCompositeMemberIds()
  const cleanName = compositeName.value.trim()
  if (!cleanName) {
    compositeError.value = tr('请填写配置名称')
    return
  }
  if (validMemberIds.length === 0 && !compositeIncludeCustom.value) {
    compositeError.value = tr('选择成员配置')
    return
  }
  compositeError.value = null
  const config: CompositeConfig = {
    member_ids: [...validMemberIds],
    include_custom_nodes: compositeIncludeCustom.value,
    include_keywords: parseCompositeKeywords(compositeIncludeKeywords.value),
    exclude_keywords: parseCompositeKeywords(compositeExcludeKeywords.value),
    dedup: compositeDedup.value,
    auto_resync: compositeAutoResync.value,
  }
  const before = snap.value.profiles.length
  const res = await store.saveCompositeProfile({ name: cleanName, config })
  if (!res) {
    compositeError.value = store.lastRunError.value ?? tr('操作没有完成')
    return
  }
  resetCompositeForm()
  close()
  const added = snap.value.profiles[snap.value.profiles.length - 1]
  if (snap.value.profiles.length > before && !snap.value.active_id && added) {
    void store.enable(added.id)
  }
}

watch(
  () => store.adding.value,
  (open) => {
    if (open) {
      nativeQrAvailable.value = canScanNativeQr()
      addErrorCleared.value = true
      qrError.value = null
      compositeError.value = null
      pruneCompositeMemberIds()
      dragging.value = false
      void checkClipboardOnce()
    } else {
      clipboardSeq += 1
      clipboardCandidate.value = null
    }
  },
  { immediate: true },
)

watch(addTab, () => {
  addErrorCleared.value = true
  qrError.value = null
  compositeError.value = null
  dragging.value = false
})

type LinkKind = 'empty' | 'subscription' | 'install' | 'nodes' | 'unknown'
/** What the typed link turns into, so one field serves subscriptions, install links and node links. */
const linkKind = computed<LinkKind>(() => {
  const value = url.value.trim()
  if (!value) return 'empty'
  if (/^(billow|clash):\/\//i.test(value)) return 'install'
  if (looksLikeCustomNodeInput(value)) return 'nodes'
  if (/^https?:\/\//i.test(value)) return 'subscription'
  return 'unknown'
})
const urlLooksLikeNode = computed(() => linkKind.value === 'nodes')
const linkHint = computed(() => {
  switch (linkKind.value) {
    case 'subscription':
      return tr('识别为订阅链接：添加后会下载订阅内容，并读取流量与到期信息。')
    case 'install':
      return tr('识别为导入链接：确认后添加其中的订阅。')
    case 'unknown':
      return tr('请输入以 http:// 或 https:// 开头的订阅链接，或节点分享链接。')
    default:
      return tr('粘贴机场订阅链接，或 vless:// 等节点分享链接，会自动识别类型。')
  }
})

function close() {
  store.adding.value = false
}

function handoffCustomNodeImport(raw = url.value) {
  const value = raw.trim()
  if (!value) return
  store.customNodeImportRequest.value = value
  url.value = ''
  close()
  store.go('profiles')
}

function openCustomNodeSetting() {
  close()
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
      close()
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
    close()
    store.toast(
      tr('已添加订阅，点击即可启用'),
      'success',
      store.page.value !== 'profiles' ? { label: tr('查看配置'), onClick: () => store.go('profiles') } : undefined,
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

async function handleQrOutcome(outcome: QrImportOutcome) {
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
    close()
  } else if (res?.input_error) {
    qrError.value = tr(res.input_error)
  }
}

async function runQr(task: () => Promise<QrImportOutcome | null>) {
  if (qrBusy.value) return
  qrBusy.value = true
  qrError.value = null
  try {
    const outcome = await task()
    if (outcome) await handleQrOutcome(outcome)
  } finally {
    qrBusy.value = false
  }
}

function scanCamera() {
  void runQr(importQrFromCamera)
}

function scanClipboard() {
  void runQr(importQrFromClipboard)
}

function scanImageFile(file: File) {
  void runQr(() => importQrFromImage(file))
}

function onQrFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (file) scanImageFile(file)
}

function onPaste(event: ClipboardEvent) {
  if (qrBusy.value) return
  if (!extractImageFromClipboardData(event.clipboardData)) return
  event.preventDefault()
  void runQr(() => importQrFromClipboardEvent(event))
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
    close()
    store.toast(
      tr('已导入 {0}', { 0: file.name }),
      'success',
      store.page.value !== 'profiles' ? { label: tr('查看配置'), onClick: () => store.go('profiles') } : undefined,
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

/** Dropped images are read as QR codes, anything else as a YAML file, whichever section is showing. */
function onDrop(event: DragEvent) {
  dragging.value = false
  const file = event.dataTransfer?.files?.[0]
  if (!file) return
  if (file.type.startsWith('image/')) {
    scanImageFile(file)
    return
  }
  void addFile(file)
}

function onDragLeave(event: DragEvent) {
  const current = event.currentTarget as HTMLElement | null
  const next = event.relatedTarget as Node | null
  if (!next || !current?.contains(next)) dragging.value = false
}
</script>

<template>
  <Modal :open="store.adding.value" :title="tr('添加配置')" :subtitle="subtitle" detent="auto" @close="close">
    <div
      class="add-profile"
      :class="{ 'drop-over': dragging }"
      data-testid="add-profile-dialog"
      @dragover.prevent="dragging = true"
      @dragleave="onDragLeave"
      @drop.prevent="onDrop"
      @paste="onPaste"
    >
      <Segmented
        v-model="addTab"
        :options="KINDS"
        block
        scrollable
        :label="tr('添加方式')"
        data-testid="add-profile-kind"
      />

      <div
        v-if="clipboardCandidate"
        class="clipboard-banner"
        role="status"
        data-testid="add-clipboard-banner"
      >
        <div class="clipboard-banner-main min0">
          <Icon name="clipboard" :size="15" />
          <div class="clipboard-banner-text min0">
            <strong class="small">{{ clipboardLabel }}</strong>
            <span class="muted small mono ellipsis" data-testid="add-clipboard-preview">{{ clipboardCandidate.preview }}</span>
          </div>
        </div>
        <div class="clipboard-banner-actions">
          <button
            type="button"
            class="btn primary sm"
            :disabled="store.busy.add"
            data-testid="add-clipboard-import"
            @click="importFromClipboardCandidate"
          >
            {{ tr('一键导入') }}
          </button>
          <button
            type="button"
            class="btn ghost sm"
            data-testid="add-clipboard-dismiss"
            @click="dismissClipboardBanner"
          >
            {{ tr('忽略') }}
          </button>
        </div>
      </div>

      <form v-if="addTab === 'url'" class="add-section" data-testid="add-url" novalidate @submit.prevent="submitUrl">
        <div class="add-card">
          <label class="add-field">
            <span class="add-label">{{ tr('链接') }}</span>
            <span class="add-input-row">
              <!-- Phones open the sheet without the keyboard; paste or tap the field to type. -->
              <input
                v-model="url"
                type="text"
                inputmode="url"
                enterkeyhint="go"
                placeholder="https://… / vless://…"
                autocomplete="off"
                spellcheck="false"
                :autofocus="!compact"
                :aria-invalid="snap.input_error && !addErrorCleared ? 'true' : undefined"
                aria-describedby="add-url-help"
                data-testid="add-url-input"
                @input="addErrorCleared = true; qrError = null"
              />
              <button type="button" class="btn ghost sm" :title="tr('从剪贴板粘贴')" data-testid="paste-url" @click="pasteUrl">
                <Icon name="clipboard" :size="15" />{{ tr('粘贴') }}
              </button>
            </span>
          </label>
        </div>
        <p
          v-if="!urlLooksLikeNode"
          id="add-url-help"
          class="add-help"
          :class="{ detected: linkKind === 'subscription' || linkKind === 'install' }"
          :data-link-kind="linkKind"
          data-testid="add-url-kind"
        >
          {{ linkHint }}
        </p>
        <p v-if="snap.input_error && !addErrorCleared" class="field-error add-error" role="alert">
          <Icon name="alert" :size="13" />
          <span>{{ tr(snap.input_error) }}</span>
        </p>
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
        <button
          v-if="urlLooksLikeNode && store.customNodesVisible.value"
          type="submit"
          class="btn primary block"
          data-testid="add-to-custom-nodes"
        >
          {{ tr('转入自建节点导入') }}
        </button>
        <button
          v-else-if="urlLooksLikeNode"
          type="button"
          class="btn primary block"
          data-testid="add-enable-custom-nodes"
          @click="openCustomNodeSetting"
        >
          {{ tr('前往开启') }}
        </button>
        <button
          v-else
          type="submit"
          class="btn primary block"
          data-testid="add-submit"
          :disabled="!url.trim() || store.busy.add"
        >
          <span v-if="store.busy.add" class="spinner sm" />
          {{ linkKind === 'install' ? tr('导入订阅') : tr('添加订阅') }}
        </button>
      </form>

      <div v-else-if="addTab === 'file'" class="add-section" data-testid="add-file">
        <label class="dropzone add-dropzone" :class="{ over: dragging }">
          <Icon name="download" :size="26" />
          <strong>{{ compact ? tr('选择 YAML 配置文件') : tr('拖入 YAML 配置文件') }}</strong>
          <span class="muted small">{{ compact ? tr('支持 .yaml / .yml / .txt 文件') : tr('或点击选择文件') }}</span>
          <input type="file" accept=".yaml,.yml,.txt,text/yaml" class="sr-only" data-testid="add-file-input" @change="onFile" />
        </label>
        <p class="add-help">{{ tr('导入的本地配置不会自动更新，可随时在配置页编辑。') }}</p>
        <p v-if="snap.input_error && !addErrorCleared" class="field-error add-error" role="alert">
          <Icon name="alert" :size="13" />
          <span>{{ tr(snap.input_error) }}</span>
        </p>
      </div>

      <div v-else-if="addTab === 'qr'" class="add-section" data-testid="add-qr-actions">
        <div class="add-card add-qr-list">
          <button
            v-if="showCameraScan"
            type="button"
            class="add-qr-row"
            :disabled="qrBusy"
            data-testid="add-qr-camera"
            @click="scanCamera"
          >
            <span class="add-qr-icon" aria-hidden="true"><Icon name="locate" :size="16" /></span>
            <span class="add-qr-text">{{ tr('相机扫码') }}</span>
            <Icon name="chevron-right" :size="16" class="add-qr-chevron" />
          </button>
          <label class="add-qr-row" :class="{ disabled: qrBusy }" data-testid="add-qr-image">
            <span class="add-qr-icon" aria-hidden="true"><Icon name="grid" :size="16" /></span>
            <span class="add-qr-text">{{ tr('从图片识别') }}</span>
            <Icon name="chevron-right" :size="16" class="add-qr-chevron" />
            <input
              type="file"
              accept="image/*"
              class="sr-only"
              :disabled="qrBusy"
              data-testid="add-qr-file"
              @change="onQrFile"
            />
          </label>
          <button
            v-if="showClipboardScan"
            type="button"
            class="add-qr-row"
            :disabled="qrBusy"
            :title="tr('从剪贴板识别二维码')"
            data-testid="add-qr-clipboard"
            @click="scanClipboard"
          >
            <span class="add-qr-icon" aria-hidden="true"><Icon name="clipboard" :size="16" /></span>
            <span class="add-qr-text">{{ tr('粘贴二维码截图') }}</span>
            <Icon name="chevron-right" :size="16" class="add-qr-chevron" />
          </button>
        </div>
        <p v-if="qrBusy" class="add-help" data-testid="add-qr-busy" aria-live="polite">
          <span class="spinner xs" aria-hidden="true" /> {{ tr('正在识别二维码…') }}
        </p>
        <p v-else class="add-help">{{ tr('订阅二维码会先确认再添加；节点二维码转入自建节点导入。') }}</p>
      </div>

      <form v-else class="add-section" data-testid="add-composite" novalidate @submit.prevent="submitComposite">
        <div class="add-card">
          <label class="add-field">
            <span class="add-label">{{ tr('名称') }}</span>
            <span class="add-input-row">
              <input
                v-model="compositeName"
                type="text"
                maxlength="80"
                :placeholder="tr('组合配置')"
                autocomplete="off"
                data-testid="composite-name-input"
                @input="compositeError = null"
              />
            </span>
          </label>
        </div>

        <div class="add-card add-composite-card">
          <div class="add-field">
            <span class="add-label">{{ tr('选择成员配置') }}</span>
            <div v-if="compositeMemberCandidates.length" class="composite-member-list" data-testid="composite-members">
              <label
                v-for="item in compositeMemberCandidates"
                :key="item.id"
                class="composite-member-row"
              >
                <input
                  type="checkbox"
                  :checked="compositeMemberIds.includes(item.id)"
                  :data-testid="`composite-member-${item.id}`"
                  @change="toggleCompositeMember(item.id)"
                />
                <span class="grow min0 ellipsis">{{ item.name }}</span>
                <span class="muted small mono">{{ item.proxy_count }} {{ tr('节点') }}</span>
              </label>
            </div>
            <p v-else class="muted small">{{ tr('还没有配置') }}</p>
          </div>
          <div class="add-composite-row">
            <span class="add-composite-row-label">
              <span>{{ tr('纳入启用的自建节点') }}</span>
              <span v-if="store.enabledCustomNodes.value.length" class="muted small mono">({{ store.enabledCustomNodes.value.length }})</span>
            </span>
            <Toggle
              :model-value="compositeIncludeCustom"
              :label="tr('纳入启用的自建节点')"
              data-testid="composite-include-custom"
              @update:model-value="(on) => { compositeIncludeCustom = on; compositeError = null }"
            />
          </div>
        </div>

        <div class="add-card add-composite-card">
          <label class="add-field">
            <span class="add-label">{{ tr('包含关键词（逗号或换行分隔）') }}</span>
            <input
              v-model="compositeIncludeKeywords"
              type="text"
              class="add-composite-input"
              placeholder="HK, JP, SG"
              spellcheck="false"
              data-testid="composite-include-keywords"
              @input="compositeError = null"
            />
          </label>
          <label class="add-field add-composite-divider">
            <span class="add-label">{{ tr('排除关键词（逗号或换行分隔）') }}</span>
            <input
              v-model="compositeExcludeKeywords"
              type="text"
              class="add-composite-input"
              placeholder="expire, traffic"
              spellcheck="false"
              data-testid="composite-exclude-keywords"
              @input="compositeError = null"
            />
          </label>
          <div class="add-composite-row">
            <span class="add-composite-row-label">{{ tr('重名节点去重策略') }}</span>
            <SelectField
              :model-value="compositeDedup"
              :options="DEDUP_OPTIONS"
              :sheet="compact"
              size="sm"
              :label="tr('重名节点去重策略')"
              class="add-composite-select"
              data-testid="composite-dedup"
              @update:model-value="(value) => { compositeDedup = value as CompositeDedupStrategy }"
            />
          </div>
          <div class="add-composite-row">
            <span class="add-composite-row-label">{{ tr('成员订阅刷新后自动重新合成') }}</span>
            <Toggle
              :model-value="compositeAutoResync"
              :label="tr('成员订阅刷新后自动重新合成')"
              data-testid="composite-auto-resync"
              @update:model-value="(on) => { compositeAutoResync = on }"
            />
          </div>
        </div>

        <p v-if="compositeError" class="field-error add-error" role="alert" data-testid="composite-error">
          <Icon name="alert" :size="13" />
          <span>{{ tr(compositeError) }}</span>
        </p>

        <button
          type="submit"
          class="btn primary block"
          :disabled="store.busy['composite:save']"
          data-testid="composite-submit"
        >
          <span v-if="store.busy['composite:save']" class="spinner sm" aria-hidden="true" />
          {{ tr('创建组合配置') }}
        </button>
      </form>

      <p v-if="qrError" class="field-error add-error" role="alert" data-testid="add-qr-error">
        <Icon name="alert" :size="13" />
        <span>{{ qrError }}</span>
      </p>
    </div>
  </Modal>
</template>

<style scoped>
.add-profile {
  display: flex;
  flex-direction: column;
  gap: 14px;
  border-radius: var(--radius-card, 16px);
  transition: box-shadow var(--dur-fast) var(--ease);
}

/* Prevent .segmented.block .segment { width: 100% } from forcing each segment to full track width in flex scrollable mode. */
.add-profile :deep(.segmented.scrollable.block .segment) {
  width: auto;
}
/* Phone sheets: tighter segments keep all four kinds visible in longer languages (R10). */
@media (max-width: 480px) {
  .add-profile :deep(.segmented.scrollable.block .segment) {
    padding: 0 8px;
    gap: 4px;
  }
}

.add-profile.drop-over {
  box-shadow: 0 0 0 2px var(--accent), 0 0 0 6px var(--accent-soft);
}

.add-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

/* Inset grouped card: unified flagship overlay surface matching ProfilesView edit modal. */
.add-card {
  overflow: hidden;
  border: 1px solid var(--card-border);
  border-radius: var(--radius-card, 16px);
  background: color-mix(in srgb, var(--surface-2) 78%, var(--surface));
  box-shadow: var(--card-highlight);
  transition: border-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

.add-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 12px 12px 12px 16px;
}

.add-label {
  font-size: var(--type-footnote, 12.5px);
  font-weight: 580;
  color: var(--text-3);
}

.add-input-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.add-input-row input {
  flex: 1;
  min-width: 0;
  height: var(--input-h-sm);
  padding: 0;
  border: 0;
  outline: 0;
  background: transparent;
  color: var(--text);
  font: inherit;
  font-size: var(--type-body, 14.5px);
}

.add-input-row .btn {
  flex: none;
  border-radius: var(--radius-pill);
}

.add-card:focus-within {
  background: var(--surface);
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-soft), var(--card-highlight);
}

.add-card:has(input[aria-invalid='true']) {
  border-color: color-mix(in srgb, var(--poor) 55%, var(--card-border));
  box-shadow: 0 0 0 3px var(--poor-soft);
}

.add-help {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0;
  padding: 0 4px;
  font-size: var(--type-caption, 11.5px);
  line-height: 1.45;
  color: var(--text-3);
}

.add-help.detected {
  color: var(--accent-ink, var(--accent));
  font-weight: 560;
}

.add-error {
  margin: 0;
  padding: 0 4px;
  font-size: var(--type-footnote, 12.5px);
}

.add-node-notice {
  border-radius: var(--radius-card, 16px);
  border: 1px solid var(--accent-border);
  background: color-mix(in srgb, var(--accent-soft) 72%, var(--surface));
  box-shadow: var(--card-highlight);
}

.add-dropzone {
  padding: 34px 18px;
  border-radius: var(--radius-card, 16px);
  border: 1.5px dashed var(--border-input);
  background: color-mix(in srgb, var(--surface-2) 68%, transparent);
  transition: border-color var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.add-dropzone:hover,
.add-dropzone.over {
  border-color: var(--accent);
  background: var(--accent-tint);
  box-shadow: 0 0 0 3px var(--accent-soft);
}

.add-qr-row {
  position: relative;
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  min-height: 52px;
  padding: 10px 14px 10px 16px;
  border: 0;
  background-color: transparent;
  color: var(--text);
  font: inherit;
  text-align: left;
  cursor: pointer;
  transition: background-color var(--dur-fast) var(--ease);
}

/* Hairline inset to the text column, like the grouped lists. */
.add-qr-row + .add-qr-row {
  background-image: linear-gradient(var(--separator, var(--border)), var(--separator, var(--border)));
  background-position: right top;
  background-repeat: no-repeat;
  background-size: calc(100% - 62px) 0.5px;
}

.add-qr-row:hover:not(:disabled):not(.disabled) {
  background-color: var(--hover);
}

.add-qr-row:disabled,
.add-qr-row.disabled {
  opacity: 0.5;
  cursor: default;
}

.add-qr-row:focus-within,
.add-qr-row:focus-visible {
  outline: 2px solid var(--accent-ring);
  outline-offset: -2px;
}

.add-qr-icon {
  display: inline-grid;
  place-items: center;
  flex: none;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent-ink);
  box-shadow: var(--card-highlight);
}

.add-qr-text {
  flex: 1;
  min-width: 0;
  font-size: var(--type-body, 14.5px);
  font-weight: 540;
}

.add-qr-chevron {
  flex: none;
  color: var(--text-3);
}

.clipboard-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-card, 16px);
  border: 1px solid var(--accent-border);
  background: color-mix(in srgb, var(--accent-soft) 58%, var(--surface));
  box-shadow: var(--card-highlight);
}

.clipboard-banner-main {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1 1 180px;
  color: var(--accent-ink, var(--accent));
}

.clipboard-banner-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  color: var(--text);
}

.clipboard-banner-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: none;
}

.add-composite-card {
  display: flex;
  flex-direction: column;
}

.add-composite-divider,
.add-composite-row {
  border-top: 0.5px solid var(--separator, var(--border));
}

.add-composite-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 44px;
  padding: 8px 12px 8px 16px;
}

.add-composite-row-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--type-footnote, 13px);
  color: var(--text);
}

.add-composite-input {
  width: 100%;
  min-width: 0;
  height: var(--chip-h);
  padding: 0;
  border: 0;
  outline: 0;
  background: transparent;
  color: var(--text);
  font: inherit;
  font-size: var(--type-body, 14px);
}

.add-composite-select {
  min-width: 132px;
  max-width: 55%;
}

.composite-member-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 150px;
  overflow-y: auto;
  padding-top: 2px;
}

.composite-member-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 2px;
  font-size: var(--type-footnote, 13px);
  cursor: pointer;
}

@media (prefers-reduced-motion: reduce) {
  .add-profile,
  .add-card,
  .add-dropzone,
  .add-qr-row {
    transition: none;
  }
}
</style>
