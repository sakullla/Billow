<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useWindowedRows } from '../lib/ui/windowedRows'
import { t, tr } from '../lib/i18n'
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
import { LANDING_GROUP_NAME, type DialerTarget, type ParseNodesResult } from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import SelectField, { type SelectOption } from './SelectField.vue'

const props = defineProps<{
  open: boolean
  initialText?: string
  compact?: boolean
}>()

const emit = defineEmits<{
  close: []
  imported: [count: number]
  switchToForm: []
}>()

const store = useStore()
const raw = ref('')
const dialerChoice = ref('direct')
const fixedProxyName = ref('')
const fixedProxyManual = ref(false)
const preview = ref<ParseNodesResult>({ parsed: [], errors: [] })
const previewList = ref<HTMLElement | null>(null)
const { rows: previewRows, before, after, enabled: windowed } = useWindowedRows(
  computed(() => preview.value.parsed), previewList, { height: 42, gap: 6 },
)
const previewing = ref(false)
const qrBusy = ref(false)
const submitError = ref<string | null>(null)
const discardOpen = ref(false)
const initialRaw = ref('')
const initialDialer = ref('direct')
let previewSeq = 0
let previewTimer: ReturnType<typeof setTimeout> | null = null

const MANUAL_FIXED_PROXY = '__manual__'

const isDirty = computed(
  () =>
    props.open &&
    (raw.value.trim() !== initialRaw.value ||
      dialerChoice.value !== initialDialer.value ||
      Boolean(fixedProxyName.value.trim())),
)

function appendRawText(incoming: string) {
  const next = incoming.trim()
  if (!next) return
  const existing = raw.value.trim()
  raw.value = existing ? `${existing}\n${next}` : next
}

function beforeClose(): boolean {
  if (store.busy['customNodes:import'] || qrBusy.value) return false
  if (isDirty.value) {
    discardOpen.value = true
    return false
  }
  return true
}

function requestClose() {
  if (store.busy['customNodes:import'] || qrBusy.value) return
  if (isDirty.value) {
    discardOpen.value = true
    return
  }
  emit('close')
}

async function confirmDiscard() {
  discardOpen.value = false
  await nextTick()
  emit('close')
}

const hasSubscription = computed(() => store.snapshot.value.profiles.length > 0 && !store.customProfileActive.value)
const isChainedMode = computed(() => dialerChoice.value !== 'direct')
const nativeQrAvailable = ref(canScanNativeQr())
const showCameraScan = computed(() => nativeQrAvailable.value || store.isAndroid.value || store.isIos.value)
const showClipboardScan = computed(() => !store.isAndroid.value && !store.isIos.value)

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
    if (message) submitError.value = message
    return
  }
  submitError.value = null
  if (outcome.route.kind === 'nodes') {
    appendRawText(outcome.route.raw)
    await runPreview(raw.value)
    return
  }
  const installLink =
    outcome.route.kind === 'install-link'
      ? outcome.route.raw
      : `billow://install-config?url=${encodeURIComponent(outcome.route.url)}`
  const res = await store.stageInstallLink(installLink)
  if (res?.pending_url) {
    emit('close')
  } else if (res?.input_error) {
    submitError.value = tr(res.input_error)
  }
}

async function scanFromCamera() {
  if (qrBusy.value) return
  qrBusy.value = true
  submitError.value = null
  try {
    await handleQrOutcome(await importQrFromCamera())
  } finally {
    qrBusy.value = false
  }
}

async function onQrImageChange(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || qrBusy.value) return
  qrBusy.value = true
  submitError.value = null
  try {
    await handleQrOutcome(await importQrFromImage(file))
  } finally {
    qrBusy.value = false
  }
}

async function scanFromClipboard() {
  if (qrBusy.value) return
  qrBusy.value = true
  submitError.value = null
  try {
    await handleQrOutcome(await importQrFromClipboard())
  } finally {
    qrBusy.value = false
  }
}

async function onPaste(event: ClipboardEvent) {
  if (qrBusy.value) return
  if (!extractImageFromClipboardData(event.clipboardData)) return
  event.preventDefault()
  qrBusy.value = true
  submitError.value = null
  try {
    const outcome = await importQrFromClipboardEvent(event)
    if (outcome) await handleQrOutcome(outcome)
  } finally {
    qrBusy.value = false
  }
}

function selectRouteMode(mode: 'chain' | 'direct') {
  if (mode === 'direct') {
    dialerChoice.value = 'direct'
  } else if (dialerChoice.value === 'direct') {
    dialerChoice.value = 'profile_group:'
  }
}

const dialerOptions = computed<SelectOption[]>(() => {
  const options: SelectOption[] = hasSubscription.value
    ? [
        { value: 'profile_group:', label: t('customNodes.dialer.profileGroup'), icon: 'globe', hint: tr('推荐') },
        { value: 'direct', label: t('customNodes.dialer.direct'), icon: 'zap' },
      ]
    : [
        { value: 'direct', label: t('customNodes.dialer.direct'), icon: 'zap', hint: tr('推荐') },
        { value: 'profile_group:', label: t('customNodes.dialer.profileGroup'), icon: 'globe' },
      ]
  for (const group of store.nodeCatalog.value) {
    if (group.kind === 'manual' && !group.hidden && group.name !== LANDING_GROUP_NAME) {
      options.push({
        value: `profile_group:${group.name}`,
        label: group.name,
        hint: group.now || undefined,
        groupIcon: group.icon,
        groupType: group.group_type || 'select',
      })
    }
  }
  for (const node of store.customNodes.value.nodes) {
    if (!node.enabled) continue
    options.push({
      value: `custom_node:${node.id}`,
      label: node.name,
      hint: tr('自建'),
      icon: 'layers',
    })
  }
  options.push({ value: 'fixed_proxy', label: tr('指定订阅节点名…'), icon: 'locate' })
  return options
})

const fixedProxyOptions = computed<SelectOption[]>(() => {
  const seen = new Set<string>()
  const options: SelectOption[] = []
  for (const group of store.nodeCatalog.value) {
    if (group.hidden || group.name === LANDING_GROUP_NAME || seen.has(group.name)) continue
    seen.add(group.name)
    options.push({
      value: group.name,
      label: group.name,
      hint: tr('代理组'),
      groupIcon: group.icon,
      groupType: group.group_type || 'select',
    })
  }
  for (const group of store.nodeCatalog.value) {
    for (const node of group.nodes) {
      if (!node.name || seen.has(node.name)) continue
      seen.add(node.name)
      options.push({
        value: node.name,
        label: node.name,
        hint: node.node_type || undefined,
        icon: 'globe',
      })
    }
  }
  const current = fixedProxyName.value.trim()
  if (current && !seen.has(current)) {
    options.unshift({ value: current, label: current, hint: tr('当前值'), icon: 'locate' })
  }
  options.push({ value: MANUAL_FIXED_PROXY, label: tr('手动输入名称…'), icon: 'edit' })
  return options
})

const hasFixedProxyCatalog = computed(() => fixedProxyOptions.value.length > 1)

function onFixedProxySelect(value: string | number) {
  const next = String(value)
  submitError.value = null
  if (next === MANUAL_FIXED_PROXY) {
    fixedProxyManual.value = true
    return
  }
  fixedProxyManual.value = false
  fixedProxyName.value = next
}

function protocolTone(protocol: string): string {
  const p = protocol.toLowerCase()
  if (p === 'anytls' || p === 'vless') return 'proto-teal'
  if (p === 'hysteria2' || p === 'tuic') return 'proto-indigo'
  if (p === 'socks5' || p === 'http') return 'proto-amber'
  return 'proto-slate'
}

function resolveDialer(choice: string): DialerTarget {
  if (choice === 'direct') return { kind: 'direct' }
  if (choice.startsWith('profile_group:')) {
    const group = choice.slice('profile_group:'.length).trim()
    return { kind: 'profile_group', group: group || null }
  }
  if (choice.startsWith('custom_node:')) {
    return { kind: 'custom_node', id: choice.slice('custom_node:'.length) }
  }
  if (choice === 'fixed_proxy') {
    return { kind: 'fixed_proxy', name: fixedProxyName.value.trim() }
  }
  return { kind: 'direct' }
}

async function runPreview(text: string) {
  const seq = ++previewSeq
  const trimmed = text.trim()
  if (!trimmed) {
    preview.value = { parsed: [], errors: [] }
    previewing.value = false
    return
  }
  previewing.value = true
  try {
    const result = await store.previewCustomNodesImport(trimmed)
    if (seq !== previewSeq) return
    preview.value = result
  } catch (error) {
    if (seq !== previewSeq) return
    preview.value = {
      parsed: [],
      errors: [{ index: 1, source: trimmed.slice(0, 60), reason: error instanceof Error ? error.message : String(error) }],
    }
  } finally {
    if (seq === previewSeq) previewing.value = false
  }
}

function schedulePreview(text: string) {
  if (previewTimer) {
    clearTimeout(previewTimer)
    previewTimer = null
  }
  submitError.value = null
  if (!text.trim()) {
    previewSeq += 1
    preview.value = { parsed: [], errors: [] }
    previewing.value = false
    return
  }
  previewTimer = setTimeout(() => {
    previewTimer = null
    void runPreview(text)
  }, 120)
}

watch(
  () => props.open,
  (open) => {
    if (previewTimer) {
      clearTimeout(previewTimer)
      previewTimer = null
    }
    if (!open) {
      discardOpen.value = false
      return
    }
    nativeQrAvailable.value = canScanNativeQr()
    submitError.value = null
    discardOpen.value = false
    fixedProxyName.value = ''
    fixedProxyManual.value = false
    dialerChoice.value = hasSubscription.value ? 'profile_group:' : 'direct'
    raw.value = props.initialText?.trim() ?? ''
    initialRaw.value = raw.value
    initialDialer.value = dialerChoice.value
    if (raw.value) void runPreview(raw.value)
    else preview.value = { parsed: [], errors: [] }
  },
  { immediate: true },
)

async function pasteClipboard() {
  try {
    const text = await navigator.clipboard.readText()
    if (text && text.trim()) {
      appendRawText(text)
      void runPreview(raw.value)
    } else {
      store.toast(tr('剪贴板为空'), 'info')
    }
  } catch {
    store.toast(tr('无法读取剪贴板，请手动粘贴'), 'error')
  }
}

async function submit() {
  const trimmed = raw.value.trim()
  if (!trimmed || store.busy['customNodes:import']) return
  submitError.value = null
  const dialer = resolveDialer(dialerChoice.value)
  if (dialer.kind === 'fixed_proxy' && !dialer.name) {
    submitError.value = tr('请填写中转节点或代理组名称')
    return
  }
  if (preview.value.parsed.length === 0) {
    await runPreview(trimmed)
  }
  if (preview.value.parsed.length === 0) {
    submitError.value = preview.value.errors[0]?.reason ?? tr('没有识别到可导入的节点')
    return
  }
  const result = await store.importCustomNodes(trimmed, dialer)
  if (!result) {
    submitError.value = store.lastRunError.value ?? tr('导入失败')
    return
  }
  emit('imported', result.imported.length)
  emit('close')
}

onBeforeUnmount(() => {
  if (previewTimer) {
    clearTimeout(previewTimer)
    previewTimer = null
  }
  previewSeq += 1
})
</script>

<template>
  <Modal
    :open="open"
    wide
    :title="t('customNodes.import.title')"
    :subtitle="tr('支持主流协议分享链接、Base64 列表或单节点 YAML')"
    :before-close="beforeClose"
    @close="emit('close')"
  >
    <div class="stack custom-import-body" @paste="onPaste">
      <div class="field">
        <div class="field-label-row">
          <span>{{ t('customNodes.import') }}</span>
          <div class="custom-inline-actions">
            <button
              v-if="raw.trim()"
              type="button"
              class="btn ghost sm"
              data-testid="custom-import-clear"
              @click="raw = ''; schedulePreview('')"
            >
              <Icon name="x" :size="14" /> {{ tr('清空') }}
            </button>
            <button type="button" class="btn ghost sm" data-testid="custom-import-paste" @click="pasteClipboard">
              <Icon name="clipboard" :size="14" /> {{ tr('粘贴') }}
            </button>
            <button
              type="button"
              class="btn ghost sm"
              data-testid="custom-import-to-form"
              @click="emit('switchToForm')"
            >
              <Icon name="sliders" :size="14" /> {{ t('customNodes.quickForm') }}
            </button>
          </div>
        </div>
        <textarea
          v-model="raw"
          class="mono custom-import-textarea"
          rows="4"
          spellcheck="false"
          :placeholder="t('customNodes.import.placeholder')"
          data-testid="custom-node-import-input"
          @input="schedulePreview(raw)"
          @keydown.meta.enter.prevent="submit"
          @keydown.ctrl.enter.prevent="submit"
        />
        <div v-if="!raw.trim()" class="custom-proto-strip" aria-hidden="true">
          <span class="custom-proto-mini">VLESS</span>
          <span class="custom-proto-mini">AnyTLS</span>
          <span class="custom-proto-mini">Hysteria2</span>
          <span class="custom-proto-mini">Trojan</span>
          <span class="custom-proto-mini">SS</span>
          <span class="custom-proto-mini">SOCKS5 / HTTP</span>
          <span class="custom-proto-mini">YAML</span>
        </div>
        <div class="custom-qr-actions" data-testid="custom-import-qr-actions">
          <button
            v-if="showCameraScan"
            type="button"
            class="btn ghost sm"
            :disabled="qrBusy"
            data-testid="custom-import-qr-camera"
            @click="scanFromCamera"
          >
            <Icon name="locate" :size="14" /> {{ tr('相机扫码') }}
          </button>
          <label
            class="btn ghost sm custom-qr-file-btn"
            :class="{ disabled: qrBusy }"
            data-testid="custom-import-qr-image"
          >
            <Icon name="grid" :size="14" /> {{ tr('从图片识别') }}
            <input
              type="file"
              accept="image/*"
              hidden
              :disabled="qrBusy"
              data-testid="custom-import-qr-file"
              @change="onQrImageChange"
            />
          </label>
          <button
            v-if="showClipboardScan"
            type="button"
            class="btn ghost sm"
            :disabled="qrBusy"
            :title="tr('从剪贴板识别二维码')"
            data-testid="custom-import-qr-clipboard"
            @click="scanFromClipboard"
          >
            <Icon name="clipboard" :size="14" /> {{ tr('粘贴二维码截图') }}
          </button>
        </div>
      </div>

      <div v-if="qrBusy" class="muted small custom-preview-status" data-testid="custom-import-qr-busy">
        <span class="spinner xs" aria-hidden="true" />
        <span>{{ tr('正在识别二维码…') }}</span>
      </div>

      <!-- Instant Live Preview directly beneath input -->
      <div v-if="previewing" class="muted small custom-preview-status">
        <span class="spinner xs" aria-hidden="true" />
        <span>{{ tr('正在识别节点…') }}</span>
      </div>

      <section v-if="preview.parsed.length > 0" class="custom-preview-box" data-testid="custom-import-preview">
        <header class="custom-preview-head">
          <span class="tag ok sm">{{ t('customNodes.import.previewReady', { count: preview.parsed.length }) }}</span>
          <span v-if="preview.errors.length > 0" class="tag warn sm">
            {{ t('customNodes.import.previewErrors', { count: preview.errors.length }) }}
          </span>
        </header>
        <ul ref="previewList" class="custom-preview-list" :class="{ windowed }">
          <li v-if="before" class="window-spacer" aria-hidden="true" :style="{ height: `${before}px` }" />
          <li v-for="{ item, index } in previewRows" :key="`${item.name}-${index}`" class="custom-preview-item">
            <span class="custom-proto-chip mono" :class="protocolTone(item.protocol)">{{ item.protocol.toUpperCase() }}</span>
            <span class="custom-preview-name ellipsis grow">{{ item.name }}</span>
            <span class="muted small mono ellipsis">{{ item.protocol === 'tailscale' ? 'Tailscale' : item.server + ':' + item.port }}</span>
          </li>
          <li v-if="after" class="window-spacer" aria-hidden="true" :style="{ height: `${after}px` }" />
        </ul>
      </section>

      <section v-if="preview.errors.length > 0" class="banner warn small custom-preview-errors" data-testid="custom-import-errors">
        <Icon name="alert" :size="15" />
        <div class="grow stack-xs">
          <strong>{{ t('customNodes.import.previewErrors', { count: preview.errors.length }) }}</strong>
          <ul class="custom-error-list">
            <li v-for="err in preview.errors" :key="`${err.index}-${err.source}`" class="custom-error-item">
              <span class="mono">#{{ err.index }}</span>
              <span>{{ err.reason }}</span>
              <code v-if="err.source" class="custom-error-source mono ellipsis" :title="err.source">{{ err.source }}</code>
            </li>
          </ul>
        </div>
      </section>

      <!-- Unified Route Mode Picker -->
      <div class="custom-form-section">
        <p class="custom-section-title">{{ tr('出站与中转') }}</p>
        <div class="custom-form-card custom-route-panel">
          <div class="custom-route-cards" role="radiogroup" :aria-label="t('customNodes.dialer.label')">
            <button
              type="button"
              class="custom-route-card"
              :class="{ active: isChainedMode }"
              role="radio"
              :aria-checked="isChainedMode"
              data-testid="import-mode-chain"
              @click="selectRouteMode('chain')"
            >
              <div class="custom-route-card-head">
                <span class="custom-route-card-icon chain"><Icon name="globe" :size="14" /></span>
                <strong>{{ tr('链式落地') }}</strong>
                <span v-if="hasSubscription" class="tag accent sm">{{ tr('推荐') }}</span>
                <span class="custom-route-card-check" aria-hidden="true">
                  <Icon v-if="isChainedMode" name="check" :size="11" />
                </span>
              </div>
              <p class="custom-route-card-flow">
                <span>{{ tr('订阅中转') }}</span>
                <span aria-hidden="true">→</span>
                <span>{{ tr('自建节点') }}</span>
              </p>
              <p class="muted small">{{ tr('隐藏真实 IP，适合 AI、住宅与纯净落地') }}</p>
            </button>

            <button
              type="button"
              class="custom-route-card"
              :class="{ active: !isChainedMode }"
              role="radio"
              :aria-checked="!isChainedMode"
              data-testid="import-mode-direct"
              @click="selectRouteMode('direct')"
            >
              <div class="custom-route-card-head">
                <span class="custom-route-card-icon direct"><Icon name="zap" :size="14" /></span>
                <strong>{{ tr('直连出口') }}</strong>
                <span v-if="!hasSubscription" class="tag accent sm">{{ tr('推荐') }}</span>
                <span class="custom-route-card-check" aria-hidden="true">
                  <Icon v-if="!isChainedMode" name="check" :size="11" />
                </span>
              </div>
              <p class="custom-route-card-flow">
                <span>{{ tr('本机') }}</span>
                <span aria-hidden="true">→</span>
                <span>{{ tr('自建节点') }}</span>
              </p>
              <p class="muted small">{{ tr('不经中转直连，适合高速自建或纯自建') }}</p>
            </button>
          </div>

          <div class="custom-route-panel-divider" aria-hidden="true" />

          <div class="custom-dialer-select-wrap" :class="{ muted: !isChainedMode }">
            <div class="custom-inline-field">
              <span class="custom-inline-field-label">{{ isChainedMode ? tr('前置中转') : t('customNodes.dialer.label') }}</span>
              <div class="grow min0">
                <SelectField
                  :model-value="dialerChoice"
                  :options="dialerOptions"
                  :sheet="compact"
                  :label="t('customNodes.dialer.label')"
                  class="field-select"
                  data-testid="custom-import-dialer"
                  @update:model-value="(value) => { dialerChoice = String(value); submitError = null }"
                />
              </div>
            </div>

            <div v-if="dialerChoice === 'fixed_proxy'" class="field">
              <div class="field-label-row">
                <span>{{ tr('固定中转节点或组名') }}</span>
                <button
                  v-if="fixedProxyManual && hasFixedProxyCatalog"
                  type="button"
                  class="link-btn small"
                  @click="fixedProxyManual = false"
                >
                  {{ tr('从列表选择') }}
                </button>
              </div>
              <SelectField
                v-if="hasFixedProxyCatalog && !fixedProxyManual"
                :model-value="fixedProxyName"
                :options="fixedProxyOptions"
                :sheet="compact"
                :label="tr('固定中转节点或组名')"
                class="field-select"
                data-testid="custom-import-fixed-proxy"
                @update:model-value="onFixedProxySelect"
              />
              <input
                v-else
                v-model="fixedProxyName"
                type="text"
                spellcheck="false"
                :placeholder="tr('例如：香港 01')"
                data-testid="custom-import-fixed-proxy"
              />
            </div>
          </div>
        </div>
      </div>

      <p v-if="submitError" class="field-error small" role="alert" data-testid="custom-import-submit-error">
        <Icon name="alert" :size="13" />
        <span>{{ submitError }}</span>
      </p>
    </div>

    <template #footer>
      <button type="button" class="btn ghost" @click="requestClose">{{ tr('取消') }}</button>
      <button
        type="button"
        class="btn primary"
        :disabled="preview.parsed.length === 0 || Boolean(store.busy['customNodes:import'])"
        data-testid="custom-node-import-confirm"
        @click="submit"
      >
        <span v-if="store.busy['customNodes:import']" class="spinner xs" aria-hidden="true" />
        {{ preview.parsed.length > 0 ? tr('导入 {0} 个节点', { 0: preview.parsed.length }) : t('customNodes.import.confirm') }}
      </button>
    </template>
  </Modal>

  <Modal :open="discardOpen" :title="tr('放弃待导入的节点？')" @close="discardOpen = false">
    <p>{{ tr('关闭后，当前已输入但尚未导入的节点链接会丢失。') }}</p>
    <template #footer>
      <button type="button" class="btn ghost" @click="discardOpen = false">{{ tr('继续编辑') }}</button>
      <button type="button" class="btn danger" data-testid="discard-custom-import" @click="confirmDiscard">{{ tr('放弃内容') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.custom-qr-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 2px;
}

.custom-qr-file-btn {
  cursor: pointer;
}

.custom-qr-file-btn.disabled {
  opacity: 0.5;
  pointer-events: none;
}

.custom-error-item {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 6px;
}

.custom-error-source {
  max-width: 100%;
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--sunken);
  color: var(--text-2);
  font-size: max(var(--font-min), 11px);
}
</style>
