<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { t, tr } from '../lib/i18n'
import { encodeQrMatrix } from '../lib/qrEncode'
import { useStore } from '../lib/store'
import type { CustomNode, CustomNodeShare } from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'

const props = defineProps<{
  open: boolean
  node: CustomNode | null
}>()

const emit = defineEmits<{
  close: []
}>()

const store = useStore()
const loading = ref(false)
const share = ref<CustomNodeShare | null>(null)
const loadError = ref<string | null>(null)
const qrSize = ref(0)
const qrPath = ref('')
const qrMatrix = shallowRef<boolean[][] | null>(null)
const qrError = ref<string | null>(null)
const yamlExpanded = ref(false)
const qrActionBusy = ref(false)
let requestSeq = 0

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

function resetState() {
  requestSeq += 1
  loading.value = false
  share.value = null
  loadError.value = null
  qrSize.value = 0
  qrPath.value = ''
  qrMatrix.value = null
  qrError.value = null
  yamlExpanded.value = false
  qrActionBusy.value = false
}

const modalSubtitle = computed(() => {
  if (!props.node) return ''
  return `${props.node.name} · ${props.node.protocol.toUpperCase()}`
})

const isChainedNode = computed(() => Boolean(props.node && props.node.dialer.kind !== 'direct'))

async function loadShare(nodeId: string) {
  const seq = ++requestSeq
  loading.value = true
  share.value = null
  loadError.value = null
  qrSize.value = 0
  qrPath.value = ''
  qrMatrix.value = null
  qrError.value = null
  yamlExpanded.value = false

  const result = await store.exportNodeShare(nodeId)
  if (seq !== requestSeq) return
  if (!result) {
    loadError.value = store.lastRunError.value ?? tr('操作没有完成')
    loading.value = false
    return
  }
  share.value = result

  if (result.uri) {
    try {
      const matrix = await encodeQrMatrix(result.uri, { border: 2 })
      if (seq !== requestSeq) return
      qrSize.value = matrix.size
      qrPath.value = matrixToSvgPath(matrix.data)
      qrMatrix.value = matrix.data
    } catch {
      if (seq !== requestSeq) return
      qrError.value = t('customNodes.share.qrFailed')
    }
  }
  if (seq === requestSeq) {
    loading.value = false
  }
}

watch(
  () => [props.open, props.node?.id ?? null] as const,
  ([open, nodeId]) => {
    if (!open || !nodeId) {
      resetState()
      return
    }
    void loadShare(nodeId)
  },
  { immediate: true },
)

function retryLoad() {
  if (!props.node?.id || loading.value) return
  void loadShare(props.node.id)
}

function buildQrSvgText(): string | null {
  if (!qrPath.value || qrSize.value <= 0) return null
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${qrSize.value} ${qrSize.value}" width="512" height="512" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><path d="${qrPath.value}" fill="#000000"/></svg>`
}

async function renderQrPngBlob(): Promise<Blob | null> {
  const matrix = qrMatrix.value
  const size = qrSize.value
  if (!matrix || size <= 0 || typeof document === 'undefined') return null
  const canvas = document.createElement('canvas')
  const scale = Math.max(4, Math.floor(512 / size))
  const px = size * scale
  canvas.width = px
  canvas.height = px
  const ctx = canvas.getContext('2d')
  if (!ctx) return null
  ctx.fillStyle = '#ffffff'
  ctx.fillRect(0, 0, px, px)
  ctx.fillStyle = '#000000'
  for (let y = 0; y < matrix.length; y += 1) {
    const row = matrix[y]!
    for (let x = 0; x < row.length; x += 1) {
      if (row[x]) ctx.fillRect(x * scale, y * scale, scale, scale)
    }
  }
  return await new Promise<Blob | null>((resolve) => {
    if (typeof canvas.toBlob !== 'function') {
      resolve(null)
      return
    }
    canvas.toBlob((blob) => resolve(blob), 'image/png')
  })
}

async function saveQrImage() {
  if (qrActionBusy.value) return
  qrActionBusy.value = true
  try {
    const pngBlob = await renderQrPngBlob()
    const svgText = !pngBlob ? buildQrSvgText() : null
    const blob = pngBlob ?? (svgText ? new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' }) : null)
    if (!blob) {
      store.toast(tr('二维码尚未就绪'), 'error')
      return
    }
    const ext = pngBlob ? 'png' : 'svg'
    const safeName = (share.value?.name || props.node?.name || 'node').replace(/[^\w\u4e00-\u9fa5-]+/g, '_').slice(0, 48) || 'node'
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${safeName}-qr.${ext}`
    document.body.appendChild(link)
    link.click()
    link.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    store.toast(tr('已保存二维码图片'), 'success')
  } catch {
    store.toast(tr('保存二维码图片失败'), 'error')
  } finally {
    qrActionBusy.value = false
  }
}

async function copyQrImage() {
  if (qrActionBusy.value) return
  qrActionBusy.value = true
  try {
    const ClipboardItemCtor = (globalThis as unknown as { ClipboardItem?: new (items: Record<string, Blob>) => ClipboardItem }).ClipboardItem
    if (!navigator.clipboard?.write || !ClipboardItemCtor) {
      store.toast(tr('当前环境不支持复制图片，请改为保存二维码'), 'info')
      return
    }
    const blob = await renderQrPngBlob()
    if (!blob) {
      store.toast(tr('当前环境不支持复制图片，请改为保存二维码'), 'info')
      return
    }
    await navigator.clipboard.write([new ClipboardItemCtor({ 'image/png': blob })])
    store.toast(tr('已复制二维码图片'), 'success')
  } catch {
    store.toast(tr('无法复制二维码图片，请改为保存二维码'), 'error')
  } finally {
    qrActionBusy.value = false
  }
}

onBeforeUnmount(() => {
  resetState()
})

async function copyUri() {
  if (!share.value?.uri) return
  await store.copyText(share.value.uri, t('customNodes.share.uriCopied'))
}

async function copyYaml() {
  if (!share.value?.yaml) return
  await store.copyText(share.value.yaml, t('customNodes.share.yamlCopied'))
}
</script>

<template>
  <Modal
    :open="open"
    :title="t('customNodes.share.title')"
    :subtitle="modalSubtitle"
    @close="emit('close')"
  >
    <div v-if="loading" class="node-share-loading muted small" data-testid="node-share-loading">
      <span class="spinner sm" aria-hidden="true" />
      <span>{{ tr('正在加载') }}</span>
    </div>

    <div v-else-if="loadError" class="banner danger small node-share-error-row" role="alert" data-testid="node-share-error">
      <Icon name="alert" :size="15" />
      <span class="grow">{{ tr(loadError) }}</span>
      <button type="button" class="btn ghost sm" data-testid="node-share-retry" @click="retryLoad">
        <Icon name="refresh" :size="13" />{{ tr('重试') }}
      </button>
    </div>

    <div v-else-if="share" class="stack node-share-body">
      <template v-if="share.uri">
        <div class="node-share-qr-wrap" data-testid="node-share-qr">
          <div v-if="qrPath && qrSize > 0" class="node-share-qr-frame">
            <svg
              class="node-share-qr-svg"
              :viewBox="`0 0 ${qrSize} ${qrSize}`"
              role="img"
              :aria-label="share.name"
              shape-rendering="crispEdges"
              data-testid="node-share-qr-svg"
            >
              <rect width="100%" height="100%" fill="#ffffff" />
              <path :d="qrPath" fill="#000000" />
            </svg>
          </div>
          <p v-else-if="qrError" class="field-error small" role="alert" data-testid="node-share-qr-error">
            <Icon name="alert" :size="14" />
            <span>{{ qrError }}</span>
          </p>
          <div v-if="qrPath && qrSize > 0" class="node-share-qr-actions">
            <button
              type="button"
              class="btn ghost sm"
              :disabled="qrActionBusy"
              data-testid="node-share-save-qr"
              @click="saveQrImage"
            >
              <Icon name="download" :size="13" />{{ tr('保存二维码') }}
            </button>
            <button
              type="button"
              class="btn ghost sm"
              :disabled="qrActionBusy"
              data-testid="node-share-copy-qr"
              @click="copyQrImage"
            >
              <Icon name="copy" :size="13" />{{ tr('复制二维码') }}
            </button>
          </div>
          <p class="muted small node-share-hint">{{ t('customNodes.share.qrHint') }}</p>
        </div>

        <div v-if="isChainedNode" class="banner info small" role="status" data-testid="node-share-chain-note">
          <Icon name="info" :size="15" />
          <span>{{ tr('标准分享链接与二维码仅包含节点本身参数，不含前置链式代理设置。') }}</span>
        </div>

        <div class="field">
          <div class="field-label-row">
            <span>{{ t('customNodes.share.uri') }}</span>
            <button
              v-if="share.yaml"
              type="button"
              class="link-btn small"
              :aria-expanded="yamlExpanded"
              data-testid="node-share-toggle-yaml"
              @click="yamlExpanded = !yamlExpanded"
            >
              {{ yamlExpanded ? tr('收起 YAML') : tr('查看 YAML') }}
            </button>
          </div>
          <p class="url-box mono node-share-code" data-testid="node-share-uri">{{ share.uri }}</p>
        </div>

        <div v-if="yamlExpanded && share.yaml" class="field">
          <span>{{ t('customNodes.yamlEdit') }}</span>
          <pre class="url-box mono node-share-yaml" data-testid="node-share-yaml">{{ share.yaml }}</pre>
        </div>
      </template>

      <template v-else>
        <div class="banner warn small" role="status" data-testid="node-share-fallback">
          <Icon name="alert" :size="15" />
          <div class="grow stack-xs">
            <strong>{{ t('customNodes.share.fallbackTitle') }}</strong>
            <p v-if="share.reason">{{ tr(share.reason) }}</p>
            <p class="muted">{{ t('customNodes.share.fallbackHint') }}</p>
          </div>
        </div>

        <div class="field">
          <span>{{ t('customNodes.yamlEdit') }}</span>
          <pre class="url-box mono node-share-yaml" data-testid="node-share-yaml">{{ share.yaml }}</pre>
        </div>
      </template>
    </div>

    <template #footer>
      <button type="button" class="btn ghost" @click="emit('close')">{{ tr('关闭') }}</button>
      <button
        v-if="share"
        type="button"
        class="btn"
        :class="share.uri ? 'ghost' : 'primary'"
        data-testid="node-share-copy-yaml"
        @click="copyYaml"
      >
        <Icon name="copy" :size="14" />
        {{ t('customNodes.share.copyYaml') }}
      </button>
      <button
        v-if="share?.uri"
        type="button"
        class="btn primary"
        data-testid="node-share-copy-uri"
        @click="copyUri"
      >
        <Icon name="copy" :size="14" />
        {{ t('customNodes.share.copyUri') }}
      </button>
    </template>
  </Modal>
</template>

<style scoped>
.node-share-loading {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-height: 160px;
}

.node-share-body {
  gap: 14px;
}

.node-share-qr-wrap {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
  padding: 16px 14px 12px;
  border-radius: 14px;
  background: var(--sunken);
  border: 1px solid var(--border);
}

.node-share-qr-frame {
  padding: 10px;
  border-radius: 12px;
  background: #ffffff;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.08);
  line-height: 0;
}

.node-share-qr-svg {
  width: 196px;
  height: 196px;
  display: block;
}

.node-share-hint {
  text-align: center;
}

.node-share-qr-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px;
}

.node-share-error-row {
  align-items: center;
}

.node-share-code {
  max-height: 112px;
  overflow-y: auto;
  word-break: break-all;
}

.node-share-yaml {
  margin: 0;
  max-height: 240px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
