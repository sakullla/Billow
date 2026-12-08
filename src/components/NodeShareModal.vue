<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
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
const qrError = ref<string | null>(null)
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
  qrError.value = null
}

const modalSubtitle = computed(() => {
  if (!props.node) return ''
  return `${props.node.name} · ${props.node.protocol.toUpperCase()}`
})

watch(
  () => [props.open, props.node?.id ?? null] as const,
  async ([open, nodeId]) => {
    if (!open || !nodeId) {
      resetState()
      return
    }
    const seq = ++requestSeq
    loading.value = true
    share.value = null
    loadError.value = null
    qrSize.value = 0
    qrPath.value = ''
    qrError.value = null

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
      } catch {
        if (seq !== requestSeq) return
        qrError.value = t('customNodes.share.qrFailed')
      }
    }
    if (seq === requestSeq) {
      loading.value = false
    }
  },
  { immediate: true },
)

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

    <div v-else-if="loadError" class="banner danger small" role="alert" data-testid="node-share-error">
      <Icon name="alert" :size="15" />
      <span>{{ tr(loadError) }}</span>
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
          <p class="muted small node-share-hint">{{ t('customNodes.share.qrHint') }}</p>
        </div>

        <div class="field">
          <span>{{ t('customNodes.share.uri') }}</span>
          <p class="url-box mono node-share-code" data-testid="node-share-uri">{{ share.uri }}</p>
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
