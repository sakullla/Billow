<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { t, tr } from '../lib/i18n'
import { insecureReasonLabel } from '../lib/i18n/diagnostics'
import { encodeQrMatrix } from '../lib/qrEncode'
import { useStore } from '../lib/store'
import type { CustomNode, CustomNodeShare, NodeDetailView } from '../lib/types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'

const props = defineProps<{
  open: boolean
  node?: CustomNode | null
  nodeName?: string | null
}>()

const emit = defineEmits<{
  close: []
}>()

const store = useStore()
const loading = ref(false)
const share = ref<CustomNodeShare | null>(null)
const detail = ref<NodeDetailView | null>(null)
const loadError = ref<string | null>(null)
const qrSize = ref(0)
const qrPath = ref('')
const qrMatrix = shallowRef<boolean[][] | null>(null)
const qrError = ref<string | null>(null)
const yamlExpanded = ref(false)
const secretsRevealed = ref(false)
const qrActionBusy = ref(false)
let requestSeq = 0

const SENSITIVE_QUERY_KEYS = new Set([
  'password',
  'auth',
  'auth-key',
  'auth_key',
  'auth-str',
  'auth_str',
  'obfs-password',
  'obfs_password',
  'token',
  'secret',
  'secret-key',
  'secret_key',
  'pbk',
  'sid',
  'short-id',
  'short_id',
  'public-key',
  'public_key',
  'private-key',
  'private_key',
  'preshared-key',
  'preshared_key',
  'pre-shared-key',
  'pre_shared_key',
  'psk',
  'uuid',
  'pass',
  'key',
])

const SENSITIVE_YAML_KEYS = new Set([
  'password',
  'uuid',
  'token',
  'auth',
  'auth-key',
  'auth_key',
  'auth-str',
  'auth_str',
  'obfs-password',
  'obfs_password',
  'private-key',
  'private_key',
  'preshared-key',
  'preshared_key',
  'pre-shared-key',
  'pre_shared_key',
  'psk',
  'secret',
  'secret-key',
  'secret_key',
  'authorization',
  'short-id',
  'short_id',
  'public-key',
  'public_key',
  'pbk',
  'sid',
])

function maskSecretValue(value: string): string {
  if (!value) return '••••••••'
  return '••••••••'
}

/**
 * Defense-in-depth redaction for Tailscale/Headscale registration keys (`auth-key` / `auth_key` / `tskey-...`).
 * Coordinates with backend `export_node_share` (`has_secret`) so plaintext auth keys are never displayed or copied.
 */
function redactAuthKeyYaml(yaml: string): string {
  if (!yaml) return ''
  let out = yaml.replace(/tskey-[A-Za-z0-9_-]+/gi, '••••')
  out = out.replace(
    /(\b['"]?auth[-_]key['"]?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s,}\];#]+)/gi,
    (full, prefix: string) => {
      const val = full.slice(prefix.length).trim()
      if (!val || val === '""' || val === "''" || val === '••••' || val === '"••••"' || val === "'••••'") {
        return full
      }
      return `${prefix}••••`
    },
  )
  return out
}

function isAuthKeyFieldName(key: string): boolean {
  const leaf = key.trim().toLowerCase().split('.').pop() ?? ''
  return leaf === 'auth-key' || leaf === 'auth_key'
}

function safeDecodeQueryKey(raw: string): string {
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

function maskPluginParamValue(rawVal: string): string {
  const decoded = safeDecodeQueryKey(rawVal)
  let changed = false
  const maskedParts = decoded.split(';').map((segment) => {
    const eqIdx = segment.indexOf('=')
    if (eqIdx < 0) return segment
    const subKey = segment.slice(0, eqIdx)
    const subKeyLower = subKey.trim().toLowerCase()
    if (SENSITIVE_QUERY_KEYS.has(subKeyLower) || SENSITIVE_YAML_KEYS.has(subKeyLower)) {
      changed = true
      return `${subKey}=••••••••`
    }
    return segment
  })
  if (!changed) return rawVal
  return encodeURIComponent(maskedParts.join(';'))
}

function maskShareUri(uri: string): string {
  const schemeIdx = uri.indexOf('://')
  if (schemeIdx < 0) return '••••••••'
  const scheme = uri.slice(0, schemeIdx).toLowerCase()
  const prefix = uri.slice(0, schemeIdx + 3)
  if (scheme === 'vmess') {
    return `${prefix}••••••••`
  }

  const rest = uri.slice(schemeIdx + 3)
  const hashIdx = rest.indexOf('#')
  const beforeHash = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest
  const hash = hashIdx >= 0 ? rest.slice(hashIdx) : ''

  const queryIdx = beforeHash.indexOf('?')
  const authorityPath = queryIdx >= 0 ? beforeHash.slice(0, queryIdx) : beforeHash
  const rawQuery = queryIdx >= 0 ? beforeHash.slice(queryIdx + 1) : null

  let maskedAuthority = authorityPath
  const atIdx = authorityPath.lastIndexOf('@')
  if (atIdx >= 0) {
    maskedAuthority = `••••••${authorityPath.slice(atIdx)}`
  } else if (scheme === 'ss' || scheme === 'ssr') {
    maskedAuthority = '••••••••'
  }

  let maskedQuery = rawQuery
  if (rawQuery !== null && rawQuery.length > 0) {
    maskedQuery = rawQuery
      .split('&')
      .map((part) => {
        const eqIdx = part.indexOf('=')
        if (eqIdx < 0) return part
        const rawKey = part.slice(0, eqIdx)
        const rawVal = part.slice(eqIdx + 1)
        const keyLower = safeDecodeQueryKey(rawKey).trim().toLowerCase()
        if (SENSITIVE_QUERY_KEYS.has(keyLower)) {
          return `${rawKey}=••••••••`
        }
        if (keyLower === 'plugin' && rawVal) {
          return `${rawKey}=${maskPluginParamValue(rawVal)}`
        }
        return part
      })
      .join('&')
  }

  return `${prefix}${maskedAuthority}${maskedQuery !== null ? `?${maskedQuery}` : ''}${hash}`
}

function maskInlineFlowSecrets(line: string, sensitiveKeys: ReadonlySet<string>): string {
  if (!line.includes('{')) return line
  return line.replace(
    /([{,]\s*)(['"]?)([A-Za-z0-9_.-]+)\2(\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,}\]]+)/g,
    (full, lead: string, quote: string, key: string, sep: string, val: string) => {
      if (!sensitiveKeys.has(key.toLowerCase())) return full
      if (!val.trim()) return full
      return `${lead}${quote}${key}${quote}${sep}••••••••`
    },
  )
}

function maskYamlSecrets(
  yaml: string,
  fields: readonly { key: string; value: string; sensitive: boolean }[],
): string {
  const sensitiveKeys = new Set<string>(SENSITIVE_YAML_KEYS)
  const sensitiveValues: string[] = []
  for (const field of fields) {
    if (!field.sensitive) continue
    const lower = field.key.trim().toLowerCase()
    if (lower) {
      sensitiveKeys.add(lower)
      const leaf = lower.split('.').pop()
      if (leaf) sensitiveKeys.add(leaf)
    }
    if (field.value && field.value.length >= 6) {
      sensitiveValues.push(field.value)
    }
  }

  let maskBlockIndent: number | null = null
  const maskedLines = yaml.split('\n').map((line) => {
    const trimmed = line.trim()
    const indent = line.length - line.trimStart().length

    if (maskBlockIndent !== null) {
      if (trimmed.length === 0) return line
      if (indent > maskBlockIndent) {
        const prefixMatch = line.match(/^(\s*(?:-\s+)?)/)
        return `${prefixMatch ? prefixMatch[1] : ''}••••••••`
      }
      maskBlockIndent = null
    }

    const kvMatch = line.match(/^(\s*(?:-\s+)?)(['"]?)([A-Za-z0-9_.-]+)\2(\s*:\s*)(.*)$/)
    if (kvMatch) {
      const [, lead, quote, key, sep, valPart] = kvMatch
      const keyLower = key!.toLowerCase()
      const valTrimmed = valPart!.trim()
      if (sensitiveKeys.has(keyLower)) {
        if (valTrimmed.length === 0 || /^[|>][+-]?\d*$/.test(valTrimmed)) {
          maskBlockIndent = indent
          return line
        }
        if (!valTrimmed.startsWith('{') && !valTrimmed.startsWith('[')) {
          return `${lead}${quote}${key}${quote}${sep}••••••••`
        }
      }
    }

    return maskInlineFlowSecrets(line, sensitiveKeys)
  })

  let result = maskedLines.join('\n')
  if (sensitiveValues.length > 0) {
    sensitiveValues.sort((a, b) => b.length - a.length)
    for (const secret of sensitiveValues) {
      if (result.includes(secret)) {
        result = result.split(secret).join('••••••••')
      }
    }
  }
  return result
}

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
  detail.value = null
  loadError.value = null
  qrSize.value = 0
  qrPath.value = ''
  qrMatrix.value = null
  qrError.value = null
  yamlExpanded.value = false
  secretsRevealed.value = false
  qrActionBusy.value = false
}

const isDetailMode = computed(() => !props.node && Boolean(props.nodeName))

const modalTitle = computed(() =>
  isDetailMode.value ? tr('节点详情与分享') : t('customNodes.share.title'),
)

const modalSubtitle = computed(() => {
  if (props.node) {
    return `${props.node.name} · ${props.node.protocol.toUpperCase()}`
  }
  if (detail.value) {
    const proto = detail.value.protocol ? ` · ${detail.value.protocol.toUpperCase()}` : ''
    return `${detail.value.name}${proto}`
  }
  return props.nodeName ?? ''
})

const isChainedNode = computed(() =>
  Boolean((props.node && props.node.dialer.kind !== 'direct') || detail.value?.dialer_proxy),
)

const detailSourceLabel = computed(() => {
  const src = detail.value?.source
  if (!src) return ''
  if (src === 'provider_cache') {
    return detail.value?.provider ? `${tr('外部提供者缓存')} · ${detail.value.provider}` : tr('外部提供者缓存')
  }
  if (src === 'runtime_only') return tr('仅运行时元数据')
  return tr('当前配置')
})

const detailBasicItems = computed(() => {
  const d = detail.value
  if (!d) return []
  const rows: { label: string; value: string }[] = []
  if (d.protocol) rows.push({ label: tr('协议'), value: d.protocol.toUpperCase() })
  if (d.server) {
    rows.push({
      label: tr('服务器'),
      value: d.port != null ? `${d.server}:${d.port}` : d.server,
    })
  }
  if (d.transport) rows.push({ label: tr('传输层'), value: d.transport.toUpperCase() })
  if (d.tls !== null) {
    rows.push({
      label: 'TLS',
      value: d.tls ? (d.sni ? `TLS (${d.sni})` : 'TLS') : '—',
    })
  } else if (d.sni) {
    rows.push({ label: 'SNI', value: d.sni })
  }
  if (d.udp !== null) rows.push({ label: 'UDP', value: d.udp ? 'UDP' : '—' })
  if (d.dialer_proxy) rows.push({ label: tr('链式前置'), value: d.dialer_proxy })
  if (detailSourceLabel.value) rows.push({ label: tr('来源'), value: detailSourceLabel.value })
  return rows
})

const displayedUri = computed(() => {
  const uri = share.value?.uri ?? ''
  if (!uri) return ''
  if (isDetailMode.value && !secretsRevealed.value) {
    return maskShareUri(uri)
  }
  return uri
})

const safeYaml = computed(() => redactAuthKeyYaml(share.value?.yaml ?? ''))
const hasRedactedAuthKey = computed(() => {
  const raw = share.value?.yaml ?? ''
  if (share.value?.has_secret) return true
  if (raw && safeYaml.value !== raw) return true
  if (share.value?.protocol.toLowerCase() === 'tailscale' && /\bauth[-_]key['"]?\s*:\s*['"]?••••/i.test(safeYaml.value)) {
    return true
  }
  return Boolean(detail.value?.fields.some((field) => isAuthKeyFieldName(field.key) && Boolean(field.value.trim())))
})
const maskedYaml = computed(() => {
  const yaml = safeYaml.value
  if (!yaml || !isDetailMode.value) return yaml
  return maskYamlSecrets(yaml, detail.value?.fields ?? [])
})
const hasMaskedYaml = computed(() => maskedYaml.value !== safeYaml.value)
const displayedYaml = computed(() => (secretsRevealed.value ? safeYaml.value : maskedYaml.value))
const hasRevealableSecrets = computed(() => {
  if (detail.value?.share_uri || hasMaskedYaml.value) return true
  if (!detail.value?.has_sensitive_fields) return false
  if (detail.value.fields.length === 0) return true
  return detail.value.fields.some((field) => field.sensitive && !isAuthKeyFieldName(field.key))
})

function formatDetailFieldValue(field: { key: string; value: string; sensitive: boolean }): string {
  if (isAuthKeyFieldName(field.key) && field.value.trim()) return '••••'
  return field.sensitive && !secretsRevealed.value ? maskSecretValue(field.value) : field.value
}

async function buildQr(uri: string, seq: number) {
  try {
    const matrix = await encodeQrMatrix(uri, { border: 2 })
    if (seq !== requestSeq) return
    qrSize.value = matrix.size
    qrPath.value = matrixToSvgPath(matrix.data)
    qrMatrix.value = matrix.data
  } catch {
    if (seq !== requestSeq) return
    qrError.value = t('customNodes.share.qrFailed')
  }
}

async function loadShare(nodeId: string) {
  const seq = ++requestSeq
  loading.value = true
  share.value = null
  detail.value = null
  loadError.value = null
  qrSize.value = 0
  qrPath.value = ''
  qrMatrix.value = null
  qrError.value = null
  yamlExpanded.value = false
  secretsRevealed.value = false

  const result = await store.exportNodeShare(nodeId)
  if (seq !== requestSeq) return
  if (!result) {
    loadError.value = store.lastRunError.value ?? tr('操作没有完成')
    loading.value = false
    return
  }
  share.value = result

  if (result.uri) {
    await buildQr(result.uri, seq)
  }
  if (seq === requestSeq) {
    loading.value = false
  }
}

async function loadDetail(name: string) {
  const seq = ++requestSeq
  loading.value = true
  share.value = null
  detail.value = null
  loadError.value = null
  qrSize.value = 0
  qrPath.value = ''
  qrMatrix.value = null
  qrError.value = null
  yamlExpanded.value = false
  secretsRevealed.value = false

  try {
    const result = await store.nodeDetail(name)
    if (seq !== requestSeq) return
    detail.value = result
    share.value = {
      id: '',
      name: result.name,
      protocol: result.protocol,
      uri: result.share_uri,
      reason: result.share_unsupported_reason,
      yaml: result.raw_yaml ?? '',
      has_secret: result.fields.some((field) => isAuthKeyFieldName(field.key) && Boolean(field.value.trim())),
    }
    if (result.share_uri) {
      await buildQr(result.share_uri, seq)
    }
  } catch (error) {
    if (seq !== requestSeq) return
    loadError.value = error instanceof Error ? error.message : String(error)
  } finally {
    if (seq === requestSeq) {
      loading.value = false
    }
  }
}

watch(
  () => [props.open, props.node?.id ?? null, props.nodeName ?? null] as const,
  ([open, nodeId, name]) => {
    if (!open || (!nodeId && !name)) {
      resetState()
      return
    }
    if (nodeId) {
      void loadShare(nodeId)
    } else if (name) {
      void loadDetail(name)
    }
  },
  { immediate: true },
)

function retryLoad() {
  if (loading.value) return
  if (props.node?.id) {
    void loadShare(props.node.id)
  } else if (props.nodeName) {
    void loadDetail(props.nodeName)
  }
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
  if (!safeYaml.value) return
  await store.copyText(safeYaml.value, t('customNodes.share.yamlCopied'))
}
</script>

<template>
  <Modal
    :open="open"
    :title="modalTitle"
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
      <div
        v-if="detail && detail.insecure.length"
        class="banner warn small"
        role="status"
        data-testid="node-detail-insecure"
      >
        <Icon name="alert" :size="15" />
        <div class="grow stack-xs">
          <strong>{{ tr('安全风险') }}</strong>
          <span>{{ detail.insecure.map(insecureReasonLabel).join(' · ') }}</span>
        </div>
      </div>

      <div
        v-if="hasRevealableSecrets || hasRedactedAuthKey"
        class="banner info small node-share-secret-bar"
        role="status"
        data-testid="node-share-secret-banner"
      >
        <Icon name="shield" :size="15" />
        <span v-if="hasRedactedAuthKey && !hasRevealableSecrets" class="grow">
          {{ tr('出于安全考虑，入网密钥（auth-key）已自动脱敏，分享或复制的内容不含明文密钥') }}
        </span>
        <span v-else-if="hasRedactedAuthKey" class="grow">
          {{ tr('凭据默认已遮罩，且入网密钥（auth-key）已自动脱敏不会以明文导出') }}
        </span>
        <span v-else class="grow">{{ tr('凭据与密钥默认已遮罩，分享前请确认接收方可信') }}</span>
        <button
          v-if="hasRevealableSecrets"
          type="button"
          class="btn ghost sm"
          :aria-pressed="secretsRevealed"
          data-testid="node-share-toggle-secrets"
          @click="secretsRevealed = !secretsRevealed"
        >
          <Icon :name="secretsRevealed ? 'eye-off' : 'eye'" :size="13" />
          {{ secretsRevealed ? tr('隐藏敏感字段') : tr('显示敏感字段') }}
        </button>
      </div>

      <section v-if="detail && detailBasicItems.length" class="node-detail-section" data-testid="node-detail-basic">
        <h3 class="node-detail-heading small">{{ tr('基本信息') }}</h3>
        <dl class="node-detail-grid">
          <div v-for="item in detailBasicItems" :key="item.label" class="node-detail-cell">
            <dt class="muted small">{{ item.label }}</dt>
            <dd class="mono small ellipsis" :title="item.value">{{ item.value }}</dd>
          </div>
        </dl>
      </section>

      <section v-if="detail && detail.fields.length" class="node-detail-section" data-testid="node-detail-fields">
        <h3 class="node-detail-heading small">{{ tr('完整参数') }}</h3>
        <dl class="node-detail-params">
          <div
            v-for="field in detail.fields"
            :key="field.key"
            class="node-detail-param-row"
            :data-sensitive="field.sensitive ? 'true' : undefined"
          >
            <dt class="mono small muted">{{ field.key }}</dt>
            <dd class="mono small node-detail-param-val" :data-testid="`node-field-${field.key}`">
              {{ formatDetailFieldValue(field) }}
            </dd>
          </div>
        </dl>
      </section>

      <div
        v-if="detail && detail.stripped_keys.length"
        class="banner info small"
        role="status"
        data-testid="node-detail-stripped"
      >
        <Icon name="info" :size="15" />
        <span>{{ tr('剥离了非 URI 扩展字段：{0}', { 0: detail.stripped_keys.join(', ') }) }}</span>
      </div>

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
          <p class="url-box mono node-share-code" data-testid="node-share-uri">{{ displayedUri }}</p>
        </div>

        <div v-if="yamlExpanded && share.yaml" class="field">
          <span>{{ t('customNodes.yamlEdit') }}</span>
          <pre class="url-box mono node-share-yaml" data-testid="node-share-yaml">{{ displayedYaml }}</pre>
        </div>
      </template>

      <template v-else>
        <div class="banner warn small" role="status" data-testid="node-share-fallback">
          <Icon name="alert" :size="15" />
          <div class="grow stack-xs">
            <strong>{{ isDetailMode ? tr('该协议不支持标准 URI 分享') : t('customNodes.share.fallbackTitle') }}</strong>
            <p v-if="share.reason">{{ tr(share.reason) }}</p>
            <p v-if="share.yaml" class="muted">{{ isDetailMode ? tr('可复制下方完整 YAML 配置') : t('customNodes.share.fallbackHint') }}</p>
          </div>
        </div>

        <div v-if="share.yaml" class="field">
          <span>{{ t('customNodes.yamlEdit') }}</span>
          <pre class="url-box mono node-share-yaml" data-testid="node-share-yaml">{{ displayedYaml }}</pre>
        </div>
      </template>
    </div>

    <template #footer>
      <button type="button" class="btn ghost" @click="emit('close')">{{ tr('关闭') }}</button>
      <button
        v-if="share && safeYaml"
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

.node-share-secret-bar {
  align-items: center;
  flex-wrap: wrap;
}

.node-detail-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.node-detail-heading {
  margin: 0;
  font-weight: 600;
  color: var(--text-2);
}

.node-detail-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 8px;
  margin: 0;
}

.node-detail-cell {
  padding: 8px 10px;
  border-radius: var(--radius-control);
  background: var(--sunken);
  border: 1px solid var(--border);
  min-width: 0;
}

.node-detail-cell dt {
  margin: 0 0 2px;
}

.node-detail-cell dd {
  margin: 0;
  color: var(--text);
}

.node-detail-params {
  margin: 0;
  border-radius: var(--radius-control);
  border: 1px solid var(--border);
  background: var(--sunken);
  max-height: 180px;
  overflow-y: auto;
}

.node-detail-param-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding: 6px 10px;
  border-bottom: 1px solid color-mix(in srgb, var(--border) 60%, transparent);
}

.node-detail-param-row:last-child {
  border-bottom: 0;
}

.node-detail-param-row dt {
  flex: none;
}

.node-detail-param-val {
  margin: 0;
  text-align: right;
  word-break: break-all;
  min-width: 0;
}
</style>
