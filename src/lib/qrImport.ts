import { HTTP_PROXY_CRED_RE, NODE_SCHEME_RE } from './links'
import type { QrDecodeOptions } from './qrDecode'
import { postIosNativeMessage } from './ui/haptics'

/** Default byte cap mirrored from `qrDecode.ts` so oversized images fail before loading the lazy chunk. */
export const MAX_QR_IMAGE_BYTES = 20 * 1024 * 1024

/**
 * Unified QR import & content routing across mobile native cameras, image files,
 * and desktop clipboard images.
 *
 * Image decoding is loaded lazily via dynamic `import('./qrDecode')` so callers
 * can import routing and capability helpers without pulling `jsqr` into the main bundle.
 */

export type QrImportSource = 'camera' | 'image' | 'clipboard'
export type QrUnsupportedReason = 'empty' | 'invalid_install_link' | 'unsupported_content'

export type QrRouteResult =
  | {
      kind: 'install-link'
      scheme: 'billow' | 'clash'
      raw: string
      url: string
      name: string | null
    }
  | {
      kind: 'subscription'
      raw: string
      url: string
    }
  | {
      kind: 'nodes'
      raw: string
    }
  | {
      kind: 'unsupported'
      raw: string
      reason: QrUnsupportedReason
    }

export type NativeQrScanResult =
  | { status: 'ok'; text: string }
  | { status: 'cancelled' }
  | { status: 'denied'; message?: string }
  | { status: 'unavailable'; message?: string }
  | { status: 'error'; message?: string }

export type QrImportOutcome =
  | {
      status: 'ok'
      source: QrImportSource
      raw: string
      route: Exclude<QrRouteResult, { kind: 'unsupported' }>
    }
  | {
      status: 'unsupported'
      source: QrImportSource
      raw: string
      reason: QrUnsupportedReason
    }
  | { status: 'not_found'; source: QrImportSource }
  | { status: 'too_large'; source: 'image' | 'clipboard'; size: number; maxBytes: number }
  | { status: 'cancelled'; source: 'camera' }
  | { status: 'denied'; source: 'camera' | 'clipboard'; message?: string }
  | { status: 'unavailable'; source: QrImportSource; message?: string }
  | { status: 'error'; source: QrImportSource; message?: string }

export interface NativeQrBridge {
  isAvailable?(): boolean
  scan(): void
}

export interface NativeQrCallbackPayload {
  status?: string
  code?: string
  ok?: boolean
  text?: string
  value?: string
  content?: string
  data?: string
  cancelled?: boolean
  canceled?: boolean
  denied?: boolean
  reason?: string
  message?: string
  error?: string
}

declare global {
  interface Window {
    BillowQr?: NativeQrBridge
    __billowQrCallback?: (payload: NativeQrCallbackPayload | string) => void
  }
}

const INSTALL_SCHEME_RE = /^(billow|clash):\/\//i
const BASE64_COMPACT_RE = /^[A-Za-z0-9+/=_-]+$/

function safePercentDecode(input: string, plusAsSpace = false): string {
  const normalized = plusAsSpace ? input.replace(/\+/g, ' ') : input
  try {
    return decodeURIComponent(normalized)
  } catch {
    return normalized
  }
}

function isValidHttpSubscriptionUrl(candidate: string): boolean {
  const trimmed = candidate.trim()
  if (!trimmed) return false
  if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) return false
  if (!/^https?:\/\//i.test(trimmed)) return false
  try {
    const parsed = new URL(trimmed)
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.hostname.length > 0
  } catch {
    return false
  }
}

function parseInstallLink(raw: string): Extract<QrRouteResult, { kind: 'install-link' }> | null {
  const match = raw.match(INSTALL_SCHEME_RE)
  if (!match) return null
  const scheme = match[1]!.toLowerCase() as 'billow' | 'clash'
  const rest = raw.slice(match[0].length)
  const queryStart = rest.indexOf('?')
  if (queryStart < 0) return null
  const host = rest.slice(0, queryStart).replace(/\/+$/, '')
  if (host.toLowerCase() !== 'install-config') return null

  const query = rest.slice(queryStart + 1).split('#', 1)[0] ?? ''
  const urls: string[] = []
  let name: string | null = null
  for (const pair of query.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const key = (eq >= 0 ? pair.slice(0, eq) : pair).toLowerCase()
    const rawValue = eq >= 0 ? pair.slice(eq + 1) : ''
    if (key === 'url') {
      urls.push(safePercentDecode(rawValue, false).trim())
    } else if (key === 'name' && name === null) {
      const decoded = safePercentDecode(rawValue, true).trim()
      if (decoded) name = decoded
    }
  }
  if (urls.length !== 1) return null
  const targetUrl = urls[0]!
  if (!isValidHttpSubscriptionUrl(targetUrl)) return null
  return {
    kind: 'install-link',
    scheme,
    raw,
    url: targetUrl,
    name,
  }
}

function hasDirectNodeLines(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
  if (!lines.length) return false
  if (lines.some((line) => NODE_SCHEME_RE.test(line))) return true
  if (lines.every((line) => HTTP_PROXY_CRED_RE.test(line))) return true
  return false
}

function looksLikeYamlProxySnippet(text: string): boolean {
  return /^proxies\s*:/im.test(text) || (/\btype\s*:/i.test(text) && /\bserver\s*:/i.test(text))
}

function decodeBase64Utf8(compact: string): string | null {
  if (compact.length < 16 || !BASE64_COMPACT_RE.test(compact)) return null
  const standard = compact.replace(/-/g, '+').replace(/_/g, '/')
  const remainder = standard.length % 4
  if (remainder === 1) return null
  const padded = remainder === 0 ? standard : `${standard}${'='.repeat(4 - remainder)}`
  try {
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i)
    }
    if (typeof TextDecoder === 'function') {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    }
    return binary
  } catch {
    return null
  }
}

/**
 * Route decoded QR text into one of Billow's supported import targets:
 * - `install-link`: `billow://install-config?...` or `clash://install-config?...`
 * - `subscription`: plain `http(s)://` subscription URL
 * - `nodes`: single/multi-line node share URIs, credentialed HTTP proxies, YAML proxy snippets, or Base64 node lists
 * - `unsupported`: empty, malformed install link, or unrelated QR content
 */
export function classifyQrContent(raw: string): QrRouteResult {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { kind: 'unsupported', raw: '', reason: 'empty' }
  }

  if (INSTALL_SCHEME_RE.test(trimmed)) {
    const parsed = parseInstallLink(trimmed)
    return parsed ?? { kind: 'unsupported', raw: trimmed, reason: 'invalid_install_link' }
  }

  if (hasDirectNodeLines(trimmed) || looksLikeYamlProxySnippet(trimmed)) {
    return { kind: 'nodes', raw: trimmed }
  }

  if (!trimmed.includes('\n') && !trimmed.includes('\r') && isValidHttpSubscriptionUrl(trimmed)) {
    return { kind: 'subscription', raw: trimmed, url: trimmed }
  }

  const compact = trimmed.replace(/\s+/g, '')
  const decoded = decodeBase64Utf8(compact)
  if (decoded && (hasDirectNodeLines(decoded) || looksLikeYamlProxySnippet(decoded))) {
    return { kind: 'nodes', raw: trimmed }
  }

  return { kind: 'unsupported', raw: trimmed, reason: 'unsupported_content' }
}

/** True when running inside the Android or iOS shell with a native camera scanner bridge. */
export function canScanNativeQr(): boolean {
  if (typeof window === 'undefined') return false
  if (typeof window.BillowQr?.scan === 'function') {
    if (typeof window.BillowQr.isAvailable === 'function') {
      try {
        return Boolean(window.BillowQr.isAvailable())
      } catch {
        return true
      }
    }
    return true
  }
  if (typeof window.webkit?.messageHandlers?.billowNative?.postMessage === 'function') return true
  return false
}

function normalizeNativeCallbackPayload(payload: NativeQrCallbackPayload | string | null | undefined): NativeQrScanResult {
  if (payload == null) return { status: 'cancelled' }

  let data: NativeQrCallbackPayload
  if (typeof payload === 'string') {
    const trimmed = payload.trim()
    if (!trimmed) return { status: 'cancelled' }
    if (trimmed.startsWith('{')) {
      try {
        data = JSON.parse(trimmed) as NativeQrCallbackPayload
      } catch {
        return { status: 'ok', text: trimmed }
      }
    } else {
      return { status: 'ok', text: trimmed }
    }
  } else {
    data = payload
  }

  const rawStatus = (data.status ?? data.code ?? '').toLowerCase()
  const message = data.message ?? data.error ?? data.reason
  const text = data.text ?? data.value ?? data.content ?? data.data

  if (data.cancelled === true || data.canceled === true || rawStatus === 'cancelled' || rawStatus === 'canceled') {
    return { status: 'cancelled' }
  }
  if (
    data.denied === true ||
    rawStatus === 'denied' ||
    rawStatus === 'permission_denied' ||
    rawStatus === 'permission-denied'
  ) {
    return message ? { status: 'denied', message } : { status: 'denied' }
  }
  if (rawStatus === 'unavailable' || rawStatus === 'unsupported' || rawStatus === 'no_camera') {
    return message ? { status: 'unavailable', message } : { status: 'unavailable' }
  }
  if (rawStatus === 'error' || rawStatus === 'failed' || data.ok === false) {
    return message ? { status: 'error', message } : { status: 'error' }
  }
  if (typeof text === 'string' && text.length > 0) {
    return { status: 'ok', text }
  }
  if (rawStatus === 'ok' || rawStatus === 'success' || data.ok === true) {
    return { status: 'error', message: message ?? 'Empty QR result' }
  }
  return { status: 'cancelled' }
}

let activeNativeScan: Promise<NativeQrScanResult> | null = null

/** Invoke the Android (`BillowQr.scan`) or iOS (`billowNative` `scanQr`) camera scanner. */
export function scanNativeQr(options: { timeoutMs?: number } = {}): Promise<NativeQrScanResult> {
  if (!canScanNativeQr()) {
    return Promise.resolve({ status: 'unavailable' })
  }
  if (activeNativeScan) return activeNativeScan

  let settled = false
  let promise: Promise<NativeQrScanResult> | null = null

  promise = new Promise<NativeQrScanResult>((resolve) => {
    let timer: ReturnType<typeof setTimeout> | null = null

    const finish = (result: NativeQrScanResult) => {
      if (settled) return
      settled = true
      if (timer !== null) {
        clearTimeout(timer)
        timer = null
      }
      if (typeof window !== 'undefined' && window.__billowQrCallback === onResult) {
        delete window.__billowQrCallback
      }
      if (promise !== null && activeNativeScan === promise) {
        activeNativeScan = null
      }
      resolve(result)
    }

    const onResult = (payload: NativeQrCallbackPayload | string) => {
      finish(normalizeNativeCallbackPayload(payload))
    }

    window.__billowQrCallback = onResult

    if (options.timeoutMs && options.timeoutMs > 0) {
      timer = setTimeout(() => {
        finish({ status: 'error', message: 'QR scan timed out' })
      }, options.timeoutMs)
    }

    try {
      if (typeof window.BillowQr?.scan === 'function') {
        window.BillowQr.scan()
      } else if (!postIosNativeMessage({ type: 'scanQr' })) {
        finish({ status: 'unavailable' })
      }
    } catch (error) {
      finish({
        status: 'error',
        message: error instanceof Error ? error.message : String(error),
      })
    }
  })

  if (!settled) {
    activeNativeScan = promise
  }
  return promise
}

function routeDecodedText(source: QrImportSource, raw: string | null): QrImportOutcome {
  if (raw == null || !raw.trim()) {
    return { status: 'not_found', source }
  }
  const route = classifyQrContent(raw)
  if (route.kind === 'unsupported') {
    return { status: 'unsupported', source, raw: route.raw, reason: route.reason }
  }
  return { status: 'ok', source, raw: route.raw, route }
}

async function decodeAndRouteBlob(
  source: 'image' | 'clipboard',
  blob: Blob,
  options: QrDecodeOptions = {},
): Promise<QrImportOutcome> {
  const maxBytes =
    options.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes > 0
      ? options.maxBytes
      : MAX_QR_IMAGE_BYTES
  if (blob.size > maxBytes) {
    return { status: 'too_large', source, size: blob.size, maxBytes }
  }
  try {
    const { QrImageTooLargeError, decodeQrFromBlob } = await import('./qrDecode')
    try {
      const decoded = await decodeQrFromBlob(blob, options)
      return routeDecodedText(source, decoded)
    } catch (error) {
      if (error instanceof QrImageTooLargeError) {
        return { status: 'too_large', source, size: error.size, maxBytes: error.maxBytes }
      }
      throw error
    }
  } catch (error) {
    return {
      status: 'error',
      source,
      message: error instanceof Error ? error.message : String(error),
    }
  }
}

/** Scan a QR code with the mobile native camera and classify its payload. */
export async function importQrFromCamera(options: { timeoutMs?: number } = {}): Promise<QrImportOutcome> {
  const result = await scanNativeQr(options)
  switch (result.status) {
    case 'ok':
      return routeDecodedText('camera', result.text)
    case 'cancelled':
      return { status: 'cancelled', source: 'camera' }
    case 'denied':
      return result.message
        ? { status: 'denied', source: 'camera', message: result.message }
        : { status: 'denied', source: 'camera' }
    case 'unavailable':
      return result.message
        ? { status: 'unavailable', source: 'camera', message: result.message }
        : { status: 'unavailable', source: 'camera' }
    case 'error':
      return result.message
        ? { status: 'error', source: 'camera', message: result.message }
        : { status: 'error', source: 'camera' }
  }
}

/** Decode and classify a QR code from a local image `File` or `Blob`. */
export async function importQrFromImage(blob: Blob, options?: QrDecodeOptions): Promise<QrImportOutcome> {
  return decodeAndRouteBlob('image', blob, options)
}

/** Extract the first `image/*` file from a `paste` event's `DataTransfer`, if present. */
export function extractImageFromClipboardData(data: DataTransfer | null | undefined): File | null {
  if (!data) return null
  if (data.items) {
    for (let i = 0; i < data.items.length; i += 1) {
      const item = data.items[i]
      if (item && item.type.startsWith('image/')) {
        const file = item.getAsFile()
        if (file) return file
      }
    }
  }
  if (data.files) {
    for (let i = 0; i < data.files.length; i += 1) {
      const file = data.files[i]
      if (file && file.type.startsWith('image/')) {
        return file
      }
    }
  }
  return null
}

/**
 * Decode and classify an image pasted via a DOM `paste` event.
 * Returns `null` when the clipboard event does not contain an image so normal text paste is untouched.
 */
export async function importQrFromClipboardEvent(
  event: Pick<ClipboardEvent, 'clipboardData'>,
  options?: QrDecodeOptions,
): Promise<QrImportOutcome | null> {
  const image = extractImageFromClipboardData(event.clipboardData)
  if (!image) return null
  return decodeAndRouteBlob('clipboard', image, options)
}

/** Read an image from `navigator.clipboard.read()`, decode its QR code, and route the content. */
export async function importQrFromClipboard(options?: QrDecodeOptions): Promise<QrImportOutcome> {
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined
  if (!clipboard || typeof clipboard.read !== 'function') {
    return { status: 'unavailable', source: 'clipboard' }
  }
  try {
    const items = await clipboard.read()
    for (const item of items) {
      const types = Array.from(item.types ?? [])
      const imageType =
        types.find((type) => type === 'image/png') ??
        types.find((type) => type.startsWith('image/'))
      if (imageType) {
        const blob = await item.getType(imageType)
        return await decodeAndRouteBlob('clipboard', blob, options)
      }
    }
    return { status: 'not_found', source: 'clipboard' }
  } catch (error) {
    const name = error instanceof Error ? error.name : ''
    const message = error instanceof Error ? error.message : String(error)
    if (name === 'NotAllowedError' || name === 'SecurityError' || /permission|denied|not allowed/i.test(message)) {
      return { status: 'denied', source: 'clipboard', message }
    }
    return { status: 'error', source: 'clipboard', message }
  }
}
