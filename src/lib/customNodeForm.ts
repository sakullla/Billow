import { tr } from './i18n'
import type { SimpleProxyForm } from './types'

/**
 * Multi-protocol visual form model for custom nodes (R7).
 *
 * Supports lossless bidirectional YAML parsing and serialization across 9
 * mainstream protocols (`socks5`, `http`, `ss`, `trojan`, `vmess`, `vless`,
 * `hysteria2`, `tuic`, `anytls`) while preserving unmapped top-level and
 * nested extension YAML keys (`smux`, `plugin-opts`, `tfo`, `reality-opts`
 * extensions, `ws-opts` extras, `idle-session-*`, etc.) across form ↔ YAML
 * switches and saves.
 */

export const CUSTOM_NODE_PROTOCOLS = [
  'socks5',
  'http',
  'ss',
  'trojan',
  'vmess',
  'vless',
  'hysteria2',
  'tuic',
  'anytls',
] as const

export type CustomNodeProtocol = (typeof CUSTOM_NODE_PROTOCOLS)[number]

export const PROTOCOL_OPTIONS: readonly { value: CustomNodeProtocol; label: string }[] = [
  { value: 'socks5', label: 'SOCKS5' },
  { value: 'http', label: 'HTTP / HTTPS' },
  { value: 'ss', label: 'Shadowsocks' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'vmess', label: 'VMess' },
  { value: 'vless', label: 'VLESS' },
  { value: 'hysteria2', label: 'Hysteria2' },
  { value: 'tuic', label: 'TUIC' },
  { value: 'anytls', label: 'AnyTLS' },
]

export const SS_CIPHERS = [
  'aes-256-gcm',
  'aes-128-gcm',
  'chacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  'none',
] as const

export const VMESS_CIPHERS = [
  'auto',
  'aes-128-gcm',
  'chacha20-poly1305',
  'none',
  'zero',
] as const

export const VLESS_FLOWS = ['', 'xtls-rprx-vision'] as const

export const TRANSPORT_NETWORKS = ['tcp', 'ws', 'grpc'] as const
export type TransportNetwork = (typeof TRANSPORT_NETWORKS)[number]

export const CLIENT_FINGERPRINTS = [
  '',
  'chrome',
  'firefox',
  'safari',
  'ios',
  'android',
  'edge',
  'random',
] as const

export const TUIC_CONGESTION_CONTROLLERS = ['bbr', 'cubic', 'new_reno'] as const
export const TUIC_UDP_RELAY_MODES = ['native', 'quic'] as const

export interface CustomNodeForm {
  name: string
  protocol: CustomNodeProtocol
  server: string
  port: number
  // Auth
  username: string
  password: string
  uuid: string
  cipher: string
  alterId: number
  flow: string
  // TLS / Reality
  tls: boolean
  sni: string
  skip_cert_verify: boolean
  client_fingerprint: string
  alpn: string
  reality_public_key: string
  reality_short_id: string
  // Transport (Trojan / VMess / VLESS)
  network: string
  ws_path: string
  ws_host: string
  grpc_service_name: string
  // Hysteria2
  obfs: string
  obfs_password: string
  up: string
  down: string
  // TUIC
  congestion_controller: string
  udp_relay_mode: string
  // General
  udp: boolean
}

export interface PreservedNestedBlocks {
  wsOpts: string[]
  wsHeaders: string[]
  grpcOpts: string[]
  realityOpts: string[]
}

export interface ParsedCustomNodeForm {
  form: CustomNodeForm | null
  protocol: string
  extraLines: string[]
  extraNested: PreservedNestedBlocks
  /** Count of preserved top-level & nested extension keys for UI hints. */
  extraFieldCount: number
}

export function emptyPreservedNested(): PreservedNestedBlocks {
  return {
    wsOpts: [],
    wsHeaders: [],
    grpcOpts: [],
    realityOpts: [],
  }
}

export function countPreservedExtras(
  extraLines: readonly string[],
  extraNested: PreservedNestedBlocks = emptyPreservedNested(),
): number {
  let count = 0
  for (const line of extraLines) {
    if (line.length > 0 && !line.startsWith(' ') && !line.startsWith('\t')) {
      count += 1
    }
  }
  const nestedGroups = [
    extraNested.wsOpts,
    extraNested.wsHeaders,
    extraNested.grpcOpts,
    extraNested.realityOpts,
  ]
  for (const group of nestedGroups) {
    for (const line of group) {
      if (line.length > 0 && !line.startsWith(' ') && !line.startsWith('\t')) {
        count += 1
      }
    }
  }
  return count
}

export function normalizeFormProtocol(raw: string): CustomNodeProtocol | null {
  const lower = raw.trim().toLowerCase()
  switch (lower) {
    case 'socks5':
    case 'socks':
    case 'socks5h':
      return 'socks5'
    case 'http':
    case 'https':
      return 'http'
    case 'ss':
    case 'shadowsocks':
      return 'ss'
    case 'trojan':
      return 'trojan'
    case 'vmess':
      return 'vmess'
    case 'vless':
      return 'vless'
    case 'hysteria2':
    case 'hy2':
      return 'hysteria2'
    case 'tuic':
      return 'tuic'
    case 'anytls':
      return 'anytls'
    default:
      return null
  }
}

export function isSupportedFormProtocol(protocol: string): protocol is CustomNodeProtocol {
  return normalizeFormProtocol(protocol) !== null
}

export function defaultPortForProtocol(protocol: CustomNodeProtocol): number {
  switch (protocol) {
    case 'socks5':
      return 1080
    case 'http':
      return 8080
    case 'ss':
      return 8388
    default:
      return 443
  }
}

export function defaultCustomNodeForm(protocol: CustomNodeProtocol = 'socks5'): CustomNodeForm {
  return {
    name: '',
    protocol,
    server: '',
    port: defaultPortForProtocol(protocol),
    username: '',
    password: '',
    uuid: '',
    cipher: protocol === 'ss' ? 'aes-256-gcm' : protocol === 'vmess' ? 'auto' : '',
    alterId: 0,
    flow: '',
    tls: protocol === 'trojan' || protocol === 'vless' || protocol === 'hysteria2' || protocol === 'tuic' || protocol === 'anytls',
    sni: '',
    skip_cert_verify: false,
    client_fingerprint: '',
    alpn: '',
    reality_public_key: '',
    reality_short_id: '',
    network: 'tcp',
    ws_path: '',
    ws_host: '',
    grpc_service_name: '',
    obfs: '',
    obfs_password: '',
    up: '',
    down: '',
    congestion_controller: 'bbr',
    udp_relay_mode: 'native',
    udp: true,
  }
}

/** Keys mapped by the visual form for each protocol (`dialer-proxy` is always managed separately). */
const MAPPED_KEYS_BY_PROTOCOL: Record<CustomNodeProtocol, ReadonlySet<string>> = {
  socks5: new Set([
    'name', 'type', 'server', 'port', 'username', 'password', 'tls', 'skip-cert-verify', 'udp', 'dialer-proxy',
  ]),
  http: new Set([
    'name', 'type', 'server', 'port', 'username', 'password', 'tls', 'skip-cert-verify', 'dialer-proxy',
  ]),
  ss: new Set([
    'name', 'type', 'server', 'port', 'cipher', 'password', 'udp', 'dialer-proxy',
  ]),
  trojan: new Set([
    'name', 'type', 'server', 'port', 'password', 'sni', 'servername', 'skip-cert-verify',
    'client-fingerprint', 'alpn', 'network', 'ws-opts', 'grpc-opts', 'udp', 'dialer-proxy',
  ]),
  vmess: new Set([
    'name', 'type', 'server', 'port', 'uuid', 'alterId', 'cipher', 'tls', 'servername', 'sni',
    'skip-cert-verify', 'client-fingerprint', 'network', 'ws-opts', 'grpc-opts', 'udp', 'dialer-proxy',
  ]),
  vless: new Set([
    'name', 'type', 'server', 'port', 'uuid', 'flow', 'tls', 'servername', 'sni',
    'skip-cert-verify', 'client-fingerprint', 'alpn', 'reality-opts',
    'network', 'ws-opts', 'grpc-opts', 'udp', 'dialer-proxy',
  ]),
  hysteria2: new Set([
    'name', 'type', 'server', 'port', 'password', 'auth', 'sni', 'servername',
    'skip-cert-verify', 'alpn', 'obfs', 'obfs-password', 'up', 'down', 'dialer-proxy',
  ]),
  tuic: new Set([
    'name', 'type', 'server', 'port', 'uuid', 'password', 'sni', 'servername',
    'skip-cert-verify', 'alpn', 'congestion-controller', 'udp-relay-mode', 'dialer-proxy',
  ]),
  anytls: new Set([
    'name', 'type', 'server', 'port', 'password', 'sni', 'servername',
    'skip-cert-verify', 'client-fingerprint', 'alpn', 'udp', 'dialer-proxy',
  ]),
}

export function unquoteYamlScalar(raw: string): string {
  const trimmed = raw.trim()
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      const parsed = JSON.parse(trimmed)
      if (typeof parsed === 'string') return parsed
    } catch {
      return trimmed.slice(1, -1)
    }
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replace(/''/g, "'")
  }
  return trimmed
}

export function quoteYamlScalar(value: string): string {
  if (!value) return '""'
  if (
    /^[\s]|[\s]$/.test(value) ||
    /[\x00-\x1f\x7f]/.test(value) ||
    /^[-?.]/.test(value) ||
    /[:#{}[\],&*?|<>=!%@`'"\\]/.test(value) ||
    /^(true|false|yes|no|on|off|y|n|null|~|\.inf|[+-]\.inf|\.nan)$/i.test(value) ||
    /^[+-]?(?:\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?(?:e[+-]?\d+(?:_\d+)*)?|\.\d+(?:_\d+)*(?:e[+-]?\d+(?:_\d+)*)?|0x[0-9a-f_]+|0o[0-7_]+|0b[01_]+)$/i.test(
      value,
    )
  ) {
    return JSON.stringify(value)
  }
  return value
}

function dedentLine(line: string, amount: number): string {
  if (amount <= 0) return line
  let strip = 0
  while (strip < amount && strip < line.length && line[strip] === ' ') strip++
  return line.slice(strip)
}

function stripInlineComment(raw: string): string {
  let inSingle = false
  let inDouble = false
  let escaped = false
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!
    if (escaped) {
      escaped = false
      continue
    }
    if (inDouble && ch === '\\') {
      escaped = true
      continue
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle
      continue
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble
      continue
    }
    if (!inSingle && !inDouble && ch === '#' && (i === 0 || /\s/.test(raw[i - 1]!))) {
      return raw.slice(0, i).trim()
    }
  }
  return raw.trim()
}

interface TopLevelEntry {
  key: string
  rawValue: string
  nestedLines: string[]
  rawLines: string[]
}

/** Split a top-level flow mapping `{ a: 1, b: { c: 2 }, d: [x, y] }` into key/value entries. */
function splitFlowEntries(inner: string): TopLevelEntry[] {
  const entries: TopLevelEntry[] = []
  let depth = 0
  let inSingle = false
  let inDouble = false
  let escaped = false
  let start = 0

  const pushPart = (part: string) => {
    const trimmed = part.trim()
    if (!trimmed) return
    const colon = findMappingColon(trimmed)
    if (colon <= 0) return
    const key = unquoteYamlScalar(trimmed.slice(0, colon))
    const val = trimmed.slice(colon + 1).trim()
    entries.push({
      key,
      rawValue: val,
      nestedLines: [],
      rawLines: [`${key}: ${val}`],
    })
  }

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!
    if (escaped) {
      escaped = false
      continue
    }
    if (inDouble && ch === '\\') {
      escaped = true
      continue
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle
      continue
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble
      continue
    }
    if (!inSingle && !inDouble) {
      if (ch === '{' || ch === '[') depth += 1
      else if (ch === '}' || ch === ']') depth = Math.max(0, depth - 1)
      else if (ch === ',' && depth === 0) {
        pushPart(inner.slice(start, i))
        start = i + 1
      }
    }
  }
  pushPart(inner.slice(start))
  return entries
}

function findMappingColon(line: string): number {
  let inSingle = false
  let inDouble = false
  let escaped = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!
    if (escaped) {
      escaped = false
      continue
    }
    if (inDouble && ch === '\\') {
      escaped = true
      continue
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle
      continue
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble
      continue
    }
    if (!inSingle && !inDouble && ch === ':') {
      const next = line[i + 1]
      if (next === undefined || /\s/.test(next)) return i
    }
  }
  return -1
}

function parseTopLevelEntries(rawYaml: string): TopLevelEntry[] {
  const trimmedAll = rawYaml.trim()
  if (!trimmedAll) return []

  // Strip optional single-line `- { ... }` or `{ ... }` flow mapping.
  const flowCandidate = trimmedAll.replace(/^-\s+/, '').trim()
  if (flowCandidate.startsWith('{') && flowCandidate.endsWith('}') && !flowCandidate.includes('\n')) {
    return splitFlowEntries(flowCandidate.slice(1, -1))
  }

  const lines = rawYaml.split(/\r?\n/)
  const entries: TopLevelEntry[] = []
  let current: TopLevelEntry | null = null
  let itemIndent: number | null = null
  let baseIndent = 0

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    // Skip top-level `proxies:` wrapper if user pasted a snippet starting with it.
    if (itemIndent === null && trimmed === 'proxies:') continue

    const indent = rawLine.length - rawLine.trimStart().length
    const isListHead: boolean = itemIndent === null && trimmed.startsWith('- ')
    if (itemIndent === null) {
      const afterDash = isListHead ? trimmed.slice(2).trim() : trimmed
      if (isListHead && afterDash.startsWith('{') && afterDash.endsWith('}')) {
        return splitFlowEntries(afterDash.slice(1, -1))
      }
      itemIndent = isListHead ? indent + 2 : indent
    }

    if (current && indent > baseIndent) {
      const dedented = dedentLine(rawLine, itemIndent)
      current.nestedLines.push(dedented)
      current.rawLines.push(dedented)
      continue
    }

    const normalized = isListHead ? trimmed.slice(2).trim() : trimmed
    const colon = findMappingColon(normalized)
    if (colon <= 0) {
      if (current) {
        const dedented = dedentLine(rawLine, itemIndent)
        current.nestedLines.push(dedented)
        current.rawLines.push(dedented)
      }
      continue
    }

    const key = unquoteYamlScalar(normalized.slice(0, colon))
    const rawValue = stripInlineComment(normalized.slice(colon + 1))
    baseIndent = isListHead ? itemIndent : indent
    const rawLineNormalized = isListHead ? normalized : dedentLine(rawLine, itemIndent)
    current = {
      key,
      rawValue,
      nestedLines: [],
      rawLines: [rawLineNormalized],
    }
    entries.push(current)
  }

  return entries
}

function parseListValue(entry: TopLevelEntry): string[] {
  const inline = entry.rawValue.trim()
  if (inline.startsWith('[') && inline.endsWith(']')) {
    return inline
      .slice(1, -1)
      .split(',')
      .map((part) => unquoteYamlScalar(part))
      .filter(Boolean)
  }
  if (inline) {
    return inline
      .split(',')
      .map((part) => unquoteYamlScalar(part))
      .filter(Boolean)
  }
  const items: string[] = []
  for (const line of entry.nestedLines) {
    const t = line.trim()
    if (t.startsWith('- ')) {
      const val = unquoteYamlScalar(stripInlineComment(t.slice(2)))
      if (val) items.push(val)
    }
  }
  return items
}

function parseNestedMapping(entry: TopLevelEntry): TopLevelEntry[] {
  const inline = entry.rawValue.trim()
  if (inline.startsWith('{') && inline.endsWith('}')) {
    return splitFlowEntries(inline.slice(1, -1))
  }
  if (!entry.nestedLines.length) return []
  const indents = entry.nestedLines
    .filter((line) => line.trim().length > 0 && !line.trim().startsWith('#'))
    .map((line) => line.length - line.trimStart().length)
  const minIndent = indents.length ? Math.min(...indents) : 0
  const body = entry.nestedLines.map((line) => dedentLine(line, minIndent)).join('\n')
  return parseTopLevelEntries(body)
}

function parseBoolScalar(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw === '') return fallback
  const lower = unquoteYamlScalar(raw).toLowerCase()
  if (lower === 'true' || lower === 'yes' || lower === '1') return true
  if (lower === 'false' || lower === 'no' || lower === '0') return false
  return fallback
}

function splitAlpn(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean)
}

function indentLines(lines: readonly string[], spaces: number): string[] {
  const prefix = ' '.repeat(spaces)
  return lines.map((line) => `${prefix}${line}`)
}

export function parseCustomNodeYaml(
  rawYaml: string,
  fallbackName = '',
  fallbackProtocol = '',
): ParsedCustomNodeForm {
  const entries = parseTopLevelEntries(rawYaml)
  const byKey = new Map<string, TopLevelEntry>()
  for (const entry of entries) {
    byKey.set(entry.key, entry)
  }

  const rawProto = unquoteYamlScalar(byKey.get('type')?.rawValue ?? '') || fallbackProtocol
  const protocol = normalizeFormProtocol(rawProto)
  const extraNested = emptyPreservedNested()

  if (!protocol) {
    const extraLines = entries
      .filter((entry) => entry.key !== 'dialer-proxy')
      .flatMap((entry) => entry.rawLines)
    return {
      form: null,
      protocol: rawProto.trim().toLowerCase(),
      extraLines,
      extraNested,
      extraFieldCount: countPreservedExtras(extraLines, extraNested),
    }
  }

  const mappedKeys = MAPPED_KEYS_BY_PROTOCOL[protocol]
  const extraLines: string[] = []
  for (const entry of entries) {
    if (entry.key === 'dialer-proxy') continue
    if (!mappedKeys.has(entry.key)) {
      extraLines.push(...entry.rawLines)
    }
  }

  const scalar = (key: string): string => {
    const found = byKey.get(key)
    return found ? unquoteYamlScalar(found.rawValue) : ''
  }

  const server = scalar('server')
  const port = Number.parseInt(scalar('port'), 10)
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return {
      form: null,
      protocol,
      extraLines,
      extraNested,
      extraFieldCount: countPreservedExtras(extraLines, extraNested),
    }
  }

  const form = defaultCustomNodeForm(protocol)
  form.name = scalar('name') || fallbackName || ''
  form.server = server
  form.port = port
  form.username = scalar('username')
  form.password = scalar('password') || (protocol === 'hysteria2' ? scalar('auth') : '')
  form.uuid = scalar('uuid')
  form.cipher = scalar('cipher') || form.cipher
  const parsedAlterId = Number.parseInt(scalar('alterId'), 10)
  form.alterId = Number.isInteger(parsedAlterId) && parsedAlterId >= 0 ? parsedAlterId : 0
  form.flow = scalar('flow')

  if (protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'tuic' || protocol === 'anytls') {
    form.tls = true
  } else if (byKey.has('tls')) {
    form.tls = parseBoolScalar(byKey.get('tls')?.rawValue, false)
  } else if (protocol === 'http' && rawProto.trim().toLowerCase() === 'https') {
    form.tls = true
  } else if (protocol === 'vless' && byKey.has('reality-opts')) {
    form.tls = true
  } else {
    form.tls = false
  }

  form.sni = scalar('servername') || scalar('sni')
  form.skip_cert_verify = parseBoolScalar(byKey.get('skip-cert-verify')?.rawValue, false)
  form.client_fingerprint = scalar('client-fingerprint')
  const alpnEntry = byKey.get('alpn')
  if (alpnEntry) {
    form.alpn = parseListValue(alpnEntry).join(', ')
  }

  form.network = scalar('network') || 'tcp'
  form.obfs = scalar('obfs')
  form.obfs_password = scalar('obfs-password')
  form.up = scalar('up')
  form.down = scalar('down')
  form.congestion_controller = scalar('congestion-controller') || form.congestion_controller
  form.udp_relay_mode = scalar('udp-relay-mode') || form.udp_relay_mode
  form.udp = parseBoolScalar(byKey.get('udp')?.rawValue, true)

  // Parse nested `ws-opts` while preserving unmapped sub-keys & headers.
  const wsEntry = byKey.get('ws-opts')
  if (wsEntry && mappedKeys.has('ws-opts')) {
    const wsEntries = parseNestedMapping(wsEntry)
    for (const sub of wsEntries) {
      if (sub.key === 'path') {
        form.ws_path = unquoteYamlScalar(sub.rawValue)
      } else if (sub.key === 'headers') {
        const headerEntries = parseNestedMapping(sub)
        for (const hdr of headerEntries) {
          if (hdr.key.toLowerCase() === 'host') {
            form.ws_host = unquoteYamlScalar(hdr.rawValue)
          } else {
            extraNested.wsHeaders.push(...hdr.rawLines)
          }
        }
      } else {
        extraNested.wsOpts.push(...sub.rawLines)
      }
    }
  }

  // Parse nested `grpc-opts` while preserving unmapped sub-keys.
  const grpcEntry = byKey.get('grpc-opts')
  if (grpcEntry && mappedKeys.has('grpc-opts')) {
    const grpcEntries = parseNestedMapping(grpcEntry)
    for (const sub of grpcEntries) {
      if (sub.key === 'grpc-service-name') {
        form.grpc_service_name = unquoteYamlScalar(sub.rawValue)
      } else {
        extraNested.grpcOpts.push(...sub.rawLines)
      }
    }
  }

  // Parse nested `reality-opts` while preserving unmapped sub-keys (e.g. `support-x25519mlkem768`).
  const realityEntry = byKey.get('reality-opts')
  if (realityEntry && mappedKeys.has('reality-opts')) {
    const realityEntries = parseNestedMapping(realityEntry)
    for (const sub of realityEntries) {
      if (sub.key === 'public-key') {
        form.reality_public_key = unquoteYamlScalar(sub.rawValue)
      } else if (sub.key === 'short-id') {
        form.reality_short_id = unquoteYamlScalar(sub.rawValue)
      } else {
        extraNested.realityOpts.push(...sub.rawLines)
      }
    }
  }

  return {
    form,
    protocol,
    extraLines,
    extraNested,
    extraFieldCount: countPreservedExtras(extraLines, extraNested),
  }
}

export function serializeCustomNodeForm(
  form: CustomNodeForm,
  extraLines: readonly string[] = [],
  extraNested: PreservedNestedBlocks = emptyPreservedNested(),
): string {
  const out: string[] = []
  const name = form.name.trim()
  if (name) out.push(`name: ${quoteYamlScalar(name)}`)
  out.push(`type: ${form.protocol}`)
  const server = form.server.trim()
  if (server) out.push(`server: ${quoteYamlScalar(server)}`)
  const port = Number(form.port)
  if (Number.isInteger(port) && port >= 1 && port <= 65535) {
    out.push(`port: ${port}`)
  }

  const pushAlpn = () => {
    const items = splitAlpn(form.alpn)
    if (items.length > 0) {
      out.push(`alpn: [${items.map(quoteYamlScalar).join(', ')}]`)
    }
  }

  const pushTransport = () => {
    const net = form.network.trim().toLowerCase()
    if (net && net !== 'tcp') {
      out.push(`network: ${quoteYamlScalar(net)}`)
    }
    if (net === 'ws' || form.ws_path.trim() || form.ws_host.trim() || extraNested.wsOpts.length || extraNested.wsHeaders.length) {
      const wsLines: string[] = []
      if (form.ws_path.trim()) wsLines.push(`  path: ${quoteYamlScalar(form.ws_path.trim())}`)
      const headerLines: string[] = []
      if (form.ws_host.trim()) headerLines.push(`    Host: ${quoteYamlScalar(form.ws_host.trim())}`)
      if (extraNested.wsHeaders.length) headerLines.push(...indentLines(extraNested.wsHeaders, 4))
      if (headerLines.length) {
        wsLines.push('  headers:')
        wsLines.push(...headerLines)
      }
      if (extraNested.wsOpts.length) wsLines.push(...indentLines(extraNested.wsOpts, 2))
      if (wsLines.length) {
        out.push('ws-opts:')
        out.push(...wsLines)
      }
    }
    if (net === 'grpc' || form.grpc_service_name.trim() || extraNested.grpcOpts.length) {
      const grpcLines: string[] = []
      if (form.grpc_service_name.trim()) {
        grpcLines.push(`  grpc-service-name: ${quoteYamlScalar(form.grpc_service_name.trim())}`)
      }
      if (extraNested.grpcOpts.length) grpcLines.push(...indentLines(extraNested.grpcOpts, 2))
      if (grpcLines.length) {
        out.push('grpc-opts:')
        out.push(...grpcLines)
      }
    }
  }

  switch (form.protocol) {
    case 'socks5':
    case 'http': {
      const username = form.username.trim()
      if (username) out.push(`username: ${quoteYamlScalar(username)}`)
      if (form.password) out.push(`password: ${quoteYamlScalar(form.password)}`)
      if (form.tls) {
        out.push('tls: true')
        if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      }
      if (form.protocol === 'socks5') {
        out.push(`udp: ${form.udp ? 'true' : 'false'}`)
      }
      break
    }
    case 'ss': {
      out.push(`cipher: ${quoteYamlScalar(form.cipher.trim() || 'aes-256-gcm')}`)
      if (form.password) out.push(`password: ${quoteYamlScalar(form.password)}`)
      out.push(`udp: ${form.udp ? 'true' : 'false'}`)
      break
    }
    case 'trojan': {
      if (form.password) out.push(`password: ${quoteYamlScalar(form.password)}`)
      if (form.sni.trim()) out.push(`sni: ${quoteYamlScalar(form.sni.trim())}`)
      if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      if (form.client_fingerprint.trim()) {
        out.push(`client-fingerprint: ${quoteYamlScalar(form.client_fingerprint.trim())}`)
      }
      pushAlpn()
      pushTransport()
      out.push(`udp: ${form.udp ? 'true' : 'false'}`)
      break
    }
    case 'vmess': {
      if (form.uuid.trim()) out.push(`uuid: ${quoteYamlScalar(form.uuid.trim())}`)
      const aid = Number.isInteger(Number(form.alterId)) && Number(form.alterId) >= 0 ? Number(form.alterId) : 0
      out.push(`alterId: ${aid}`)
      out.push(`cipher: ${quoteYamlScalar(form.cipher.trim() || 'auto')}`)
      out.push(`tls: ${form.tls ? 'true' : 'false'}`)
      if (form.sni.trim()) out.push(`servername: ${quoteYamlScalar(form.sni.trim())}`)
      if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      if (form.client_fingerprint.trim()) {
        out.push(`client-fingerprint: ${quoteYamlScalar(form.client_fingerprint.trim())}`)
      }
      pushTransport()
      out.push(`udp: ${form.udp ? 'true' : 'false'}`)
      break
    }
    case 'vless': {
      if (form.uuid.trim()) out.push(`uuid: ${quoteYamlScalar(form.uuid.trim())}`)
      if (form.flow.trim()) out.push(`flow: ${quoteYamlScalar(form.flow.trim())}`)
      const hasReality = Boolean(form.reality_public_key.trim() || form.reality_short_id.trim() || extraNested.realityOpts.length)
      out.push(`tls: ${form.tls || hasReality ? 'true' : 'false'}`)
      if (form.sni.trim()) out.push(`servername: ${quoteYamlScalar(form.sni.trim())}`)
      if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      if (form.client_fingerprint.trim()) {
        out.push(`client-fingerprint: ${quoteYamlScalar(form.client_fingerprint.trim())}`)
      }
      pushAlpn()
      if (hasReality) {
        out.push('reality-opts:')
        if (form.reality_public_key.trim()) {
          out.push(`  public-key: ${quoteYamlScalar(form.reality_public_key.trim())}`)
        }
        if (form.reality_short_id.trim()) {
          out.push(`  short-id: ${quoteYamlScalar(form.reality_short_id.trim())}`)
        }
        if (extraNested.realityOpts.length) {
          out.push(...indentLines(extraNested.realityOpts, 2))
        }
      }
      pushTransport()
      out.push(`udp: ${form.udp ? 'true' : 'false'}`)
      break
    }
    case 'hysteria2': {
      if (form.password) out.push(`password: ${quoteYamlScalar(form.password)}`)
      if (form.sni.trim()) out.push(`sni: ${quoteYamlScalar(form.sni.trim())}`)
      if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      pushAlpn()
      if (form.obfs.trim()) {
        out.push(`obfs: ${quoteYamlScalar(form.obfs.trim())}`)
        if (form.obfs_password) out.push(`obfs-password: ${quoteYamlScalar(form.obfs_password)}`)
      }
      if (form.up.trim()) out.push(`up: ${quoteYamlScalar(form.up.trim())}`)
      if (form.down.trim()) out.push(`down: ${quoteYamlScalar(form.down.trim())}`)
      break
    }
    case 'tuic': {
      if (form.uuid.trim()) out.push(`uuid: ${quoteYamlScalar(form.uuid.trim())}`)
      if (form.password) out.push(`password: ${quoteYamlScalar(form.password)}`)
      if (form.sni.trim()) out.push(`sni: ${quoteYamlScalar(form.sni.trim())}`)
      if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      pushAlpn()
      if (form.congestion_controller.trim()) {
        out.push(`congestion-controller: ${quoteYamlScalar(form.congestion_controller.trim())}`)
      }
      if (form.udp_relay_mode.trim()) {
        out.push(`udp-relay-mode: ${quoteYamlScalar(form.udp_relay_mode.trim())}`)
      }
      break
    }
    case 'anytls': {
      if (form.password) out.push(`password: ${quoteYamlScalar(form.password)}`)
      if (form.sni.trim()) out.push(`sni: ${quoteYamlScalar(form.sni.trim())}`)
      if (form.skip_cert_verify) out.push('skip-cert-verify: true')
      if (form.client_fingerprint.trim()) {
        out.push(`client-fingerprint: ${quoteYamlScalar(form.client_fingerprint.trim())}`)
      }
      pushAlpn()
      out.push(`udp: ${form.udp ? 'true' : 'false'}`)
      break
    }
  }

  for (const line of extraLines) {
    out.push(line)
  }
  return out.join('\n')
}

export function validateCustomNodeForm(form: CustomNodeForm): string | null {
  if (!form.server.trim()) return tr('请填写服务器地址')
  const port = Number(form.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return tr('端口需在 1 到 65535 之间')
  }
  switch (form.protocol) {
    case 'ss':
      if (!form.cipher.trim()) return tr('请选择加密方式')
      if (!form.password) return tr('请填写密码')
      break
    case 'trojan':
    case 'hysteria2':
    case 'anytls':
      if (!form.password) return tr('请填写密码')
      break
    case 'vmess':
    case 'vless':
      if (!form.uuid.trim()) return tr('请填写 UUID')
      break
    case 'tuic':
      if (!form.uuid.trim()) return tr('请填写 UUID')
      if (!form.password) return tr('请填写密码')
      break
    default:
      break
  }
  return null
}

/** Convert to legacy `SimpleProxyForm` when the node is a plain SOCKS5/HTTP node without extras. */
export function toSimpleProxyForm(form: CustomNodeForm): SimpleProxyForm | null {
  if (form.protocol !== 'socks5' && form.protocol !== 'http') return null
  const server = form.server.trim()
  const port = Number(form.port)
  return {
    name: form.name.trim() || `${server}:${port}`,
    protocol: form.protocol,
    server,
    port,
    username: form.username.trim(),
    password: form.password,
    tls: form.tls,
    skip_cert_verify: form.skip_cert_verify,
    udp: form.udp,
  }
}
