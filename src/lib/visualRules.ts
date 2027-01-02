import { tr } from './i18n'
import {
  formatVisualRuleLine,
  VISUAL_RULE_TYPES,
  visualRuleSupportsNoResolve,
  type VisualRule,
  type VisualRulePosition,
  type VisualRuleScope,
  type VisualRulesPreview,
  type VisualRuleType,
} from './types'

export const VISUAL_RULE_MAX_NOTE_LENGTH = 120
export const VISUAL_RULE_MAX_POLICY_LENGTH = 128

export const BUILTIN_VISUAL_RULE_POLICIES = [
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'PASS-RULE',
  'COMPATIBLE',
  'GLOBAL',
] as const

export type VisualRuleGroupId = 'domain' | 'ip_geo' | 'app_net' | 'ruleset'

export interface VisualRuleTypeMeta {
  readonly type: VisualRuleType
  readonly group: VisualRuleGroupId
  readonly description: string
  readonly example: string
  readonly supportsNoResolve: boolean
}

export interface VisualRuleGroup {
  readonly id: VisualRuleGroupId
  readonly label: string
  readonly types: readonly VisualRuleTypeMeta[]
}

export type VisualRulePolicyTone = 'direct' | 'reject' | 'neutral' | 'proxy' | 'warn'

export interface VisualRuleInputSuggestion {
  kind: 'url' | 'ipv4' | 'ipv6' | 'asn' | 'wildcard' | 'standard-line'
  suggestedType: VisualRuleType
  suggestedValue: string
  suggestedPolicy?: string
  suggestedNoResolve?: boolean
  reason: string
  actionLabel: string
}

export interface VisualRuleValidationError {
  message: string
  field: 'value' | 'policy' | 'note' | 'general'
  /** The enabled rule in the same scope that this one repeats. */
  duplicateId?: string
}

export interface PreparedVisualRuleResult {
  rule?: Omit<VisualRule, 'id'>
  error?: VisualRuleValidationError
}

export interface BatchImportOptions {
  defaultPolicy: string
  scope: VisualRuleScope
  position?: VisualRulePosition
  defaultDomainType?: 'DOMAIN-SUFFIX' | 'DOMAIN'
  existingRules?: readonly VisualRule[]
}

export interface ParsedBatchRule {
  lineNumber: number
  raw: string
  rule: Omit<VisualRule, 'id'>
}

export interface BatchImportIssue {
  lineNumber: number
  raw: string
  kind: 'duplicate' | 'invalid'
  reason: string
}

export interface BatchImportResult {
  items: ParsedBatchRule[]
  duplicates: BatchImportIssue[]
  invalid: BatchImportIssue[]
  totalLines: number
}

const VALID_TYPE_SET = new Set<string>(VISUAL_RULE_TYPES)

function makeMeta(
  type: VisualRuleType,
  group: VisualRuleGroupId,
  getDescription: () => string,
  example: string,
): VisualRuleTypeMeta {
  return {
    type,
    group,
    get description() {
      return getDescription()
    },
    example,
    supportsNoResolve: visualRuleSupportsNoResolve(type),
  }
}

export const VISUAL_RULE_TYPE_LIST: readonly VisualRuleTypeMeta[] = [
  // Domain matching
  makeMeta(
    'DOMAIN-SUFFIX',
    'domain',
    () => tr('匹配主域名及全部子域名'),
    'example.com',
  ),
  makeMeta(
    'DOMAIN',
    'domain',
    () => tr('仅精确匹配单个域名'),
    'api.example.com',
  ),
  makeMeta(
    'DOMAIN-KEYWORD',
    'domain',
    () => tr('域名包含关键词即命中'),
    'google',
  ),
  makeMeta(
    'DOMAIN-WILDCARD',
    'domain',
    () => tr('支持 * 与 + 通配符匹配'),
    '*.example.com',
  ),
  makeMeta(
    'DOMAIN-REGEX',
    'domain',
    () => tr('按正则表达式匹配域名'),
    '^.*\\.example\\.com$',
  ),

  // IP & Geo
  makeMeta(
    'IP-CIDR',
    'ip_geo',
    () => tr('匹配 IPv4 地址或网段'),
    '192.168.0.0/16',
  ),
  makeMeta(
    'IP-CIDR6',
    'ip_geo',
    () => tr('匹配 IPv6 地址或网段'),
    '2001:db8::/32',
  ),
  makeMeta(
    'GEOIP',
    'ip_geo',
    () => tr('按目标 IP 所属地区或库标签匹配'),
    'CN',
  ),
  makeMeta(
    'GEOSITE',
    'ip_geo',
    () => tr('按内置站点分类匹配'),
    'cn / google / openai',
  ),
  makeMeta(
    'IP-ASN',
    'ip_geo',
    () => tr('按目标 IP 所属 ASN 编号匹配'),
    '13335',
  ),
  makeMeta(
    'SRC-IP-CIDR',
    'ip_geo',
    () => tr('按局域网发起请求的源地址匹配'),
    '192.168.1.0/24',
  ),

  // App & Port / Protocol
  makeMeta(
    'PROCESS-NAME',
    'app_net',
    () => tr('按发起请求的程序名称匹配'),
    'curl / Chrome.exe',
  ),
  makeMeta(
    'PROCESS-PATH',
    'app_net',
    () => tr('按进程完整可执行路径匹配'),
    '/usr/bin/curl',
  ),
  makeMeta(
    'DST-PORT',
    'app_net',
    () => tr('按目标端口或端口范围匹配'),
    '443 / 8000-9000',
  ),
  makeMeta(
    'NETWORK',
    'app_net',
    () => tr('按 TCP 或 UDP 协议匹配'),
    'tcp / udp',
  ),

  // External rule sets
  makeMeta(
    'RULE-SET',
    'ruleset',
    () => tr('引用配置中定义的 rule-providers'),
    'reject / proxy',
  ),
]

export const VISUAL_RULE_TYPE_META: Record<VisualRuleType, VisualRuleTypeMeta> = Object.fromEntries(
  VISUAL_RULE_TYPE_LIST.map((item) => [item.type, item]),
) as Record<VisualRuleType, VisualRuleTypeMeta>

export function getVisualRuleGroups(): VisualRuleGroup[] {
  return [
    {
      id: 'domain',
      label: tr('域名匹配'),
      types: VISUAL_RULE_TYPE_LIST.filter((item) => item.group === 'domain'),
    },
    {
      id: 'ip_geo',
      label: tr('IP 与地区'),
      types: VISUAL_RULE_TYPE_LIST.filter((item) => item.group === 'ip_geo'),
    },
    {
      id: 'app_net',
      label: tr('应用与端口'),
      types: VISUAL_RULE_TYPE_LIST.filter((item) => item.group === 'app_net'),
    },
    {
      id: 'ruleset',
      label: tr('外部规则集'),
      types: VISUAL_RULE_TYPE_LIST.filter((item) => item.group === 'ruleset'),
    },
  ]
}

export function getVisualRuleTypeMeta(type: VisualRuleType): VisualRuleTypeMeta {
  return VISUAL_RULE_TYPE_META[type]
}

export function getVisualRulePolicyTone(policy: string, hasWarning = false): VisualRulePolicyTone {
  if (hasWarning) return 'warn'
  const upper = policy.trim().toUpperCase()
  if (upper === 'DIRECT') return 'direct'
  if (upper === 'REJECT' || upper === 'REJECT-DROP') return 'reject'
  if (upper === 'PASS' || upper === 'PASS-RULE' || upper === 'COMPATIBLE') return 'neutral'
  return 'proxy'
}

export function normalizeVisualRuleNote(raw: string): string {
  return raw.trim().replace(/[\u0000-\u001f\u007f]/g, '')
}

export function visualRuleNoteCharCount(raw: string): number {
  return Array.from(normalizeVisualRuleNote(raw)).length
}

export function isValidIpv4(ip: string): boolean {
  const octets = ip.split('.')
  if (octets.length !== 4) return false
  return octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) >= 0 && Number(octet) <= 255)
}

export function isValidIpv4Cidr(raw: string): boolean {
  const parts = raw.split('/')
  if (parts.length !== 2) return false
  const [ip, prefixStr] = parts
  if (!ip || !prefixStr || !/^\d{1,2}$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
  return isValidIpv4(ip)
}

export function isValidIpv6(ip: string): boolean {
  if (!ip || !ip.includes(':') || !/^[0-9a-fA-F:.]+$/.test(ip)) return false
  try {
    new URL(`http://[${ip}]/`)
    return true
  } catch {
    return false
  }
}

export function isValidIpv6Cidr(raw: string): boolean {
  const parts = raw.split('/')
  if (parts.length !== 2) return false
  const [ip, prefixStr] = parts
  if (!ip || !prefixStr || !/^\d{1,3}$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false
  return isValidIpv6(ip)
}

export function isValidDomainName(raw: string, allowSingleLabel = false): boolean {
  const cleaned = raw.trim().replace(/\.+$/, '').toLowerCase()
  if (!cleaned || cleaned.length > 253) return false
  if (/\s/.test(cleaned)) return false
  const labels = cleaned.split('.')
  if (!allowSingleLabel && labels.length < 2) return false
  return labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      !label.startsWith('-') &&
      !label.endsWith('-') &&
      /^[a-z0-9-]+$/i.test(label),
  )
}

export function isValidDomainWildcard(raw: string): boolean {
  if (!raw || /\s/.test(raw)) return false
  const cleaned = raw.trim().replace(/\.+$/, '').toLowerCase()
  if (!cleaned || cleaned.length > 253) return false
  if (!/^[a-z0-9._*+?-]+$/.test(cleaned)) return false
  const body = cleaned.startsWith('+.')
    ? cleaned.slice(2)
    : cleaned.startsWith('.')
      ? cleaned.slice(1)
      : cleaned
  if (!body) return false
  return body.split('.').every((label) => label.length > 0)
}

export function normalizePortExpr(raw: string): string | null {
  const chunks = raw
    .split('/')
    .map((part) => part.trim())
    .filter(Boolean)
  if (!chunks.length) return null
  const out: string[] = []
  for (const chunk of chunks) {
    if (/^\d{1,5}$/.test(chunk)) {
      const port = Number(chunk)
      if (!Number.isInteger(port) || port < 1 || port > 65535) return null
      out.push(String(port))
      continue
    }
    const range = chunk.match(/^(\d{1,5})\s*-\s*(\d{1,5})$/)
    if (!range) return null
    const start = Number(range[1])
    const end = Number(range[2])
    if (start < 1 || end > 65535 || start > end) return null
    out.push(`${start}-${end}`)
  }
  return out.join('/')
}

export function normalizeAsnValue(raw: string): string | null {
  const trimmed = raw.trim()
  const match = trimmed.match(/^(?:as)?(\d+)$/i)
  if (!match) return null
  const num = Number(match[1])
  if (!Number.isInteger(num) || num <= 0 || num > 0xffffffff) return null
  return String(num)
}

export function extractHostFromUrl(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed || /\s/.test(trimmed)) return null
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)
  const hasUrlShape = hasScheme || /^[^/\s]+\.[a-z]{2,}(?::\d{1,5})?(?:[/?#].*)$/i.test(trimmed)
  if (!hasUrlShape) return null
  try {
    const parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`)
    const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase()
    if (!host) return null
    if (isValidIpv4(host) || isValidIpv6(host) || isValidDomainName(host, true)) {
      return host
    }
    return null
  } catch {
    return null
  }
}

export function visualRuleScopeKey(scope: VisualRuleScope): string {
  return scope.kind === 'global' ? 'global' : `profile:${scope.profile_id}`
}

/** `10.1.2.3/8` and `10.0.0.0/8`, or two spellings of one IPv6 network, share a key. */
function cidrKey(raw: string): string {
  const [address = '', suffix] = raw.split('/')
  const v6 = address.includes(':')
  const bits = v6 ? 128 : 32
  const prefix = suffix === undefined ? bits : Number(suffix)
  if (!(v6 ? isValidIpv6(address) : isValidIpv4(address)) || !Number.isInteger(prefix) || prefix < 0 || prefix > bits) {
    return raw.toLowerCase()
  }
  let parts: number[]
  if (v6) {
    // The URL parser compresses zeros and rewrites a dotted tail as hex.
    const [head = '', tail] = new URL(`http://[${address}]/`).hostname.slice(1, -1).split('::')
    const words = (text: string | undefined) => (text ? text.split(':').map((word) => Number.parseInt(word, 16)) : [])
    const start = words(head)
    const end = words(tail)
    parts = [...start, ...Array<number>(8 - start.length - end.length).fill(0), ...end]
  } else {
    parts = address.split('.').map(Number)
  }
  const width = v6 ? 16 : 8
  const network = parts.map((part, index) => {
    const kept = Math.min(width, Math.max(0, prefix - index * width))
    return part - (part % 2 ** (width - kept))
  })
  return `${network.map((part) => part.toString(16)).join(v6 ? ':' : '.')}/${prefix}`
}

/** Values with equal keys match the same traffic, even when spelled differently; the save check in Rust compares spellings. */
export function visualRuleDedupValueKey(type: VisualRuleType, value: string): string {
  const trimmed = value.trim()
  switch (type) {
    case 'DOMAIN':
      return trimmed.replace(/\.+$/, '').toLowerCase()
    case 'DOMAIN-SUFFIX':
      return trimmed.replace(/^(\*\.|\+\.|\.+)/, '').replace(/\.+$/, '').toLowerCase()
    case 'DOMAIN-KEYWORD':
    case 'DOMAIN-WILDCARD':
    case 'GEOIP':
    case 'GEOSITE':
    case 'RULE-SET':
    case 'PROCESS-NAME':
    case 'NETWORK':
      return trimmed.toLowerCase()
    case 'PROCESS-PATH':
      return trimmed.replace(/\\/g, '/').toLowerCase()
    case 'IP-CIDR':
    case 'IP-CIDR6':
    case 'SRC-IP-CIDR':
      return cidrKey(trimmed)
    case 'IP-ASN':
      return normalizeAsnValue(trimmed) ?? trimmed
    case 'DST-PORT':
      return normalizePortExpr(trimmed) ?? trimmed
    case 'DOMAIN-REGEX':
      return trimmed
  }
}

export function visualRuleDedupKey(scope: VisualRuleScope, type: VisualRuleType, value: string): string {
  return `${visualRuleScopeKey(scope)}|${type}|${visualRuleDedupValueKey(type, value)}`
}

/**
 * The enabled rule that already covers a new rule's type and value (R10). Looks
 * in the candidate's own scope first, since saving would fail there, then in
 * the current profile and the global rules, which apply to the same traffic.
 */
export function findDuplicateVisualRule(
  rules: readonly VisualRule[],
  candidate: Pick<VisualRule, 'scope' | 'rule_type' | 'value'>,
  activeProfileId: string | null,
  ignoreId: string | null = null,
): VisualRule | null {
  const value = visualRuleDedupValueKey(candidate.rule_type, candidate.value)
  const same = rules.filter(
    (rule) =>
      rule.enabled &&
      rule.id !== ignoreId &&
      rule.rule_type === candidate.rule_type &&
      visualRuleDedupValueKey(rule.rule_type, rule.value) === value,
  )
  const scopes = [visualRuleScopeKey(candidate.scope)]
  if (candidate.scope.kind === 'global' && activeProfileId) scopes.push(`profile:${activeProfileId}`)
  scopes.push('global')
  for (const scope of scopes) {
    const found = same.find((rule) => visualRuleScopeKey(rule.scope) === scope)
    if (found) return found
  }
  return null
}

export function normalizePolicyValue(raw: string): string {
  const trimmed = raw.trim()
  const upper = trimmed.toUpperCase()
  if ((BUILTIN_VISUAL_RULE_POLICIES as readonly string[]).includes(upper)) {
    return upper
  }
  return trimmed
}

function parseStandardRuleLineTokens(raw: string): {
  type: VisualRuleType
  value: string
  policy?: string
  noResolve: boolean
} | null {
  const parts = raw.split(',').map((p) => p.trim())
  if (parts.length < 2 || parts.length > 4) return null
  const upperType = parts[0]!.toUpperCase()
  if (!VALID_TYPE_SET.has(upperType)) return null
  const type = upperType as VisualRuleType
  const value = parts[1] ?? ''
  const policy = parts.length >= 3 ? parts[2] : undefined
  const flag = parts.length === 4 ? parts[3]!.toLowerCase() : ''
  if (flag && flag !== 'no-resolve') return null
  return {
    type,
    value,
    policy: policy ? normalizePolicyValue(policy) : undefined,
    noResolve: flag === 'no-resolve' && visualRuleSupportsNoResolve(type),
  }
}

/**
 * A new rule for something that was just matched or connected, shared by the rule matcher
 * and the connection details. The host wins over the address, the address over the process.
 * `policy` is the one in effect now; the rule proposes the other way: direct traffic goes
 * to the main group, proxied traffic goes direct.
 */
export function buildRulePrefill(
  input: { host?: string | null; ip?: string | null; process?: string | null; policy?: string | null },
  primaryGroup: string | null,
): { rule_type: VisualRuleType; value: string; policy: string; no_resolve: boolean } {
  const current = input.policy?.trim().toUpperCase() ?? ''
  const blocked = current.startsWith('REJECT')
  const policy = current && current !== 'DIRECT' && !blocked ? 'DIRECT' : (primaryGroup ?? 'DIRECT')
  const host = input.host?.trim()
  if (host) return { rule_type: 'DOMAIN-SUFFIX', value: host, policy, no_resolve: false }
  const ip = input.ip?.trim()
  if (ip) {
    const v6 = ip.includes(':')
    const value = ip.includes('/') ? ip : `${ip}/${v6 ? 128 : 32}`
    return { rule_type: v6 ? 'IP-CIDR6' : 'IP-CIDR', value, policy, no_resolve: true }
  }
  const process = input.process?.trim()
  if (process) return { rule_type: 'PROCESS-NAME', value: process, policy, no_resolve: false }
  return { rule_type: 'DOMAIN-SUFFIX', value: '', policy, no_resolve: false }
}

/**
 * Inspects a user's single-rule value input and proposes clean normalization or
 * a better-fitting rule type when URLs, bare IPs, CIDRs, ASNs, wildcards, or
 * standard rule lines are entered.
 */
export function analyzeVisualRuleInput(
  currentType: VisualRuleType,
  rawInput: string,
): VisualRuleInputSuggestion | null {
  const trimmed = rawInput.trim()
  if (!trimmed) return null

  // 1. Standard rule line pasted into single-rule value input
  if (trimmed.includes(',')) {
    const cleanedLine = trimmed.replace(/^-\s+/, '').replace(/^(['"])(.*)\1$/, '$2').trim()
    const parsed = parseStandardRuleLineTokens(cleanedLine)
    if (parsed && parsed.value && parsed.policy) {
      return {
        kind: 'standard-line',
        suggestedType: parsed.type,
        suggestedValue: parsed.value,
        suggestedPolicy: parsed.policy,
        suggestedNoResolve: parsed.noResolve,
        reason: tr('检测到标准规则行，可自动拆分为「{0} · {1} → {2}」', {
          0: parsed.type,
          1: parsed.value,
          2: parsed.policy,
        }),
        actionLabel: tr('自动填充'),
      }
    }
    return null
  }

  // 2. URL with scheme or path/port
  const extractedHost = extractHostFromUrl(trimmed)
  if (extractedHost && extractedHost !== trimmed.toLowerCase()) {
    if (isValidIpv4(extractedHost)) {
      const cidr = `${extractedHost}/32`
      return {
        kind: 'url',
        suggestedType: 'IP-CIDR',
        suggestedValue: cidr,
        suggestedNoResolve: true,
        reason: tr('已从网址提取 IPv4 地址，建议使用「IP-CIDR」：{0}', { 0: cidr }),
        actionLabel: tr('改为 IP-CIDR'),
      }
    }
    if (isValidIpv6(extractedHost)) {
      const cidr = `${extractedHost}/128`
      return {
        kind: 'url',
        suggestedType: 'IP-CIDR6',
        suggestedValue: cidr,
        suggestedNoResolve: true,
        reason: tr('已从网址提取 IPv6 地址，建议使用「IP-CIDR6」：{0}', { 0: cidr }),
        actionLabel: tr('改为 IP-CIDR6'),
      }
    }
    const targetType: VisualRuleType =
      currentType === 'DOMAIN' || currentType === 'DOMAIN-SUFFIX' ? currentType : 'DOMAIN-SUFFIX'
    const cleanHost = targetType === 'DOMAIN-SUFFIX' ? extractedHost.replace(/^\.+/, '') : extractedHost
    return {
      kind: 'url',
      suggestedType: targetType,
      suggestedValue: cleanHost,
      reason:
        targetType === currentType
          ? tr('检测到完整网址，可提取为域名 {0}', { 0: cleanHost })
          : tr('检测到网址，建议使用「{0}」：{1}', {
              0: targetType,
              1: cleanHost,
            }),
      actionLabel: tr('提取为 {0}', { 0: cleanHost }),
    }
  }

  // 3. Bare IPv4 or IPv4 CIDR
  if (isValidIpv4(trimmed)) {
    const cidr = `${trimmed}/32`
    const targetType: VisualRuleType =
      currentType === 'IP-CIDR' || currentType === 'SRC-IP-CIDR' ? currentType : 'IP-CIDR'
    return {
      kind: 'ipv4',
      suggestedType: targetType,
      suggestedValue: cidr,
      suggestedNoResolve: targetType === 'IP-CIDR',
      reason:
        targetType === currentType
          ? tr('检测到单个 IPv4 地址，可规范为网段 {0}', { 0: cidr })
          : tr('检测到 IPv4 地址，建议切换为「IP-CIDR」：{0}', { 0: cidr }),
      actionLabel: targetType === currentType ? tr('补全为 {0}', { 0: cidr }) : tr('改为 IP-CIDR'),
    }
  }
  if (isValidIpv4Cidr(trimmed) && currentType !== 'IP-CIDR' && currentType !== 'SRC-IP-CIDR') {
    return {
      kind: 'ipv4',
      suggestedType: 'IP-CIDR',
      suggestedValue: trimmed,
      suggestedNoResolve: true,
      reason: tr('检测到 IPv4 网段，建议切换为「IP-CIDR」'),
      actionLabel: tr('改为 IP-CIDR'),
    }
  }

  // 4. Bare IPv6 or IPv6 CIDR
  if (isValidIpv6(trimmed)) {
    const cidr = `${trimmed}/128`
    const targetType: VisualRuleType =
      currentType === 'IP-CIDR6' || currentType === 'SRC-IP-CIDR' ? currentType : 'IP-CIDR6'
    return {
      kind: 'ipv6',
      suggestedType: targetType,
      suggestedValue: cidr,
      suggestedNoResolve: targetType === 'IP-CIDR6',
      reason:
        targetType === currentType
          ? tr('检测到单个 IPv6 地址，可规范为网段 {0}', { 0: cidr })
          : tr('检测到 IPv6 地址，建议切换为「IP-CIDR6」：{0}', { 0: cidr }),
      actionLabel: targetType === currentType ? tr('补全为 {0}', { 0: cidr }) : tr('改为 IP-CIDR6'),
    }
  }
  if (isValidIpv6Cidr(trimmed) && currentType !== 'IP-CIDR6' && currentType !== 'SRC-IP-CIDR') {
    return {
      kind: 'ipv6',
      suggestedType: 'IP-CIDR6',
      suggestedValue: trimmed,
      suggestedNoResolve: true,
      reason: tr('检测到 IPv6 网段，建议切换为「IP-CIDR6」'),
      actionLabel: tr('改为 IP-CIDR6'),
    }
  }

  // 5. ASN format (AS13335)
  if (/^as\d+$/i.test(trimmed)) {
    const digits = normalizeAsnValue(trimmed)
    if (digits) {
      if (currentType === 'IP-ASN') {
        return {
          kind: 'asn',
          suggestedType: 'IP-ASN',
          suggestedValue: digits,
          suggestedNoResolve: true,
          reason: tr('已识别 AS 前缀，可规范为纯数字编号 {0}', { 0: digits }),
          actionLabel: tr('整理为 {0}', { 0: digits }),
        }
      }
      return {
        kind: 'asn',
        suggestedType: 'IP-ASN',
        suggestedValue: digits,
        suggestedNoResolve: true,
        reason: tr('检测到自治系统号，建议切换为「IP-ASN」：{0}', { 0: digits }),
        actionLabel: tr('改为 IP-ASN'),
      }
    }
  }

  // 6. Wildcard domain entered into DOMAIN or DOMAIN-SUFFIX
  if ((trimmed.startsWith('*.') || trimmed.startsWith('+.')) && isValidDomainWildcard(trimmed)) {
    const bare = trimmed.slice(2).replace(/\.+$/, '').toLowerCase()
    if (currentType === 'DOMAIN-SUFFIX' && isValidDomainName(bare, true)) {
      return {
        kind: 'wildcard',
        suggestedType: 'DOMAIN-SUFFIX',
        suggestedValue: bare,
        reason: tr('DOMAIN-SUFFIX 无需前缀，可整理为 {0}', { 0: bare }),
        actionLabel: tr('整理为 {0}', { 0: bare }),
      }
    }
    if (currentType === 'DOMAIN') {
      return {
        kind: 'wildcard',
        suggestedType: 'DOMAIN-WILDCARD',
        suggestedValue: trimmed.toLowerCase(),
        reason: tr('包含通配符，建议切换为「DOMAIN-WILDCARD」'),
        actionLabel: tr('改为 DOMAIN-WILDCARD'),
      }
    }
  }

  return null
}

/**
 * Validates and normalizes a single rule candidate using rules aligned with
 * `src-tauri/src/visual_rules.rs` (including 120-char note limit, URL/bare-IP/ASN
 * normalization, and per-scope duplicate detection).
 */
export function prepareVisualRuleCandidate(
  candidate: {
    scope: VisualRuleScope
    rule_type: VisualRuleType
    value: string
    policy: string
    enabled: boolean
    no_resolve: boolean
    note: string
    position?: VisualRulePosition
  },
  existingRules: readonly VisualRule[],
  ignoreId: string | null = null,
): PreparedVisualRuleResult {
  let val = candidate.value.trim()
  if (!val) return { error: { message: tr('请填写匹配值'), field: 'value' } }
  if (val.includes(',') || /[\u0000-\u001f\u007f]/.test(val)) {
    return { error: { message: tr('匹配值不能包含逗号或换行'), field: 'value' } }
  }

  const rawPolicy = candidate.policy.trim()
  if (!rawPolicy) return { error: { message: tr('请选择或填写目标策略'), field: 'policy' } }
  if (rawPolicy.includes(',') || /[\u0000-\u001f\u007f]/.test(rawPolicy)) {
    return { error: { message: tr('目标策略名称格式无效'), field: 'policy' } }
  }
  if (Array.from(rawPolicy).length > VISUAL_RULE_MAX_POLICY_LENGTH) {
    return { error: { message: tr('目标策略名称过长'), field: 'policy' } }
  }
  const policy = normalizePolicyValue(rawPolicy)

  const note = normalizeVisualRuleNote(candidate.note)
  if (Array.from(note).length > VISUAL_RULE_MAX_NOTE_LENGTH) {
    return {
      error: {
        message: tr('备注最多 {0} 个字符', { 0: VISUAL_RULE_MAX_NOTE_LENGTH }),
        field: 'note',
      },
    }
  }

  const type = candidate.rule_type
  switch (type) {
    case 'DOMAIN': {
      const fromUrl = extractHostFromUrl(val)
      if (fromUrl && isValidDomainName(fromUrl, true)) {
        val = fromUrl
      }
      if (val.startsWith('=') || val.startsWith('*.') || val.startsWith('+.')) {
        return { error: { message: tr('DOMAIN 不支持通配前缀，请改用 DOMAIN-SUFFIX 或 DOMAIN-WILDCARD'), field: 'value' } }
      }
      if (/\s/.test(val) || val.includes('://') || val.includes('/') || !isValidDomainName(val, true)) {
        return { error: { message: tr('请输入有效域名，不包含协议或路径'), field: 'value' } }
      }
      val = val.replace(/\.+$/, '').toLowerCase()
      break
    }
    case 'DOMAIN-SUFFIX': {
      const fromUrl = extractHostFromUrl(val)
      if (fromUrl && isValidDomainName(fromUrl, true)) {
        val = fromUrl
      } else {
        val = val.replace(/^(\*\.|\+\.|\.+)/, '').replace(/\.+$/, '').toLowerCase()
      }
      if (/\s/.test(val) || val.includes('://') || val.includes('/') || !isValidDomainName(val, true)) {
        return { error: { message: tr('请输入有效域名，不包含协议或路径'), field: 'value' } }
      }
      break
    }
    case 'DOMAIN-KEYWORD': {
      if (/\s/.test(val) || val.length > 253) {
        return { error: { message: tr('DOMAIN-KEYWORD 不能包含空格且不超过 253 字符'), field: 'value' } }
      }
      val = val.toLowerCase()
      break
    }
    case 'DOMAIN-WILDCARD': {
      if (!isValidDomainWildcard(val)) {
        return { error: { message: tr('DOMAIN-WILDCARD 格式无效，例如 *.example.com'), field: 'value' } }
      }
      val = val.replace(/\.+$/, '').toLowerCase()
      break
    }
    case 'DOMAIN-REGEX': {
      if (Array.from(val).length > 512) {
        return { error: { message: tr('正则表达式过长'), field: 'value' } }
      }
      try {
        new RegExp(val)
      } catch {
        return { error: { message: tr('无效的正则表达式：{0}', { 0: val }), field: 'value' } }
      }
      break
    }
    case 'IP-CIDR': {
      if (isValidIpv4(val)) {
        val = `${val}/32`
      } else if (!isValidIpv4Cidr(val)) {
        return { error: { message: tr('IP-CIDR 格式无效，例如 192.168.0.0/16'), field: 'value' } }
      }
      break
    }
    case 'IP-CIDR6': {
      if (isValidIpv6(val)) {
        val = `${val}/128`
      } else if (!isValidIpv6Cidr(val)) {
        return { error: { message: tr('IP-CIDR6 格式无效，例如 2001:db8::/32'), field: 'value' } }
      }
      break
    }
    case 'SRC-IP-CIDR': {
      if (isValidIpv4(val)) {
        val = `${val}/32`
      } else if (isValidIpv6(val)) {
        val = `${val}/128`
      } else if (!isValidIpv4Cidr(val) && !isValidIpv6Cidr(val)) {
        return { error: { message: tr('IP-CIDR 格式无效，例如 192.168.0.0/16'), field: 'value' } }
      }
      break
    }
    case 'GEOIP': {
      if (!/^[A-Za-z0-9_-]{2,64}$/.test(val)) {
        return { error: { message: tr('GEOIP 需为国家/地区代码，例如 CN、US、PRIVATE'), field: 'value' } }
      }
      val = val.toUpperCase()
      break
    }
    case 'GEOSITE': {
      if (val.length > 128 || !/^[A-Za-z0-9_!@.-]+$/.test(val)) {
        return { error: { message: tr('GEOSITE 名称无效，例如 cn、geolocation-!cn'), field: 'value' } }
      }
      val = val.toLowerCase()
      break
    }
    case 'IP-ASN': {
      const asn = normalizeAsnValue(val)
      if (!asn) {
        return { error: { message: tr('无效的 ASN 编号：{0}', { 0: val }), field: 'value' } }
      }
      val = asn
      break
    }
    case 'RULE-SET': {
      if (/\s/.test(val) || val.length > 128) {
        return { error: { message: tr('RULE-SET 名称不能包含空格'), field: 'value' } }
      }
      break
    }
    case 'PROCESS-NAME': {
      if (Array.from(val).length > 256) {
        return { error: { message: tr('进程名过长'), field: 'value' } }
      }
      break
    }
    case 'PROCESS-PATH': {
      if (Array.from(val).length > 512) {
        return { error: { message: tr('进程路径过长'), field: 'value' } }
      }
      break
    }
    case 'DST-PORT': {
      const normalizedPort = normalizePortExpr(val)
      if (!normalizedPort) {
        return {
          error: {
            message: tr('端口格式无效，请输入 1-65535 或端口范围（如 8000-9000）'),
            field: 'value',
          },
        }
      }
      val = normalizedPort
      break
    }
    case 'NETWORK': {
      if (!/^(tcp|udp)$/i.test(val)) {
        return { error: { message: tr('无效的网络协议：{0}', { 0: val }), field: 'value' } }
      }
      val = val.toLowerCase()
      break
    }
  }

  if (candidate.enabled) {
    const key = visualRuleDedupKey(candidate.scope, type, val)
    const duplicate = existingRules.find((existing) => {
      if ((ignoreId !== null && existing.id === ignoreId) || !existing.enabled) return false
      return visualRuleDedupKey(existing.scope, existing.rule_type, existing.value) === key
    })
    if (duplicate) {
      return { error: { message: tr('同作用域内已存在相同的启用规则'), field: 'value', duplicateId: duplicate.id } }
    }
  }

  return {
    rule: {
      enabled: candidate.enabled,
      scope: candidate.scope,
      rule_type: type,
      value: val,
      policy,
      no_resolve: visualRuleSupportsNoResolve(type) ? Boolean(candidate.no_resolve) : false,
      note,
      position: candidate.position === 'before_match' ? 'before_match' : 'prepend',
    },
  }
}

/**
 * Parses multi-line batch input into normalized visual rules with duplicate and
 * invalid line diagnostics.
 */
export function parseBatchVisualRules(rawText: string, options: BatchImportOptions): BatchImportResult {
  const defaultPolicy = normalizePolicyValue(options.defaultPolicy || 'DIRECT')
  const defaultDomainType = options.defaultDomainType ?? 'DOMAIN-SUFFIX'
  const position: VisualRulePosition = options.position === 'before_match' ? 'before_match' : 'prepend'
  const scope = options.scope
  const lines = rawText.split(/\r?\n/)

  const seenKeys = new Set<string>()
  for (const existing of options.existingRules ?? []) {
    if (!existing.enabled) continue
    seenKeys.add(visualRuleDedupKey(existing.scope, existing.rule_type, existing.value))
  }

  const items: ParsedBatchRule[] = []
  const duplicates: BatchImportIssue[] = []
  const invalid: BatchImportIssue[] = []
  let totalLines = 0

  for (let i = 0; i < lines.length; i += 1) {
    const lineNumber = i + 1
    const rawLine = lines[i]!.trim()
    if (!rawLine || rawLine.startsWith('#') || rawLine.startsWith('//') || rawLine.startsWith(';')) {
      continue
    }
    totalLines += 1

    const stripped = rawLine
      .replace(/^-\s+/, '')
      .replace(/^(['"])(.*)\1$/, '$2')
      .trim()
    if (!stripped) continue

    let inferredType: VisualRuleType | null = null
    let inferredValue = ''
    let inferredPolicy = defaultPolicy
    let inferredNoResolve = false

    if (stripped.includes(',')) {
      const parts = stripped.split(',').map((p) => p.trim())
      const head = parts[0]!.toUpperCase()
      if (!VALID_TYPE_SET.has(head)) {
        invalid.push({
          lineNumber,
          raw: rawLine,
          kind: 'invalid',
          reason: tr('不支持的规则类型「{0}」', { 0: parts[0]! }),
        })
        continue
      }
      if (parts.length < 2 || parts.length > 4) {
        invalid.push({
          lineNumber,
          raw: rawLine,
          kind: 'invalid',
          reason: tr('标准规则格式应为 TYPE,VALUE,POLICY[,no-resolve]'),
        })
        continue
      }
      if (parts.length === 4 && parts[3]!.toLowerCase() !== 'no-resolve') {
        invalid.push({
          lineNumber,
          raw: rawLine,
          kind: 'invalid',
          reason: tr('不支持的附加参数「{0}」', { 0: parts[3]! }),
        })
        continue
      }
      inferredType = head as VisualRuleType
      inferredValue = parts[1] ?? ''
      inferredPolicy = parts.length >= 3 && parts[2] ? parts[2] : defaultPolicy
      inferredNoResolve = parts.length === 4 && parts[3]!.toLowerCase() === 'no-resolve'
    } else {
      const extractedHost = extractHostFromUrl(stripped)
      if (extractedHost) {
        if (isValidIpv4(extractedHost)) {
          inferredType = 'IP-CIDR'
          inferredValue = `${extractedHost}/32`
          inferredNoResolve = true
        } else if (isValidIpv6(extractedHost)) {
          inferredType = 'IP-CIDR6'
          inferredValue = `${extractedHost}/128`
          inferredNoResolve = true
        } else {
          inferredType = defaultDomainType
          inferredValue = extractedHost
        }
      } else if (isValidIpv4(stripped) || isValidIpv4Cidr(stripped)) {
        inferredType = 'IP-CIDR'
        inferredValue = isValidIpv4(stripped) ? `${stripped}/32` : stripped
        inferredNoResolve = true
      } else if (isValidIpv6(stripped) || isValidIpv6Cidr(stripped)) {
        inferredType = 'IP-CIDR6'
        inferredValue = isValidIpv6(stripped) ? `${stripped}/128` : stripped
        inferredNoResolve = true
      } else if (/^as\d+$/i.test(stripped)) {
        inferredType = 'IP-ASN'
        inferredValue = stripped
        inferredNoResolve = true
      } else if (stripped.startsWith('*.') && isValidDomainWildcard(stripped)) {
        inferredType = 'DOMAIN-WILDCARD'
        inferredValue = stripped.toLowerCase()
      } else if ((stripped.startsWith('+.') || stripped.startsWith('.')) && !/\s/.test(stripped)) {
        inferredType = 'DOMAIN-SUFFIX'
        inferredValue = stripped.replace(/^(\+\.|\.+)/, '')
      } else if (isValidDomainName(stripped, false)) {
        inferredType = defaultDomainType
        inferredValue = stripped
      } else {
        invalid.push({
          lineNumber,
          raw: rawLine,
          kind: 'invalid',
          reason: tr('无法识别为域名、网址、IP/CIDR 或标准规则行'),
        })
        continue
      }
    }

    const prepared = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope,
        rule_type: inferredType,
        value: inferredValue,
        policy: inferredPolicy,
        no_resolve: inferredNoResolve,
        note: '',
        position,
      },
      [],
      null,
    )
    if (prepared.error || !prepared.rule) {
      invalid.push({
        lineNumber,
        raw: rawLine,
        kind: 'invalid',
        reason: prepared.error?.message ?? tr('规则格式无效'),
      })
      continue
    }

    const key = visualRuleDedupKey(scope, prepared.rule.rule_type, prepared.rule.value)
    if (seenKeys.has(key)) {
      duplicates.push({
        lineNumber,
        raw: rawLine,
        kind: 'duplicate',
        reason: tr('与现有规则或本批次中的规则重复'),
      })
      continue
    }
    seenKeys.add(key)
    items.push({ lineNumber, raw: rawLine, rule: prepared.rule })
  }

  return { items, duplicates, invalid, totalLines }
}

/**
 * Splits a backend `VisualRulesPreview` into `prepend` and `before_match` sections
 * consistent with Rust `visual_rules.rs` (`lines` = all injected lines; `before_match_lines`
 * = subset injected right before MATCH/FINAL).
 */
export function splitVisualRulesPreview(preview: Pick<VisualRulesPreview, 'lines' | 'before_match_lines'>): {
  prependLines: string[]
  beforeMatchLines: string[]
  totalLines: number
} {
  const beforeMatchLines = [...(preview.before_match_lines ?? [])]
  const beforeSet = new Set(beforeMatchLines)
  const prependLines = preview.lines.filter((line) => !beforeSet.has(line))
  return {
    prependLines,
    beforeMatchLines,
    totalLines: preview.lines.length,
  }
}

/**
 * Computes a local offline preview matching Rust `evaluate_applicable_rules`
 * (profile-scoped rules precede global rules, deduplicated by emitted line).
 */
export function buildLocalVisualRulesPreview(
  rules: readonly VisualRule[],
  profileId: string | null,
): { prependLines: string[]; beforeMatchLines: string[]; totalLines: number } {
  const profileScoped: VisualRule[] = []
  const globalScoped: VisualRule[] = []
  for (const rule of rules) {
    if (!rule.enabled) continue
    if (rule.scope.kind === 'global') globalScoped.push(rule)
    else if (profileId !== null && rule.scope.profile_id === profileId) profileScoped.push(rule)
  }
  const emitted = new Set<string>()
  const prependLines: string[] = []
  const beforeMatchLines: string[] = []
  for (const rule of [...profileScoped, ...globalScoped]) {
    const line = formatVisualRuleLine(rule)
    if (emitted.has(line)) continue
    emitted.add(line)
    if (rule.position === 'before_match') beforeMatchLines.push(line)
    else prependLines.push(line)
  }
  return {
    prependLines,
    beforeMatchLines,
    totalLines: prependLines.length + beforeMatchLines.length,
  }
}
