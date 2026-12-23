/**
 * Clash config keywords (rule types, built-in policies, proxy group types).
 * The UI always shows the config spelling, whatever the kernel reports; the
 * aliases below exist only so searches by the former names keep working.
 */
import { normalizeRuleKind } from './rule-keys'

/** Config spelling → search aliases. */
const RULE_TYPES: Record<string, readonly string[]> = {
  DOMAIN: ['完整域名', '精确域名', 'Exact domain'],
  'DOMAIN-SUFFIX': ['域名后缀', 'Domain suffix'],
  'DOMAIN-KEYWORD': ['域名关键词', 'Domain keyword'],
  'DOMAIN-WILDCARD': ['域名通配符', 'Domain wildcard'],
  'DOMAIN-REGEX': ['域名正则', 'Domain regex'],
  GEOSITE: ['站点 GeoSite', 'GeoSite category'],
  GEOIP: ['地区 GeoIP', 'GeoIP region'],
  'SRC-GEOIP': ['来源地区', 'Source GeoIP'],
  'IP-ASN': ['自治系统 ASN'],
  'SRC-IP-ASN': ['来源自治系统', 'Source ASN'],
  'IP-CIDR': ['IPv4 网段', 'IP 网段', 'IPv4 CIDR', 'IP range'],
  'IP-CIDR6': ['IPv6 网段', 'IP 网段', 'IPv6 CIDR', 'IP range'],
  'SRC-IP-CIDR': ['来源 IP 网段', 'Source IP CIDR'],
  'IP-SUFFIX': ['IP 后缀'],
  'SRC-IP-SUFFIX': ['来源 IP 后缀', 'Source IP suffix'],
  'SRC-PORT': ['来源端口', 'Source port'],
  'DST-PORT': ['目标端口', 'Destination port'],
  'IN-PORT': ['入站端口', 'Inbound port'],
  'IN-TYPE': ['入站类型', 'Inbound type'],
  'IN-USER': ['入站用户', 'Inbound user'],
  'IN-NAME': ['入站名称', 'Inbound name'],
  'REMATCH-NAME': [],
  'PROCESS-NAME': ['应用进程名', 'Process name'],
  'PROCESS-PATH': ['应用路径', 'Process path'],
  'PROCESS-NAME-REGEX': ['进程名正则'],
  'PROCESS-PATH-REGEX': ['进程路径正则'],
  'PROCESS-NAME-WILDCARD': ['进程名通配符'],
  'PROCESS-PATH-WILDCARD': ['进程路径通配符'],
  UID: ['用户 ID'],
  NETWORK: ['传输协议', 'Transport'],
  DSCP: [],
  'RULE-SET': ['规则集引用', 'Rule set'],
  'SUB-RULE': ['子规则'],
  AND: ['逻辑与'],
  OR: ['逻辑或'],
  NOT: ['逻辑非'],
  MATCH: ['兜底规则', 'Catch-all'],
}

/** Outbound types that are config keywords rather than node protocols. */
const OUTBOUND_TYPES: Record<string, readonly string[]> = {
  DIRECT: ['直连', 'Direct'],
  REJECT: ['拒绝', '拦截', 'Reject'],
  'REJECT-DROP': ['静默丢弃'],
  PASS: ['跳过匹配'],
  'PASS-RULE': [],
  COMPATIBLE: [],
  select: ['手选', 'Manual'],
  'url-test': ['自动', 'Auto'],
  fallback: ['故障转移'],
  'load-balance': ['负载均衡', 'Load balance'],
  relay: ['链式', 'Chained'],
  smart: ['智能'],
}

const byKey = (table: Record<string, readonly string[]>) =>
  new Map(Object.keys(table).map((name) => [normalizeRuleKind(name), name]))

const RULE_KEYS = byKey(RULE_TYPES).set('subrules', 'SUB-RULE').set('final', 'MATCH')
const OUTBOUND_KEYS = byKey(OUTBOUND_TYPES).set('selector', 'select')

/**
 * Config spelling of a rule type (`DomainSuffix` → `DOMAIN-SUFFIX`); unknown
 * types stay verbatim. Kernels report IPv6 ranges as `IPCIDR` too, so the
 * payload decides between `IP-CIDR` and `IP-CIDR6`.
 */
export function ruleKindLabel(kind: string, payload = ''): string {
  const name = RULE_KEYS.get(normalizeRuleKind(kind)) ?? kind
  return name === 'IP-CIDR' && payload.includes(':') ? 'IP-CIDR6' : name
}

/** Everything a rule type can be searched by: raw, config and compact spelling, plus aliases. */
export function ruleKindSearchText(kind: string, payload = ''): string {
  const name = ruleKindLabel(kind, payload)
  return [kind, name, normalizeRuleKind(name), ...(Object.hasOwn(RULE_TYPES, name) ? RULE_TYPES[name]! : [])].join(' ')
}

/**
 * Logic rules carry nested rules in the kernel's own notation, e.g.
 * `((DomainSuffix,a.com) && (Network,tcp))` or `(!(Domain,a.com))`; config
 * syntax is `((DOMAIN-SUFFIX,a.com),(NETWORK,tcp))` and `((DOMAIN,a.com))`.
 */
export function rulePayloadLabel(kind: string, payload: string): string {
  if (!['AND', 'OR', 'NOT'].includes(ruleKindLabel(kind))) return payload
  return payload
    .replace(/\(!\(/g, '((')
    .replace(/\)\s*(?:&&|\|\|)\s*\(/g, '),(')
    .replace(/\(([A-Za-z][A-Za-z0-9-]*),([^(),]*)/g, (_, type: string, value: string) => `(${ruleKindLabel(type, value)},${value}`)
}

/** Config spelling of a built-in policy or proxy group type; null for node protocols and unknown types. */
export function outboundKeyword(type: string): string | null {
  return OUTBOUND_KEYS.get(normalizeRuleKind(type)) ?? null
}

/** Search-only names of a built-in policy or proxy group type. */
export function outboundAliases(type: string): readonly string[] {
  return OUTBOUND_TYPES[outboundKeyword(type) ?? ''] ?? []
}
