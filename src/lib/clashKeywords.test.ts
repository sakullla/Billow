import { afterEach, describe, expect, it } from 'vitest'
import { outboundAliases, outboundKeyword, ruleKindLabel, ruleKindSearchText, rulePayloadLabel } from './clashKeywords'
import { applyLocale } from './i18n'
import { VISUAL_RULE_TYPES } from './types'

afterEach(() => applyLocale('zh-CN'))

describe('clash keywords', () => {
  it('maps every kernel spelling of a rule type to config syntax in both languages', () => {
    const cases: [string, string, string?][] = [
      ['DomainSuffix', 'DOMAIN-SUFFIX'], ['domain_suffix', 'DOMAIN-SUFFIX'], ['RuleSet', 'RULE-SET'],
      ['Match', 'MATCH'], ['FINAL', 'MATCH'], ['SubRules', 'SUB-RULE'], ['SUB-RULE', 'SUB-RULE'],
      ['IPCIDR', 'IP-CIDR', '10.0.0.0/8'], ['IPCIDR', 'IP-CIDR6', '2001:db8::/32'], ['IP-CIDR6', 'IP-CIDR6', '2001:db8::/32'],
      ['SrcIPCIDR', 'SRC-IP-CIDR', '2001:db8::/32'], ['GeoIP', 'GEOIP'], ['GeoSite', 'GEOSITE'], ['IPASN', 'IP-ASN'],
      ['ProcessNameWildcard', 'PROCESS-NAME-WILDCARD'], ['Uid', 'UID'], ['AND', 'AND'],
    ]
    for (const language of ['zh-CN', 'en'] as const) {
      applyLocale(language)
      for (const [kind, label, payload] of cases) expect(ruleKindLabel(kind, payload)).toBe(label)
    }
    for (const type of VISUAL_RULE_TYPES) expect(ruleKindLabel(type)).toBe(type)
  })

  it('keeps unknown types verbatim', () => {
    expect(ruleKindLabel('VendorThing')).toBe('VendorThing')
    expect(ruleKindLabel('')).toBe('')
    expect(ruleKindSearchText('constructor')).toContain('constructor')
    expect(outboundKeyword('Vless')).toBeNull()
    expect(outboundAliases('constructor')).toEqual([])
  })

  it('maps group types and built-in policies', () => {
    const cases = {
      Selector: 'select', URLTest: 'url-test', LoadBalance: 'load-balance', Fallback: 'fallback', Relay: 'relay', Smart: 'smart',
      Direct: 'DIRECT', Reject: 'REJECT', RejectDrop: 'REJECT-DROP', Pass: 'PASS',
    }
    for (const [type, label] of Object.entries(cases)) expect(outboundKeyword(type)).toBe(label)
  })

  it('searches by raw, config, compact and Chinese names', () => {
    for (const kind of ['DomainSuffix', 'DOMAIN-SUFFIX']) {
      const text = ruleKindSearchText(kind).toLowerCase()
      for (const term of ['domain-suffix', 'domainsuffix', '域名后缀']) expect(text).toContain(term)
    }
  })

  it('writes logic payloads in config syntax and leaves other payloads alone', () => {
    expect(rulePayloadLabel('AND', '((DomainSuffix,a.com) && (Network,tcp))')).toBe('((DOMAIN-SUFFIX,a.com),(NETWORK,tcp))')
    expect(rulePayloadLabel('NOT', '(!(IPCIDR,2001:db8::/32))')).toBe('((IP-CIDR6,2001:db8::/32))')
    expect(rulePayloadLabel('OR', '((AND,((Domain,a.com) && (DstPort,443))) || (GeoIP,cn))')).toBe('((AND,((DOMAIN,a.com),(DST-PORT,443))),(GEOIP,cn))')
    expect(rulePayloadLabel('OR', '((DOMAIN,a.com),(NETWORK,udp))')).toBe('((DOMAIN,a.com),(NETWORK,udp))')
    expect(rulePayloadLabel('DomainRegex', '(Domain,x)')).toBe('(Domain,x)')
  })
})
