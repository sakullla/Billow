import { afterEach, describe, expect, it } from 'vitest'
import { createDemoBackend } from './demo'
import { applyLocale } from './i18n'
import { VISUAL_RULE_TYPES, type VisualRule } from './types'
import {
  analyzeVisualRuleInput,
  buildLocalVisualRulesPreview,
  getVisualRuleGroups,
  getVisualRulePolicyTone,
  getVisualRuleTypeLabel,
  ruleKindLabel,
  getVisualRuleTypeMeta,
  parseBatchVisualRules,
  prepareVisualRuleCandidate,
  splitVisualRulesPreview,
  VISUAL_RULE_MAX_NOTE_LENGTH,
} from './visualRules'

afterEach(() => {
  applyLocale('zh-CN')
})

describe('ruleKindLabel', () => {
  it('names kernel rule kinds regardless of spelling and keeps unknown kinds verbatim', () => {
    for (const kind of ['DomainSuffix', 'DOMAIN-SUFFIX', 'domain_suffix']) expect(ruleKindLabel(kind)).toBe('域名后缀')
    expect(ruleKindLabel('GeoIP')).toBe('地区 GeoIP')
    expect(ruleKindLabel('IPCIDR')).toBe('IP 网段')
    expect(ruleKindLabel('Match')).toBe('兜底规则')
    expect(ruleKindLabel('AND')).toBe('AND')
  })
})

describe('visualRules metadata & grouping', () => {
  it('covers all 16 VisualRuleType values across scenario groups with localized labels', () => {
    const groups = getVisualRuleGroups()
    expect(groups.map((g) => g.id)).toEqual(['domain', 'ip_geo', 'app_net', 'ruleset'])

    const allTypes = groups.flatMap((g) => g.types.map((t) => t.type))
    expect(allTypes).toHaveLength(VISUAL_RULE_TYPES.length)
    expect(new Set(allTypes)).toEqual(new Set(VISUAL_RULE_TYPES))

    // Chinese labels
    expect(getVisualRuleTypeLabel('DOMAIN-SUFFIX')).toBe('域名后缀')
    expect(getVisualRuleTypeLabel('IP-CIDR')).toBe('IPv4 网段')
    expect(getVisualRuleTypeLabel('PROCESS-NAME')).toBe('应用进程名')
    expect(getVisualRuleTypeLabel('RULE-SET')).toBe('规则集引用')

    // English labels contain zero CJK
    applyLocale('en')
    for (const group of getVisualRuleGroups()) {
      expect(group.label).not.toMatch(/[\u3400-\u9fff]/)
      for (const meta of group.types) {
        expect(meta.label).not.toMatch(/[\u3400-\u9fff]/)
        expect(meta.description).not.toMatch(/[\u3400-\u9fff]/)
      }
    }
    expect(getVisualRuleTypeMeta('DOMAIN-SUFFIX').label).toBe('Domain suffix')
  })

  it('computes semantic policy tones cleanly', () => {
    expect(getVisualRulePolicyTone('DIRECT')).toBe('direct')
    expect(getVisualRulePolicyTone('REJECT')).toBe('reject')
    expect(getVisualRulePolicyTone('REJECT-DROP')).toBe('reject')
    expect(getVisualRulePolicyTone('PASS')).toBe('neutral')
    expect(getVisualRulePolicyTone('节点选择')).toBe('proxy')
    expect(getVisualRulePolicyTone('MissingGroup', true)).toBe('warn')
  })
})

describe('analyzeVisualRuleInput smart normalization & suggestions', () => {
  it('extracts hostnames and IP hosts from pasted URLs', () => {
    const domainUrl = analyzeVisualRuleInput('DOMAIN-SUFFIX', 'https://api.openai.com/v1/chat?model=gpt')
    expect(domainUrl).toMatchObject({
      kind: 'url',
      suggestedType: 'DOMAIN-SUFFIX',
      suggestedValue: 'api.openai.com',
    })

    const ipv4Url = analyzeVisualRuleInput('DOMAIN-SUFFIX', 'http://192.168.1.5:8080/status')
    expect(ipv4Url).toMatchObject({
      kind: 'url',
      suggestedType: 'IP-CIDR',
      suggestedValue: '192.168.1.5/32',
      suggestedNoResolve: true,
    })

    const ipv6Url = analyzeVisualRuleInput('DOMAIN', 'https://[2001:db8::1]:443/api')
    expect(ipv6Url).toMatchObject({
      kind: 'url',
      suggestedType: 'IP-CIDR6',
      suggestedValue: '2001:db8::1/128',
      suggestedNoResolve: true,
    })
  })

  it('suggests IP-CIDR, IP-CIDR6, IP-ASN, wildcard, and standard rule line splits', () => {
    expect(analyzeVisualRuleInput('DOMAIN-SUFFIX', '192.168.1.10')).toMatchObject({
      kind: 'ipv4',
      suggestedType: 'IP-CIDR',
      suggestedValue: '192.168.1.10/32',
      suggestedNoResolve: true,
    })

    expect(analyzeVisualRuleInput('IP-CIDR', '10.0.0.1')).toMatchObject({
      kind: 'ipv4',
      suggestedType: 'IP-CIDR',
      suggestedValue: '10.0.0.1/32',
    })

    expect(analyzeVisualRuleInput('DOMAIN-SUFFIX', '2001:db8::/32')).toMatchObject({
      kind: 'ipv6',
      suggestedType: 'IP-CIDR6',
      suggestedValue: '2001:db8::/32',
    })

    expect(analyzeVisualRuleInput('DOMAIN-SUFFIX', 'AS13335')).toMatchObject({
      kind: 'asn',
      suggestedType: 'IP-ASN',
      suggestedValue: '13335',
    })

    expect(analyzeVisualRuleInput('IP-ASN', 'as15169')).toMatchObject({
      kind: 'asn',
      suggestedType: 'IP-ASN',
      suggestedValue: '15169',
    })

    expect(analyzeVisualRuleInput('DOMAIN-SUFFIX', '*.example.com')).toMatchObject({
      kind: 'wildcard',
      suggestedType: 'DOMAIN-SUFFIX',
      suggestedValue: 'example.com',
    })

    expect(analyzeVisualRuleInput('DOMAIN', '*.example.com')).toMatchObject({
      kind: 'wildcard',
      suggestedType: 'DOMAIN-WILDCARD',
      suggestedValue: '*.example.com',
    })

    expect(analyzeVisualRuleInput('DOMAIN-SUFFIX', '- DOMAIN-KEYWORD,adservice,REJECT')).toMatchObject({
      kind: 'standard-line',
      suggestedType: 'DOMAIN-KEYWORD',
      suggestedValue: 'adservice',
      suggestedPolicy: 'REJECT',
    })

    expect(analyzeVisualRuleInput('DOMAIN-SUFFIX', 'openai.com')).toBeNull()
  })
})

describe('prepareVisualRuleCandidate backend-aligned validation', () => {
  it('normalizes valid URLs, bare IPs, ASNs, ports, and builtin policies', () => {
    const urlRule = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'https://OpenAI.com/v1',
        policy: 'direct',
        no_resolve: true,
        note: '  AI\u0007 note  ',
      },
      [],
    )
    expect(urlRule.error).toBeUndefined()
    expect(urlRule.rule).toMatchObject({
      rule_type: 'DOMAIN-SUFFIX',
      value: 'openai.com',
      policy: 'DIRECT',
      no_resolve: false,
      note: 'AI note',
      position: 'prepend',
    })

    const ipRule = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'IP-CIDR',
        value: '192.168.1.9',
        policy: 'DIRECT',
        no_resolve: true,
        note: '',
      },
      [],
    )
    expect(ipRule.rule?.value).toBe('192.168.1.9/32')

    const asnRule = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'IP-ASN',
        value: 'AS13335',
        policy: 'DIRECT',
        no_resolve: true,
        note: '',
      },
      [],
    )
    expect(asnRule.rule?.value).toBe('13335')

    const portRule = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DST-PORT',
        value: '80 / 443 / 8000-8080',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
      },
      [],
    )
    expect(portRule.rule?.value).toBe('80/443/8000-8080')
  })

  it('enforces the backend-aligned 120-char note limit and rejects malformed inputs and same-scope duplicates', () => {
    const exact120 = '注'.repeat(VISUAL_RULE_MAX_NOTE_LENGTH)
    const okNote = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'example.com',
        policy: 'DIRECT',
        no_resolve: false,
        note: exact120,
      },
      [],
    )
    expect(okNote.error).toBeUndefined()
    expect(Array.from(okNote.rule!.note)).toHaveLength(120)

    const over120 = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'example.com',
        policy: 'DIRECT',
        no_resolve: false,
        note: `${exact120}超`,
      },
      [],
    )
    expect(over120.error).toMatchObject({ field: 'note' })

    expect(
      prepareVisualRuleCandidate(
        {
          enabled: true,
          scope: { kind: 'global' },
          rule_type: 'IP-CIDR',
          value: 'not-a-cidr',
          policy: 'DIRECT',
          no_resolve: true,
          note: '',
        },
        [],
      ).error?.message,
    ).toContain('IP-CIDR')

    expect(
      prepareVisualRuleCandidate(
        {
          enabled: true,
          scope: { kind: 'global' },
          rule_type: 'DOMAIN-REGEX',
          value: '[unclosed',
          policy: 'DIRECT',
          no_resolve: false,
          note: '',
        },
        [],
      ).error?.message,
    ).toContain('无效的正则表达式')

    const existing: VisualRule[] = [
      {
        id: 'vr1',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'example.com',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
    ]
    const dup = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'EXAMPLE.COM',
        policy: 'REJECT',
        no_resolve: false,
        note: '',
      },
      existing,
    )
    expect(dup.error?.field).toBe('value')

    // Different scope is allowed
    const profileScoped = prepareVisualRuleCandidate(
      {
        enabled: true,
        scope: { kind: 'profile', profile_id: 'p1' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'example.com',
        policy: 'REJECT',
        no_resolve: false,
        note: '',
      },
      existing,
    )
    expect(profileScoped.error).toBeUndefined()
  })
})

describe('parseBatchVisualRules multi-line import', () => {
  it('parses domains, URLs, IP/CIDR, ASN, wildcards, and standard rules while reporting duplicates and invalid lines', () => {
    const existing: VisualRule[] = [
      {
        id: 'vr1',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'existing.example.com',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
    ]

    const input = [
      '# comment line',
      '',
      'openai.com',
      'https://claude.ai/chat?tab=1',
      '192.168.0.0/16',
      '8.8.8.8',
      '2001:db8::/32',
      'AS13335',
      '*.cdn.example.net',
      '- DOMAIN-KEYWORD,adservice,REJECT',
      'IP-CIDR,1.1.1.0/24,DIRECT,no-resolve',
      'existing.example.com',
      'openai.com',
      'MATCH,DIRECT',
      'not a valid rule line',
      'IP-CIDR,999.999.0.0/16,DIRECT',
    ].join('\n')

    const parsed = parseBatchVisualRules(input, {
      defaultPolicy: '节点选择',
      scope: { kind: 'global' },
      position: 'before_match',
      existingRules: existing,
    })

    expect(parsed.items.map((i) => [i.rule.rule_type, i.rule.value, i.rule.policy, i.rule.no_resolve, i.rule.position])).toEqual([
      ['DOMAIN-SUFFIX', 'openai.com', '节点选择', false, 'before_match'],
      ['DOMAIN-SUFFIX', 'claude.ai', '节点选择', false, 'before_match'],
      ['IP-CIDR', '192.168.0.0/16', '节点选择', true, 'before_match'],
      ['IP-CIDR', '8.8.8.8/32', '节点选择', true, 'before_match'],
      ['IP-CIDR6', '2001:db8::/32', '节点选择', true, 'before_match'],
      ['IP-ASN', '13335', '节点选择', true, 'before_match'],
      ['DOMAIN-WILDCARD', '*.cdn.example.net', '节点选择', false, 'before_match'],
      ['DOMAIN-KEYWORD', 'adservice', 'REJECT', false, 'before_match'],
      ['IP-CIDR', '1.1.1.0/24', 'DIRECT', true, 'before_match'],
    ])

    expect(parsed.duplicates).toHaveLength(2)
    expect(parsed.duplicates.map((d) => d.lineNumber)).toEqual([12, 13])
    expect(parsed.invalid).toHaveLength(3)
    expect(parsed.invalid.map((inv) => inv.lineNumber)).toEqual([14, 15, 16])
  })
})

describe('preview splitting & profile-before-global ordering', () => {
  it('splits backend preview into prepend and before_match sections and matches demo backend ordering', async () => {
    const backend = createDemoBackend()
    const rules: VisualRule[] = [
      {
        id: 'g1',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'global-first.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
      {
        id: 'p1-bm',
        enabled: true,
        scope: { kind: 'profile', profile_id: 'p1' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'profile-fallback.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'before_match',
      },
      {
        id: 'p1-pre',
        enabled: true,
        scope: { kind: 'profile', profile_id: 'p1' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'profile-first.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'prepend',
      },
      {
        id: 'g-bm',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'global-fallback.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
        position: 'before_match',
      },
    ]

    const demoPreview = await backend.previewVisualRules('p1', rules)
    expect(demoPreview.lines).toEqual([
      'DOMAIN-SUFFIX,profile-fallback.example,DIRECT',
      'DOMAIN-SUFFIX,profile-first.example,DIRECT',
      'DOMAIN-SUFFIX,global-first.example,DIRECT',
      'DOMAIN-SUFFIX,global-fallback.example,DIRECT',
    ])
    expect(demoPreview.before_match_lines).toEqual([
      'DOMAIN-SUFFIX,profile-fallback.example,DIRECT',
      'DOMAIN-SUFFIX,global-fallback.example,DIRECT',
    ])

    const split = splitVisualRulesPreview(demoPreview)
    expect(split.prependLines).toEqual([
      'DOMAIN-SUFFIX,profile-first.example,DIRECT',
      'DOMAIN-SUFFIX,global-first.example,DIRECT',
    ])
    expect(split.beforeMatchLines).toEqual([
      'DOMAIN-SUFFIX,profile-fallback.example,DIRECT',
      'DOMAIN-SUFFIX,global-fallback.example,DIRECT',
    ])

    const local = buildLocalVisualRulesPreview(rules, 'p1')
    expect(local).toEqual(split)
  })
})
