import { describe, expect, it } from 'vitest'
import { locale } from './i18n'
import {
  autoTypeLabel,
  canPickNode,
  compareText,
  csvEscape,
  daysLeft,
  delayText,
  delayTone,
  effectiveGroupDelay,
  extractEndpointIp,
  formatBytes,
  formatDate,
  formatMbps,
  formatNumber,
  formatRelative,
  formatSpeed,
  formatSpeedCompact,
  groupStrategy,
  groupTypeLabel,
  hostOf,
  isInfoNode,
  listedGroups,
  parseSubscriptionInfo,
  redactSecretUrl,
  resolveChain,
  protocolLabel,
  protocolSearchTerms,
  smartDecisionLabel,
  splitNodePrefix,
  usagePercent,
} from './format'

describe('connection destination addresses', () => {
  it('only offers copy IP for an actual IPv4 or IPv6 address', () => {
    expect(extractEndpointIp(':443')).toBeNull()
    expect(extractEndpointIp('example.com:443')).toBeNull()
    expect(extractEndpointIp('300.0.0.1:443')).toBeNull()
    expect(extractEndpointIp('[2001:db8::1]:443')).toEqual({ ip: '2001:db8::1', v6: true })
  })
})

describe('node and group labels', () => {
  it('badges only automatic strategies, never plain select groups', () => {
    expect(autoTypeLabel({ group_type: 'select', kind: 'manual' })).toBe('')
    expect(autoTypeLabel({ group_type: 'url-test', kind: 'auto' })).toBe('url-test')
    expect(autoTypeLabel({ group_type: 'fallback', kind: 'auto' })).toBe('fallback')
    expect(autoTypeLabel({ group_type: 'Selector', kind: 'manual' })).toBe('')
    expect(groupTypeLabel({ group_type: 'Selector', kind: 'manual' })).toBe('select')
    expect(groupTypeLabel({ group_type: 'LoadBalance', kind: 'auto' })).toBe('load-balance')
  })

  it('splits a provider tag off the front of a node name', () => {
    expect(splitNodePrefix('【KLM】 🇭🇰 Hong Kong 01')).toEqual({ prefix: '【KLM】 ', rest: '🇭🇰 Hong Kong 01' })
    expect(splitNodePrefix('[LOCAL] dmit-us')).toEqual({ prefix: '[LOCAL] ', rest: 'dmit-us' })
    expect(splitNodePrefix('香港 01')).toEqual({ prefix: '', rest: '香港 01' })
    // A name that is only a tag stays whole.
    expect(splitNodePrefix('【公告】')).toEqual({ prefix: '', rest: '【公告】' })
  })
})

describe('format', () => {
  it('formats byte sizes with sensible precision', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1023)).toBe('1,023 B')
    expect(formatBytes(1536)).toBe('1.50 KB')
    expect(formatBytes(15 * 1024 * 1024)).toBe('15.0 MB')
    expect(formatBytes(200 * 1024 ** 3)).toBe('200 GB')
    expect(formatBytes(null)).toBe('—')
    expect(formatSpeed(2048)).toBe('2.00 KB/s')
  })

  it('formats numbers, dates and collation in the selected language', () => {
    const before = locale.value
    try {
      const noon = new Date(2026, 5, 15, 12, 0, 0).getTime() / 1000
      locale.value = 'zh-CN'
      expect(formatNumber(1234)).toBe('1,234')
      expect(formatDate(noon)).toContain('2026')
      expect(compareText('a', 'b')).toBeLessThan(0)
      locale.value = 'en'
      expect(formatNumber(1234)).toBe('1,234')
      expect(formatDate(noon)).toContain('2026')
      expect(compareText('node10', 'node2')).toBeGreaterThan(0)
    } finally {
      locale.value = before
    }
  })

  it('keeps compact sidebar speeds within six characters', () => {
    expect(formatSpeedCompact(0)).toBe('0B')
    expect(formatSpeedCompact(1023)).toBe('1023B')
    expect(formatSpeedCompact(803 * 1024)).toBe('803K')
    expect(formatSpeedCompact(34.6 * 1024)).toBe('34.6K')
    expect(formatSpeedCompact(1.28 * 1024 ** 2)).toBe('1.28M')
    expect(formatSpeedCompact(1023.9 * 1024)).toBe('1024K')
    expect(formatSpeedCompact(null)).toBe('—')
    for (const value of [0, 999, 1023, 1024, 99_999, 1_048_575, 5e8, 9.99e11]) {
      expect(formatSpeedCompact(value).length).toBeLessThanOrEqual(6)
    }
  })

  it('classifies delays and always labels a failure in words', () => {
    expect(delayTone(80, false)).toBe('good')
    expect(delayTone(500, false)).toBe('fair')
    expect(delayTone(1500, false)).toBe('poor')
    expect(delayTone(null, true)).toBe('fail')
    expect(delayTone(null, false)).toBe('none')
    expect(delayText(null, true)).toBe('超时')
    expect(delayText(120, false)).toBe('120 ms')
    expect(delayText(null, false)).toBe('')
  })

  it('describes relative times and expiry', () => {
    const now = Date.UTC(2026, 10, 15)
    expect(formatRelative(null, now)).toBe('从未')
    expect(formatRelative(now - 10_000, now)).toBe('刚刚')
    expect(formatRelative(now - 5 * 60_000, now)).toBe('5 分钟前')
    expect(formatRelative(now - 3 * 3_600_000, now)).toBe('3 小时前')
    expect(formatRelative(now - 2 * 86_400_000, now)).toBe('2 天前')
    expect(daysLeft(now / 1000 + 10 * 86400, now)).toBe(10)
    expect(daysLeft(now / 1000 - 86400, now)).toBeLessThan(0)
  })

  it('computes usage only when a positive total exists', () => {
    expect(usagePercent(50, 200)).toBe(25)
    expect(usagePercent(500, 200)).toBe(100)
    expect(usagePercent(10, 0)).toBeNull()
    expect(usagePercent(null, 100)).toBeNull()
  })

  it('labels protocols and hosts', () => {
    expect(protocolLabel('vless')).toBe('VLESS')
    expect(protocolLabel('URLTest')).toBe('url-test')
    expect(protocolLabel('RejectDrop')).toBe('REJECT-DROP')
    expect(protocolLabel('Direct')).toBe('DIRECT')
    expect(protocolSearchTerms('URLTest')).toContain('自动')
    expect(protocolLabel('custom')).toBe('custom')
    expect(protocolLabel('')).toBe('')
    expect(hostOf('https://sub.example.com/a?b=1')).toBe('sub.example.com')
    expect(hostOf('not a url')).toBe('not a url')
  })

  it('recognises subscription quota/expiry pseudo-nodes without catching real servers', () => {
    for (const name of [
      '【KLM】Traffic Reset：17 Days Left',
      '【KLM】Expire Date：2027/05/04',
      '【KLM】4.49 GB | 500 GB',
      '剩余流量：120.5 GB',
      '套餐到期：2026-12-31',
      '距离下次重置剩余：12 天',
    ]) {
      expect(isInfoNode(name)).toBe(true)
    }
    for (const name of ['【KLM】🇭🇰 Hong Kong 01', '香港 01 流量倍率 0.5', '【LOCAL】🇭🇰 香港|hyperpods->nnc', 'US 10Gbps']) {
      expect(isInfoNode(name)).toBe(false)
    }
  })

  it('describes automatic strategies and follows nested group picks', () => {
    expect(groupStrategy('fallback')?.ordered).toBe(true)
    expect(groupStrategy('URLTest')?.icon).toBe('url-test')
    expect(groupStrategy('LoadBalance')?.icon).toBe('load-balance')
    expect(groupStrategy('smart')?.icon).toBe('sparkles')
    expect(groupStrategy('select')).toBeNull()
    expect(protocolLabel('Shadowsocks')).toBe('SS')
    expect(protocolLabel('smart')).toBe('smart')

    const groups = [
      { name: '节点选择', now: '自动选择' },
      { name: '自动选择', now: '香港 01' },
      { name: 'A', now: 'B' },
      { name: 'B', now: 'A' },
    ]
    expect(resolveChain('节点选择', groups)).toEqual(['自动选择', '香港 01'])
    expect(resolveChain('A', groups)).toEqual(['B', 'A'])
    expect(resolveChain('Route', [
      { name: 'Route', now: 'Smart' },
      { name: 'Smart', now: 'Recent', group_type: 'smart' },
    ])).toEqual(['Smart'])
    expect(resolveChain('missing', groups)).toEqual([])
  })

  it('stops at a repeated exit when a chain dialer selects the original landing node', () => {
    const groups = [
      { name: 'Available', now: '自建落地' },
      { name: '自建落地', now: 'exit', nodes: [{ name: 'exit', dialer_proxy: '前置' }] },
      { name: '前置', now: 'exit' },
    ]
    expect(resolveChain('Available', groups)).toEqual(['自建落地', 'exit'])
    groups[2]!.now = 'relay'
    expect(resolveChain('Available', groups)).toEqual(['自建落地', 'relay', 'exit'])
  })

  it('explains Smart observations and preserves new controller codes', () => {
    expect(smartDecisionLabel('failed', 'phase')).toBe('连接失败')
    expect(smartDecisionLabel('unknown', 'phase')).toBe('观测阶段未知')
    expect(smartDecisionLabel('unknown', 'reason')).toBe('尚无足够样本')
    expect(smartDecisionLabel('probe', 'phase')).toBe('主动探测')
    expect(smartDecisionLabel('new-phase', 'phase')).toBe('new-phase')
  })

  it('lists only unhidden groups while chains still pass through hidden ones', () => {
    const groups = [
      { name: '漏网之鱼', now: '节点选择', hidden: false },
      { name: '节点选择', now: '香港 01', hidden: true },
      { name: '自动选择', now: '日本 01' },
    ]
    expect(listedGroups(groups).map((group) => group.name)).toEqual(['漏网之鱼', '自动选择'])
    expect(resolveChain('漏网之鱼', groups)).toEqual(['节点选择', '香港 01'])
  })

  it('lets select groups and fixable auto groups take a hand-picked node', () => {
    expect(canPickNode({ kind: 'manual' })).toBe(true)
    expect(canPickNode({ kind: 'auto', pinnable: true })).toBe(true)
    expect(canPickNode({ kind: 'auto', pinnable: false })).toBe(false)
    expect(canPickNode({ kind: 'auto' })).toBe(false)
  })
})

describe('parseSubscriptionInfo', () => {
  it('reads an airport quota pair, expiry and reset countdown', () => {
    const info = parseSubscriptionInfo(['Traffic Reset: 12 Days Left', 'Expire Date: 2027/05/04', '16.47 GB | 500 GB'])
    expect(info.usage).toMatchObject({ used: '16.47 GB', total: '500 GB' })
    expect(info.usage!.percent).toBeCloseTo(3.294, 2)
    expect(info.expire).toMatchObject({ value: '2027/05/04', source: 'Expire Date: 2027/05/04' })
    expect(info.resetDays).toMatchObject({ value: 12 })
    expect(info.others).toEqual([])
  })

  it('converts mixed units and clamps the percentage', () => {
    expect(parseSubscriptionInfo(['512 MB / 1 GB']).usage!.percent).toBeCloseTo(50, 5)
    expect(parseSubscriptionInfo(['2 TB | 1 TB']).usage!.percent).toBe(100)
    expect(parseSubscriptionInfo(['1 GiB / 4 GiB']).usage).toMatchObject({ used: '1 GiB', total: '4 GiB', percent: 25 })
  })

  it('reads Chinese labels and combines separate used / total lines', () => {
    const info = parseSubscriptionInfo(['剩余流量：120 GB', '套餐到期：2026-12-31', '距离下次重置剩余：5 天', '已用流量：30 GB', '总流量：200 GB'])
    expect(info.remaining).toMatchObject({ value: '120 GB' })
    expect(info.expire).toMatchObject({ value: '2026-12-31' })
    expect(info.resetDays).toMatchObject({ value: 5 })
    expect(info.usage).toMatchObject({ used: '30 GB', total: '200 GB', percent: 15 })
    expect(info.others).toEqual([])
  })

  it('never turns a reset date, a combined line or a partial match into a wrong value', () => {
    const lines = [
      '流量重置日：每月 1 日',
      '重置时间：2026年12月1日',
      '每月 15 日重置',
      '剩余流量：120 GB 到期：2026-12-31',
      '距离到期还有 30 天',
      'Expire: 永久',
    ]
    const info = parseSubscriptionInfo(lines)
    expect(info.resetDays).toBeNull()
    expect(info.expire).toBeNull()
    expect(info.remaining).toBeNull()
    expect(info.others).toEqual(lines)
  })

  it('reads grouped thousands and the common countdown shapes', () => {
    expect(parseSubscriptionInfo(['剩余流量：1,024 GB']).remaining).toMatchObject({ value: '1,024 GB' })
    expect(parseSubscriptionInfo(['1,024 GB | 2,048 GB']).usage).toMatchObject({ used: '1,024 GB', percent: 50 })
    expect(parseSubscriptionInfo(['16.47GB|500GB']).usage).toMatchObject({ used: '16.47 GB', total: '500 GB' })
    expect(parseSubscriptionInfo(['Traffic Reset：17 Days Left']).resetDays).toMatchObject({ value: 17 })
    expect(parseSubscriptionInfo(['Resets in 3 days']).resetDays).toMatchObject({ value: 3 })
    expect(parseSubscriptionInfo(['重置剩余：9 天']).resetDays).toMatchObject({ value: 9 })
    expect(parseSubscriptionInfo(['到期时间：2026-12-31 23:59:59']).expire).toMatchObject({ value: '2026-12-31 23:59:59' })
  })

  it('keeps anything it cannot read verbatim', () => {
    const info = parseSubscriptionInfo(['官网：example.com', '已用流量：30 GB', 'Days Left: 30'])
    expect(info.usage).toBeNull()
    expect(info.others).toEqual(['官网：example.com', 'Days Left: 30', '已用流量：30 GB'])
  })

  it('suppresses fake timeout delay state when a group currently points to a subscription info node', () => {
    const infoGroup = {
      name: 'klm',
      group_type: 'select',
      kind: 'manual' as const,
      now: '【KLM】 Traffic Reset: 10 Days Left',
      sort: 'default',
      icon: null,
      nodes: [
        {
          name: '【KLM】 Traffic Reset: 10 Days Left',
          node_type: 'ss',
          tags: [],
          delay_ms: null,
          failed: true,
          selected: true,
        },
        {
          name: '【KLM】 HK 01',
          node_type: 'ss',
          tags: ['UDP'],
          delay_ms: 88,
          failed: false,
          selected: false,
        },
      ],
    }
    expect(effectiveGroupDelay(infoGroup, [infoGroup])).toEqual({
      delay: null,
      failed: false,
      target: '',
    })
  })

  it('uses a measured nested group entry before the chained exit delay', () => {
    const node = (name: string, delay_ms: number | null, extra: Record<string, unknown> = {}) => ({
      name,
      node_type: 'ss',
      tags: [],
      delay_ms,
      failed: delay_ms == null && extra.failed === true,
      selected: false,
      ...extra,
    })
    const landing = {
      name: '自建落地',
      group_type: 'select',
      kind: 'manual' as const,
      now: '香港|nnr',
      sort: 'default',
      icon: null,
      nodes: [
        node('香港|nnr', 305, { dialer_proxy: '【KLM】 HK Hong Kong 01', selected: true }),
      ],
    }
    const available = {
      name: 'Available',
      group_type: 'select',
      kind: 'manual' as const,
      now: '自建落地',
      sort: 'default',
      icon: null,
      nodes: [node('自建落地', 48, { selected: true })],
    }

    expect(effectiveGroupDelay(available, [available, landing])).toEqual({
      delay: 48,
      failed: false,
      target: '香港|nnr',
    })

    const untestedAvailable = {
      ...available,
      nodes: [node('自建落地', null, { selected: true })],
    }
    expect(effectiveGroupDelay(untestedAvailable, [untestedAvailable, landing])).toEqual({
      delay: 305,
      failed: false,
      target: '香港|nnr',
    })
  })
})

describe('T7 format helpers (formatMbps, redactSecretUrl, csvEscape)', () => {
  it('formats bytes/sec as Mbps with sensible precision', () => {
    expect(formatMbps(null)).toBe('—')
    expect(formatMbps(-1)).toBe('—')
    expect(formatMbps(0)).toBe('0.00 Mbps')
    expect(formatMbps(1_250_000)).toBe('10.0 Mbps')
    expect(formatMbps(12_500_000)).toBe('100 Mbps')
    expect(formatMbps(125_000)).toBe('1.00 Mbps')
  })

  it('redacts query tokens and embedded credentials from URLs and share URIs', () => {
    expect(redactSecretUrl('https://sub.example.com/api/v1/subscribe?token=secret123&flag=1')).toBe(
      'https://sub.example.com/api/v1/subscribe?•••',
    )
    expect(redactSecretUrl('http://alice:supersecret@proxy.example.com:8080')).toBe(
      'http://•••@proxy.example.com:8080',
    )
    expect(redactSecretUrl('vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=tls#HK%2001')).toBe(
      'vless://•••@hk.example.com:443#HK 01',
    )
    expect(redactSecretUrl('billow://install-config?url=https://sub.example.com?token=abc')).toBe(
      'billow://install-config?•••',
    )
    expect(redactSecretUrl('')).toBe('')
  })

  it('redacts opaque base64 node schemes, malformed percent hashes, and unparseable URIs without leaking secrets', () => {
    const vmessPayload = 'eyJ2IjoiMiIsInBzIjoiSEsgMDEiLCJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1In0='
    const vmessRedacted = redactSecretUrl(`vmess://${vmessPayload}`)
    expect(vmessRedacted).toBe('vmess://•••')
    expect(vmessRedacted).not.toContain('eyJ2')
    expect(redactSecretUrl(`vmess://${vmessPayload}#HK%2001`)).toBe('vmess://•••#HK 01')

    const legacySsPayload = 'YWVzLTI1Ni1nY206c2VjcmV0cGFzc0AxLjIuMy40OjgzODg='
    const legacySsRedacted = redactSecretUrl(`ss://${legacySsPayload}#HK%20Legacy`)
    expect(legacySsRedacted).toBe('ss://•••#HK Legacy')
    expect(legacySsRedacted).not.toContain('YWVz')
    expect(redactSecretUrl(`ss://${legacySsPayload}`)).toBe('ss://•••')

    // SIP002 ss:// with userinfo@host keeps host while masking credentials.
    expect(redactSecretUrl('ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#HK%2002')).toBe(
      'ss://•••@1.2.3.4:8388#HK 02',
    )

    const ssrPayload = 'MS4yLjMuNDo4Mzg4Om9yaWdpbjphZXMtMjU2LWNmYjpwbGFpbjpjMlZqY21WMA=='
    const ssrRedacted = redactSecretUrl(`ssr://${ssrPayload}`)
    expect(ssrRedacted).toBe('ssr://•••')
    expect(ssrRedacted).not.toContain('MS4y')

    // Malformed percent-encoding in hash must not throw into fallback or leak UUID/password.
    const badHash = redactSecretUrl('vless://secret-uuid-12345678@hk.example.com:443?security=tls#HK%ZZ')
    expect(badHash).toBe('vless://•••@hk.example.com:443#HK%ZZ')
    expect(badHash).not.toContain('secret')

    // Unparseable credential URIs entering catch must never expose raw credential prefixes or suffixes.
    const broken = redactSecretUrl('vless://secret-uuid-987654321@bad host:99999#HK')
    expect(broken).toBe('vless://•••')
    expect(broken).not.toContain('secret')
    expect(broken).not.toContain('99999')

    expect(redactSecretUrl('raw-opaque-secret-token-value-123456')).toBe('•••')
  })

  it('escapes CSV values and neutralizes spreadsheet formula injection', () => {
    expect(csvEscape('example.com')).toBe('example.com')
    expect(csvEscape('a,b"c')).toBe('"a,b""c"')
    expect(csvEscape('=SUM(A1:A2)')).toBe("'=SUM(A1:A2)")
    expect(csvEscape('+cmd|calc')).toBe("'+cmd|calc")
    expect(csvEscape('-1+1')).toBe("'-1+1")
    expect(csvEscape('@evil')).toBe("'@evil")
    expect(csvEscape(null)).toBe('')
  })
})
