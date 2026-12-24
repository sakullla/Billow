import { describe, expect, it } from 'vitest'
import { emptySnapshot, type ConnectionRow, type NodeGroup, type RuleMatchResult, type Snapshot } from './types'
import {
  assess,
  connectionsOf,
  dnsFinding,
  resolveOutbound,
  routeFacts,
  serviceFinding,
  type CheckId,
  type CheckResult,
  type CheckStatus,
  type Findings,
} from './troubleshooting'

const snap: Snapshot = { ...emptySnapshot(), connected: true, kernel_running: true, system_proxy: true, mode: 'rule' }
const good: Findings = { dns: 'ok', addresses: ['192.0.2.1'], exit: 'ok', exitIp: '192.0.2.9', services: 'ok', serviceTotal: 9, serviceIssues: [] }

function judge(live: Partial<Snapshot> = {}, findings: Findings = {}, extra: Partial<Parameters<typeof assess>[0]> = {}) {
  const report = assess({
    snap: { ...snap, ...live }, isIos: false, server: false, filtered: false, findings, domain: '', running: null, stale: false, ...extra,
  })
  return { ...report, item: (id: CheckId) => report.items.find((row) => row.id === id)! }
}

function connection(host: string, over: Partial<ConnectionRow> = {}): ConnectionRow {
  return {
    id: host, host, outbound: '', network: 'tcp', conn_type: '', destination: '', source: '', process: '',
    rule: 'DomainSuffix', rule_payload: 'secret.test', chains: ['Tokyo', 'Proxy'], upload: 0, download: 0, start: '2026-01-01T00:00:00Z', ...over,
  }
}

const catalog = [
  { name: 'Proxy', kind: 'manual', now: 'Auto', nodes: [] },
  { name: 'Auto', kind: 'auto', now: 'Tokyo', nodes: [] },
  { name: 'Loop', kind: 'manual', now: 'Loop', nodes: [] },
] as unknown as NodeGroup[]

const match = (proxy: string, uncertain = 0) => ({
  matched: { row_index: 0, rule_key: null, kind: 'DomainSuffix', payload: 'secret.test', proxy, sub_rule: null },
  preceding_uncertain: Array(uncertain).fill({}),
} as unknown as RuleMatchResult)

describe('troubleshooting evidence', () => {
  it('judges kernel and takeover from the live state alone', () => {
    expect(judge().item('takeover').status).toBe('ok')
    expect(judge().conclusion.status).toBe('todo')
    const bare = judge({ system_proxy: false, tun_wanted: true })
    expect(bare.item('takeover')).toMatchObject({ status: 'fail', fix: 'tun' })
    expect(bare.items[0]!.id).toBe('takeover')
    expect(judge({ kernel_running: false, connected: false }).item('kernel')).toMatchObject({ status: 'fail', fix: 'logs' })
    expect(judge({ platform: 'android', vpn: true }).item('takeover').text).toBe('VPN 已连接')
    expect(judge({ packet_session_state: 'unknown' }).conclusion.status).toBe('unknown')
    // The web panel's host takes nothing over by design.
    expect(judge({ system_proxy: false }, {}, { server: true }).item('takeover').status).toBe('ok')
  })

  it('does not read an empty, filtered or unavailable connection list as a fault', () => {
    const live = { connection_total: 5 }
    expect(judge(live).item('records')).toMatchObject({ status: 'ok', text: '内核报告 5 个活动连接' })
    for (const [state, extra] of [
      [{ connection_total: 0 }, {}],
      [live, { filtered: true }],
      [{ ...live, settings: { ...snap.settings, log_level: 'silent' } }, {}],
      [{ ...live, connections_error: 'unsupported' }, {}],
      [{ ...live, packet_controller_ready: false }, {}],
    ] as const) {
      expect(judge(state as Partial<Snapshot>, {}, extra).item('records').status).toBe('unknown')
    }
  })

  it('tells DNS refusal, missing names, missing records and failed services apart', () => {
    const answer = { name: 'example.test', qtype: 'A', status: 0, answers: [], error: null, elapsed_ms: 8 }
    expect(dnsFinding(answer)).toBe('empty')
    expect(dnsFinding({ ...answer, error: '没有找到 A 记录' })).toBe('empty')
    expect(dnsFinding({ ...answer, status: 3 })).toBe('missing')
    expect(dnsFinding({ ...answer, status: 5 })).toBe('failed')
    expect(dnsFinding({ ...answer, status: null, error: 'timeout' })).toBe('failed')
    expect(dnsFinding({ ...answer, answers: [{ type: 'A', value: '192.0.2.1', ttl: 60 }] })).toBe('ok')
    expect(serviceFinding([])).toBe('unknown')
    const row = (status: 'available' | 'failed', reason: string | null) => ({ id: 'a', name: 'a', region: null, elapsed_ms: 0, status, reason })
    expect(serviceFinding([row('failed', 'cancelled')])).toBe('cancelled')
    expect(serviceFinding([row('available', null), row('failed', 'cancelled')])).toBe('cancelled')
    expect(serviceFinding([row('failed', 'timeout'), row('failed', 'cancelled')])).toBe('partial')
    expect(serviceFinding([{ id: 'a', name: 'a', region: null, elapsed_ms: 0, status: 'failed', reason: 'timeout' }])).toBe('failed')
  })
})

describe('troubleshooting conclusion', () => {
  it('names the cause before its consequences', () => {
    expect(judge({}, { ...good, dns: 'failed', exit: 'failed', services: 'failed' }).conclusion.text).toContain('当前节点不可用')
    expect(judge({}, { ...good, dns: 'failed' }).conclusion.text).toContain('DNS 设置')
    expect(judge({}, { ...good, services: 'failed' }).conclusion.text).toContain('更换节点')
    expect(judge({ kernel_running: false }, { ...good, exit: 'failed' }).conclusion.text).toContain('内核未运行')
    expect(judge({ mode: 'direct' }, good).conclusion.text).toContain('直连模式')
    expect(judge({ tun: true }, good).conclusion).toMatchObject({ status: 'ok', text: '未发现问题' })
  })

  it('says so when the evidence is incomplete or outdated', () => {
    expect(judge({}, { ...good, exit: 'unknown' }).conclusion.text).toContain('证据不足')
    expect(judge({}, good, { stale: true }).conclusion.text).toContain('重新检查')
  })

  it('tells cancelling apart from missing evidence', () => {
    const stopped = judge({}, { dns: 'ok', exit: 'cancelled' })
    expect(stopped.conclusion).toMatchObject({ status: 'cancelled', text: '已取消，未完成。已完成的部分没有发现异常' })
    expect(stopped.item('exit').status).toBe('cancelled')
    expect(stopped.item('services').status).toBe('todo')
    expect(judge({}, { dns: 'cancelled' }).conclusion).toMatchObject({ status: 'cancelled', text: '已取消，未完成' })
    expect(judge({}, { dns: 'ok', exit: 'unknown', services: 'cancelled' }).conclusion.status).toBe('unknown')
    const failed = judge({}, { dns: 'failed', exit: 'cancelled' }).conclusion
    expect(failed.status).toBe('fail')
    expect(failed.text).toMatch(/DNS 设置.*检查已取消/)
    expect(judge({}, { dns: 'ok', exit: 'cancelled' }, { stale: true }).conclusion.status).toBe('unknown')
  })

  it('puts problems first and marks the running step', () => {
    const { items } = judge({ connection_total: 0 }, { dns: 'ok', exit: 'failed' }, { running: 'services' })
    expect(items.map((row) => row.status).slice(0, 2)).toEqual(['fail', 'unknown'])
    expect(items.find((row) => row.id === 'services')!.status).toBe('running')
  })

  it('never puts the domain, address, rule or node into the safe wording', () => {
    const domain = 'secret.test'
    const facts = routeFacts(snap, connection(domain), null)
    for (const findings of [
      { ...good, route: 'ok', routeFacts: facts, recent: { open: 1, closed: 0, unreadable: false } },
      { ...good, route: 'ok', routeFacts: { ...facts, verdict: 'reject' } },
      { ...good, route: 'ok', routeFacts: { ...facts, verdict: 'direct' } },
      { ...good, route: 'ok', routeFacts: { ...facts, source: 'rules', uncertain: 2 } },
      { ...good, dns: 'missing' },
      { ...good, dns: 'empty' },
    ] as Findings[]) {
      const { items, conclusion } = judge({}, findings, { domain })
      const safe = [conclusion, ...items].map((row) => row.safe).join('\n')
      expect(safe).not.toMatch(/secret|192\.0|Tokyo|Proxy|DOMAIN-SUFFIX/)
    }
  })
})

describe('conclusion against the checks', () => {
  // Best to worst. A sentence may sound worse than the rows below it, never better.
  const MOOD: Record<CheckStatus, number> = { ok: 0, todo: 1, cancelled: 1, running: 1, warn: 2, unknown: 3, fail: 4 }
  const facts = { source: 'rules', rule: 'MATCH', via: ['Proxy', 'Tokyo'], uncertain: 0, verdict: 'proxy' } as const
  const routes: [string, Findings][] = [
    ['proxy', { route: 'ok', routeFacts: { ...facts, via: [...facts.via] } }],
    ['direct', { route: 'ok', routeFacts: { ...facts, via: ['DIRECT'], verdict: 'direct' } }],
    ['reject', { route: 'ok', routeFacts: { ...facts, via: ['REJECT'], verdict: 'reject' } }],
    ['uncertain proxy', { route: 'ok', routeFacts: { ...facts, via: [...facts.via], uncertain: 2 } }],
    ['uncertain direct', { route: 'ok', routeFacts: { ...facts, via: ['DIRECT'], uncertain: 1, verdict: 'direct' } }],
    ['no match', { route: 'ok', routeFacts: { ...facts, source: 'none', via: [], verdict: 'unknown' } }],
    ['global direct', { route: 'ok', routeFacts: { ...facts, source: 'mode', via: ['GLOBAL', 'DIRECT'], verdict: 'direct' } }],
    ['global reject', { route: 'ok', routeFacts: { ...facts, source: 'mode', via: ['GLOBAL', 'REJECT'], verdict: 'reject' } }],
    ['unreadable', { route: 'failed' }],
    ['cancelled', { route: 'cancelled' }],
  ]
  const dns: CheckResult[] = ['ok', 'failed', 'missing', 'empty', 'cancelled']
  const exit: CheckResult[] = ['ok', 'failed', 'unknown', 'cancelled']
  const services: CheckResult[] = ['ok', 'failed', 'partial', 'unknown', 'cancelled']
  const issues = { serviceTotal: 9, serviceIssues: ['Netflix'], exitIp: '192.0.2.9', addresses: ['192.0.2.1'] }

  it.each([['', [['none', {}]] as [string, Findings][]], ['secret.test', routes]])('is never more optimistic than the worst check (domain: "%s")', (domain, cases) => {
    for (const [name, route] of cases) for (const d of dns) for (const e of exit) for (const s of services) {
      const { conclusion, items } = judge({ tun: true }, { ...issues, ...route, dns: d, exit: e, services: s }, { domain })
      const related = items.filter((item) => item.id !== 'records')
      const worst = Math.max(...related.map((item) => MOOD[item.status]))
      const label = `${name} dns=${d} exit=${e} services=${s}: ${conclusion.text}`
      expect(MOOD[conclusion.status], label).toBeGreaterThanOrEqual(worst)
      // Cancelling is always named, and is the verdict only while nothing worse is known.
      const stopped = [d, e, s, ...(domain ? [route.route] : [])].includes('cancelled')
      if (stopped) expect(conclusion.text, label).toContain('已取消')
      expect(conclusion.status === 'cancelled', label).toBe(stopped && worst <= MOOD.cancelled)
      // Good words need a passed check behind them, and limited services are always mentioned unless a failure explains more.
      if (/代理正常|连接正常|出口正常|出口能连上|都正常/.test(conclusion.text)) expect(e, label).toBe('ok')
      if (/没有发现异常|未发现问题/.test(conclusion.text)) expect(worst, label).toBeLessThanOrEqual(MOOD.todo)
      if (s === 'partial' && conclusion.status !== 'fail' && worst < MOOD.fail
        && !conclusion.text.includes('无法判断的项目')) expect(conclusion.text, label).toContain('服务受限')
    }
  })

  it.each([
    ['', {}, 'partial', 'ok', 'warn', '部分服务受限'],
    ['secret.test', routes[0]![1], 'partial', 'ok', 'warn', '部分服务受限'],
    ['secret.test', routes[1]![1], 'partial', 'ok', 'warn', '走直连'],
    ['secret.test', routes[0]![1], 'unknown', 'unknown', 'unknown', '证据不足'],
    ['secret.test', routes[1]![1], 'unknown', 'ok', 'unknown', '证据不足'],
    ['secret.test', routes[3]![1], 'ok', 'ok', 'unknown', '无法确定 secret.test'],
    ['secret.test', routes[0]![1], 'ok', 'ok', 'ok', '都正常'],
  ] as [string, Findings, CheckResult, CheckResult, CheckStatus, string][])('domain "%s", %o, services %s, exit %s: %s', (domain, route, s, e, status, text) => {
    const { conclusion } = judge({ tun: true }, { ...issues, ...route, dns: 'ok', exit: e, services: s }, { domain })
    expect(conclusion.status).toBe(status)
    expect(conclusion.text).toContain(text)
  })
})

describe('route of a domain', () => {
  it('spells rules as in the config, whatever the kernel reports', () => {
    const live = { ...snap, node_catalog: catalog }
    const rule = (kind: string, payload: string) => routeFacts(live, connection('a.test', { rule: kind, rule_payload: payload }), null).rule
    expect(rule('DomainSuffix', 'a.test')).toBe('DOMAIN-SUFFIX,a.test')
    expect(rule('Match', '')).toBe('MATCH')
    expect(rule('IPCIDR', '2001:db8::/32')).toBe('IP-CIDR6,2001:db8::/32')
    expect(rule('AND', '((DomainSuffix,a.test) && (Network,tcp))')).toBe('AND,((DOMAIN-SUFFIX,a.test),(NETWORK,tcp))')
    expect(routeFacts(live, undefined, match('Proxy')).rule).toBe('DOMAIN-SUFFIX,secret.test')
  })

  it('follows groups to the node and survives a loop', () => {
    expect(resolveOutbound(catalog, 'Proxy')).toEqual(['Proxy', 'Auto', 'Tokyo'])
    expect(resolveOutbound(catalog, 'Loop')).toEqual(['Loop'])
    expect(resolveOutbound(catalog, 'DIRECT')).toEqual(['DIRECT'])
  })

  it('trusts a real connection over the rule list', () => {
    const live = { ...snap, node_catalog: catalog }
    expect(routeFacts(live, connection('secret.test'), match('DIRECT'))).toMatchObject({ source: 'connection', via: ['Proxy', 'Tokyo'], verdict: 'proxy' })
    expect(routeFacts(live, undefined, match('Proxy', 2))).toMatchObject({ source: 'rules', via: ['Proxy', 'Auto', 'Tokyo'], uncertain: 2 })
    expect(routeFacts(live, undefined, match('REJECT-DROP')).verdict).toBe('reject')
    expect(routeFacts(live, undefined, null)).toMatchObject({ source: 'none', verdict: 'unknown' })
    expect(routeFacts({ ...live, mode: 'direct' }, undefined, null).verdict).toBe('direct')
  })

  it('finds the domain and its subdomains, latest first, but not lookalikes', () => {
    const open = [
      connection('a.secret.test:443', { id: 'old' }),
      connection('SECRET.test', { id: 'new', start: '2026-02-01T00:00:00Z' }),
      connection('notsecret.test'),
    ]
    expect(connectionsOf('secret.test', open, []).open.map((row) => row.id)).toEqual(['new', 'old'])
  })
})
