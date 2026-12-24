import { ruleKindLabel, rulePayloadLabel } from './clashKeywords'
import { tr } from './i18n'
import type { ConnectionReturnState } from './store'
import { isMeasured } from './toolResults'
import type { ClosedConnectionRow, ConnectionRow, DnsQueryResult, NodeGroup, RuleMatchResult, ServiceProbeResult, Snapshot } from './types'

export function hasConnectionFilter(saved: ConnectionReturnState | null) {
  return Boolean(saved && (saved.paused || saved.tab === 'closed' || saved.query.trim()
    || saved.routeFilter !== 'all' || (saved.protocolFilter && saved.protocolFilter !== 'all')
    || saved.activeOnly || saved.quickProcess || saved.quickHost))
}

function connectionEvidence(snap: Snapshot, filtered: boolean): { seen: boolean; text: string } {
  const blind = (text: string) => ({ seen: false, text })
  if (snap.connections_error || snap.packet_controller_ready === false) {
    return blind(tr('当前无法读取连接记录'))
  }
  if (filtered) return blind(tr('筛选或暂停可能隐藏记录'))
  const level = (snap.settings.log_level || snap.config_values.log_level || 'info').toLowerCase()
  if (level === 'silent') return blind(tr('日志记录已关闭，看不全连接'))
  if (level === 'error' || level === 'warning') return blind(tr('当前日志级别会过滤普通请求'))
  if (!snap.connected || !snap.connection_total) return blind(tr('未看到活动连接，短连接可能已结束'))
  return { seen: true, text: tr('内核报告 {0} 个活动连接', { 0: snap.connection_total }) }
}

function takeoverEvidence(snap: Snapshot, isIos: boolean) {
  if (snap.packet_session_state === 'unknown') return tr('系统仍在确认 VPN 状态')
  if (snap.packet_tunnel || isIos) {
    return snap.packet_session_state === 'connected' || (snap.packet_session_state == null && snap.connected)
      ? tr('VPN 已连接') : tr('VPN 未开启')
  }
  if (snap.platform === 'android') return snap.vpn ? tr('VPN 已连接') : tr('VPN 未开启')
  if (snap.system_proxy && snap.tun) return tr('系统代理和 TUN 均已开启')
  if (snap.system_proxy) return tr('系统代理已开启，请核对应用是否遵循系统代理')
  if (snap.tun) return tr('TUN 已开启，请核对路由排除项')
  return tr('系统代理和 TUN 均未开启，仅手动指定代理的应用可能经过内核')
}

export type Probe = 'dns' | 'route' | 'exit' | 'services'
export type CheckResult = 'failed' | 'cancelled' | 'ok' | 'empty' | 'missing' | 'unknown' | 'partial'

/** Where the kernel sends the domain: the rule it matches and the node behind it. */
export interface RouteFacts {
  /** `connection`: read from a real connection. `rules`: worked out from the rule list. */
  source: 'connection' | 'rules' | 'mode' | 'none'
  rule: string
  /** Policy group or built-in outbound, then the node it currently resolves to. */
  via: string[]
  /** Rules ahead of the match that cannot be decided without real traffic. */
  uncertain: number
  verdict: 'proxy' | 'direct' | 'reject' | 'unknown'
}

export interface RecentConnection {
  open: number
  closed: number
  /** The connection rows could not be read. */
  unreadable: boolean
}

/** What one run found. Holds domains and addresses: keep it in memory only. */
export interface Findings {
  dns?: CheckResult
  addresses?: string[]
  route?: CheckResult
  routeFacts?: RouteFacts
  recent?: RecentConnection
  exit?: CheckResult
  exitIp?: string
  services?: CheckResult
  serviceTotal?: number
  serviceIssues?: string[]
}

export function dnsFinding(result: DnsQueryResult, type = 'A'): CheckResult {
  if (result.answers.some((answer) => answer.type === type)) return 'ok'
  if (result.status === 3) return 'missing'
  // The kernel also reports "no such record" as an error, with a status of 0.
  return result.status === 0 ? 'empty' : 'failed'
}

export function serviceFinding(results: ServiceProbeResult[]): CheckResult {
  if (!results.length) return 'unknown'
  const measured = results.filter(isMeasured)
  // Stopped elsewhere: only a confirmed problem says something about the connection.
  if (measured.length < results.length) return measured.some((row) => row.status !== 'available') ? 'partial' : 'cancelled'
  if (results.every((row) => row.status === 'failed')) return 'failed'
  return results.every((row) => row.status === 'available') ? 'ok' : 'partial'
}

/** Follow groups to the node in use. Ends at the last known name, also when groups loop. */
export function resolveOutbound(catalog: readonly NodeGroup[], name: string): string[] {
  const path = [name]
  for (;;) {
    const next = catalog.find((group) => group.name === path.at(-1))?.now
    if (!next || path.includes(next)) return path
    path.push(next)
  }
}

function verdictOf(outbound: string): RouteFacts['verdict'] {
  const name = outbound.toUpperCase()
  if (name === 'DIRECT') return 'direct'
  return name.startsWith('REJECT') ? 'reject' : 'proxy'
}

const hostOf = (row: ConnectionRow) => row.host.trim().replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase()

/** Connections of the domain or its subdomains; open ones first, then the latest. */
export function connectionsOf(domain: string, open: readonly ConnectionRow[], closed: readonly ClosedConnectionRow[]) {
  const name = domain.toLowerCase()
  const match = (row: ConnectionRow) => hostOf(row) === name || hostOf(row).endsWith(`.${name}`)
  const latest = (a: ConnectionRow, b: ConnectionRow) => (Date.parse(b.start) || 0) - (Date.parse(a.start) || 0)
  return { open: open.filter(match).sort(latest), closed: closed.filter(match) }
}

/** `DOMAIN-SUFFIX,example.com`, spelled as in the config like on the Rules and Connections pages. */
const ruleText = (kind: string, payload: string) =>
  [ruleKindLabel(kind, payload), rulePayloadLabel(kind, payload)].filter(Boolean).join(',')

/** A real connection is the best evidence; the rule list is only an estimate. */
export function routeFacts(snap: Snapshot, row: ConnectionRow | undefined, match: RuleMatchResult | null): RouteFacts {
  if (row) {
    const via = row.chains.length ? [...row.chains].reverse() : [row.outbound]
    return {
      source: 'connection',
      rule: ruleText(row.rule, row.rule_payload),
      via,
      uncertain: 0,
      verdict: verdictOf(via.at(-1)!),
    }
  }
  if (snap.mode === 'direct') return { source: 'mode', rule: '', via: ['DIRECT'], uncertain: 0, verdict: 'direct' }
  if (snap.mode === 'global') {
    const via = resolveOutbound(snap.node_catalog, 'GLOBAL')
    return { source: 'mode', rule: '', via, uncertain: 0, verdict: verdictOf(via.at(-1)!) }
  }
  const uncertain = match?.preceding_uncertain.length ?? 0
  if (!match?.matched) return { source: 'none', rule: '', via: [], uncertain, verdict: 'unknown' }
  const via = resolveOutbound(snap.node_catalog, match.matched.proxy)
  return {
    source: 'rules',
    rule: ruleText(match.matched.kind, match.matched.payload),
    via,
    uncertain,
    verdict: verdictOf(via.at(-1)!),
  }
}

// ── Assessment ──

export type CheckId = 'kernel' | 'takeover' | 'dns' | 'route' | 'records' | 'exit' | 'services'
/** `warn`: it works, but only in part. `cancelled`: the user stopped it, which says nothing about the connection. */
export type CheckStatus = 'fail' | 'warn' | 'unknown' | 'cancelled' | 'running' | 'todo' | 'ok'
export type FixId =
  | 'logs' | 'tun' | 'apps' | 'mode' | 'nodes' | 'dns' | 'dns-query' | 'connections' | 'rules' | 'services'

/** `safe` is the same sentence without domains, addresses, rules or node names; only it may be copied. */
export interface Wording {
  text: string
  safe: string
}

export interface CheckItem extends Wording {
  id: CheckId
  title: string
  status: CheckStatus
  fix: FixId | null
}

export interface Conclusion extends Wording {
  status: CheckStatus
}

export interface AssessInput {
  snap: Snapshot
  isIos: boolean
  /** The web panel's own host: clients point at its port, so nothing is taken over there. */
  server: boolean
  /** A saved filter or a pause may hide connection rows. */
  filtered: boolean
  findings: Findings
  /** Domain of the last run; empty for a general check. */
  domain: string
  running: Probe | null
  /** The connection changed after the findings were collected. */
  stale: boolean
}

const HIDDEN = '•••'

/** Values in `secret` never reach the safe wording. */
function say(template: string, plain: Record<string, string | number> = {}, secret: Record<string, string> = {}): Wording {
  const hidden = Object.fromEntries(Object.keys(secret).map((key) => [key, HIDDEN]))
  return { text: tr(template, { ...plain, ...secret }), safe: tr(template, { ...plain, ...hidden }) }
}

const fixed = (text: string): Wording => ({ text, safe: text })
const both = (first: Wording, second: string): Wording =>
  ({ text: `${first.text}${tr('。')}${second}`, safe: `${first.safe}${tr('。')}${second}` })

type Judged = Wording & { status: CheckStatus; fix?: FixId | null }

/** The state label already says it. */
const CANCELLED: Judged = { status: 'cancelled', text: '', safe: '' }

function judgeKernel(snap: Snapshot): Judged {
  if (snap.packet_session_state === 'unknown') return { status: 'unknown', ...fixed(tr('系统仍在确认 VPN 状态')) }
  if (!snap.kernel_running) return { status: 'fail', ...fixed(tr('内核未运行')), fix: 'logs' }
  if (snap.packet_controller_ready === false) return { status: 'unknown', ...fixed(tr('内核正在启动，暂时读不到状态')) }
  return { status: 'ok', ...fixed(tr('内核运行中')) }
}

function judgeTakeover({ snap, isIos, server }: AssessInput): Judged {
  if (server) return { status: 'ok', ...fixed(tr('由各客户端指定代理地址')) }
  const text = fixed(takeoverEvidence(snap, isIos))
  if (snap.packet_session_state === 'unknown') return { status: 'unknown', ...text }
  if (snap.packet_tunnel || isIos || snap.platform === 'android') {
    const on = snap.platform === 'android'
      ? snap.vpn
      : snap.packet_session_state === 'connected' || (snap.packet_session_state == null && snap.connected)
    // Per-app routing can still leave single apps out.
    return { status: on ? 'ok' : 'fail', ...text, fix: on && snap.platform === 'android' ? 'apps' : null }
  }
  return snap.system_proxy || snap.tun ? { status: 'ok', ...text } : { status: 'fail', ...text, fix: 'tun' }
}

function judgeDns({ findings, domain }: AssessInput): Judged {
  const name = domain || 'example.com'
  switch (findings.dns) {
    case 'ok': return {
      status: 'ok',
      ...say('{1} 解析到 {2}，共 {0} 个地址', { 0: findings.addresses?.length ?? 0 }, { 1: name, 2: findings.addresses?.[0] ?? '' }),
    }
    case 'missing': return { status: 'fail', ...say('{1} 不存在，请核对拼写', {}, { 1: name }), fix: 'dns-query' }
    case 'empty': return { status: 'fail', ...say('{1} 没有 A 或 AAAA 记录', {}, { 1: name }), fix: 'dns-query' }
    case 'failed': return { status: 'fail', ...fixed(tr('DNS 查询失败')), fix: 'dns' }
    case 'cancelled': return CANCELLED
    default: return { status: 'todo', ...fixed('') }
  }
}

function judgeRoute({ findings }: AssessInput): Judged {
  if (findings.route === 'cancelled') return CANCELLED
  const facts = findings.routeFacts
  if (findings.route === 'failed') return { status: 'unknown', ...fixed(tr('无法读取规则')), fix: 'rules' }
  if (!facts) return { status: 'todo', ...fixed('') }
  const secret = { 1: facts.rule, 2: facts.via.join(' → ') }
  if (facts.source === 'none') return { status: 'unknown', ...fixed(tr('没有确定命中的规则')), fix: 'rules' }
  if (facts.source === 'mode') {
    // Global mode starts at its own group, which may itself be set to DIRECT or REJECT.
    if (facts.via.length === 1 && facts.verdict === 'direct') return { status: 'fail', ...fixed(tr('直连模式不分流')), fix: 'mode' }
    const wording = say('全局模式，出口 {2}', {}, { 2: secret[2] })
    return facts.verdict === 'reject' ? { status: 'fail', ...wording, fix: 'nodes' } : { status: 'ok', ...wording }
  }
  const wording = facts.source === 'connection'
    ? say('最近一次连接命中 {1}，出口 {2}', {}, secret)
    : facts.uncertain
      ? say('可能命中 {1}，出口 {2}。前面有 {0} 条规则需实际连接才能判断', { 0: facts.uncertain }, secret)
      : say('命中 {1}，出口 {2}', {}, secret)
  if (facts.verdict === 'reject') return { status: 'fail', ...wording, fix: 'rules' }
  return facts.uncertain ? { status: 'unknown', ...wording, fix: 'rules' } : { status: 'ok', ...wording, fix: facts.verdict === 'direct' ? 'rules' : null }
}

function judgeRecords({ snap, filtered, findings, domain }: AssessInput): Judged {
  if (domain && findings.route !== undefined) {
    const recent = findings.recent
    if (recent?.unreadable) return { status: 'unknown', ...fixed(tr('当前无法读取连接记录')), fix: 'logs' }
    if (recent && recent.open + recent.closed > 0) {
      return {
        status: 'ok',
        ...say('该域名有 {0} 个活动连接，{1} 个刚关闭', { 0: recent.open, 1: recent.closed }),
        fix: 'connections',
      }
    }
    if (recent) return { status: 'unknown', ...fixed(tr('没有看到该域名的连接，请打开它后再检查一次')), fix: 'connections' }
  }
  const { seen, text } = connectionEvidence(snap, filtered)
  return { status: seen ? 'ok' : 'unknown', ...fixed(text), fix: 'connections' }
}

function judgeExit({ findings }: AssessInput): Judged {
  switch (findings.exit) {
    case 'ok': return { status: 'ok', ...say('当前出口 {1}', {}, { 1: findings.exitIp ?? '' }) }
    case 'failed': return { status: 'fail', ...fixed(tr('代理出口没有响应')), fix: 'nodes' }
    case 'unknown': return { status: 'unknown', ...fixed(tr('没有返回检测结果')) }
    case 'cancelled': return CANCELLED
    default: return { status: 'todo', ...fixed('') }
  }
}

function judgeServices({ findings }: AssessInput): Judged {
  const total = findings.serviceTotal ?? 0
  const issues = findings.serviceIssues ?? []
  switch (findings.services) {
    case 'ok': return { status: 'ok', ...fixed(tr('{0} 项服务均可用', { 0: total })) }
    case 'partial': return {
      status: 'warn',
      ...fixed(tr('{0}/{1} 项受限或不可用：{2}', { 0: issues.length, 1: total, 2: issues.join(tr('、')) })),
      fix: 'services',
    }
    case 'failed': return { status: 'fail', ...fixed(tr('受测服务都没有响应')), fix: 'nodes' }
    case 'unknown': return { status: 'unknown', ...fixed(tr('没有返回检测结果')) }
    case 'cancelled': return CANCELLED
    default: return { status: 'todo', ...fixed('') }
  }
}

/**
 * The single most likely cause. Causes come before their consequences: kernel, takeover, exit, DNS, then the domain.
 * After a definite failure comes missing evidence, then limited services, and only then good news, so the
 * sentence never sounds better than the worst probe. `records` is left out: seeing no connection is no fault.
 */
function conclude(input: AssessInput, items: Record<CheckId, CheckItem>): Conclusion {
  const { snap, findings, domain, running, stale, server } = input
  const result = (status: Conclusion['status'], wording: Wording): Conclusion => ({ status, ...wording })
  if (items.kernel.status === 'fail') return result('fail', fixed(tr('内核未运行，应用流量不会经过代理。请先连接')))
  if (items.kernel.status === 'unknown') return result('unknown', fixed(tr('内核状态还没确认，暂时无法判断，请稍后再试')))
  if (items.takeover.status === 'fail') return result('fail', fixed(tr('没有接管系统流量，多数应用会直接联网')))
  if (items.takeover.status === 'unknown') return result('unknown', fixed(tr('接管状态还没确认，暂时无法判断，请稍后再试')))
  if (running) return result('running', fixed(tr('正在依次检查，可随时取消')))
  if (stale) return result('unknown', fixed(tr('连接状态已变化，以下是之前的结果，请重新检查')))
  const probes = [findings.dns, findings.exit, findings.services, ...(domain ? [findings.route] : [])]
  const cancelled = probes.includes('cancelled')
  /** A confirmed failure leads; that the rest was cancelled follows. */
  const fail = (wording: Wording) => result('fail', cancelled ? both(wording, tr('检查已取消，其余项目未完成')) : wording)
  if (snap.mode === 'direct') return fail(fixed(tr('当前是直连模式，流量不会经过代理')))
  if (findings.exit === 'failed') return fail(fixed(tr('代理出口没有响应，最可能是当前节点不可用')))
  if (findings.dns === 'failed') {
    return fail(fixed(findings.exit === 'ok'
      ? tr('出口正常但 DNS 查询失败，最可能是 DNS 设置有问题')
      : tr('DNS 查询失败，最可能是 DNS 设置或当前节点有问题')))
  }
  if (findings.services === 'failed') {
    return fail(fixed(findings.exit === 'ok'
      ? tr('出口能连上，但受测服务都没有响应，建议更换节点')
      : tr('受测服务都没有响应，建议更换节点后重新检查')))
  }
  if (domain && findings.routeFacts?.verdict === 'reject') return fail(say('{1} 被规则拒绝，所以无法访问', {}, { 1: domain }))
  if (findings.dns === 'missing') return fail(say('{1} 不存在，最可能是域名写错或已失效', {}, { 1: domain || 'example.com' }))
  if (findings.dns === 'empty') return fail(say('{1} 没有可用的地址记录', {}, { 1: domain || 'example.com' }))
  if (probes.every((item) => item === undefined)) {
    return result('todo', fixed(server || snap.connected ? tr('内核与接管正常，可继续检查 DNS、出口和服务') : tr('还没有连接，连接后可继续检查')))
  }
  const limited = findings.services === 'partial'
  const unsure = items.dns.status === 'unknown' || items.exit.status === 'unknown' || items.services.status === 'unknown'
  const routeUnsure = Boolean(domain) && items.route.status === 'unknown'
  if (cancelled) {
    if (unsure || routeUnsure) return result('unknown', fixed(tr('检查已取消，已完成的部分也有无法判断的项目')))
    if (limited) return result('warn', fixed(tr('部分服务受限，检查已取消，其余项目未完成')))
    const done = probes.some((item) => item !== undefined && item !== 'cancelled')
    return result('cancelled', fixed(done ? tr('已取消，未完成。已完成的部分没有发现异常') : tr('已取消，未完成')))
  }
  if (probes.some((item) => item === undefined)) {
    if (unsure || routeUnsure) return result('unknown', fixed(tr('检查未完成，已完成的部分也有无法判断的项目')))
    if (limited) return result('unknown', fixed(tr('检查未完成，已发现部分服务受限')))
    return result('unknown', fixed(tr('检查未完成，已完成的部分没有发现异常')))
  }
  if (unsure) {
    return result('unknown', fixed(limited
      ? tr('证据不足，无法判断，另有部分服务受限。请重新检查')
      : tr('证据不足，无法判断，请重新检查')))
  }
  if (routeUnsure) {
    return result('unknown', limited
      ? say('部分服务受限，且无法确定 {1} 走哪个出口。打开它后再检查一次', {}, { 1: domain })
      : say('代理正常，但无法确定 {1} 走哪个出口。打开它后再检查一次', {}, { 1: domain }))
  }
  const direct = Boolean(domain) && findings.routeFacts?.verdict === 'direct'
  if (limited) {
    if (direct) return result('warn', say('部分服务受限。{1} 走直连，不受当前节点影响，打不开时可改为走代理', {}, { 1: domain }))
    if (domain) return result('warn', say('连接正常，但部分服务受限。{1} 打不开时，可能也是站点限制了当前节点', {}, { 1: domain }))
    return result('warn', fixed(tr('连接正常，部分服务受限，多与节点所在地区有关')))
  }
  if (direct) return result('ok', say('代理正常。{1} 走直连，打不开时可改为走代理', {}, { 1: domain }))
  if (domain) return result('ok', say('代理与解析都正常。{1} 仍打不开时，可能是站点限制了当前节点', {}, { 1: domain }))
  if (!input.isIos && snap.platform !== 'android' && !server && snap.system_proxy && !snap.tun) {
    return result('ok', fixed(tr('未发现问题。个别应用仍无法访问时，可能是它不遵循系统代理')))
  }
  return result('ok', fixed(tr('未发现问题')))
}

const RANK: Record<CheckStatus, number> = { fail: 0, warn: 1, unknown: 2, running: 3, cancelled: 3, todo: 3, ok: 3 }

/** Turn the live state and the findings into rows, problems first, and one sentence. Reads only its input. */
export function assess(input: AssessInput): { items: CheckItem[]; conclusion: Conclusion } {
  const canProbe = input.snap.connected && input.snap.kernel_running
  const row = (id: CheckId, title: string, judged: Judged): CheckItem => {
    const base = { id, title, fix: null, ...judged }
    if (input.running === id) return { ...base, status: 'running', ...fixed(tr('检测中…')), fix: null }
    if (!canProbe && judged.status === 'todo') return { ...base, ...fixed(tr('需要先连接')) }
    return base
  }
  const items: Record<CheckId, CheckItem> = {
    kernel: row('kernel', tr('内核'), judgeKernel(input.snap)),
    takeover: row('takeover', tr('流量接管'), judgeTakeover(input)),
    dns: row('dns', tr('DNS 解析'), judgeDns(input)),
    route: row('route', tr('规则与出口'), judgeRoute(input)),
    records: row('records', tr('连接记录'), judgeRecords(input)),
    exit: row('exit', tr('出口 IP'), judgeExit(input)),
    services: row('services', tr('服务可用性'), judgeServices(input)),
  }
  const shown = Object.values(items).filter((item) => item.id !== 'route' || input.domain)
  return {
    items: shown.sort((a, b) => RANK[a.status] - RANK[b.status]),
    conclusion: conclude(input, items),
  }
}

export function checkStatusLabel(status: CheckStatus): string {
  if (status === 'ok') return tr('通过')
  if (status === 'fail') return tr('异常')
  if (status === 'warn') return tr('部分受限')
  if (status === 'unknown') return tr('无法判断')
  if (status === 'cancelled') return tr('已取消')
  return status === 'running' ? tr('检测中…') : tr('未检查')
}
