import { tr } from './i18n'
import type { ConnectionReturnState } from './store'
import type { DnsQueryResult, ProbeStatus, ServiceProbeResult, Snapshot } from './types'

export function hasConnectionFilter(saved: ConnectionReturnState | null) {
  return Boolean(saved && (saved.paused || saved.tab === 'closed' || saved.query.trim()
    || saved.routeFilter !== 'all' || (saved.protocolFilter && saved.protocolFilter !== 'all')
    || saved.activeOnly || saved.quickProcess || saved.quickHost))
}

function connectionEvidence(snap: Snapshot, filtered: boolean) {
  if (snap.connections_error || snap.packet_controller_ready === false) {
    return tr('无法判断，当前无法读取连接记录')
  }
  if (filtered) return tr('无法判断，筛选或暂停可能隐藏记录')
  const level = (snap.settings.log_level || snap.config_values.log_level || 'info').toLowerCase()
  if (level === 'silent') return tr('无法判断，日志记录已关闭')
  if (level === 'error' || level === 'warning') return tr('无法判断，当前日志级别会过滤普通请求')
  if (!snap.connected || !snap.connection_total) return tr('无法判断，未看到活动连接。短连接可能已结束')
  return tr('内核报告 {0} 个活动连接。请重现问题并核对目标请求', { 0: snap.connection_total })
}

function takeoverEvidence(snap: Snapshot, isIos: boolean) {
  if (snap.packet_session_state === 'unknown') return tr('无法判断，系统仍在确认 VPN 状态')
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

function ruleEvidence(snap: Snapshot, filtered: boolean) {
  if (snap.mode === 'direct') return tr('直连模式不分流')
  if (snap.mode === 'global') return tr('全局模式不分流')
  if (!filtered && snap.connected && !snap.connections_error && snap.packet_controller_ready !== false
    && snap.connections.some((row) => row.rule)) {
    return tr('已有连接命中规则，请在连接详情核对目标请求的规则与出口')
  }
  return tr('无法判断，请在连接详情核对目标请求的规则与出口')
}

export type Probe = 'dns' | 'exit' | 'services'
export type CheckResult = 'failed' | 'cancelled' | 'ok' | 'empty' | 'unknown' | 'partial'
export type Findings = Partial<Record<Probe, CheckResult>>

export function dnsFinding(result: DnsQueryResult): CheckResult {
  if (result.error || result.status !== 0) return 'failed'
  return result.answers.some((answer) => answer.type === 'A') ? 'ok' : 'empty'
}

export function serviceFinding(results: ServiceProbeResult[]): CheckResult {
  if (!results.length) return 'unknown'
  if (results.every((row) => row.status === 'failed')) return 'failed'
  return results.every((row) => row.status === 'available') ? 'ok' : 'partial'
}

export function serviceStatus(status: ProbeStatus) {
  if (status === 'available') return tr('可用')
  if (status === 'restricted') return tr('受限')
  if (status === 'unavailable') return tr('不可用')
  return tr('检测失败')
}

function resultLabel(result: CheckResult | undefined, success: string, failure: string) {
  switch (result) {
    case 'ok': return success
    case 'failed': return failure
    case 'cancelled': return tr('已取消')
    case 'partial': return tr('部分服务受限、不可用或检测失败，请逐项核对')
    case 'empty': return tr('未返回 A 记录，请核对域名或查询 AAAA 记录')
    case 'unknown': return tr('无法判断，未返回检测结果')
    default: return tr('尚未检测')
  }
}

/** Only fixed labels and a count may reach the clipboard. Keep all request details outside this object. */
export function troubleshootingEvidence(snap: Snapshot, filtered: boolean, findings: Findings, isIos = snap.platform === 'ios') {
  return {
    kernel: snap.packet_session_state === 'unknown' ? tr('无法判断') : snap.kernel_running ? tr('内核运行中') : tr('内核未运行'),
    takeover: takeoverEvidence(snap, isIos),
    records: connectionEvidence(snap, filtered),
    rules: ruleEvidence(snap, filtered),
    dns: resultLabel(findings.dns, tr('DNS 返回了 A 记录'), tr('DNS 查询失败，请核对域名和 DNS 设置')),
    exit: resultLabel(findings.exit, tr('已获取当前出口 IP'), tr('出口查询失败，请检查代理连接')),
    services: resultLabel(findings.services, tr('受测服务均可用'), tr('服务检测失败，无法判断可用性')),
  }
}
