import { tr } from '../../lib/i18n'
import { entryById, type PlatformContext } from '../../lib/settings/catalog'
import type { LeakCheck, LeakCheckId, LeakStatus, Snapshot } from '../../lib/types'

export const LEAK_ORDER: readonly LeakCheckId[] = ['dns', 'ipv6', 'webrtc']

export interface LeakVerdict {
  status: LeakStatus | 'running' | 'cancelled'
  text: string
  hint: string
}

export interface LeakFix {
  id: string
  tab: string
  title: string
}

const SHORT: Record<LeakCheckId, string> = { dns: 'DNS', ipv6: 'IPv6', webrtc: 'WebRTC' }

export const isCancelledCheck = (check: LeakCheck) => check.status === 'incomplete' && check.reason === 'cancelled'

/** The verdict in one line, also for the tool entries. Any risk wins; unfinished items leave it open. */
export function leakSummary(checks: readonly LeakCheck[]): { status: LeakStatus | 'cancelled'; text: string } {
  const cancelled = checks.some(isCancelledCheck)
  const risks = checks.filter((check) => check.status === 'risk').length
  if (risks) return { status: 'risk', text: cancelled ? tr('{0} 项有风险，已取消', { 0: risks }) : tr('{0} 项有风险', { 0: risks }) }
  if (cancelled) return { status: 'cancelled', text: tr('已取消，未完成') }
  if (checks.length < LEAK_ORDER.length || checks.some((check) => check.status === 'incomplete')) {
    return { status: 'incomplete', text: tr('检测未完成') }
  }
  return { status: 'safe', text: tr('未发现泄漏') }
}

/** The summary with the items at risk and what it means. */
export function leakVerdictOf(checks: readonly LeakCheck[]): LeakVerdict {
  const { status, text } = leakSummary(checks)
  const risks = checks.filter((check) => check.status === 'risk')
  if (risks.length) {
    return {
      status: 'risk',
      text: `${tr('{0} 项有风险', { 0: risks.length })}${tr('：')}${risks.map((check) => SHORT[check.id]).join(tr('、'))}`,
      hint: checks.some(isCancelledCheck) ? tr('检测已取消，已完成的项目有风险') : tr('部分流量可能绕过代理'),
    }
  }
  if (status === 'cancelled') {
    return { status, text, hint: checks.every(isCancelledCheck) ? tr('没有完成任何项目，可重新检测') : tr('下方保留已完成的结果') }
  }
  if (status === 'incomplete') return { status, text, hint: tr('网络异常导致部分项目没有结论，请稍后重新检测') }
  return { status, text, hint: tr('DNS、IPv6 与 WebRTC 均经过代理出口') }
}

/** Settings that are already on cannot be the fix. */
function alreadyOn(id: string, snap: Snapshot): boolean {
  if (id === 'tun') return snap.tun
  if (id === 'tun-strict-route') return snap.tun && snap.settings.tun.strict_route
  return id === 'dns-override' && snap.settings.dns_override
}

/** One list for all risks: what helps most items first, then the backend's own order. */
export function leakFixes(checks: readonly LeakCheck[], snap: Snapshot, platform: PlatformContext): LeakFix[] {
  const helps = new Map<string, number>()
  for (const check of checks) {
    if (check.status !== 'risk') continue
    for (const id of check.suggestions) helps.set(id, (helps.get(id) ?? 0) + 1)
  }
  return [...helps]
    .sort((a, b) => b[1] - a[1])
    .flatMap(([id]) => {
      const entry = entryById(id)
      if (!entry || (entry.when && !entry.when(platform)) || alreadyOn(id, snap)) return []
      return [{ id, tab: entry.tab, title: entry.title() }]
    })
}
