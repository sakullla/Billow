import { tr } from '../../lib/i18n'
import { entryById, type PlatformContext } from '../../lib/settings/catalog'
import type { LeakCheck, LeakCheckId, LeakStatus, Snapshot } from '../../lib/types'

export const LEAK_ORDER: readonly LeakCheckId[] = ['dns', 'ipv6', 'webrtc']

export interface LeakVerdict {
  status: LeakStatus | 'running'
  text: string
  hint: string
}

export interface LeakFix {
  id: string
  tab: string
  title: string
}

const SHORT: Record<LeakCheckId, string> = { dns: 'DNS', ipv6: 'IPv6', webrtc: 'WebRTC' }

/** Any risk wins; unfinished items leave the verdict open. */
export function leakVerdictOf(checks: readonly LeakCheck[]): LeakVerdict {
  const cancelled = checks.some((check) => check.reason === 'cancelled')
  const risks = checks.filter((check) => check.status === 'risk')
  if (risks.length) {
    return {
      status: 'risk',
      text: `${tr('{0} 项有风险', { 0: risks.length })}${tr('：')}${risks.map((check) => SHORT[check.id]).join(tr('、'))}`,
      hint: cancelled ? tr('检测已取消，已完成的项目有风险') : tr('部分流量可能绕过代理'),
    }
  }
  if (checks.length < LEAK_ORDER.length || checks.some((check) => check.status === 'incomplete')) {
    return {
      status: 'incomplete',
      text: tr('检测未完成'),
      hint: cancelled ? tr('检测已取消，下方保留已完成的结果') : tr('网络异常导致部分项目没有结论，请稍后重新检测'),
    }
  }
  return { status: 'safe', text: tr('未发现泄漏'), hint: tr('DNS、IPv6 与 WebRTC 均经过代理出口') }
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
