import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { finalTransfer, rateNumber, rateUnitLabel, targetName } from '../../lib/bandwidthSummary'
import { formatRelative } from '../../lib/format'
import { tr } from '../../lib/i18n'
import type { Store } from '../../lib/store'
import { bandwidthHistory, bandwidthUnit, findServiceCheck, isMeasured, lastLeakCheck } from '../../lib/toolResults'
import { LEAK_ORDER } from './leak'

/**
 * The latest result of each tool for its entry on the home and tools pages.
 * Only stored results are read here; nothing is ever requested.
 */

/** What a result depends on: the exit in use, or for a node the profile that defines it. */
export const resultSignature = (store: Store, node: string | null) =>
  node === null ? store.exitIpSignature.value : `node:${store.snapshot.value.active_id ?? ''}`

/** Taking over traffic differently changes what can leak, not only the exit. */
export function leakSignature(store: Store): string {
  const snap = store.snapshot.value
  return [store.exitIpSignature.value, snap.tun, snap.system_proxy].join('|')
}

/** Without a connection there is no exit to compare with. */
export const outdated = (store: Store, measuredOn: string | undefined, now: string) =>
  store.snapshot.value.connected && Boolean(measuredOn) && measuredOn !== now

export interface RecentResult {
  /** `7/9 可用 · 5 分钟前`; a line may only break before the time. */
  text: string
  tag: { text: string; tone: string; title: string } | null
}

const TICK_MS = 30_000

export function useRecentResults(store: Store) {
  /** Moves the "5 minutes ago" along while the page stays open. */
  const tick = ref(0)
  let timer: ReturnType<typeof setInterval> | undefined
  onMounted(() => {
    timer = setInterval(() => { tick.value += 1 }, TICK_MS)
  })
  onBeforeUnmount(() => clearInterval(timer))

  const line = (text: string, at: number) => {
    void tick.value
    return [text, formatRelative(at)].map((part) => part.replace(/ /g, '\u00a0')).join(' · ')
  }
  const staleTag = (title: string): RecentResult['tag'] => ({ text: tr('可能已过期'), tone: 'warn', title })

  const bandwidth = computed<RecentResult | null>(() => {
    const run = bandwidthHistory.read()[0]
    if (!run) return null
    const unit = bandwidthUnit.read()
    const rates = (['download', 'upload'] as const).flatMap((kind) => {
      const { bps } = finalTransfer(kind, run, run.result)
      return bps === null ? [] : [`${kind === 'download' ? '↓' : '↑'} ${rateNumber(bps, unit)}`]
    })
    const stale = outdated(store, run.signature, resultSignature(store, run.node))
    return {
      text: line(`${rates.join(' ')} ${rateUnitLabel(unit)}`, run.at),
      tag: stale
        ? staleTag(run.node ? tr('配置已变化，结果可能已过期') : tr('出口已变化，结果可能已过期'))
        : run.node ? { text: tr('指定节点'), tone: '', title: targetName(run) } : null,
    }
  })

  /** The check of the current exit: that is what these entries open. */
  const services = computed<RecentResult | null>(() => {
    const record = findServiceCheck([])
    const run = record?.runs[0]
    if (!record || !run) return null
    const measured = run.items.filter((item) => run.services.includes(item.id) && isMeasured(item))
    const text = !measured.length
      ? tr('检测失败')
      : measured.length < run.services.length
        ? tr('检测未完成')
        : tr('{0}/{1} 可用', { 0: measured.filter((item) => item.status === 'available').length, 1: run.services.length })
    const current = resultSignature(store, null)
    return {
      text: line(text, record.at),
      tag: measured.some((item) => outdated(store, item.signature, current)) ? staleTag(tr('出口已变化，结果可能已过期')) : null,
    }
  })

  const leak = computed<RecentResult | null>(() => {
    const record = lastLeakCheck.read()
    if (!record) return null
    const risks = record.checks.filter((check) => check.status === 'risk').length
    const complete = record.checks.length === LEAK_ORDER.length && record.checks.every((check) => check.status !== 'incomplete')
    return {
      text: line(risks ? tr('{0} 项有风险', { 0: risks }) : complete ? tr('未发现泄漏') : tr('检测未完成'), record.at),
      tag: outdated(store, record.signature, leakSignature(store)) ? staleTag(tr('出口或接管方式已变化，结果可能已过期')) : null,
    }
  })

  return { bandwidth, services, leak }
}
