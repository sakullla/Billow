import { tr } from '../../lib/i18n'
import { probeCategoryLabel, probeElapsedLabel, probeReasonLabel, probeStatusLabel } from '../../lib/i18n/diagnostics'
import { formatClock, formatRelative } from '../../lib/format'
import { cancelledResult, isCancellation, isMeasured, type CheckedService, type CheckExit, type ServiceCheckRun } from '../../lib/toolResults'
import { PROBE_SERVICES, type ProbeCategory, type ServiceProbeResult } from '../../lib/types'

export const ALL_SERVICE_IDS: readonly string[] = PROBE_SERVICES.map((service) => service.id)
const CATEGORIES: readonly ProbeCategory[] = ['ai', 'streaming', 'gaming']

/** The services of one node (`null`: the current exit) while the dialog is open. */
export interface ServiceRun {
  node: string | null
  services: string[]
  items: Record<string, CheckedService>
  /** Being checked right now. A previous result stays in `items` until the new one arrives. */
  pending: string[]
  error: string | null
}

export const serviceName = (id: string) => PROBE_SERVICES.find((service) => service.id === id)?.name ?? id

/** Backend order; ids this version does not know go last. */
export function sortServices(ids: Iterable<string>): string[] {
  const unique = [...new Set(ids)]
  const order = (id: string) => (ALL_SERVICE_IDS.indexOf(id) + 1 || ALL_SERVICE_IDS.length + 1)
  return unique.sort((a, b) => order(a) - order(b))
}

/**
 * Take one result. A cancelled check measured nothing, so it only fills an empty
 * slot and never replaces an earlier result.
 */
export function mergeResult(run: ServiceRun, result: ServiceProbeResult, at: number, signature: string, exit: CheckExit | null, batch = 0) {
  run.pending = run.pending.filter((id) => id !== result.id)
  if (!isMeasured(result) && run.items[result.id]) return
  run.items = { ...run.items, [result.id]: { ...result, at, signature, exit, batch } }
}

/** Everything still pending was cancelled. What was measured before stays; no error is left behind. */
export function settleCancelled(run: ServiceRun, at: number, signature: string, exit: CheckExit | null, batch = 0) {
  if (!run.pending.length) return
  run.error = null
  for (const id of run.pending) mergeResult(run, cancelledResult(id), at, signature, exit, batch)
}

/** A node, or the whole call, ended without results. Cancelling comes the same way but is no failure. */
export function settleError(run: ServiceRun, message: string, at: number, signature: string, exit: CheckExit | null, batch = 0) {
  if (isCancellation(message)) return settleCancelled(run, at, signature, exit, batch)
  run.error = message
  run.pending = []
}

// ── When and through which exit ──

/** Results of different runs less than this apart still read as one check. */
const ONE_CHECK_MS = 60_000

/** The time of day while it is unambiguous; older results say how long ago instead. */
export const clock = (at: number) => (Date.now() - at < 12 * 3_600_000 ? formatClock(at) : formatRelative(at))

/** `12:30:05 · Group · Node · IP` */
export function measuredText(at: number, exit: CheckExit | null): string {
  return at ? [clock(at), exit?.name, exit?.ip].filter(Boolean).join(' · ') : ''
}

const resultsOf = (runs: readonly ServiceRun[]) =>
  runs.flatMap((run) => run.services.flatMap((id) => run.items[id] ?? [])).filter(isMeasured)

/** One line for all results; results of separate checks give the time span and never borrow one another's exit. */
export function provenance(runs: readonly ServiceRun[]): { text: string; mixed: boolean } {
  const items = resultsOf(runs)
  if (!items.length) return { text: '', mixed: false }
  const first = Math.min(...items.map((item) => item.at))
  const last = Math.max(...items.map((item) => item.at))
  const perExit = resultsOf(runs.filter((run) => run.node === null))
  const names = new Set(perExit.map((item) => item.exit?.name ?? ''))
  const ips = new Set(perExit.map((item) => item.exit?.ip ?? ''))
  const known = [...names].filter(Boolean)
  // One run over many nodes can take minutes, so only different runs count as separate checks.
  const batches = new Set(items.map((item) => item.batch ?? 0))
  const apart = last - first > ONE_CHECK_MS && (batches.size > 1 || batches.has(0))
  const mixed = apart || names.size > 1
  const time = mixed && clock(first) !== clock(last) ? tr('{0} 至 {1} 分次检测', { 0: clock(first), 1: clock(last) }) : clock(last)
  const exits = known.length > 1 ? [tr('经过 {0} 个出口，见各项说明', { 0: known.length })] : known
  if (known.length === 1 && ips.size === 1) exits.push(...ips)
  if (known.length && names.has('')) exits.push(tr('部分结果的出口未记录'))
  return { text: [time, ...exits].filter(Boolean).join(' · '), mixed }
}

/** Time and exit of a single result, for a list whose results come from separate checks. */
export function resultOrigin(item: CheckedService, node: string | null): string {
  if (!isMeasured(item)) return ''
  return measuredText(item.at, node === null ? item.exit ?? { name: tr('出口未记录'), ip: null } : null)
}

export function runStats(run: ServiceRun) {
  const settled = run.services.filter((id) => run.items[id] && !run.pending.includes(id))
  return {
    done: settled.length,
    total: run.services.length,
    available: settled.filter((id) => run.items[id]!.status === 'available').length,
  }
}

export const isCancelled = (item: ServiceProbeResult | null | undefined) => Boolean(item) && !isMeasured(item!)

/** The check ran without a verdict, or its request failed. "Unavailable" is a verdict, and cancelling is no failure. */
export function failedServices(run: ServiceRun): string[] {
  return run.services.filter((id) => {
    const item = run.items[id]
    if (run.pending.includes(id) || isCancelled(item)) return false
    return item ? item.status === 'failed' : run.error !== null
  })
}

/** Cancelled before they were measured, or never started. */
export function unfinishedServices(run: ServiceRun): string[] {
  return run.services.filter((id) => {
    const item = run.items[id]
    return !run.pending.includes(id) && (item ? isCancelled(item) : run.error === null)
  })
}

/** What a cancelled check left behind; `null` when nothing was cancelled. */
export function cancelledCheck(runs: readonly ServiceRun[]): { text: string; done: number; total: number; available: number } | null {
  const slots = runs.flatMap((run) => run.services.map((id) => run.items[id]))
  if (!slots.some(isCancelled)) return null
  const measured = slots.filter((item) => item && isMeasured(item))
  const available = measured.filter((item) => item!.status === 'available').length
  const issues = measured.length - available
  return {
    // What was found matters more than the cancelling.
    text: issues ? tr('{0} 项异常，已取消', { 0: issues }) : tr('已取消，未完成'),
    done: measured.length,
    total: slots.length,
    available,
  }
}

export function serviceGroups(run: ServiceRun) {
  const known = CATEGORIES.map((category) => ({
    category: category as string,
    label: probeCategoryLabel(category),
    ids: run.services.filter((id) => PROBE_SERVICES.some((service) => service.id === id && service.category === category)),
  }))
  const other = run.services.filter((id) => !ALL_SERVICE_IDS.includes(id))
  return [...known, { category: 'other', label: tr('其他服务'), ids: other }].filter((group) => group.ids.length)
}

/** `Available · HK · 120 ms`, for reports and screen readers. */
export function verdictText(item: ServiceProbeResult): string {
  if (isCancelled(item)) return probeReasonLabel(item.reason)
  return [
    probeStatusLabel(item.status),
    item.region ?? '',
    item.elapsed_ms > 0 ? probeElapsedLabel(item.elapsed_ms) : '',
    probeReasonLabel(item.reason),
  ].filter(Boolean).join(' · ')
}

export const toStored = (run: ServiceRun): ServiceCheckRun => ({
  node: run.node,
  services: run.services,
  items: Object.values(run.items),
  error: run.error,
})

export const fromStored = (run: ServiceCheckRun): ServiceRun => ({
  node: run.node,
  services: run.services.length ? run.services : run.items.map((item) => item.id),
  items: Object.fromEntries(run.items.map((item) => [item.id, item])),
  pending: [],
  error: run.error,
})
