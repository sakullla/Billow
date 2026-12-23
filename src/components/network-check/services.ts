import { tr } from '../../lib/i18n'
import { probeCategoryLabel, probeElapsedLabel, probeReasonLabel, probeStatusLabel } from '../../lib/i18n/diagnostics'
import type { CheckedService, ServiceCheckRun } from '../../lib/toolResults'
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
export function mergeResult(run: ServiceRun, result: ServiceProbeResult, at: number, signature: string) {
  run.pending = run.pending.filter((id) => id !== result.id)
  if (result.reason === 'cancelled' && run.items[result.id]) return
  run.items = { ...run.items, [result.id]: { ...result, at, signature } }
}

export function runStats(run: ServiceRun) {
  const settled = run.services.filter((id) => run.items[id] && !run.pending.includes(id))
  return {
    done: settled.length,
    total: run.services.length,
    available: settled.filter((id) => run.items[id]!.status === 'available').length,
  }
}

/** No verdict yet: the request failed, was cancelled or never ran. "Unavailable" is a verdict. */
export function failedServices(run: ServiceRun): string[] {
  return run.services.filter((id) => !run.pending.includes(id) && (run.items[id]?.status ?? 'failed') === 'failed')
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
