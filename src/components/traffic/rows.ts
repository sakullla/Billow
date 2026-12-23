import { compareText } from '../../lib/format'
import { t, tr } from '../../lib/i18n'
import { insightNameLabel } from '../../lib/i18n/diagnostics'
import {
  INSIGHT_OTHER,
  INSIGHT_UNKNOWN_APP,
  TRAFFIC_DIRECT,
  type InsightRow,
  type TrafficDetailKind,
  type TrafficGrouping,
  type TrafficHistoryEntry,
} from '../../lib/types'

export type TrafficRowKind = TrafficGrouping | 'app' | 'domain'
export type TrafficSort = 'total' | 'download' | 'upload'

/** What a detail page shows. `key` finds the history rows, `name` the link rows. */
export interface TrafficTarget {
  kind: TrafficRowKind
  key: string
  name: string
  label: string
}

export interface TrafficRow {
  key: string
  label: string
  total: number
  /** Null when only the total is known (proxy or direct share of an app). */
  upload: number | null
  download: number | null
  /** Bucket rows read quieter than named ones. */
  quiet: boolean
  /** 其他 stays at the end, however large it is. */
  last: boolean
  /** Null when there is nothing further to open. */
  target: TrafficTarget | null
}

export interface Usage {
  upload: number
  download: number
}

export const isLinkKind = (kind: TrafficRowKind): kind is TrafficDetailKind =>
  kind === 'app' || kind === 'domain' || kind === 'node'

export function sumUsage(items: readonly Usage[]): Usage {
  let upload = 0
  let download = 0
  for (const item of items) {
    upload += item.upload
    download += item.download
  }
  return { upload, download }
}

/** Identity of a history row in a grouping; DIRECT/REJECT shares one row everywhere. */
export function historyKey(entry: TrafficHistoryEntry, grouping: TrafficGrouping): string {
  if (entry.direct) return 'direct'
  if (grouping === 'profile') {
    return entry.profile_id
      ? `profile-id:${JSON.stringify([entry.profile_id, entry.profile])}`
      : `profile:${entry.profile}`
  }
  return `${grouping}:${grouping === 'group' ? entry.group : entry.node}`
}

const directTarget = (): TrafficTarget => ({
  kind: 'node',
  key: 'direct',
  name: TRAFFIC_DIRECT,
  label: t('traffic.direct'),
})

export function historyRows(entries: readonly TrafficHistoryEntry[], grouping: TrafficGrouping): TrafficRow[] {
  const rows = new Map<string, TrafficRow & { upload: number; download: number; profileId?: string }>()
  for (const entry of entries) {
    const key = historyKey(entry, grouping)
    let row = rows.get(key)
    if (!row) {
      const name = entry.direct ? '' : entry[grouping]
      const label = entry.direct ? t('traffic.direct') : name || t('traffic.unknown')
      row = {
        key,
        label,
        total: 0,
        upload: 0,
        download: 0,
        quiet: entry.direct || !name,
        last: false,
        target: entry.direct
          ? directTarget()
          : name || grouping !== 'node' ? { kind: grouping, key, name, label } : null,
        profileId: entry.profile_id,
      }
      rows.set(key, row)
    }
    row.upload += entry.upload
    row.download += entry.download
    row.total += entry.upload + entry.download
  }
  const result = [...rows.values()].filter((row) => row.total > 0)
  if (grouping === 'profile') {
    const counts = new Map<string, number>()
    for (const row of result) counts.set(row.label, (counts.get(row.label) ?? 0) + 1)
    for (const row of result) {
      if (row.key === 'direct' || (counts.get(row.label) ?? 0) < 2) continue
      row.label = `${row.label} (${row.profileId || t('traffic.legacyProfile')})`
      if (row.target) row.target.label = row.label
    }
  }
  return result
}

export function linkNameLabel(kind: TrafficDetailKind, name: string): string {
  if (kind === 'node' && name === TRAFFIC_DIRECT) return t('traffic.direct')
  if (kind === 'domain' && name === INSIGHT_UNKNOWN_APP) return tr('未知域名')
  return insightNameLabel(name)
}

/** App, domain or node rows; `route` keeps only the bytes that went that way. */
export function insightRowsOf(
  items: readonly InsightRow[],
  kind: TrafficDetailKind,
  route: 'all' | 'proxy' | 'direct' = 'all',
): TrafficRow[] {
  return items.flatMap((item) => {
    const total = route === 'all' ? item.upload + item.download : item[route]
    if (total <= 0) return []
    const label = linkNameLabel(kind, item.name)
    const key = kind === 'node' && item.name === TRAFFIC_DIRECT ? 'direct' : `${kind}:${item.name}`
    return [{
      key,
      label,
      total,
      upload: route === 'all' ? item.upload : null,
      download: route === 'all' ? item.download : null,
      quiet: item.name === INSIGHT_OTHER || item.name === INSIGHT_UNKNOWN_APP || item.name === TRAFFIC_DIRECT,
      last: item.name === INSIGHT_OTHER,
      target: { kind, key, name: item.name, label },
    }]
  })
}

export function sortRows(rows: readonly TrafficRow[], sort: TrafficSort): TrafficRow[] {
  return [...rows].sort((left, right) =>
    Number(left.last) - Number(right.last) ||
    (right[sort] ?? right.total) - (left[sort] ?? left.total) ||
    right.total - left.total ||
    compareText(left.label, right.label))
}

/** `57%`; a share that rounds to nothing still reads as something. */
export function percentLabel(part: number, whole: number): string {
  if (whole <= 0 || part <= 0) return '0%'
  const share = Math.min(100, (part / whole) * 100)
  return share < 1 ? '<1%' : `${Math.round(share)}%`
}
