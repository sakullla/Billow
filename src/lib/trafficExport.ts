import type { HourlyTrafficPoint, InsightRow, InsightsView, TrafficHistoryEntry } from './types'
import type { DateSpan } from './trafficPeriods'

/** What the stats dialog shows right now; both formats cover exactly this span. */
export interface TrafficExport {
  span: DateSpan
  period: string
  grouping: string
  entries: TrafficHistoryEntry[]
  grouped: { label: string; upload: number; download: number }[]
  daily: { date: string; upload: number; download: number }[]
  /** Hours of a single-day span; null when there are none. */
  hourly: HourlyTrafficPoint[] | null
  /** The span is today, which older readers of the file know as `hourly_today`. */
  isToday: boolean
  insights: InsightsView | null
  /** Display name of the bucket rows. */
  insightLabel: (name: string) => string
}

export function trafficExportName({ from, to }: DateSpan, ext: 'csv' | 'json'): string {
  return `billow-traffic-${from === to ? from : `${from}_${to}`}.${ext}`
}

/** Quote a cell, and keep spreadsheets from running names that look like formulas. */
export function escapeCsvCell(value: string | number | boolean): string {
  let text = String(value)
  if (typeof value === 'string' && /^\s*[=+\-@＝＋－＠\t\r\n]/.test(text)) text = `'${text}`
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

export function trafficCsv(data: TrafficExport): string {
  const row = (cells: (string | number | boolean)[]) => cells.map(escapeCsvCell).join(',')
  const lines = ['date,profile,group,node,direct,download,upload,total']
  for (const entry of data.entries) {
    const { date, profile, group, node, direct, download, upload } = entry
    lines.push(row([date, profile, group, node, direct, download, upload, download + upload]))
  }
  const insights: [string, InsightRow][] = [
    ...(data.insights?.apps ?? []).map((item): [string, InsightRow] => ['app', item]),
    ...(data.insights?.domains ?? []).map((item): [string, InsightRow] => ['domain', item]),
  ]
  if (insights.length) lines.push('', 'insight_kind,name,download,upload,total,proxy,direct')
  for (const [kind, item] of insights) {
    const { name, download, upload, proxy, direct } = item
    lines.push(row([kind, data.insightLabel(name), download, upload, download + upload, proxy, direct]))
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`
}

export function trafficJson(data: TrafficExport, exportedAt = new Date()): string {
  const withTotal = <T extends { upload: number; download: number }>(item: T) => ({
    ...item,
    total: item.download + item.upload,
  })
  const totals = data.entries.reduce(
    (sum, entry) => ({ download: sum.download + entry.download, upload: sum.upload + entry.upload }),
    { download: 0, upload: 0 },
  )
  const insightRows = (rows: InsightRow[]) =>
    rows.map((item) => ({ ...withTotal(item), name: data.insightLabel(item.name), raw_name: item.name }))
  return JSON.stringify({
    exported_at: exportedAt.toISOString(),
    range: data.period,
    from: data.span.from,
    to: data.span.to,
    grouping: data.grouping,
    totals: withTotal(totals),
    grouped: data.grouped.map(({ label, download, upload }) => withTotal({ label, download, upload })),
    daily: data.daily,
    ...(data.hourly ? { hourly: data.hourly, ...(data.isToday ? { hourly_today: data.hourly } : {}) } : {}),
    entries: data.entries,
    ...(data.insights
      ? {
          insights: {
            proxy: data.insights.proxy,
            direct: data.insights.direct,
            apps: insightRows(data.insights.apps),
            domains: insightRows(data.insights.domains),
          },
        }
      : {}),
  }, null, 2)
}
