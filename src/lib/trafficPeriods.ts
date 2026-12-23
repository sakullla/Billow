import type { TrafficPeriodKind } from './toolResults'

/**
 * Calendar arithmetic of the traffic stats: periods, paging inside the retention
 * window and what a period is compared with. Dates are local `YYYY-MM-DD` keys
 * counted as plain calendar days, so a 23- or 25-hour day changes nothing.
 */

/** Both ends are included. */
export interface DateSpan {
  from: string
  to: string
}

const DAY_MS = 86_400_000

function dayNumber(key: string): number {
  const [year = 1970, month = 1, day = 1] = key.split('-').map(Number)
  return Math.round(Date.UTC(year, month - 1, day) / DAY_MS)
}

function dayKey(number: number): string {
  return new Date(number * DAY_MS).toISOString().slice(0, 10)
}

export function isDateKey(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(value) && dayKey(dayNumber(value)) === value
}

export function addDays(key: string, days: number): string {
  return dayKey(dayNumber(key) + days)
}

export function spanLength(span: DateSpan): number {
  return dayNumber(span.to) - dayNumber(span.from) + 1
}

export function spanDays(span: DateSpan): string[] {
  return Array.from({ length: Math.max(0, spanLength(span)) }, (_, index) => addDays(span.from, index))
}

export function includesDay(span: DateSpan, key: string): boolean {
  return key >= span.from && key <= span.to
}

export function sameSpan(left: DateSpan | null | undefined, right: DateSpan | null | undefined): boolean {
  return Boolean(left && right && left.from === right.from && left.to === right.to)
}

/** The oldest day still kept, today included. */
export function oldestDay(today: string, retentionDays: number): string {
  return addDays(today, 1 - Math.max(1, retentionDays))
}

/** The whole day, Monday-based week or month around `anchor`; future days are included. */
export function periodSpan(kind: Exclude<TrafficPeriodKind, 'custom'>, anchor: string): DateSpan {
  if (kind === 'day') return { from: anchor, to: anchor }
  if (kind === 'week') {
    // 1970-01-01 was a Thursday, so day 4 is the first Monday.
    const from = addDays(anchor, -((dayNumber(anchor) + 3) % 7))
    return { from, to: addDays(from, 6) }
  }
  const from = `${anchor.slice(0, 8)}01`
  // Day 32 always lands in the next month; its own day number leads back to the last day.
  const next = addDays(from, 31)
  return { from, to: addDays(next, -Number(next.slice(8))) }
}

/** The part of a span that can hold data. A span entirely outside collapses onto the nearest day. */
export function clipSpan(span: DateSpan, oldest: string, today: string): DateSpan {
  const clamp = (key: string) => (key < oldest ? oldest : key > today ? today : key)
  const from = clamp(span.from)
  const to = clamp(span.to)
  return from <= to ? { from, to } : { from: to, to: from }
}

/** The anchor of the neighbouring period, or null at the retention boundary and at today. */
export function pageAnchor(span: DateSpan, direction: -1 | 1, oldest: string, today: string): string | null {
  const anchor = direction < 0 ? addDays(span.from, -1) : addDays(span.to, 1)
  return anchor < oldest || anchor > today ? null : anchor
}

export interface ComparisonPlan {
  /** `hours`: the same hours of both days; `days`: the same number of finished days; `full`: whole periods. */
  basis: 'hours' | 'days' | 'full'
  current: DateSpan
  previous: DateSpan
  /** With `hours`: only the hours before this one count, on both sides. */
  untilHour: number | null
}

/** Why no change is shown: nothing finished yet, different lengths, or missing earlier records. */
export type ComparisonGap = 'just-started' | 'length' | 'no-history'

export interface ComparisonContext {
  today: string
  /** The current local hour, which is not finished yet. */
  hour: number
  oldest: string
  /** Earliest day with records. */
  recordedSince: string | null
}

export function planComparison(
  kind: TrafficPeriodKind,
  span: DateSpan,
  { today, hour, oldest, recordedSince }: ComparisonContext,
): ComparisonPlan | ComparisonGap {
  const length = spanLength(span)
  const before: DateSpan = kind === 'custom'
    ? { from: addDays(span.from, -length), to: addDays(span.to, -length) }
    : periodSpan(kind, addDays(span.from, -1))

  let plan: ComparisonPlan
  if (span.to < today) {
    if (spanLength(before) !== length) return 'length'
    plan = { basis: 'full', current: span, previous: before, untilHour: null }
  } else if (length === 1) {
    if (hour <= 0) return 'just-started'
    plan = { basis: 'hours', current: span, previous: before, untilHour: hour }
  } else {
    const finished = dayNumber(today) - dayNumber(span.from)
    if (finished <= 0) return 'just-started'
    if (finished > spanLength(before)) return 'length'
    plan = {
      basis: 'days',
      current: { from: span.from, to: addDays(today, -1) },
      previous: { from: before.from, to: addDays(before.from, finished - 1) },
      untilHour: null,
    }
  }
  // The first recorded day usually started part-way, so it is no fair baseline,
  // unless it is only first because older days were dropped.
  const { from } = plan.previous
  if (from < oldest || !recordedSince || from < recordedSince) return 'no-history'
  if (from === recordedSince && recordedSince !== oldest) return 'no-history'
  return plan
}

/** Change against the earlier period, 0.12 for +12%; null without a baseline. */
export function relativeChange(current: number, previous: number): number | null {
  return previous > 0 ? (current - previous) / previous : null
}
