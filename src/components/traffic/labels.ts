import { locale, tr } from '../../lib/i18n'
import type { TrafficPeriodKind } from '../../lib/toolResults'
import { addDays, includesDay, spanDays, type ComparisonGap, type ComparisonPlan, type DateSpan } from '../../lib/trafficPeriods'
import type { HourlyTrafficPoint } from '../../lib/types'

/** One column of the bar chart. */
export interface BarSlot {
  key: string
  /** Short text on the axis. */
  tick: string
  /** Full name in the readout and for screen readers. */
  title: string
  upload: number
  download: number
  /** `future`: not there yet; `missing`: nothing was recorded, which is not zero. */
  state?: 'future' | 'missing'
}

function format(key: string, options: Intl.DateTimeFormatOptions): string {
  return new Intl.DateTimeFormat(locale.value === 'en' ? 'en-US' : 'zh-CN', { ...options, timeZone: 'UTC' })
    .format(new Date(`${key}T00:00:00Z`))
}

/** `12月20日` / `Dec 20`, with the year when it is not this one. */
export function dayLabel(key: string, today: string): string {
  const year = key.slice(0, 4) === today.slice(0, 4) ? {} : { year: 'numeric' as const }
  return format(key, { ...year, month: locale.value === 'en' ? 'short' : 'long', day: 'numeric' })
}

export function fullDayLabel(key: string, today: string): string {
  const weekday = format(key, { weekday: 'short' })
  return locale.value === 'en' ? `${weekday}, ${dayLabel(key, today)}` : `${dayLabel(key, today)} ${weekday}`
}

export function spanLabel({ from, to }: DateSpan, today: string): string {
  return from === to ? fullDayLabel(from, today) : `${dayLabel(from, today)} – ${dayLabel(to, today)}`
}

/** 今天, 上周, 11 月 … and plain dates for everything without a name of its own. */
export function periodTitle(kind: TrafficPeriodKind, span: DateSpan, today: string): string {
  const current = includesDay(span, today)
  if (kind === 'day') {
    if (current) return tr('今天')
    if (span.to === addDays(today, -1)) return tr('昨天')
  } else if (kind === 'week') {
    if (current) return tr('本周')
    if (includesDay(span, addDays(today, -7))) return tr('上周')
  } else if (kind === 'month') {
    if (current) return tr('本月')
    const [year, month] = span.from.split('-').map(Number)
    const thisYear = span.from.slice(0, 4) === today.slice(0, 4)
    if (locale.value === 'en') return format(span.from, { ...(thisYear ? {} : { year: 'numeric' as const }), month: 'long' })
    return thisYear ? `${month} 月` : `${year} 年 ${month} 月`
  }
  return spanLabel(span, today)
}

/** What the change is measured against. */
export function comparisonLabel(kind: TrafficPeriodKind, plan: ComparisonPlan, days: number): string {
  if (plan.basis === 'hours') return tr('较昨天同一时段')
  if (kind === 'day') return tr('较前一天')
  if (kind === 'week') return plan.basis === 'days' ? tr('较上周同期') : tr('较前一周')
  if (kind === 'month') return plan.basis === 'days' ? tr('较上月同期') : tr('较前一个月')
  return days === 1 ? tr('较前一天') : tr('较之前 {0} 天', { 0: days })
}

export function comparisonGapLabel(gap: ComparisonGap, kind: TrafficPeriodKind): string {
  if (gap === 'just-started') return kind === 'day' ? tr('满一小时后开始对比') : tr('满一天后开始对比')
  if (gap === 'length') return tr('与上一周期天数不同，不作对比')
  return tr('之前的记录不足，暂无对比')
}

export const clockLabel = (hour: number) => `${String(hour).padStart(2, '0')}:00`

export function hourTitle(hour: number): string {
  return `${clockLabel(hour)} – ${clockLabel(hour + 1)}`
}

/** All days of the span: later ones as `future`, days without records as `missing`. */
export function daySlots(
  span: DateSpan,
  today: string,
  usage: ReadonlyMap<string, { upload: number; download: number }>,
  recorded: (date: string) => boolean,
): BarSlot[] {
  return spanDays(span).map((date) => {
    const sum = usage.get(date)
    const [, month, day] = date.split('-').map(Number)
    return {
      key: date,
      tick: `${month}/${day}`,
      title: fullDayLabel(date, today),
      upload: sum?.upload ?? 0,
      download: sum?.download ?? 0,
      state: date > today ? 'future' : !sum && !recorded(date) ? 'missing' : undefined,
    }
  })
}

/** 24 hours; `currentHour` is set for today, whose later hours have not come yet. */
export function hourSlots(points: readonly HourlyTrafficPoint[], currentHour: number | null): BarSlot[] {
  const byHour = new Map(points.map((point) => [point.hour, point]))
  return Array.from({ length: 24 }, (_, hour) => {
    const { upload, download } = byHour.get(hour) ?? { upload: 0, download: 0 }
    return {
      key: String(hour),
      tick: clockLabel(hour),
      title: hourTitle(hour),
      upload,
      download,
      state: currentHour !== null && hour > currentHour && upload + download === 0 ? 'future' : undefined,
    }
  })
}
