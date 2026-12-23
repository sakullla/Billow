import { afterEach, describe, expect, it } from 'vitest'
import {
  addDays,
  clipSpan,
  isDateKey,
  oldestDay,
  pageAnchor,
  periodSpan,
  planComparison,
  relativeChange,
  spanDays,
  spanLength,
} from './trafficPeriods'

const zone = process.env.TZ
afterEach(() => {
  if (zone === undefined) delete process.env.TZ
  else process.env.TZ = zone
})

describe('traffic periods', () => {
  it('builds days, Monday weeks and months across month and year ends', () => {
    expect(periodSpan('day', '2026-12-24')).toEqual({ from: '2026-12-24', to: '2026-12-24' })
    expect(periodSpan('week', '2026-12-24')).toEqual({ from: '2026-12-21', to: '2026-12-27' })
    expect(periodSpan('week', '2026-12-27')).toEqual({ from: '2026-12-21', to: '2026-12-27' })
    expect(periodSpan('week', '2027-01-01')).toEqual({ from: '2026-12-28', to: '2027-01-03' })
    expect(periodSpan('month', '2026-12-31')).toEqual({ from: '2026-12-01', to: '2026-12-31' })
    expect(periodSpan('month', '2028-02-10')).toEqual({ from: '2028-02-01', to: '2028-02-29' })
    expect(periodSpan('month', '2027-02-10')).toEqual({ from: '2027-02-01', to: '2027-02-28' })
    expect(addDays('2026-12-31', 1)).toBe('2027-01-01')
  })

  it('counts calendar days whatever the clock change', () => {
    for (const name of ['America/New_York', 'Europe/Berlin', 'Asia/Shanghai', 'Pacific/Apia']) {
      process.env.TZ = name
      // Clocks go back on 2026-11-01 and forward on 2026-03-08 in New York.
      expect(addDays('2026-11-01', 1), name).toBe('2026-11-02')
      expect(addDays('2026-03-08', 1), name).toBe('2026-03-09')
      expect(spanLength({ from: '2026-10-26', to: '2026-11-01' }), name).toBe(7)
      expect(spanDays({ from: '2026-03-07', to: '2026-03-09' }), name).toEqual(['2026-03-07', '2026-03-08', '2026-03-09'])
      expect(periodSpan('week', '2026-11-01'), name).toEqual({ from: '2026-10-26', to: '2026-11-01' })
    }
  })

  it('stops paging at the retention boundary and at today', () => {
    const today = '2026-12-24'
    const oldest = oldestDay(today, 90)
    expect(oldest).toBe('2026-09-26')
    expect(pageAnchor(periodSpan('day', today), 1, oldest, today)).toBeNull()
    expect(pageAnchor(periodSpan('day', oldest), -1, oldest, today)).toBeNull()
    expect(pageAnchor(periodSpan('month', '2026-10-05'), -1, oldest, today)).toBe('2026-09-30')
    expect(pageAnchor(periodSpan('month', '2026-09-30'), -1, oldest, today)).toBeNull()
    expect(pageAnchor(periodSpan('week', '2026-12-15'), 1, oldest, today)).toBe('2026-12-21')
    expect(clipSpan(periodSpan('month', '2026-09-30'), oldest, today)).toEqual({ from: oldest, to: '2026-09-30' })
    expect(clipSpan(periodSpan('week', today), oldest, today)).toEqual({ from: '2026-12-21', to: today })
  })

  it('accepts real dates only', () => {
    expect(isDateKey('2026-12-24')).toBe(true)
    expect(isDateKey('2026-02-30')).toBe(false)
    expect(isDateKey('')).toBe(false)
  })
})

describe('traffic comparison', () => {
  const context = { today: '2026-12-24', hour: 14, oldest: '2026-09-26', recordedSince: '2026-10-01' }

  it('compares today with the same hours of yesterday, across midnight', () => {
    expect(planComparison('day', periodSpan('day', '2026-12-24'), context)).toEqual({
      basis: 'hours',
      current: { from: '2026-12-24', to: '2026-12-24' },
      previous: { from: '2026-12-23', to: '2026-12-23' },
      untilHour: 14,
    })
    // Right after midnight no hour is finished; the day before is now a finished day.
    const midnight = { ...context, today: '2026-12-25', hour: 0 }
    expect(planComparison('day', periodSpan('day', '2026-12-25'), midnight)).toBe('just-started')
    expect(planComparison('day', periodSpan('day', '2026-12-24'), midnight)).toMatchObject({ basis: 'full' })
  })

  it('compares running weeks and months through yesterday with as many days', () => {
    expect(planComparison('week', periodSpan('week', '2026-12-24'), context)).toEqual({
      basis: 'days',
      current: { from: '2026-12-21', to: '2026-12-23' },
      previous: { from: '2026-12-14', to: '2026-12-16' },
      untilHour: null,
    })
    expect(planComparison('month', periodSpan('month', '2026-12-24'), context)).toMatchObject({
      current: { from: '2026-12-01', to: '2026-12-23' },
      previous: { from: '2026-11-01', to: '2026-11-23' },
    })
    // On a Monday the week has no finished day yet.
    expect(planComparison('week', periodSpan('week', '2026-12-21'), { ...context, today: '2026-12-21' })).toBe('just-started')
    // February cannot supply 30 days for the end of March.
    expect(planComparison('month', periodSpan('month', '2027-03-31'), {
      today: '2027-03-31', hour: 9, oldest: '2027-01-01', recordedSince: '2027-01-02',
    })).toBe('length')
  })

  it('compares finished periods as a whole and only at equal length', () => {
    expect(planComparison('week', periodSpan('week', '2026-12-15'), context)).toMatchObject({
      basis: 'full', previous: { from: '2026-12-07', to: '2026-12-13' },
    })
    expect(planComparison('month', periodSpan('month', '2026-11-10'), context)).toBe('length')
    expect(planComparison('custom', { from: '2026-12-10', to: '2026-12-12' }, context)).toMatchObject({
      basis: 'full', previous: { from: '2026-12-07', to: '2026-12-09' },
    })
    expect(planComparison('custom', { from: '2026-12-20', to: '2026-12-24' }, context)).toMatchObject({
      basis: 'days',
      current: { from: '2026-12-20', to: '2026-12-23' },
      previous: { from: '2026-12-15', to: '2026-12-18' },
    })
  })

  it('needs complete earlier records', () => {
    const day = periodSpan('day', '2026-12-24')
    expect(planComparison('day', day, { ...context, recordedSince: null })).toBe('no-history')
    expect(planComparison('day', day, { ...context, recordedSince: '2026-12-24' })).toBe('no-history')
    // Recording began during yesterday.
    expect(planComparison('day', day, { ...context, recordedSince: '2026-12-23' })).toBe('no-history')
    expect(planComparison('week', periodSpan('week', '2026-09-30'), { ...context, recordedSince: context.oldest })).toBe('no-history')
    // The oldest kept day is first only because older ones were dropped.
    expect(planComparison('day', periodSpan('day', '2026-09-27'), { ...context, recordedSince: context.oldest })).toMatchObject({ basis: 'full' })
  })

  it('reports no change without a baseline', () => {
    expect(relativeChange(120, 100)).toBeCloseTo(0.2)
    expect(relativeChange(50, 100)).toBeCloseTo(-0.5)
    expect(relativeChange(50, 0)).toBeNull()
  })
})
