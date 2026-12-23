import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { nextTick } from 'vue'
import DailyBars from './DailyBars.vue'
import { daySlots, hourSlots } from './traffic/labels'

let wrapper: ReturnType<typeof mount> | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

const MB = 1024 ** 2
const slots = daySlots(
  { from: '2026-12-21', to: '2026-12-27' },
  '2026-12-24',
  new Map([
    ['2026-12-22', { upload: 100 * MB, download: 900 * MB }],
    ['2026-12-23', { upload: 0, download: 1500 * MB }],
    ['2026-12-24', { upload: 1, download: 0 }],
  ]),
  (date) => date >= '2026-12-22',
)

function setup(props: Record<string, unknown> = {}) {
  wrapper = mount(DailyBars, { props: { slots, label: '每日流量', selectable: true, ...props }, attachTo: document.body })
  return wrapper
}

describe('DailyBars', () => {
  it('labels the scale with round values above the peak', () => {
    const ticks = setup().findAll('[data-testid="traffic-bar-tick"]').map((tick) => tick.text())
    expect(ticks).toEqual(['0', '0.5 GB', '1 GB', '1.5 GB'])
    const small = mount(DailyBars, { props: { slots: hourSlots([{ hour: 3, upload: 0, download: 3 }], null), mode: 'hourly', label: 'x' } })
    expect(small.findAll('[data-testid="traffic-bar-tick"]').map((tick) => tick.text())).toEqual(['0', '1 B', '2 B', '3 B'])
    small.unmount()
  })

  it('reads out the busiest column, then the pointed one, then the selected one', async () => {
    const chart = setup()
    const readout = () => chart.get('[data-testid="traffic-bar-readout"]').text()
    expect(readout()).toContain('最高')
    expect(readout()).toContain('12月23日')
    const plot = chart.get<HTMLElement>('.daily-bars-plot')
    plot.element.getBoundingClientRect = () => ({ left: 0, width: 700, top: 0, right: 700, bottom: 100, height: 100, x: 0, y: 0, toJSON: () => ({}) })
    // A finger sliding over the plot reads each column without selecting it.
    await plot.trigger('pointermove', { clientX: 150, pointerType: 'touch' })
    expect(readout()).toContain('12月22日')
    expect(readout()).toContain('900 MB')
    expect(readout()).toContain('100 MB')
    expect(chart.emitted('select')).toBeUndefined()
    await plot.trigger('pointerleave', { pointerType: 'mouse' })
    await chart.setProps({ selected: '2026-12-24' })
    expect(readout()).toContain('12月24日')
  })

  it('moves with the arrow keys as one tab stop, skips days without data and selects with a click', async () => {
    const chart = setup()
    const bars = chart.findAll<HTMLButtonElement>('[data-testid="traffic-daily-bar"]')
    expect(bars).toHaveLength(7)
    expect(bars.filter((bar) => bar.attributes('tabindex') === '0').map((bar) => bar.attributes('data-slot'))).toEqual(['2026-12-24'])
    expect(bars[1]!.attributes('aria-label')).toBe('12月22日 周二: 下载 900 MB, 上传 100 MB')
    expect(bars[0]!.attributes('aria-label')).toContain('没有记录')
    expect(bars[5]!.attributes('aria-label')).toContain('还没到')

    bars[3]!.element.focus()
    await bars[3]!.trigger('keydown', { key: 'ArrowRight' })
    await nextTick()
    expect(document.activeElement).toBe(bars[3]!.element)
    await bars[3]!.trigger('keydown', { key: 'Home' })
    await nextTick()
    await nextTick()
    // Home lands on the first day that has records.
    expect(document.activeElement).toBe(bars[1]!.element)
    expect(chart.get('[data-testid="traffic-bar-readout"]').text()).toContain('12月22日')
    await bars[1]!.trigger('click')
    await bars[0]!.trigger('click')
    await bars[6]!.trigger('click')
    expect(chart.emitted('select')).toEqual([['2026-12-22']])
  })

  it('leaves room for the last date on the axis', () => {
    const month = daySlots({ from: '2026-12-01', to: '2026-12-31' }, '2026-12-31', new Map(), () => true)
    const labels = (count: number) => {
      const chart = mount(DailyBars, { props: { slots: month.slice(0, count), label: 'x' } })
      const result = chart.findAll('.daily-bar-label').map((item) => item.text()).filter(Boolean)
      expect(chart.classes('narrow')).toBe(count > 7)
      chart.unmount()
      return result
    }
    expect(labels(31)).toEqual(['12/1', '12/8', '12/15', '12/22', '12/31'])
    // 12/9 would touch 12/10.
    expect(labels(10)).toEqual(['12/1', '12/3', '12/5', '12/7', '12/10'])
    expect(labels(7)).toHaveLength(7)
  })

  it('marks the hours of today that have not come yet', () => {
    const hours = hourSlots([{ hour: 9, upload: 1, download: 1 }], 10)
    expect(hours[9]!.state).toBeUndefined()
    expect(hours[8]!.state).toBeUndefined()
    expect(hours[11]!.state).toBe('future')
  })
})
