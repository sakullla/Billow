import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { formatSpeed } from '../lib/format'
import TrafficChart from './TrafficChart.vue'

afterEach(() => {
  document.body.innerHTML = ''
})

/** Every on-curve point of a path: the M start and each C / L end point. */
function curvePoints(d: string): { x: number; y: number }[] {
  const points: { x: number; y: number }[] = []
  for (const segment of d.match(/[MLC][^MLCZ]*/g) ?? []) {
    const numbers = segment.slice(1).trim().split(/[\s,]+/).map(Number)
    points.push({ x: numbers[numbers.length - 2]!, y: numbers[numbers.length - 1]! })
  }
  return points
}

function zeros(count: number): number[] {
  return Array.from({ length: count }, () => 0)
}

describe('TrafficChart', () => {
  it('keeps the default linear chart: whole window, original padding and the peak in the header', () => {
    const down = [...zeros(57), 0, 256, 1024]
    const wrapper = mount(TrafficChart, { props: { up: zeros(60), down, height: 100 } })

    expect(wrapper.find('.chart-wrap').attributes('data-scale')).toBe('linear')
    expect(wrapper.find('.chart-wrap').classes()).not.toContain('soft')
    const points = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    expect(points).toHaveLength(60)
    // Linear share of a 1 KB axis inside the original 5px top / 3px bottom padding.
    expect(points[59]!.y).toBeCloseTo(5, 1)
    expect(points[58]!.y).toBeCloseTo(97 - 0.25 * 92, 1)
    expect(points[0]!.y).toBeCloseTo(97, 1)
    expect(wrapper.find('.chart-head [data-testid="chart-peak"]').text()).toContain('1.00 KB/s')
    expect(wrapper.find('.chart-peak-float').exists()).toBe(false)
    // The original gradient strength.
    expect(wrapper.find('linearGradient stop').attributes('stop-opacity')).toBe('0.3')
  })

  it('keeps the fixed per-second axis and draws post-connect samples only at the right edge, on a lifted sqrt scale', () => {
    // A sample from before the session sits in the window but is not drawn.
    const down = [9000, ...zeros(56), 0, 5120, 20480]
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down, height: 100, scale: 'sqrt', samples: 3 },
    })

    expect(wrapper.find('.chart-wrap').attributes('data-scale')).toBe('sqrt')
    expect(wrapper.find('.chart-wrap').classes()).toContain('soft')
    const points = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    // Fixed 60-slot axis: three seconds take the last three slots, not the whole width.
    expect(points).toHaveLength(60)
    expect(points[0]!.x).toBe(0)
    expect(points[59]!.x).toBe(600)
    expect(points[57]!.x).toBeCloseTo((57 * 600) / 59, 1)
    // Zero sits on the lifted 16% baseline, not the bottom edge; the slots before the session stay on it.
    const baseline = 94 - 0.16 * 88
    expect(points[0]!.y).toBeCloseTo(baseline, 1)
    expect(points.slice(0, 56).every((point) => Math.abs(point.y - baseline) < 0.1)).toBe(true)
    // The newest point is exact (the highest, at the 6px top padding); the curve rises only at the right.
    expect(points[59]!.y).toBeCloseTo(6, 1)
    expect(points[58]!.y).toBeLessThan(baseline - 10)

    // The peak label leaves the header, floats level with the highest point and sits to its left.
    expect(wrapper.find('.chart-head [data-testid="chart-peak"]').exists()).toBe(false)
    const peak = wrapper.find('.chart-peak-float')
    expect(peak.attributes('data-testid')).toBe('chart-peak')
    expect(peak.text()).toContain('20.0 KB/s')
    const style = (peak.element as HTMLElement).style
    expect(style.top).toBe('6px')
    expect(style.right).toContain('8px')
    expect(style.left).toBe('')
    expect(wrapper.find('linearGradient stop').attributes('stop-opacity')).toBe('0.4')
  })

  it('starts a fresh session as a short ramp at the right edge, not a full-width band', () => {
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down: zeros(60), height: 64, scale: 'sqrt', samples: 0, live: { up: 40_000, down: 432_000 } },
    })
    const baseline = 58 - 0.16 * 52
    const down = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    expect(down).toHaveLength(60)
    // Only the newest slot carries the live rate; the left of the chart stays on the baseline.
    expect(down[59]!.y).toBeLessThan(30)
    expect(down.slice(0, 57).every((point) => Math.abs(point.y - baseline) < 0.1)).toBe(true)
    const lifted = down.filter((point) => point.y < baseline - 0.5)
    expect(Math.min(...lifted.map((point) => point.x))).toBeGreaterThan(560)
    expect(wrapper.find('.chart-wrap').classes()).not.toContain('idle')
    expect(wrapper.find('[data-testid="chart-peak"]').text()).toContain(formatSpeed(432_000))
    expect(wrapper.find('[data-testid="chart-idle"]').exists()).toBe(false)

    // One sample: the collected point is the newest slot, everything before it stays on the baseline.
    const one = mount(TrafficChart, {
      props: { up: zeros(60), down: [7777, ...zeros(58), 100_000], height: 64, scale: 'sqrt', samples: 1, live: { up: 0, down: 200_000 } },
    })
    const points = curvePoints(one.find('.chart-line.down').attributes('d')!)
    expect(points).toHaveLength(60)
    expect(points[59]!.y).toBeLessThan(baseline - 10)
    expect(points.slice(0, 57).every((point) => Math.abs(point.y - baseline) < 0.1)).toBe(true)
    expect(one.find('[data-testid="chart-peak"]').text()).toContain(formatSpeed(100_000))
  })

  it('hovers only the collected span, never invented seconds before connecting', async () => {
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down: [...zeros(58), 1000, 2000], height: 64, scale: 'sqrt', samples: 2 },
    })
    const chart = wrapper.find('.chart')
    ;(chart.element as HTMLElement).getBoundingClientRect = () =>
      ({ left: 0, top: 0, width: 300, height: 64, right: 300, bottom: 64, x: 0, y: 0, toJSON: () => ({}) }) as DOMRect
    // Pointer at the far left: the readout clamps to the oldest collected second.
    await chart.trigger('pointermove', { clientX: 0, pointerType: 'mouse' })
    const tooltip = wrapper.find('[data-testid="chart-tooltip"]')
    expect(tooltip.text()).toContain('1 秒前')
    expect(tooltip.text()).toContain(formatSpeed(1000))
  })

  it('draws idle as a lifted baseline with an idle note, never hugging the bottom', () => {
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down: zeros(60), height: 64, scale: 'sqrt', samples: 0, live: { up: 0, down: 0 } },
    })
    const points = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    expect(points).toHaveLength(60)
    const baseline = 58 - 0.16 * 52
    expect(points.every((point) => Math.abs(point.y - baseline) < 0.1)).toBe(true)
    expect(wrapper.find('.chart-wrap').classes()).toContain('idle')
    expect(wrapper.find('[data-testid="chart-peak"]').exists()).toBe(false)
    const note = wrapper.find('[data-testid="chart-idle"]')
    expect(note.text()).toBe('空闲')
    expect((note.element as HTMLElement).style.top).toBe(`${baseline.toFixed(2).replace(/0+$/, '')}px`)

    // The desktop chart has no idle note.
    const desktop = mount(TrafficChart, { props: { up: zeros(60), down: zeros(60), height: 64 } })
    expect(desktop.find('[data-testid="chart-idle"]').exists()).toBe(false)
  })

  it('turns a lone 5 KB/s blip in an idle minute into a gentle hill, not a full-height spike', () => {
    const down = zeros(60)
    down[30] = 5 * 1024
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down, height: 100, scale: 'sqrt', samples: 60, live: { up: 0, down: 0 } },
    })
    const points = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    expect(points).toHaveLength(60)
    const baseline = 94 - 0.16 * 88
    const top = Math.min(...points.map((point) => point.y))
    // The blip stays well under half the plot and its neighbours rise with it.
    expect(top).toBeCloseTo(points[30]!.y, 5)
    expect(top).toBeGreaterThan(94 - 0.45 * 88)
    expect(points[29]!.y).toBeLessThan(baseline - 1)
    expect(points[31]!.y).toBeLessThan(baseline - 1)
    // Quiet seconds sit on the lifted baseline, not the bottom edge.
    expect(points[0]!.y).toBeCloseTo(baseline, 1)
    // The peak label names the raw rate and floats level with the drawn top.
    const peak = wrapper.find('.chart-peak-float')
    expect(peak.text()).toContain('5.00 KB/s')
    expect(parseFloat((peak.element as HTMLElement).style.top)).toBeCloseTo(top, 1)
  })

  it('takes the peak from the drawn window only', () => {
    const down = [9000, ...zeros(56), 100, 200, 300]
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down, height: 64, scale: 'sqrt', samples: 3 },
    })
    // The 9000 B/s sample from before the window is not the peak.
    const peak = wrapper.find('[data-testid="chart-peak"]')
    expect(peak.text()).toContain('300 B/s')
    expect(peak.text()).not.toContain('KB/s')
  })

  it('hides floating peak badge during pointer inspection and restores it on leave', async () => {
    const down = [...zeros(57), 2048, 4096, 8192]
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down, height: 82, scale: 'sqrt', samples: 3 },
    })
    expect(wrapper.find('.chart-peak-float').exists()).toBe(true)

    const chart = wrapper.find('.chart')
    ;(chart.element as HTMLElement).getBoundingClientRect = () =>
      ({ left: 0, top: 0, width: 300, height: 82, right: 300, bottom: 82, x: 0, y: 0, toJSON: () => ({}) }) as DOMRect

    await chart.trigger('pointermove', { clientX: 300, pointerType: 'mouse' })
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(true)
    expect(wrapper.find('.chart-peak-float').exists()).toBe(false)
    expect(wrapper.find('.chart-cursor').exists()).toBe(true)

    await chart.trigger('pointerleave', { pointerType: 'mouse' })
    expect(wrapper.find('[data-testid="chart-tooltip"]').exists()).toBe(false)
    expect(wrapper.find('.chart-peak-float').exists()).toBe(true)
  })
})
