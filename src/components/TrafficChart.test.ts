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

  it('draws only post-connect samples on a lifted sqrt scale with 6px padding and a peak label on the highest point', () => {
    const down = [...zeros(57), 0, 5120, 20480]
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down, height: 100, scale: 'sqrt', samples: 3 },
    })

    expect(wrapper.find('.chart-wrap').attributes('data-scale')).toBe('sqrt')
    expect(wrapper.find('.chart-wrap').classes()).toContain('soft')
    const points = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    // The zero pre-fill before connecting is not drawn.
    expect(points).toHaveLength(3)
    expect(points[0]!.x).toBe(0)
    expect(points[2]!.x).toBe(600)
    // Zero sits on the lifted 16% baseline, not the bottom edge; sqrt(5120 / 20480) = 0.5 above it.
    expect(points[0]!.y).toBeCloseTo(94 - 0.16 * 88, 1)
    expect(points[1]!.y).toBeCloseTo(94 - 0.58 * 88, 1)
    expect(points[2]!.y).toBeCloseTo(6, 1)

    // The peak label leaves the header and floats level with the highest point.
    expect(wrapper.find('.chart-head [data-testid="chart-peak"]').exists()).toBe(false)
    const peak = wrapper.find('.chart-peak-float')
    expect(peak.attributes('data-testid')).toBe('chart-peak')
    expect(peak.text()).toContain('20.0 KB/s')
    expect((peak.element as HTMLElement).style.top).toBe('6px')
    expect(wrapper.find('linearGradient stop').attributes('stop-opacity')).toBe('0.4')
  })

  it('seeds a fresh session from the live rate instead of a zero line at the bottom', () => {
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down: zeros(60), height: 64, scale: 'sqrt', samples: 0, live: { up: 40_000, down: 432_000 } },
    })
    const down = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    expect(down).toHaveLength(2)
    // A flat line at the shown rate, well above the lifted baseline.
    expect(down[0]!.y).toBeCloseTo(down[1]!.y, 5)
    expect(down[1]!.y).toBeLessThan(30)
    expect(wrapper.find('.chart-wrap').classes()).not.toContain('idle')
    expect(wrapper.find('[data-testid="chart-peak"]').text()).toContain(formatSpeed(432_000))
    expect(wrapper.find('[data-testid="chart-idle"]').exists()).toBe(false)

    // One sample: the live rate leads into the collected point.
    const one = mount(TrafficChart, {
      props: { up: zeros(60), down: [...zeros(59), 100_000], height: 64, scale: 'sqrt', samples: 1, live: { up: 0, down: 200_000 } },
    })
    const points = curvePoints(one.find('.chart-line.down').attributes('d')!)
    expect(points).toHaveLength(2)
    expect(points[0]!.y).toBeLessThan(points[1]!.y)
    expect(points[1]!.y).toBeLessThan(58 - 0.16 * 52)
  })

  it('draws idle as a lifted baseline with an idle note, never hugging the bottom', () => {
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down: zeros(60), height: 64, scale: 'sqrt', samples: 0, live: { up: 0, down: 0 } },
    })
    const points = curvePoints(wrapper.find('.chart-line.down').attributes('d')!)
    expect(points).toHaveLength(2)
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
})
