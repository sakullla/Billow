import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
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

  it('draws only post-connect samples on a sqrt scale with 6px padding and a peak label on the highest point', () => {
    const down = [...zeros(57), 0, 256, 1024]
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
    // sqrt(256 / 1024) = 0.5 of the plot height between the 6px paddings.
    expect(points[0]!.y).toBeCloseTo(94, 1)
    expect(points[1]!.y).toBeCloseTo(94 - 0.5 * 88, 1)
    expect(points[2]!.y).toBeCloseTo(6, 1)

    // The peak label leaves the header and floats level with the highest point.
    expect(wrapper.find('.chart-head [data-testid="chart-peak"]').exists()).toBe(false)
    const peak = wrapper.find('.chart-peak-float')
    expect(peak.attributes('data-testid')).toBe('chart-peak')
    expect(peak.text()).toContain('1.00 KB/s')
    expect((peak.element as HTMLElement).style.top).toBe('6px')
    expect(wrapper.find('linearGradient stop').attributes('stop-opacity')).toBe('0.4')
  })

  it('keeps at least two points so a fresh session draws a flat idle baseline', () => {
    const wrapper = mount(TrafficChart, {
      props: { up: zeros(60), down: zeros(60), height: 64, scale: 'sqrt', samples: 0 },
    })
    expect(curvePoints(wrapper.find('.chart-line.down').attributes('d')!)).toHaveLength(2)
    expect(wrapper.find('.chart-wrap').classes()).toContain('idle')
    expect(wrapper.find('[data-testid="chart-peak"]').exists()).toBe(false)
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
