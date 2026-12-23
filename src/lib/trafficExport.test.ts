import { describe, expect, it } from 'vitest'
import { escapeCsvCell, trafficCsv, trafficExportName, trafficJson, type TrafficExport } from './trafficExport'

const data: TrafficExport = {
  span: { from: '2026-12-20', to: '2026-12-20' },
  period: 'week',
  grouping: 'app',
  entries: [
    { date: '2026-12-20', profile: '=HYPERLINK("x")', group: 'a,b', node: ' @n', direct: false, upload: 1, download: 9 },
  ],
  grouped: [{ label: 'Chrome', upload: 1, download: 9 }],
  daily: [{ date: '2026-12-20', upload: 1, download: 9 }],
  hourly: null,
  isToday: false,
  insights: {
    apps: [{ name: '+cmd', upload: 1, download: 9, proxy: 10, direct: 0 }],
    domains: [{ name: '*other*', upload: 1, download: 9, proxy: 10, direct: 0 }],
    proxy: 10,
    direct: 0,
  },
  insightLabel: (name) => (name === '*other*' ? '其他' : name),
}

describe('traffic export', () => {
  it('names the file after the exported span', () => {
    expect(trafficExportName(data.span, 'csv')).toBe('billow-traffic-2026-12-20.csv')
    expect(trafficExportName({ from: '2026-12-14', to: '2026-12-20' }, 'json')).toBe('billow-traffic-2026-12-14_2026-12-20.json')
  })

  it('defuses formulas in every text cell and leaves numbers alone', () => {
    for (const text of ['=1', '+1', '-1', '@a', '\t=1', '  =1', '\n=1', '＝1']) {
      expect(escapeCsvCell(text).replace(/^"/, ''), JSON.stringify(text)).toMatch(/^'/)
    }
    expect(escapeCsvCell(-5)).toBe('-5')
    expect(escapeCsvCell('a-b')).toBe('a-b')
    const lines = trafficCsv(data).split('\r\n')
    expect(lines[1]).toBe(`2026-12-20,"'=HYPERLINK(""x"")","a,b",' @n,false,9,1,10`)
    expect(lines).toContain("app,'+cmd,9,1,10,10,0")
    expect(lines).toContain('domain,其他,9,1,10,10,0')
  })

  it('writes the span, totals and raw bucket names to JSON', () => {
    const parsed = JSON.parse(trafficJson(data))
    expect(parsed).toMatchObject({ from: '2026-12-20', to: '2026-12-20', range: 'week', totals: { download: 9, upload: 1, total: 10 } })
    expect(parsed.insights.domains[0]).toMatchObject({ name: '其他', raw_name: '*other*', total: 10 })
    expect(parsed).not.toHaveProperty('hourly')
  })
})
