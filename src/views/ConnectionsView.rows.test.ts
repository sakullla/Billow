import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

// The desktop connection tables are virtualized at a fixed pitch. If live content
// (stacked ↓/↑ speeds) can grow a row past it, scrollHeight changes on every poll
// and the list jumps while the user scrolls.
describe('ConnectionsView desktop row pitch', () => {
  const source = readFileSync(join(__dirname, 'ConnectionsView.vue'), 'utf8')
  const pitch = Number(/const TABLE_ROW = (\d+)/.exec(source)?.[1])

  it('pins every data row and cell to the virtual TABLE_ROW height', () => {
    expect(pitch).toBeGreaterThan(0)
    const row = /\.conn-table tbody tr:not\(\.v-spacer\) \{([^}]*)\}/.exec(source)?.[1] ?? ''
    const cell = /\.conn-table tbody tr:not\(\.v-spacer\) > td \{([^}]*)\}/.exec(source)?.[1] ?? ''
    expect(row).toContain(`height: ${pitch}px`)
    expect(cell).toContain(`height: ${pitch}px`)
    expect(cell).toContain(`max-height: ${pitch}px`)
    expect(cell).toMatch(/padding-top: 0/)
    expect(cell).toMatch(/padding-bottom: 0/)
  })

  it('keeps the stacked dual speed within the fixed row', () => {
    const dual = /\.conn-speed-dual \{([^}]*)\}/.exec(source)?.[1] ?? ''
    const fontSize = Number(/font-size: ([\d.]+)px/.exec(dual)?.[1])
    const lineHeight = Number(/line-height: ([\d.]+);/.exec(dual)?.[1])
    expect(fontSize * lineHeight * 2).toBeLessThan(pitch - 8)
  })
})
