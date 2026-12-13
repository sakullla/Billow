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

  it('pins aggregate cards to the virtual AGG_CARD_ROW height', () => {
    const aggPitch = Number(/const AGG_CARD_ROW = (\d+)/.exec(source)?.[1])
    expect(aggPitch).toBe(84)
    const card = /\.conn-list \.conn\.conn-agg-card \{([^}]*)\}/.exec(source)?.[1] ?? ''
    expect(card).toContain(`height: ${aggPitch}px`)
    expect(card).toContain(`min-height: ${aggPitch}px`)
    expect(card).toContain('overflow: hidden')
  })
})

describe('tool view virtualization pitch & layout alignment', () => {
  const toolsCss = readFileSync(join(__dirname, '../styles/views/tools.css'), 'utf8')
  const rulesSource = readFileSync(join(__dirname, 'RulesView.vue'), 'utf8')
  const appsSource = readFileSync(join(__dirname, 'AppsView.vue'), 'utf8')
  const resourcesSource = readFileSync(join(__dirname, 'ResourcesView.vue'), 'utf8')
  const overrideSource = readFileSync(join(__dirname, '../components/OverrideLibraryModal.vue'), 'utf8')

  it('aligns RulesView desktop ROW_HEIGHT (50px) and AppsView APP_ROW (72px) with tools.css', () => {
    expect(rulesSource).toMatch(/const ROW_HEIGHT = computed\(\(\) => \(props\.compact \? 92 : 50\)\)/)
    expect(toolsCss).toMatch(/\.rule-row\s*\{[^}]*height:\s*50px;/)
    expect(appsSource).toMatch(/const APP_ROW = 72\b/)
    expect(toolsCss).toMatch(/\.app-row\s*\{[^}]*height:\s*72px;/)
  })

  it('removes the artificial 52vh nested scroll box from ResourcesView & tools.css and unifies .diff-line grid layout', () => {
    expect(toolsCss).not.toContain('52vh')
    expect(resourcesSource).not.toContain('52vh')
    expect(overrideSource).toMatch(/\.diff-line\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*18px minmax\(0, 1fr\);/)
  })
})
