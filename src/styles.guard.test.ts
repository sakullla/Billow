import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

function vueFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return vueFiles(path)
    return path.endsWith('.vue') ? [path] : []
  })
}

describe('scoped styles', () => {
  it('never follow a bare :global() with more selector text', () => {
    // Vue compiles `:global(.a) .b` to just `.a`, silently styling every `.a`
    // (this once gave the whole compact shell a pill radius). Wrap the full
    // selector instead: `:global(.a .b)`.
    const offenders = vueFiles(join(__dirname))
      .flatMap((file) =>
        readFileSync(file, 'utf8')
          .split('\n')
          .map((line, index) => ({ file, line: index + 1, text: line }))
          .filter(({ text }) => /:global\([^)]*\)\s*[^\s,{]/.test(text)),
      )
      .map(({ file, line, text }) => `${file}:${line} ${text.trim()}`)
    expect(offenders).toEqual([])
  })

  it('preserves warning border styling on .sync-conflict-box in v5.css', () => {
    const v5 = readFileSync(join(__dirname, 'styles', 'v5.css'), 'utf8')
    expect(v5).not.toContain('.sync-conflict-box')
  })

  it('uses --ime-lift instead of raw --native-ime for bottom sheet keyboard lift in redesign.css', () => {
    const redesign = readFileSync(join(__dirname, 'styles', 'redesign.css'), 'utf8')
    expect(redesign).toContain('var(--ime-lift')
    // Ensure .modal-backdrop.sheet rules do not apply raw --native-ime (which causes Android double-lift)
    const sheetBlock = redesign.match(/\.modal-backdrop\.sheet\b[\s\S]*?\n\}/g) ?? []
    for (const block of sheetBlock) {
      expect(block).not.toContain('--native-ime')
    }
  })
})
