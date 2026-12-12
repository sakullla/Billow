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

  it('loads tokens first and the native component layer last', () => {
    const main = readFileSync(join(__dirname, 'main.ts'), 'utf8')
    const imports = [...main.matchAll(/import '\.\/(styles[^']*)'/g)].map((match) => match[1])
    expect(imports[0]).toBe('styles/tokens.css')
    expect(imports.at(-1)).toBe('styles/native.css')
  })

  it('keeps the native layer rules that shared components depend on', () => {
    const native = readFileSync(join(__dirname, 'styles', 'native.css'), 'utf8')
    // Scrollable segmented rows scroll sideways instead of clipping (narrow screens).
    expect(native).toMatch(/\.segmented\.scrollable[^{]*\{[^}]*overflow-x:\s*auto/)
    // Compact menus are bottom action sheets with a backdrop and cancel button.
    expect(native).toMatch(/\.menu\.sheet\s*\{[^}]*position:\s*fixed/)
    expect(native).toContain('.menu-sheet-backdrop')
    expect(native).toContain('.menu-sheet-cancel')
    // Collapsing large title bar and reduced-motion opt-out.
    expect(native).toMatch(/\.mobile-nav-bar\.visible\s*\{/)
    expect(native).toMatch(/@media \(prefers-reduced-motion: reduce\)/)
  })
})
