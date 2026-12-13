import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

function vueFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return vueFiles(path)
    return path.endsWith('.vue') ? [path] : []
  })
}

/** Selector of every style rule (descending into @media / @supports, skipping @keyframes), split on top-level commas. */
function styleRuleSelectors(css: string): string[] {
  const out: string[] = []
  const stack: Array<'rule' | 'group' | 'keyframes'> = []
  let prelude = ''
  for (const ch of css) {
    if (ch === '{') {
      const head = prelude.trim()
      const inKeyframes = stack.includes('keyframes')
      if (head.startsWith('@')) {
        stack.push(/^@(-webkit-)?keyframes/.test(head) ? 'keyframes' : 'group')
      } else {
        if (!inKeyframes && stack[stack.length - 1] !== 'rule') out.push(...splitTopLevel(head))
        stack.push('rule')
      }
      prelude = ''
    } else if (ch === '}') {
      stack.pop()
      prelude = ''
    } else if (ch === ';') {
      prelude = ''
    } else {
      prelude += ch
    }
  }
  expect(stack, 'balanced braces').toEqual([])
  return out
}

function splitTopLevel(selectorList: string): string[] {
  const parts: string[] = []
  let level = 0
  let current = ''
  for (const ch of selectorList) {
    if (ch === '(') level += 1
    if (ch === ')') level -= 1
    if (ch === ',' && level === 0) {
      parts.push(current.trim().replace(/\s+/g, ' '))
      current = ''
    } else {
      current += ch
    }
  }
  if (current.trim()) parts.push(current.trim().replace(/\s+/g, ' '))
  return parts
}

describe('design system & stylesheet guards', () => {
  it('never follow a bare :global() with more selector text in Vue scoped styles', () => {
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

  it('imports the 4 unified design system stylesheets in src/main.ts and removes mobile-soft.css plus all 6 legacy sheets', () => {
    const main = readFileSync(join(__dirname, 'main.ts'), 'utf8')
    const imports = [...main.matchAll(/import '\.\/(styles[^']*)'/g)].map((match) => match[1])
    expect(imports).toEqual([
      'styles/tokens.css',
      'styles/palettes.css',
      'styles/base.css',
      'styles/views.css',
    ])

    for (const legacy of [
      'styles.css',
      'styles/redesign.css',
      'styles/v5.css',
      'styles/native.css',
      'styles/home.css',
      'styles/settings.css',
      'styles/mobile-soft.css',
    ]) {
      expect(existsSync(join(__dirname, legacy)), `${legacy} should be removed`).toBe(false)
    }
  })

  it('preserves warning border styling on .sync-conflict-box and removes rainbow .cat-icon tiles', () => {
    const settingsCss = readFileSync(join(__dirname, 'styles', 'views', 'settings.css'), 'utf8')
    expect(settingsCss).toMatch(/\.sync-conflict-box\s*\{[^}]*border-color:/)
    expect(settingsCss).not.toMatch(/\.cat-icon\.(blue|amber|violet|green|orange|indigo|teal)\b/)
  })

  it('uses --ime-lift instead of raw --native-ime for mobile keyboard lift in base.css', () => {
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    expect(base).toContain('var(--ime-lift, 0px)')
    expect(base).not.toContain('var(--native-ime')
  })

  it('keeps shared component, shell, modal detent, menu, and exit-first ChainPath invariants in base.css', () => {
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')

    // Scrollable segmented rows scroll sideways instead of clipping on narrow screens.
    expect(base).toMatch(/\.segmented\.scrollable[^{]*\{[^}]*overflow-x:\s*auto/)

    // Menus & mobile action sheets.
    expect(base).toMatch(/\.menu\.sheet\s*\{[^}]*position:\s*fixed/)
    expect(base).toContain('.menu-sheet-backdrop')
    expect(base).toContain('.menu-sheet-cancel')
    expect(base).toContain('.menu-trigger-dot')
    expect(base).toContain('.menu-trigger-badge')
    expect(base).toMatch(/\.menu\s*\{[^}]*max-width:\s*var\(--menu-max-w,\s*min\(260px,\s*calc\(100vw - 16px\)\)\)/)
    expect(base).toMatch(/\.menu\s*\{[^}]*--menu-shift-x/)

    // High-opacity mobile tabbar (no bleed-through) + collapsing large title bar.
    expect(base).toMatch(/\.compact\s+\.tabbar\s*\{[^}]*background:\s*var\(--tabbar-bg\)/)
    expect(base).toMatch(/\.mobile-nav-bar\.visible\s*\{/)

    // Modal sheet detents, grabber, and single --safe-bottom padding (not on .modal itself).
    expect(base).toContain('.modal.detent-auto')
    expect(base).toContain('.modal.detent-medium')
    expect(base).toContain('.modal.detent-tall')
    expect(base).toContain('.modal-grabber')
    expect(base).toMatch(/\.modal:not\(\.has-footer\)\s+\.modal-body\s*\{[^}]*var\(--safe-bottom\)/)

    // Exit-first ChainPath: no shrink-floor inversion (min-width: 2.5em), teleported detail above modals, and non-wrapping role badges.
    expect(base).not.toContain('min-width: 2.5em')
    expect(base).toMatch(/\.chain-exit\s*\{[^}]*flex:\s*1 1 auto;[^}]*min-width:\s*0;/)
    expect(base).toMatch(/\.chain-step-role\s*\{[^}]*white-space:\s*nowrap;/)
    expect(base).toMatch(/\.chain-detail\s*\{[^}]*z-index:\s*var\(--z-select,\s*150\)/)
    const chainPathVue = readFileSync(join(__dirname, 'components', 'ChainPath.vue'), 'utf8')
    expect(chainPathVue).toContain('<Teleport to="body">')

    // Reduced-motion opt-out.
    expect(base).toMatch(/@media \(prefers-reduced-motion: reduce\)/)
  })

  it('enforces the unified modern flagship visual system across all 5 platforms, floating frosted dock, and scroll-list perf guards', () => {
    const tokens = readFileSync(join(__dirname, 'styles', 'tokens.css'), 'utf8')
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    const proxiesProfiles = readFileSync(join(__dirname, 'styles', 'views', 'proxies-profiles.css'), 'utf8')
    const tools = readFileSync(join(__dirname, 'styles', 'views', 'tools.css'), 'utf8')
    const diagnostics = readFileSync(join(__dirname, 'styles', 'views', 'diagnostics.css'), 'utf8')

    // Every target platform has dedicated typography/ergonomic adaptation rules while sharing one visual language.
    for (const platform of ['ios', 'macos', 'android', 'windows', 'linux']) {
      expect(tokens, `tokens.css ${platform}`).toContain(`[data-platform='${platform}']`)
      expect(base, `base.css ${platform}`).toContain(`[data-platform='${platform}']`)
    }

    // Unified ambient canvas, translucent hairline-bordered cards, frosted overlay surfaces, and solid fallback.
    expect(tokens).toContain('--ambient-canvas:')
    expect(tokens).toContain('--surface-glass:')
    expect(tokens).toContain('--overlay-surface:')
    expect(tokens).toContain('--tabbar-solid:')
    expect(tokens).toMatch(/@supports not \(\(backdrop-filter/)
    expect(base).toMatch(/\.shell\s*\{[^}]*background:\s*var\(--ambient-canvas\),\s*var\(--bg\)/)
    expect(base).toMatch(/\.shell\.compact\s*\{[^}]*background:\s*var\(--ambient-canvas\),\s*var\(--bg\)/)
    expect(base).toMatch(/:not\(\.table-card\):not\(\.log-card\):not\(\.list-card\):not\(\.conn\):not\(\.group\)/)

    // Unified desktop & mobile radii ergonomics in tokens.css.
    expect(tokens).toContain('--radius-control: 10px;')
    expect(tokens).toContain('--radius-card: 16px;')
    expect(tokens).toContain('--radius-panel: 18px;')
    expect(tokens).toContain('--radius-control: 12px;')
    expect(tokens).toContain('--radius-card: 20px;')
    expect(tokens).toContain('--radius-panel: 22px;')
    expect(tokens).toContain('--radius-sheet: 26px;')

    // Unified floating frosted 4-tab mobile dock with exact clearance and keyboard hide rule.
    expect(tokens).toMatch(/--dock-gap:\s*10px/)
    expect(tokens).toMatch(/--dock-clearance:\s*calc\(var\(--tabbar-h\) \+ var\(--safe-bottom\) \+ var\(--dock-gap\)/)
    expect(base).toMatch(/\.compact \.tabbar\s*\{[^}]*left:\s*calc\(12px \+ var\(--safe-left\)\);[^}]*right:\s*calc\(12px \+ var\(--safe-right\)\)/)
    expect(base).toMatch(/\.compact \.tabbar\s*\{[^}]*bottom:\s*calc\(var\(--dock-gap\) \+ var\(--safe-bottom\)\)/)
    expect(base).toMatch(/\.compact \.tabbar\s*\{[^}]*border-radius:\s*24px;[^}]*background:\s*var\(--tabbar-bg\)/)
    expect(base).toMatch(/\.compact \.page\s*\{[^}]*padding-bottom:\s*calc\(var\(--dock-clearance\)/)
    expect(base).toMatch(/html\[data-keyboard\] \.compact \.tabbar\s*\{[^}]*display:\s*none/)

    // Unified flagship controls: active sidebar indicator, unified switch geometry, and semantic icon pills.
    expect(base).toMatch(/\.sidebar:not\(\.collapsed\) \.nav-item\.active::before\s*\{[^}]*width:\s*3px;[^}]*height:\s*16px;/)
    expect(base).toMatch(/\.toggle\s*\{[^}]*width:\s*44px;[^}]*height:\s*24px;/)
    expect(base).toMatch(/\.icon-pill,\s*\.srow-icon,\s*\.list-row-icon\s*\{/)
    expect(base).toMatch(/\.modal\s*\{[^}]*background:\s*var\(--overlay-surface\)/)
    expect(base).toMatch(/\.palette\s*\{[^}]*background:\s*var\(--overlay-surface\)/)

    // Wispy --hero-glow washes are removed from base and harmonized secondary sheets.
    expect(base).not.toContain('var(--hero-glow)')
    expect(proxiesProfiles).not.toContain('var(--hero-glow)')
    expect(diagnostics).not.toContain('var(--hero-glow)')
    // Scrolling tool lists avoid compositor backdrop-filter overhead.
    expect(tools).not.toContain('backdrop-filter')

    // Ensure every stylesheet selector parses with balanced braces.
    expect(styleRuleSelectors(tokens.replace(/\/\*[\s\S]*?\*\//g, '')).length).toBeGreaterThan(10)
    expect(styleRuleSelectors(base.replace(/\/\*[\s\S]*?\*\//g, '')).length).toBeGreaterThan(50)
  })

  it('prevents dark-mode blocks in tokens.css from shadowing the @supports not backdrop-filter solid fallback', () => {
    const tokens = readFileSync(join(__dirname, 'styles', 'tokens.css'), 'utf8')
    const fallbackAliases = ['--card-bg', '--overlay-surface', '--tabbar-bg', '--glass', '--sidebar-bg']

    const supportsBlock = tokens.match(
      /@supports not \(\(backdrop-filter: blur\(1px\)\) or \(-webkit-backdrop-filter: blur\(1px\)\)\)\s*\{\s*:root\s*\{([^}]+)\}\s*\}/,
    )
    expect(supportsBlock, '@supports not fallback block').not.toBeNull()
    for (const token of fallbackAliases) {
      expect(supportsBlock![1], `@supports not overrides ${token}`).toMatch(new RegExp(`^\\s*${token}\\s*:`, 'm'))
    }

    // Higher-specificity dark-mode selectors must only override underlying --*-glass/--*-solid tokens,
    // never redeclaring the 5 public alias tokens that @supports not flips on :root.
    for (const selector of [":root:not([data-theme='light'])", ":root[data-theme='dark']"]) {
      const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const block = tokens.match(new RegExp(`${escaped}\\s*\\{([^}]+)\\}`))
      expect(block, `dark block ${selector}`).not.toBeNull()
      for (const token of fallbackAliases) {
        expect(block![1], `${selector} must not shadow @supports not fallback for ${token}`).not.toMatch(
          new RegExp(`^\\s*${token}\\s*:`, 'm'),
        )
      }
    }
  })

  it('keeps AppsView rows right-aligned with truncating .app-text and locks mobile horizontal scrolling', () => {
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    const tools = readFileSync(join(__dirname, 'styles', 'views', 'tools.css'), 'utf8')

    // Mobile shell locks horizontal scrolling while preserving sticky positioning via overflow-x: clip.
    expect(base).toMatch(/\.compact \.main\s*\{[^}]*overflow-x:\s*hidden;[^}]*overscroll-behavior-x:\s*none;[^}]*touch-action:\s*pan-y;/)
    expect(base).toMatch(/\.compact \.page\s*\{[^}]*overflow-x:\s*clip;/)
    expect(base).toMatch(/\.segmented\.scrollable\s*\{[^}]*touch-action:\s*pan-x pan-y;/)

    // AppsView .app-text grows and truncates cleanly while .check-box stays pinned to the right.
    expect(tools).toMatch(/\.app-text\s*\{[^}]*flex:\s*1 1 auto;[^}]*min-width:\s*0;[^}]*overflow:\s*hidden;/)
    expect(tools).toMatch(/\.app-text\s*>\s*\.ellipsis\s*\{[^}]*display:\s*block;/)
    expect(tools).toMatch(/\.check-box\s*\{[^}]*flex:\s*none;[^}]*margin-left:\s*auto;/)
  })
})
