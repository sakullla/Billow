import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

function sourceFiles(dir: string, exts: readonly string[]): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return sourceFiles(path, exts)
    return exts.some((ext) => path.endsWith(ext)) && !path.endsWith('.test.ts') ? [path] : []
  })
}

function vueFiles(dir: string): string[] {
  return sourceFiles(dir, ['.vue'])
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

  it('imports the 4 unified design system stylesheets in src/main.ts and removes mobile-soft.css, home-mobile-soft.css, plus all 6 legacy sheets', () => {
    const main = readFileSync(join(__dirname, 'main.ts'), 'utf8')
    const imports = [...main.matchAll(/import '\.\/(styles[^']*)'/g)].map((match) => match[1])
    expect(imports).toEqual([
      'styles/tokens.css',
      'styles/palettes.css',
      'styles/base.css',
      'styles/views.css',
    ])

    const viewsCss = readFileSync(join(__dirname, 'styles', 'views.css'), 'utf8')
    const viewImports = [...viewsCss.matchAll(/@import\s+['"]([^'"]+)['"]\s*;/g)].map((match) => match[1])
    expect(viewImports).toEqual([
      './views/home.css',
      './views/proxies-profiles.css',
      './views/tools.css',
      './views/settings.css',
      './views/diagnostics.css',
    ])

    for (const legacy of [
      'styles.css',
      'styles/redesign.css',
      'styles/v5.css',
      'styles/native.css',
      'styles/home.css',
      'styles/settings.css',
      'styles/mobile-soft.css',
      'styles/views/home-mobile-soft.css',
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

    // Unified flagship controls: neutral active sidebar item, floating workspace panel, unified switch geometry, and semantic icon pills.
    expect(base).toMatch(/\.nav-item\.active\s*\{[^}]*background:\s*var\(--segment-active-bg\)/)
    expect(base).toMatch(/\.shell:not\(\.compact\) \.main\s*\{[^}]*border-radius:\s*var\(--workspace-radius\)/)
    expect(base).toMatch(/\.toggle\s*\{[^}]*width:\s*var\(--toggle-w\);[^}]*height:\s*var\(--toggle-h\);/)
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

  it('enforces end-to-end cross-view convergence, balanced stylesheets, and zero undefined CSS token drift', () => {
    const allStylesheets = [
      'styles/tokens.css',
      'styles/palettes.css',
      'styles/base.css',
      'styles/views.css',
      'styles/views/home.css',
      'styles/views/proxies-profiles.css',
      'styles/views/tools.css',
      'styles/views/settings.css',
      'styles/views/diagnostics.css',
    ]
    for (const rel of allStylesheets) {
      const css = readFileSync(join(__dirname, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
      const selectors = styleRuleSelectors(css)
      if (rel !== 'styles/views.css') {
        expect(selectors.length, `${rel} parses cleanly`).toBeGreaterThan(0)
      }
    }

    // Cross-view convergence invariants: unified Home focal control center, aligned virtualization rows, valid BackupSection danger tokens.
    const homeVue = readFileSync(join(__dirname, 'views', 'HomeView.vue'), 'utf8')
    expect(homeVue).toContain('home-control-center')
    expect(homeVue).toContain('home-telemetry')
    expect(homeVue).toContain('home-tools-strip')
    expect(homeVue).not.toContain('home-mobile-soft.css')

    const toolsCss = readFileSync(join(__dirname, 'styles', 'views', 'tools.css'), 'utf8')
    expect(toolsCss).toMatch(/\.rule-row\s*\{[^}]*height:\s*var\(--rule-row-h\);/)
    expect(toolsCss).toMatch(/\.app-row\s*\{[^}]*height:\s*72px;/)

    const backupVue = readFileSync(join(__dirname, 'components', 'BackupSection.vue'), 'utf8')
    expect(backupVue).toContain('var(--poor-soft)')
    expect(backupVue).toContain('var(--poor-ink)')

    // Ban all deleted mobile-soft patches, legacy hero glows, and undefined danger tokens across all non-test source files.
    const bannedPatterns: Array<{ label: string; pattern: RegExp }> = [
      { label: 'mobile-soft reference', pattern: /mobile-soft/i },
      { label: 'home-mobile-soft reference', pattern: /home-mobile-soft/i },
      { label: 'mobileSoft branch', pattern: /\bmobileSoft\b/ },
      { label: '.home-soft selector', pattern: /\.home-soft\b/ },
      { label: '--soft-card token', pattern: /--soft-card\b/ },
      { label: '--soft-blur token', pattern: /--soft-blur\b/ },
      { label: '--bad-soft token', pattern: /--bad-soft\b/ },
      { label: '--bad-ink token', pattern: /--bad-ink\b/ },
      { label: 'var(--hero-glow)', pattern: /var\(--hero-glow\)/ },
      { label: 'var(--hero-wash)', pattern: /var\(--hero-wash\)/ },
    ]
    const allSources = sourceFiles(__dirname, ['.css', '.vue', '.ts'])
    const bannedHits: string[] = []
    const definedTokens = new Set<string>()
    for (const file of allSources) {
      const text = readFileSync(file, 'utf8')
      for (const { label, pattern } of bannedPatterns) {
        if (pattern.test(text)) bannedHits.push(`${file}: ${label}`)
      }
      for (const match of text.matchAll(/(--[a-z0-9-]+)\s*:/gi)) definedTokens.add(match[1]!)
      for (const match of text.matchAll(/['"](--[a-z0-9-]+)['"]\s*:/gi)) definedTokens.add(match[1]!)
      for (const match of text.matchAll(/setProperty\(\s*['"](--[a-z0-9-]+)['"]/gi)) definedTokens.add(match[1]!)
    }
    expect(bannedHits, 'zero legacy patch or undefined token references').toEqual([])

    // Every var(--token) without a fallback in CSS and Vue files must resolve to a defined custom property.
    const undefinedRefs: string[] = []
    for (const file of sourceFiles(__dirname, ['.css', '.vue'])) {
      const text = readFileSync(file, 'utf8')
      for (const match of text.matchAll(/var\(\s*(--[a-z0-9-]+)(\s*,[^)]+)?\)/gi)) {
        const token = match[1]!
        const hasFallback = Boolean(match[2])
        if (!hasFallback && !definedTokens.has(token)) {
          undefinedRefs.push(`${file}: var(${token})`)
        }
      }
    }
    expect(undefinedRefs, 'all non-fallback CSS custom properties are defined').toEqual([])
  })

  it('sizes shared controls from density tokens and floors literal small type', () => {
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    const rule = (selector: string) => {
      const start = base.indexOf(`\n${selector} {`)
      expect(start, selector).toBeGreaterThan(-1)
      return base.slice(start, base.indexOf('}', start))
    }
    for (const [selector, token] of [
      ['.btn', 'control-h'],
      ['.btn.sm', 'control-h-sm'],
      ['.field input,\n.field select,\n.input,\n.age-input', 'input-h'],
      ['.search', 'search-h'],
      ['.segment', 'segment-h'],
      ['.toggle', 'toggle-h'],
      ['.nav-item', 'nav-item-h'],
      ['.srow', 'row-min-h'],
      ['.list-row', 'row-min-h'],
    ] as const) {
      expect(rule(selector), selector).toContain(`height: var(--${token})`)
    }
    expect(rule('.card,\n.bento-card')).toContain('padding: var(--card-pad)')

    // Literal sizes below 12px go through --font-min; fractional ones need a token to round.
    const literals = [...base.matchAll(/font-size:\s*([\d.]+)px/g)].map((match) => Number(match[1]))
    expect(literals.filter((size) => size < 12 || !Number.isInteger(size))).toEqual([])
  })

  it('floors small type and sizes page-owned controls from density tokens in components and views', () => {
    const files = [
      ...sourceFiles(join(__dirname, 'components'), ['.vue']),
      ...sourceFiles(join(__dirname, 'views'), ['.vue']),
      ...sourceFiles(join(__dirname, 'styles', 'views'), ['.css']),
    ]
    // Below 12px goes through max(var(--font-min), Npx); fractional sizes need a token that rounds on low-DPI screens.
    const literals = files.flatMap((file) =>
      [...readFileSync(file, 'utf8').matchAll(/font-size:\s*([\d.]+)px/g)]
        .filter((match) => Number(match[1]) < 12 || !Number.isInteger(Number(match[1])))
        .map((match) => `${file}: ${match[0]}`),
    )
    expect(literals).toEqual([])

    const sheet = (...path: string[]) => readFileSync(join(__dirname, ...path), 'utf8')
    const tools = sheet('styles', 'views', 'tools.css')
    const settings = sheet('styles', 'views', 'settings.css')
    const nodes = sheet('styles', 'views', 'proxies-profiles.css')
    const proxies = sheet('views', 'ProxiesView.vue')
    for (const [css, selector, token] of [
      [tools, '.rule-row', 'rule-row-h'],
      [tools, '.rule-head', 'control-h'],
      [tools, '.table.virtual tbody tr', 'conn-row-h'],
      [settings, '.settings-tab', 'tab-h'],
      [settings, '.settings-search', 'search-h'],
      [settings, '.srow-input', 'input-h-sm'],
      [nodes, '.profiles-search', 'search-h'],
      [nodes, '.profiles-tab', 'control-h-sm'],
      [nodes, '.custom-node-search', 'search-h'],
      [proxies, '.page.proxies .proxies-toolbar .locate-btn', 'control-h'],
      [proxies, '.page.proxies .head-actions .menu-trigger', 'icon-btn'],
    ] as const) {
      const start = css.indexOf(`\n${selector} {`)
      expect(start, selector).toBeGreaterThan(-1)
      expect(css.slice(start, css.indexOf('}', start)), selector).toContain(`height: var(--${token})`)
    }
  })

  it('lays wide pages out from the panel width with one left edge', () => {
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    const settings = readFileSync(join(__dirname, 'styles', 'views', 'settings.css'), 'utf8')
    // Phones have fixed bars inside the shell, so only the desktop panel is a container.
    expect(base).toMatch(/\.shell:not\(\.compact\) \.main \{\s*container: main \/ inline-size;/)
    expect(base).toMatch(/\n\.page \{[^}]*margin: 0;/)
    expect(base).not.toMatch(/margin-inline: auto;\s*\}\s*\/\* Desktop Sidebar/)
    expect(base).not.toMatch(/max-width: (1380|1040|1680|960)px;/)
    expect(settings).not.toContain('max-width: 780px')
    expect(settings).toMatch(/@container main \(min-width: 1200px\)/)
  })

  it('gives the home tool cards one row only where English labels fit, and audits their text', () => {
    const home = readFileSync(join(__dirname, 'styles', 'views', 'home.css'), 'utf8')
    const uiShots = readFileSync(join(__dirname, '..', 'tool', 'ui-shots.mjs'), 'utf8')
    const fourAcross = [...home.matchAll(/@container main \(min-width: (\d+)px\) \{\s*\.home-tools-strip \{\s*grid-template-columns: repeat\(4,/g)]
    expect(fourAcross.map((match) => Number(match[1]))).toEqual([1000])
    expect(home.match(/repeat\(4,/g)).toHaveLength(1)
    expect(uiShots).toMatch(/el\.matches\('[^']*\.home-tool-title, \.home-tool-sub/)
  })

  it('scopes AppearancePane .palette-label rules under .palette-chip so CommandPalette rows stay left-aligned', () => {
    const palettesCss = readFileSync(join(__dirname, 'styles', 'palettes.css'), 'utf8')
    const settingsCss = readFileSync(join(__dirname, 'styles', 'views', 'settings.css'), 'utf8')
    const baseCss = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    expect(palettesCss).not.toMatch(/^\.palette-label\s*\{/m)
    expect(settingsCss).not.toMatch(/^\.palette-label\s*\{/m)
    expect(palettesCss).toMatch(/\.palette-chip\s+\.palette-label\s*\{/)
    expect(settingsCss).toMatch(/\.palette-chip\s+\.palette-label\s*\{/)
    expect(baseCss).toMatch(/\.palette-option\s+\.palette-label\s*\{[^}]*text-align:\s*left;/s)
  })

  it('keeps tool/ui-shots.mjs covering all desktop/mobile light & dark variants and core screens', () => {
    const uiShots = readFileSync(join(__dirname, '..', 'tool', 'ui-shots.mjs'), 'utf8')
    for (const variant of [
      'macos-light',
      'macos-dark',
      'windows-light',
      'windows-dark',
      'ios-light',
      'ios-dark',
      'android-light',
      'android-dark',
    ]) {
      expect(uiShots, `variant ${variant}`).toContain(`'${variant}'`)
    }
    for (const screen of [
      'home',
      'proxies',
      'profiles',
      'connections',
      'logs',
      'rules',
      'settings',
      'settings-sub',
      'tools',
      'network-check',
      'traffic-stats',
      'exit-ip',
    ]) {
      expect(uiShots, `screen ${screen}`).toContain(`'${screen}'`)
    }
  })
})
