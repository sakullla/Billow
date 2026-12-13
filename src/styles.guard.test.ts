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

  it('imports the 4 unified design system stylesheets plus the mobile soft layer last in src/main.ts and removes all 6 legacy sheets', () => {
    const main = readFileSync(join(__dirname, 'main.ts'), 'utf8')
    const imports = [...main.matchAll(/import '\.\/(styles[^']*)'/g)].map((match) => match[1])
    expect(imports).toEqual([
      'styles/tokens.css',
      'styles/palettes.css',
      'styles/base.css',
      'styles/views.css',
      'styles/mobile-soft.css',
    ])

    for (const legacy of [
      'styles.css',
      'styles/redesign.css',
      'styles/v5.css',
      'styles/native.css',
      'styles/home.css',
      'styles/settings.css',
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

  it('defines authentic per-OS native controls, abolishes --hero-glow washes, and avoids blur on scrolling tool lists', () => {
    const tokens = readFileSync(join(__dirname, 'styles', 'tokens.css'), 'utf8')
    const base = readFileSync(join(__dirname, 'styles', 'base.css'), 'utf8')
    const proxiesProfiles = readFileSync(join(__dirname, 'styles', 'views', 'proxies-profiles.css'), 'utf8')
    const tools = readFileSync(join(__dirname, 'styles', 'views', 'tools.css'), 'utf8')
    const diagnostics = readFileSync(join(__dirname, 'styles', 'views', 'diagnostics.css'), 'utf8')

    // Every target platform has dedicated token & control adaptation rules.
    for (const platform of ['ios', 'macos', 'android', 'windows', 'linux']) {
      expect(tokens, `tokens.css ${platform}`).toContain(`[data-platform='${platform}']`)
      expect(base, `base.css ${platform}`).toContain(`[data-platform='${platform}']`)
    }

    // Authentic per-OS primitive signatures:
    // iOS 51x31 green switch + translucent TabBar
    expect(base).toMatch(/:root\[data-platform='ios'\] \.toggle\s*\{[^}]*width:\s*51px;[^}]*height:\s*31px;/)
    expect(base).toMatch(/:root\[data-platform='ios'\] \.compact \.tabbar\s*\{[^}]*backdrop-filter:\s*var\(--glass-blur\)/)
    // Android iOS-aligned modern native TabBar (transparent icon wrap, opaque bar) + 51x31 borderless switch
    expect(base).toMatch(/:root\[data-platform='android'\] \.compact \.tab \.tab-icon-wrap\s*\{[^}]*background:\s*transparent;/)
    expect(base).toMatch(/:root\[data-platform='android'\] \.toggle\s*\{[^}]*width:\s*51px;[^}]*height:\s*31px;/)
    // Windows Fluent left accent sidebar bar + 40x20 slim switch
    expect(base).toMatch(/:root\[data-platform='windows'\] \.sidebar:not\(\.collapsed\) \.nav-item\.active::before\s*\{[^}]*width:\s*3px;[^}]*height:\s*16px;/)
    expect(base).toMatch(/:root\[data-platform='windows'\] \.toggle\s*\{[^}]*width:\s*40px;[^}]*height:\s*20px;/)

    // Wispy --hero-glow washes are removed from base and harmonized secondary sheets.
    expect(base).not.toContain('var(--hero-glow)')
    expect(proxiesProfiles).not.toContain('var(--hero-glow)')
    expect(diagnostics).not.toContain('var(--hero-glow)')
    // Scrolling Android toolbars avoid compositor backdrop-filter overhead.
    expect(tools).not.toContain('backdrop-filter')
  })

  it('scopes every mobile-soft.css rule to iOS/Android so desktop platforms render unchanged', () => {
    const css = readFileSync(join(__dirname, 'styles', 'mobile-soft.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
    const selectors = styleRuleSelectors(css)
    expect(selectors.length, 'mobile-soft.css style rules').toBeGreaterThan(20)
    const unscoped = selectors.filter(
      (selector) => !/^:root(?::is\(\[data-platform='ios'\], \[data-platform='android'\]\)|\[data-platform='(ios|android)'\])/.test(selector),
    )
    expect(unscoped).toEqual([])
    expect(css).not.toMatch(/data-platform='(macos|windows|linux)'/)

    // Floating glass tab bar, soft tokens and fallbacks.
    expect(css).toMatch(/\.compact \.tabbar\s*\{[^}]*bottom:\s*calc\(var\(--soft-dock-gap\) \+ var\(--safe-bottom\)\)/)
    expect(css).toMatch(/--soft-dock-gap:\s*8px/)
    expect(css).toMatch(/\.compact \.tabbar\s*\{[^}]*left:\s*calc\(12px \+ var\(--safe-left\)\);[^}]*right:\s*calc\(12px \+ var\(--safe-right\)\)/)
    expect(css).toMatch(/\.compact \.tabbar\s*\{[^}]*border-radius:\s*26px;[^}]*background:\s*var\(--tabbar-bg\)/)
    expect(css).toMatch(/--dock-clearance:\s*calc\(var\(--tabbar-h\) \+ var\(--safe-bottom\) \+ var\(--soft-dock-gap\)/)
    expect(css).toMatch(/\.compact \.page\s*\{[^}]*padding-bottom:\s*calc\(var\(--dock-clearance\)/)
    for (const [token, value] of [
      ['--radius-control', '14px'],
      ['--radius-card', '22px'],
      ['--radius-panel', '24px'],
      ['--radius-sheet', '26px'],
    ]) {
      expect(css, token).toContain(`${token}: ${value};`)
    }
    expect(css).toContain('--soft-canvas:')
    expect(css).toMatch(/@supports not \(\(backdrop-filter/)
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\)/)
    // The keyboard-hide rule for the tab bar is untouched.
    expect(css).not.toMatch(/data-keyboard/)
    expect(css).not.toMatch(/\.tabbar\s*\{[^}]*display:/)
  })

  it('softens the Proxies toolbar, group header, group icon and row dividers on iOS/Android', () => {
    const css = readFileSync(join(__dirname, 'styles', 'mobile-soft.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
    const rule = (selectorTail: string) => {
      const escaped = selectorTail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const match = css.match(new RegExp(`\\) ${escaped}\\s*\\{([^}]*)\\}`))
      expect(match, selectorTail).not.toBeNull()
      return match![1]
    }

    // Toolbar: no opaque band or hard separator; glass sits on ::before so the
    // toolbar itself never gets a backdrop-filter (that would trap the filter sheet).
    const toolbar = rule('.compact .page.proxies .proxies-toolbar')
    expect(toolbar).toMatch(/border-bottom-color:\s*transparent/)
    expect(toolbar).toMatch(/background:\s*transparent/)
    expect(toolbar).not.toMatch(/backdrop-filter/)
    const toolbarGlass = rule('.compact .page.proxies .proxies-toolbar::before')
    expect(toolbarGlass).toMatch(/background:\s*var\(--soft-toolbar\)/)
    expect(toolbarGlass).toMatch(/backdrop-filter:\s*var\(--soft-blur\)/)
    expect(toolbarGlass).toMatch(/pointer-events:\s*none/)

    // Group card + sticky header: glass, no separator; the long node list itself is not blurred.
    expect(rule('.compact .page.proxies .group')).toMatch(/background:\s*var\(--soft-card\)/)
    expect(css).toMatch(/:not\(\.conn\):not\(\.group\)/)
    const head = rule('.compact .page.proxies .group-head')
    expect(head).toMatch(/border-bottom-color:\s*transparent/)
    expect(head).toMatch(/background:\s*var\(--soft-card-solid\)/)
    expect(rule('.compact .page.proxies .group.open .group-head')).toMatch(/border-bottom-color:\s*transparent/)

    // Colored round group icon.
    const icon = rule('.compact .page.proxies .group-head-icon')
    expect(icon).toMatch(/border-radius:\s*50%/)
    expect(icon).toMatch(/var\(--grad-a\)[\s\S]*var\(--grad-b\)/)
    expect(rule('.compact .page.proxies .group.open .group-head-icon')).toMatch(/linear-gradient\(145deg, var\(--grad-a\), var\(--grad-b\)\)/)

    // Row hairlines are inset on both sides instead of running to the card edge.
    const divider = rule('.compact .page.proxies .nodes:not(.dense) .node + .node::after')
    expect(divider).toMatch(/left:\s*10px/)
    expect(divider).toMatch(/right:\s*10px/)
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
