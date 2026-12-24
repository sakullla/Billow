#!/usr/bin/env node
// UI acceptance screenshots of the Vite demo (no Tauri, no network).
//
//   npm run ui:shots                      # all variants and screens
//   npm run ui:shots -- --run before-x    # name the output folder
//   npm run ui:shots -- --only ios-light,macos-dark,windows-light --screens home,connections,exit-ip
//   npm run ui:shots -- --url http://localhost:1420   # reuse a running `npm run dev`
//
// Boundary walks (R10/R11) add options on top of the variants and screens:
//   --demo empty|many|long   # demo data shape, comma-separated (`?demo=`)
//   --lang en                # switch the UI language before shooting
//   --viewport 1024x700      # override the variant viewport
//   --offline                # keep the kernel stopped instead of connecting first
//   --bottom                 # scroll the page to the bottom before each shot
//   --dpr 1                  # device pixel ratio (1 = 100% scaling)
//   --density compact        # fix the interface density instead of automatic
//   --check                  # audit layout and exit 1 on findings
//   --no-shots               # audit without writing screenshots
// Each run also prints pages or open dialogs that scroll horizontally. `--check` adds
// overlapping siblings, one shared title edge on desktop, 12px whole-pixel type on low-DPI
// desktops, and virtual rows that match their density. `--screens all` includes every
// settings pane, the common dialogs and the tool states below.
//
// Tool states (`--screens tool-states` for all of them) load their own demo data on a fresh
// page: home-recent, tools-recent, traffic-month, traffic-detail, traffic-return,
// bandwidth-running, bandwidth-done, bandwidth-upload-fail, bandwidth-history, service-check,
// node-matrix, service-check-cancel, service-check-cancel-issues, node-matrix-cancel, leak-cancel,
// troubleshoot-cancel, home-cancel, tools-cancel, troubleshoot, troubleshoot-fail, service-check-fail, leak-fail, exit-ip-fail,
// proxies-long-names.
// `traffic-return` also drills into a long ranking and back, and with `--check` reports a lost
// scroll position or focus. `proxies-long-names` checks the columns per window width and density,
// that alike names stay distinguishable, and that hovering a card does not move its name. They need a connection, so `--offline` skips them.
//
// Output: .ui-shots/<run>/<variant>-<screen>.png (the folder is git-ignored).
// Browser: playwright-core drives a local Chromium; it never downloads one.
// Set BILLOW_SHOTS_CHROME to an executable, otherwise the newest Playwright
// headless shell / Chromium in the Playwright cache is used, then Google Chrome.

import { existsSync, mkdirSync, readdirSync } from 'node:fs'
import { homedir, platform } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const VARIANTS = {
  'macos-light': { form: 'macos', theme: 'light' },
  'macos-dark': { form: 'macos', theme: 'dark' },
  'windows-light': { form: 'windows', theme: 'light' },
  'windows-dark': { form: 'windows', theme: 'dark' },
  'ios-light': { form: 'ios', theme: 'light' },
  'ios-dark': { form: 'ios', theme: 'dark' },
  'android-light': { form: 'android', theme: 'light' },
  'android-dark': { form: 'android', theme: 'dark' },
}

const SCREENS = [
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
  'tailscale',
]

/** Settings panes and dialogs on top of SCREENS; used by `--screens all`. */
const PANES = ['general', 'appearance', 'stats', 'proxy', 'tun', 'network', 'dns', 'nodes', 'kernel', 'backup', 'about']
const EXTRA_SCREENS = [
  ...PANES.map((pane) => `pane-${pane}`),
  'visual-rules',
  'node-picker',
  'dns-query',
  'bandwidth',
  'add-profile',
  'palette',
  'menu',
  'conn-detail',
]

/** States of the tools, each on a fresh page with the demo flags it needs. */
const TOOL_STATES = {
  'home-recent': '',
  'tools-recent': '',
  'traffic-month': 'traffic',
  'traffic-detail': 'traffic',
  'traffic-return': 'traffic-busy',
  'bandwidth-running': 'bandwidth-slow',
  'bandwidth-done': '',
  'bandwidth-upload-fail': 'bandwidth-upload-fail',
  'bandwidth-history': '',
  'service-check': '',
  'node-matrix': '',
  'service-check-cancel': '',
  'service-check-cancel-issues': '',
  'node-matrix-cancel': '',
  'leak-cancel': '',
  'troubleshoot-cancel': '',
  'home-cancel': '',
  'tools-cancel': '',
  troubleshoot: '',
  'troubleshoot-fail': 'diagnostics-fail',
  'service-check-fail': 'diagnostics-fail',
  'leak-fail': 'diagnostics-fail',
  'exit-ip-fail': 'diagnostics-fail',
  'proxies-long-names': 'same-prefix',
}

/** What must be on screen without scrolling (`--check`). */
const FIRST_SCREEN = {
  bandwidth: ['bandwidth-target', 'bandwidth-start'],
  'bandwidth-running': ['bandwidth-phase', 'bandwidth-stop', 'bandwidth-download-rate'],
  'bandwidth-done': ['bandwidth-target', 'bandwidth-start', 'bandwidth-download-rate', 'bandwidth-upload-rate'],
  'network-check': ['leak-verdict'],
  'troubleshoot-fail': ['trouble-conclusion', 'trouble-start'],
  'service-check-cancel': ['network-check-summary', 'network-check-continue'],
  'leak-cancel': ['leak-verdict'],
  'troubleshoot-cancel': ['trouble-conclusion', 'trouble-start'],
}

function isDesktopForm(form) {
  return form === 'macos' || form === 'windows'
}

function parseArgs(argv) {
  const args = { run: null, url: null, only: null, screens: null, port: 0, demo: null, lang: null, viewport: null, offline: false, bottom: false, dpr: null, density: null, check: false, shots: true }
  for (let index = 0; index < argv.length; index += 1) {
    const key = argv[index]
    const value = argv[index + 1]
    if (key === '--run') args.run = value
    else if (key === '--url') args.url = value
    else if (key === '--only') args.only = value.split(',').map((item) => item.trim()).filter(Boolean)
    else if (key === '--screens') args.screens = value.split(',').map((item) => item.trim()).filter(Boolean)
    else if (key === '--port') args.port = Number(value)
    else if (key === '--demo') args.demo = value
    else if (key === '--lang') args.lang = value
    else if (key === '--viewport') {
      const [width, height] = String(value).split('x').map(Number)
      if (!width || !height) throw new Error(`--viewport expects WIDTHxHEIGHT, got ${value}`)
      args.viewport = { width, height }
    } else if (key === '--dpr') args.dpr = Number(value)
    else if (key === '--density') args.density = value
    else if (key === '--no-shots') {
      args.shots = false
      continue
    } else if (key === '--offline' || key === '--bottom' || key === '--check') {
      args[key.slice(2)] = true
      continue
    }
    else if (key === '--help' || key === '-h') {
      console.log('Usage: node tool/ui-shots.mjs [--run name] [--url http://host:port] [--only v1,v2] [--screens s1,s2] [--demo empty,many,long] [--lang en] [--viewport 1024x700] [--offline] [--bottom] [--dpr 1] [--density compact] [--check] [--no-shots]')
      console.log(`Variants: ${Object.keys(VARIANTS).join(', ')}`)
      console.log(`Screens: ${SCREENS.join(', ')}\nWith --screens all: ${EXTRA_SCREENS.join(', ')}\nWith --screens all or tool-states: ${Object.keys(TOOL_STATES).join(', ')}`)
      process.exit(0)
    } else continue
    index += 1
  }
  return args
}

function runName() {
  const now = new Date()
  const pad = (value) => String(value).padStart(2, '0')
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`
}

/** A local Chromium: explicit override, Playwright cache (any revision), then system Chrome. */
function findBrowser() {
  const override = process.env.BILLOW_SHOTS_CHROME
  if (override) {
    if (!existsSync(override)) throw new Error(`BILLOW_SHOTS_CHROME does not exist: ${override}`)
    return override
  }
  const os = platform()
  const cacheRoots = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    os === 'darwin' ? join(homedir(), 'Library', 'Caches', 'ms-playwright') : null,
    os === 'win32' ? join(process.env.LOCALAPPDATA ?? '', 'ms-playwright') : null,
    os === 'linux' ? join(homedir(), '.cache', 'ms-playwright') : null,
  ].filter(Boolean)
  const candidates = []
  for (const root of cacheRoots) {
    if (!existsSync(root)) continue
    const dirs = readdirSync(root)
      .filter((name) => /^chromium(_headless_shell)?-\d+$/.test(name))
      .sort((a, b) => Number(b.split('-').pop()) - Number(a.split('-').pop()))
    for (const dir of dirs) {
      const base = join(root, dir)
      for (const sub of readdirSync(base)) {
        const folder = join(base, sub)
        candidates.push(
          join(folder, 'chrome-headless-shell'),
          join(folder, 'chrome-headless-shell.exe'),
          join(folder, 'chrome'),
          join(folder, 'chrome.exe'),
          join(folder, 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
          join(folder, 'Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing'),
        )
      }
    }
  }
  candidates.push(
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  )
  const found = candidates.find((path) => existsSync(path))
  if (!found) {
    throw new Error('No local Chromium found. Install Chrome, run `npx playwright-core install chromium-headless-shell`, or set BILLOW_SHOTS_CHROME.')
  }
  return found
}

async function startVite(port) {
  const { createServer } = await import('vite')
  const server = await createServer({
    root: ROOT,
    logLevel: 'error',
    server: { port: port || 0, strictPort: false, host: '127.0.0.1' },
  })
  await server.listen()
  const address = server.httpServer?.address()
  const actualPort = typeof address === 'object' && address ? address.port : port
  return { url: `http://127.0.0.1:${actualPort}`, close: () => server.close() }
}

function pageUrl(base, form, demo) {
  const url = new URL(base)
  url.searchParams.set('platform', form)
  const flags = demo ? demo.split(',').map((item) => item.trim()).filter(Boolean) : []
  if (form === 'android') flags.unshift('android')
  if (form === 'ios') flags.unshift('ios')
  if (flags.length) url.searchParams.set('demo', flags.join(','))
  if (form === 'macos') url.searchParams.set('chrome', 'macos')
  if (form === 'windows') url.searchParams.set('chrome', 'windows')
  return url.toString()
}

function contextOptions(variant, args = {}) {
  const options = variantContextOptions(variant, args.lang)
  // `screen` follows the viewport, as with a maximized window; automatic density reads both.
  return {
    ...options,
    ...(args.viewport ? { viewport: args.viewport, screen: args.viewport } : {}),
    ...(args.dpr ? { deviceScaleFactor: args.dpr } : {}),
  }
}

function variantContextOptions(variant, lang) {
  const dark = variant.theme === 'dark'
  const base = { colorScheme: dark ? 'dark' : 'light', reducedMotion: 'reduce', locale: lang === 'en' ? 'en-US' : 'zh-CN' }
  if (isDesktopForm(variant.form)) {
    const mac = variant.form === 'macos'
    return {
      ...base,
      viewport: { width: 1280, height: 800 },
      deviceScaleFactor: 2,
      userAgent: mac
        ? 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'
        : 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
    }
  }
  const ios = variant.form === 'ios'
  return {
    ...base,
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 3,
    isMobile: true,
    hasTouch: true,
    userAgent: ios
      ? 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148'
      : 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36 wv',
  }
}

/** Run `fn(store)` against the mounted App's exposed store (dev builds expose the root instance). */
async function withStore(page, fn, arg) {
  return page.evaluate(
    async ({ source, value }) => {
      const app = document.getElementById('app')?.__vue_app__
      const store = app?._instance?.exposed?.store
      if (!store) throw new Error('App store is not reachable; is this the Vite demo?')
      // eslint-disable-next-line no-new-func
      const run = new Function('store', 'value', `return (${source})(store, value)`)
      return await run(store, value)
    },
    { source: fn.toString(), value: arg ?? null },
  )
}

/** Theme, platform form and the device safe areas the native shells would report. */
async function applyForm(page, variant) {
  await page.evaluate(({ theme, form }) => {
    const root = document.documentElement
    root.dataset.theme = theme
    root.dataset.platform = form
    if (form === 'ios') {
      root.setAttribute('data-ios', '')
      if (root.classList.contains('compact')) root.setAttribute('data-ios-compact', '')
      window.__billowInsets?.({ top: 47, right: 0, bottom: 34, left: 0, ime: 0 })
    } else if (form === 'android') {
      window.__billowInsets?.({ top: 24, right: 0, bottom: 24, left: 0, ime: 0 })
    }
  }, variant)
}

async function settle(page, ms = 450) {
  await page.waitForTimeout(ms)
}

async function resetOverlays(page) {
  await withStore(page, (store) => {
    store.exitIpSheetOpen.value = false
    store.trafficStatsOpen.value = false
    store.dnsQueryOpen.value = false
    store.closeNetworkCheck()
    store.settingsTab.value = 'home'
    for (const toast of [...store.toasts.value]) store.dismissToast(toast.id)
  })
  await page.keyboard.press('Escape').catch(() => {})
  await settle(page, 200)
}

async function scrollTop(page) {
  await page.evaluate(() => {
    const main = document.querySelector('.main')
    if (main) main.scrollTop = 0
  })
}

async function scrollBottom(page) {
  await page.evaluate(() => {
    const main = document.querySelector('.main')
    if (main) main.scrollTop = main.scrollHeight
    for (const pane of document.querySelectorAll('.settings-detail, .settings-pane, .page-scroll')) {
      pane.scrollTop = pane.scrollHeight
    }
  })
}

/** Pages and open dialogs that scroll sideways (R10/R11), as short descriptions. */
async function horizontalOverflow(page) {
  return page.evaluate(() => {
    const found = []
    const targets = [
      ['main', document.querySelector('.main')],
      ['document', document.scrollingElement],
      ...[...document.querySelectorAll('.modal, .sheet, [role="dialog"]')].map((node) => ['dialog', node]),
    ]
    for (const [label, node] of targets) {
      if (!node) continue
      const style = getComputedStyle(node)
      if (style.overflowX === 'hidden' || style.overflowX === 'clip') continue
      if (node.scrollWidth - node.clientWidth > 1) {
        found.push(`${label}${node.className ? `.${String(node.className).split(' ').join('.')}` : ''} ${node.scrollWidth}>${node.clientWidth}`)
      }
    }
    return found
  })
}

/** Layout findings on the current screen (see `--check`), plus the title's left edge. */
async function auditLayout(page) {
  return page.evaluate(() => {
    const found = []
    const root = document.documentElement
    const main = document.querySelector('.main')
    const visible = (el) => el.checkVisibility?.({ checkOpacity: false, checkVisibilityCSS: true }) !== false
    const name = (el) => `${el.tagName.toLowerCase()}${typeof el.className === 'string' && el.className ? `.${el.className.trim().split(/\s+/).slice(0, 2).join('.')}` : ''}`
    const roots = [main, ...document.querySelectorAll('.modal, .palette, .menu')].filter(Boolean)
    const small = new Set()
    for (const scope of roots) {
      for (const el of scope.querySelectorAll('*')) {
        if (el.closest('svg, .sr-only, .cm-editor') || !visible(el)) continue
        const style = getComputedStyle(el)
        const text = [...el.childNodes].some((node) => node.nodeType === 3 && node.data.trim())
        const size = parseFloat(style.fontSize)
        if (text && root.hasAttribute('data-low-dpi') && (size < 12 || size % 1)) small.add(`${name(el)} ${size}px`)
        // Single-line controls and the home tool cards must not cut their label.
        // Last results stay on one line, clear of the chevron.
        if (el.matches('.srow-desc[data-testid$="-recent"]') && el.getBoundingClientRect().height > parseFloat(style.lineHeight) * 1.5) {
          found.push(`wrapped summary "${el.textContent.trim()}"`)
        }
        if ((text || el.matches('.home-tool-sub')) && el.matches('.btn, .segment, .settings-tab, .settings-subtab, .nav-item-label, .home-tool-title, .home-tool-sub, .home-row-sub[data-testid="exit-ip-query"], h1, h2') && el.scrollWidth - el.clientWidth > 1 && style.display !== 'inline') {
          found.push(`cut label ${name(el)} "${el.textContent.trim().slice(0, 20)}"`)
        }
        if (!/flex|grid|block/.test(style.display)) continue
        const items = [...el.children].filter((child) => {
          const own = getComputedStyle(child)
          return !/absolute|fixed|sticky/.test(own.position) && own.display !== 'contents' && own.display !== 'inline'
            && own.visibility !== 'hidden' && parseFloat(own.marginTop) >= 0 && parseFloat(own.marginLeft) >= 0 && !child.matches('.sr-only') && visible(child)
        }).slice(0, 60)
        const boxes = items.map((child) => child.getBoundingClientRect())
        for (let i = 1; i < items.length; i += 1) {
          for (let j = 0; j < i; j += 1) {
            const [a, b] = [boxes[j], boxes[i]]
            if (!a.width || !a.height || !b.width || !b.height) continue
            const x = Math.min(a.right, b.right) - Math.max(a.left, b.left)
            const y = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top)
            if (x > 1.5 && y > 1.5) found.push(`overlap ${name(items[j])} / ${name(items[i])} ${Math.round(x)}x${Math.round(y)}`)
          }
        }
      }
    }
    // Content that sticks out of the panel is clipped by .main and never shows up as a scrollbar.
    if (main) {
      const edge = main.getBoundingClientRect().right
      for (const el of main.querySelectorAll('.page > *, .card, .sgroup-card, .page-toolbar > *, .head-actions > *')) {
        const box = el.getBoundingClientRect()
        if (box.width && visible(el) && box.right > edge + 1) found.push(`past panel ${name(el)} by ${Math.round(box.right - edge)}px`)
      }
    }
    for (const size of small) found.push(`small type ${size}`)
    // Virtual rows render at exactly the pitch the script uses.
    for (const [selector, token] of [['.rule-row', '--rule-row-h'], ['.conn-table tbody tr:not(.v-spacer)', '--conn-row-h']]) {
      if (!root.hasAttribute('data-density')) break
      const want = parseFloat(getComputedStyle(root).getPropertyValue(token))
      for (const row of document.querySelectorAll(selector)) {
        const height = row.getBoundingClientRect().height
        if (Math.abs(height - want) > 0.6) { found.push(`${selector} ${height}px, expected ${want}px`); break }
      }
    }
    const title = main && [...main.querySelectorAll('h1')].find((el) => !el.matches('.sr-only') && visible(el))
    return { found: [...new Set(found)], left: title ? Math.round(title.getBoundingClientRect().left * 10) / 10 : null }
  })
}

async function goToolPage(page, variant, target) {
  await withStore(
    page,
    (store, { desktop, next }) => {
      if (!desktop) store.settingsTab.value = 'tools'
      store.go(next)
    },
    { desktop: isDesktopForm(variant.form), next: target },
  )
  await settle(page, 600)
}

const SCREEN_ACTIONS = {
  home: (page) => withStore(page, (store) => store.go('home')),
  proxies: (page) => withStore(page, (store) => store.go('proxies')),
  profiles: (page) => withStore(page, (store) => store.go('profiles')),
  connections: (page, variant) => goToolPage(page, variant, 'connections'),
  logs: (page, variant) => goToolPage(page, variant, 'logs'),
  rules: (page, variant) => goToolPage(page, variant, 'rules'),
  settings: (page) => withStore(page, (store) => store.openSettings('home')),
  'settings-sub': (page) => withStore(page, (store) => store.openSettings('network')),
  tools: async (page, variant) => {
    if (isDesktopForm(variant.form)) {
      await goToolPage(page, variant, 'resources')
    } else {
      await withStore(page, (store) => store.openSettings('tools'))
    }
  },
  'network-check': async (page) => {
    await withStore(page, (store) => store.go('home'))
    await withStore(page, (store) => store.openNetworkCheck('leak'))
    await settle(page, 900)
  },
  'traffic-stats': async (page) => {
    await withStore(page, (store) => store.go('home'))
    await withStore(page, (store) => store.openTrafficStats())
    await settle(page, 600)
  },
  'exit-ip': async (page) => {
    await withStore(page, (store) => store.go('home'))
    await withStore(page, (store) => store.openExitIpSheet())
    await settle(page, 900)
  },
  tailscale: (page) => withStore(page, async (store) => {
    await store.setTailscaleFeatureEnabled(true, { silent: true })
    store.openSettings('tailscale')
  }),
  ...Object.fromEntries(PANES.map((pane) => [
    `pane-${pane}`,
    (page) => withStore(page, (store, id) => store.openSettings(id), pane),
  ])),
  'visual-rules': async (page, variant) => {
    await goToolPage(page, variant, 'rules')
    await openByClick(page, '[data-testid="open-visual-rules"]', '.modal')
  },
  'node-picker': async (page) => {
    await withStore(page, (store) => store.go('home'))
    await openByClick(page, '[data-testid="hero-node-pill"]', '.modal')
  },
  'dns-query': async (page) => {
    await withStore(page, (store) => store.go('home'))
    await withStore(page, (store) => store.openDnsQuery())
    await settle(page, 600)
  },
  bandwidth: async (page) => {
    await withStore(page, (store) => store.go('home'))
    await withStore(page, (store) => store.openBandwidthTest())
    await settle(page, 600)
  },
  'add-profile': async (page) => {
    await withStore(page, (store) => store.go('profiles'))
    await openByClick(page, '[data-testid="add-profile"]', '.modal')
  },
  palette: async (page) => {
    await withStore(page, (store) => store.go('home'))
    await page.keyboard.press('ControlOrMeta+k')
    await settle(page, 400)
  },
  menu: async (page, variant) => {
    await goToolPage(page, variant, 'rules')
    await openByClick(page, '[data-testid="page-toolbar-more"]', '.menu')
  },
  'conn-detail': async (page, variant) => {
    await goToolPage(page, variant, 'connections')
    // Near the left edge: the middle of a row is the chain's own popover.
    await openByClick(page, '[data-testid="connection-row"]', '.modal', { x: 90, y: 14 })
  },
}

const byId = (id) => `[data-testid="${id}"]`

/** Click through the DOM: Playwright would scroll the element into view first. */
async function press(page, id, value) {
  const selector = value ? `${byId(id)} [data-value="${value}"]` : byId(id)
  await page.waitForSelector(selector, { timeout: 5000 })
  await page.evaluate((target) => document.querySelector(target).click(), selector)
  await settle(page, 300)
}

async function runSpeedTest(page) {
  await withStore(page, (store) => store.openBandwidthTest({ start: true }))
  await page.waitForSelector(byId('bandwidth-status'), { timeout: 15000 })
}

async function runServiceCheck(page) {
  await withStore(page, (store) => store.openNetworkCheck('services'))
  await page.waitForSelector(byId('network-check-summary'), { timeout: 15000 })
}

async function runLeakCheck(page) {
  await withStore(page, (store) => store.openNetworkCheck('leak'))
  await page.waitForSelector(byId('leak-meta'), { timeout: 15000 })
}

async function runTroubleshooting(page) {
  await withStore(page, (store) => store.openTroubleshooting({ start: true }))
  await page.waitForSelector(`${byId('trouble-conclusion')}:not([data-status="running"])`, { timeout: 15000 })
  await page.waitForSelector(byId('trouble-start'), { timeout: 15000 })
}

/** Press `button` as soon as the result `at` (a service or leak item) arrives, so every run stops at the same place. */
function cancelAt(page, at, button) {
  return withStore(page, (store, value) => {
    const stop = (id) => {
      if (id !== value.at) return
      offs.forEach((off) => off())
      document.querySelector(value.button).click()
    }
    const offs = [store.onServiceProbeItem((event) => stop(event.result.id)), store.onLeakTestItem((event) => stop(event.phase))]
  }, { at, button: byId(button) })
}

/** An exit that can use the first services, so that a cancelled check has found no problem. */
async function useCleanExit(page) {
  await withStore(page, async (store) => {
    const group = store.nodeCatalog.value.find((item) => item.kind === 'manual' && item.now)
    const node = group?.nodes.find((item) => /日本|Japan|JP/.test(item.name))
    if (!node) throw new Error('The demo has no Japan node')
    await store.selectNode(group.name, node.name)
    for (const toast of [...store.toasts.value]) store.dismissToast(toast.id)
  })
}

async function cancelServiceCheck(page) {
  await cancelAt(page, 'gemini', 'network-check-cancel')
  await runServiceCheck(page)
}

async function cancelLeakCheck(page) {
  await cancelAt(page, 'dns', 'network-check-cancel')
  await runLeakCheck(page)
}

async function leaveCancelled(page) {
  await useCleanExit(page)
  await cancelServiceCheck(page)
  await withStore(page, (store) => store.closeNetworkCheck())
  await settle(page, 300)
  await cancelLeakCheck(page)
  await withStore(page, (store) => store.closeNetworkCheck())
  await settle(page, 300)
}

async function openMatrix(page) {
  await withStore(page, async (store) => {
    await store.saveSettings({ node_probe: true })
    const group = store.nodeCatalog.value.find((item) => item.kind === 'manual')
    const nodes = group.nodes.map((node) => node.name).filter((name) => /\d/.test(name)).slice(0, 5)
    store.openNetworkCheck('services', { nodes, label: group.name })
    for (const toast of [...store.toasts.value]) store.dismissToast(toast.id)
  })
  await page.waitForSelector(byId('network-check-summary'), { timeout: 15000 })
}

/** One result per tool on the current exit, then another exit so that they are outdated. */
async function leaveResults(page) {
  await runSpeedTest(page)
  await withStore(page, (store) => store.closeBandwidthTest())
  await runServiceCheck(page)
  await runLeakCheck(page)
  await withStore(page, async (store) => {
    store.closeNetworkCheck()
    const group = store.nodeCatalog.value.find((item) => item.kind === 'manual' && item.now)
    const other = group?.nodes.find((node) => node.name !== group.now && node.node_type !== 'direct')
    if (other) await store.selectNode(group.name, other.name)
    for (const toast of [...store.toasts.value]) store.dismissToast(toast.id)
  })
  await settle(page, 600)
}

async function openTraffic(page, period, grouping) {
  await withStore(page, async (store, value) => {
    if (!store.app.value.traffic_insights) await store.setTrafficInsights(true)
    store.openTrafficStats(value)
    for (const toast of [...store.toasts.value]) store.dismissToast(toast.id)
  }, period)
  await press(page, 'traffic-grouping', grouping)
  await page.waitForSelector('.traffic-stats tr[data-key]', { timeout: 5000 })
  await settle(page, 400)
}

/** Clicks the fully visible row nearest to the middle of the dialog; returns its key. */
function openMiddleRow(page) {
  return page.evaluate(() => {
    const body = document.querySelector('.modal-body').getBoundingClientRect()
    const level = [...document.querySelectorAll('[data-level]')].at(-1)
    const middle = body.top + body.height / 2
    const row = [...level.querySelectorAll('tr[data-key].openable')]
      .map((item) => [item, item.getBoundingClientRect()])
      .filter(([, box]) => box.top >= body.top && box.bottom <= body.bottom)
      .sort((a, b) => Math.abs(a[1].top - middle) - Math.abs(b[1].top - middle))[0]?.[0]
    row?.querySelector('button').click()
    return row?.dataset.key ?? null
  })
}

/** A long ranking, a row, and back: the scroll position and the focus have to return (R3). */
async function checkTrafficReturn(page) {
  const found = []
  const state = () => page.evaluate(() => ({
    top: document.querySelector('.modal-body').scrollTop,
    focus: document.activeElement?.closest('tr')?.dataset.key ?? null,
    open: document.querySelectorAll('[data-testid="traffic-detail"]').length,
  }))
  for (const grouping of ['app', 'domain']) {
    await press(page, 'traffic-grouping', grouping)
    await press(page, 'traffic-show-all')
    const max = await page.evaluate(() => {
      const body = document.querySelector('.modal-body')
      return body.scrollHeight - body.clientHeight
    })
    for (const [index, share] of [0.25, 0.5, 0.8, 1].entries()) {
      await page.evaluate((top) => { document.querySelector('.modal-body').scrollTop = top }, Math.round(max * share))
      await settle(page, 200)
      const before = await state()
      const key = await openMiddleRow(page)
      await settle(page, 250)
      const inside = await state()
      const how = index % 2 ? 'back button' : 'Escape'
      if (index % 2) await press(page, 'traffic-back')
      else await page.keyboard.press('Escape')
      await settle(page, 250)
      const after = await state()
      const at = `${grouping} list at ${Math.round(before.top)}px, ${how}`
      if (!key || inside.open !== 1 || after.open !== 0) found.push(`traffic return: ${at}: the detail did not open and close`)
      else {
        if (Math.abs(after.top - before.top) >= 1) found.push(`traffic return: ${at}: scrolled to ${Math.round(after.top)}px`)
        if (after.focus !== key) found.push(`traffic return: ${at}: focus on ${after.focus ?? 'no row'} instead of ${key}`)
      }
    }
  }
  return found
}

/** The cards of the long group on screen: what their names show, and the room the names have. */
function readNodeCards(page) {
  return page.evaluate(() => {
    const grid = document.querySelector('[data-group-card="节点选择"] .nodes')
    const shown = (piece) => {
      const box = piece.getBoundingClientRect()
      const walker = document.createTreeWalker(piece, NodeFilter.SHOW_TEXT)
      let text = ''
      while (walker.nextNode()) {
        const node = walker.currentNode
        for (let index = 0; index < node.length; index += 1) {
          const range = document.createRange()
          range.setStart(node, index)
          range.setEnd(node, index + 1)
          const rect = range.getBoundingClientRect()
          if (rect.right <= box.right + 0.5 && rect.bottom <= box.bottom + 4) text += node.data[index]
        }
      }
      return text
    }
    return {
      columns: getComputedStyle(grid).gridTemplateColumns.split(' ').length,
      cards: [...grid.querySelectorAll('.node')].filter((card) => card.dataset.node.startsWith('【KLM】')).map((card) => {
        const pieces = [...card.querySelectorAll('.node-name-head, .node-name-tail')]
        const style = getComputedStyle(card)
        return {
          name: card.dataset.node,
          text: pieces.map(shown).join('…'),
          cut: pieces.some((piece) => piece.scrollWidth > piece.clientWidth),
          // Room lost to buttons nobody sees.
          lost: Math.round(card.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - card.querySelector('.node-select').getBoundingClientRect().width),
        }
      }),
    }
  })
}

/** Every shown name is unique, and on desktop the name has the whole card. */
async function checkNodeNames(page, at, desktop) {
  const { cards } = await readNodeCards(page)
  const found = []
  if (cards.length < 10) found.push(`long names: ${at}: only ${cards.length} cards`)
  const seen = new Map()
  for (const card of cards) {
    if (seen.has(card.text)) found.push(`long names: ${at}: "${seen.get(card.text)}" and "${card.name}" both read "${card.text}"`)
    seen.set(card.text, card.name)
    if (desktop && card.lost > 1) found.push(`long names: ${at}: hidden buttons take ${card.lost}px from "${card.name}"`)
  }
  return found.slice(0, 5)
}

/** Hovering or tabbing into a card shows its buttons and leaves the name where it was. */
async function checkNodeHover(page, at) {
  const found = []
  const names = (await readNodeCards(page)).cards.slice(0, 40).filter((_, index) => index % 13 === 0).map((card) => card.name)
  const state = (name) => page.evaluate((value) => {
    const card = document.querySelector(`[data-group-card="节点选择"] [data-node="${value}"]`)
    const boxes = [...card.querySelectorAll('.node-name-head, .node-name-tail, .node-meta')].map((piece) => {
      const box = piece.getBoundingClientRect()
      return [box.left, box.width].map((side) => Math.round(side * 10) / 10)
    })
    const buttons = [...card.querySelectorAll('.node-fav, .delay')].map((button) => {
      const box = button.getBoundingClientRect()
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2)
      return { opacity: Number(getComputedStyle(button).opacity), left: box.left, right: box.right, hit: button.contains(hit) }
    })
    return { boxes: JSON.stringify(boxes), buttons }
  }, name)
  const usable = ({ buttons }) => buttons.length === 2 && buttons.every((button) => button.opacity === 1 && button.hit) && buttons[0].right <= buttons[1].left + 0.5
  for (const name of names) {
    const card = page.locator(`[data-group-card="节点选择"] [data-node="${name}"]`)
    await card.scrollIntoViewIfNeeded()
    await page.mouse.move(2, 2)
    await settle(page, 200)
    const idle = await state(name)
    if (idle.buttons.some((button) => button.opacity > 0)) found.push(`long names: ${at}: buttons of "${name}" show without hover`)
    await card.hover({ position: { x: 60, y: 20 } })
    await settle(page, 250)
    const hovered = await state(name)
    if (hovered.boxes !== idle.boxes) found.push(`long names: ${at}: hover moves "${name}" ${idle.boxes} > ${hovered.boxes}`)
    if (!usable(hovered)) found.push(`long names: ${at}: hover does not offer the buttons of "${name}" ${JSON.stringify(hovered.buttons)}`)
    await page.mouse.move(2, 2)
    await card.locator('.node-select').focus()
    await page.keyboard.press('Tab')
    await settle(page, 250)
    const focused = await page.evaluate(() => document.activeElement?.className ?? '')
    const tabbed = await state(name)
    if (!focused.includes('node-fav') || !usable(tabbed) || tabbed.boxes !== idle.boxes) found.push(`long names: ${at}: Tab does not reach the buttons of "${name}" in place`)
    await page.evaluate(() => document.activeElement?.blur())
  }
  return found
}

/** Columns per window width and density (sidebar open), then names, hover and the locate button. */
async function checkLongNames(page, variant) {
  const found = []
  const toggle = async (id) => {
    await press(page, 'proxies-more-trigger')
    await press(page, id)
  }
  if (!isDesktopForm(variant.form)) {
    found.push(...await checkNodeNames(page, 'phone list', false))
    await toggle('toggle-dense')
    const { columns } = await readNodeCards(page)
    if (columns !== 2) found.push(`long names: phone grid has ${columns} columns instead of 2`)
    found.push(...await checkNodeNames(page, 'phone grid', false))
    return found
  }
  const original = page.viewportSize()
  const density = await page.evaluate(() => document.documentElement.dataset.density ?? '')
  for (const [width, height] of [[960, 680], [1280, 800], [1920, 1080]]) {
    await page.setViewportSize({ width, height })
    await settle(page, 300)
    for (const tier of ['compact', 'standard', 'comfortable']) {
      await page.evaluate((value) => { document.documentElement.dataset.density = value }, tier)
      await settle(page, 200)
      const { columns } = await readNodeCards(page)
      const at = `${width}px ${tier}`
      if (width < 1920 ? columns !== 2 : columns <= 2) found.push(`long names: ${at}: ${columns} columns`)
      found.push(...await checkNodeNames(page, at, true))
    }
    found.push(...await checkNodeHover(page, `${width}px`))
    // A windowed grid has to scroll by the new number of columns.
    await withStore(page, (store) => store.selectNode('节点选择', '英国 02'))
    await scrollTop(page)
    await press(page, 'locate-active-node')
    await settle(page, 700)
    const located = await page.evaluate(() => {
      const box = document.querySelector('[data-group-card="节点选择"] [data-node="英国 02"]')?.getBoundingClientRect()
      return Boolean(box && box.top > 0 && box.bottom < window.innerHeight)
    })
    if (!located) found.push(`long names: ${width}px: locating the current node does not show it`)
    await scrollTop(page)
    await settle(page, 200)
  }
  await page.setViewportSize(original)
  await page.evaluate((value) => {
    if (value) document.documentElement.dataset.density = value
    else delete document.documentElement.dataset.density
  }, density)
  await toggle('node-view-list')
  found.push(...await checkNodeNames(page, 'list', true), ...await checkNodeHover(page, 'list'))
  await toggle('node-view-card')
  await withStore(page, (store) => { for (const toast of [...store.toasts.value]) store.dismissToast(toast.id) })
  return found
}

Object.assign(SCREEN_ACTIONS, {
  'proxies-long-names': async (page, variant) => {
    await withStore(page, (store) => store.go('proxies'))
    await page.waitForSelector('[data-group-card="节点选择"] .node', { timeout: 5000 })
    await settle(page, 400)
    return checkLongNames(page, variant)
  },
  'home-recent': async (page) => {
    await leaveResults(page)
    await withStore(page, (store) => store.go('home'))
  },
  'tools-recent': async (page) => {
    await leaveResults(page)
    await withStore(page, (store) => store.openSettings('tools'))
  },
  'traffic-month': (page) => openTraffic(page, 'month', 'app'),
  'traffic-detail': async (page) => {
    await openTraffic(page, 'month', 'app')
    await page.evaluate(() => document.querySelector('.traffic-stats tr[data-key].openable button').click())
    await page.waitForSelector(byId('traffic-detail'), { timeout: 5000 })
    await settle(page, 500)
  },
  'traffic-return': async (page) => {
    await openTraffic(page, 'month', 'app')
    return checkTrafficReturn(page)
  },
  'bandwidth-running': async (page) => {
    await withStore(page, (store) => store.openBandwidthTest({ start: true }))
    await settle(page, 2800)
  },
  'bandwidth-done': runSpeedTest,
  'bandwidth-upload-fail': runSpeedTest,
  'bandwidth-history': async (page) => {
    for (let run = 0; run < 2; run += 1) {
      await runSpeedTest(page)
      await withStore(page, (store) => store.closeBandwidthTest())
      await settle(page, 300)
    }
    await withStore(page, (store) => store.openBandwidthTest())
    await press(page, 'bandwidth-open-history')
  },
  'service-check': runServiceCheck,
  'node-matrix': openMatrix,
  'service-check-cancel': async (page) => {
    await useCleanExit(page)
    await cancelServiceCheck(page)
  },
  'service-check-cancel-issues': cancelServiceCheck,
  'node-matrix-cancel': async (page) => {
    await cancelAt(page, 'netflix', 'network-check-cancel')
    await openMatrix(page)
    // Five nodes on three slots: the last ones never started and must not read as failed.
    const queued = await page.evaluate(() => [...document.querySelectorAll('[data-testid="network-check-node"]')]
      .filter((row) => [...row.querySelectorAll('[data-service]')].every((cell) => cell.dataset.status === 'cancelled')).length)
    const failed = await page.$(byId('network-check-retest-failed'))
    return [
      ...(queued === 2 ? [] : [`node matrix cancel: ${queued} queued nodes read as cancelled instead of 2`]),
      ...(failed ? ['node matrix cancel: cancelled services count as failed'] : []),
    ]
  },
  'leak-cancel': cancelLeakCheck,
  'troubleshoot-cancel': async (page) => {
    await cancelAt(page, 'gemini', 'trouble-cancel')
    await runTroubleshooting(page)
  },
  'home-cancel': async (page) => {
    await leaveCancelled(page)
    await withStore(page, (store) => store.go('home'))
  },
  'tools-cancel': async (page) => {
    await leaveCancelled(page)
    await withStore(page, (store) => store.openSettings('tools'))
  },
  troubleshoot: runTroubleshooting,
  'troubleshoot-fail': runTroubleshooting,
  'service-check-fail': runServiceCheck,
  'leak-fail': runLeakCheck,
  'exit-ip-fail': async (page) => {
    await withStore(page, (store) => store.openExitIpSheet())
    await page.waitForSelector(byId('exit-ip-sheet-error'), { timeout: 5000 })
  },
})

/** Elements of `FIRST_SCREEN` that are missing or below the fold. */
async function belowFold(page, ids) {
  return page.evaluate((wanted) => wanted.flatMap((id) => {
    const el = document.querySelector(`[data-testid="${id}"]`)
    if (!el) return [`missing ${id}`]
    const box = el.getBoundingClientRect()
    const frame = (el.closest('.modal-body') ?? el.closest('.modal') ?? document.documentElement).getBoundingClientRect()
    return box.top < frame.top - 1 || box.bottom > frame.bottom + 1 ? [`${id} needs scrolling`] : []
  }), ids)
}

async function openByClick(page, trigger, opened, position) {
  await page.waitForSelector(trigger, { timeout: 5000 })
  await page.locator(trigger).first().click(position ? { position } : {})
  await page.waitForSelector(opened, { timeout: 5000 })
  await settle(page, 400)
}

async function shootVariant(browser, baseUrl, name, variant, screens, outDir, args = {}) {
  const context = await browser.newContext(contextOptions(variant, args))
  const page = await context.newPage()
  const localOrigin = new URL(baseUrl).origin
  await page.route(/^https?:\/\//i, (route) => {
    const url = route.request().url()
    if (url.startsWith(localOrigin)) return route.continue()
    return route.abort()
  })
  if (args.density) await page.addInitScript((value) => localStorage.setItem('billow.density', value), args.density)
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  const load = async (demo) => {
    await page.goto(pageUrl(baseUrl, variant.form, demo), { waitUntil: 'domcontentloaded' })
    await page.waitForSelector('.shell .main', { timeout: 20000 })
    await settle(page, 600)
    await withStore(page, async (store, { theme, lang, offline }) => {
      await store.setTheme?.(theme)
      if (lang) await store.setLanguage?.(lang)
      if (!offline && !store.snapshot.value.connected) await store.connect()
    }, { theme: variant.theme, lang: args.lang, offline: Boolean(args.offline) })
    await settle(page, 1800)
  }
  await load(args.demo)
  let used = false
  const written = []
  const overflow = []
  const lefts = new Map()
  for (const screen of screens) {
    const state = TOOL_STATES[screen]
    if (state !== undefined && args.offline) {
      console.warn(`${screen} needs a connection; skipped`)
      continue
    }
    // Tool states start without earlier results and leave none for the next screen.
    if (state !== undefined || used) {
      await page.evaluate(() => {
        for (const key of Object.keys(localStorage)) if (key.startsWith('billow:tool-results:')) localStorage.removeItem(key)
      })
      await load([args.demo, state].filter(Boolean).join(','))
    }
    used = state !== undefined
    await resetOverlays(page)
    await applyForm(page, variant)
    const reported = await SCREEN_ACTIONS[screen](page, variant)
    if (args.check && Array.isArray(reported)) overflow.push(...reported.map((item) => `${screen}: ${item}`))
    await scrollTop(page)
    await settle(page)
    if (args.bottom) {
      await scrollBottom(page)
      await settle(page, 250)
    }
    if (args.shots) {
      const file = join(outDir, `${name}-${screen}.png`)
      await page.screenshot({ path: file })
      written.push(file)
    }
    if (args.check) {
      const { found, left } = await auditLayout(page)
      for (const item of [...found, ...await belowFold(page, args.offline ? [] : FIRST_SCREEN[screen] ?? [])]) overflow.push(`${screen}: ${item}`)
      if (left != null && isDesktopForm(variant.form)) lefts.set(left, [...(lefts.get(left) ?? []), screen])
    }
    for (const item of await horizontalOverflow(page)) overflow.push(`${screen}: ${item}`)
  }
  await context.close()
  if (lefts.size > 1) overflow.push(`title edge differs: ${[...lefts].map(([left, names]) => `${left}px ${names.join('/')}`).join('; ')}`)
  if (errors.length) console.warn(`[${name}] page errors:\n  ${errors.join('\n  ')}`)
  if (overflow.length) console.warn(`[${name}] layout findings:\n  ${overflow.join('\n  ')}`)
  return { written, findings: errors.length + overflow.length }
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const variants = (args.only ?? Object.keys(VARIANTS)).filter((name) => {
    if (!VARIANTS[name]) console.warn(`Unknown variant ${name}; skipped`)
    return Boolean(VARIANTS[name])
  })
  const wanted = args.screens?.includes('all') ? [...SCREENS, ...EXTRA_SCREENS, ...Object.keys(TOOL_STATES)]
    : (args.screens ?? SCREENS).flatMap((name) => (name === 'tool-states' ? Object.keys(TOOL_STATES) : [name]))
  const screens = wanted.filter((name) => {
    if (!SCREEN_ACTIONS[name]) console.warn(`Unknown screen ${name}; skipped`)
    return Boolean(SCREEN_ACTIONS[name])
  })
  const outDir = join(ROOT, '.ui-shots', args.run ?? runName())
  if (args.shots) mkdirSync(outDir, { recursive: true })

  const { chromium } = await import('playwright-core')
  const executablePath = findBrowser()
  const server = args.url ? null : await startVite(args.port)
  const baseUrl = args.url ?? server.url
  const browser = await chromium.launch({ executablePath, headless: true })
  let count = 0
  let findings = 0
  try {
    for (const name of variants) {
      const result = await shootVariant(browser, baseUrl, name, VARIANTS[name], screens, outDir, args)
      count += result.written.length
      findings += result.findings
      console.log(`${name}: ${screens.length} screens, ${result.written.length} screenshots`)
    }
  } finally {
    await browser.close()
    await server?.close()
  }
  if (args.shots) console.log(`Wrote ${count} screenshots to ${outDir}`)
  if (args.check) {
    console.log(findings ? `Layout check: ${findings} findings` : 'Layout check passed')
    if (findings) process.exitCode = 1
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error)
  process.exit(1)
})
