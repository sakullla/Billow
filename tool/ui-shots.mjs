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
// Each run also prints pages or open dialogs that scroll horizontally.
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

function isDesktopForm(form) {
  return form === 'macos' || form === 'windows'
}

function parseArgs(argv) {
  const args = { run: null, url: null, only: null, screens: null, port: 0, demo: null, lang: null, viewport: null, offline: false, bottom: false }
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
    } else if (key === '--offline' || key === '--bottom') {
      args[key.slice(2)] = true
      continue
    }
    else if (key === '--help' || key === '-h') {
      console.log('Usage: node tool/ui-shots.mjs [--run name] [--url http://host:port] [--only v1,v2] [--screens s1,s2] [--demo empty,many,long] [--lang en] [--viewport 1024x700] [--offline] [--bottom]')
      console.log(`Variants: ${Object.keys(VARIANTS).join(', ')}`)
      console.log(`Screens: ${SCREENS.join(', ')}`)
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
  return args.viewport ? { ...options, viewport: args.viewport } : options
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
  tailscale: (page) => withStore(page, (store) => store.openSettings('tailscale')),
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
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.goto(pageUrl(baseUrl, variant.form, args.demo), { waitUntil: 'domcontentloaded' })
  await page.waitForSelector('.shell .main', { timeout: 20000 })
  await settle(page, 600)
  await withStore(page, async (store, { theme, lang, offline }) => {
    await store.setTheme?.(theme)
    if (lang) await store.setLanguage?.(lang)
    if (!offline && !store.snapshot.value.connected) await store.connect()
  }, { theme: variant.theme, lang: args.lang, offline: Boolean(args.offline) })
  await settle(page, 1800)
  const written = []
  const overflow = []
  for (const screen of screens) {
    await resetOverlays(page)
    await applyForm(page, variant)
    await SCREEN_ACTIONS[screen](page, variant)
    await scrollTop(page)
    await settle(page)
    if (args.bottom) {
      await scrollBottom(page)
      await settle(page, 250)
    }
    const file = join(outDir, `${name}-${screen}.png`)
    await page.screenshot({ path: file })
    written.push(file)
    for (const item of await horizontalOverflow(page)) overflow.push(`${screen}: ${item}`)
  }
  await context.close()
  if (errors.length) console.warn(`[${name}] page errors:\n  ${errors.join('\n  ')}`)
  if (overflow.length) console.warn(`[${name}] horizontal overflow:\n  ${overflow.join('\n  ')}`)
  return written
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const variants = (args.only ?? Object.keys(VARIANTS)).filter((name) => {
    if (!VARIANTS[name]) console.warn(`Unknown variant ${name}; skipped`)
    return Boolean(VARIANTS[name])
  })
  const screens = (args.screens ?? SCREENS).filter((name) => {
    if (!SCREEN_ACTIONS[name]) console.warn(`Unknown screen ${name}; skipped`)
    return Boolean(SCREEN_ACTIONS[name])
  })
  const outDir = join(ROOT, '.ui-shots', args.run ?? runName())
  mkdirSync(outDir, { recursive: true })

  const { chromium } = await import('playwright-core')
  const executablePath = findBrowser()
  const server = args.url ? null : await startVite(args.port)
  const baseUrl = args.url ?? server.url
  const browser = await chromium.launch({ executablePath, headless: true })
  let count = 0
  try {
    for (const name of variants) {
      const files = await shootVariant(browser, baseUrl, name, VARIANTS[name], screens, outDir, args)
      count += files.length
      console.log(`${name}: ${files.length} screenshots`)
    }
  } finally {
    await browser.close()
    await server?.close()
  }
  console.log(`Wrote ${count} screenshots to ${outDir}`)
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error)
  process.exit(1)
})
