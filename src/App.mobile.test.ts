import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import type { Store } from './lib/store'
import { emptySnapshot, type Snapshot } from './lib/types'

// Phone layout regressions: grouped settings, one-row tool headers and readable fact lines.

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

const mounted: { unmount: () => void }[] = []

async function mountPhone(options: Parameters<typeof createDemoBackend>[0] = {}) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const wrapper = mount(App, { props: { backend, width: 390 }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(50)
  return { wrapper, backend }
}

type Wrapper = Awaited<ReturnType<typeof mountPhone>>['wrapper']

function storeOf(wrapper: Wrapper) {
  return (wrapper.vm as unknown as { store: Store }).store
}

function body() {
  return new DOMWrapper(document.body)
}

async function connect(wrapper: Wrapper) {
  await wrapper.find('[data-testid="power"]').trigger('click')
  await settle(1500)
}

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  localStorage.clear()
  vi.useRealTimers()
})

describe('phone layout', () => {
  it('blocks two-finger zoom on phone pages and teleported sheets but leaves one-finger gestures alone', async () => {
    const { wrapper } = await mountPhone({ platform: 'android' })
    const store = storeOf(wrapper)
    function touch(target: Element, kind: string, fingers: number) {
      const event = new Event(kind, { bubbles: true, cancelable: true })
      Object.defineProperty(event, 'touches', { value: Array(fingers).fill({}) })
      target.dispatchEvent(event)
      return event.defaultPrevented
    }
    for (const page of ['home', 'proxies', 'settings'] as const) {
      store.go(page)
      await flushPromises()
      const content = wrapper.get('.main .page').element
      expect(touch(content, 'touchstart', 1)).toBe(false)
      expect(touch(content, 'touchmove', 1)).toBe(false)
      expect(touch(content, 'touchstart', 2)).toBe(true)
      expect(touch(content, 'touchmove', 2)).toBe(true)
    }
    store.adding.value = true
    await flushPromises()
    const sheet = document.body.querySelector('[role="dialog"]')!
    expect(touch(sheet, 'touchmove', 2)).toBe(true)
    expect(sheet.dispatchEvent(new Event('gesturestart', { bubbles: true, cancelable: true }))).toBe(false)
  })

  it('uses the same destination for an iOS edge swipe and the visible back button', async () => {
    const { wrapper } = await mountPhone({ os: 'ios' })
    const store = storeOf(wrapper)
    const back = async () => {
      window.dispatchEvent(new Event('billow-ios-back'))
      await flushPromises()
    }
    store.go('profiles')
    await flushPromises()
    store.go('resources')
    await flushPromises()
    await wrapper.get('[data-testid="page-back"]').trigger('click')
    const buttonDestination = store.page.value
    expect(buttonDestination).toBe('profiles')
    store.go('resources')
    await flushPromises()
    store.adding.value = true
    await flushPromises()
    await back()
    expect(store.adding.value).toBe(false)
    expect(store.page.value).toBe('resources')
    await back()
    expect(store.page.value).toBe(buttonDestination)

    store.go('settings')
    await flushPromises()
    await wrapper.get('[data-testid="open-kernel"]').trigger('click')
    await back()
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('home')
  })

  it('starts and stops the embedded Rust VPN from the iOS home screen', async () => {
    const { wrapper, backend } = await mountPhone({ os: 'ios' })
    expect(document.documentElement.hasAttribute('data-ios-compact')).toBe(true)
    let connected = false
    const processConnect = vi.spyOn(backend, 'connect')
    const processDisconnect = vi.spyOn(backend, 'disconnect')
    vi.spyOn(backend, 'iosSelected').mockResolvedValue('rust')
    const prepare = vi.spyOn(backend, 'iosPrepareActive')
      .mockResolvedValue({ version: 'active-profile', engines: ['rust'], files: 1 })
    const vpnConnect = vi.spyOn(backend, 'iosConnect').mockImplementation(async () => { connected = true })
    const vpnDisconnect = vi.spyOn(backend, 'iosDisconnect').mockImplementation(async () => { connected = false })
    vi.spyOn(backend, 'iosEngines').mockImplementation(async () => [{
      engine: 'rust', installed: true, connected, version: 'active-profile', engineVersion: '0.1.3', lastError: null,
    }])

    await connect(wrapper)
    expect(prepare).toHaveBeenCalledWith(undefined, 'rust')
    expect(vpnConnect).toHaveBeenCalledWith('rust', 'active-profile')
    expect(processConnect).not.toHaveBeenCalled()
    expect(wrapper.get('[data-testid="status"]').text()).toBe('已连接')
    expect(wrapper.find('[data-testid="takeover-card"]').exists()).toBe(false)

    const store = storeOf(wrapper)
    expect(store.snapshot.value).toMatchObject({ connected: true, kernel_running: true, vpn: true, running_engine: 'rust' })
    for (const page of ['proxies', 'connections', 'resources'] as const) {
      store.go(page)
      await settle(50)
      expect(wrapper.text()).not.toContain('立即连接')
    }
    store.go('home')
    await settle(50)

    await connect(wrapper)
    expect(vpnDisconnect).toHaveBeenCalledOnce()
    expect(processDisconnect).not.toHaveBeenCalled()
    expect(wrapper.get('[data-testid="status"]').text()).toBe('未连接')

    prepare.mockRejectedValueOnce({ code: 3, domain: 'app.billow.client.ios_vpn', message: 'App Group unavailable' })
    await connect(wrapper)
    expect(wrapper.get('[data-testid="home-failure"]').text()).toContain('App Group unavailable')
    expect(vpnConnect).toHaveBeenCalledTimes(1)
  })

  it('keeps list ends reachable above the opaque floating dock and inside the picker sheet (R8)', () => {
    // Layout is absent in happy-dom, so guard the rules that create the clearance and prevent bleed-through.
    const baseCss = readFileSync(resolve(process.cwd(), 'src/styles/base.css'), 'utf8')
    const tokensCss = readFileSync(resolve(process.cwd(), 'src/styles/tokens.css'), 'utf8')
    expect(baseCss.length, 'base stylesheet').toBeGreaterThan(1000)
    const rule = (css: string, selector: string) => {
      const at = css.lastIndexOf(`\n${selector} {`)
      expect(at, selector).toBeGreaterThan(-1)
      return css.slice(at + 1, css.indexOf('}', at))
    }
    expect(rule(baseCss, '.compact .page')).toMatch(/padding-bottom:\s*calc\(var\(--dock-clearance\)/)
    expect(tokensCss).toMatch(/--dock-clearance:\s*calc\(var\(--tabbar-h\) \+ var\(--safe-bottom\) \+ var\(--dock-gap\)/)
    const dock = rule(baseCss, '.compact .tabbar')
    expect(dock).toMatch(/--tabbar-bg:\s*var\(--surface-solid\);/)
    expect(dock).toMatch(/background:\s*var\(--tabbar-bg\);/)
    expect(dock).not.toContain('backdrop-filter')
    expect(tokensCss).toMatch(/--tabbar-solid:\s*rgba\([^)]*0\.97\)/)
    expect(tokensCss).toMatch(/@supports not \(\(backdrop-filter[\s\S]*--tabbar-bg:\s*var\(--tabbar-solid\)/)
    // The picker list scrolls with the sheet body, never in a nested box that could clip its last row.
    expect(rule(baseCss, '.node-picker-list')).not.toMatch(/max-height|overflow/)
    expect(baseCss).not.toMatch(/\.compact \.node-picker-list\s*\{[^}]*max-height/)
  })

  it('keeps one resident action on phone proxy rows and tests untested nodes from the sheet', async () => {
    const { wrapper, backend } = await mountPhone({ platform: 'android' })
    await connect(wrapper)
    const testNode = vi.spyOn(backend, 'testNode')
    storeOf(wrapper).go('proxies')
    await settle(100)
    const row = () => wrapper.find('[data-group-card="节点选择"] [data-node="日本 02"]')
    // Untested: no resident zap and no idle star — node-more is the only action icon.
    expect(row().find('.delay').exists()).toBe(false)
    expect(row().find('.delay-zap').exists()).toBe(false)
    expect(row().find('.node-fav').exists()).toBe(false)
    expect(row().findAll('button.icon-btn').map((button) => button.classes()).filter((classes) => !classes.includes('node-insecure'))).toEqual([
      expect.arrayContaining(['node-more']),
    ])

    // 测速 stays reachable from the node sheet.
    await row().get('[data-testid="node-actions-日本 02"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="mobile-sheet-test"]')!.click()
    await settle(1500)
    expect(testNode).toHaveBeenCalledWith('日本 02')

    // A measured value is shown and tapping it re-tests.
    const slot = row().get('.delay')
    expect(slot.classes()).not.toContain('untested')
    expect(slot.text()).toMatch(/^(\d+ ms|超时)$/)
    testNode.mockClear()
    await slot.trigger('click')
    await settle(50)
    expect(testNode).toHaveBeenCalledWith('日本 02')

    // The star appears only once the node is a favourite.
    await row().get('[data-testid="node-actions-日本 02"]').trigger('click')
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="mobile-sheet-favorite"]')!.click()
    await flushPromises()
    expect(row().find('.node-fav.active').exists()).toBe(true)
  })

  it('displays read-only bundled kernel status on Android without an engine switcher', async () => {
    const { wrapper } = await mountPhone({ platform: 'android' })
    expect(document.documentElement.hasAttribute('data-ios-compact')).toBe(false)
    const store = storeOf(wrapper)
    store.go('settings')
    await flushPromises()

    await wrapper.get('[data-testid="open-kernel"]').trigger('click')
    const card = wrapper.get('[data-testid="engine-card"]')
    expect(card.text()).toContain('Mihomo')
    expect(card.text()).toContain('未运行')
    expect(card.find('[role="radiogroup"]').exists()).toBe(false)
    expect(card.find('[data-value="rust"]').exists()).toBe(false)
  })

  it('shows only the bundled engine and uses its version on the home page', async () => {
    const { wrapper } = await mountPhone({ platform: 'android' })
    const store = storeOf(wrapper)
    store.app.value = { ...store.app.value!, edition: 'rust', version: '0.1.0' }
    const switching = store.setEngine('rust')
    await settle(500)
    await switching
    await connect(wrapper)

    expect(wrapper.get('[data-testid="runtime-kernel"]').text()).toContain('0.1.0')
    store.openSettings('kernel')
    await flushPromises()
    const card = wrapper.get('[data-testid="engine-card"]')
    expect(card.text()).toContain('Rust 内核')
    expect(card.text()).not.toContain('Mihomo')
    expect(wrapper.find('[data-testid="kernel-check-update"]').exists()).toBe(false)
  })

  it('lists categories with their state, and keeps each category in grouped list rows', async () => {
    const { wrapper, backend } = await mountPhone()
    storeOf(wrapper).go('settings')
    await flushPromises()

    // The root is a grouped list of categories; each says what is on without opening it.
    expect(wrapper.find('[data-testid="open-network"] .srow-value').text()).toBe('端口 7890')
    expect(wrapper.find('[data-testid="open-general"] .srow-value').text()).toBe('跟随系统')
    expect(wrapper.find('[data-testid="open-tools"] .srow-value').text()).toBe('排障、检测与测速')
    expect(wrapper.findAll('.page.settings > section.card')).toHaveLength(0)

    await wrapper.find('[data-testid="open-nodes"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('.settings-subhead h1').text()).toBe('节点与订阅')
    // The subscription User-Agent is a row in the same grouped list, marked once customised.
    const row = wrapper.find('[data-testid="subscription-settings"]')
    expect(row.classes()).toContain('srow')
    expect(row.find('.srow-badge').exists()).toBe(false)

    const save = vi.spyOn(backend, 'saveSettings')
    const input = row.find('[data-testid="global-subscription-user-agent"]')
    await input.trigger('focus')
    await input.setValue('phone-client/1')
    await input.trigger('blur')
    await settle(300)
    expect(save).toHaveBeenCalledWith(expect.objectContaining({ subscription_user_agent: 'phone-client/1' }))
    expect(wrapper.find('[data-testid="subscription-settings"] .srow-badge').text()).toBe('已自定义')

    // Update status sits in the about sub-tab under Backup & About.
    await wrapper.find('[data-testid="settings-back"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="open-backup"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="subtab-about"]').trigger('click')
    await flushPromises()
    const about = wrapper.find('[data-testid="settings-about"]')
    expect(about.exists()).toBe(true)
    expect(wrapper.find('[data-testid="app-update"]').classes()).toContain('update-row')
  })

  it('collapses the large title into a glass title bar on main pages only', async () => {
    const { wrapper } = await mountPhone()
    const store = storeOf(wrapper)
    const main = wrapper.get('.main')
    const bar = () => wrapper.find('[data-testid="mobile-nav-bar"]')
    const scrollTo = async (top: number) => {
      ;(main.element as HTMLElement).scrollTop = top
      await main.trigger('scroll')
    }

    // Home: the large title shows; the small bar waits until it scrolls away.
    expect(bar().exists()).toBe(true)
    expect(bar().classes()).not.toContain('visible')
    expect(bar().attributes('aria-hidden')).toBe('true')
    await scrollTo(20)
    expect(bar().classes()).not.toContain('visible')
    await scrollTo(120)
    expect(bar().classes()).toContain('visible')
    expect(bar().text()).toBe('首页')
    expect(wrapper.get('.shell').classes()).toContain('title-collapsed')
    await scrollTo(0)
    expect(bar().classes()).not.toContain('visible')

    // Settings root has a large title; a settings sub-page and tool pages use their own back bars.
    store.go('settings')
    await settle(60)
    expect(bar().exists()).toBe(true)
    store.settingsTab.value = 'kernel'
    await settle(60)
    expect(bar().exists()).toBe(false)
    store.settingsTab.value = 'home'
    store.go('connections')
    await settle(60)
    expect(wrapper.find('[data-testid="page-back"]').exists()).toBe(true)
    expect(bar().exists()).toBe(false)
  })

  it('folds rarer log actions into one menu so the header stays on one row', async () => {
    const { wrapper } = await mountPhone()
    await connect(wrapper)
    storeOf(wrapper).go('logs')
    await settle(1200)

    expect(wrapper.find('[data-testid="pause-logs"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="copy-logs"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="clear-logs"]').exists()).toBe(false)

    const openMenu = async () => {
      await wrapper.find('.logs [data-testid="page-toolbar-more"]').trigger('click')
      await flushPromises()
    }
    await openMenu()
    // Phones present menus as a bottom action sheet teleported to <body>.
    expect(body().find('[role="menu"].sheet').exists()).toBe(true)
    expect(wrapper.find('[data-testid="log-scroll"]').classes()).not.toContain('no-wrap')
    await body().find('[data-menu-item="wrap"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="log-scroll"]').classes()).toContain('no-wrap')

    await openMenu()
    expect(body().find('[data-menu-item="wrap"]').text()).toContain('开启自动换行')
    await body().find('[data-menu-item="clear"]').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="confirm-clear-logs"]').exists()).toBe(true)
  })

  it('pairs the connection scope with a sort sheet and keeps summary facts whole', async () => {
    const { wrapper } = await mountPhone()
    await connect(wrapper)
    storeOf(wrapper).go('connections')
    await settle(1100)

    const summary = wrapper.find('[data-testid="connection-summary"]')
    expect(summary.classes()).toContain('meta-line')
    // Separators are drawn by CSS after each fact, never typed as text that could start a line.
    expect(summary.text()).not.toContain('·')
    expect(summary.findAll(':scope > span').length).toBeGreaterThanOrEqual(3)

    const sort = wrapper.find('[data-testid="connection-sort"]')
    expect(sort.text()).toContain('按时间')
    await sort.trigger('click')
    await flushPromises()
    await body().find('.option-row[data-option-value="download"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="connection-sort"]').text()).toContain('按下载')
  })

  it('gives immediate feedback and updates status when checking kernel updates on Android', async () => {
    const { wrapper } = await mountPhone({ platform: 'android' })
    const store = storeOf(wrapper)
    const checkSpy = vi.spyOn(store.appUpdate, 'check').mockImplementation(async () => {
      store.appUpdate.status.value = 'current'
    })
    store.openSettings('kernel')
    await flushPromises()

    const checkBtn = wrapper.find('[data-testid="kernel-check-update"]')
    expect(checkBtn.exists()).toBe(true)
    await checkBtn.trigger('click')
    await flushPromises()

    expect(checkSpy).toHaveBeenCalledWith(false)
    expect(wrapper.find('[data-testid="kernel-update-subtitle"]').text()).toContain('最新版本')
    expect(wrapper.find('.toasts').text()).toContain('最新版本')
  })

  it('shows mobile mode switcher and group jump directly while keeping quick filters inside options', async () => {
    const { wrapper } = await mountPhone()
    expect(wrapper.find('[data-testid="mobile-open-palette"]').exists()).toBe(false)
    storeOf(wrapper).go('proxies')
    await settle(100)

    // Compact proxies exposes mode switcher and multi-group jump strip directly, while quick filters stay folded in options.
    expect(wrapper.find('[data-testid="proxies-mobile-mode"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="group-jump-bar"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="proxy-quick-filters"]').exists()).toBe(false)

    await wrapper.find('[data-testid="toggle-options"]').trigger('click')
    await flushPromises()

    // Options open in the shared bottom sheet teleported to <body>.
    expect(body().find('[role="dialog"] [data-testid="proxy-quick-filters"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="group-jump-bar"]').exists()).toBe(true)

    // Selecting a filter and folding options back keeps a removable active pill in the single-row bar.
    await body().get('[data-testid="quick-filter-tag:udp"]').trigger('click')
    await body().get('[data-testid="close-proxy-filters"]').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="proxy-quick-filters"]').exists()).toBe(false)
    const activePill = wrapper.find('[data-testid="active-quick-filter-pill"]')
    expect(activePill.exists()).toBe(true)
    await activePill.trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="active-quick-filter-pill"]').exists()).toBe(false)
  })

  it('keeps home, proxies, profiles and dock free of distracting status and badge dots', async () => {
    localStorage.setItem('billow:proxy-sort', JSON.stringify('delay'))
    localStorage.setItem('billow:proxy-view', JSON.stringify('dense'))
    const { wrapper } = await mountPhone()
    void storeOf(wrapper).importCustomNodes('ss://YWVzLTI1Ni1nY206cGFzc0AxLjEuMS4xOjg4ODg=#TestNode')
    await settle(300)
    await connect(wrapper)

    // Home & dock: no live dot on tabbar, no hero dot, no collecting dot, directional legend icons instead of dots
    expect(wrapper.find('.tabbar .tab-live-dot').exists()).toBe(false)
    expect(wrapper.find('.tabbar .update-dot').exists()).toBe(false)
    expect(wrapper.find('.hero-dot').exists()).toBe(false)
    expect(wrapper.find('.chart-collecting-dot').exists()).toBe(false)
    expect(wrapper.findAll('[data-testid="rates"] .rate-label .icon')).toHaveLength(2)

    // Proxies: options button never renders a marked corner dot even when sort/view are non-default
    storeOf(wrapper).go('proxies')
    await settle(100)
    const optionsBtn = wrapper.find('[data-testid="toggle-options"]')
    expect(optionsBtn.exists()).toBe(true)
    expect(optionsBtn.classes()).not.toContain('marked')

    // Profiles: custom nodes tab and active profile badge render without status dots
    storeOf(wrapper).go('profiles')
    await settle(100)
    expect(wrapper.find('.profiles-tab-dot').exists()).toBe(false)
    expect(wrapper.find('.profile-live-dot').exists()).toBe(false)
    expect(wrapper.find('.profile-active-tag').text()).toBe('使用中')
  })

  it('keeps mobile proxy controls reachable before and after a speed test', async () => {
    const baseCss = readFileSync(resolve(process.cwd(), 'src/styles/base.css'), 'utf8')
    const proxiesProfilesCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')

    // Proxies page rules live in the view's own stylesheet and views/proxies-profiles.css.
    const proxiesStyle = readFileSync(resolve(process.cwd(), 'src/views/ProxiesView.vue'), 'utf8')
    // Touch devices must not keep sticky hover box on .group-toggle
    expect(proxiesStyle).toMatch(/@media\s*\(hover:\s*hover\)\s*\{\s*\.page\.proxies\s+\.group-toggle:hover/)
    // Mobile fastest pill shows text ("最快") and hides the duplicate zap icon next to group-test
    expect(proxiesProfilesCss).toMatch(/\.compact\s+\.group-fastest\s+\.icon\s*\{\s*display:\s*none;/)
    expect(proxiesProfilesCss).toMatch(/\.compact\s+\.group-fastest\s+\.group-fastest-label\s*\{\s*display:\s*inline;/)
    // Group title line never wraps into uneven 3-line cards, and the floating dock clears the home-indicator safe area
    expect(proxiesStyle).toMatch(/\.page\.proxies\s+\.group-name\s*\{[^}]*flex-wrap:\s*nowrap;/)
    expect(baseCss).toMatch(/\.compact\s+\.tabbar\s*\{[^}]*bottom:\s*calc\(var\(--dock-gap\) \+ var\(--safe-bottom\)\)/)
    // Mobile group-now strips leading airport 【PREFIX】 tags so server names stay readable
    expect(proxiesStyle).toMatch(/\.compact\s+\.page\.proxies\s+\.group-now\s+\.chain-exit-prefix\s*\{\s*display:\s*none;/)
    // Mobile shell & main container clamp horizontal width so wide filter/group strips never scroll the whole page sideways
    expect(baseCss).toMatch(/\.shell\.compact\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/)
    expect(baseCss).toMatch(/\.main\s*\{[^}]*overflow-x:\s*hidden;/)
    expect(baseCss).toMatch(/\.main\s*\{[^}]*min-width:\s*0;/)

    const proxiesVue = readFileSync(resolve(process.cwd(), 'src/views/ProxiesView.vue'), 'utf8')
    expect(proxiesVue).toMatch(/\.proxy-filter-drawer\s*\{[^}]*min-width:\s*0;/)
    expect(proxiesVue).toMatch(/\.proxy-filter-drawer\s*\{[^}]*max-width:\s*100%;/)
    expect(proxiesVue).toMatch(/\.proxy-quick-filters\s*\{[^}]*flex:\s*1\s+1\s+0;/)
    expect(proxiesVue).toMatch(/\.proxy-group-nav-row\s+\.group-pills\s*\{[^}]*flex:\s*1\s+1\s+0;/)

    const { wrapper } = await mountPhone()
    const store = storeOf(wrapper)
    store.go('proxies')
    await settle(100)
    const toolbar = wrapper.get('[data-testid="proxy-toolbar"]')
    expect(toolbar.find('[data-testid="node-search"]').exists()).toBe(true)
    const options = toolbar.get('[data-testid="toggle-options"]')
    expect(options.attributes('aria-expanded')).toBe('false')
    expect(toolbar.find('[data-testid="toggle-dense"]').exists()).toBe(false)
    await options.trigger('click')
    await flushPromises()
    expect(options.attributes('aria-expanded')).toBe('true')
    expect(body().get('[role="dialog"] [data-testid="proxy-sort"]').findAll('.segment')).toHaveLength(3)
    expect(toolbar.get('[data-testid="locate-active-node"]').attributes('aria-label')).toBeTruthy()
    await body().get('[data-testid="close-proxy-filters"]').trigger('click')
    await flushPromises()
    expect(options.attributes('aria-expanded')).toBe('false')
    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await flushPromises()
    for (const id of ['toggle-dense', 'toggle-all']) {
      const item = body().get(`[data-testid="${id}"]`)
      expect(item.text()).toBeTruthy()
    }
    await wrapper.get('[data-testid="proxies-more-trigger"]').trigger('click')
    await flushPromises()
    const head = wrapper.get('[data-group-card="节点选择"] .group-head')
    const buttons = head.findAll('button')
    // Toggle, pin to Home, and test.
    expect(buttons).toHaveLength(3)
    expect(head.find('[data-testid="proxies-pin-group-节点选择"]').exists()).toBe(true)
    for (const button of buttons) expect(button.findAll('button')).toHaveLength(0)
    expect(head.find('.group-toggle .group-icon').exists()).toBe(true)
    expect(head.find('.group-toggle .group-name strong').exists()).toBe(true)
    store.go('home')
    await flushPromises()
    await connect(wrapper)
    store.go('proxies')
    await settle(100)

    // Simulate tested nodes including a failed real node and a failed subscription info pseudo-node
    const manualGroup = store.snapshot.value.node_catalog.find((g) => g.name === '节点选择')!
    const realServer = manualGroup.nodes.find((n) => n.name === '香港 02')!
    store.testResults.value = {
      ...store.testResults.value,
      [realServer.name]: { delay: null, failed: true },
      '香港 01': { delay: 120, failed: false },
      '新加坡 01': { delay: 45, failed: false },
      '【KLM】 Traffic Reset: 10 Days Left': { delay: null, failed: true },
    }
    await flushPromises()

    // Inactive hide-failed chip stays inside the collapsed drawer instead of squeezing the mobile search bar
    expect(wrapper.find('[data-testid="hide-failed-nodes"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="active-hide-failed-pill"]').exists()).toBe(false)

    // Fastest button on mobile carries readable text ("最快") on expanded cards and stays hidden on collapsed cards
    const fastestBtn = wrapper.find('[data-testid="pick-fastest-节点选择"]')
    expect(fastestBtn.exists()).toBe(true)
    expect(fastestBtn.text()).toBe('最快')
    await wrapper.get('[data-testid="group-toggle-节点选择"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="group-pill-actions-节点选择"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="pick-fastest-节点选择"]').exists()).toBe(false)
    await wrapper.get('[data-testid="group-toggle-节点选择"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="pick-fastest-节点选择"]').exists()).toBe(true)

    // Mobile health counter omits verbose "可用 " prefix ("2/3") and excludes non-group/info entries
    const health = wrapper.find('[data-group-card="节点选择"] .group-health')
    expect(health.exists()).toBe(true)
    expect(health.text()).not.toContain('可用')

    // Opening options reveals hide-failed chip; toggling it on and closing options shows removable active pill
    await wrapper.find('[data-testid="toggle-options"]').trigger('click')
    await flushPromises()
    const hideChip = body().find('[data-testid="hide-failed-nodes"]')
    expect(hideChip.exists()).toBe(true)
    await hideChip.trigger('click')
    await body().get('[data-testid="close-proxy-filters"]').trigger('click')
    await flushPromises()

    const activeHidePill = wrapper.find('[data-testid="active-hide-failed-pill"]')
    expect(activeHidePill.exists()).toBe(true)
    await activeHidePill.trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="active-hide-failed-pill"]').exists()).toBe(false)
  })

  it('opens an existing iOS VPN session and reloads rules when its controller becomes ready', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend({ os: 'ios' })
    let packet: Snapshot = { ...emptySnapshot(), platform: 'ios', connected: true, kernel_running: true, vpn: true,
      engine: 'rust', running_engine: 'rust', packet_session_state: 'connected', packet_controller_ready: false, ios_engines: [] }
    vi.spyOn(backend, 'state').mockImplementation(async () => packet)
    const rules = vi.spyOn(backend, 'rules').mockResolvedValue({ rules: [], error: null, disabled: [] })
    const connect = vi.spyOn(backend, 'iosConnect')
    const wrapper = mount(App, { props: { backend, width: 390 }, attachTo: document.body })
    mounted.push(wrapper)
    await settle(50)
    const store = storeOf(wrapper)
    expect(store.connected.value).toBe(true)
    store.go('rules')
    await flushPromises()
    expect(rules).not.toHaveBeenCalled()
    packet = { ...packet, packet_controller_ready: true }
    window.dispatchEvent(new Event('billow-ios-vpn-status'))
    await settle(10)
    expect(rules).toHaveBeenCalledTimes(1)
    expect(connect).not.toHaveBeenCalled()
    expect(wrapper.text()).not.toContain('内核没有运行')
  })

  it('syncs iOS VPN state immediately on native VPN status and foreground events', async () => {
    const postMessage = vi.fn()
    window.webkit = { messageHandlers: { billowNative: { postMessage } } }
    try {
      const { wrapper, backend } = await mountPhone({ os: 'ios' })
      const store = storeOf(wrapper)
      expect(document.documentElement.hasAttribute('data-ios')).toBe(true)
      expect(document.documentElement.hasAttribute('data-ios-compact')).toBe(true)

      let connected = false
      const enginesSpy = vi.spyOn(backend, 'iosEngines').mockImplementation(async () => [{
        engine: 'rust', installed: true, connected, version: 'active-profile', engineVersion: '0.1.4', lastError: null,
      }])
      const stateSpy = vi.spyOn(backend, 'state')
      const beforeEngines = enginesSpy.mock.calls.length
      const beforeState = stateSpy.mock.calls.length

      connected = true
      window.dispatchEvent(new CustomEvent('billow-ios-vpn-status', { detail: { status: 'connected' } }))
      await flushPromises()
      expect(enginesSpy.mock.calls.length).toBeGreaterThan(beforeEngines)
      expect(stateSpy.mock.calls.length).toBeGreaterThan(beforeState)
      expect(store.connected.value).toBe(true)

      connected = false
      window.dispatchEvent(new Event('billow-ios-foreground'))
      await flushPromises()
      expect(store.connected.value).toBe(false)

      // Tab switch emits selection haptic
      postMessage.mockClear()
      await wrapper.find('.tab[data-page="proxies"]').trigger('click')
      await flushPromises()
      expect(postMessage).toHaveBeenCalledWith({ type: 'haptic', style: 'selection' })

      // Mode switch emits selection haptic
      postMessage.mockClear()
      const modePromise = store.setMode('global')
      await settle(500)
      await modePromise
      expect(postMessage).toHaveBeenCalledWith({ type: 'haptic', style: 'selection' })
    } finally {
      delete window.webkit
    }
  })

  it.each([{ os: 'ios' }, { platform: 'android' as const }])('keeps Tools and its single entry after rotation on %o', async (options) => {
    vi.useFakeTimers()
    const original = [window.innerWidth, window.innerHeight]
    try {
      window.innerWidth = 390
      window.innerHeight = 844
      const wrapper = mount(App, { props: { backend: createDemoBackend(options) }, attachTo: document.body })
      mounted.push(wrapper)
      await settle(50)
      storeOf(wrapper).go('settings')
      await flushPromises()
      await wrapper.get('[data-testid="open-tools"]').trigger('click')
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(true)
      window.innerWidth = 844
      window.innerHeight = 390
      window.dispatchEvent(new Event('resize'))
      await flushPromises()
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(true)
      expect(wrapper.findAll('.tabbar .tab')).toHaveLength(4)
      await wrapper.get('[data-testid="settings-back"]').trigger('click')
      await settle(50)
      expect(wrapper.findAll('[data-testid="open-tools"]')).toHaveLength(1)
      await wrapper.get('[data-testid="open-tools"]').trigger('click')
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(true)
    } finally {
      window.innerWidth = original[0]
      window.innerHeight = original[1]
    }
  })

  it('preserves Android tablet search focus when the keyboard changes only the viewport height', async () => {
    vi.useFakeTimers()
    const original = [window.innerWidth, window.innerHeight]
    try {
      window.innerWidth = 1280
      window.innerHeight = 800
      const backend = createDemoBackend({ platform: 'android' })
      const wrapper = mount(App, { props: { backend }, attachTo: document.body })
      mounted.push(wrapper)
      await settle(50)
      storeOf(wrapper).go('settings')
      await flushPromises()
      const search = wrapper.get<HTMLInputElement>('[data-testid="settings-search"]')
      search.element.focus()
      await search.setValue('dns')
      for (const height of [480, 800]) {
        window.innerHeight = height
        window.dispatchEvent(new Event('resize'))
        await flushPromises()
        expect(wrapper.find('.sidebar').exists()).toBe(true)
        expect(document.activeElement).toBe(search.element)
        expect(search.element.value).toBe('dns')
      }
    } finally {
      window.innerWidth = original[0]
      window.innerHeight = original[1]
    }
  })

  it('marks iPad-width iOS viewports with data-ios without data-ios-compact and cleans up on unmount', async () => {
    vi.useFakeTimers()
    const backend = createDemoBackend({ os: 'ios' })
    const wrapper = mount(App, { props: { backend, width: 1024 }, attachTo: document.body })
    mounted.push(wrapper)
    await settle(50)

    expect(document.documentElement.hasAttribute('data-ios')).toBe(true)
    expect(document.documentElement.hasAttribute('data-ios-compact')).toBe(false)

    wrapper.unmount()
    mounted.pop()
    expect(document.documentElement.hasAttribute('data-ios')).toBe(false)
  })

  it('dismisses bottom sheet modals on downward swipe gesture on phone viewports', async () => {
    const postMessage = vi.fn()
    window.webkit = { messageHandlers: { billowNative: { postMessage } } }
    const originalWidth = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    try {
      const { wrapper } = await mountPhone({ os: 'ios' })
      const store = storeOf(wrapper)
      store.adding.value = true
      await flushPromises()

      const modal = document.body.querySelector('.modal') as HTMLElement
      const head = modal.querySelector('.modal-head') as HTMLElement
      expect(modal).toBeTruthy()

      const makeTouch = (type: string, clientY: number) => {
        const event = new Event(type, { bubbles: true, cancelable: true })
        Object.defineProperty(event, 'touches', { value: type === 'touchend' ? [] : [{ clientX: 160, clientY }] })
        return event
      }

      // Short drag (< 96px, slow) springs back without closing
      head.dispatchEvent(makeTouch('touchstart', 200))
      await vi.advanceTimersByTimeAsync(400)
      head.dispatchEvent(makeTouch('touchmove', 240))
      head.dispatchEvent(makeTouch('touchend', 240))
      await flushPromises()
      expect(store.adding.value).toBe(true)

      // Full pull-down dismisses sheet with light haptic
      postMessage.mockClear()
      head.dispatchEvent(makeTouch('touchstart', 200))
      head.dispatchEvent(makeTouch('touchmove', 340))
      head.dispatchEvent(makeTouch('touchend', 340))
      await flushPromises()
      expect(store.adding.value).toBe(false)
      expect(postMessage).toHaveBeenCalledWith({ type: 'haptic', style: 'light' })
    } finally {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: originalWidth })
      delete window.webkit
    }
  })

  it('pops back to Settings root or scrolls to top when re-tapping the active mobile tab', async () => {
    const { wrapper } = await mountPhone({ os: 'ios' })
    const store = storeOf(wrapper)

    // From a Settings sub-page, re-tapping the active Settings tab pops back to Settings root
    store.go('settings')
    await flushPromises()
    await wrapper.get('[data-testid="open-network"]').trigger('click')
    await flushPromises()
    expect(store.settingsTab.value).toBe('network')

    await wrapper.get('.tab[data-page="settings"]').trigger('click')
    await flushPromises()
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('home')

    // From a tool page owned by the Settings tab, re-tapping Settings returns to Settings root
    store.go('logs')
    await flushPromises()
    await wrapper.get('.tab[data-page="settings"]').trigger('click')
    await flushPromises()
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('home')

    // Re-tapping an already-scrolled active tab scrolls .main back to top
    const main = wrapper.get('.main').element as HTMLElement
    main.scrollTop = 320
    const scrollToSpy = vi.fn(({ top }: { top?: number }) => {
      main.scrollTop = top ?? 0
    })
    main.scrollTo = scrollToSpy as unknown as HTMLElement['scrollTo']
    await wrapper.get('.tab[data-page="settings"]').trigger('click')
    await flushPromises()
    expect(scrollToSpy).toHaveBeenCalledWith({ top: 0, behavior: 'smooth' })
    expect(main.scrollTop).toBe(0)
  })

  it('shows and clears the iOS left-edge swipe-back indicator only when a back destination exists', async () => {
    const { wrapper } = await mountPhone({ os: 'ios' })
    const store = storeOf(wrapper)

    // At root with no history, progress events stay hidden
    window.dispatchEvent(new CustomEvent('billow-ios-back-progress', { detail: { progress: 0.8, x: 58 } }))
    await flushPromises()
    expect(wrapper.find('[data-testid="ios-edge-back"]').exists()).toBe(false)

    // Inside a Settings sub-page, dragging reveals the indicator and marks it ready past threshold
    store.go('settings')
    await flushPromises()
    await wrapper.get('[data-testid="open-network"]').trigger('click')
    await flushPromises()

    window.dispatchEvent(new CustomEvent('billow-ios-back-progress', { detail: { progress: 0.8, x: 58 } }))
    await flushPromises()
    const pill = wrapper.get('[data-testid="ios-edge-back"]')
    expect(pill.classes()).toContain('ready')

    window.dispatchEvent(new Event('billow-ios-back-cancel'))
    await flushPromises()
    expect(wrapper.find('[data-testid="ios-edge-back"]').exists()).toBe(false)
  })

  it('hides desktop-only network/behavior controls and uses iOS-accurate copy on iOS settings', async () => {
    const { wrapper } = await mountPhone({ os: 'ios' })
    const store = storeOf(wrapper)
    store.go('settings')
    await flushPromises()

    // Mobile general category description omits desktop keyboard shortcuts
    expect(wrapper.get('[data-testid="open-general"]').text()).not.toContain('快捷键')

    // Ports & LAN omits desktop-only extra ports and TCP keep-alive on iOS
    await wrapper.get('[data-testid="open-network"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="open-extra-ports"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="keep-alive-select"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="mixed-port-effective"]').text()).not.toContain('系统代理')
    // DNS & sniffing omits desktop-only process matching on iOS
    store.openSettings('dns')
    await flushPromises()
    expect(wrapper.find('[data-setting="sniffer"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="process-mode-select"]').exists()).toBe(false)
  })

  it('syncs .compact onto documentElement, keeps toast layer interactive behind modals, and opens DNS/traffic tools from mobile grid', async () => {
    const { wrapper } = await mountPhone()
    const store = storeOf(wrapper)
    expect(document.documentElement.classList.contains('compact')).toBe(true)

    store.go('settings')
    await flushPromises()
    await wrapper.get('[data-testid="open-tools"]').trigger('click')
    await flushPromises()

    // Mobile tool grid opens DNS query dialog while keeping [data-toast-layer] non-inert.
    await wrapper.get('[data-testid="tool-grid"] [data-tool="dns-query"]').trigger('click')
    await vi.dynamicImportSettled()
    await flushPromises()
    expect(body().find('[data-testid="dns-query-form"]').exists()).toBe(true)
    const toastLayer = document.querySelector<HTMLElement>('[data-toast-layer]')
    expect(toastLayer).not.toBeNull()
    expect(toastLayer!.hasAttribute('inert')).toBe(false)

    await body().find('.modal-head .icon-btn').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="dns-query-form"]').exists()).toBe(false)

    // Traffic stats opens from the settings root.
    await wrapper.get('[data-testid="settings-back"]').trigger('click')
    await settle(50)
    await wrapper.get('.settings-root [data-tool="traffic-stats"]').trigger('click')
    await vi.dynamicImportSettled()
    await flushPromises()
    expect(body().find('[data-testid="traffic-stats"]').exists()).toBe(true)
  })

  it('shows a single visible title and back-bar action teleport slot on mobile secondary pages', async () => {
    const { wrapper } = await mountPhone()
    const store = storeOf(wrapper)
    store.go('connections')
    await settle(60)

    expect(wrapper.get('.back-bar-title').text()).toBe('连接')
    expect(wrapper.find('#mobile-back-actions').exists()).toBe(true)
    const header = wrapper.get('.large-title-header')
    expect(header.classes()).toContain('is-compact-bar')
    expect(header.get('h1').classes()).toContain('sr-only')
  })

  it('renders ChainPath expanded detail as a teleported floating step list with non-wrapping role badges', async () => {
    const ChainPath = (await import('./components/ChainPath.vue')).default
    const wrapper = mount(ChainPath, {
      attachTo: document.body,
      props: {
        hops: ['自动选择', '🇸🇬 中转 01', '🇺🇸 落地出口节点-01'],
        groups: new Set(['自动选择']),
        fold: true,
      },
    })
    mounted.push(wrapper)

    expect(wrapper.get('[data-testid="chain-relay-badge"]').text()).toBe('链式')
    expect(wrapper.get('.chain-exit').text()).toBe('🇺🇸 落地出口节点-01')
    expect(document.body.querySelector('[data-testid="chain-detail"]')).toBeNull()

    await wrapper.get('[data-testid="chain-relay-badge"]').trigger('click')
    await flushPromises()

    // Teleported directly under document.body to escape container-type/overflow clipping.
    const detail = document.body.querySelector<HTMLElement>('[data-testid="chain-detail"]')!
    expect(detail).not.toBeNull()
    expect(detail.parentElement).toBe(document.body)
    const roleEls = [...detail.querySelectorAll('.chain-detail-role')]
    expect(roleEls.map((el) => el.textContent)).toEqual(['策略组', '中转', '出口'])
    for (const role of roleEls) {
      expect(role.classList.contains('chain-step-role')).toBe(true)
    }
    expect(detail.getAttribute('style')).toContain('left:')
    expect(detail.getAttribute('style')).toContain('top:')

    // Escape closes the floating popover cleanly.
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    await flushPromises()
    expect(document.body.querySelector('[data-testid="chain-detail"]')).toBeNull()
  })

  it('syncs document favicon SVG dynamically when theme or palette changes', async () => {
    const { paletteFaviconDataUrl } = await import('./lib/palettes')
    const { wrapper } = await mountPhone()
    const store = storeOf(wrapper)

    const iconLink = () => document.head.querySelector<HTMLLinkElement>('link[rel="icon"]')
    expect(iconLink()).not.toBeNull()
    expect(iconLink()?.getAttribute('type')).toBe('image/svg+xml')
    expect(iconLink()?.getAttribute('href')).toBe(paletteFaviconDataUrl('sapphire', false))

    store.setPalette('teal')
    await flushPromises()
    expect(iconLink()?.getAttribute('href')).toBe(paletteFaviconDataUrl('teal', false))

    store.setTheme('dark')
    await flushPromises()
    expect(iconLink()?.getAttribute('href')).toBe(paletteFaviconDataUrl('teal', true))
  })
})

/** One system back press per platform; the visible button must land on the same place. */
const BACK_KINDS = [
  { name: 'iOS gesture', options: { os: 'ios' }, press: () => window.dispatchEvent(new Event('billow-ios-back')) },
  {
    name: 'Android back key',
    options: { platform: 'android' as const },
    press: () => window.history.back(),
  },
  { name: 'iOS page button', options: { os: 'ios' }, press: null },
]

describe('phone settings back path (R2)', () => {
  it.each(BACK_KINDS)('returns to Diagnostics from a setting opened there, then to the settings root: $name', async ({ options, press }) => {
    const { wrapper } = await mountPhone(options)
    const store = storeOf(wrapper)
    const back = async () => {
      if (press) press()
      else await wrapper.get('[data-testid="settings-back"]').trigger('click')
      await settle(50)
    }
    await wrapper.get('.tab[data-page="settings"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="open-tools"]').trigger('click')
    await flushPromises()
    store.openSettings('kernel', 'log-level')
    await settle(50)
    expect(store.settingsTab.value).toBe('kernel')
    await back()
    expect([store.page.value, store.settingsTab.value]).toEqual(['settings', 'tools'])
    await back()
    expect([store.page.value, store.settingsTab.value]).toEqual(['settings', 'home'])
  })

  it.each(BACK_KINDS.slice(0, 2))('leaves no dead back step after re-tapping Settings on a sub-page: $name', async ({ options, press }) => {
    const { wrapper } = await mountPhone(options)
    const store = storeOf(wrapper)
    const retap = async () => {
      await wrapper.get('.tab[data-page="settings"]').trigger('click')
      await flushPromises()
    }
    await retap()
    await wrapper.get('[data-testid="open-network"]').trigger('click')
    await flushPromises()
    await retap()
    expect(store.settingsTab.value).toBe('home')
    press!()
    await settle(50)
    expect(store.page.value).toBe('home')

    // The next navigation is still recorded.
    await retap()
    press!()
    await settle(50)
    expect(store.page.value).toBe('home')

    // A tool page owned by Settings pops to the root the same way.
    await retap()
    store.go('logs')
    await flushPromises()
    await retap()
    expect([store.page.value, store.settingsTab.value]).toEqual(['settings', 'home'])
    press!()
    await settle(50)
    expect(store.page.value).toBe('home')
  })
})
