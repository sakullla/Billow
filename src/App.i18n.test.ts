import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import { applyLocale } from './lib/i18n'

const mounted: { unmount: () => void }[] = []

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function mountApp(backend: ReturnType<typeof createDemoBackend>) {
  vi.useFakeTimers()
  const wrapper = mount(App, { props: { backend, width: 1200 }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(50)
  return wrapper
}

async function openSettings(wrapper: Awaited<ReturnType<typeof mountApp>>) {
  await wrapper.find('.sidebar [data-page="settings"]').trigger('click')
  await flushPromises()
}

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  applyLocale('zh-CN')
})

vi.setConfig({ testTimeout: 20_000 })

describe('R42 language setting', () => {
  it('switches the dictionary and document lang immediately, and remembers it', async () => {
    const backend = createDemoBackend()
    const wrapper = await mountApp(backend)
    await openSettings(wrapper)

    const row = () => wrapper.find('[data-testid="language-setting"]')
    expect(row().text()).toContain('界面语言')
    expect(document.documentElement.lang).toBe('zh-CN')
    expect(wrapper.find('[data-testid="language-select"] [data-value="system"]').text()).toBe('跟随系统')

    await wrapper.find('[data-testid="language-select"] [data-value="en"]').trigger('click')
    await settle(0)

    expect(document.documentElement.lang).toBe('en')
    expect(row().text()).toContain('Language')
    expect(wrapper.find('[data-testid="language-select"] [data-value="system"]').text()).toBe('Follow system')

    // A restart reads the stored preference back from the same persisted state.
    wrapper.unmount()
    mounted.splice(0, mounted.length)
    const restarted = await mountApp(backend)
    await openSettings(restarted)
    expect(document.documentElement.lang).toBe('en')
    expect(restarted.find('[data-testid="language-setting"]').text()).toContain('Language')
  })

  it('starts in English on an English system and in Chinese on a Chinese one', async () => {
    const english = await mountApp(createDemoBackend({ systemLocale: 'en' }))
    await openSettings(english)
    expect(document.documentElement.lang).toBe('en')
    expect(english.find('[data-testid="language-setting"]').text()).toContain('Language')
    english.unmount()
    mounted.splice(0, mounted.length)

    // A Traditional Chinese system (zh-TW) is Simplified Chinese too (R46).
    const chinese = await mountApp(createDemoBackend({ systemLocale: 'zh-CN' }))
    await openSettings(chinese)
    expect(document.documentElement.lang).toBe('zh-CN')
    expect(chinese.find('[data-testid="language-setting"]').text()).toContain('界面语言')
  })

  it('keeps the English pages, settings and DNS dialog free of untranslated text', async () => {
    const wrapper = await mountApp(createDemoBackend({ latin: true, systemLocale: 'en' }))
    const store = (wrapper.vm as unknown as { store: any }).store
    const pages = ['home', 'proxies', 'profiles', 'connections', 'rules', 'resources', 'logs', 'settings']
    for (const page of pages) {
      store.go(page)
      await settle(80)
      expectEnglish(`page ${page}`)
    }
    for (const tab of ['general', 'appearance', 'stats', 'proxy', 'kernel', 'tun', 'network', 'nodes', 'behavior', 'backup', 'about', 'dns']) {
      store.go('settings')
      store.settingsTab.value = tab
      await settle(80)
      expectEnglish(`settings ${tab}`)
    }

    await wrapper.get('[data-testid="open-dns-query"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(20)
    expectEnglish('DNS query dialog')

    // Close DNS dialog and check new R1-R3 lazy-loaded modals in English
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)
    store.go('profiles')
    await settle(80)
    await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
    await settle(20)
    expectEnglish('Profiles more menu')
    await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
    await settle(20)

    await wrapper.get('[data-testid="profiles-tool-override-library"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(120)
    expect(document.body.querySelector('[data-testid="override-library-modal"]')).not.toBeNull()
    expectEnglish('Override Library modal')
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)

    await wrapper.get('[data-testid="profiles-tool-visual-rules"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(120)
    expect(document.body.querySelector('[data-testid="visual-rules-modal"]')).not.toBeNull()
    expectEnglish('Visual Rules modal')
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)

    await wrapper.get('[data-testid="profiles-tool-snapshots"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(120)
    expect(document.body.querySelector('[data-testid="snapshots-modal"]')).not.toBeNull()
    expectEnglish('Snapshots modal')
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)
  })

  it('keeps the tool dialogs free of untranslated text in every state', async () => {
    localStorage.clear()
    const wrapper = await mountApp(createDemoBackend({ latin: true, systemLocale: 'en', traffic: 'history' }))
    const store = (wrapper.vm as unknown as { store: any }).store
    const click = async (id: string, ms = 200) => {
      const target = document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)
      expect(target, id).not.toBeNull()
      target!.click()
      await settle(ms)
    }
    const show = async (label: string, open: () => void, ms = 200) => {
      open()
      await vi.dynamicImportSettled()
      await settle(ms)
      expect(document.body.querySelector('.modal'), label).not.toBeNull()
      expectEnglish(label)
    }
    const close = async () => {
      document.body.querySelector<HTMLElement>('.modal-close, .modal-head .icon-btn')?.click()
      await settle(400)
      expect(document.body.querySelector('.modal')).toBeNull()
    }
    const tools: [string, () => void][] = [
      ['speed test', () => store.openBandwidthTest()],
      ['service check', () => store.openNetworkCheck('services')],
      ['leak check', () => store.openNetworkCheck('leak')],
      ['exit IP', () => store.openExitIpSheet()],
      ['troubleshooting', () => store.openTroubleshooting()],
      ['DNS query', () => store.openDnsQuery()],
    ]
    for (const [name, open] of tools) {
      await show(`${name}, disconnected`, open)
      await close()
    }

    void store.connect()
    await settle(1500)
    await store.setTrafficInsights(true)
    for (const period of ['day', 'week', 'month']) {
      await show(`traffic stats, ${period}`, () => store.openTrafficStats(period), 600)
      await close()
    }
    await show('traffic stats, apps', () => store.openTrafficStats(), 600)
    document.body.querySelector<HTMLElement>('[data-testid="traffic-grouping"] [data-value="app"]')!.click()
    await settle(300)
    expectEnglish('traffic stats by app')
    document.body.querySelector<HTMLElement>('.traffic-stats tr[data-key] button')!.click()
    await settle(500)
    expectEnglish('traffic detail')
    await close()

    await show('speed test, running', () => store.openBandwidthTest({ start: true }), 100)
    await settle(1500)
    expectEnglish('speed test, finished')
    await click('bandwidth-options-toggle')
    await click('bandwidth-open-history')
    expectEnglish('speed test history')
    await close()

    await show('service check, finished', () => store.openNetworkCheck('services'), 1200)
    await close()
    await show('leak check, finished', () => store.openNetworkCheck('leak'), 4000)
    await close()
    await show('node check while it is off', () => store.openNetworkCheck('services', { nodes: ['Japan 01'], label: 'Japan 01' }))
    await close()
    await show('exit IP, found', () => store.openExitIpSheet(), 800)
    await close()
    await show('troubleshooting, finished', () => store.openTroubleshooting({ start: true }), 2500)
    await close()
    await show('DNS query, answered', () => store.openDnsQuery('example.com'))
    await click('dns-query-submit')
    expectEnglish('DNS answer')
    await close()

    // The entries now carry their last result.
    store.go('home')
    await settle(200)
    expect(document.body.querySelector('[data-testid="home-bandwidth-recent"]')!.textContent).toContain('Mbps')
    expectEnglish('home with last results')
  })

  it.each(['fail', 'upload-fail'] as const)('keeps failing tools free of untranslated text (speed test: %s)', async (bandwidth) => {
    localStorage.clear()
    const wrapper = await mountApp(createDemoBackend({ latin: true, systemLocale: 'en', traffic: 'fail', bandwidth, diagnostics: 'fail' }))
    const store = (wrapper.vm as unknown as { store: any }).store
    void store.connect()
    await settle(1500)
    const failures: [string, () => void][] = [
      ['speed test', () => store.openBandwidthTest({ start: true })],
      ['service check', () => store.openNetworkCheck('services')],
      ['leak check', () => store.openNetworkCheck('leak')],
      ['exit IP', () => store.openExitIpSheet()],
      ['troubleshooting', () => store.openTroubleshooting({ start: true })],
      ['traffic stats', () => store.openTrafficStats()],
    ]
    for (const [name, open] of failures) {
      open()
      await vi.dynamicImportSettled()
      await settle(4000)
      expect(document.body.querySelector('.modal'), name).not.toBeNull()
      expectEnglish(`${name}, failed`)
      document.body.querySelector<HTMLElement>('.modal-close, .modal-head .icon-btn')?.click()
      await settle(400)
    }
  })

  it('keeps the Windows service mode pane free of untranslated text', async () => {
    const wrapper = await mountApp(createDemoBackend({ latin: true, systemLocale: 'en', os: 'windows' }))
    const store = (wrapper.vm as unknown as { store: any }).store
    store.go('settings')
    store.settingsTab.value = 'tun'
    await settle(80)
    expect(wrapper.find('[data-testid="win-service-row"]').exists()).toBe(true)
    expectEnglish('Windows service mode pane')
  })

  it('keeps mobile settings root and diagnostic tool shortcuts free of untranslated text', async () => {
    const backend = createDemoBackend({ latin: true, systemLocale: 'en' })
    vi.useFakeTimers()
    const wrapper = mount(App, { props: { backend, width: 390 }, attachTo: document.body })
    mounted.push(wrapper)
    await settle(50)

    await wrapper.find('.tabbar [data-page="settings"]').trigger('click')
    await settle(60)
    expectEnglish('mobile settings root')
    await wrapper.get('[data-testid="open-tools"]').trigger('click')
    await settle(60)
    expectEnglish('mobile settings tools sub-page')
    expect(wrapper.find('[data-testid="tool-grid"] [data-tool="dns-query"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="tool-grid"] [data-tool="exit-ip"]').exists()).toBe(true)
  })
})

const CJK = /[\u3400-\u9fff]/

/** Body text without the parts the requirement exempts (kernel logs and errors). */
function visibleText(): string {
  const clone = document.body.cloneNode(true) as HTMLElement
  clone
    .querySelectorAll(
      [
        '[data-testid="language-select"]',
        '[data-testid="log-scroll"]',
        '.cm-content',
      ].join(','),
    )
    .forEach((node) => node.remove())
  return clone.textContent ?? ''
}

function chineseSnippets(text: string): string[] {
  const out = new Set<string>()
  for (const match of text.matchAll(new RegExp(`.{0,24}${CJK.source}.{0,24}`, 'g'))) {
    const snippet = match[0]?.trim()
    if (snippet) out.add(snippet)
  }
  return [...out]
}

function expectEnglish(label: string) {
  const text = visibleText().replace(/\s+/g, ' ')
  const snippets = chineseSnippets(text)
  expect(snippets, `${label} still shows Chinese: ${snippets.join(' | ')}`).toEqual([])
  // An unsubstituted placeholder is the same kind of leak as a key or blank (R42).
  expect(text, `${label} still shows a placeholder`).not.toMatch(/\{\d+\}/)
}

describe('R42 compact language row', () => {
  it('keeps the three full English labels in the phone settings row', async () => {
    const backend = createDemoBackend({ systemLocale: 'en' })
    vi.useFakeTimers()
    const wrapper = mount(App, { props: { backend, width: 360 }, attachTo: document.body })
    mounted.push(wrapper)
    await settle(50)
    await wrapper.find('.tabbar [data-page="settings"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="open-general"]').trigger('click')
    await flushPromises()

    const row = wrapper.find('[data-testid="language-setting"]')
    expect(row.exists()).toBe(true)
    expect(row.find('.srow-title').text()).toBe('Language')

    // Labels are never shortened to fit; the control moves to its own line instead.
    const labels = row.findAll('[data-testid="language-select"] .segment').map((segment) => segment.text())
    expect(labels).toEqual(['Follow system', '简体中文', 'English'])

    // Contract for the phone-row CSS: a segmented control directly inside .srow-control
    // drops to its own full-width line. happy-dom has no layout, so the measured
    // 360-412px rendering itself is verified in the browser.
    expect(wrapper.find('.settings-phone').exists()).toBe(true)
    expect(row.find('.srow-control > [data-testid="language-select"]').exists()).toBe(true)
  })
})
