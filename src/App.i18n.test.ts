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

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  applyLocale('zh-CN')
})

vi.setConfig({ testTimeout: 20_000 })

describe('R42 language setting', () => {

  it('keeps the English pages, settings and DNS dialog free of untranslated text', async () => {
    const wrapper = await mountApp(createDemoBackend({ latin: true, systemLocale: 'en' }))
    const store = (wrapper.vm as unknown as { store: any }).store
    const pages = ['home', 'proxies', 'profiles', 'connections', 'rules', 'resources', 'logs', 'diagnostics', 'apps', 'settings']
    for (const page of pages) {
      store.go(page)
      await vi.dynamicImportSettled()
      await settle(80)
      expectEnglish(`page ${page}`)
    }
    for (const tab of ['general', 'appearance', 'proxy', 'developer', 'kernel', 'tun', 'network', 'nodes', 'behavior', 'backup', 'about', 'dns']) {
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

    await wrapper.get('[data-testid="profiles-tab-overrides"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(120)
    expect(wrapper.find('[data-testid="override-library-modal"]').exists()).toBe(true)
    expectEnglish('Override Library workspace')
    await wrapper.get('[data-testid="profiles-tab-subscriptions"]').trigger('click')
    await settle(40)

    await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="open-snapshots"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(120)
    expect(document.body.querySelector('[data-testid="snapshots-modal"]')).not.toBeNull()
    expectEnglish('Snapshots modal')
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)

    store.go('rules')
    await settle(80)
    await wrapper.get('[data-testid="rules-tab-apps"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(80)
    expectEnglish('Rules › Apps workspace')

    await wrapper.get('[data-testid="rules-tab-custom"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(120)
    expect(wrapper.find('[data-testid="visual-rules-modal"]').exists()).toBe(true)
    expectEnglish('Visual Rules workspace')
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
