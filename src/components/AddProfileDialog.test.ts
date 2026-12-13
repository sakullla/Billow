import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import AddProfileDialog from './AddProfileDialog.vue'

const cleanups: (() => void)[] = []

afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup())
  document.body.innerHTML = ''
  localStorage.clear()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

async function settle(ms = 400) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function mountDialog(options?: { profiles?: boolean }) {
  vi.useFakeTimers()
  const backend = createDemoBackend({ profiles: options?.profiles })
  const store = createStore(backend)
  const wrapper = mount(AddProfileDialog, { attachTo: document.body, global: { provide: { [STORE]: store } } })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  store.start()
  await settle(200)
  store.adding.value = true
  await flushPromises()
  return { wrapper, store, backend }
}

function q<T extends HTMLElement = HTMLElement>(selector: string): T | null {
  return document.body.querySelector<T>(selector)
}

async function chooseKind(kind: 'url' | 'file' | 'qr') {
  q(`[data-testid="add-profile-kind"] [data-value="${kind}"]`)!.click()
  await flushPromises()
}

async function typeLink(value: string) {
  const input = q<HTMLInputElement>('[data-testid="add-url-input"]')!
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  await flushPromises()
}

describe('AddProfileDialog: one entry for links, files and QR codes (R5, R8)', () => {
  it('offers link, file and scan sections in one segmented control, starting on the link form', async () => {
    await mountDialog()
    expect(q('[role="dialog"]')?.dataset.detent).toBe('auto')
    const segments = [...document.body.querySelectorAll<HTMLElement>('[data-testid="add-profile-kind"] [role="radio"]')]
    expect(segments.map((item) => item.dataset.value)).toEqual(['url', 'file', 'qr'])
    expect(segments[0]!.getAttribute('aria-checked')).toBe('true')
    expect(q('[data-testid="add-url"]')).not.toBeNull()
    expect(q('[data-testid="add-url-kind"]')!.dataset.linkKind).toBe('empty')

    await chooseKind('file')
    expect(q('[data-testid="add-url"]')).toBeNull()
    expect(q('[data-testid="add-file-input"]')).not.toBeNull()

    await chooseKind('qr')
    expect(q('[data-testid="add-qr-image"]')).not.toBeNull()
    expect(q('[data-testid="add-qr-clipboard"]')).not.toBeNull()
    // Browsers without a native scanner do not offer the camera.
    expect(q('[data-testid="add-qr-camera"]')).toBeNull()
  })

  it('recognises subscription, install and node links in the same field', async () => {
    const { store } = await mountDialog()
    await typeLink('https://sub.example.org/feed')
    expect(q('[data-testid="add-url-kind"]')!.dataset.linkKind).toBe('subscription')
    expect(q('[data-testid="add-submit"]')!.textContent).toContain('添加订阅')

    await typeLink('clash://install-config?url=https%3A%2F%2Fa.example.com%2Fs')
    expect(q('[data-testid="add-url-kind"]')!.dataset.linkKind).toBe('install')
    expect(q('[data-testid="add-submit"]')!.textContent).toContain('导入订阅')

    await typeLink('vless://11111111-1111-1111-1111-111111111111@n.example.com:443?security=tls#N')
    expect(q('[data-testid="add-node-detected"]')).not.toBeNull()
    expect(q('[data-testid="add-url-kind"]')).toBeNull()
    const nodeAction = store.customNodesVisible.value ? 'add-to-custom-nodes' : 'add-enable-custom-nodes'
    expect(q(`[data-testid="${nodeAction}"]`)).not.toBeNull()
  })

  it('adds a subscription, closes and enables it when nothing is active', async () => {
    const { store, backend } = await mountDialog({ profiles: false })
    const enable = vi.spyOn(backend, 'enable')
    await typeLink('https://first.example.com/sub.yaml')
    q<HTMLFormElement>('[data-testid="add-url"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await settle(1000)
    expect(store.snapshot.value.profiles.some((item) => item.source === 'https://first.example.com/sub.yaml')).toBe(true)
    expect(store.adding.value).toBe(false)
    expect(enable).toHaveBeenCalledTimes(1)
  })

  it('shows a rejected link as an inline error inside the link form', async () => {
    const { store } = await mountDialog()
    const existing = store.snapshot.value.profiles.find((item) => item.kind === 'subscription')!
    await typeLink(existing.source)
    q<HTMLFormElement>('[data-testid="add-url"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await settle(400)
    const error = q('[data-testid="add-url"] .field-error')!
    expect(error.getAttribute('role')).toBe('alert')
    expect(error.textContent).toContain('该订阅已存在')
    expect(q<HTMLInputElement>('[data-testid="add-url-input"]')!.getAttribute('aria-invalid')).toBe('true')
    expect(store.adding.value).toBe(true)
  })

  it('imports a chosen YAML file from the file section', async () => {
    const { store, backend } = await mountDialog()
    const addLocal = vi.spyOn(backend, 'addLocal')
    await chooseKind('file')
    const input = q<HTMLInputElement>('[data-testid="add-file-input"]')!
    const file = new File(['proxies: []\n'], 'lab.yaml', { type: 'text/yaml' })
    Object.defineProperty(input, 'files', { value: [file], configurable: true })
    input.dispatchEvent(new Event('change', { bubbles: true }))
    await settle(600)
    expect(addLocal).toHaveBeenCalledWith('lab', 'proxies: []\n')
    expect(store.adding.value).toBe(false)
  })

  it('reports a clipboard without an image in the scan section', async () => {
    await mountDialog()
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { read: vi.fn().mockResolvedValue([]) },
    })
    await chooseKind('qr')
    q('[data-testid="add-qr-clipboard"]')!.click()
    await settle(80)
    expect(q('[data-testid="add-qr-error"]')!.textContent).toContain('剪贴板中没有图片')
    // Leaving the section clears the stale error.
    await chooseKind('url')
    expect(q('[data-testid="add-qr-error"]')).toBeNull()
  })

  it('adopts the unified flagship overlay card surfaces and reduced-motion opt-out', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/AddProfileDialog.vue'), 'utf8')
    expect(source).toMatch(/\.add-card\s*\{[^}]*var\(--card-highlight\)/)
    expect(source).toMatch(/\.add-node-notice\s*\{[^}]*var\(--accent-border\)/)
    expect(source).toMatch(/@media \(prefers-reduced-motion: reduce\)/)
  })
})
