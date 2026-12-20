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

async function chooseKind(kind: 'url' | 'file' | 'qr' | 'composite') {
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
  it('offers link, file, scan and composite sections in one scrollable segmented control, starting on the link form', async () => {
    await mountDialog()
    expect(q('[role="dialog"]')?.dataset.detent).toBe('auto')
    const kindControl = q('[data-testid="add-profile-kind"]')!
    expect(kindControl.classList.contains('block')).toBe(true)
    expect(kindControl.classList.contains('scrollable')).toBe(true)
    const segments = [...document.body.querySelectorAll<HTMLElement>('[data-testid="add-profile-kind"] [role="radio"]')]
    expect(segments.map((item) => item.dataset.value)).toEqual(['url', 'file', 'qr', 'composite'])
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

    await chooseKind('composite')
    expect(q('[data-testid="add-composite"]')).not.toBeNull()
    expect(q('[data-testid="composite-name-input"]')).not.toBeNull()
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
    vi.spyOn(navigator.clipboard, 'read').mockResolvedValue([])
    await chooseKind('qr')
    q('[data-testid="add-qr-clipboard"]')!.click()
    await settle(80)
    expect(q('[data-testid="add-qr-error"]')!.textContent).toContain('剪贴板中没有图片')
    // Leaving the section clears the stale error.
    await chooseKind('url')
    expect(q('[data-testid="add-qr-error"]')).toBeNull()
  })

  it('adopts the unified flagship overlay card surfaces, scrollable segment width reset, and reduced-motion opt-out', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/AddProfileDialog.vue'), 'utf8')
    expect(source).toMatch(/\.add-card\s*\{[^}]*var\(--card-highlight\)/)
    expect(source).toMatch(/\.add-node-notice\s*\{[^}]*var\(--accent-border\)/)
    expect(source).toMatch(/\.add-profile\s+:deep\(\.segmented\.scrollable\.block\s+\.segment\)\s*\{[^}]*width:\s*auto/)
    expect(source).toMatch(/@media \(prefers-reduced-motion: reduce\)/)
  })
})

describe('AddProfileDialog clipboard prompt and composite profile tab (R3, R8)', () => {
  it('waits for an explicit paste when the WebView has no Permissions API', async () => {
    vi.spyOn(navigator, 'permissions', 'get').mockReturnValue(undefined as unknown as Permissions)
    const readText = vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('https://example.org/feed')
    await mountDialog()
    expect(readText).not.toHaveBeenCalled()
    expect(q('[data-testid="add-clipboard-banner"]')).toBeNull()

    q('[data-testid="paste-url"]')!.click()
    await flushPromises()
    expect(readText).toHaveBeenCalledTimes(1)
    expect(q<HTMLInputElement>('[data-testid="add-url-input"]')!.value).toBe('https://example.org/feed')
  })

  it('checks clipboard once with prior permission, redacts the preview and supports import and session dismiss', async () => {
    vi.useFakeTimers()
    vi.spyOn(navigator.permissions, 'query').mockResolvedValue({ state: 'granted' } as PermissionStatus)
    const readText = vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('https://clip.example.com/sub?token=topsecret999')

    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(AddProfileDialog, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    store.start()
    await settle(200)

    // Dialog closed -> zero clipboard reads
    expect(readText).not.toHaveBeenCalled()

    store.adding.value = true
    await flushPromises()
    expect(readText).toHaveBeenCalledTimes(1)

    const banner = q('[data-testid="add-clipboard-banner"]')
    expect(banner).not.toBeNull()
    const preview = q('[data-testid="add-clipboard-preview"]')!.textContent ?? ''
    expect(preview).toContain('clip.example.com')
    expect(preview).not.toContain('topsecret999')

    // Zero polling over time
    await settle(30_000)
    expect(readText).toHaveBeenCalledTimes(1)

    // Dismissing suppresses the same URL when reopened in the same session
    q('[data-testid="add-clipboard-dismiss"]')!.click()
    await flushPromises()
    expect(q('[data-testid="add-clipboard-banner"]')).toBeNull()

    store.adding.value = false
    await flushPromises()
    store.adding.value = true
    await flushPromises()
    expect(readText).toHaveBeenCalledTimes(2)
    expect(q('[data-testid="add-clipboard-banner"]')).toBeNull()

    // New URL in clipboard triggers banner again and supports one-click import
    readText.mockResolvedValue('https://fresh.example.org/feed?key=mysecretkey')
    store.adding.value = false
    await flushPromises()
    store.adding.value = true
    await flushPromises()
    expect(q('[data-testid="add-clipboard-banner"]')).not.toBeNull()
    expect(q('[data-testid="add-clipboard-preview"]')!.textContent).not.toContain('mysecretkey')

    q('[data-testid="add-clipboard-import"]')!.click()
    await settle(600)
    expect(store.snapshot.value.profiles.some((p) => p.source === 'https://fresh.example.org/feed?key=mysecretkey')).toBe(true)
    expect(store.adding.value).toBe(false)

    // Permission denial silently skips with zero banner and zero error toast
    const toastsBefore = store.toasts.value.length
    readText.mockRejectedValue(new DOMException('Permission denied', 'NotAllowedError'))
    store.adding.value = true
    await flushPromises()
    expect(q('[data-testid="add-clipboard-banner"]')).toBeNull()
    expect(store.toasts.value.length).toBe(toastsBefore)
  })

  it('creates a composite profile with member selection, keyword filters, dedup and auto-resync', async () => {
    const { store, backend } = await mountDialog()
    const saveSpy = vi.spyOn(backend, 'compositeProfileSave')

    await chooseKind('composite')
    expect(q('[data-testid="add-composite"]')).not.toBeNull()

    // Validation catches empty name
    q<HTMLFormElement>('[data-testid="add-composite"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(q('[data-testid="composite-error"]')).not.toBeNull()
    expect(saveSpy).not.toHaveBeenCalled()

    // Fill name, select two member profiles, add include/exclude keywords
    const nameInput = q<HTMLInputElement>('[data-testid="composite-name-input"]')!
    nameInput.value = '亚洲组合'
    nameInput.dispatchEvent(new Event('input', { bubbles: true }))

    const member1 = q<HTMLInputElement>('[data-testid="composite-member-p1"]')!
    const member2 = q<HTMLInputElement>('[data-testid="composite-member-p2"]')!
    member1.click()
    member2.click()

    const inc = q<HTMLInputElement>('[data-testid="composite-include-keywords"]')!
    inc.value = '香港, 日本'
    inc.dispatchEvent(new Event('input', { bubbles: true }))

    const exc = q<HTMLInputElement>('[data-testid="composite-exclude-keywords"]')!
    exc.value = '德国'
    exc.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    q<HTMLFormElement>('[data-testid="add-composite"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await settle(400)

    expect(saveSpy).toHaveBeenCalledWith({
      name: '亚洲组合',
      config: {
        member_ids: ['p1', 'p2'],
        include_custom_nodes: false,
        include_keywords: ['香港', '日本'],
        exclude_keywords: ['德国'],
        dedup: 'prefix_source',
        auto_resync: true,
      },
    })
    const created = store.snapshot.value.profiles.find((p) => p.name === '亚洲组合')
    expect(created?.kind).toBe('composite')
    expect(created?.composite?.member_ids).toEqual(['p1', 'p2'])
    expect(store.adding.value).toBe(false)
  })

  it('prunes stale deleted profile IDs from compositeMemberIds on reopen and before validating/submitting', async () => {
    const { store, backend } = await mountDialog()
    const saveSpy = vi.spyOn(backend, 'compositeProfileSave')

    await chooseKind('composite')
    q<HTMLInputElement>('[data-testid="composite-member-p1"]')!.click()
    await flushPromises()

    // Close without submitting, then delete p1 before reopening
    store.adding.value = false
    await flushPromises()
    const removeP1 = store.remove('p1')
    await settle(600)
    await removeP1
    expect(store.snapshot.value.profiles.some((p) => p.id === 'p1')).toBe(false)

    // Reopen: stale p1 is pruned, so submitting with no remaining selected member fails client validation
    store.adding.value = true
    await flushPromises()
    expect(q('[data-testid="composite-member-p1"]')).toBeNull()

    const nameInput = q<HTMLInputElement>('[data-testid="composite-name-input"]')!
    nameInput.value = '清理后组合'
    nameInput.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    q<HTMLFormElement>('[data-testid="add-composite"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(q('[data-testid="composite-error"]')).not.toBeNull()
    expect(saveSpy).not.toHaveBeenCalled()

    // Even if a member is deleted while the dialog stays open, submitComposite prunes it before submitting
    const addExtra = store.addLocal('extra-member', 'proxies: []\n')
    await settle(600)
    await addExtra
    const remaining = store.snapshot.value.profiles.filter((p) => p.kind !== 'composite')
    expect(remaining.length).toBeGreaterThanOrEqual(2)
    const [firstRemaining, secondRemaining] = remaining
    q<HTMLInputElement>(`[data-testid="composite-member-${firstRemaining!.id}"]`)!.click()
    q<HTMLInputElement>(`[data-testid="composite-member-${secondRemaining!.id}"]`)!.click()
    await flushPromises()

    const removeFirst = store.remove(firstRemaining!.id)
    await settle(600)
    await removeFirst

    q<HTMLFormElement>('[data-testid="add-composite"]')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await settle(400)

    expect(saveSpy).toHaveBeenCalledTimes(1)
    expect(saveSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        name: '清理后组合',
        config: expect.objectContaining({
          member_ids: [secondRemaining!.id],
        }),
      }),
    )
    const created = store.snapshot.value.profiles.find((p) => p.name === '清理后组合')
    expect(created?.composite?.member_ids).toEqual([secondRemaining!.id])
    expect(created?.composite?.missing_members ?? []).toEqual([])
  })
})
