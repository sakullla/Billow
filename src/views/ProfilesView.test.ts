import { flushPromises, mount } from '@vue/test-utils'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import ProfilesView from './ProfilesView.vue'

const cleanups: (() => void)[] = []

afterEach(() => {
  cleanups.splice(0).forEach((cleanup) => cleanup())
  document.body.innerHTML = ''
  document.documentElement.classList.remove('compact')
  localStorage.clear()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

async function settle(ms = 400) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function mountProfiles() {
  vi.useFakeTimers()
  const backend = createDemoBackend()
  const store = createStore(backend)
  const wrapper = mount(ProfilesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
  cleanups.push(() => {
    wrapper.unmount()
    store.stop()
  })
  store.start()
  await settle(200)
  const profile = store.snapshot.value.profiles.find((item) => item.kind === 'subscription')!
  return { wrapper, store, backend, profile }
}

async function openMenu(id: string) {
  document.querySelector<HTMLElement>(`[data-menu-trigger="${id}"]`)!.click()
  await flushPromises()
}

function menuItem(id: string) {
  return document.querySelector<HTMLElement>(`[role="menu"] [data-menu-item="${id}"]`)
}

describe('subscription failure recovery', () => {
  it('explains an invalid initial import and opens its editor without enabling it', async () => {
    const { wrapper, store } = await mountProfiles()
    const originalId = store.snapshot.value.active_id
    store.snapshot.value = {
      ...store.snapshot.value,
      profiles: store.snapshot.value.profiles.map((item) => item.id === 'p2'
        ? { ...item, failure: '配置无法应用', updated_ms: Date.now(), last_success_ms: null, proxy_count: 0 }
        : item),
    }
    await flushPromises()
    const card = wrapper.get('[data-profile="p2"]')
    expect(card.text()).toContain('尚无可用版本')
    expect(card.text()).toContain('上次成功 从未')
    await card.get('[data-testid="recovery-edit"]').trigger('click')
    expect(document.querySelector('[data-testid="profile-edit-url"]')).not.toBeNull()
    expect(store.snapshot.value.active_id).toBe(originalId)
  })

  it('keeps the previous selection on reload failure and sends only the failed ID on retry', async () => {
    const { wrapper, store, backend, profile } = await mountProfiles()
    const before = store.snapshot.value
    const content = await backend.content(profile.id)
    const failed = {
      ...before,
      profiles: before.profiles.map((item) => item.id === profile.id
        ? { ...item, failure: '内核重载失败', updated_ms: Date.now() }
        : item),
    }
    const refresh = vi.spyOn(backend, 'refresh').mockResolvedValue(failed)
    await store.updateAll()
    await flushPromises()
    expect(store.snapshot.value.active_id).toBe(before.active_id)
    expect(store.current.value?.last_success_ms).toBe(profile.last_success_ms)
    expect(await backend.content(profile.id)).toBe(content)
    const card = wrapper.get(`[data-profile="${profile.id}"]`)
    expect(card.text()).toContain('仍在使用上次成功的配置')
    expect(card.get('[data-testid="recovery-logs"]').text()).toContain('重载日志')
    refresh.mockClear().mockResolvedValue(before)
    await wrapper.get('[data-testid="refresh-banner-retry"]').trigger('click')
    await flushPromises()
    expect(refresh).toHaveBeenCalledExactlyOnceWith(profile.id)
    expect(card.text()).not.toContain('重载失败')
    expect(card.text()).toContain('已更新')
  })

  it('does not let a slower failed request replace the result for a corrected address', async () => {
    const { wrapper, store, backend, profile } = await mountProfiles()
    const initial = store.snapshot.value
    let finish!: (value: typeof initial) => void
    const refresh = vi.spyOn(backend, 'refresh').mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
    const pending = store.update(profile.id)
    await flushPromises()
    const corrected = {
      ...initial, profiles: initial.profiles.map((item) => item.id === profile.id
        ? { ...item, source: 'https://corrected.test', last_success_ms: Date.now(), updated_ms: Date.now() }
        : item),
    }
    store.snapshot.value = corrected
    refresh.mockResolvedValueOnce(corrected)
    await store.update(profile.id)
    finish({ ...initial, profiles: initial.profiles.map((item) => ({ ...item, failure: 'HTTP 401' })) })
    await pending
    await flushPromises()
    expect(store.current.value?.source).toBe('https://corrected.test')
    expect(store.current.value?.last_success_ms).toBe(Date.now())
    expect(wrapper.get(`[data-profile="${profile.id}"]`).text()).toContain('已更新')
    expect(wrapper.text()).not.toContain('HTTP 401')
  })
})

describe('ProfilesView subscription auto test and timeout hiding (R6, R9)', () => {
  it('adds nothing to the cards or menus while the options are off', async () => {
    const { wrapper, profile } = await mountProfiles()
    expect(profile.auto_test ?? false).toBe(false)
    expect(wrapper.find('[data-testid="profile-auto-tag"]').exists()).toBe(false)
    await openMenu(profile.id)
    expect(menuItem('edit')).not.toBeNull()
    expect(menuItem('restore-hidden')).toBeNull()
  })

  it('saves the auto test, hiding and threshold from the edit dialog and offers the restore entry', async () => {
    const { store, backend, profile } = await mountProfiles()
    const save = vi.spyOn(backend, 'setProfileAutoOptions')
    await openMenu(profile.id)
    menuItem('edit')!.click()
    await flushPromises()

    const advanced = document.querySelector<HTMLDetailsElement>('[data-testid="profile-advanced"]')!
    expect(advanced.open).toBe(false)
    // The after-update options sit in the 「更新」 group, visible without unfolding 「高级」.
    const updateGroup = document.querySelector('[data-testid="profile-edit-update"]')!
    expect(updateGroup.querySelector('[data-testid="profile-auto-test"]')).not.toBeNull()
    expect(advanced.querySelector('[data-testid="profile-auto-test"]')).toBeNull()
    const autoTest = document.querySelector<HTMLButtonElement>('[data-testid="profile-auto-test"]')!
    const autoHide = () => document.querySelector<HTMLButtonElement>('[data-testid="profile-auto-hide"]')!
    expect(autoTest.getAttribute('aria-checked')).toBe('false')
    // Hiding depends on the automatic test.
    expect(autoHide().disabled).toBe(true)
    expect(document.querySelector('[data-testid="profile-hide-threshold-row"]')).toBeNull()

    autoTest.click()
    await flushPromises()
    expect(autoHide().disabled).toBe(false)
    autoHide().click()
    await flushPromises()
    expect(document.querySelector('[data-testid="profile-hide-threshold-row"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="field-state-auto"]')).toBeNull()

    document.querySelector<HTMLButtonElement>('[data-testid="save-profile-edit"]')!.click()
    await settle(400)
    expect(save).toHaveBeenCalledWith(profile.id, true, true, 3)
    const saved = store.snapshot.value.profiles.find((item) => item.id === profile.id)!
    expect(saved.auto_test).toBe(true)
    expect(saved.auto_hide_timeouts).toBe(true)
    expect(saved.hide_threshold).toBe(3)
    expect(document.querySelector('[data-testid="profile-advanced"]')).toBeNull()

    const restore = vi.spyOn(backend, 'restoreAutoHidden')
    await openMenu(profile.id)
    menuItem('restore-hidden')!.click()
    await settle(200)
    expect(restore).toHaveBeenCalledWith(profile.id)

    // Reopening shows the stored options; turning the test off also turns hiding off.
    await openMenu(profile.id)
    menuItem('edit')!.click()
    await flushPromises()
    expect(document.querySelector<HTMLButtonElement>('[data-testid="profile-auto-test"]')!.getAttribute('aria-checked')).toBe('true')
    expect(document.querySelector<HTMLButtonElement>('[data-testid="profile-auto-hide"]')!.getAttribute('aria-checked')).toBe('true')
    expect(document.querySelector<HTMLDetailsElement>('[data-testid="profile-advanced"]')!.open).toBe(false)
    document.querySelector<HTMLButtonElement>('[data-testid="profile-auto-test"]')!.click()
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="save-profile-edit"]')!.click()
    await settle(400)
    expect(save).toHaveBeenLastCalledWith(profile.id, false, false, 3)
  })
})

describe('ProfilesView subscription cards, entries and edit groups (R5, R8)', () => {
  it('shows source host, one status tag per card and an inline retry after a failed update', async () => {
    const { wrapper, store, backend } = await mountProfiles()
    const expiring = store.snapshot.value.profiles.find((item) => item.id === 'p2')!
    const card = () => wrapper.find('[data-profile="p2"]')
    expect(card().find('[data-testid="profile-source"]').text()).not.toBe('')
    expect(card().find('[data-testid="profile-status"]').attributes('data-status')).toBe('expiring')
    expect(expiring.expire).toBeTruthy()

    // An unreachable source turns the card to 更新失败 with an inline retry.
    const original = backend.refresh
    backend.refresh = vi.fn(async () => {
      throw new Error('订阅没有取回')
    })
    void store.update('p2')
    await settle(1500)
    expect(card().find('[data-testid="profile-status"]').attributes('data-status')).toBe('failed')
    expect(card().find('[data-testid="profile-status"]').text()).toBe('更新失败')
    backend.refresh = vi.fn(original)
    await card().find('[data-testid="retry-update"]').trigger('click')
    expect(backend.refresh).toHaveBeenCalledWith('p2')
    await settle(1500)
  })

  it('puts override library, visual rules and snapshots in the desktop header tool area without duplicating them or their badges in ···', async () => {
    const { wrapper, store } = await mountProfiles()
    const tools = wrapper.find('[data-testid="profiles-tools"]')
    expect(tools.exists()).toBe(true)
    // The tools live in the page header, not in a floating strip under the cards.
    expect(wrapper.find('.page-head .head-actions [data-testid="profiles-tools"]').exists()).toBe(true)
    expect(wrapper.findAll('[data-testid="profiles-tools"]')).toHaveLength(1)
    expect(wrapper.find('.profiles-tools').exists()).toBe(false)
    expect(tools.findAll('button').map((item) => item.attributes('data-testid'))).toEqual([
      'profiles-tool-override-library',
      'profiles-tool-visual-rules',
      'profiles-tool-snapshots',
    ])
    expect(tools.findAll('button').map((item) => item.text())).toEqual(['覆写库', '分流规则', '快照'])
    // Secondary buttons: the only solid primary in the header stays 添加.
    for (const button of tools.findAll('button')) expect(button.classes()).not.toContain('primary')
    expect(wrapper.findAll('.page-head .btn.primary').map((item) => item.attributes('data-testid'))).toEqual(['add-profile'])

    // Enabling visual rules shows count only on the header tool button, never duplicated on the ··· button.
    const saveTask = store.saveVisualRules([
      {
        id: 'vr-dedupe-1',
        enabled: true,
        scope: { kind: 'global' },
        rule_type: 'DOMAIN-SUFFIX',
        value: 'dedupe.example',
        policy: 'DIRECT',
        no_resolve: false,
        note: '',
      },
    ])
    await settle(250)
    await saveTask
    expect(tools.get('[data-testid="profiles-tool-visual-rules"] .profiles-tool-count').text()).toBe('1')
    expect(wrapper.find('[data-testid="profiles-more-badge"]').exists()).toBe(false)

    await tools.find('[data-testid="profiles-tool-snapshots"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(200)
    expect(document.querySelector('[data-testid="snapshots-modal"]')).not.toBeNull()

    // Desktop ··· menu only hosts low-frequency actions without repeating the 3 header tools.
    await wrapper.find('[data-testid="profiles-more-trigger"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="open-override-library"]')).toBeNull()
    expect(document.querySelector('[data-testid="open-visual-rules"]')).toBeNull()
    expect(document.querySelector('[data-testid="open-snapshots"]')).toBeNull()
    expect(document.querySelector('[data-testid="open-create-composite"]')).not.toBeNull()
  })

  it('uses an adaptive single-card layout for 1 visible profile, readable labels at narrow desktop, and lightweight custom-nodes callout (R3)', async () => {
    const { wrapper, store } = await mountProfiles()
    expect(wrapper.get('.profile-grid').classes()).not.toContain('single')

    // Keep only 1 profile visible -> .profile-grid switches to .single adaptive layout.
    store.snapshot.value = {
      ...store.snapshot.value,
      profiles: [{ ...store.snapshot.value.profiles[0]!, name: 'sub.124536.xyz' }],
    }
    await flushPromises()
    expect(wrapper.get('.profile-grid').classes()).toContain('single')
    expect(wrapper.get('.profile-name strong').text()).toBe('sub.124536.xyz')

    // Empty custom-nodes callout omits redundant pill and heavy dashed border chrome.
    const entry = wrapper.get('[data-testid="custom-nodes-entry"]')
    expect(entry.find('.custom-stat-pill').exists()).toBe(false)

    const source = readFileSync(resolve(process.cwd(), 'src/views/ProfilesView.vue'), 'utf8')
    const sharedCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')
    expect(source).not.toMatch(/\.profiles-tool-label\s*\{[^}]*width:\s*1px/)
    expect(sharedCss).toMatch(/\.profile-grid\s*\{[^}]*minmax\(var\(--profile-min\),\s*1fr\)/s)
    expect(sharedCss).toMatch(/\.profile-grid\.single\s*\{[^}]*minmax\(0,\s*1fr\)/s)
    expect(sharedCss).not.toMatch(/\.custom-nodes-entry\s*\{[^}]*border:\s*1px dashed/s)
  })

  it('names the card menu entries so own override and linked library are distinguishable, matching page-level names', async () => {
    const { profile } = await mountProfiles()
    await openMenu(profile.id)
    expect(menuItem('override')?.textContent).toContain('编辑本配置覆写')
    expect(menuItem('override-library')?.textContent).toContain('关联覆写库')
    expect(menuItem('visual-rules')?.textContent?.trim()).toContain('分流规则')
    expect(menuItem('visual-rules')?.textContent).not.toContain('可视化')
    expect(menuItem('snapshots')?.textContent).toContain('快照')
    expect(menuItem('snapshots')?.textContent).not.toContain('配置快照')

    menuItem('override-library')!.click()
    await vi.dynamicImportSettled()
    await settle(200)
    expect(document.querySelector('[data-testid="override-library-modal"]')).not.toBeNull()
  })

  it('compact header keeps title and icon actions on one row, with tools reachable through ···', async () => {
    vi.useFakeTimers()
    document.documentElement.classList.add('compact')
    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(ProfilesView, { props: { compact: true }, attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    store.start()
    await settle(200)
    expect(wrapper.find('[data-testid="profiles-tools"]').exists()).toBe(false)
    const add = wrapper.get('[data-testid="add-profile"]')
    expect(add.classes()).toContain('primary')
    expect(add.text()).toBe('')
    expect(add.attributes('aria-label')).toBe('添加')
    const update = wrapper.get('[data-testid="update-all-profiles"]')
    expect(update.text()).toBe('')
    expect(update.attributes('aria-label')).toBe('全部更新')
    await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="open-override-library"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="open-visual-rules"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="open-snapshots"]')).not.toBeNull()
  })

  it.each([false, true])('a non-current local profile shows the same non-badge switch cue on desktop and compact (compact=%s)', async (compact) => {
    vi.useFakeTimers()
    if (compact) document.documentElement.classList.add('compact')
    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(ProfilesView, { props: { compact }, attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    store.start()
    await settle(200)
    const local = store.snapshot.value.profiles.find((item) => item.kind === 'local' && !item.current)!
    expect(local).toBeTruthy()
    const name = wrapper.get(`[data-profile="${local.id}"] .profile-name`)
    // Only real status tags render as badges; the switch cue is plain text with identical wording on both layouts.
    expect(name.findAll('.tag')).toHaveLength(0)
    expect(name.find('.profile-touch-cue').exists()).toBe(false)
    const hint = name.get('[data-testid="profile-switch-hint"]')
    expect(hint.classes()).not.toContain('tag')
    expect(hint.text()).toBe('点击启用')
    const current = store.snapshot.value.profiles.find((item) => item.current)!
    const currentName = wrapper.get(`[data-profile="${current.id}"] .profile-name`)
    expect(currentName.find('.profile-active-tag').text()).toBe('使用中')
    expect(currentName.find('[data-testid="profile-switch-hint"]').exists()).toBe(false)
  })

  it('groups the edit dialog into 基本信息 / 更新 / 高级 with one error style', async () => {
    const { profile } = await mountProfiles()
    await openMenu(profile.id)
    menuItem('edit')!.click()
    await flushPromises()

    const basic = document.querySelector('[data-testid="profile-edit-basic"]')!
    const update = document.querySelector('[data-testid="profile-edit-update"]')!
    const advanced = document.querySelector<HTMLDetailsElement>('[data-testid="profile-advanced"]')!
    expect(basic.querySelector('[data-testid="profile-edit-name"]')).not.toBeNull()
    expect(basic.querySelector('[data-testid="profile-edit-url"]')).not.toBeNull()
    expect(update.querySelector('[data-testid="profile-interval-field"]')).not.toBeNull()
    expect(update.querySelector('[data-testid="profile-auto-test"]')).not.toBeNull()
    expect(advanced.querySelector('[data-testid="age-field"]')).not.toBeNull()
    expect(advanced.querySelector('[data-testid="profile-user-agent"]')).not.toBeNull()
    // Every field uses the same anatomy: caption label, control, caption help.
    expect(document.querySelectorAll('#profile-edit-form .pf-field .pf-label').length).toBe(4)

    const name = document.querySelector<HTMLInputElement>('[data-testid="profile-edit-name"]')!
    name.value = ''
    name.dispatchEvent(new Event('input', { bubbles: true }))
    const url = document.querySelector<HTMLInputElement>('[data-testid="profile-edit-url"]')!
    url.value = 'ftp://bad'
    url.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="save-profile-edit"]')!.click()
    await settle(100)
    const nameError = document.querySelector('[data-testid="field-error-name"]')!
    const urlError = document.querySelector('[data-testid="field-error-url"]')!
    for (const error of [nameError, urlError]) {
      expect(error.classList.contains('pf-error')).toBe(true)
      expect(error.getAttribute('role')).toBe('alert')
    }
    expect(name.getAttribute('aria-invalid')).toBe('true')

  })

  it('shows only the basic group when editing a local file', async () => {
    const { store } = await mountProfiles()
    const local = store.snapshot.value.profiles.find((item) => item.kind === 'local')!
    await openMenu(local.id)
    menuItem('edit')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="profile-edit-basic"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="profile-edit-url"]')).toBeNull()
    expect(document.querySelector('[data-testid="profile-edit-update"]')).toBeNull()
    expect(document.querySelector('[data-testid="profile-advanced"]')).toBeNull()
  })

  it('uses medium detent for the edit form, tall detent for YAML/override editors, and balanced quota/footer sections on subscription cards', async () => {
    const { wrapper, profile } = await mountProfiles()
    const card = wrapper.get(`[data-profile="${profile.id}"]`)
    expect(card.find('.usage .usage-bar').exists()).toBe(true)
    expect(card.find('.usage .usage-text').exists()).toBe(true)
    expect(card.find('.profile-foot').exists()).toBe(true)

    await openMenu(profile.id)
    menuItem('edit')!.click()
    await flushPromises()
    expect(document.querySelector('[role="dialog"]')?.getAttribute('data-detent')).toBe('medium')
    document.querySelector<HTMLButtonElement>('[role="dialog"] .modal-head .icon-btn')!.click()
    await flushPromises()

    await openMenu(profile.id)
    menuItem('override')!.click()
    await settle(100)
    expect(document.querySelector('[role="dialog"]')?.getAttribute('data-detent')).toBe('tall')
  })

  it('keeps the compact mobile header on one row: title truncates, actions stay icon-sized without horizontal overflow', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/views/ProfilesView.vue'), 'utf8')
    const sharedCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')
    expect(source).toMatch(/:global\(\.compact \.page\.profiles \.page-head\)\s*\{[^}]*flex-wrap:\s*nowrap;/)
    expect(source).toMatch(/:global\(\.compact \.page\.profiles \.page-head > \.min0\)\s*\{[^}]*flex:\s*1 1 auto;[^}]*min-width:\s*0;/)
    expect(source).not.toMatch(/:global\(\.compact \.page\.profiles \.page-head > \.min0\)\s*\{[^}]*flex:\s*1 1 100%;/)
    // Residual --hero-glow wash is removed; active cards use one accent outline & compliant mobile tools.
    expect(source).not.toContain('var(--hero-glow)')
    expect(sharedCss).not.toContain('var(--hero-glow)')
    expect(source).toMatch(/\.card\.profile\.current\s*\{[^}]*border-color:\s*color-mix\(in srgb, var\(--accent\)[^}]*box-shadow:\s*0 0 0 3px var\(--accent-tint\);/)
    expect(source).toMatch(/:global\(\.compact \.page\.profiles \.page-head \.head-actions \.btn\)\s*\{[^}]*min-width:\s*var\(--touch-min,\s*44px\);[^}]*min-height:\s*var\(--touch-min,\s*44px\);/)
    // Compact cards with a status badge hide the switch cue across all locales (including zh-CN); the badge-styled touch cue is gone, and compact header chrome stays tight with >=44px hit targets.
    expect(sharedCss).not.toContain('.profile-touch-cue')
    expect(sharedCss).not.toMatch(/:root\[lang\^='en'\]\s+\.compact\s+\.profile-head:has\(\.profile-status\)\s+\.profile-switch-hint/)
    expect(sharedCss).toMatch(/^\.compact\s+\.profile-head:has\(\.profile-status\)\s+\.profile-switch-hint\s*\{\s*display:\s*none;/m)
    // Touch devices show the cue as muted text (no hover-only reveal), hover devices reveal it on hover/focus.
    expect(sharedCss).toMatch(/^\.profile-switch-hint\s*\{[^}]*display:\s*inline;[^}]*color:\s*var\(--text-3\);/m)
    expect(source).toMatch(/:global\(\.compact \.profile-head\)\s*\{[^}]*gap:\s*8px;/)
    expect(source).toMatch(/:global\(\.compact \.profile-head \.icon-btn\)\s*\{[^}]*width:\s*34px;[^}]*height:\s*34px;/)
    expect(source).toMatch(/:global\(\.compact \.profile-head \.icon-btn::after\)\s*\{[^}]*inset:\s*-5px;/)
  })
})

describe('ProfilesView R3/R8 competitive parity: clipboard banner, menu actions, full pipeline preview, composite profiles and manual snapshots', () => {
  it.each(['prompt', 'denied', 'unsupported'] as const)('skips clipboard reads on entry when clipboard permission is %s', async (state) => {
    const query = vi.spyOn(navigator.permissions, 'query')
    if (state === 'unsupported') query.mockRejectedValue(new TypeError('Unknown permission'))
    else query.mockResolvedValue({ state } as PermissionStatus)
    const readText = vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('https://example.org/feed')

    const { wrapper } = await mountProfiles()
    expect(readText).not.toHaveBeenCalled()
    expect(wrapper.find('[data-testid="profiles-clipboard-banner"]').exists()).toBe(false)
  })

  it('detects a clipboard node link once with prior permission, redacts the preview and ignores read errors', async () => {
    vi.useFakeTimers()
    vi.spyOn(navigator.permissions, 'query').mockResolvedValue({ state: 'granted' } as PermissionStatus)
    const readText = vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('vless://secret-uuid-42@edge.example.com:443?security=tls#HK-01')

    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(ProfilesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    store.start()
    await settle(200)

    expect(readText).toHaveBeenCalledTimes(1)
    const banner = wrapper.find('[data-testid="profiles-clipboard-banner"]')
    expect(banner.exists()).toBe(true)
    const preview = wrapper.get('[data-testid="profiles-clipboard-preview"]').text()
    expect(preview).toContain('edge.example.com')
    expect(preview).not.toContain('secret-uuid-42')

    // Zero polling
    await settle(30_000)
    expect(readText).toHaveBeenCalledTimes(1)

    // One-click import opens CustomNodeImportModal and clears banner
    await wrapper.get('[data-testid="profiles-clipboard-import"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="profiles-clipboard-banner"]').exists()).toBe(false)
    expect(document.querySelector('[role="dialog"]')).not.toBeNull()

    // Remounting with same store & same clipboard content does not re-show dismissed banner
    wrapper.unmount()
    const wrapper2 = mount(ProfilesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => wrapper2.unmount())
    await flushPromises()
    expect(wrapper2.find('[data-testid="profiles-clipboard-banner"]').exists()).toBe(false)

    // Permission denied silently skips
    readText.mockRejectedValue(new DOMException('Denied', 'NotAllowedError'))
    const wrapper3 = mount(ProfilesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => wrapper3.unmount())
    await flushPromises()
    expect(wrapper3.find('[data-testid="profiles-clipboard-banner"]').exists()).toBe(false)
  })

  it('duplicates a profile without switching active state, exports YAML, and shares remote subscription QR with risk confirmation and masking', async () => {
    const { store, backend, profile } = await mountProfiles()
    const activeBefore = store.snapshot.value.active_id
    const countBefore = store.snapshot.value.profiles.length
    const dupSpy = vi.spyOn(backend, 'duplicateProfile')
    const exportSpy = vi.spyOn(backend, 'exportProfileYaml')

    // Duplicate profile (inside folded Export & share submenu)
    await openMenu(profile.id)
    expect(menuItem('duplicate')).toBeNull()
    expect(menuItem('export-yaml')).toBeNull()
    expect(menuItem('share-qr')).toBeNull()
    expect(menuItem('export-share')).not.toBeNull()
    menuItem('export-share')!.click()
    await flushPromises()
    expect(menuItem('duplicate')).not.toBeNull()
    expect(menuItem('export-yaml')).not.toBeNull()
    expect(menuItem('share-qr')).not.toBeNull()
    menuItem('duplicate')!.click()
    await settle(300)
    expect(dupSpy).toHaveBeenCalledWith(profile.id)
    expect(store.snapshot.value.profiles.length).toBe(countBefore + 1)
    expect(store.snapshot.value.active_id).toBe(activeBefore)

    // Export YAML
    await openMenu(profile.id)
    menuItem('export-share')!.click()
    await flushPromises()
    menuItem('export-yaml')!.click()
    await settle(300)
    expect(exportSpy).toHaveBeenCalledWith(profile.id)

    // Local profile does NOT offer subscription QR share
    const local = store.snapshot.value.profiles.find((p) => p.kind === 'local')!
    await openMenu(local.id)
    menuItem('export-share')!.click()
    await flushPromises()
    expect(menuItem('share-qr')).toBeNull()
    expect(menuItem('duplicate')).not.toBeNull()
    expect(menuItem('export-yaml')).not.toBeNull()
    // Close local menu
    document.querySelector<HTMLElement>(`[data-menu-trigger="${local.id}"]`)!.click()
    await flushPromises()

    // Remote subscription QR share requires explicit risk confirmation & masks token by default
    await openMenu(profile.id)
    menuItem('export-share')!.click()
    await flushPromises()
    menuItem('share-qr')!.click()
    await flushPromises()

    expect(document.querySelector('[data-testid="sub-qr-warning"]')).not.toBeNull()
    const maskedUrl = document.querySelector('[data-testid="sub-qr-url"]')!.textContent ?? ''
    expect(maskedUrl).not.toContain('token=demo')
    expect(document.querySelector('[data-testid="sub-share-qr-svg"]')).toBeNull()

    // Toggle secret visibility
    document.querySelector<HTMLButtonElement>('[data-testid="sub-qr-toggle-secret"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="sub-qr-url"]')!.textContent).toContain('token=demo')

    // Confirm showing QR renders the SVG
    document.querySelector<HTMLButtonElement>('[data-testid="confirm-show-sub-qr"]')!.click()
    await vi.dynamicImportSettled()
    await settle(200)
    expect(document.querySelector('[data-testid="sub-share-qr-svg"]')).not.toBeNull()
  })

  it('consumes store.profilesActionRequest to open modals and composite editor directly', async () => {
    const { store } = await mountProfiles()

    store.openProfilesAction('snapshots')
    await vi.dynamicImportSettled()
    await settle(200)
    expect(store.profilesActionRequest.value).toBeNull()
    expect(document.querySelector('[data-testid="snapshots-modal"]')).not.toBeNull()
    document.querySelector<HTMLButtonElement>('[role="dialog"] .modal-head .icon-btn')!.click()
    await flushPromises()

    store.openProfilesAction('composite')
    await flushPromises()
    expect(store.profilesActionRequest.value).toBeNull()
    expect(document.querySelector('[data-testid="composite-modal-form"]')).not.toBeNull()
  })

  it.each([
    ['visual-rules', '[role="dialog"]'],
    ['override-library', '[role="dialog"]'],
    ['snapshots', '[data-testid="snapshots-modal"]'],
    ['custom-nodes', '[role="dialog"]'],
    ['composite', '[data-testid="composite-modal-form"]'],
  ] as const)('opens %s when the request is already waiting before the page mounts (palette from another page)', async (action, selector) => {
    vi.useFakeTimers()
    const store = createStore(createDemoBackend())
    store.start()
    await settle(200)
    store.openProfilesAction(action)
    const wrapper = mount(ProfilesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    await vi.dynamicImportSettled()
    await settle(200)
    expect(store.profilesActionRequest.value).toBeNull()
    expect(document.querySelector(selector)).not.toBeNull()
  })

  it('runs full override pipeline preview inside the inline override editor with stage switching and truncation notice', async () => {
    const { backend, profile } = await mountProfiles()
    const pipelineSpy = vi.spyOn(backend, 'previewFullOverridePipeline')

    await openMenu(profile.id)
    menuItem('override')!.click()
    await settle(150)

    const btn = document.querySelector<HTMLButtonElement>('[data-testid="override-full-pipeline-preview"]')!
    expect(btn).not.toBeNull()
    btn.click()
    await settle(300)

    expect(pipelineSpy).toHaveBeenCalledWith(profile.id, '')
    expect(document.querySelector('[data-testid="full-pipeline-preview-panel"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="pipeline-stage-raw"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="pipeline-stage-global_overrides"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="pipeline-stage-visual_rules"]')).not.toBeNull()

    // Switch stage tab
    document.querySelector<HTMLButtonElement>('[data-testid="pipeline-stage-raw"]')!.click()
    await flushPromises()
    expect(document.querySelector('[data-testid="pipeline-stage-yaml"]')!.textContent).toContain('mixed-port')

    // Verify truncation banner displays when backend reports truncated stage
    pipelineSpy.mockResolvedValueOnce({
      profile_id: profile.id,
      profile_name: profile.name,
      stages: [
        {
          stage: 'raw',
          label: '原始订阅',
          steps: [],
          counts: { proxies: 100, proxy_groups: 5, rules: 20000, lines: 25000 },
          changed_keys: [],
          added_lines: 0,
          removed_lines: 0,
          yaml_preview: 'mixed-port: 7890\n# truncated',
          truncated: true,
          total_lines: 25000,
          error: null,
        },
      ],
      final_yaml: 'mixed-port: 7890\n# truncated',
      final_truncated: true,
      final_total_lines: 25000,
      logs: [],
      visual_rule_warnings: [],
      error_stage: null,
      error: null,
    })
    btn.click()
    await settle(200)
    const truncBanner = document.querySelector('[data-testid="pipeline-truncated-banner"]')
    expect(truncBanner).not.toBeNull()
    expect(truncBanner!.textContent).toContain('25000')
  })

  it('supports editing composite profile sources, resynthesizing, and showing missing member warnings', async () => {
    const { wrapper, store, backend } = await mountProfiles()
    const createTask = store.saveCompositeProfile({
      name: '主力组合',
      config: {
        member_ids: ['p1', 'p2'],
        include_custom_nodes: false,
        include_keywords: [],
        exclude_keywords: [],
        dedup: 'prefix_source',
        auto_resync: true,
      },
    })
    await settle(200)
    await createTask

    const composite = store.snapshot.value.profiles.find((p) => p.kind === 'composite')!
    expect(composite).toBeDefined()
    const card = () => wrapper.get(`[data-profile="${composite.id}"]`)
    expect(card().find('[data-testid="profile-composite-tag"]').exists()).toBe(true)

    // Resync button on card
    const resyncSpy = vi.spyOn(backend, 'resyncCompositeProfile')
    await card().get(`[data-testid="resync-composite-${composite.id}"]`).trigger('click')
    await settle(200)
    expect(resyncSpy).toHaveBeenCalledWith(composite.id)

    // Removing a member surfaces missing-members warning without destroying composite
    const removeTask = store.remove('p2')
    await settle(200)
    await removeTask
    expect(card().find('[data-testid="composite-missing-members"]').exists()).toBe(true)
    expect(card().get('[data-testid="composite-missing-members"]').text()).toContain('p2')

    // Edit composite sources cleans up missing member & updates keywords
    await card().get(`[data-testid="edit-composite-missing-${composite.id}"]`).trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="composite-modal-missing"]')).not.toBeNull()

    const incInput = document.querySelector<HTMLInputElement>('[data-testid="composite-modal-include"]')!
    incInput.value = '香港'
    incInput.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    document.querySelector<HTMLButtonElement>('[data-testid="composite-modal-save"]')!.click()
    await settle(300)
    const updated = store.snapshot.value.profiles.find((p) => p.id === composite.id)!
    expect(updated.composite?.member_ids).toEqual(['p1'])
    expect(updated.composite?.include_keywords).toEqual(['香港'])
    expect(updated.composite?.missing_members ?? []).toEqual([])
  })

  it('creates a manual snapshot checkpoint with custom note in SnapshotsModal and supports diff & rollback', async () => {
    const { wrapper, store, backend, profile } = await mountProfiles()
    const originalContent = await backend.content(profile.id)
    const createSpy = vi.spyOn(backend, 'createManualSnapshot')

    await wrapper.get('[data-testid="profiles-tool-snapshots"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(200)

    // Open checkpoint composer & submit custom note
    document.querySelector<HTMLButtonElement>('[data-testid="snapshots-create-checkpoint-toggle"]')!.click()
    await flushPromises()
    const noteInput = document.querySelector<HTMLInputElement>('[data-testid="snapshot-checkpoint-note"]')!
    noteInput.value = '修改分流规则前'
    noteInput.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()

    document.querySelector<HTMLButtonElement>('[data-testid="snapshot-checkpoint-submit"]')!.click()
    await settle(250)

    expect(createSpy).toHaveBeenCalledWith('profile', profile.id, '修改分流规则前')
    const snapEl = document.querySelector<HTMLElement>('[data-snapshot-id]')!
    expect(snapEl).not.toBeNull()
    expect(snapEl.textContent).toContain('手动检查点')
    expect(snapEl.textContent).toContain('修改分流规则前')

    const snapId = snapEl.dataset.snapshotId!

    // Modify profile content, then inspect diff and rollback to manual checkpoint
    const saveTask = store.saveContent(profile.id, `${originalContent}\n# edited-after-checkpoint\n`)
    await settle(250)
    await saveTask

    document.querySelector<HTMLButtonElement>(`[data-testid="snapshot-diff-${snapId}"]`)!.click()
    await settle(150)
    expect(document.querySelector('[data-testid="snapshot-diff-view"]')!.textContent).toContain('# edited-after-checkpoint')

    document.querySelector<HTMLButtonElement>(`[data-testid="snapshot-rollback-${snapId}"]`)!.click()
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="confirm-rollback-snapshot"]')!.click()
    await settle(300)

    expect(await backend.content(profile.id)).toBe(originalContent)
  })
})

describe('ProfilesView R9: grouped card menu, ContextMenu parity, pointer modality, and mobile sheet', () => {
  it('groups card actions with folded export/share submenu, inline reorder row, and zero removed actions across Menu and ContextMenu', async () => {
    const { wrapper, profile } = await mountProfiles()

    // Pointer click opens Menu in pointer nav mode with 3 clear group headings
    const trigger = document.querySelector<HTMLElement>(`[data-menu-trigger="${profile.id}"]`)!
    trigger.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))
    trigger.click()
    await flushPromises()

    const menu = document.querySelector<HTMLElement>('[role="menu"]')!
    expect(menu.getAttribute('data-nav-mode')).toBe('pointer')
    expect(Array.from(menu.querySelectorAll('.menu-group-label')).map((el) => el.textContent?.trim())).toEqual([
      '编辑与配置',
      '规则与快照',
      '管理与分享',
    ])

    // Top layer keeps core actions, inline reorder row, and folded export-share trigger
    expect(menuItem('edit')).not.toBeNull()
    expect(menuItem('content')).not.toBeNull()
    expect(menuItem('override')).not.toBeNull()
    expect(menuItem('override-library')).not.toBeNull()
    expect(menuItem('visual-rules')).not.toBeNull()
    expect(menuItem('snapshots')).not.toBeNull()
    expect(menuItem('effective')).not.toBeNull()
    expect(menuItem('copy')).not.toBeNull()
    expect(menuItem('export-share')).not.toBeNull()
    expect(menu.querySelector('[data-menu-group="reorder"]')).not.toBeNull()
    expect(menuItem('move-up')).not.toBeNull()
    expect(menuItem('move-down')).not.toBeNull()
    expect(menuItem('remove')).not.toBeNull()
    expect(menuItem('export-yaml')).toBeNull()
    expect(menuItem('duplicate')).toBeNull()
    expect(menuItem('share-qr')).toBeNull()

    // Keyboard ArrowDown switches into keyboard mode and Escape closes cleanly
    menu.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }))
    await flushPromises()
    expect(menu.getAttribute('data-nav-mode')).toBe('keyboard')
    menu.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
    await flushPromises()

    // Right-click ContextMenu shares the exact same grouped & folded structure in pointer mode
    const card = wrapper.get(`[data-profile="${profile.id}"]`)
    await card.trigger('contextmenu', { clientX: 120, clientY: 160 })
    await flushPromises()

    const ctx = document.querySelector<HTMLElement>('[data-testid="context-menu"]')!
    expect(ctx).not.toBeNull()
    expect(ctx.getAttribute('data-nav-mode')).toBe('pointer')
    expect(Array.from(ctx.querySelectorAll('.menu-group-label')).map((el) => el.textContent?.trim())).toEqual([
      '编辑与配置',
      '规则与快照',
      '管理与分享',
    ])
    expect(ctx.querySelector('[data-menu-group="reorder"]')).not.toBeNull()
    ctx.querySelector<HTMLButtonElement>('[data-menu-item="export-share"]')!.click()
    await flushPromises()
    expect(ctx.querySelector('[data-menu-item="export-yaml"]')).not.toBeNull()
    expect(ctx.querySelector('[data-menu-item="duplicate"]')).not.toBeNull()
    expect(ctx.querySelector('[data-menu-item="share-qr"]')).not.toBeNull()
  })

  it('adapts grouped profile actions and expandable export/share submenu to mobile bottom sheet', async () => {
    document.documentElement.classList.add('compact')
    const { profile } = await mountProfiles()

    await openMenu(profile.id)
    const sheet = document.querySelector<HTMLElement>('[role="menu"].sheet')!
    expect(sheet).not.toBeNull()
    expect(Array.from(sheet.querySelectorAll('.menu-group-label')).map((el) => el.textContent?.trim())).toEqual([
      '编辑与配置',
      '规则与快照',
      '管理与分享',
    ])
    expect(sheet.querySelector('[data-menu-group="reorder"]')).not.toBeNull()
    expect(sheet.querySelector('[data-menu-item="export-yaml"]')).toBeNull()

    sheet.querySelector<HTMLButtonElement>('[data-menu-item="export-share"]')!.click()
    await flushPromises()
    expect(sheet.querySelector('[data-menu-item="export-yaml"]')).not.toBeNull()
    expect(sheet.querySelector('[data-menu-item="duplicate"]')).not.toBeNull()
    expect(sheet.querySelector('[data-menu-item="share-qr"]')).not.toBeNull()
  })
})

describe('empty profiles page (R1)', () => {
  it('keeps one solid primary: the empty state adds, the header add steps back to tonal', async () => {
    vi.useFakeTimers()
    const store = createStore(createDemoBackend({ profiles: false }))
    const wrapper = mount(ProfilesView, { attachTo: document.body, global: { provide: { [STORE]: store } } })
    cleanups.push(() => {
      wrapper.unmount()
      store.stop()
    })
    store.start()
    await settle(200)
    expect(store.snapshot.value.profiles).toHaveLength(0)

    const headerAdd = wrapper.get('[data-testid="add-profile"]')
    expect(headerAdd.classes()).toContain('tonal')
    expect(headerAdd.classes()).not.toContain('primary')
    const primaries = wrapper.findAll('.btn.primary')
    expect(primaries).toHaveLength(1)
    expect(primaries[0]!.text()).toContain('添加配置')

    await headerAdd.trigger('click')
    expect(store.adding.value).toBe(true)
  })

  it('keeps the header add as the solid primary once profiles exist', async () => {
    const { wrapper } = await mountProfiles()
    expect(wrapper.get('[data-testid="add-profile"]').classes()).toContain('primary')
  })
})
