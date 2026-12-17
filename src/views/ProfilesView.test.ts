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

  it('keeps override library, visual rules and snapshots reachable from a quiet secondary row and the ··· menu', async () => {
    const { wrapper } = await mountProfiles()
    const tools = wrapper.find('[data-testid="profiles-tools"]')
    expect(tools.exists()).toBe(true)
    expect(tools.findAll('button').map((item) => item.attributes('data-testid'))).toEqual([
      'profiles-tool-override-library',
      'profiles-tool-visual-rules',
      'profiles-tool-snapshots',
    ])
    // The header stays limited to update-all, ··· and 添加.
    expect(wrapper.find('.head-actions [data-testid="profiles-tool-snapshots"]').exists()).toBe(false)

    await tools.find('[data-testid="profiles-tool-snapshots"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(200)
    expect(document.querySelector('[data-testid="snapshots-modal"]')).not.toBeNull()

    await wrapper.find('[data-testid="profiles-more-trigger"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[data-testid="open-override-library"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="open-visual-rules"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="open-snapshots"]')).not.toBeNull()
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

  it('wraps compact mobile header so the title block and action row align without horizontal overflow', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/views/ProfilesView.vue'), 'utf8')
    const sharedCss = readFileSync(resolve(process.cwd(), 'src/styles/views/proxies-profiles.css'), 'utf8')
    expect(source).toMatch(/:global\(\.compact \.page\.profiles \.page-head\)\s*\{[^}]*flex-wrap:\s*wrap;/)
    expect(source).toMatch(/:global\(\.compact \.page\.profiles \.page-head > \.min0\)\s*\{[^}]*flex:\s*1 1 100%;/)
    // Residual --hero-glow wash is removed; active cards use unified flagship border/accent bar & compliant mobile tools.
    expect(source).not.toContain('var(--hero-glow)')
    expect(sharedCss).not.toContain('var(--hero-glow)')
    expect(source).toMatch(/\.card\.profile\.current::before\s*\{[^}]*top:\s*var\(--radius-card,\s*16px\);[^}]*bottom:\s*var\(--radius-card,\s*16px\);[^}]*background:\s*var\(--accent\);/)
    expect(source).toMatch(/:global\(\.compact \.profiles-tool\)\s*\{[^}]*min-height:\s*var\(--touch-min,\s*44px\);/)
    // Compact cards with a status badge hide .profile-touch-cue across all locales (including zh-CN) and keep compact header chrome tight with >=44px hit targets.
    expect(sharedCss).not.toMatch(/:root\[lang\^='en'\]\s+\.compact\s+\.profile-head:has\(\.profile-status\)\s+\.profile-touch-cue/)
    expect(sharedCss).toMatch(/^\.compact\s+\.profile-head:has\(\.profile-status\)\s+\.profile-touch-cue\s*\{\s*display:\s*none;/m)
    expect(source).toMatch(/:global\(\.compact \.profile-head\)\s*\{[^}]*gap:\s*8px;/)
    expect(source).toMatch(/:global\(\.compact \.profile-head \.icon-btn\)\s*\{[^}]*width:\s*34px;[^}]*height:\s*34px;/)
    expect(source).toMatch(/:global\(\.compact \.profile-head \.icon-btn::after\)\s*\{[^}]*inset:\s*-5px;/)
  })
})
