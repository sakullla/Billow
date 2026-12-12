import { flushPromises, mount } from '@vue/test-utils'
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
    expect(document.querySelector<HTMLDetailsElement>('[data-testid="profile-advanced"]')!.open).toBe(true)
    document.querySelector<HTMLButtonElement>('[data-testid="profile-auto-test"]')!.click()
    await flushPromises()
    document.querySelector<HTMLButtonElement>('[data-testid="save-profile-edit"]')!.click()
    await settle(400)
    expect(save).toHaveBeenLastCalledWith(profile.id, false, false, 3)
  })
})
