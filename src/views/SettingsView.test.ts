import { flushPromises, mount } from '@vue/test-utils'
import { expect, it } from 'vitest'
import { createDemoBackend } from '../lib/demo'
import { createStore, STORE } from '../lib/store'
import SettingsView from './SettingsView.vue'

it('shows the packaged Rust kernel on the mobile settings and about pages', async () => {
  const backend = createDemoBackend()
  const app = await backend.appInfo()
  const engines = await backend.engines()
  backend.appInfo = async () => ({ ...app, platform: 'android', edition: 'rust', version: '0.1.2' })
  backend.engines = async () => ({
    ...engines,
    mihomo: { ...engines.mihomo, available: false, version: 'v1.19.34' },
    rust: { ...engines.rust, available: true, version: '0.1.3' },
  })
  const store = createStore(backend)
  const wrapper = mount(SettingsView, { props: { compact: true }, global: { provide: { [STORE]: store } } })
  try {
    store.start()
    await flushPromises()
    expect(wrapper.get('.settings-phone-head p').text()).toBe('Billow Rust 0.1.2 · 0.1.3')
    const kernel = wrapper.get('[data-testid="open-kernel"]')
    expect(kernel.text()).toContain('0.1.3')
    expect(kernel.text()).not.toContain('Mihomo')

    await wrapper.get('[data-testid="open-backup"]').trigger('click')
    const about = wrapper.get('[data-testid="settings-about"]')
    expect(about.text()).toContain('Billow Rust')
    expect(about.text()).toContain('0.1.3')
    expect(about.text()).not.toContain('Mihomo')
  } finally {
    wrapper.unmount()
    store.stop()
  }
})

it('does not repeat identical app and kernel versions in the mobile settings header or about hero', async () => {
  const backend = createDemoBackend({ os: 'ios' })
  const app = await backend.appInfo()
  backend.appInfo = async () => ({ ...app, platform: 'ios', edition: 'rust', version: '0.1.5' })
  backend.iosEngines = async () => [{
    engine: 'rust',
    installed: true,
    connected: true,
    version: 'active-profile',
    engineVersion: '0.1.5',
    lastError: null,
  }]
  const store = createStore(backend)
  const wrapper = mount(SettingsView, { props: { compact: true }, global: { provide: { [STORE]: store } } })
  try {
    store.start()
    await flushPromises()
    expect(wrapper.get('.settings-phone-head p').text()).toBe('Billow Rust 0.1.5')

    await wrapper.get('[data-testid="open-backup"]').trigger('click')
    const versions = wrapper.get('[data-testid="settings-about"] .about-hero-versions').text()
    expect(versions).toBe('v0.1.5')
  } finally {
    wrapper.unmount()
    store.stop()
  }
})
