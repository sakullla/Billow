import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, provide } from 'vue'
import UwpLoopbackDialog from '../components/UwpLoopbackDialog.vue'
import { createDemoBackend } from '../lib/demo'
import { entryById } from '../lib/settings/catalog'
import { createStore, STORE } from '../lib/store'
import SettingsView from './SettingsView.vue'

afterEach(() => {
  document.body.innerHTML = ''
  localStorage.clear()
})

describe('SettingsView & panes (T7)', () => {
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
      expect(wrapper.find('.settings-phone-head p').exists()).toBe(false)
      const kernel = wrapper.get('[data-testid="open-kernel"]')
      expect(kernel.text()).toContain('0.1.3')
      expect(kernel.text()).not.toContain('Mihomo')

      await wrapper.get('[data-testid="open-backup"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="subtab-about"]').trigger('click')
      await flushPromises()
      const about = wrapper.get('[data-testid="settings-about"]')
      expect(about.text()).toContain('Billow Rust')
      expect(about.text()).toContain('0.1.3')
      expect(about.text()).not.toContain('Mihomo')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('omits the redundant header version pill and does not repeat identical app and kernel versions in the about hero', async () => {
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
      expect(wrapper.find('.settings-phone-head p').exists()).toBe(false)

      await wrapper.get('[data-testid="open-backup"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="subtab-about"]').trigger('click')
      await flushPromises()
      const versions = wrapper.get('[data-testid="settings-about"] .about-hero-versions').text()
      expect(versions).toBe('v0.1.5')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('filters dead search entries by compact/edition/debug state and guides users to prerequisite toggles', async () => {
    const backend = createDemoBackend()
    const app = await backend.appInfo()
    backend.appInfo = async () => ({ ...app, edition: 'rust', autostart: false })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()

      // Rust edition hides Mihomo-only channel/update search results; non-debug hides kernel-gc.
      const search = wrapper.get('[data-testid="settings-search"]')
      await search.setValue('更新渠道')
      expect(wrapper.find('[data-result="kernel-channel"]').exists()).toBe(false)
      await search.setValue('回收内存')
      expect(wrapper.find('[data-result="kernel-gc"]').exists()).toBe(false)

      // Picking a conditionally hidden row (silent-start while autostart=false) highlights its parent and toasts a hint.
      await search.setValue('静默启动')
      const result = wrapper.get('[data-result="silent-start"]')
      await result.trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()

      expect(wrapper.get('[data-setting="autostart"]').classes()).toContain('srow-flash')
      expect(store.toasts.value.some((toast) => toast.text.includes('开机自启'))).toBe(true)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('drills into single-title Diagnostics from mobile settings root and keeps search accessible on sub-pages', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()

      // Settings root removes the top segmented hub switch and shows a Diagnostics entry.
      expect(wrapper.find('[data-testid="settings-overview"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="settings-tool-grid"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="settings-hub-switch"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="open-tools"]').exists()).toBe(true)

      await wrapper.get('[data-testid="open-tools"]').trigger('click')
      await flushPromises()
      expect(wrapper.findAll('.settings-phone h1')).toHaveLength(1)
      expect(wrapper.get('.settings-subhead h1').text()).toBe('诊断工具')
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(true)
      // Tools and settings follow the same theme, including the troubleshooting shortcut.
      const legacyBareTones = ['blue', 'amber', 'violet', 'green', 'teal', 'indigo', 'orange']
      for (const icon of wrapper.findAll('[data-testid="tool-grid"] .icon-pill')) {
        expect(icon.classes()).toContain('tone-accent')
        expect(icon.attributes('data-tone')).toBeUndefined()
        for (const tone of legacyBareTones) expect(icon.classes()).not.toContain(tone)
      }

      await wrapper.get('[data-testid="tool-dns-query"]').trigger('click')
      expect(store.dnsQueryOpen.value).toBe(true)
      store.dnsQueryOpen.value = false

      // Return to Settings root via subpage back button; traffic stats opens from there.
      expect(wrapper.find('[data-testid="tool-traffic-stats"]').exists()).toBe(false)
      await wrapper.get('[data-testid="settings-back"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(false)
      await wrapper.get('[data-testid="tool-traffic-stats"]').trigger('click')
      expect(store.trafficStatsOpen.value).toBe(true)
      store.trafficStatsOpen.value = false

      // Drill into a sub-page and search from the sub-page header.
      await wrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="mobile-subpage-search-toggle"]').trigger('click')
      await flushPromises()

      const search = wrapper.get('[data-testid="settings-search"]')
      // Compact mode filters out desktop-only keyboard shortcuts.
      await search.setValue('快捷键')
      expect(wrapper.find('[data-result="shortcuts"]').exists()).toBe(false)

      await search.setValue('DNS 覆写')
      await wrapper.get('[data-result="dns-override"]').trigger('click')
      await flushPromises()
      expect(store.settingsTab.value).toBe('dns')
      expect(wrapper.get('[data-testid="subtab-dns"]').attributes('aria-selected')).toBe('true')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('gives About & Update its own page apart from Backup, attaches auto-update copy to toggle row with dynamic product, and renders download progress', async () => {
    const baseBackend = createDemoBackend()
    const baseApp = await baseBackend.appInfo()
    const backend = {
      ...baseBackend,
      live: true,
      appInfo: async () => ({ ...baseApp, edition: 'rust' as const, version: '0.1.33' }),
    }
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      await wrapper.get('[data-testid="open-backup"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="subtab-about"]').trigger('click')
      await flushPromises()

      // About lives as its own sub-tab under 备份与关于, separate from Backup.
      expect(wrapper.findAll('.settings-pane').map((el) => el.attributes('data-pane'))).toEqual(['about'])
      expect(wrapper.find('[data-setting="backup-file"]').exists()).toBe(false)

      // Hero uses responsive .about-hero-main + .about-hero-actions so text never squishes vertically.
      expect(wrapper.find('[data-testid="settings-about"] .about-hero-main').exists()).toBe(true)
      expect(wrapper.find('[data-testid="settings-about"] .about-hero-actions [data-testid="open-repo"]').exists()).toBe(true)

      const updateCard = wrapper.get('[data-testid="app-update"]')
      expect(updateCard.classes()).toContain('no-brand')
      expect(updateCard.find('.nav-row-brand').exists()).toBe(false)

      // Row 1 shows current version status in idle state; Row 2 carries the auto-update toggle description with dynamic product name.
      store.appUpdate.status.value = 'idle'
      await flushPromises()
      const checkRow = updateCard.get('[data-testid="app-update-check-row"]')
      const autoRow = updateCard.get('[data-testid="app-update-auto-row"]')
      expect(checkRow.text()).toContain('Billow Rust')
      expect(checkRow.text()).toContain('v0.1.33')
      expect(checkRow.text()).not.toContain('启动时自动检查')
      expect(autoRow.text()).toContain('启动时自动检查 Billow Rust 新版本')

      // Disabling automatic updates updates Row 2 description without polluting Row 1.
      store.appUpdate.automatic.value = false
      await flushPromises()
      expect(autoRow.text()).toContain('自动检查更新已关闭')
      expect(checkRow.text()).not.toContain('自动检查更新已关闭')

      store.appUpdate.status.value = 'downloading'
      store.appUpdate.downloaded.value = 5 * 1024 * 1024
      store.appUpdate.total.value = 10 * 1024 * 1024
      await flushPromises()

      const progress = wrapper.get('[data-testid="app-update-progress"] [role="progressbar"]')
      expect(progress.attributes('aria-valuenow')).toBe('50')
      expect(wrapper.get('[data-testid="app-update-progress"]').text()).toContain('50%')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('unifies KernelPane engine card to SettingsSection, aligns runtime log-level switching, and uses danger reset buttons', async () => {
    const backend = createDemoBackend()
    const runtimeLogSpy = vi.spyOn(backend, 'setRuntimeLogLevel')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      await wrapper.get('[data-testid="open-kernel"]').trigger('click')
      await flushPromises()

      const engineCard = wrapper.get('[data-testid="engine-card"]')
      expect(engineCard.classes()).toContain('sgroup')
      expect(engineCard.classes()).not.toContain('card')
      expect(engineCard.find('[data-setting="kernel-engine"]').exists()).toBe(true)
      // T9: independent editions display current kernel read-only without switchers or selected/unselected badges.
      expect(engineCard.find('[role="radiogroup"]').exists()).toBe(false)
      expect(engineCard.find('[data-value="rust"]').exists()).toBe(false)
      expect(engineCard.text()).not.toContain('已选择')
      expect(engineCard.text()).not.toContain('未选择')

      // Picking a concrete log level uses setRuntimeLogLevel for live hot-switching.
      await wrapper.get('[data-testid="log-level-select"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-option-value="debug"]')?.click()
      await vi.waitFor(() => {
        expect(runtimeLogSpy).toHaveBeenCalledWith('debug')
        expect(wrapper.get('[data-testid="reset-overrides"]').attributes('disabled')).toBeUndefined()
      })

      // Reset confirmation button uses danger styling.
      await wrapper.get('[data-testid="reset-overrides"]').trigger('click')
      await flushPromises()
      const confirmBtn = document.body.querySelector('[data-testid="confirm-reset-overrides"]')
      expect(confirmBtn?.classList.contains('danger')).toBe(true)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('dims dependent DNS rows when override is off, blocks invalid batch saves, and validates Fake-IP/proxy-host inputs', async () => {
    const backend = createDemoBackend()
    const saveSpy = vi.spyOn(backend, 'saveSettings')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      await wrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="subtab-dns"]').trigger('click')
      await flushPromises()

      // Dependent DNS sections are dimmed while DNS override is off.
      expect(wrapper.get('[data-testid="dns-dependent"]').classes()).toContain('dimmed')

      // Invalid Fake-IP range displays inline error rather than silently reverting.
      const fakeIp = wrapper.get('[data-testid="dns-fake-ip-range"]')
      await fakeIp.trigger('focus')
      await fakeIp.setValue('')
      await fakeIp.trigger('blur')
      await flushPromises()
      expect(wrapper.get('[data-testid="dns-range-error"]').text()).toContain('不能为空')

      // Batch DNS policy save with invalid line is blocked without calling backend.
      const savesBefore = saveSpy.mock.calls.length
      await wrapper.get('[data-testid="open-dns-policy"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="toggle-policy-batch"]')?.click()
      await flushPromises()
      const area = document.body.querySelector<HTMLTextAreaElement>('[data-testid="policy-batch-textarea"]')!
      area.value = '+.good.example = 1.1.1.1\ninvalid-line-without-target'
      area.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="save-dns-policy"]')?.click()
      await flushPromises()
      expect(saveSpy.mock.calls.length).toBe(savesBefore)
      expect(document.body.querySelector('[data-testid="policy-batch-textarea"]')).not.toBeNull()

      // Attempting to cancel a dirty EditorDialog triggers the unsaved leave guard.
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')?.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="discard-edits"]')).not.toBeNull()
      document.body.querySelector<HTMLElement>('[data-testid="discard-edits"]')?.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="policy-batch-textarea"]')).toBeNull()

      // Proxy host rejects invalid host inline and auto-commits valid draft on unmount.
      await wrapper.get('[data-testid="open-proxy"]').trigger('click')
      await flushPromises()
      const host = wrapper.get('[data-testid="proxy-host-input"]')
      await host.trigger('focus')
      await host.setValue('http://bad host')
      await host.trigger('blur')
      await flushPromises()
      expect(wrapper.get('[data-testid="proxy-host-error"]').text()).toContain('格式无效')

      await host.trigger('focus')
      await host.setValue('127.0.0.9')
      // Unmount directly without blurring; valid dirty value commits automatically.
      wrapper.unmount()
      await flushPromises()
      expect(saveSpy).toHaveBeenCalledWith(expect.objectContaining({
        system_proxy: expect.objectContaining({ host: '127.0.0.9' }),
      }))
    } finally {
      store.stop()
    }
  })

  it('virtualizes large UWP app lists, keeps toggled rows visible under filters, and guards unsaved leave', async () => {
    const backend = createDemoBackend()
    const manyApps = Array.from({ length: 120 }, (_, index) => ({
      name: `app-${index}`,
      display_name: `Store App ${index}`,
      family_name: `Vendor.App${index}_abc123`,
      sid: `S-1-15-2-${index}`,
      exempted: index % 2 === 0,
    }))
    backend.listUwpApps = async () => manyApps
    const store = createStore(backend)
    const onClose = vi.fn()
    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => h(UwpLoopbackDialog, { open: true, onClose })
      },
    })
    const wrapper = mount(Harness, { attachTo: document.body })
    try {
      await flushPromises()
      // Virtualized: mounts a viewport window rather than all 120 rows.
      const mountedRows = document.body.querySelectorAll('[data-testid="uwp-row"]')
      expect(mountedRows.length).toBeGreaterThan(0)
      expect(mountedRows.length).toBeLessThan(40)

      // Switch to "未豁免" filter and toggle the first unexempted app: it must stay visible with a pending badge.
      document.body.querySelector<HTMLElement>('[data-testid="uwp-filter"] [data-value="unexempted"]')?.click()
      await flushPromises()
      const targetFamily = 'Vendor.App1_abc123'
      const row = document.body.querySelector<HTMLElement>(`[data-uwp-family="${targetFamily}"]`)!
      expect(row).not.toBeNull()
      row.click()
      await flushPromises()
      const afterToggle = document.body.querySelector<HTMLElement>(`[data-uwp-family="${targetFamily}"]`)
      expect(afterToggle).not.toBeNull()
      expect(afterToggle!.textContent).toContain('待添加')

      // Closing while dirty prompts unsaved confirmation; confirming emits close.
      document.body.querySelector<HTMLElement>('[data-testid="uwp-close"]')?.click()
      await flushPromises()
      expect(onClose).not.toHaveBeenCalled()
      expect(document.body.querySelector('[data-testid="discard-edits"]')).not.toBeNull()

      document.body.querySelector<HTMLElement>('[data-testid="discard-edits"]')?.click()
      await flushPromises()
      expect(onClose).toHaveBeenCalledTimes(1)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('preserves dirty ListEditorDialog input across background snapshot polls and marks partial/invalid DNS KV input dirty', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      await wrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="subtab-dns"]').trigger('click')
      await flushPromises()

      // Open DNS nameserver list editor and type an unsaved draft.
      await wrapper.get('[data-testid="open-dns-nameserver"]').trigger('click')
      await flushPromises()
      const textarea = document.body.querySelector<HTMLTextAreaElement>('[data-testid="dns-nameserver-input"]')!
      expect(textarea).not.toBeNull()
      textarea.value = 'https://dns.quad9.net/dns-query\n1.1.1.1'
      textarea.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()

      // Simulate a background store poll delivering a fresh snapshot object with cloned settings/dns arrays.
      const prev = store.snapshot.value
      store.snapshot.value = {
        ...prev,
        settings: {
          ...prev.settings,
          dns: {
            ...prev.settings.dns,
            nameserver: [...prev.settings.dns.nameserver],
          },
        },
      }
      await flushPromises()
      expect(textarea.value).toBe('https://dns.quad9.net/dns-query\n1.1.1.1')

      // Discard edits and verify dialog closes cleanly.
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')?.click()
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="discard-edits"]')?.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="dns-nameserver-input"]')).toBeNull()

      // Partial un-added key in DNS policy editor counts as dirty and triggers discard confirmation on cancel.
      await wrapper.get('[data-testid="open-dns-policy"]').trigger('click')
      await flushPromises()
      const patternInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-pattern-input"]')!
      patternInput.value = '+.partial-only.example'
      patternInput.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')?.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="discard-edits"]')).not.toBeNull()
      document.body.querySelector<HTMLElement>('[data-testid="discard-edits"]')?.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="policy-pattern-input"]')).toBeNull()
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('renders KernelPane read-only for both Rust desktop and iOS editions and removes switch wording from catalog (T9)', async () => {
    const kernelEntry = entryById('kernel-engine')
    expect(kernelEntry).toBeDefined()
    expect(kernelEntry?.description?.()).not.toContain('切换')
    expect(kernelEntry?.keywords).not.toContain('切换')

    const exitIpEntry = entryById('exit-ip')
    expect(exitIpEntry?.description?.()).toContain('隐藏')

    // Rust desktop edition shows only Rust kernel read-only without switcher or selection tags.
    const rustBackend = createDemoBackend()
    const baseApp = await rustBackend.appInfo()
    rustBackend.appInfo = async () => ({ ...baseApp, edition: 'rust' })
    const rustStore = createStore(rustBackend)
    const rustWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: rustStore } },
    })
    try {
      rustStore.start()
      await flushPromises()
      await rustWrapper.get('[data-testid="open-kernel"]').trigger('click')
      await flushPromises()
      const card = rustWrapper.get('[data-testid="engine-card"]')
      expect(card.text()).toContain('Rust 内核')
      expect(card.text()).not.toContain('Mihomo')
      expect(card.text()).not.toContain('已选择')
      expect(card.text()).not.toContain('未选择')
      expect(card.find('[role="radiogroup"]').exists()).toBe(false)
      expect(card.find('[data-setting="kernel-engine"]').exists()).toBe(true)
    } finally {
      rustWrapper.unmount()
      rustStore.stop()
    }

    // iOS edition shows current extension read-only with no switcher Segmented control.
    const iosBackend = createDemoBackend({ os: 'ios' })
    const iosApp = await iosBackend.appInfo()
    iosBackend.appInfo = async () => ({ ...iosApp, platform: 'ios', edition: null })
    iosBackend.iosEngines = async () => [
      { engine: 'mihomo', installed: true, connected: false, version: 'v1', engineVersion: null, lastError: null },
      { engine: 'rust', installed: true, connected: false, version: 'v1', engineVersion: null, lastError: null },
    ]
    const iosStore = createStore(iosBackend)
    const iosWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: iosStore } },
    })
    try {
      iosStore.start()
      await flushPromises()
      await iosWrapper.get('[data-testid="open-kernel"]').trigger('click')
      await flushPromises()
      const iosCard = iosWrapper.get('[data-testid="ios-vpn-card"]')
      expect(iosCard.find('[role="radiogroup"]').exists()).toBe(false)
      expect(iosCard.find('[data-setting="kernel-engine"]').exists()).toBe(true)
      expect(iosCard.findAll('.srow-title').map((el) => el.text())).toContain('Mihomo')
      expect(iosCard.findAll('.srow-title').map((el) => el.text())).not.toContain('Rust')
    } finally {
      iosWrapper.unmount()
      iosStore.stop()
    }
  })

  it('exposes Windows repair progress and sanitized diagnostics, then verifies readiness on retry', async () => {
    const backend = createDemoBackend({ os: 'windows', winServiceState: 'needs_repair' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      await store.start()
      store.settingsTab.value = 'tun'
      await flushPromises()
      const status = await backend.winServiceStatus()
      vi.spyOn(backend, 'winServiceStatus').mockResolvedValueOnce({ ...status, detail: 'C:/Users/name?token=secret' })
      vi.spyOn(backend, 'repairWinService').mockRejectedValueOnce('service:Files:32')
      const copy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
      const repair = wrapper.get('[data-testid="win-service-repair"]')
      await repair.trigger('click')
      await flushPromises()
      expect(wrapper.get('[data-testid="win-service-failure"]').text()).toContain('文件仍被占用')
      await wrapper.get('[data-testid="win-service-copy"]').trigger('click')
      expect(copy.mock.calls[0]?.[0]).toContain('Win32 32')
      expect(copy.mock.calls[0]?.[0]).not.toMatch(/Users|secret/)
      expect(wrapper.get('[data-testid="win-service-row"]').text()).not.toContain('secret')
      expect(repair.text()).toContain('重试修复')
      await repair.trigger('click')
      expect(wrapper.get('[data-testid="win-service-progress"]').text()).toContain('等待系统授权')
      expect(repair.attributes('disabled')).toBeDefined()
      await vi.waitFor(() => expect(store.busy.winService).toBeFalsy())
      expect(wrapper.find('[data-testid="win-service-failure"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="win-service-row"]').text()).toContain('后台服务已就绪')
      expect(store.toasts.value.map(item => item.tone)).toEqual(['success'])
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it.each([['Start', '正在启动'], ['Stop', '正在停止']])('shows pending Windows service %s after timeout', async (stage, label) => {
    const backend = createDemoBackend({ os: 'windows', winServiceState: 'needs_repair' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      await store.start()
      store.settingsTab.value = 'tun'
      await flushPromises()
      const status = await backend.winServiceStatus()
      vi.spyOn(backend, 'winServiceStatus').mockResolvedValueOnce({ ...status, detail: `service:${stage}:0` })
      vi.spyOn(backend, 'repairWinService').mockRejectedValueOnce(`service:${stage}:1460`)
      await wrapper.get('[data-testid="win-service-repair"]').trigger('click')
      await flushPromises()
      const row = wrapper.get('[data-testid="win-service-row"]')
      expect(row.text()).toContain(label)
      expect(row.text()).not.toContain('已停止')
      expect(row.text()).toContain('Win32 1460')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('shows Windows background service controls in TunPane only on Windows and supports install/repair/restart/uninstall (R4)', async () => {
    // Non-Windows (macOS): completely hidden from TunPane and settings search.
    const macBackend = createDemoBackend({ os: 'macos' })
    const macStore = createStore(macBackend)
    const macWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: macStore } },
    })
    try {
      macStore.start()
      await flushPromises()
      await macWrapper.get('[data-testid="settings-search"]').setValue('后台服务')
      expect(macWrapper.find('[data-result="win-service"]').exists()).toBe(false)
      await macWrapper.get('[data-testid="clear-settings-search"]').trigger('click')
      await macWrapper.get('[data-testid="open-proxy"]').trigger('click')
      await flushPromises()
      macStore.settingsTab.value = 'tun'
      await flushPromises()
      expect(macWrapper.find('[data-testid="win-service-row"]').exists()).toBe(false)
    } finally {
      macWrapper.unmount()
      macStore.stop()
    }

    // Windows: shows service status and lifecycle buttons.
    const winBackend = createDemoBackend({ os: 'windows', winServiceState: 'needs_repair' })
    const repairSpy = vi.spyOn(winBackend, 'repairWinService')
    const restartSpy = vi.spyOn(winBackend, 'restartWinService')
    const uninstallSpy = vi.spyOn(winBackend, 'uninstallWinService')
    const installSpy = vi.spyOn(winBackend, 'installWinService')
    const winStore = createStore(winBackend)
    const winWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: winStore } },
    })
    try {
      winStore.start()
      await flushPromises()
      winStore.settingsTab.value = 'tun'
      await flushPromises()

      const row = winWrapper.get('[data-testid="win-service-row"]')
      expect(row.attributes('data-setting')).toBe('win-service')
      expect(row.text()).toContain('需要修复')
      expect(winWrapper.get('[data-testid="win-service-repair-hint"]').text()).toContain('当前服务版本为')
      expect(winWrapper.find('[data-testid="win-service-meta"]').exists()).toBe(true)

      // Policy/binary needs_repair with matching versions must not quote identical versions as a mismatch.
      winStore.winService.value = {
        ...winStore.winService.value!,
        state: 'needs_repair',
        installed_version: winStore.winService.value!.expected_version,
        detail: '服务配置校验失败，请重新修复',
      }
      await flushPromises()
      const genericRepairHint = winWrapper.get('[data-testid="win-service-repair-hint"]').text()
      expect(genericRepairHint).not.toContain('当前服务版本为')
      expect(genericRepairHint).toContain('修复服务')

      await winWrapper.get('[data-testid="win-service-repair"]').trigger('click')
      await vi.waitFor(() => {
        expect(repairSpy).toHaveBeenCalledTimes(1)
        expect(winStore.busy.winService).toBeFalsy()
        expect(winWrapper.get('[data-testid="win-service-row"]').text()).toContain('运行中')
      })

      // Healthy running state hides raw service metadata and exposes 1 primary button + overflow menu.
      expect(winWrapper.find('[data-testid="win-service-meta"]').exists()).toBe(false)
      expect(winWrapper.find('[data-testid="win-service-uninstall"]').exists()).toBe(false)
      expect(winWrapper.find('[data-testid="win-service-more"]').exists()).toBe(true)

      await winWrapper.get('[data-testid="win-service-restart"]').trigger('click')
      await vi.waitFor(() => {
        expect(restartSpy).toHaveBeenCalledTimes(1)
        expect(winStore.busy.winService).toBeFalsy()
      })

      // Uninstall lives inside the overflow menu.
      await winWrapper.get('[data-testid="win-service-more"]').trigger('click')
      await flushPromises()
      expect(winWrapper.find('[data-testid="win-service-repair"]').exists()).toBe(true)
      expect(winWrapper.find('[data-testid="win-service-refresh"]').exists()).toBe(true)
      await winWrapper.get('[data-testid="win-service-uninstall"]').trigger('click')
      await vi.waitFor(() => {
        expect(uninstallSpy).toHaveBeenCalledTimes(1)
        expect(winStore.busy.winService).toBeFalsy()
        expect(winWrapper.get('[data-testid="win-service-row"]').text()).toContain('未安装')
      })

      await winWrapper.get('[data-testid="win-service-install"]').trigger('click')
      await vi.waitFor(() => {
        expect(installSpy).toHaveBeenCalledTimes(1)
        expect(winStore.busy.winService).toBeFalsy()
        expect(winWrapper.get('[data-testid="win-service-row"]').text()).toContain('运行中')
      })
    } finally {
      winWrapper.unmount()
      winStore.stop()
    }
  })

  it('supports Wi-Fi scene automation, permission prompts, iOS On-Demand info, and LAN proxy QR code modal in NetworkPane (R5, R7)', async () => {
    // Desktop: permission denied -> request permission -> add current Wi-Fi -> toggle enabled & switch action -> LAN QR modal.
    const backend = createDemoBackend({
      os: 'macos',
      wifiCurrentSsid: 'Home-5G',
      wifiPermission: 'denied',
    })
    const permSpy = vi.spyOn(backend, 'requestWifiScenePermission')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      // Wi-Fi scene automation is on the Network page.
      await wrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()

      // Default disabled state collapses to a single master switch row without action/permission/SSID blocks.
      expect(wrapper.find('[data-testid="wifi-scene-row"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="wifi-scene-action-row"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="wifi-scene-permission"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="wifi-scene-ssids"]').exists()).toBe(false)

      // Enable Wi-Fi scene automation to expand compact configuration & permission banner.
      await wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
      await flushPromises()

      // Permission denied banner + request button.
      expect(wrapper.find('[data-testid="wifi-scene-permission"]').exists()).toBe(true)
      await wrapper.get('[data-testid="wifi-scene-request-permission"]').trigger('click')
      await flushPromises()
      expect(permSpy).toHaveBeenCalledWith(true)
      expect(wrapper.find('[data-testid="wifi-scene-permission"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="wifi-current-ssid"]').text()).toContain('Home-5G')

      // Add current Wi-Fi and another manual SSID, then change action.
      await wrapper.get('[data-testid="wifi-scene-add-current"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="wifi-ssid-item"][data-ssid="Home-5G"]').exists()).toBe(true)
      expect(wrapper.get('[data-testid="wifi-scene-active"]').text()).toContain('Home-5G')

      await wrapper.get('[data-testid="wifi-ssid-input"]').setValue('Office-WiFi')
      await wrapper.get('[data-testid="wifi-ssid-add"]').trigger('submit')
      await flushPromises()
      expect(wrapper.find('[data-testid="wifi-ssid-item"][data-ssid="Office-WiFi"]').exists()).toBe(true)

      // Submitting via Enter while a previous save is in flight must preserve ssidDraft instead of silently dropping it.
      store.busy.wifiScene = true
      await flushPromises()
      const ssidInput = wrapper.get('[data-testid="wifi-ssid-input"]')
      await ssidInput.setValue('Pending-WiFi')
      await wrapper.get('.wifi-ssid-form').trigger('submit')
      await flushPromises()
      expect((ssidInput.element as HTMLInputElement).value).toBe('Pending-WiFi')
      delete store.busy.wifiScene
      await flushPromises()
      await wrapper.get('.wifi-ssid-form').trigger('submit')
      await flushPromises()
      expect(wrapper.find('[data-testid="wifi-ssid-item"][data-ssid="Pending-WiFi"]').exists()).toBe(true)

      await wrapper.get('[data-testid="wifi-scene-action"] [data-value="disconnect"]').trigger('click')
      await flushPromises()
      expect(store.wifiScene.value.action).toBe('disconnect')

      // Remove manual SSID.
      await wrapper.get('[data-testid="wifi-ssid-remove"][data-ssid="Office-WiFi"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="wifi-ssid-item"][data-ssid="Office-WiFi"]').exists()).toBe(false)

      // Turning off collapses back to single row and shows saved SSID count badge.
      await wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="wifi-scene-ssids"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="wifi-scene-row"]').text()).toContain('已保存 2 个')

      // Enable allow_lan and open LAN proxy QR code modal on the same page.
      await wrapper.get('[data-setting="allow-lan"] [role="switch"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="lan-qr-open"]').exists()).toBe(true)
      })
      await wrapper.get('[data-testid="lan-qr-open"]').trigger('click')
      await vi.waitFor(() => {
        expect(document.body.querySelector('[data-testid="lan-qr-modal"]')).not.toBeNull()
        expect(document.body.querySelector('[data-testid="lan-qr-svg"] svg')).not.toBeNull()
      })
      expect(document.body.querySelector('[data-testid="lan-qr-uri"]')?.textContent).toMatch(/^http:\/\/.+:\d+$/)

      // Switch QR scheme to SOCKS5 and confirm URI updates.
      document.body.querySelector<HTMLElement>('[data-testid="lan-qr-scheme"] [data-value="socks5"]')?.click()
      await vi.waitFor(() => {
        expect(document.body.querySelector('[data-testid="lan-qr-uri"]')?.textContent).toMatch(/^socks5:\/\/.+:\d+$/)
      })
    } finally {
      wrapper.unmount()
      store.stop()
    }

    // iOS: collapsed when off; once enabled, hides desktop/Android action toggle and displays NEOnDemandRule note.
    const iosBackend = createDemoBackend({ os: 'ios' })
    const iosStore = createStore(iosBackend)
    const iosWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: iosStore } },
    })
    try {
      iosStore.start()
      await flushPromises()
      await iosWrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()
      expect(iosWrapper.find('[data-testid="wifi-scene-ios-note"]').exists()).toBe(false)
      await iosWrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
      await flushPromises()
      expect(iosWrapper.find('[data-testid="wifi-scene-action-row"]').exists()).toBe(false)
      expect(iosWrapper.get('[data-testid="wifi-scene-ios-note"]').text()).toContain('NEOnDemandRule')
    } finally {
      iosWrapper.unmount()
      iosStore.stop()
    }
  })

  it('shows open/copy data directory in AboutPane and mobile exit-IP quick tool in SettingsView (R7)', async () => {
    // Desktop AboutPane: both open-data-dir and copy-data-dir available.
    const deskBackend = createDemoBackend({ os: 'macos' })
    const openDirSpy = vi.spyOn(deskBackend, 'openDataDir')
    const deskStore = createStore(deskBackend)
    const deskWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: deskStore } },
    })
    try {
      deskStore.start()
      await flushPromises()
      await deskWrapper.get('[data-testid="open-backup"]').trigger('click')
      await flushPromises()
      await deskWrapper.get('[data-testid="subtab-about"]').trigger('click')
      await flushPromises()

      expect(deskWrapper.get('[data-testid="data-dir-row"]').attributes('data-setting')).toBe('data-dir')
      const pathEl = deskWrapper.get('[data-testid="data-dir-path"]')
      expect(pathEl.text()).toBeTruthy()
      expect(pathEl.classes()).toContain('data-dir-path')
      expect(pathEl.classes()).toContain('mono')
      await deskWrapper.get('[data-testid="open-data-dir"]').trigger('click')
      await flushPromises()
      expect(openDirSpy).toHaveBeenCalledTimes(1)
      expect(deskWrapper.find('[data-testid="copy-data-dir"]').exists()).toBe(true)
    } finally {
      deskWrapper.unmount()
      deskStore.stop()
    }

    // Mobile SettingsView -> Tools sub-page: tool-exit-ip opens the in-place sheet (offline hint, or one manual exitIp when connected) without leaving the page; AboutPane hides open-data-dir on mobile.
    const mobileBackend = createDemoBackend({ platform: 'android' })
    const exitIpSpy = vi.spyOn(mobileBackend, 'exitIp')
    const mobileStore = createStore(mobileBackend)
    const mobileWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: mobileStore } },
    })
    try {
      mobileStore.start()
      await flushPromises()
      await mobileWrapper.get('[data-testid="open-tools"]').trigger('click')
      await flushPromises()
      // Disconnected: the exit-ip tool opens the in-place sheet (which explains it needs a connection) and does not query.
      const pageBefore = mobileStore.page.value
      await mobileWrapper.get('[data-testid="tool-exit-ip"]').trigger('click')
      await flushPromises()
      expect(exitIpSpy).not.toHaveBeenCalled()
      expect(mobileStore.exitIpSheetOpen.value).toBe(true)
      expect(mobileStore.page.value).toBe(pageBefore)
      mobileStore.closeExitIpSheet()

      // Connected with auto_exit_ip off: the tool opens the sheet in place and triggers one manual query.
      await mobileStore.connect()
      await flushPromises()
      await mobileWrapper.get('[data-testid="tool-exit-ip"]').trigger('click')
      await vi.waitFor(() => {
        expect(exitIpSpy).toHaveBeenCalledTimes(1)
        expect(mobileStore.exitIpManual.value).toBe(true)
        expect(mobileStore.exitIp.value?.ip).toBeTruthy()
      })
      expect(mobileStore.exitIpSheetOpen.value).toBe(true)
      expect(mobileStore.page.value).toBe(pageBefore)
      expect(mobileStore.settingsTab.value).toBe('tools')

      // AboutPane on Android shows copy-data-dir without desktop open-data-dir.
      await mobileWrapper.get('[data-testid="settings-back"]').trigger('click')
      await flushPromises()
      await mobileWrapper.get('[data-testid="open-backup"]').trigger('click')
      await flushPromises()
      await mobileWrapper.get('[data-testid="subtab-about"]').trigger('click')
      await flushPromises()
      expect(mobileWrapper.find('[data-testid="open-data-dir"]').exists()).toBe(false)
      expect(mobileWrapper.find('[data-testid="copy-data-dir"]').exists()).toBe(true)
    } finally {
      mobileWrapper.unmount()
      mobileStore.stop()
    }
  })

  it('lists categories in a single-row desktop bar (7 default / 8 with Tailscale), routes legacy tabs, and auto-expands collapsible advanced sections on search (R2, R4, R7, R8)', async () => {
    // Desktop: flat single-column workspace without inner sidebar or duplicate h2; legacy openSettings('behavior', ...) lands on 节点与订阅; search unfolds <details>.
    const backend = createDemoBackend({ os: 'macos' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()

      expect(wrapper.find('.settings-source-list').exists()).toBe(false)
      expect(wrapper.find('.settings-category-head').exists()).toBe(false)
      const nav = wrapper.get('[data-testid="settings-tabs"]')
      expect(nav.element.tagName).toBe('NAV')
      expect(nav.classes()).toContain('settings-nav-bar')
      const desktopTabs = nav.findAll('.settings-tab').map((el) => el.attributes('data-value'))
      expect(desktopTabs).toEqual(['general', 'appearance', 'proxy', 'network', 'nodes', 'kernel', 'backup'])
      expect(nav.findAll('.settings-tab').map((el) => el.text())).toEqual([
        '通用', '外观与首页', '代理与接管', '网络与 DNS', '节点与订阅', '内核', '备份与关于',
      ])
      expect(wrapper.find('[data-testid="open-behavior"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="open-general"]').attributes('aria-current')).toBe('page')
      expect(nav.find('[data-testid="settings-overview"]').exists()).toBe(false)

      // Appearance & Home hosts Appearance / Home & Stats as level-2 sub-tabs; General is a single page.
      expect(wrapper.find('[data-testid="settings-subtabs"]').exists()).toBe(false)
      await wrapper.get('[data-testid="open-appearance"]').trigger('click')
      await flushPromises()
      expect(wrapper.findAll('[data-testid="settings-subtabs"] [role="tab"]').map((el) => el.attributes('data-subtab'))).toEqual([
        'appearance', 'stats',
      ])
      expect(wrapper.find('[data-pane="appearance"]').exists()).toBe(true)
      await wrapper.get('[data-testid="subtab-stats"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-pane="stats"]').exists()).toBe(true)

      // Network & DNS hosts Network / DNS & Sniffing; nodes have their own category.
      await wrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()
      expect(wrapper.findAll('[data-testid="settings-subtabs"] [role="tab"]').map((el) => el.attributes('data-subtab'))).toEqual([
        'network', 'dns',
      ])
      await wrapper.get('[data-testid="open-nodes"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('.settings-category-head').exists()).toBe(false)
      expect(wrapper.findAll('.settings-pane .sgroup-head h3').map((el) => el.text())).not.toContain('节点与订阅')

      // App update badge surfaces on both the top 备份与关于 tab and the 关于 sub-tab.
      store.appUpdate.offer.value = { version: '9.9.9', notes: '', url: '', pubDate: null, asset: null } as never
      await flushPromises()
      expect(wrapper.get('[data-testid="open-backup"]').text()).toContain('更新')
      await wrapper.get('[data-testid="open-backup"]').trigger('click')
      await flushPromises()
      expect(wrapper.get('[data-testid="pane-status-about"]').text()).toBe('更新')
      store.appUpdate.offer.value = null
      await flushPromises()

      await wrapper.get('[data-testid="open-general"]').trigger('click')
      await flushPromises()

      // Arrow keys move along the horizontal category bar.
      const general = wrapper.get('[data-testid="open-general"]').element as HTMLButtonElement
      general.focus()
      await nav.trigger('keydown', { key: 'ArrowRight' })
      expect(document.activeElement).toBe(wrapper.get('[data-testid="open-appearance"]').element)

      // Legacy deep link to 'behavior' activates Nodes & Subscriptions.
      store.openSettings('behavior', 'test-url')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(wrapper.get('[data-testid="open-nodes"]').classes()).toContain('active')
      expect(wrapper.findAll('.settings-pane').map((el) => el.attributes('data-pane'))).toEqual(['nodes'])
      expect(wrapper.get('[data-setting="test-url"]').classes()).toContain('srow-flash')
      expect(wrapper.find('[data-setting="sniffer"]').exists()).toBe(false)

      // Collapsible advanced sections start closed by default.
      const behAdv = wrapper.get('[data-testid="behavior-advanced"] details').element as HTMLDetailsElement
      expect(behAdv.open).toBe(false)

      // Searching an item inside the nodes advanced fold auto-opens <details> and flashes it.
      const search = wrapper.get('[data-testid="settings-search"]')
      await search.setValue('统一延迟')
      await wrapper.get('[data-result="unified-delay"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect((wrapper.get('[data-testid="behavior-advanced"] details').element as HTMLDetailsElement).open).toBe(true)
      expect(wrapper.get('[data-setting="unified-delay"]').classes()).toContain('srow-flash')

      // Modifying an advanced setting surfaces custom count in the fold title.
      await wrapper.get('[data-setting="unified-delay"] [role="switch"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.get('[data-testid="behavior-advanced"] summary').text()).toContain('已自定义 1 项')
      })

      // Sniffing lives on the DNS sub-tab inside 「网络与 DNS」, outside the DNS override dimming.
      await search.setValue('域名嗅探')
      await wrapper.get('[data-result="sniffer"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(wrapper.get('[data-testid="open-network"]').classes()).toContain('active')
      expect(wrapper.get('[data-testid="subtab-dns"]').attributes('aria-selected')).toBe('true')
      expect(wrapper.get('[data-setting="sniffer"]').classes()).toContain('srow-flash')
      expect(wrapper.get('[data-setting="sniffer"]').element.closest('[data-testid="dns-dependent"]')).toBeNull()
      expect(wrapper.find('[data-setting="process-mode"]').exists()).toBe(false)

      // Searching Fake-IP inside DnsPane's collapsed advanced section auto-opens dns-advanced.
      await search.setValue('Fake-IP 地址段')
      await wrapper.get('[data-result="dns-fake-ip-range"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const dnsAdv = wrapper.get('[data-testid="dns-advanced"] details').element as HTMLDetailsElement
      expect(dnsAdv.open).toBe(true)
      expect(wrapper.get('[data-setting="dns-fake-ip-range"]').classes()).toContain('srow-flash')

      // Searching MTU inside TunPane's collapsed advanced section navigates to TUN subtab and auto-opens tun-advanced.
      await search.setValue('MTU')
      await wrapper.get('[data-result="tun-mtu"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const tunAdv = wrapper.get('[data-testid="tun-advanced"] details').element as HTMLDetailsElement
      expect(tunAdv.open).toBe(true)
      expect(wrapper.get('[data-setting="tun-mtu"]').classes()).toContain('srow-flash')

      // Searching proxy-host inside ProxyPane's collapsed advanced section navigates to Proxy subtab and auto-opens proxy-advanced.
      await search.setValue('代理主机')
      await wrapper.get('[data-result="proxy-host"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const proxyAdv = wrapper.get('[data-testid="proxy-advanced"] details').element as HTMLDetailsElement
      expect(proxyAdv.open).toBe(true)
      expect(wrapper.get('[data-setting="proxy-host"]').classes()).toContain('srow-flash')

      // Searching kernel-reset inside KernelPane's collapsed advanced section navigates to Kernel and auto-opens kernel-advanced.
      await search.setValue('全部跟随配置')
      await wrapper.get('[data-result="kernel-reset"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const kernelAdv = wrapper.get('[data-testid="kernel-advanced"] details').element as HTMLDetailsElement
      expect(kernelAdv.open).toBe(true)
      expect(wrapper.get('[data-setting="kernel-reset"]').classes()).toContain('srow-flash')

      // Theme and palette live under 外观与首页 -> 外观; an old ('general', 'palette') link still lands on the row.
      store.openSettings('general', 'palette')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(wrapper.get('[data-testid="open-appearance"]').classes()).toContain('active')
      expect(wrapper.get('[data-testid="subtab-appearance"]').attributes('aria-selected')).toBe('true')
      expect(wrapper.get('[data-setting="palette"]').classes()).toContain('srow-flash')
    } finally {
      wrapper.unmount()
      store.stop()
    }

    // Android keeps the Apps entry, hides Tailscale when off, and puts the tools area first.
    const androidBackend = createDemoBackend({ platform: 'android' })
    const androidStore = createStore(androidBackend)
    const androidWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: androidStore } },
    })
    try {
      androidStore.start()
      await flushPromises()
      const groups = androidWrapper.findAll('section.sgroup[data-group]')
      expect(groups.map((group) => group.attributes('data-group'))).toEqual(['tools', 'connection', 'app', 'system'])
      expect(groups.map((group) => group.findAll('[data-testid^="open-"]').map((row) => row.attributes('data-testid')))).toEqual([
        ['open-tools'],
        ['open-network', 'open-nodes', 'open-apps'],
        ['open-general', 'open-appearance'],
        ['open-kernel', 'open-backup'],
      ])
      expect(androidWrapper.find('[data-testid="open-proxy"]').exists()).toBe(false)
      expect(androidWrapper.find('[data-testid="open-tailscale"]').exists()).toBe(false)
      expect(androidWrapper.find('[data-testid="open-behavior"]').exists()).toBe(false)

      await androidStore.setTailscaleFeatureEnabled(true, { silent: true })
      await flushPromises()
      expect(androidWrapper.find('[data-testid="open-tailscale"]').exists()).toBe(true)
    } finally {
      androidWrapper.unmount()
      androidStore.stop()
    }
  })

  it('folds the default-off stats toggles, including today usage, and adds no diagnostics rows (R3, R7, R9, R10.1)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('stats')
      await flushPromises()
      // No diagnostics section or entry rows on the page.
      expect(wrapper.find('[data-testid="settings-diagnostics"]').exists()).toBe(false)
      expect(wrapper.find('[data-setting="service-check"]').exists()).toBe(false)
      expect(wrapper.find('[data-setting="leak-test"]').exists()).toBe(false)
      // The default-off extras (details, insights, today's usage) stay in the closed fold (R10.1).
      const fold = wrapper.get('[data-testid="stats-advanced"] details')
      expect((fold.element as HTMLDetailsElement).open).toBe(false)
      for (const id of ['exit-ip-details', 'traffic-insights', 'home-today-usage']) {
        const row = wrapper.find(`[data-setting="${id}"]`)
        if (row.exists()) expect(row.element.closest('details')).toBe(fold.element)
      }
      const main = wrapper.get('[data-testid="settings-network"]')
      expect(main.find('[data-setting="exit-ip"]').exists()).toBe(true)
      expect(main.find('[data-setting="traffic-history"]').exists()).toBe(true)
      await store.setTrafficRecording(true)
      await flushPromises()
      expect(wrapper.find('[data-testid="settings-network"] [data-setting="home-today-usage"]').exists()).toBe(false)
      expect(wrapper.get('[data-setting="home-today-usage"]').element.closest('details')).toBe(wrapper.get('[data-testid="stats-advanced"] details').element)
      // General no longer carries appearance or stats rows.
      store.openSettings('general')
      await flushPromises()
      for (const id of ['theme', 'palette', 'exit-ip', 'traffic-history', 'exit-ip-details']) {
        expect(wrapper.find(`[data-setting="${id}"]`).exists(), id).toBe(false)
      }
      expect(wrapper.find('[data-setting="language"]').exists()).toBe(true)
      expect(wrapper.find('[data-setting="wifi-scene"]').exists()).toBe(false)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('opens the stats fold when search jumps to a folded toggle and opens the dialog for diagnostics results (R1, R2, R3)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('general')
      await flushPromises()
      const search = wrapper.get('[data-testid="settings-search"]')
      await search.setValue('ipapi')
      await flushPromises()
      await wrapper.get('[data-result="exit-ip-details"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(store.settingsTab.value).toBe('stats')
      expect((wrapper.get('[data-testid="stats-advanced"] details').element as HTMLDetailsElement).open).toBe(true)
      expect(wrapper.get('[data-setting="exit-ip-details"]').classes()).toContain('srow-flash')

      // Diagnostics results open the network check dialog instead of a settings row; nothing runs by itself.
      const probe = vi.spyOn(backend, 'serviceProbe')
      await wrapper.get('[data-testid="settings-search"]').setValue('泄漏')
      await flushPromises()
      await wrapper.get('[data-result="leak-test"]').trigger('click')
      await flushPromises()
      expect(store.networkCheck.value?.tab).toBe('leak')
      expect(store.settingsFocus.value).not.toBe('leak-test')
      await wrapper.get('[data-testid="settings-search"]').setValue('netflix')
      await flushPromises()
      await wrapper.get('[data-result="service-check"]').trigger('click')
      await flushPromises()
      expect(store.networkCheck.value?.tab).toBe('services')
      expect(probe).not.toHaveBeenCalled()
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('adds default-off toggles to the settings groups (R3, R4, R7, R9)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('stats')
      await flushPromises()
      const toggle = (id: string) => wrapper.get(`[data-testid="${id}"]`).attributes('aria-checked')
      expect(toggle('exit-ip-details-toggle')).toBe('false')
      // Insights and today's usage read the traffic history, so they wait for it.
      expect(wrapper.find('[data-setting="traffic-insights"]').exists()).toBe(false)
      expect(wrapper.find('[data-setting="home-today-usage"]').exists()).toBe(false)

      await wrapper.get('[data-testid="exit-ip-details-toggle"]').trigger('click')
      await flushPromises()
      expect(store.app.value?.exit_ip_details).toBe(true)
      expect(wrapper.get('[data-testid="stats-advanced"]').text()).toContain('已自定义 1 项')

      await store.setTrafficRecording(true)
      await flushPromises()
      expect(toggle('traffic-insights-toggle')).toBe('false')
      const insights = wrapper.get('[data-testid="traffic-insights-setting"]').text()
      for (const part of ['应用、域名和节点', '关联', '仅存于本机', '保留 30 天']) expect(insights).toContain(part)
      expect(toggle('home-today-usage-toggle')).toBe('false')
      await wrapper.get('[data-testid="traffic-insights-toggle"]').trigger('click')
      await flushPromises()
      expect(store.app.value?.traffic_insights).toBe(true)

      store.openSettings('behavior', 'insecure-node-marks')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(store.settingsTab.value).toBe('nodes')
      expect(toggle('insecure-node-marks-toggle')).toBe('false')
      expect(toggle('node-probe-toggle')).toBe('false')
      const save = vi.spyOn(backend, 'saveSettings')
      await wrapper.get('[data-testid="node-probe-toggle"]').trigger('click')
      await new Promise((resolve) => setTimeout(resolve, 350))
      await flushPromises()
      expect(save).toHaveBeenCalledWith(expect.objectContaining({ node_probe: true }))
      expect(store.snapshot.value.settings.node_probe).toBe(true)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('keeps the today usage toggle reachable after the traffic history is turned off (R7, R9)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('stats')
      await flushPromises()
      await store.setTrafficRecording(true)
      await store.setHomeTodayUsage(true)
      await flushPromises()
      await store.setTrafficRecording(false)
      await flushPromises()
      // Insights need the history and hide with it; the card's switch stays so it can be turned off.
      expect(wrapper.find('[data-setting="traffic-insights"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="home-today-usage-toggle"]').attributes('aria-checked')).toBe('true')
      await wrapper.get('[data-testid="home-today-usage-toggle"]').trigger('click')
      await flushPromises()
      expect(store.app.value?.home_today_usage).toBe(false)
      expect(wrapper.find('[data-setting="home-today-usage"]').exists()).toBe(false)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('opens the exit IP sheet in place from 首页与统计 instead of jumping to the home page (R7)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const exitIpSpy = vi.spyOn(backend, 'exitIp')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.go('settings')
      store.openSettings('stats')
      await flushPromises()
      // Offline: the sheet opens and explains; no lookup runs.
      await wrapper.get('[data-testid="manual-exit-ip-btn"]').trigger('click')
      await flushPromises()
      expect(store.exitIpSheetOpen.value).toBe(true)
      expect(store.page.value).toBe('settings')
      expect(exitIpSpy).not.toHaveBeenCalled()
      store.closeExitIpSheet()

      await store.connect()
      await flushPromises()
      exitIpSpy.mockClear()
      await wrapper.get('[data-testid="manual-exit-ip-btn"]').trigger('click')
      await vi.waitFor(() => expect(exitIpSpy).toHaveBeenCalledTimes(1))
      expect(store.exitIpSheetOpen.value).toBe(true)
      expect(store.page.value).toBe('settings')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('renders OS-native mobile settings with semantic icons, single-line rows, single Android Apps entry, live summaries, and Tools drill-down (R4, R7)', async () => {
    const backend = createDemoBackend({ platform: 'android' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: true }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()

      // Top Settings|Tools hub switcher and legacy overview/tool tiles are removed.
      expect(wrapper.find('[data-testid="settings-hub-switch"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="settings-overview"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="settings-tool-grid"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="tile-apps"]').exists()).toBe(false)
      // Android App Access Control appears strictly once in the connection settings group.
      expect(wrapper.findAll('[data-testid="open-apps"]')).toHaveLength(1)
      // Category icons stay neutral until the user selects a destination.
      expect(wrapper.findAll('.settings-root .srow-cat .srow-desc')).toHaveLength(0)
      const legacyBareTones = ['blue', 'amber', 'violet', 'green', 'teal', 'indigo', 'orange', 'slate', 'gray']
      for (const icon of wrapper.findAll('.settings-root .cat-icon')) {
        expect(icon.classes()).not.toContain('tone-accent')
        expect(icon.get('svg').attributes('stroke')).toBe('currentColor')
        expect(icon.find('defs').exists()).toBe(false)
        for (const tone of legacyBareTones) expect(icon.classes()).not.toContain(tone)
      }

      // Grouped rows show live current values.
      const value = (id: string) => wrapper.get(`[data-testid="open-${id}"] .srow-value`).text()
      expect(value('network')).toBe('端口 7890')
      expect(value('general')).toBeTruthy()
      expect(value('kernel')).toBeTruthy()
      expect(value('nodes')).toBe('默认')
      expect(value('appearance')).toBe('自动')
      expect(value('backup')).toMatch(/^v\d/)
      expect(value('tools')).toBe('排障、检测与测速')

      // Tool pages and traffic stats are one tap away on the root.
      const rootTools = wrapper.findAll('.settings-root [data-tool]')
      expect(rootTools.map((row) => row.attributes('data-tool'))).toEqual(['connections', 'logs', 'rules', 'resources', 'traffic-stats'])
      for (const page of ['connections', 'logs', 'rules', 'resources']) {
        await wrapper.get(`[data-tool="${page}"]`).trigger('click')
        expect(store.page.value).toBe(page)
        store.go('settings')
      }
      await wrapper.get('[data-tool="traffic-stats"]').trigger('click')
      expect(store.trafficStatsOpen.value).toBe(true)
      store.trafficStatsOpen.value = false

      // Diagnostics lists on-demand checks only and says once that they need a connection.
      await wrapper.get('[data-testid="open-tools"]').trigger('click')
      await flushPromises()
      expect(wrapper.findAll('.settings-phone h1')).toHaveLength(1)
      expect(wrapper.get('.settings-subhead h1').text()).toBe('诊断工具')
      const grid = wrapper.get('[data-testid="tool-grid"]')
      expect(grid.findAll('[data-tool]').map((row) => row.attributes('data-tool'))).toEqual([
        'dns-query', 'exit-ip', 'service-check', 'leak-test', 'bandwidth-test',
      ])
      expect(grid.find('[data-tool="apps"]').exists()).toBe(false)
      expect(grid.find('[data-testid="tool-troubleshoot"]').exists()).toBe(true)
      expect(grid.findAll('[data-testid="tools-offline"]')).toHaveLength(1)
      expect(grid.text()).not.toContain('连接后可用')
      expect(grid.text().match(/连接后/g)).toHaveLength(1)

      await grid.get('[data-tool="dns-query"]').trigger('click')
      expect(store.dnsQueryOpen.value).toBe(true)
      store.dnsQueryOpen.value = false
      await grid.get('[data-tool="service-check"]').trigger('click')
      expect(store.networkCheck.value?.tab).toBe('services')
      store.networkCheck.value = null
      const pageBefore = store.page.value
      await grid.get('[data-tool="exit-ip"]').trigger('click')
      expect(store.exitIpSheetOpen.value).toBe(true)
      expect(store.page.value).toBe(pageBefore)
      store.closeExitIpSheet()

      // Return to Settings root via subpage back button.
      await wrapper.get('[data-testid="settings-back"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="tool-grid"]').exists()).toBe(false)

      // Search from the root reaches a row on a sub page and highlights it.
      await wrapper.get('[data-testid="settings-search"]').setValue('配色')
      await wrapper.get('[data-result="palette"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(store.settingsTab.value).toBe('appearance')
      expect(wrapper.get('.settings-subhead h1').text()).toBe('外观与首页')
      expect(wrapper.get('[data-testid="subtab-appearance"]').attributes('aria-selected')).toBe('true')
      expect(wrapper.get('[data-setting="palette"]').classes()).toContain('srow-flash')

      // The VPN Kill Switch keeps its place in the Ports & LAN advanced fold (R10.1), with a plain name.
      store.openSettings('network')
      await flushPromises()
      expect(wrapper.find('[data-testid="kill-switch-vpn-section"]').exists()).toBe(false)
      const kill = wrapper.get('[data-testid="network-advanced"] [data-setting="kill-switch-vpn"]')
      expect(kill.text()).toContain('VPN 断开时阻断网络')
      expect((kill.element.closest('details') as HTMLDetailsElement).open).toBe(false)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('asks before turning on the Kill Switch and mentions the Linux TUN reload (R5)', async () => {
    const backend = createDemoBackend({ os: 'linux' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      // Desktop takeover only blocks while TUN is on, so turn it on first.
      await store.setTun(true)
      await flushPromises()
      store.openSettings('tun', 'kill-switch')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const row = wrapper.get('[data-testid="kill-switch-setting"]')
      expect(row.attributes('data-supported')).toBe('true')
      expect(row.text()).toContain('仅在 TUN 模式接管时生效')
      const set = vi.spyOn(backend, 'setKillSwitch')
      await wrapper.get('[data-testid="kill-switch-toggle"]').trigger('click')
      await flushPromises()
      expect(set).not.toHaveBeenCalled()
      const confirm = document.body.querySelector('[data-testid="kill-switch-confirm"]')!
      expect(confirm.textContent).toContain('阻断全部网络连接')
      expect(document.body.querySelector('[data-testid="kill-switch-linux-reload"]')?.textContent).toContain('重新加载正在运行的 TUN')
      document.body.querySelector<HTMLButtonElement>('[data-testid="kill-switch-confirm-enable"]')!.click()
      await new Promise((resolve) => setTimeout(resolve, 200))
      await flushPromises()
      expect(set).toHaveBeenCalledWith(true, false)
      expect(wrapper.get('[data-testid="kill-switch-toggle"]').attributes('aria-checked')).toBe('true')
      expect(wrapper.find('[data-testid="kill-switch-lan-toggle"]').exists()).toBe(true)

      // Turning it off needs no confirmation.
      await wrapper.get('[data-testid="kill-switch-toggle"]').trigger('click')
      await new Promise((resolve) => setTimeout(resolve, 200))
      await flushPromises()
      expect(set).toHaveBeenLastCalledWith(false, null)
      expect(wrapper.get('[data-testid="kill-switch-toggle"]').attributes('aria-checked')).toBe('false')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('keeps the desktop Kill Switch disabled until TUN is on, but lets an enabled one be turned off (R5)', async () => {
    const backend = createDemoBackend({ os: 'linux' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      expect(store.snapshot.value.tun).toBe(false)
      store.openSettings('tun', 'kill-switch')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const row = () => wrapper.get('[data-testid="kill-switch-setting"]')
      const toggle = () => wrapper.get('[data-testid="kill-switch-toggle"]')
      expect(row().attributes('data-supported')).toBe('true')
      expect(row().attributes('data-needs-tun-on')).toBe('true')
      expect(row().text()).toContain('需要先开启 TUN 模式')
      expect(toggle().attributes('disabled')).toBeDefined()
      const set = vi.spyOn(backend, 'setKillSwitch')
      await toggle().trigger('click')
      await flushPromises()
      expect(document.body.querySelector('[data-testid="kill-switch-confirm"]')).toBeNull()
      expect(set).not.toHaveBeenCalled()

      await store.setTun(true)
      await flushPromises()
      expect(row().attributes('data-needs-tun-on')).toBeUndefined()
      expect(row().text()).not.toContain('需要先开启 TUN 模式')
      expect(toggle().attributes('disabled')).toBeUndefined()
      await store.setKillSwitch(true, false)
      await flushPromises()
      expect(toggle().attributes('aria-checked')).toBe('true')

      // TUN turned off afterwards: the switch explains why but still allows turning it off.
      await store.setTun(false)
      await flushPromises()
      expect(row().text()).toContain('需要先开启 TUN 模式')
      expect(toggle().attributes('disabled')).toBeUndefined()
      await toggle().trigger('click')
      await new Promise((resolve) => setTimeout(resolve, 200))
      await flushPromises()
      expect(set).toHaveBeenLastCalledWith(false, null)
      expect(toggle().attributes('aria-checked')).toBe('false')
      expect(toggle().attributes('disabled')).toBeDefined()
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('disables the Kill Switch with the reason where the platform cannot block (R5, R10)', async () => {
    const backend = createDemoBackend({ os: 'linux', killSwitchUnsupported: 'mihomo_linux' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('tun', 'kill-switch')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const row = wrapper.get('[data-testid="kill-switch-setting"]')
      expect(row.attributes('data-supported')).toBe('false')
      expect(row.text()).toContain('Linux 上需使用 Billow Rust 内核')
      expect(wrapper.get('[data-testid="kill-switch-toggle"]').attributes('disabled')).toBeDefined()
    } finally {
      wrapper.unmount()
      store.stop()
    }

    // Android keeps it under the network group.
    const android = createDemoBackend({ platform: 'android' })
    const androidStore = createStore(android)
    const androidWrapper = mount(SettingsView, { attachTo: document.body, props: { compact: true }, global: { provide: { [STORE]: androidStore } } })
    try {
      androidStore.start()
      await flushPromises()
      androidStore.openSettings('network', 'kill-switch-vpn')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      const row = androidWrapper.get('[data-setting="kill-switch-vpn"]')
      expect(row.text()).not.toContain('仅在 TUN 模式接管时生效')
      expect(androidWrapper.get('[data-testid="kill-switch-toggle"]').attributes('disabled')).toBeUndefined()
    } finally {
      androidWrapper.unmount()
      androidStore.stop()
    }
  })

  it('unifies flagship settings workspace, 6-palette previews, progressive-disclosure folds, and full-width/normalized settings inputs (T5)', async () => {
    const settingsCss = readFileSync(join(__dirname, '..', 'styles', 'views', 'settings.css'), 'utf8')

    // Unified flagship horizontal category bar & tinted semantic category icons (no solid iOS/Android square override or legacy Fluent pivot).
    expect(settingsCss).toMatch(/\.settings-nav-bar\s*\{[^}]*box-shadow:\s*inset 0 -1px 0 var\(--separator\)/s)
    expect(settingsCss).toMatch(/\.settings-tab\.active::after\s*\{[^}]*background:\s*var\(--accent\)/s)
    expect(settingsCss).not.toContain(":root[data-platform='windows'] .settings-nav-bar")
    expect(settingsCss).not.toContain('--cat-solid:')

    // All text/url/number/password inputs inside settings share normalized appearance, hairline border, surface, focus ring, and >=44px mobile touch height.
    expect(settingsCss).toMatch(/-webkit-appearance:\s*none;\s*appearance:\s*none;/s)
    expect(settingsCss).toMatch(/\.settings-phone \.settings-search\s*\{[^}]*height:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\);/s)
    expect(settingsCss).toMatch(/\.settings-phone \.settings-subtab\s*\{[^}]*min-height:\s*var\(--touch-min\);/s)
    expect(settingsCss).toMatch(/\.settings-phone \.srow:not\(\.stacked\) > \.srow-control\s*\{[^}]*max-width:\s*56%/s)
    expect(settingsCss).toMatch(/\.settings-phone \.srow\.stacked > \.srow-control\s*\{[^}]*width:\s*100%;[^}]*max-width:\s*none;/s)
    expect(settingsCss).toMatch(/\.settings-phone \.srow\.stacked \.srow-input[^{]*\{[^}]*width:\s*100%;[^}]*height:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\);/s)
    expect(settingsCss).toMatch(/\.settings-phone \.srow:not\(\.stacked\) \.srow-input\s*\{[^}]*width:\s*140px;[^}]*height:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\);/s)
    expect(settingsCss).toMatch(/:root\[data-ios-compact\] \.settings-phone \.srow:not\(\.stacked\) \.srow-input\.short[^{]*\{[^}]*width:\s*88px;[^}]*height:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\);[^}]*text-align:\s*right;/s)
    expect(settingsCss).toMatch(/\.settings-phone \.srow:not\(\.stacked\) \.inline-field > \.btn\.sm[^{]*\{[^}]*height:\s*var\(--touch-min\);[^}]*min-height:\s*var\(--touch-min\);/s)

    // AppearancePane renders all 6 palettes with flagship ambient gradient & brand-tile tokens and switches cleanly.
    const iosBackend = createDemoBackend({ os: 'ios' })
    const iosStore = createStore(iosBackend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: iosStore } },
    })
    try {
      iosStore.start()
      await flushPromises()

      await wrapper.get('[data-testid="open-appearance"]').trigger('click')
      await flushPromises()
      const chips = wrapper.findAll('[data-testid="palette-picker"] .palette-chip')
      expect(chips).toHaveLength(6)
      for (const chip of chips) {
        const styleAttr = chip.attributes('style') ?? ''
        expect(styleAttr).toContain('--pv-grad-a:')
        expect(styleAttr).toContain('--pv-dark-grad-a:')
        expect(styleAttr).toContain('--pv-brand-a:')
        expect(chip.find('.palette-swatch-dot').exists()).toBe(true)
      }
      await wrapper.get('[data-testid="palette-picker"] [data-value="indigo"]').trigger('click')
      await flushPromises()
      expect(iosStore.palette.value).toBe('indigo')
      expect(wrapper.get('[data-testid="palette-picker"] [data-value="indigo"]').attributes('aria-checked')).toBe('true')

      // NodesPane: both test-url and subscription-ua stack full-width cleanly; test-timeout stays compact short numeric; advanced fold exposes disclosure icon & customized cue.
      await wrapper.get('[data-testid="settings-back"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="open-nodes"]').trigger('click')
      await flushPromises()

      const testUrlRow = wrapper.get('[data-setting="test-url"]')
      expect(testUrlRow.classes()).toContain('stacked')
      expect(testUrlRow.find('.inline-field.full-width').exists()).toBe(true)
      expect(testUrlRow.get('[data-testid="test-url"]').classes()).toContain('full')

      const uaRow = wrapper.get('[data-setting="subscription-ua"]')
      expect(uaRow.classes()).toContain('stacked')
      expect(uaRow.get('[data-testid="global-subscription-user-agent"]').classes()).toContain('full')

      const timeoutRow = wrapper.get('[data-setting="test-timeout"]')
      expect(timeoutRow.classes()).not.toContain('stacked')
      expect(timeoutRow.get('[data-testid="test-timeout"]').classes()).toContain('short')

      const advFold = wrapper.get('[data-testid="behavior-advanced"] details.sgroup-fold')
      expect(advFold.find('.sgroup-fold-icon').exists()).toBe(true)
      expect(advFold.classes()).not.toContain('customized')
      await wrapper.get('[data-setting="unified-delay"] [role="switch"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.get('[data-testid="behavior-advanced"] details.sgroup-fold').classes()).toContain('customized')
      })

      // DnsPane mobile: CIDR & listen address inputs stack cleanly to full width on compact screens.
      iosStore.openSettings('dns')
      await flushPromises()
      expect(wrapper.get('[data-setting="dns-fake-ip-range"]').classes()).toContain('stacked')
      expect(wrapper.get('[data-setting="dns-listen"]').classes()).toContain('stacked')
    } finally {
      wrapper.unmount()
      iosStore.stop()
    }
  })

  it('configures desktop per-app/per-process split routing with running process picker, protection, and manual entry (R6)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const splitSpy = vi.spyOn(backend, 'setDesktopAppSplit')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      store.openSettings('tun')
      await flushPromises()

      expect(wrapper.find('[data-testid="desktop-app-split-section"]').exists()).toBe(true)
      await wrapper.get('[data-testid="desktop-app-split-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(splitSpy).toHaveBeenCalledWith(expect.objectContaining({ enabled: true, mode: 'exclude' }))
        expect(wrapper.find('[data-testid="desktop-app-split-picker"]').exists()).toBe(true)
      })

      // Protected processes (Billow / mihomo) are marked and disabled.
      const billowBtn = wrapper.get('[data-testid="desktop-process-Billow"]')
      expect(billowBtn.attributes('disabled')).toBeDefined()
      expect(billowBtn.text()).toContain('已保护')

      // Selecting a running process adds it to the split list.
      await wrapper.get('[data-testid="desktop-process-Firefox"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.desktop_app_split.processes).toContain('Firefox')
      })

      // Manual input validates invalid characters and adds valid process path.
      const manualInput = wrapper.get('[data-testid="desktop-app-split-manual-input"]')
      await manualInput.setValue('bad,name')
      await wrapper.get('.app-split-manual').trigger('submit')
      await flushPromises()
      expect(wrapper.get('[data-testid="desktop-app-split-manual-error"]').text()).toContain('逗号')

      await manualInput.setValue('/usr/local/bin/mytool')
      await wrapper.get('.app-split-manual').trigger('submit')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.desktop_app_split.processes).toContain('/usr/local/bin/mytool')
      })

      // Switching mode to include updates backend.
      await wrapper.get('[data-testid="desktop-app-split-mode"] [data-value="include"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.desktop_app_split.mode).toBe('include')
      })
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('shows Apple Tunnel Parameters and hides desktop-only TUN items on iOS and macOS Packet Tunnel (R6)', async () => {
    // macOS Packet Tunnel: Apple tunnel section + sandbox notice for desktop app split; no desktop TUN stack/master switch.
    const macPtBackend = createDemoBackend({ os: 'macos', packetTunnel: true })
    const macPtStore = createStore(macPtBackend)
    const macPtWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: macPtStore } },
    })
    try {
      macPtStore.start()
      await flushPromises()
      macPtStore.openSettings('tun')
      await flushPromises()

      expect(macPtWrapper.find('[data-testid="apple-tunnel-section"]').exists()).toBe(true)
      expect(macPtWrapper.find('[data-testid="open-tun-route-exclude"]').exists()).toBe(true)
      expect(macPtWrapper.find('[data-testid="tun-mtu"]').exists()).toBe(true)
      expect(macPtWrapper.find('[data-testid="open-tun-dns-hijack"]').exists()).toBe(true)
      expect(macPtWrapper.find('[data-testid="tun-stack"]').exists()).toBe(false)
      expect(macPtWrapper.find('[data-testid="tun-device"]').exists()).toBe(false)

      // MTU validates 576-9000 (0 = default 9000) in Apple tunnel mode.
      const mtuInput = macPtWrapper.get('[data-testid="tun-mtu"]')
      await mtuInput.trigger('focus')
      await mtuInput.setValue('12000')
      await mtuInput.trigger('blur')
      await flushPromises()
      expect(macPtWrapper.get('[data-testid="tun-error"]').text()).toContain('576–9000')

      // Desktop app split section clearly explains macOS Packet Tunnel sandbox limitation.
      expect(macPtWrapper.get('[data-testid="desktop-app-split-unsupported"]').text()).toContain('macOS Packet Tunnel 沙盒')
      expect(macPtWrapper.get('[data-testid="desktop-app-split-toggle"]').attributes('disabled')).toBeDefined()
    } finally {
      macPtWrapper.unmount()
      macPtStore.stop()
    }

    // iOS: shows Apple Tunnel Parameters and hides desktop split section completely.
    const iosBackend = createDemoBackend({ os: 'ios' })
    const iosStore = createStore(iosBackend)
    const iosWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: true },
      global: { provide: { [STORE]: iosStore } },
    })
    try {
      iosStore.start()
      await flushPromises()
      iosStore.openSettings('tun')
      await flushPromises()
      expect(iosWrapper.find('[data-testid="apple-tunnel-section"]').exists()).toBe(true)
      expect(iosWrapper.find('[data-testid="desktop-app-split-section"]').exists()).toBe(false)
    } finally {
      iosWrapper.unmount()
      iosStore.stop()
    }
  })

  it('shows Linux unsupported WM proxy guidance and copies env command in ProxyPane (R6)', async () => {
    const backend = createDemoBackend({
      os: 'linux',
      linuxSystemProxy: {
        desktop: 'unsupported_wm',
        wm_name: 'Hyprland',
        supported: false,
        backend: null,
        reason: '当前桌面环境未提供统一系统代理接口',
        env_command: 'export https_proxy=http://127.0.0.1:7890 http_proxy=http://127.0.0.1:7890 all_proxy=socks5://127.0.0.1:7890',
      },
    })
    const store = createStore(backend)
    const copySpy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      store.openSettings('proxy')
      await flushPromises()

      const guidance = wrapper.get('[data-testid="linux-wm-proxy-guidance"]')
      expect(guidance.text()).toContain('暂不支持自动设置系统代理')
      expect(wrapper.get('[data-testid="linux-wm-name"]').text()).toBe('Hyprland')
      expect(wrapper.get('[data-testid="linux-wm-env-command"]').text()).toContain('export https_proxy=http://127.0.0.1:7890')

      await wrapper.get('[data-testid="linux-wm-copy-env"]').trigger('click')
      expect(copySpy).toHaveBeenCalledWith(
        'export https_proxy=http://127.0.0.1:7890 http_proxy=http://127.0.0.1:7890 all_proxy=socks5://127.0.0.1:7890',
        expect.any(String),
      )
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('edits and validates DNS fallback-filter, fake-ip-range6, and proxy-server-nameserver-policy (R7)', async () => {
    const backend = createDemoBackend()
    const saveSpy = vi.spyOn(backend, 'saveSettings')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      store.openSettings('dns')
      await flushPromises()

      // Fake-IP IPv6 range rejects invalid IPv4/non-CIDR and saves valid IPv6 CIDR.
      const range6 = wrapper.get('[data-testid="dns-fake-ip-range6"]')
      await range6.trigger('focus')
      await range6.setValue('198.18.0.1/16')
      await range6.trigger('blur')
      await flushPromises()
      expect(wrapper.get('[data-testid="dns-range6-error"]').text()).toContain('格式无效')

      await range6.trigger('focus')
      await range6.setValue('fdfe:dcba:9876::1/64')
      await range6.trigger('blur')
      await vi.waitFor(() => {
        expect(saveSpy).toHaveBeenCalledWith(
          expect.objectContaining({
            dns: expect.objectContaining({ fake_ip_range6: 'fdfe:dcba:9876::1/64' }),
          }),
        )
        expect(store.busy.settings).toBeFalsy()
      })

      // Fallback filter validates IP CIDR and saves valid filter settings.
      await wrapper.get('[data-testid="open-dns-fallback-filter"]').trigger('click')
      await flushPromises()
      const ipCidrArea = document.body.querySelector<HTMLTextAreaElement>('[data-testid="fallback-filter-ipcidr"]')!
      ipCidrArea.value = 'not-a-cidr'
      ipCidrArea.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()
      document.body.querySelector<HTMLButtonElement>('[data-testid="save-fallback-filter"]')!.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="fallback-filter-error"]')?.textContent).toContain('不是有效的 IP 或网段')

      ipCidrArea.value = '240.0.0.0/4\n0.0.0.0/32'
      ipCidrArea.dispatchEvent(new Event('input', { bubbles: true }))
      const geositeArea = document.body.querySelector<HTMLTextAreaElement>('[data-testid="fallback-filter-geosite"]')!
      geositeArea.value = 'gfw'
      geositeArea.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()
      document.body.querySelector<HTMLButtonElement>('[data-testid="save-fallback-filter"]')!.click()
      await vi.waitFor(() => {
        expect(saveSpy).toHaveBeenCalledWith(
          expect.objectContaining({
            dns: expect.objectContaining({
              fallback_filter: expect.objectContaining({
                geoip: true,
                geoip_code: 'CN',
                ipcidr: ['240.0.0.0/4', '0.0.0.0/32'],
                geosite: ['gfw'],
              }),
            }),
          }),
        )
        expect(store.busy.settings).toBeFalsy()
      })

      // Proxy server nameserver policy editor saves key/value entries.
      await wrapper.get('[data-testid="open-dns-proxy-nameserver-policy"]').trigger('click')
      await flushPromises()
      const keyInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-pattern-input"]')!
      const valInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-servers-input"]')!
      keyInput.value = '+.airport.example'
      keyInput.dispatchEvent(new Event('input', { bubbles: true }))
      valInput.value = '223.5.5.5, 119.29.29.29'
      valInput.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()
      document.body.querySelector<HTMLButtonElement>('[data-testid="add-policy-btn"]')!.click()
      await flushPromises()
      document.body.querySelector<HTMLButtonElement>('[data-testid="save-dns-proxy-policy"]')!.click()
      await vi.waitFor(() => {
        expect(saveSpy).toHaveBeenCalledWith(
          expect.objectContaining({
            dns: expect.objectContaining({
              proxy_server_nameserver_policy: { '+.airport.example': ['223.5.5.5', '119.29.29.29'] },
            }),
          }),
        )
      })
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('gates Tailscale behind an opt-in General -> Features toggle, redirects search when off, confirms deactivation, and provides a 2-level workspace when enabled (R6, R7, R8)', async () => {
    const backend = createDemoBackend({ os: 'macos' })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()

      // Default off: Tailscale category is hidden, and General -> Features shows the toggle off.
      expect(store.tailscaleFeatureEnabled.value).toBe(false)
      expect(wrapper.find('[data-testid="open-tailscale"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="tailscale-feature-toggle"]').attributes('aria-checked')).toBe('false')

      // Searching MagicDNS / Tailscale while disabled redirects to and flashes the tailscale-feature switch with guidance.
      await wrapper.get('[data-testid="settings-search"]').setValue('MagicDNS')
      await wrapper.get('[data-result="tailscale-routing"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(store.settingsTab.value).toBe('general')
      expect(wrapper.get('[data-setting="tailscale-feature"]').classes()).toContain('srow-flash')
      expect(store.toasts.value.some((toast) => toast.text.includes('Tailscale'))).toBe(true)

      // Enable Tailscale toggle -> its tab appears immediately.
      await wrapper.get('[data-testid="tailscale-feature-toggle"]').trigger('click')
      await flushPromises()
      expect(store.tailscaleFeatureEnabled.value).toBe(true)
      expect(wrapper.find('[data-testid="open-tailscale"]').exists()).toBe(true)

      // Network & DNS keeps its two pages.
      await wrapper.get('[data-testid="open-network"]').trigger('click')
      await flushPromises()
      const subtabs = wrapper.findAll('[data-testid="settings-subtabs"] [role="tab"]')
      expect(subtabs.map((el) => el.attributes('data-subtab'))).toEqual(['network', 'dns'])
      expect(wrapper.find('[data-testid="pane-status-tailscale"]').exists()).toBe(false)

      // Lightweight entry in NetworkPane jumps to the Tailscale category: category → workspace, no sub-tab strip.
      await wrapper.get('[data-testid="open-tailscale-pane"]').trigger('click')
      await flushPromises()
      expect(store.settingsTab.value).toBe('tailscale')
      expect(wrapper.get('[data-testid="open-tailscale"]').attributes('aria-current')).toBe('page')
      expect(wrapper.find('[data-testid="settings-subtabs"]').exists()).toBe(false)
      expect(wrapper.find('[data-pane="tailscale"] [data-testid="tailscale-workspace"]').exists()).toBe(true)

      // Applying coexistence bypass updates the category pill to 共存中.
      await store.saveSettings({
        system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: 'network' },
      })
      await flushPromises()
      expect(wrapper.get('[data-testid="pane-status-tailscale"]').text()).toBe('共存中')

      // Adding an un-overlaid Tailscale node does not falsely flag 规则冲突; enabling overlay does.
      await store.setCustomNodesOverlay(false)
      await store.importCustomNodes('name: Office\ntype: tailscale\nhostname: billow\nauth-key: tskey-office\nudp: true')
      await flushPromises()
      expect(wrapper.get('[data-testid="pane-status-tailscale"]').text()).toBe('共存中')
      await store.setCustomNodesOverlay(true)
      await flushPromises()
      expect(wrapper.get('[data-testid="pane-status-tailscale"]').text()).toBe('规则冲突')
      // On non-coexistence-editable packet_tunnel builds, the pill shows the real node stage instead of 已配置.
      store.snapshot.value = { ...store.snapshot.value, packet_tunnel: true }
      await flushPromises()
      expect(wrapper.get('[data-testid="pane-status-tailscale"]').text()).not.toBe('规则冲突')
      expect(wrapper.get('[data-testid="pane-status-tailscale"]').text()).not.toBe('已配置')
      store.snapshot.value = { ...store.snapshot.value, packet_tunnel: false }
      await flushPromises()

      // Searching Tailscale / MagicDNS while enabled lands on the Tailscale category and flashes the row.
      for (const [term, id] of [['MagicDNS', 'tailscale-routing'], ['Tailscale', 'tailscale']] as const) {
        await wrapper.get('[data-testid="open-general"]').trigger('click')
        await flushPromises()
        await wrapper.get('[data-testid="settings-search"]').setValue(term)
        await wrapper.get(`[data-result="${id}"]`).trigger('click')
        await new Promise((resolve) => requestAnimationFrame(resolve))
        await flushPromises()
        expect(store.settingsTab.value).toBe('tailscale')
        expect(wrapper.get('[data-testid="open-tailscale"]').attributes('aria-current')).toBe('page')
        expect(wrapper.get(`[data-setting="${id}"]`).classes()).toContain('srow-flash')
      }

      // Searching 共存 jumps to the Tailscale category and switches directly to coexistence mode.
      await wrapper.get('[data-testid="open-general"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="settings-search"]').setValue('共存')
      await wrapper.get('[data-result="tailscale-coexistence"]').trigger('click')
      await new Promise((resolve) => requestAnimationFrame(resolve))
      await flushPromises()
      expect(store.settingsTab.value).toBe('tailscale')
      expect(wrapper.find('[data-testid="tailscale-coexistence-section"]').exists()).toBe(true)

      // Turning Tailscale off with active config asks for confirmation, then disables active nodes/bypass while keeping local node data.
      await wrapper.get('[data-testid="open-general"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="tailscale-feature-toggle"]').trigger('click')
      await flushPromises()
      const confirmBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="confirm-disable-tailscale"]')
      expect(confirmBtn).not.toBeNull()
      confirmBtn!.click()
      await vi.waitFor(() => {
        expect(store.tailscaleFeatureEnabled.value).toBe(false)
        expect(store.busy['tailscale:feature']).toBeFalsy()
        expect(store.snapshot.value.settings.system_proxy.tailscale_bypass || '').toBe('')
        expect(store.snapshot.value.custom_nodes.nodes.every((n) => n.protocol !== 'tailscale' || !n.enabled)).toBe(true)
      })
      await flushPromises()
      expect(wrapper.find('[data-testid="open-tailscale"]').exists()).toBe(false)
      expect(store.snapshot.value.custom_nodes.nodes.filter((n) => n.protocol === 'tailscale')).toHaveLength(1)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('shows a failed settings save next to the pane and clears it after the next successful save (R9)', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('network')
      await flushPromises()
      expect(wrapper.find('[data-testid="settings-save-error"]').exists()).toBe(false)

      const original = backend.saveSettings.bind(backend)
      backend.saveSettings = async () => {
        throw new Error('端口 7890 已被占用')
      }
      const failed = store.saveSettings({ allow_lan: true })
      expect(store.busy.settings).toBe(true)
      await failed
      await flushPromises()
      expect(store.busy.settings).toBeFalsy()
      const error = wrapper.get('[data-testid="settings-save-error"]')
      expect(error.attributes('role')).toBe('alert')
      expect(error.text()).toContain('端口 7890 已被占用')

      backend.saveSettings = original
      await store.saveSettings({ allow_lan: false })
      await flushPromises()
      expect(wrapper.find('[data-testid="settings-save-error"]').exists()).toBe(false)

      backend.saveSettings = async () => {
        throw new Error('写入失败')
      }
      await store.saveSettings({ allow_lan: true })
      await flushPromises()
      await wrapper.get('[data-testid="settings-save-error-dismiss"]').trigger('click')
      expect(wrapper.find('[data-testid="settings-save-error"]').exists()).toBe(false)
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('settings save failures show inline only while Settings is open; elsewhere they toast and never leave a stale alert (R9)', async () => {
    const backend = createDemoBackend()
    const store = createStore(backend)
    const original = backend.saveSettings.bind(backend)
    const errorToasts = () => store.toasts.value.filter((item) => item.tone === 'error').map((item) => item.text)
    let wrapper = mount(SettingsView, { props: { compact: false }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      store.openSettings('network')
      await flushPromises()

      // Inside Settings: thrown failure -> inline alert, no duplicate error toast.
      backend.saveSettings = async () => {
        throw new Error('端口 7890 已被占用')
      }
      await store.saveSettings({ allow_lan: true }, { quiet: true })
      await flushPromises()
      expect(wrapper.get('[data-testid="settings-save-error"]').text()).toContain('端口 7890 已被占用')
      expect(errorToasts()).toEqual([])

      // Inside Settings: rejected input -> inline alert, no duplicate error toast.
      backend.saveSettings = async (settings) => ({ ...(await original(settings)), input_error: '端口无效' })
      await store.saveSettings({ allow_lan: true })
      await flushPromises()
      expect(wrapper.get('[data-testid="settings-save-error"]').text()).toContain('端口无效')
      expect(errorToasts()).toEqual([])

      // Leaving Settings clears the alert; a quiet save failing elsewhere toasts instead.
      wrapper.unmount()
      expect(store.settingsSaveError.value).toBeNull()
      backend.saveSettings = async () => {
        throw new Error('写入失败')
      }
      await store.saveSettings({ allow_lan: false }, { quiet: true })
      await flushPromises()
      expect(errorToasts()).toContain('写入失败')
      expect(store.settingsSaveError.value).toBeNull()

      // Reopening Settings does not show a stale alert for that outside failure.
      wrapper = mount(SettingsView, { props: { compact: false }, global: { provide: { [STORE]: store } } })
      await flushPromises()
      expect(wrapper.find('[data-testid="settings-save-error"]').exists()).toBe(false)
    } finally {
      backend.saveSettings = original
      wrapper.unmount()
      store.stop()
    }
  })

  it('keeps the desktop category bar single-row horizontally scrollable with overflow edge indicators (R2)', async () => {
    const css = readFileSync(join(process.cwd(), 'src/styles/views/settings.css'), 'utf8')
    expect(css).not.toMatch(/\.settings-(nav-bar|subtabs)\s*\{[^}]*(flex-wrap:\s*wrap|display:\s*grid);/s)
    const tabs = readFileSync(join(process.cwd(), 'src/components/ScrollTabs.vue'), 'utf8')
    expect(tabs).toMatch(/\.scroll-tabs-strip\s*\{[^}]*flex-wrap:\s*nowrap;[^}]*overflow-x:\s*auto;/s)
    expect(tabs).toMatch(/\.scroll-tabs-strip > :slotted\(\*\)\s*\{[^}]*flex:\s*0 0 auto;[^}]*white-space:\s*nowrap;/s)

    // Transitioning from compact -> desktop attaches ResizeObserver to navEl and refreshes overflow indicators.
    const observed: Element[] = []
    const resizeCallbacks: Array<() => void> = []
    const OrigResizeObserver = globalThis.ResizeObserver
    globalThis.ResizeObserver = class MockResizeObserver {
      private cb: ResizeObserverCallback
      constructor(cb: ResizeObserverCallback) {
        this.cb = cb
        resizeCallbacks.push(() => this.cb([], this as unknown as ResizeObserver))
      }
      observe(target: Element) {
        observed.push(target)
      }
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver

    const backend = createDemoBackend()
    const store = createStore(backend)
    const wrapper = mount(SettingsView, { props: { compact: true }, global: { provide: { [STORE]: store } } })
    try {
      store.start()
      await flushPromises()
      expect(wrapper.find('.settings-nav-bar').exists()).toBe(false)
      expect(observed).toHaveLength(0)

      await wrapper.setProps({ compact: false })
      await flushPromises()
      const nav = wrapper.get('.settings-nav-bar').element as HTMLElement
      expect(observed).toContain(nav)

      Object.defineProperty(nav, 'scrollWidth', { configurable: true, value: 640 })
      Object.defineProperty(nav, 'clientWidth', { configurable: true, value: 420 })
      Object.defineProperty(nav, 'scrollLeft', { configurable: true, writable: true, value: 0 })
      expect(resizeCallbacks.length).toBeGreaterThan(0)
      resizeCallbacks.forEach((cb) => cb())
      await flushPromises()
      expect(wrapper.get('.scroll-tabs').classes()).toContain('overflow-right')
    } finally {
      globalThis.ResizeObserver = OrigResizeObserver
      wrapper.unmount()
      store.stop()
    }
  })
})
