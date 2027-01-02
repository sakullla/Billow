import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { computed, ref } from 'vue'
import { createDemoBackend } from '../lib/demo'
import { SETTINGS_INDEX } from '../lib/settings/catalog'
import { classifySettingsEffect } from '../lib/settings/save'
import { createStore, STORE } from '../lib/store'
import { emptyKernelSettings } from '../lib/types'
import { WEB_SESSION, type WebSessionContext } from '../lib/webSession'
import SettingsView from './SettingsView.vue'

afterEach(() => {
  document.body.innerHTML = ''
  localStorage.clear()
})

describe('settings after the site-wide reduction (2026-12-28, R7)', () => {

  it('finds, opens and highlights every one of the 127 indexed settings from search on some platform', async () => {
    expect(SETTINGS_INDEX).toHaveLength(127)
    const reached = new Set<string>()
    for (const [name, options, compact] of [
      ['Windows', { os: 'windows' }, false],
      ['macOS', { os: 'macos' }, false],
      ['Linux', { os: 'linux' }, false],
      ['iOS', { os: 'ios' }, true],
      ['Android', { platform: 'android' }, true],
    ] as const) {
      const store = createStore(createDemoBackend(options as Parameters<typeof createDemoBackend>[0]))
      const wrapper = mount(SettingsView, { attachTo: document.body, props: { compact }, global: { provide: { [STORE]: store, openShortcuts: vi.fn() } } })
      try {
        store.start()
        await flushPromises()
        // Collecting memory is offered at the debug log level only.
        if (name === 'Linux') await store.saveSettings({ log_level: 'debug' })
        for (const entry of SETTINGS_INDEX) {
          store.settingsTab.value = compact ? 'home' : 'general'
          await flushPromises()
          await wrapper.get('[data-testid="settings-search"]').setValue(entry.title())
          const result = wrapper.find(`[data-result="${entry.id}"]`)
          if (!result.exists()) continue
          document.querySelectorAll('.srow-flash').forEach((row) => row.classList.remove('srow-flash'))
          await result.trigger('click')
          if (entry.opensNetworkCheck) {
            expect(store.networkCheck.value?.tab, entry.id).toBe(entry.opensNetworkCheck)
            store.networkCheck.value = null
            reached.add(entry.id)
            continue
          }
          await flushPromises()
          await new Promise((resolve) => requestAnimationFrame(resolve))
          await flushPromises()
          const row = wrapper.find('.srow-flash')
          expect(row.exists(), `${name}: ${entry.id}`).toBe(true)
          // A row waiting for another switch points at that switch; Mihomo has no device list, so its page stands in.
          expect([entry.id, entry.requires?.setting, ...(entry.id === 'tailscale-peers' ? ['tailscale'] : [])], `${name}: ${entry.id}`).toContain(row.attributes('data-setting'))
          for (let fold = row.element.closest('details'); fold; fold = fold.parentElement?.closest('details') ?? null) {
            expect(fold.open, `${name}: ${entry.id}`).toBe(true)
          }
          reached.add(entry.id)
        }
      } finally {
        wrapper.unmount()
        store.stop()
      }
    }
    expect(SETTINGS_INDEX.map((entry) => entry.id).filter((id) => !reached.has(id))).toEqual([])
  }, 60_000)
})

describe('SettingsView & panes (T7)', () => {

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
      await macWrapper.get('[data-testid="settings-search"]').setValue('')
      await macWrapper.get('[data-testid="open-tun"]').trigger('click')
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
      expect(wrapper.find('[data-testid="wifi-scene-add-current"]').exists()).toBe(false)
      await wrapper.get('[data-testid="wifi-ssid-input"]').setValue('Home-5G')
      expect(wrapper.get('[data-testid="wifi-ssid-add"]').attributes('disabled')).toBeDefined()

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

      // Turning off collapses back to single row and shows saved rule count badge.
      await wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="wifi-scene-ssids"]').exists()).toBe(false)
      expect(wrapper.get('[data-testid="wifi-scene-row"]').text()).toContain('已保存 1 条规则')

      // Enable allow_lan and open LAN proxy QR code modal on the same page.
      await wrapper.get('[data-setting="allow-lan"] [role="switch"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="lan-qr-open"]').exists()).toBe(true)
      })
      const accessRow = wrapper.get('[data-testid="open-lan-access"]')
      expect(accessRow.get('.srow-desc').text()).toContain('无需密码')
      const copyLink = vi.spyOn(store, 'copyText').mockResolvedValue(true)
      await wrapper.get('[data-testid="lan-qr-open"]').trigger('click')
      await vi.waitFor(() => {
        expect(document.body.querySelector('[data-testid="lan-qr-modal"]')).not.toBeNull()
        expect(document.body.querySelector('[data-testid="lan-qr-svg"] svg')).not.toBeNull()
      })
      expect(document.body.querySelector('[data-testid="lan-qr-uri"]')?.textContent).toMatch(/^http:\/\/.+:\d+$/)
      document.body.querySelector<HTMLButtonElement>('[data-testid="lan-qr-copy"]')!.click()
      expect(copyLink).toHaveBeenCalledWith(document.body.querySelector('[data-testid="lan-qr-uri"]')!.textContent, expect.any(String))

      // Switch QR scheme to SOCKS5 and confirm URI updates.
      document.body.querySelector<HTMLElement>('[data-testid="lan-qr-scheme"] [data-value="socks5"]')?.click()
      await vi.waitFor(() => {
        expect(document.body.querySelector('[data-testid="lan-qr-uri"]')?.textContent).toMatch(/^socks5:\/\/.+:\d+$/)
      })
    } finally {
      wrapper.unmount()
      store.stop()
    }

    // iOS: collapsed when off; once enabled, hides desktop/Android action toggle and displays On Demand note.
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
      expect(iosWrapper.get('[data-testid="wifi-scene-ios-note"]').text()).toContain('断开 VPN，离开后自动恢复')
    } finally {
      iosWrapper.unmount()
      iosStore.stop()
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
      // What a safety switch still lets through stays spelled out, once.
      expect(wrapper.get('[data-testid="kill-switch-lan-setting"]').text()).toContain('阻断期间仍可访问打印机、NAS 等局域网设备')
      expect(row.text()).not.toContain('打印机')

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

  it('enforces R12 external controller LAN secret validation and copies Zashboard link in KernelPane', async () => {
    const backend = createDemoBackend({ os: 'macos' })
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
      await wrapper.get('[data-testid="open-kernel"]').trigger('click')
      await flushPromises()

      // Default off.
      expect(wrapper.find('[data-testid="external-controller-editor"]').exists()).toBe(false)
      await wrapper.get('[data-testid="external-controller-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="external-controller-editor"]').exists()).toBe(true)
        expect(store.busy.settings).toBeFalsy()
      })

      // Switching to 0.0.0.0 without Secret shows LAN warning and blocks saving with empty secret.
      await wrapper.get('[data-testid="external-controller-bind"] [data-value="0.0.0.0"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="external-controller-lan-warning"]').exists()).toBe(true)
      await wrapper.get('[data-testid="external-controller-save"]').trigger('click')
      await flushPromises()
      expect(wrapper.get('[data-testid="external-controller-error"]').text()).toContain('Secret')

      // Generate secret, save, and copy Zashboard quick-connect link.
      await wrapper.get('[data-testid="external-controller-generate-secret"]').trigger('click')
      await wrapper.get('[data-testid="external-controller-save"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.external_controller?.bind).toBe('0.0.0.0')
        expect(store.snapshot.value.settings.external_controller?.secret.length).toBeGreaterThan(0)
      })

      await wrapper.get('[data-testid="external-controller-copy-zashboard"]').trigger('click')
      expect(copySpy).toHaveBeenCalledWith(expect.stringContaining('board.zash.run.place'), expect.any(String))
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })
})

describe('T9 settings integration, platform/kernel gating & R1–R12 workflows', () => {
  it('enforces platform and dual-kernel visibility gating and default-off active capabilities (R1, R2, R5, R8, R9, R11)', async () => {
    // macOS + Mihomo: Windows-only settings hidden; Rust-only items clearly marked; active capabilities default OFF.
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

      // Active capabilities default OFF.
      expect(macStore.snapshot.value.settings.persistent_kill_switch).toBeFalsy()
      expect(macStore.snapshot.value.settings.wsl_proxy?.enabled).toBeFalsy()
      expect(macStore.lanGuard.value.settings.enabled).toBe(false)
      expect(macStore.exitGuard.value.config.enabled).toBe(false)
      expect(macStore.mcpStatus.value.httpEnabled).toBe(false)
      expect(macStore.mcpStatus.value.permissionTier).toBe('readonly')

      // NetworkPane: Custom Inbounds & WSL 2 moved to DeveloperPane; LAN Guard stays hidden until allow_lan / LAN inbound / enabled.
      macStore.settingsTab.value = 'network'
      await flushPromises()
      expect(macWrapper.find('[data-testid="wsl-proxy-section"]').exists()).toBe(false)
      expect(macWrapper.find('[data-testid="custom-inbounds-section"]').exists()).toBe(false)
      expect(macWrapper.find('[data-testid="lan-guard-section"]').exists()).toBe(false)

      // DeveloperPane: MCP, CLI Shims & Custom Inbounds visible on macOS; WSL 2 hidden on macOS.
      macStore.settingsTab.value = 'developer'
      await flushPromises()
      expect(macWrapper.find('[data-testid="wsl-proxy-section"]').exists()).toBe(false)
      expect(macWrapper.find('[data-testid="custom-inbounds-section"]').exists()).toBe(true)
      expect(macWrapper.find('[data-testid="cli-shims-section"]').exists()).toBe(true)
      expect(macWrapper.find('[data-testid="mcp-server-section"]').exists()).toBe(true)

      // GeneralPane: removed redundant bottom developer fold.
      macStore.settingsTab.value = 'general'
      await flushPromises()
      expect(macWrapper.find('[data-testid="general-dev-tools"]').exists()).toBe(false)

      // NodesPane: single-row Exit Guard summary entry instead of duplicate full panel.
      macStore.settingsTab.value = 'nodes'
      await flushPromises()
      expect(macWrapper.find('[data-testid="nodes-exit-guard-entry"]').exists()).toBe(true)
      expect(macWrapper.find('[data-testid="exit-guard-panel"]').exists()).toBe(false)

      // TunPane: legacy DesktopAppSplit removed; single unified app-routing entry; Windows persistent WFP & emergency unlock hidden on macOS.
      macStore.settingsTab.value = 'tun'
      await flushPromises()
      expect(macWrapper.find('[data-testid="desktop-app-split-row"]').exists()).toBe(false)
      expect(macWrapper.find('[data-testid="persistent-kill-switch-row"]').exists()).toBe(false)
      expect(macWrapper.find('[data-testid="emergency-unlock-all-row"]').exists()).toBe(false)
      expect(macWrapper.find('[data-testid="open-app-rules-page"]').exists()).toBe(true)
      expect(macWrapper.get('[data-testid="tun-auto-exclude-vpn-row"]').text()).toContain('Rust 专属')
      const mihomoAutoExclude = macWrapper.get('[data-testid="tun-auto-exclude-vpn"]')
      expect(mihomoAutoExclude.attributes('disabled')).toBeDefined()
      await mihomoAutoExclude.trigger('click')
      await flushPromises()
      expect(macStore.snapshot.value.settings.tun.auto_exclude_vpn).toBeFalsy()

      // DnsPane: Windows NRPT hidden on macOS; 853/Fail-Closed disabled on Mihomo (no false-on); IPv6 block is degraded & still usable.
      macStore.settingsTab.value = 'dns'
      await flushPromises()
      expect(macWrapper.find('[data-testid="dns-sync-nrpt-row"]').exists()).toBe(false)
      expect(macWrapper.get('[data-testid="dns-intercept-853-row"]').text()).toContain('Rust 专属')
      expect(macWrapper.get('[data-testid="dns-fail-closed-row"]').text()).toContain('Rust 专属')
      expect(macWrapper.get('[data-testid="dns-intercept-853"]').attributes('disabled')).toBeDefined()
      expect(macWrapper.get('[data-testid="dns-fail-closed"]').attributes('disabled')).toBeDefined()
      await macWrapper.get('[data-testid="dns-intercept-853"]').trigger('click')
      await macWrapper.get('[data-testid="dns-fail-closed"]').trigger('click')
      await flushPromises()
      expect(macStore.snapshot.value.settings.dns.intercept_dot_doq_853).toBeFalsy()
      expect(macStore.snapshot.value.settings.dns.fail_closed).toBeFalsy()

      const mihomoIpv6Row = macWrapper.get('[data-testid="dns-block-ipv6-row"]')
      expect(mihomoIpv6Row.text()).not.toContain('Rust 专属')
      expect(mihomoIpv6Row.text()).toContain('降级生效')
      expect(macWrapper.get('[data-testid="dns-block-ipv6"]').attributes('disabled')).toBeUndefined()
      await macWrapper.get('[data-testid="dns-block-ipv6"]').trigger('click')
      await vi.waitFor(() => {
        expect(macStore.snapshot.value.settings.dns.block_ipv6).toBe(true)
      })
    } finally {
      macWrapper.unmount()
      macStore.stop()
    }

    // Windows + Mihomo: NRPT is disabled (no false-on), while IPv6 block stays usable with Windows WFP degraded copy.
    const winMihomoStore = createStore(createDemoBackend({ os: 'windows', smart: false }))
    const winMihomoWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: winMihomoStore } },
    })
    try {
      winMihomoStore.start()
      await flushPromises()
      winMihomoStore.settingsTab.value = 'dns'
      await flushPromises()
      expect(winMihomoWrapper.get('[data-testid="dns-sync-nrpt-row"]').text()).toContain('Rust 专属')
      expect(winMihomoWrapper.get('[data-testid="dns-sync-nrpt"]').attributes('disabled')).toBeDefined()
      await winMihomoWrapper.get('[data-testid="dns-sync-nrpt"]').trigger('click')
      await flushPromises()
      expect(winMihomoStore.snapshot.value.settings.dns.sync_nrpt).toBeFalsy()
      expect(winMihomoWrapper.get('[data-testid="dns-block-ipv6-row"]').text()).toContain('Windows WFP')
    } finally {
      winMihomoWrapper.unmount()
      winMihomoStore.stop()
    }

    // Windows + Rust: all Windows-only items visible and no Rust-only degradation badge.
    const winBackend = createDemoBackend({ os: 'windows', smart: true })
    const winStore = createStore(winBackend)
    const winWrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: winStore } },
    })
    try {
      winStore.start()
      await flushPromises()

      winStore.settingsTab.value = 'developer'
      await flushPromises()
      expect(winWrapper.find('[data-testid="wsl-proxy-section"]').exists()).toBe(true)

      winStore.settingsTab.value = 'tun'
      await flushPromises()
      expect(winWrapper.find('[data-testid="persistent-kill-switch-row"]').exists()).toBe(true)
      // Emergency unlock stays hidden in main TUN flow while persistent lock is off and no WFP filter is active.
      expect(winWrapper.find('[data-testid="emergency-unlock-all-row"]').exists()).toBe(false)
      // Searching / focusing emergency-unlock-all always reveals the fallback row.
      winStore.settingsFocus.value = 'emergency-unlock-all'
      await flushPromises()
      expect(winWrapper.find('[data-testid="emergency-unlock-all-row"]').exists()).toBe(true)
      expect(winWrapper.get('[data-testid="tun-auto-exclude-vpn-row"]').text()).not.toContain('Rust 专属')

      winStore.settingsTab.value = 'dns'
      await flushPromises()
      expect(winWrapper.find('[data-testid="dns-sync-nrpt-row"]').exists()).toBe(true)
      expect(winWrapper.get('[data-testid="dns-sync-nrpt-row"]').text()).not.toContain('Rust 专属')
      expect(winWrapper.get('[data-testid="dns-block-ipv6-row"]').text()).toContain('三层')
    } finally {
      winWrapper.unmount()
      winStore.stop()
    }
  })

  it('manages custom local inbounds & WSL 2 in DeveloperPane and LAN exposure guard & per-item scene context in NetworkPane (R4, R5, R7)', async () => {
    const backend = createDemoBackend({ os: 'windows', smart: true })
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
      store.settingsTab.value = 'developer'
      await flushPromises()

      // Custom Local Inbounds: port conflict validation & valid creation.
      await wrapper.get('[data-testid="custom-inbound-add"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLInputElement>('[data-testid="custom-inbound-name"]')!.value = 'AI-Dev'
      document.body.querySelector<HTMLInputElement>('[data-testid="custom-inbound-name"]')!.dispatchEvent(new Event('input', { bubbles: true }))
      const portEl = document.body.querySelector<HTMLInputElement>('[data-testid="custom-inbound-port"]')!
      portEl.value = '7890'
      portEl.dispatchEvent(new Event('input', { bubbles: true }))
      document.body.querySelector<HTMLElement>('[data-testid="custom-inbound-save"]')!.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="custom-inbound-error"]')?.textContent).toContain('混合端口冲突')

      portEl.value = '7892'
      portEl.dispatchEvent(new Event('input', { bubbles: true }))
      document.body.querySelector<HTMLElement>('[data-testid="custom-inbound-save"]')!.click()
      await vi.waitFor(() => {
        expect(wrapper.findAll('[data-testid="custom-inbound-item"]')).toHaveLength(1)
      })
      expect(wrapper.get('[data-testid="custom-inbound-item"]').text()).toContain('AI-Dev')

      // WSL 2 Proxy Channel: enable and copy Shell export command.
      await wrapper.get('[data-testid="wsl-proxy-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="wsl-copy-env"]').exists()).toBe(true)
      })
      await wrapper.get('[data-testid="wsl-copy-env"]').trigger('click')
      expect(copySpy).toHaveBeenCalledWith(expect.stringContaining('socks5h://'), expect.any(String))

      // NetworkPane: LAN Exposure Guard appears on demand when allow_lan is enabled.
      store.settingsTab.value = 'network'
      await flushPromises()
      expect(wrapper.find('[data-testid="lan-guard-section"]').exists()).toBe(false)
      await wrapper.get('[data-setting="allow-lan"] [role="switch"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="lan-guard-section"]').exists()).toBe(true)
      })

      // LAN Exposure Guard: enable, switch policy to trusted_only without altering allow_lan, and click a single context chip.
      const savedAllowLanBefore = store.snapshot.value.settings.allow_lan
      await wrapper.get('[data-testid="lan-guard-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="lan-guard-policy-row"]').exists()).toBe(true)
      })
      await wrapper.get('[data-testid="lan-guard-policy"] [data-value="trusted_only"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.lanGuard.value.status.narrowed).toBe(true)
      })
      expect(store.snapshot.value.settings.allow_lan).toBe(savedAllowLanBefore)

      await wrapper.get('[data-testid="lan-guard-trusted-open"]').trigger('click')
      await vi.waitFor(() => {
        expect(document.body.querySelector('[data-testid="lan-guard-trusted-dialog"]')).not.toBeNull()
        expect(document.body.querySelectorAll('[data-testid="lan-guard-ctx-chip"]').length).toBeGreaterThan(0)
      })
      const lgDialog = document.body.querySelector('[data-testid="lan-guard-trusted-dialog"]')!
      // Zero native checkboxes (Windows private/domain uses Toggle).
      expect(lgDialog.querySelectorAll('input[type="checkbox"]')).toHaveLength(0)
      expect(lgDialog.querySelector('[data-testid="lan-guard-win-private"]')?.getAttribute('role')).toBe('switch')
      // Clicking ONLY the gateway chip fills gateways textarea without polluting ssids/cidrs/interfaces/dns.
      const gwChip = lgDialog.querySelector<HTMLElement>('[data-testid="lan-guard-ctx-chip"][data-ctx-field="gateways"]')!
      gwChip.click()
      await flushPromises()
      expect(lgDialog.querySelector<HTMLTextAreaElement>('[data-testid="lan-guard-gateways"]')!.value).toContain('192.168.10.1')
      expect(lgDialog.querySelector<HTMLTextAreaElement>('[data-testid="lan-guard-ssids"]')!.value).toBe('')
      expect(lgDialog.querySelector<HTMLTextAreaElement>('[data-testid="lan-guard-cidrs"]')!.value).toBe('')
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')!.click()
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="discard-edits"]')?.click()
      await flushPromises()

      // Multi-condition network scene: enable, open editor, click single gateway chip without polluting other fields.
      await wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
      await flushPromises()
      expect(wrapper.get('[data-testid="wifi-live-context"]').text()).toContain('192.168.10.1')
      await wrapper.get('[data-testid="wifi-scene-rule-add"]').trigger('click')
      await flushPromises()
      expect(document.body.querySelector('[data-testid="scene-rule-live-context"]')?.textContent).toContain('192.168.10.1')
      const sceneGwChip = document.body.querySelector<HTMLElement>('[data-testid="scene-ctx-chip"][data-ctx-kind="ipv4_gateway"]')!
      sceneGwChip.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="scene-rule-values"]')?.textContent).toContain('192.168.10.1')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('supports Windows persistent WFP Kill Switch confirmation, offline LAN whitelist, emergency unlock-all, DNS, Nodes jump and DeveloperPane workflows (R2, R4, R7, R8)', async () => {
    const backend = createDemoBackend({ os: 'windows', smart: true })
    const store = createStore(backend)
    const syncSpy = vi.spyOn(backend, 'runCliShimSync')
    const doctorSpy = vi.spyOn(backend, 'runCliShimDoctor')
    const copySpy = vi.spyOn(store, 'copyText').mockResolvedValue(true)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()

      // TunPane: persistent WFP Kill Switch confirm -> reveals offline LAN whitelist & emergency unlock -> unlock report stays visible.
      store.settingsTab.value = 'tun'
      await flushPromises()
      expect(wrapper.find('[data-testid="kill-switch-offline-lan-row"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="emergency-unlock-all-row"]').exists()).toBe(false)

      await wrapper.get('[data-testid="persistent-kill-switch-toggle"]').trigger('click')
      await flushPromises()
      expect(document.body.querySelector('[data-testid="persistent-kill-switch-confirm"]')).not.toBeNull()
      document.body.querySelector<HTMLElement>('[data-testid="persistent-kill-switch-confirm-enable"]')!.click()
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.persistent_kill_switch).toBe(true)
        expect(wrapper.find('[data-testid="kill-switch-offline-lan-row"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="emergency-unlock-all-row"]').exists()).toBe(true)
      })

      await wrapper.get('[data-testid="kill-switch-offline-lan-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.kill_switch_offline_lan_whitelist).toBe(true)
      })

      await wrapper.get('[data-testid="emergency-unlock-all-btn"]').trigger('click')
      await flushPromises()
      expect(document.body.querySelector('[data-testid="emergency-unlock-confirm"]')).not.toBeNull()
      document.body.querySelector<HTMLElement>('[data-testid="emergency-unlock-confirm-btn"]')!.click()
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="emergency-unlock-report"]').exists()).toBe(true)
        expect(store.snapshot.value.settings.persistent_kill_switch).toBe(false)
      })

      // DnsPane: toggle NRPT, 853, Fail-Closed, IPv6 block sequentially as each save completes.
      store.settingsTab.value = 'dns'
      await flushPromises()
      await wrapper.get('[data-testid="dns-sync-nrpt"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.dns.sync_nrpt).toBe(true)
        expect(store.busy.settings).toBeFalsy()
      })
      await wrapper.get('[data-testid="dns-intercept-853"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.dns.intercept_dot_doq_853).toBe(true)
        expect(store.busy.settings).toBeFalsy()
      })
      await wrapper.get('[data-testid="dns-fail-closed"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.dns.fail_closed).toBe(true)
        expect(store.busy.settings).toBeFalsy()
      })
      await wrapper.get('[data-testid="dns-block-ipv6"]').trigger('click')
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.dns.block_ipv6).toBe(true)
        expect(store.busy.settings).toBeFalsy()
      })

      // NodesPane: Exit Guard is a single summary row jumping to Diagnostics (no duplicate embedded panel).
      store.settingsTab.value = 'nodes'
      await flushPromises()
      expect(wrapper.find('[data-testid="nodes-exit-guard-entry"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="exit-guard-panel"]').exists()).toBe(false)
      await wrapper.get('[data-testid="nodes-exit-guard-entry"]').trigger('click')
      await flushPromises()
      expect(store.page.value).toBe('diagnostics')

      // DeveloperPane: CLI Shims default collapsed -> enabling reveals sync/doctor buttons & collapsible discover bar.
      store.go('settings')
      store.settingsTab.value = 'developer'
      await flushPromises()
      expect(wrapper.find('[data-testid="cli-shims-discover"]').exists()).toBe(false)
      await wrapper.get('[data-testid="cli-shims-path-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="cli-shim-sync"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="cli-shim-doctor"]').exists()).toBe(true)
      })

      // In-UI CLI shim sync & doctor produce structured feedback.
      await wrapper.get('[data-testid="cli-shim-sync"]').trigger('click')
      await vi.waitFor(() => {
        expect(syncSpy).toHaveBeenCalledTimes(1)
        expect(wrapper.find('[data-testid="cli-shim-sync-result"]').exists()).toBe(true)
      })
      await wrapper.get('[data-testid="cli-shim-doctor"]').trigger('click')
      await vi.waitFor(() => {
        expect(doctorSpy).toHaveBeenCalledTimes(1)
        expect(wrapper.find('[data-testid="cli-shim-doctor-result"]').exists()).toBe(true)
      })

      // Popular CLI recommendation strip can be toggled closed and reopened, and quick-adds claude.
      expect(wrapper.find('[data-testid="cli-shims-discover"]').exists()).toBe(true)
      await wrapper.get('[data-testid="cli-shims-discover-toggle"]').trigger('click')
      await flushPromises()
      expect(wrapper.find('[data-testid="cli-shims-discover"]').exists()).toBe(false)
      await wrapper.get('[data-testid="cli-shims-discover-toggle"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="cli-shim-quick-claude"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="cli-shim-item"][data-shim-name="claude"]').exists()).toBe(true)
      })
      await wrapper.get('[data-testid="cli-shim-mode-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.get('[data-testid="cli-shim-item"]').text()).toContain('直通模式')
      })

      // MCP Server: HTTP toggle, client presets (Claude Code / Cursor / Codex / Generic JSON), token reset & audit filter.
      await wrapper.get('[data-testid="mcp-http-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.get('[data-testid="mcp-http-url"]').text()).toContain('http://127.0.0.1:')
        expect(wrapper.find('[data-testid="mcp-client-presets"]').exists()).toBe(true)
      })
      await wrapper.get('[data-testid="mcp-client-preset"] [data-value="cursor"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="mcp-copy-client-config"]').trigger('click')
      expect(copySpy).toHaveBeenCalled()

      await wrapper.get('[data-testid="mcp-reset-token"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.get('[data-testid="mcp-token-display"]').text()).toContain('blw_****')
      })
      await wrapper.get('[data-testid="mcp-audit-open"]').trigger('click')
      await flushPromises()
      expect(document.body.querySelector('[data-testid="mcp-audit-modal"]')).not.toBeNull()
      expect(document.body.querySelector('[data-testid="mcp-audit-filter"]')).not.toBeNull()
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('binds WSL 2 proxy to group/node via native SelectField auto-save in DeveloperPane and mirrors backend target validation (R4)', async () => {
    const backend = createDemoBackend({ os: 'windows', smart: true })
    await expect(
      backend.setWslProxy!({
        enabled: true,
        port: 7898,
        target_type: 'group',
        target: null,
        bypass_lan: true,
        udp: true,
        fail_closed: true,
      }),
    ).rejects.toThrow('必须指定目标名称')

    const setWslSpy = vi.spyOn(backend, 'setWslProxy')
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      store.settingsTab.value = 'developer'
      await flushPromises()

      await wrapper.get('[data-testid="wsl-proxy-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="wsl-target-type"]').exists()).toBe(true)
      })
      setWslSpy.mockClear()

      // Selecting 'group' renders native SelectField without sending an invalid null target.
      await wrapper.get('[data-testid="wsl-target-type"]').trigger('click')
      await flushPromises()
      const groupOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
        el.textContent?.includes('指定策略组'),
      )
      expect(groupOption).toBeTruthy()
      groupOption!.click()
      await flushPromises()

      expect(setWslSpy).not.toHaveBeenCalled()
      expect(wrapper.find('[data-testid="wsl-target-select"]').exists()).toBe(true)
      expect(wrapper.find('datalist').exists()).toBe(false)

      // Picking a group option saves immediately without an extra Save button.
      await wrapper.get('[data-testid="wsl-target-select"]').trigger('click')
      await flushPromises()
      const nodeSelectOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
        el.textContent?.includes('节点选择'),
      )
      expect(nodeSelectOption).toBeTruthy()
      nodeSelectOption!.click()
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.wsl_proxy?.target_type).toBe('group')
        expect(store.snapshot.value.settings.wsl_proxy?.target).toBe('节点选择')
      })

      // Switching back to 'direct' commits immediately with target=null and hides the target selector.
      await wrapper.get('[data-testid="wsl-target-type"]').trigger('click')
      await flushPromises()
      const directOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
        el.textContent?.trim() === '直连',
      )
      expect(directOption).toBeTruthy()
      directOption!.click()
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.wsl_proxy?.target_type).toBe('direct')
        expect(store.snapshot.value.settings.wsl_proxy?.target).toBeNull()
        expect(wrapper.find('[data-testid="wsl-target-select"]').exists()).toBe(false)
      })
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('rolls back persistent WFP Kill Switch and shows error when syncPersistentKillSwitch fails (R8)', async () => {
    const backend = createDemoBackend({ os: 'windows', smart: true })
    const syncSpy = vi
      .spyOn(backend, 'syncPersistentKillSwitch')
      .mockRejectedValueOnce(new Error('Windows 后台服务未运行，无法安装 WFP 规则'))
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      store.settingsTab.value = 'tun'
      await flushPromises()

      await wrapper.get('[data-testid="persistent-kill-switch-toggle"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="persistent-kill-switch-confirm-enable"]')!.click()
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="persistent-kill-switch-error"]').text()).toContain('Windows 后台服务未运行')
        expect(store.snapshot.value.settings.persistent_kill_switch).toBe(false)
      })
      expect(wrapper.get('[data-testid="persistent-kill-switch-row"]').text()).not.toContain('已启用')

      // Enable succeeds when service is available, then offline LAN whitelist rollback on sync failure.
      syncSpy.mockResolvedValueOnce({
        supported: true,
        active: true,
        persistent_filter_count: 4,
        dynamic_permit_active: true,
        skipped_rules: [],
      })
      await wrapper.get('[data-testid="persistent-kill-switch-toggle"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="persistent-kill-switch-confirm-enable"]')!.click()
      await vi.waitFor(() => {
        expect(store.snapshot.value.settings.persistent_kill_switch).toBe(true)
        expect(wrapper.find('[data-testid="kill-switch-offline-lan-toggle"]').exists()).toBe(true)
      })

      syncSpy.mockRejectedValueOnce(new Error('WFP 事务提交失败'))
      await wrapper.get('[data-testid="kill-switch-offline-lan-toggle"]').trigger('click')
      await vi.waitFor(() => {
        expect(wrapper.find('[data-testid="persistent-kill-switch-error"]').text()).toContain('WFP 事务提交失败')
        expect(store.snapshot.value.settings.kill_switch_offline_lan_whitelist).toBe(false)
      })
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })

  it('hides Windows persistent WFP and MCP CLI stdio dead entries in billow-server mode (R1, R8, R11)', async () => {
    const serverCtx = { server: true, windows: true, android: false, linux: false, mac: false }
    const visibleIds = new Set(
      SETTINGS_INDEX.filter((entry) => !entry.when || entry.when(serverCtx)).map((entry) => entry.id),
    )
    expect(visibleIds.has('persistent-kill-switch')).toBe(false)
    expect(visibleIds.has('kill-switch-offline-lan')).toBe(false)
    expect(visibleIds.has('emergency-unlock-all')).toBe(false)
    expect(visibleIds.has('mcp-stdio')).toBe(false)
    expect(visibleIds.has('mcp-http')).toBe(true)

    const backend = createDemoBackend({ os: 'windows', smart: true })
    const store = createStore(backend)
    const webSession: WebSessionContext = {
      isServerMode: computed(() => true),
      canLogout: computed(() => true),
      loggingOut: ref(false),
      logout: async () => {},
    }
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store, [WEB_SESSION]: webSession } },
    })
    try {
      store.start()
      await flushPromises()

      store.settingsTab.value = 'tun'
      await flushPromises()
      expect(wrapper.find('[data-testid="persistent-kill-switch-row"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="emergency-unlock-all-row"]').exists()).toBe(false)

      store.settingsTab.value = 'developer'
      await flushPromises()
      expect(wrapper.find('[data-testid="cli-shims-section"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="wsl-proxy-section"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="mcp-stdio-row"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="mcp-http-row"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="custom-inbounds-section"]').exists()).toBe(true)
    } finally {
      wrapper.unmount()
      store.stop()
    }

    // Mobile platforms (Android & iOS) never render the Developer category.
    for (const mobileOpts of [{ platform: 'android' as const }, { os: 'ios' as const }]) {
      const mobileStore = createStore(createDemoBackend(mobileOpts))
      const mobileWrapper = mount(SettingsView, {
        attachTo: document.body,
        props: { compact: true },
        global: { provide: { [STORE]: mobileStore } },
      })
      try {
        mobileStore.start()
        await flushPromises()
        expect(mobileWrapper.find('[data-testid="open-developer"]').exists()).toBe(false)
      } finally {
        mobileWrapper.unmount()
        mobileStore.stop()
      }
    }
  })

  it('tracks real dirty state in new EditorDialogs, renders composite interface match mode, and classifies independent R2 DNS toggles as hot-reload', async () => {
    // classifySettingsEffect: independent R2 leak-protection toggles hot-reload even when dns_override is off.
    const baseSettings = emptyKernelSettings()
    const baseCtx = {
      connected: true,
      kernel_running: true,
      system_proxy: false,
      tun: true,
      settings: { ...baseSettings, dns_override: false },
    }
    expect(
      classifySettingsEffect(
        { dns: { ...baseSettings.dns, block_ipv6: true } },
        baseCtx,
      ),
    ).toBe('hot-reload')
    expect(
      classifySettingsEffect(
        { dns: { ...baseSettings.dns, sync_nrpt: true } },
        baseCtx,
      ),
    ).toBe('hot-reload')
    expect(
      classifySettingsEffect(
        { dns: { ...baseSettings.dns, intercept_dot_doq_853: true } },
        baseCtx,
      ),
    ).toBe('hot-reload')
    expect(
      classifySettingsEffect(
        { dns: { ...baseSettings.dns, fail_closed: true } },
        baseCtx,
      ),
    ).toBe('hot-reload')
    expect(
      classifySettingsEffect(
        { dns: { ...baseSettings.dns, nameserver: ['1.1.1.1'] } },
        baseCtx,
      ),
    ).toBe('next-connect')

    const backend = createDemoBackend({ os: 'windows', smart: true })
    const store = createStore(backend)
    const wrapper = mount(SettingsView, {
      attachTo: document.body,
      props: { compact: false },
      global: { provide: { [STORE]: store } },
    })
    try {
      store.start()
      await flushPromises()
      store.settingsTab.value = 'developer'
      await flushPromises()

      // CustomInboundsSection: cancelling an untouched dialog closes immediately without discard confirmation.
      await wrapper.get('[data-testid="custom-inbound-add"]').trigger('click')
      await flushPromises()
      expect(document.body.querySelector('[data-testid="custom-inbound-dialog"]')).not.toBeNull()
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')!.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="discard-edits"]')).toBeNull()
      expect(document.body.querySelector('[data-testid="custom-inbound-dialog"]')).toBeNull()

      // Editing a field makes the dialog dirty so cancel asks before discarding.
      await wrapper.get('[data-testid="custom-inbound-add"]').trigger('click')
      await flushPromises()
      const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="custom-inbound-name"]')!
      nameInput.value = 'Temp'
      nameInput.dispatchEvent(new Event('input', { bubbles: true }))
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')!.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="discard-edits"]')).not.toBeNull()
      document.body.querySelector<HTMLElement>('[data-testid="discard-edits"]')!.click()
      await flushPromises()

      // WifiSceneSection (in NetworkPane): untouched close skips discard confirm, and composite interface_name renders match mode switcher.
      store.settingsTab.value = 'network'
      await flushPromises()
      await wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
      await flushPromises()
      await wrapper.get('[data-testid="wifi-scene-rule-add"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="editor-cancel"]')!.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="discard-edits"]')).toBeNull()

      await wrapper.get('[data-testid="wifi-scene-rule-add"]').trigger('click')
      await flushPromises()
      document.body.querySelector<HTMLElement>('[data-testid="scene-rule-condition"]')!.click()
      await flushPromises()
      const compositeOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
        el.textContent?.includes('组合条件'),
      )
      expect(compositeOption).toBeTruthy()
      compositeOption!.click()
      await flushPromises()

      document.body.querySelector<HTMLElement>('[data-testid="scene-rule-sub-kind"]')!.click()
      await flushPromises()
      const ifaceOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
        el.textContent?.includes('网卡 / VPN 名称'),
      )
      expect(ifaceOption).toBeTruthy()
      ifaceOption!.click()
      await flushPromises()

      const subIfaceMode = document.body.querySelector('[data-testid="scene-rule-sub-iface-mode"]')
      expect(subIfaceMode).not.toBeNull()
      subIfaceMode!.querySelector<HTMLElement>('[data-value="exact"]')!.click()
      await flushPromises()
      const subVal = document.body.querySelector<HTMLInputElement>('[data-testid="scene-rule-sub-value"]')!
      subVal.value = 'Tailscale'
      subVal.dispatchEvent(new Event('input', { bubbles: true }))
      document.body.querySelector<HTMLElement>('[data-testid="scene-rule-sub-add"]')!.click()
      await flushPromises()
      expect(document.body.querySelector('[data-testid="scene-rule-composite"]')?.textContent).toContain('精确')
    } finally {
      wrapper.unmount()
      store.stop()
    }
  })
})
