import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App.vue'
import { createDemoBackend } from './lib/demo'
import { applyLocale } from './lib/i18n'
import type { Store } from './lib/store'
import type { SyncStatus, WifiSceneStatus } from './lib/types'
import { applyInsets, installInsets } from './lib/ui/insets'

/**
 * End-to-end competitive parity & cross-platform UX integration tests (R1–R8).
 */

async function settle(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

async function settleAsync(ms = 200) {
  await vi.dynamicImportSettled()
  await settle(ms)
}

async function runWithTimers<T>(task: Promise<T>, ms = 600): Promise<T> {
  await settle(ms)
  return await task
}

const mounted: { unmount: () => void }[] = []

async function mountApp(options: Parameters<typeof createDemoBackend>[0] = {}, width = 1200) {
  vi.useFakeTimers()
  const backend = createDemoBackend(options)
  const wrapper = mount(App, { props: { backend, width }, attachTo: document.body })
  mounted.push(wrapper)
  await settle(80)
  return { wrapper, backend }
}

type Wrapper = Awaited<ReturnType<typeof mountApp>>['wrapper']

function storeOf(wrapper: Wrapper) {
  return (wrapper.vm as unknown as { store: Store }).store
}

function body() {
  return new DOMWrapper(document.body)
}

async function connect(wrapper: Wrapper) {
  await wrapper.find('[data-testid="power"]').trigger('click')
  await settle(1500)
}

async function openPalette(wrapper: Wrapper) {
  await wrapper.get('[data-testid="open-palette"]').trigger('click')
  await settleAsync(100)
}

afterEach(() => {
  mounted.splice(0).forEach((wrapper) => wrapper.unmount())
  applyLocale('zh-CN')
  delete window.BillowInsets
  delete window.__billowInsets
  applyInsets({ top: 0, right: 0, bottom: 0, left: 0, ime: 0 })
  document.body.innerHTML = ''
  localStorage.clear()
  vi.useRealTimers()
})

vi.setConfig({ testTimeout: 25_000 })

describe('Competitive parity & cross-platform UX upgrade (R1–R8)', () => {
  it('R1: manages override library, links items per profile, enforces remote JS SHA-256 confirmation, and blocks invalid drafts', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)
    store.go('profiles')
    await flushPromises()

    await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="open-override-library"]').trigger('click')
    await settleAsync(200)
    expect(body().find('[data-testid="override-library-modal"]').exists()).toBe(true)

    // Failure boundary: empty name is rejected inline without closing the editor
    await body().get('[data-testid="add-local-override"]').trigger('click')
    await flushPromises()
    await body().get('[data-testid="override-item-save"]').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="override-item-error"]').text()).toContain('请填写覆写名称')
    expect(body().find('[data-testid="override-item-editor"]').exists()).toBe(true)

    // Create a local per-profile override item (toggle global off) and link it to p1
    await body().get('[data-testid="override-item-name"]').setValue('公司分流覆写')
    await body().get('[data-testid="override-item-global"]').trigger('click')
    await flushPromises()
    await body().get('[data-testid="override-item-save"]').trigger('click')
    await settle(400)

    const localItem = store.snapshot.value.override_library.find((item) => item.name === '公司分流覆写')
    expect(localItem).toBeDefined()
    expect(body().find(`[data-testid="override-item-${localItem!.id}"]`).exists()).toBe(true)

    await body().get(`[data-testid="override-bind-${localItem!.id}"]`).trigger('click')
    await settle(300)
    expect(body().find(`[data-testid="bound-override-${localItem!.id}"]`).exists()).toBe(true)

    // Failure boundary: remote override rejects non-http(s) URLs
    await body().get('[data-testid="add-remote-override"]').trigger('click')
    await flushPromises()
    await body().get('[data-testid="override-item-name"]').setValue('远程 JS 脚本')
    await body().get('[data-testid="override-item-url"]').setValue('ftp://invalid.example/script.js')
    await body().get('[data-testid="override-item-save"]').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="override-item-error"]').text()).toContain('http://')

    // Save a valid remote JS override -> requires explicit SHA-256 preview confirmation
    await body().get('[data-testid="override-item-url"]').setValue('https://example.com/custom-rules.js')
    await body().get('[data-testid="override-item-save"]').trigger('click')
    await settle(400)

    const remoteJs = store.snapshot.value.override_library.find((item) => item.name === '远程 JS 脚本')
    expect(remoteJs).toBeDefined()
    expect(remoteJs!.needs_script_confirmation).toBe(true)
    expect(body().find(`[data-testid="override-unconfirmed-${remoteJs!.id}"]`).exists()).toBe(true)

    // Preview & approve remote JS script
    await body().get(`[data-testid="override-review-script-${remoteJs!.id}"]`).trigger('click')
    await settle(400)
    expect(body().find('[data-testid="override-item-preview-panel"]').exists()).toBe(true)
    expect(body().find('[data-testid="override-script-confirm-banner"]').exists()).toBe(true)
    expect(body().find('[data-testid="override-preview-sha"]').text()).toMatch(/SHA-256/i)

    await body().get('[data-testid="override-confirm-script-btn"]').trigger('click')
    await settle(400)
    const confirmed = store.snapshot.value.override_library.find((item) => item.id === remoteJs!.id)
    expect(confirmed?.needs_script_confirmation).toBe(false)
    expect(body().find(`[data-testid="override-unconfirmed-${remoteJs!.id}"]`).exists()).toBe(false)
  })

  it('R2: validates visual routing rules, warns on missing target groups while keeping config valid, and quick-adds from Connections', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)

    // Available from RulesView even when disconnected
    store.go('rules')
    await settle(60)
    await wrapper.get('[data-testid="empty-open-visual-rules"]').trigger('click')
    await settleAsync(200)
    expect(body().find('[data-testid="visual-rules-modal"]').exists()).toBe(true)

    // Default view keeps the add form and presets folded until requested (R8)
    expect(body().find('[data-testid="visual-rule-value"]').exists()).toBe(false)
    expect(body().find('[data-testid="visual-rules-presets-panel"]').exists()).toBe(false)
    await body().get('[data-testid="visual-rules-add-toggle"]').trigger('click')
    await flushPromises()

    // Failure boundary: invalid IP-CIDR is rejected inline
    const typeSelect = body().get('[data-testid="visual-rule-type"]')
    await typeSelect.trigger('click')
    await flushPromises()
    const ipCidrOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
      el.textContent?.includes('IP-CIDR') && !el.textContent?.includes('IP-CIDR6'),
    )
    ipCidrOpt?.click()
    await flushPromises()
    await body().get('[data-testid="visual-rule-value"]').setValue('not-a-cidr')
    await body().get('[data-testid="visual-rule-add"]').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="visual-rule-error"]').text()).toContain('IP-CIDR')

    // Switch back to DOMAIN-SUFFIX and target a non-existent group
    await typeSelect.trigger('click')
    await flushPromises()
    const domainSuffixOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
      el.textContent?.trim().startsWith('DOMAIN-SUFFIX'),
    )
    domainSuffixOpt?.click()
    await flushPromises()
    await body().get('[data-testid="visual-rule-value"]').setValue('missing-target.example')
    await body().get('[data-testid="visual-rule-policy"]').trigger('click')
    await flushPromises()
    const customOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
      el.textContent?.includes('手动输入策略名'),
    )
    customOpt?.click()
    await flushPromises()
    await body().get('[data-testid="visual-rule-policy-manual"]').setValue('NonExistentGroup')
    await body().get('[data-testid="visual-rule-add"]').trigger('click')
    await flushPromises()

    expect(body().find('[data-testid="visual-rule-warning-0"]').exists()).toBe(true)
    expect(body().find('[data-testid="visual-rules-missing-warning"]').exists()).toBe(true)

    // Add a preset template and save
    await body().get('[data-testid="visual-rules-presets-toggle"]').trigger('click')
    await flushPromises()
    await body().get('[data-testid="visual-rule-preset-lan-direct"]').trigger('click')
    await flushPromises()
    await body().get('[data-testid="visual-rules-save"]').trigger('click')
    await settle(400)

    expect(store.snapshot.value.visual_rules.rules.length).toBeGreaterThanOrEqual(2)
    expect(store.snapshot.value.visual_rule_warnings.length).toBeGreaterThanOrEqual(1)
    expect(wrapper.find('[data-testid="rules-visual-warnings"]').exists()).toBe(true)

    // Connect and verify ConnectionsView quick-add prepends directly into visual rules
    await runWithTimers(store.connect(), 1500)
    store.go('connections')
    await settle(250)
    await wrapper.get('[data-testid="connection-row"]').trigger('click')
    await settle(100)
    const addRuleBtn = Array.from(document.body.querySelectorAll<HTMLElement>('button')).find((btn) =>
      btn.textContent?.includes('加入规则'),
    )
    expect(addRuleBtn).toBeDefined()
    const countBefore = store.snapshot.value.visual_rules.rules.length
    addRuleBtn!.click()
    await settle(300)
    expect(store.snapshot.value.visual_rules.rules.length).toBe(countBefore + 1)
  })

  it('R3: lists automatic snapshots, compares diff against current state, and performs reversible rollback', async () => {
    const { wrapper } = await mountApp()
    const store = storeOf(wrapper)

    // Saving visual rules automatically creates a workspace snapshot
    await runWithTimers(
      store.saveVisualRules([
        {
          id: 'vr-snap-1',
          enabled: true,
          scope: { kind: 'global' },
          rule_type: 'DOMAIN-SUFFIX',
          value: 'snap-v1.example',
          policy: 'DIRECT',
          no_resolve: false,
          note: 'v1',
        },
      ]),
    )
    await runWithTimers(
      store.saveVisualRules([
        {
          id: 'vr-snap-2',
          enabled: true,
          scope: { kind: 'global' },
          rule_type: 'DOMAIN-SUFFIX',
          value: 'snap-v2.example',
          policy: 'DIRECT',
          no_resolve: false,
          note: 'v2',
        },
      ]),
    )

    store.go('profiles')
    await flushPromises()
    await wrapper.get('[data-testid="profiles-more-trigger"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="open-snapshots"]').trigger('click')
    await settleAsync(300)

    expect(body().find('[data-testid="snapshots-modal"]').exists()).toBe(true)
    const items = body().findAll('[data-testid^="snapshot-item-"]')
    expect(items.length).toBeGreaterThanOrEqual(1)
    const firstId = items[0]!.attributes('data-testid')!.replace('snapshot-item-', '')

    // Open diff panel
    await body().get(`[data-testid="snapshot-diff-${firstId}"]`).trigger('click')
    await settle(300)
    expect(body().find('[data-testid="snapshot-diff-panel"]').exists()).toBe(true)

    // Roll back reversibly (a pre-rollback backup snapshot is created)
    const countBefore = body().findAll('[data-testid^="snapshot-item-"]').length
    await body().get(`[data-testid="snapshot-rollback-${firstId}"]`).trigger('click')
    await flushPromises()
    await body().get('[data-testid="confirm-rollback-snapshot"]').trigger('click')
    await settle(400)

    const afterItems = body().findAll('[data-testid^="snapshot-item-"]')
    expect(afterItems.length).toBeGreaterThanOrEqual(countBefore)
    expect(body().find('[data-testid="snapshots-list"]').text()).toContain('回滚前备份')
  })

  it('R4: shows Windows background service lifecycle controls on Windows and hides them on non-Windows', async () => {
    const win = await mountApp({ os: 'windows' })
    const winStore = storeOf(win.wrapper)
    winStore.openSettings('tun')
    await settle(100)

    expect(win.wrapper.find('[data-testid="win-service-row"]').exists()).toBe(true)
    expect(win.wrapper.find('[data-testid="win-service-install"]').exists()).toBe(true)

    // Install service -> running with primary restart button + overflow menu for repair/refresh/uninstall
    await win.wrapper.get('[data-testid="win-service-install"]').trigger('click')
    await settle(300)
    expect(win.wrapper.find('[data-testid="win-service-restart"]').exists()).toBe(true)
    expect(win.wrapper.find('[data-testid="win-service-more"]').exists()).toBe(true)

    // Restart & uninstall via overflow menu
    await win.wrapper.get('[data-testid="win-service-restart"]').trigger('click')
    await settle(300)
    await win.wrapper.get('[data-testid="win-service-more"]').trigger('click')
    await flushPromises()
    expect(win.wrapper.find('[data-testid="win-service-uninstall"]').exists()).toBe(true)
    await win.wrapper.get('[data-testid="win-service-uninstall"]').trigger('click')
    await settle(300)
    expect(win.wrapper.find('[data-testid="win-service-install"]').exists()).toBe(true)

    win.wrapper.unmount()

    // Non-Windows (macOS) hides Windows service mode completely
    const mac = await mountApp({ os: 'macos' })
    storeOf(mac.wrapper).openSettings('tun')
    await settle(100)
    expect(mac.wrapper.find('[data-testid="win-service-row"]').exists()).toBe(false)
  })

  it('R5: configures Wi-Fi scene automation, surfaces permission hints, shows Home badge, and adapts copy for iOS On-Demand', async () => {
    const { wrapper, backend } = await mountApp({ os: 'macos' })
    const store = storeOf(wrapper)
    // Wi-Fi scene automation lives on the General page after the settings re-IA.
    store.openSettings('general')
    await settle(100)

    expect(wrapper.find('[data-testid="wifi-scene-section"]').exists()).toBe(true)
    // Off state keeps the section to a single switch row (R8)
    expect(wrapper.find('[data-testid="wifi-scene-action"]').exists()).toBe(false)

    // Enable scene first to reveal configuration and permission feedback
    await wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
    await settle(80)

    // Permission-denied boundary: shows permission hint and action button without false switching
    const deniedStatus: WifiSceneStatus = {
      ...store.wifiScene.value,
      enabled: true,
      permission: 'denied',
      current_ssid: null,
      active: false,
      active_ssid: null,
    }
    vi.spyOn(backend, 'wifiSceneStatus').mockResolvedValueOnce(deniedStatus)
    await store.refreshWifiSceneStatus()
    await flushPromises()
    expect(wrapper.find('[data-testid="wifi-scene-permission"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="wifi-scene-request-permission"]').exists()).toBe(true)

    // Grant permission, add a trusted SSID
    await store.requestWifiScenePermission(false)
    await flushPromises()
    await wrapper.get('[data-testid="wifi-ssid-input"]').setValue('Home-Gateway')
    await wrapper.get('[data-testid="wifi-ssid-add"]').trigger('click')
    await settle(80)
    expect(wrapper.find('[data-testid="wifi-ssid-list"]').text()).toContain('Home-Gateway')

    // Simulate active trusted Wi-Fi scene -> Home shows badge linking back to settings
    store.wifiScene.value = {
      ...store.wifiScene.value,
      enabled: true,
      trusted_ssids: ['Home-Gateway'],
      action: 'direct',
      current_ssid: 'Home-Gateway',
      active: true,
      active_ssid: 'Home-Gateway',
      overridden: false,
    }
    store.go('home')
    await flushPromises()
    const badge = wrapper.find('[data-testid="home-wifi-scene-badge"]')
    expect(badge.exists()).toBe(true)
    expect(badge.text()).toContain('Home-Gateway')
    await badge.trigger('click')
    await settle(60)
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('general')

    wrapper.unmount()

    // iOS platform displays NEOnDemandRule guidance once enabled instead of desktop direct/disconnect segmented control
    const ios = await mountApp({ os: 'ios' }, 390)
    storeOf(ios.wrapper).openSettings('general')
    await settle(100)
    await ios.wrapper.get('[data-testid="wifi-scene-toggle"]').trigger('click')
    await settle(80)
    expect(ios.wrapper.find('[data-testid="wifi-scene-ios-note"]').exists()).toBe(true)
    expect(ios.wrapper.find('[data-testid="wifi-scene-ios-note"]').text()).toContain('NEOnDemandRule')
    expect(ios.wrapper.find('[data-testid="wifi-scene-action"]').exists()).toBe(false)
  })

  it('R6: handles WebDAV auto-sync keystore guard and two-way conflict resolution (keep_local and use_remote)', async () => {
    const { wrapper, backend } = await mountApp()
    const store = storeOf(wrapper)

    // Configure & test WebDAV account
    await runWithTimers(backend.setWebdav('https://dav.example.com/billow', 'alice', 'secret'))
    await runWithTimers(backend.testWebdav())
    store.openSettings('backup')
    await settle(300)

    expect(wrapper.find('[data-testid="webdav-auto-sync-section"]').exists()).toBe(true)

    // Failure boundary: no secure OS credential store refuses unattended encrypted auto-sync
    store.syncStatus.value = {
      ...store.syncStatus.value,
      enabled: true,
      encrypted: true,
      secret_store_available: false,
      secret_store_backend: 'unavailable',
      passphrase_stored: false,
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="webdav-sync-no-keystore"]').exists()).toBe(true)

    // Inject two-way conflict -> Home banner jumps to backup conflict resolution modal
    const conflictState: SyncStatus = {
      ...store.syncStatus.value,
      enabled: true,
      encrypted: false,
      secret_store_available: true,
      secret_store_backend: 'keychain',
      phase: 'conflict',
      conflict: {
        detected_ms: Date.now(),
        remote_rev: 7,
        remote_device: 'Office-MacBook',
        remote_updated_ms: Date.now() - 60_000,
        remote_file: 'billow-sync-r7.json',
        remote_encrypted: false,
        remote_hash: 'abc123def4567890',
        local_hash: '9998887776665554',
      },
    }
    let currentSyncState: SyncStatus = conflictState
    vi.spyOn(backend, 'webdavSyncStatus').mockImplementation(async () => currentSyncState)
    store.syncStatus.value = conflictState
    store.go('home')
    await flushPromises()
    expect(wrapper.find('[data-testid="home-sync-conflict"]').exists()).toBe(true)
    await wrapper.get('[data-testid="home-sync-conflict-open"]').trigger('click')
    await settle(100)

    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe('backup')
    expect(wrapper.find('[data-testid="webdav-sync-conflict-banner"]').exists()).toBe(true)

    // Resolve with keep_local
    const resolveSpy = vi.spyOn(backend, 'resolveWebdavSyncConflict').mockImplementation(async (resolution) => {
      currentSyncState = {
        ...conflictState,
        phase: 'synced',
        conflict: null,
        last_synced_rev: resolution === 'keep_local' ? 8 : 7,
      }
      return currentSyncState
    })
    await wrapper.get('[data-testid="webdav-sync-open-conflict"]').trigger('click')
    await flushPromises()
    expect(body().find('[data-testid="webdav-sync-conflict-modal"]').exists()).toBe(true)
    expect(body().find('[data-testid="webdav-conflict-device"]').text()).toBe('Office-MacBook')
    await body().get('[data-testid="webdav-conflict-keep-local"]').trigger('click')
    await settle(120)
    expect(resolveSpy).toHaveBeenCalledWith('keep_local', null)
    expect(store.syncStatus.value.conflict).toBeNull()

    // Re-inject conflict and resolve with use_remote
    currentSyncState = conflictState
    store.syncStatus.value = conflictState
    await flushPromises()
    await wrapper.get('[data-testid="webdav-sync-open-conflict"]').trigger('click')
    await flushPromises()
    await body().get('[data-testid="webdav-conflict-use-remote"]').trigger('click')
    await settle(120)
    expect(resolveSpy).toHaveBeenCalledWith('use_remote', null)
    expect(store.syncStatus.value.conflict).toBeNull()
  })

  it('R7: opens TrafficStatsDialog and queries Exit IP directly from CommandPalette and mobile tool grid while auto_exit_ip stays off', async () => {
    const { wrapper, backend } = await mountApp()
    const store = storeOf(wrapper)
    const exitSpy = vi.spyOn(backend, 'exitIp')

    await connect(wrapper)
    expect(store.app.value?.auto_exit_ip).toBe(false)
    expect(exitSpy).not.toHaveBeenCalled()

    // CommandPalette -> Traffic Stats opens TrafficStatsDialog directly (no settings navigation)
    await openPalette(wrapper)
    await body().get('input[aria-label="搜索命令"]').setValue('流量统计')
    await flushPromises()
    const trafficOpt = document.body.querySelector<HTMLElement>('[data-command="action:traffic-stats"]')
    expect(trafficOpt).not.toBeNull()
    trafficOpt!.click()
    await vi.dynamicImportSettled()
    await settleAsync(200)
    expect(body().find('[data-testid="traffic-stats"]').exists()).toBe(true)
    expect(store.page.value).toBe('home')
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)

    // CommandPalette -> Query Exit IP opens the in-place sheet with an on-demand lookup,
    // without enabling auto_exit_ip and without leaving the current page (R7).
    store.go('proxies')
    await settle(40)
    await openPalette(wrapper)
    await body().get('input[aria-label="搜索命令"]').setValue('查询出口')
    await flushPromises()
    const exitOpt = document.body.querySelector<HTMLElement>('[data-command="action:query-exit-ip"]')
    expect(exitOpt).not.toBeNull()
    exitOpt!.click()
    await vi.dynamicImportSettled()
    await settle(600)
    expect(exitSpy).toHaveBeenCalledTimes(1)
    expect(store.app.value?.auto_exit_ip).toBe(false)
    expect(store.page.value).toBe('proxies')
    expect(body().find('[data-testid="exit-ip-sheet"]').exists()).toBe(true)
    expect(body().find('[data-testid="exit-ip-sheet-ip"]').text()).toContain('203.0.113.42')

    wrapper.unmount()

    // Mobile settings -> Tools sub-page exposes on-demand Exit IP row
    const mobile = await mountApp({}, 390)
    const mobileExitSpy = vi.spyOn(mobile.backend, 'exitIp')
    await connect(mobile.wrapper)
    await mobile.wrapper.get('.tabbar [data-page="settings"]').trigger('click')
    await flushPromises()
    await mobile.wrapper.get('[data-testid="open-tools"]').trigger('click')
    await flushPromises()
    const exitTile = mobile.wrapper.find('[data-testid="tool-grid"] [data-tool="exit-ip"]')
    expect(exitTile.exists()).toBe(true)
    await exitTile.trigger('click')
    await vi.dynamicImportSettled()
    await settle(600)
    expect(mobileExitSpy).toHaveBeenCalledTimes(1)
    // The sheet opens in place: the tools sub-page stays put instead of jumping Home.
    expect(storeOf(mobile.wrapper).page.value).toBe('settings')
    expect(storeOf(mobile.wrapper).settingsTab.value).toBe('tools')
    expect(body().find('[data-testid="exit-ip-sheet"]').exists()).toBe(true)
    expect(body().find('[data-testid="exit-ip-sheet-ip"]').text()).toContain('203.0.113.42')
  })

  it('R7: supports lossless multi-protocol custom node editing, profile & custom node keyboard reordering, LAN proxy QR modal, and data directory open', async () => {
    const { wrapper, backend } = await mountApp()
    const store = storeOf(wrapper)

    // 1. Profile menu reorder and drag-and-drop reorder (isolated MIME type)
    store.go('profiles')
    await flushPromises()
    expect(wrapper.findAll('[data-profile]').map((c) => c.attributes('data-profile'))).toEqual(['p1', 'p2', 'p3'])
    await wrapper.get('[data-menu-trigger="p1"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="move-profile-down-p1"]').trigger('click')
    await settle(300)
    expect(wrapper.findAll('[data-profile]').map((c) => c.attributes('data-profile'))).toEqual(['p2', 'p1', 'p3'])

    const dragStore: Record<string, string> = {}
    const dataTransfer = {
      effectAllowed: 'move',
      dropEffect: 'move',
      types: ['application/x-billow-reorder'],
      setData: (type: string, val: string) => {
        dragStore[type] = val
      },
      getData: (type: string) => dragStore[type] ?? '',
    }
    await wrapper.get('[data-profile="p3"]').trigger('dragstart', { dataTransfer })
    await wrapper.get('[data-profile="p2"]').trigger('dragover', { dataTransfer })
    await wrapper.get('[data-profile="p2"]').trigger('drop', { dataTransfer })
    await wrapper.get('[data-profile="p3"]').trigger('dragend')
    await settle(300)
    expect(wrapper.findAll('[data-profile]').map((c) => c.attributes('data-profile'))).toEqual(['p3', 'p2', 'p1'])

    // 2. Multi-protocol custom node lossless edit + keyboard reorder
    await runWithTimers(
      store.saveCustomNode({
        id: null,
        name: 'VLESS-Reality-1',
        enabled: true,
        simple: null,
        raw_yaml: [
          'name: VLESS-Reality-1',
          'type: vless',
          'server: vless.example.com',
          'port: 443',
          'uuid: 11111111-2222-3333-4444-555555555555',
          'tls: true',
          'servername: www.microsoft.com',
          'reality-opts:',
          '  public-key: pubkey123',
          '  short-id: abcd',
          'smux:',
          '  enabled: true',
        ].join('\n'),
      }),
    )
    await runWithTimers(
      store.saveCustomNode({
        id: null,
        name: 'Hysteria2-Node',
        enabled: true,
        simple: null,
        raw_yaml: [
          'name: Hysteria2-Node',
          'type: hysteria2',
          'server: hy2.example.com',
          'port: 8443',
          'password: secret',
        ].join('\n'),
      }),
    )

    await wrapper.get('[data-testid="profiles-tab-custom"]').trigger('click')
    await flushPromises()

    const firstNode = store.snapshot.value.custom_nodes.nodes[0]!
    const secondNode = store.snapshot.value.custom_nodes.nodes[1]!

    // Open VLESS node in visual form via card overflow menu -> verify extra YAML keys notice -> change port -> save -> smux preserved!
    await wrapper.get(`[data-testid="custom-node-more-${firstNode.id}"]`).trigger('click')
    await flushPromises()
    await wrapper.get(`[data-testid="edit-custom-node-${firstNode.id}"]`).trigger('click')
    await settleAsync(200)
    expect(body().find('[data-testid="custom-node-simple-form"]').exists()).toBe(true)
    expect(body().find('[data-testid="custom-node-extra-keys-hint"]').exists()).toBe(true)
    await body().get('[data-testid="custom-node-port"]').setValue('8443')
    await body().get('[data-testid="custom-node-save"]').trigger('click')
    await settle(400)

    const updated = store.snapshot.value.custom_nodes.nodes.find((n) => n.id === firstNode.id)!
    expect(updated.raw_yaml).toContain('port: 8443')
    expect(updated.raw_yaml).toContain('smux:')
    expect(updated.raw_yaml).toContain('enabled: true')

    // Reorder custom nodes via card overflow menu move-down item
    await wrapper.get(`[data-testid="custom-node-more-${firstNode.id}"]`).trigger('click')
    await flushPromises()
    await wrapper.get(`[data-testid="move-custom-node-down-${firstNode.id}"]`).trigger('click')
    await settle(300)
    expect(store.snapshot.value.custom_nodes.nodes.map((n) => n.id).slice(0, 2)).toEqual([secondNode.id, firstNode.id])

    // 3. LAN proxy QR modal in NetworkPane (enable Allow LAN first)
    store.openSettings('network')
    await settle(200)
    await wrapper.get('[data-setting="allow-lan"] [role="switch"]').trigger('click')
    await settle(300)
    await wrapper.get('[data-testid="lan-qr-open"]').trigger('click')
    await settleAsync(300)
    expect(body().find('[data-testid="lan-qr-modal"]').exists()).toBe(true)
    expect(body().find('[data-testid="lan-qr-svg"]').exists()).toBe(true)
    expect(body().find('[data-testid="lan-qr-uri"]').text()).toMatch(/^(http|socks5):\/\//)
    document.body.querySelector<HTMLElement>('.modal-close')?.click()
    await settle(40)

    // 4. Data directory entry in AboutPane
    const openDirSpy = vi.spyOn(backend, 'openDataDir')
    store.openSettings('about')
    await settle(200)
    expect(wrapper.find('[data-testid="data-dir-row"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="data-dir-path"]').text().length).toBeGreaterThan(0)
    await wrapper.get('[data-testid="open-data-dir"]').trigger('click')
    await settle(200)
    expect(openDirSpy).toHaveBeenCalledTimes(1)
  })

  it('R8: prevents Android soft-keyboard double-lift with --ime-lift and keeps mobile DNS Query controls aligned', async () => {
    // 1. Android native bridge: WebView shrinks natively, so --ime-lift stays 0px while --native-ime & data-keyboard track IME
    window.BillowInsets = {
      get: () => JSON.stringify({ top: 28, right: 0, bottom: 16, left: 0, ime: 312 }),
    }
    const dispose = installInsets()
    expect(document.documentElement.hasAttribute('data-keyboard')).toBe(true)
    expect(document.documentElement.style.getPropertyValue('--native-ime')).toBe('312px')
    expect(document.documentElement.style.getPropertyValue('--ime-lift')).toBe('0px')
    dispose()

    // 2. iOS / mobile web (no window.BillowInsets): --ime-lift equals --native-ime
    delete window.BillowInsets
    applyInsets({ top: 47, right: 0, bottom: 34, left: 0, ime: 312 })
    expect(document.documentElement.hasAttribute('data-keyboard')).toBe(true)
    expect(document.documentElement.style.getPropertyValue('--native-ime')).toBe('312px')
    expect(document.documentElement.style.getPropertyValue('--ime-lift')).toBe('312px')
    applyInsets({ top: 47, right: 0, bottom: 34, left: 0, ime: 0 })
    expect(document.documentElement.hasAttribute('data-keyboard')).toBe(false)
    expect(document.documentElement.style.getPropertyValue('--ime-lift')).toBe('0px')

    // 3. Mobile DNS Query layout & submission
    const { wrapper } = await mountApp({ platform: 'android' }, 390)
    await connect(wrapper)
    await wrapper.get('.tabbar [data-page="settings"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="open-tools"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="tool-grid"] [data-tool="dns-query"]').trigger('click')
    await vi.dynamicImportSettled()
    await settle(80)

    const row = body().find('.dns-query-row')
    expect(row.exists()).toBe(true)
    expect(row.classes()).toContain('compact')
    const controls = row.find('.dns-query-controls')
    expect(controls.exists()).toBe(true)
    expect(controls.find('[data-testid="dns-query-type"]').exists()).toBe(true)
    expect(controls.find('[data-testid="dns-query-submit"]').exists()).toBe(true)

    await body().get('[data-testid="dns-query-name"]').setValue('example.com')
    await body().get('[data-testid="dns-query-form"]').trigger('submit')
    await settle(150)
    expect(body().find('[data-testid="dns-query-result"]').exists()).toBe(true)
  })
})
