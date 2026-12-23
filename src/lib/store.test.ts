import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, effectScope, provide } from 'vue'
import App from '../App.vue'
import {
  createBackend,
  demoOptionsFromUrl,
  normalizeBackupWritePassphrase,
  normalizeNodeTest,
  normalizeRemoteBackup,
  type NodeTestEvent,
} from './backend'
import { createDemoBackend, encryptDemoBackupText } from './demo'
import { applyLocale, t, tr } from './i18n'
import { looksLikeCustomNodeInput } from './links'
import {
  FAVORITE_NODES_MIGRATED_KEY,
  FAVORITE_NODES_STORAGE_KEY,
  HOME_PINNED_GROUPS_MIGRATED_KEY,
  HOME_PINNED_GROUPS_STORAGE_KEY,
} from './proxyFilters'
import { entryById, searchSettings } from './settings/catalog'
import { classifySettingsEffect, settingsEffectMessage, useSettingsSave } from './settings/save'
import { STORE, SETTINGS_TAB_ALIASES, createStore, resolvePage, resolveSettingsTab, type Store } from './store'
import {
  CUSTOM_PROFILE_ID,
  LANDING_GROUP_NAME,
  defaultSystemProxy,
  emptySnapshot,
  normalizeBandwidthTestProgress,
  normalizeExitIp,
  normalizeSnapshot,
  type BandwidthTestOptions,
  type BandwidthTestProgress,
  type BandwidthTestResult,
  type Snapshot,
  type InsightsView,
  type TrafficDetailView,
  type TrafficHistoryView,
} from './types'

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => { resolve = done })
  return { promise, resolve }
}

const cleanup: (() => void)[] = []

function setup() {
  const { backend, store } = setupLiveDemo()
  const state = vi.spyOn(backend, 'state').mockResolvedValue(emptySnapshot())
  return { backend, state, store }
}

function setupLiveDemo(profiles = true) {
  const backend = createDemoBackend({ profiles })
  const scope = effectScope()
  const store = scope.run(() => createStore(backend))!
  cleanup.push(() => { store.stop(); scope.stop() })
  return { backend, store }
}

function visibility(value: DocumentVisibilityState) {
  vi.spyOn(document, 'visibilityState', 'get').mockReturnValue(value)
  document.dispatchEvent(new Event('visibilitychange'))
}

beforeEach(() => {
  vi.useFakeTimers()
  visibility('visible')
})

afterEach(() => {
  cleanup.splice(0).forEach((stop) => stop())
  localStorage.clear()
  applyLocale('zh-CN')
  vi.restoreAllMocks()
  vi.useRealTimers()
})

describe('settings tab resolution', () => {
  it('lets a focus id pick the catalog tab that owns the row, whatever tab the caller passed', () => {
    const { store } = setup()
    const owner = entryById('test-url')!.tab
    store.openSettings('general', 'test-url')
    expect(store.page.value).toBe('settings')
    expect(store.settingsTab.value).toBe(owner)
    expect(store.settingsFocus.value).toBe('test-url')

    store.openSettings('behavior', 'dns-mode')
    expect(store.settingsTab.value).toBe(entryById('dns-mode')!.tab)
    expect(resolveSettingsTab('network', 'exit-ip')).toBe(entryById('exit-ip')!.tab)
  })

  it('keeps unknown focus ids and plain tabs, and maps the legacy behavior tab only to a tab the catalog shows', () => {
    const { store } = setup()
    store.openSettings('kernel', 'no-such-row')
    expect(store.settingsTab.value).toBe('kernel')
    expect(store.settingsFocus.value).toBe('no-such-row')
    store.openSettings('dns')
    expect(store.settingsTab.value).toBe('dns')
    expect(store.settingsFocus.value).toBeNull()

    expect(SETTINGS_TAB_ALIASES.behavior).toBe('nodes')
    // The alias lands on `nodes` once the catalog shows that tab; until then the
    // legacy page keeps working instead of falling back to General.
    const resolved = resolveSettingsTab('behavior')
    expect(['nodes', 'behavior']).toContain(resolved)
    expect(resolveSettingsTab('about')).toBe('about')
    expect(resolveSettingsTab('home')).toBe('home')
  })
})

describe('store lifecycle', () => {
  it('rejects an unapplied setting and rebases the next save on the confirmed values', async () => {
    const { backend, store } = setupLiveDemo()
    await store.start()
    const before = store.snapshot.value
    const reply = deferred<Snapshot>()
    const save = vi.spyOn(backend, 'saveSettings')
      .mockReturnValueOnce(reply.promise)
      .mockImplementation(async (settings) => ({ ...store.snapshot.value, settings, input_error: null }))

    const rejected = store.saveSettings({ allow_lan: true })
    const queued = store.saveSettings({ ipv6: false })
    await flushPromises()
    expect(save).toHaveBeenCalledTimes(1)
    reply.resolve({ ...before, input_error: '监听端口已被占用' })

    expect(await rejected).toBeUndefined()
    expect(await queued).toBeDefined()
    expect(save).toHaveBeenNthCalledWith(2, { ...before.settings, ipv6: false })
    expect(store.snapshot.value.settings.allow_lan).toBe(before.settings.allow_lan)
  })

  it('preserves nested diagnostic return state and clears it on navigation and profile switches', async () => {
    const { store } = setupLiveDemo()
    await store.start()
    store.go('connections')
    store.connectionReturn.value = {
      sessionId: store.connectionSessionId.value,
      targetPage: 'rules',
      tab: 'active',
      query: 'openai.com',
      routeFilter: 'reject',
      protocolFilter: 'tcp',
      activeOnly: true,
      quickProcess: 'curl',
      quickHost: 'openai.com',
      sortKey: 'time',
      sortDir: 'desc',
      listScrollTop: 120,
      paused: false,
      pausedAt: null,
      frozenRows: [],
      frozenIds: [],
      frozenTotal: 0,
      frozenUp: null,
      frozenDown: null,
      connectionKey: null,
      detailFromClosed: false,
      rulePolicy: 'DIRECT',
    }

    // Hop 1: connections -> rules
    store.openRuleMatch({ target: 'openai.com', dstPort: 443, process: 'curl', fromConnections: true })
    expect(store.page.value).toBe('rules')
    expect(store.connectionReturn.value?.targetPage).toBe('rules')
    expect(store.diagnosticTarget.value).toEqual({
      kind: 'rule-match',
      target: 'openai.com',
      dstPort: 443,
      process: 'curl',
    })

    // Hop 2: rules -> resources (saving ruleReturn first)
    const ruleReturn = {
      sessionId: store.connectionSessionId.value,
      profileId: store.snapshot.value.active_id,
      targetPage: 'resources' as const,
      query: 'cn',
      kindFilter: 'all',
      proxyFilter: 'all',
      disabledOnly: false,
      listScrollTop: 64,
      limit: 400,
      matcherOpen: true,
      matchTarget: 'openai.com',
      matchPort: '443',
      matchProcess: 'curl',
      matchResult: null,
    }
    store.ruleReturn.value = ruleReturn
    store.openProvider('rule', 'cn-domains')
    expect(store.page.value).toBe('resources')
    expect(store.ruleReturn.value?.targetPage).toBe('resources')
    // connectionReturn MUST survive the nested rules -> resources hop
    expect(store.connectionReturn.value?.query).toBe('openai.com')

    // Return 1: resources -> rules
    store.go('rules')
    expect(store.page.value).toBe('rules')
    expect(store.ruleReturn.value?.query).toBe('cn')
    expect(store.connectionReturn.value?.query).toBe('openai.com')

    // Return 2: rules -> connections
    store.go('connections')
    expect(store.page.value).toBe('connections')
    expect(store.connectionReturn.value?.query).toBe('openai.com')
    expect(store.ruleReturn.value).toBeNull()

    // Navigating away to an unrelated page clears connectionReturn
    store.go('settings')
    expect(store.connectionReturn.value).toBeNull()

    const connecting = store.connect()
    await vi.advanceTimersByTimeAsync(650)
    await connecting
    expect(store.snapshot.value.connected).toBe(true)
    const beforeSession = store.connectionSessionId.value
    const other = store.snapshot.value.profiles.find((profile) => !profile.current)
    expect(other).toBeDefined()

    store.ruleReturn.value = {
      ...ruleReturn,
      sessionId: beforeSession,
      profileId: store.snapshot.value.active_id,
    }
    store.openRuleMatch({ target: 'github.com' })
    expect(store.ruleReturn.value?.sessionId).toBe(beforeSession)
    expect(store.diagnosticTarget.value?.kind).toBe('rule-match')

    const switching = store.enable(other!.id)
    await vi.advanceTimersByTimeAsync(650)
    await switching
    expect(store.snapshot.value.connected).toBe(true)
    expect(store.snapshot.value.active_id).toBe(other!.id)
    expect(store.connectionSessionId.value).toBe(beforeSession + 1)
    expect(store.ruleReturn.value).toBeNull()
    expect(store.diagnosticTarget.value).toBeNull()
  })

  it('reattaches a fresh iOS host to an existing tunnel and retires only the obsolete kernel error', async () => {
    const { store, backend, state } = setup()
    const engine = { engine: 'rust' as const, connected: true, installed: true, detailsAvailable: true,
      version: 'active-config', engineVersion: '0.1.5', lastError: null }
    const live: Snapshot = { ...emptySnapshot(), platform: 'ios', connected: true, vpn: true, kernel_running: true,
      running_engine: 'rust', engine_version: '0.1.5', kernel_uptime_secs: 185, packet_controller_ready: true,
      packet_session_state: 'connected', ios_engines: [engine] }
    const stale: Snapshot = { ...live, packet_session_state: 'unknown', packet_controller_ready: false, failure: '内核没有运行' }
    state.mockResolvedValueOnce(stale).mockResolvedValue(live)
    const extraQuery = vi.spyOn(backend, 'iosEngines')
    await store.start()
    await flushPromises()
    expect(store.lastActionError.value).toBe('内核没有运行')
    window.dispatchEvent(new Event('billow-ios-foreground'))
    await flushPromises()
    expect(store.lastActionError.value).toBeNull()
    expect(store.snapshot.value).toMatchObject({ connected: true, kernel_running: true, kernel_uptime_secs: 185 })
    expect(extraQuery).not.toHaveBeenCalled()
    state.mockResolvedValue({ ...live, failure: '订阅更新失败' })
    window.dispatchEvent(new Event('billow-ios-foreground'))
    await flushPromises()
    expect(store.lastActionError.value).toBe('订阅更新失败')
  })

  it('coalesces native status notifications and ignores a stale offline poll before reconnecting the UI', async () => {
    const { store, backend, state } = setup()
    const live: Snapshot = { ...emptySnapshot(), platform: 'ios', connected: true, kernel_running: true,
      vpn: true, running_engine: 'rust', packet_session_state: 'connected', packet_controller_ready: false, ios_engines: [] }
    const offline: Snapshot = { ...live, connected: false, vpn: false, kernel_running: false, running_engine: null, packet_session_state: 'disconnected' }
    state.mockResolvedValue(live)
    const extraQuery = vi.spyOn(backend, 'iosEngines')
    await store.start()
    await flushPromises()
    const delayed = deferred<Snapshot>()
    state.mockClear().mockReturnValueOnce(delayed.promise)
    window.dispatchEvent(new Event('billow-ios-foreground'))
    window.dispatchEvent(new Event('billow-ios-vpn-status'))
    window.dispatchEvent(new Event('billow-ios-vpn-status'))
    expect(state).toHaveBeenCalledTimes(1)
    delayed.resolve(offline)
    await vi.advanceTimersByTimeAsync(0)
    await flushPromises()
    expect(state).toHaveBeenCalledTimes(2)
    expect(store.connected.value).toBe(true)
    expect(extraQuery).not.toHaveBeenCalled()
    visibility('hidden')
    window.dispatchEvent(new Event('billow-ios-vpn-status'))
    await vi.advanceTimersByTimeAsync(10_000)
    expect(state).toHaveBeenCalledTimes(2)
    state.mockResolvedValue(offline)
    visibility('visible')
    await flushPromises()
    expect(store.connected.value).toBe(false)
  })

  it.each([[undefined, 10], ['connected', 5]] as const)(
    'keeps applying traffic samples when every iOS VPN read triggers status %s', async (status, reads) => {
      const { store, state } = setup()
      const live: Snapshot = { ...emptySnapshot(), platform: 'ios', connected: true,
        kernel_running: true, vpn: true, packet_session_state: 'connected', ios_engines: [] }
      state.mockResolvedValue(live)
      await store.start()

      let notifications = 30
      state.mockClear().mockImplementation(async () => {
        if (notifications-- > 0) {
          window.dispatchEvent(new CustomEvent('billow-ios-vpn-status', { detail: { status } }))
        }
        return { ...live, upload: 300, download: 900 }
      })
      await vi.advanceTimersByTimeAsync(5000)
      expect(state).toHaveBeenCalledTimes(reads)
      expect(store.trafficSamples.value).toBe(5)
      expect(store.traffic.value.down.at(-1)).toBe(900)
    },
  )

  it.each(['ios', 'android'] as const)('samples a connected %s settings page less often and refreshes the home view on return', async (platform) => {
    const { store, state } = setup()
    state.mockResolvedValue({ ...emptySnapshot(), platform, connected: true, kernel_running: true,
      vpn: true, running_engine: 'rust', packet_session_state: 'connected', packet_controller_ready: true, ios_engines: [] })
    await store.start()
    await flushPromises()
    store.go('settings')
    state.mockClear()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(state).toHaveBeenCalledTimes(2)
    store.go('home')
    await flushPromises()
    expect(state).toHaveBeenCalledTimes(3)
    await vi.advanceTimersByTimeAsync(1000)
    expect(state).toHaveBeenCalledTimes(4)
  })

  it('keeps the reported autostart state and shows a failed toggle', async () => {
    const { store, backend } = setup()
    const app = { ...await backend.appInfo(), autostart: true }
    store.app.value = app
    const save = vi.spyOn(backend, 'setAutostart').mockRejectedValueOnce('Access denied')
    const disabling = store.setAutostart(false)
    expect(store.busy.autostart).toBe(true)
    await store.setAutostart(false)
    await disabling
    expect(save).toHaveBeenCalledTimes(1)
    expect(store.app.value?.autostart).toBe(true)
    expect(store.busy.autostart).toBe(false)
    expect(store.toasts.value[0]).toMatchObject({ tone: 'error', text: expect.stringContaining('Access denied') })
    save.mockResolvedValueOnce({ ...app, autostart: false })
    await store.setAutostart(false)
    expect(store.app.value?.autostart).toBe(false)
  })

  it('navigates immediately and coalesces pending page writes in order', async () => {
    const { store, backend } = setup()
    const first = deferred<void>()
    const save = vi.spyOn(backend, 'setEntry').mockReturnValueOnce(first.promise).mockResolvedValue(undefined)
    store.go('proxies')
    store.go('rules')
    store.go('logs')
    store.go('logs')
    expect(store.page.value).toBe('logs')
    expect(save.mock.calls).toEqual([['proxies']])
    first.resolve()
    await vi.advanceTimersByTimeAsync(0)
    expect(save.mock.calls).toEqual([['proxies'], ['logs']])
  })

  it('shares an active subscription download between a manual update and a batch', async () => {
    const { backend, state, store } = setup()
    const adding = backend.addSubscription('https://example.org/sub')
    await vi.runAllTimersAsync()
    const initial = await adding
    const id = initial.profiles.find((profile) => profile.source === 'https://example.org/sub')!.id
    initial.active_id = id
    state.mockResolvedValue(initial)
    await store.start()
    const download = deferred<Snapshot>()
    const refresh = vi.spyOn(backend, 'refresh').mockReturnValue(download.promise)
    const activate = vi.spyOn(backend, 'update')
    const manual = store.update(id)
    const batch = store.updateAll([id, id])
    await Promise.resolve()
    expect(refresh.mock.calls).toEqual([[id]])
    expect(activate).not.toHaveBeenCalled()
    expect(store.busy[`update:${id}`]).toBe(true)
    download.resolve(initial)
    await Promise.all([manual, batch])
    expect(store.busy[`update:${id}`]).toBeUndefined()
    expect(store.refreshProgress.value).toEqual({ done: 1, total: 1, failed: 0 })
  })

  it('releases feedback for a deleted subscription and discards its late update', async () => {
    const { backend, state, store } = setup()
    const adding = backend.addSubscription('https://example.org/sub')
    await vi.runAllTimersAsync()
    const initial = await adding
    const id = initial.profiles.find((profile) => profile.source === 'https://example.org/sub')!.id
    state.mockResolvedValue(initial)
    await store.start()

    const download = deferred<Snapshot>()
    vi.spyOn(backend, 'refresh').mockReturnValue(download.promise)
    const update = store.update(id)
    await Promise.resolve()
    expect(store.profileUpdates[id]?.state).toBe('updating')

    const removed = { ...initial, profiles: initial.profiles.filter((profile) => profile.id !== id) }
    vi.spyOn(backend, 'remove').mockResolvedValue(removed)
    await store.remove(id)
    expect(store.profileUpdates[id]).toBeUndefined()
    expect(store.busy[`update:${id}`]).toBeUndefined()

    download.resolve(initial)
    await update
    expect(store.snapshot.value.profiles.some((profile) => profile.id === id)).toBe(false)
    expect(store.profileUpdates[id]).toBeUndefined()
  })

  it('preserves unaffected groups and log rows when one group changes', async () => {
    const { store, state } = setup()
    const catalog: Snapshot['node_catalog'] = ['a', 'b'].map((name) => ({ name, kind: 'manual', now: '',
      sort: 'default', group_type: 'select', icon: null, nodes: [] }))
    const logs: Snapshot['logs'] = [{ level: 'info', message: 'ready', time_ms: 1 }]
    state.mockResolvedValue({ ...emptySnapshot(), node_catalog: catalog, logs })
    await store.start()
    const changed = structuredClone(catalog)
    changed[1]!.now = 'new'
    state.mockResolvedValue({ ...emptySnapshot(), node_catalog: changed, logs: structuredClone(logs) })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.snapshot.value.node_catalog[0]).toBe(catalog[0])
    expect(store.snapshot.value.node_catalog[1]!.now).toBe('new')
    expect(store.snapshot.value.logs).toBe(logs)
  })

  it('keeps the proxy catalog stable on traffic-only polls, but applies changed members and selection', async () => {
    const { store, state } = setup()
    const catalog: Snapshot['node_catalog'] = [{ name: 'Available', kind: 'manual', now: 'a', sort: 'default',
      group_type: 'select', icon: null, nodes: [{ name: 'a', node_type: 'ss', tags: [], delay_ms: null, failed: false, selected: true }] }]
    state.mockResolvedValue({ ...emptySnapshot(), node_catalog: catalog })
    await store.start()
    state.mockResolvedValue({ ...emptySnapshot(), upload: 10, node_catalog: structuredClone(catalog) })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.snapshot.value.node_catalog).toBe(catalog)
    const changed = structuredClone(catalog)
    changed[0]!.now = 'b'
    changed[0]!.nodes[0]!.selected = false
    changed[0]!.nodes.push({ name: 'b', node_type: 'vmess', tags: [], delay_ms: 18, failed: false, selected: true })
    state.mockResolvedValue({ ...emptySnapshot(), node_catalog: changed })
    await vi.advanceTimersByTimeAsync(3000)
    expect(store.snapshot.value.node_catalog).toBe(changed)
    expect(store.snapshot.value.node_catalog[0]!.now).toBe('b')
  })

  it('retains app list identity but publishes changed node capabilities', async () => {
    const { store, state } = setup()
    const initial = emptySnapshot()
    initial.installed = [{ name: 'Browser', package_name: 'com.example.browser', system: false }]
    initial.excluded = ['com.example.browser']
    initial.node_catalog = [{ name: 'Available', kind: 'manual', now: 'a', sort: 'default',
      group_type: 'select', icon: null, nodes: [{ name: 'a', node_type: 'ss', tags: [], delay_ms: null, failed: false, selected: true }] }]
    state.mockResolvedValue(initial)
    await store.start()
    const changed = structuredClone(initial)
    changed.node_catalog[0]!.nodes[0]!.tags = ['UDP']
    state.mockResolvedValue(changed)
    await vi.advanceTimersByTimeAsync(3000)
    expect(store.snapshot.value.installed).toBe(initial.installed)
    expect(store.snapshot.value.excluded).toBe(initial.excluded)
    expect(store.snapshot.value.node_catalog[0]!.nodes[0]!.tags).toEqual(['UDP'])
  })

  it('publishes changes to group pinning, visibility and structured log hints on poll', async () => {
    const { store, state } = setup()
    const initial = emptySnapshot()
    initial.node_catalog = [{ name: 'Auto', kind: 'auto', now: 'a', sort: 'default',
      group_type: 'url-test', icon: null, nodes: [], pinnable: true, hidden: false, fixed: null }]
    initial.logs = [{ time_ms: 1, level: 'error', message: 'listen', hint: 'port', hint_kind: 'socks' }]
    state.mockResolvedValue(initial)
    await store.start()
    const changed = structuredClone(initial)
    Object.assign(changed.node_catalog[0]!, { hidden: true, fixed: 'a' })
    changed.logs[0]!.hint_kind = 'mixed'
    state.mockResolvedValue(changed)
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.snapshot.value.node_catalog[0]).toMatchObject({ hidden: true, fixed: 'a' })
    expect(store.snapshot.value.logs[0]?.hint_kind).toBe('mixed')

    const next = structuredClone(changed)
    next.node_catalog[0]!.pinnable = false
    state.mockResolvedValue(next)
    await vi.advanceTimersByTimeAsync(3000)
    expect(store.snapshot.value.node_catalog[0]?.pinnable).toBe(false)
  })

  it('suspends polling while hidden and refreshes immediately on return', async () => {
    const { store, state } = setup()
    await store.start()
    visibility('hidden')
    expect(vi.getTimerCount()).toBe(0)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(state).toHaveBeenCalledTimes(1)
    visibility('visible')
    await vi.advanceTimersByTimeAsync(0)
    expect(state).toHaveBeenCalledTimes(2)
    expect(state).toHaveBeenLastCalledWith(false)
    expect(vi.getTimerCount()).toBe(1)
  })

  it('refreshes the active connections while a separate operation is pending', async () => {
    const { store, state } = setup()
    const initial = {
      ...emptySnapshot(),
      connected: true,
      active_id: 'profile',
      engine_identity: 'running-engine',
      connection_total: 8,
    }
    state.mockResolvedValue(initial)
    await store.start()
    store.go('connections')
    store.busy.backup = true

    state.mockResolvedValue({ ...initial, connection_total: 10, upload_total: 1234, notice: 'stale operation state' })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.snapshot.value.connection_total).toBe(10)
    expect(store.snapshot.value.upload_total).toBe(1234)
    expect(store.snapshot.value.notice).toBeNull()
    expect(state).toHaveBeenLastCalledWith(true)

    state.mockResolvedValue({ ...initial, engine_identity: 'replacement', connection_total: 2 })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.snapshot.value.connection_total).toBe(10)
  })

  it('counts measured rates and resets the chart when a running kernel is replaced', async () => {
    const { store, state } = setup()
    const connected = { ...emptySnapshot(), connected: true, kernel_running: true, engine_identity: 'first' }
    state.mockResolvedValue(connected)
    await store.start()
    await vi.advanceTimersByTimeAsync(2000)
    expect(store.trafficSamples.value).toBe(0)
    state.mockResolvedValue({ ...connected, upload: 0, download: 0 })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.trafficSamples.value).toBe(1)
    state.mockResolvedValue({ ...connected, upload: 123, download: 456 })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.traffic.value.down.at(-1)).toBe(456)
    const replacement = { ...connected, engine_identity: 'replacement' }
    state.mockResolvedValue(replacement)
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.trafficSamples.value).toBe(0)
    expect(store.traffic.value.down).not.toContain(456)
    state.mockResolvedValue({ ...replacement, upload: 0, download: 0 })
    await vi.advanceTimersByTimeAsync(1000)
    expect(store.trafficSamples.value).toBe(1)
  })

  it('does not publish or schedule a poll that finishes after stop', async () => {
    const { store, state } = setup()
    await store.start()
    const pending = deferred<Snapshot>()
    state.mockReturnValueOnce(pending.promise)
    await vi.advanceTimersByTimeAsync(1000)
    store.stop()
    pending.resolve({ ...emptySnapshot(), notice: 'obsolete' })
    await vi.advanceTimersByTimeAsync(0)
    expect(store.snapshot.value.notice).toBeNull()
    expect(vi.getTimerCount()).toBe(0)
  })

  it.each(['onChange', 'onNodeTest'] as const)('releases %s if registration finishes after stop', async (event) => {
    const { store, backend } = setup()
    const pending = deferred<() => void>()
    const unsubscribe = vi.fn()
    const registration = vi.spyOn(backend, event).mockReturnValue(pending.promise)
    const starting = store.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(registration).toHaveBeenCalledTimes(1)
    store.stop()
    pending.resolve(unsubscribe)
    await starting
    expect(unsubscribe).toHaveBeenCalledTimes(1)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('keeps one request in flight across visibility changes', async () => {
    const { store, state } = setup()
    await store.start()
    const pending = deferred<Snapshot>()
    state.mockReturnValueOnce(pending.promise)
    await vi.advanceTimersByTimeAsync(1000)
    visibility('hidden')
    visibility('visible')
    await vi.advanceTimersByTimeAsync(3000)
    expect(state).toHaveBeenCalledTimes(2)
    visibility('hidden')
    pending.resolve(emptySnapshot())
    await vi.advanceTimersByTimeAsync(0)
    expect(vi.getTimerCount()).toBe(0)
    visibility('visible')
    await vi.advanceTimersByTimeAsync(0)
    expect(state).toHaveBeenCalledTimes(3)
    expect(vi.getTimerCount()).toBe(1)
  })

  it('starts only once and releases both listeners on repeated stop', async () => {
    const { store, backend, state } = setup()
    const changes = vi.fn()
    const nodes = vi.fn()
    vi.spyOn(backend, 'onChange').mockResolvedValue(changes)
    vi.spyOn(backend, 'onNodeTest').mockResolvedValue(nodes)
    await Promise.all([store.start(), store.start()])
    expect(state).toHaveBeenCalledTimes(1)
    expect(vi.getTimerCount()).toBe(1)
    store.stop()
    store.stop()
    expect(changes).toHaveBeenCalledTimes(1)
    expect(nodes).toHaveBeenCalledTimes(1)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('ignores an old initialization after a new start', async () => {
    const { store, state } = setup()
    const pending = deferred<Snapshot>()
    state.mockReturnValueOnce(pending.promise)
    const first = store.start()
    await vi.advanceTimersByTimeAsync(0)
    store.stop()
    await store.start()
    pending.resolve({ ...emptySnapshot(), notice: 'old session' })
    await first
    expect(store.snapshot.value.notice).toBeNull()
    expect(vi.getTimerCount()).toBe(1)
  })

  it('prunes superseded iOS versions but keeps the one a running extension reports', async () => {
    const { backend, store } = setup()
    store.app.value = {
      version: '0.1.33', platform: 'ios', autostart: false,
      close_to_tray: true, silent_start: false, release_ui_on_close: false,
      auto_exit_ip: false, traffic_history: false, show_tray_speed: false, data_dir: null,
    }
    vi.spyOn(backend, 'iosEngines').mockResolvedValue([
      { engine: 'mihomo', installed: true, connected: true, version: 'v1', engineVersion: null, lastError: null },
      { engine: 'rust', installed: true, connected: false, version: 'v2', engineVersion: null, lastError: null },
    ])
    vi.spyOn(backend, 'iosPrepareActive').mockResolvedValue({
      version: 'v3', engines: ['mihomo', 'rust'], files: 3,
    })
    const prune = vi.spyOn(backend, 'iosPrune').mockResolvedValue(undefined)
    await store.prepareIosResources()
    expect(prune).toHaveBeenCalledWith(['v3', 'v1', 'v2'])
  })

  it('bounds toast timers to visible messages and clears them on stop', () => {
    const { store } = setup()
    for (let i = 0; i < 100; i += 1) store.toast(`message ${i}`)
    expect(store.toasts.value).toHaveLength(4)
    expect(vi.getTimerCount()).toBe(4)
    store.stop()
    expect(vi.getTimerCount()).toBe(0)
    expect(store.toasts.value).toHaveLength(0)
  })

  it('deduplicates active toasts with the same tone and text, supports dedupe:false and respects paused state', async () => {
    const { store } = setup()
    const firstClick = vi.fn()
    const secondClick = vi.fn()

    store.toast('连接失败', 'error', { label: '重试', onClick: firstClick })
    expect(store.toasts.value).toHaveLength(1)
    const firstId = store.toasts.value[0]!.id

    await vi.advanceTimersByTimeAsync(4000)
    expect(store.toasts.value).toHaveLength(1)

    // Same tone + text updates in-place and resets the 5200ms timer.
    store.toast('连接失败', 'error', { label: '立即重试', onClick: secondClick })
    expect(store.toasts.value).toHaveLength(1)
    expect(store.toasts.value[0]!.id).toBe(firstId)
    expect(store.toasts.value[0]!.action?.label).toBe('立即重试')
    expect(store.toasts.value[0]!.action?.onClick).toBe(secondClick)

    // Refreshing a paused toast keeps it paused instead of restarting the timer.
    store.pauseToast(firstId)
    store.toast('连接失败', 'error', { label: '继续重试', onClick: secondClick })
    await vi.advanceTimersByTimeAsync(10_000)
    expect(store.toasts.value.some((item) => item.id === firstId)).toBe(true)
    store.resumeToast(firstId)

    // Explicit dedupe: false allows repeated identical prompts.
    store.toast('连接失败', 'error', { dedupe: false })
    expect(store.toasts.value.filter((item) => item.tone === 'error')).toHaveLength(2)

    // Different tone with same text is kept separate.
    store.toast('连接失败', 'info')
    expect(store.toasts.value).toHaveLength(3)

    await vi.advanceTimersByTimeAsync(5300)
    expect(store.toasts.value.some((item) => item.id === firstId)).toBe(false)
  })

  it('attaches real interactive retry actions on subscription update failure and renders clickable .toast-action in App', async () => {
    const { backend, state, store } = setup()
    const adding = backend.addSubscription('https://example.org/sub')
    await vi.runAllTimersAsync()
    const initial = await adding
    const id = initial.profiles.find((profile) => profile.source === 'https://example.org/sub')!.id
    state.mockResolvedValue(initial)
    await store.start()

    const refresh = vi
      .spyOn(backend, 'refresh')
      .mockRejectedValueOnce(new Error('网络超时'))
      .mockResolvedValueOnce(initial)

    await store.update(id)
    const errToast = store.toasts.value.find((item) => item.tone === 'error' && item.text.includes('网络超时'))
    expect(errToast?.action?.label).toBe('重试')
    errToast?.action?.onClick()
    await vi.advanceTimersByTimeAsync(0)
    expect(refresh).toHaveBeenCalledTimes(2)

    // Verify App.vue renders .toast-action, pauses on focusin, invokes onClick and dismisses.
    const appBackend = createDemoBackend()
    const wrapper = mount(App, { props: { backend: appBackend, width: 1200 }, attachTo: document.body })
    cleanup.push(() => wrapper.unmount())
    await vi.advanceTimersByTimeAsync(50)
    await flushPromises()

    const appStore = (wrapper.vm as unknown as { store: Store }).store
    const onAction = vi.fn()
    appStore.toast('已添加订阅，点击即可启用', 'success', { label: '查看配置', onClick: onAction })
    await flushPromises()

    const actionBtn = wrapper.find('[data-testid="toast-action"]')
    expect(actionBtn.exists()).toBe(true)
    expect(actionBtn.text()).toBe('查看配置')

    await wrapper.find('.toast').trigger('focusin')
    await vi.advanceTimersByTimeAsync(10_000)
    expect(wrapper.find('[data-testid="toast-action"]').exists()).toBe(true)

    await actionBtn.trigger('click')
    await flushPromises()
    expect(onAction).toHaveBeenCalledTimes(1)
    expect(wrapper.find('.toast').exists()).toBe(false)
  })

  it('exposes customNodeImportRequest for cross-view handoff and detects custom node inputs', () => {
    const { store } = setup()
    expect(store.customNodeImportRequest.value).toBeNull()
    store.customNodeImportRequest.value = 'vless://uuid@example.com:443#Node'
    expect(store.customNodeImportRequest.value).toBe('vless://uuid@example.com:443#Node')

    expect(looksLikeCustomNodeInput('vless://uuid@example.com:443#HK')).toBe(true)
    expect(looksLikeCustomNodeInput('hy2://pwd@example.com:443#JP')).toBe(true)
    expect(looksLikeCustomNodeInput('http://user:pass@proxy.example.com:8080')).toBe(true)
    expect(looksLikeCustomNodeInput('proxies:\n  - name: demo\n    type: ss\n    server: 1.2.3.4')).toBe(true)
    expect(looksLikeCustomNodeInput('https://sub.example.com/clash?token=abc')).toBe(false)
    expect(looksLikeCustomNodeInput('   ')).toBe(false)
  })
})

describe('closed connections across pages', () => {
  const row = (id: string) => ({
    id, host: `${id}.example`, outbound: '节点选择', network: 'tcp', conn_type: '', destination: '', source: '',
    process: '', rule: '', rule_payload: '', chains: [], upload: 0, download: 0, start: '',
  })

  it('does not call open connections closed when a poll away from the page only carries the count', async () => {
    const { store, state } = setup()
    const live = { ...emptySnapshot(), connected: true, kernel_running: true }
    const details = { ...live, connections: [row('a'), row('b')], connection_total: 2 }
    state.mockResolvedValue(details)
    await store.start()
    expect(store.snapshot.value.connections).toHaveLength(2)

    // Pages other than Connections poll the count without the rows.
    state.mockResolvedValue({ ...live, connections: [], connection_total: 2 })
    await vi.advanceTimersByTimeAsync(3100)
    expect(store.snapshot.value.connections).toHaveLength(0)
    expect(store.closedConnections.value).toEqual([])

    // Back with rows: only the connection that really ended is listed.
    state.mockResolvedValue({ ...details, connections: [row('b')], connection_total: 1 })
    await vi.advanceTimersByTimeAsync(3100)
    expect(store.closedConnections.value.map((item) => item.id)).toEqual(['a'])

    // A count of zero does mean that everything ended.
    state.mockResolvedValue({ ...live, connections: [], connection_total: 0 })
    await vi.advanceTimersByTimeAsync(3100)
    expect(store.closedConnections.value.map((item) => item.id)).toEqual(['b', 'a'])
  })
})

describe('traffic history reads', () => {
  it('coalesces rapid range changes and discards the superseded result', async () => {
    const { store, backend } = setup()
    const today = await backend.trafficHistory('today')
    const first = deferred<TrafficHistoryView>()
    const last = deferred<TrafficHistoryView>()
    const read = vi.spyOn(backend, 'trafficHistory')
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(last.promise)

    store.openTrafficStats()
    void store.loadTrafficStats('today')
    await Promise.resolve()
    void store.loadTrafficStats('7d')
    const latest = store.loadTrafficStats('30d')
    expect(read.mock.calls).toEqual([['today', null, null]])

    first.resolve(today)
    await Promise.resolve()
    expect(read.mock.calls).toEqual([['today', null, null], ['30d', null, null]])
    expect(store.trafficStats.value).toBeNull()
    expect(store.trafficStatsBusy.value).toBe(true)

    const month = { ...today, from: '2026-11-01' }
    last.resolve(month)
    expect(await latest).toBe(month)
    expect(store.trafficStats.value).toBe(month)
    expect(store.trafficStatsBusy.value).toBe(false)
  })

  it('releases loaded rows and drops reads that complete after closing', async () => {
    const { store, backend } = setup()
    const today = await backend.trafficHistory('today')
    const read = vi.spyOn(backend, 'trafficHistory').mockResolvedValue(today)
    await store.setTrafficRecording(true)
    expect(read).not.toHaveBeenCalled()

    store.openTrafficStats()
    await store.loadTrafficStats()
    expect(store.trafficStats.value).toBe(today)

    const next = deferred<TrafficHistoryView>()
    read.mockReturnValueOnce(next.promise)
    const inFlight = store.loadTrafficStats('7d')
    await Promise.resolve()
    store.releaseTrafficStats()
    expect(store.trafficStats.value).toBeNull()
    expect(store.trafficStatsBusy.value).toBe(false)
    next.resolve(today)
    expect(await inFlight).toBeUndefined()
    expect(store.trafficStats.value).toBeNull()
    expect(store.trafficStatsRange.value.range).toBe('7d')
  })
})

describe('traffic insights and detail reads', () => {
  const insights = (name: string): InsightsView => ({
    apps: [{ name, upload: 1, download: 1, proxy: 2, direct: 0 }],
    domains: [],
    proxy: 2,
    direct: 0,
  })

  async function withInsights() {
    const { store, backend } = setup()
    store.app.value = { ...(await backend.appInfo()), traffic_history: true, traffic_insights: true }
    return { store, backend }
  }

  it('never lets an older insights response replace a newer one or a clear', async () => {
    const { store, backend } = await withInsights()
    const first = deferred<InsightsView>()
    const second = deferred<InsightsView>()
    const third = deferred<InsightsView>()
    vi.spyOn(backend, 'trafficInsights')
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise)
      .mockReturnValueOnce(third.promise)

    const old = store.loadTrafficInsights('today')
    const latest = store.loadTrafficInsights('7d')
    second.resolve(insights('new'))
    expect((await latest)?.apps[0]?.name).toBe('new')
    first.resolve(insights('old'))
    expect(await old).toBeNull()
    expect(store.trafficInsights.value?.apps[0]?.name).toBe('new')
    expect(store.trafficInsightsBusy.value).toBe(false)

    const beforeClear = store.loadTrafficInsights('today')
    await store.clearTrafficInsights()
    third.resolve(insights('cleared'))
    expect(await beforeClear).toBeNull()
    expect(store.trafficInsights.value?.apps).toEqual([])
  })

  it('keeps the rows on a failed refresh and reports a repeated reason once', async () => {
    const { store, backend } = await withInsights()
    const read = vi.spyOn(backend, 'trafficInsights').mockResolvedValue(insights('kept'))
    await store.loadTrafficInsights('today')
    read.mockRejectedValue(new Error('offline'))
    await store.loadTrafficInsights('today')
    await store.loadTrafficInsights('today')
    expect(store.trafficInsights.value?.apps[0]?.name).toBe('kept')
    expect(store.trafficInsightsError.value).toBe('offline')
    expect(store.toasts.value.filter((item) => item.text.includes('offline'))).toHaveLength(1)
    read.mockResolvedValue(insights('back'))
    await store.loadTrafficInsights('today')
    expect(store.trafficInsightsError.value).toBeNull()
  })

  it('shows only the newest detail, keeps it on failure and drops it on close', async () => {
    const { store, backend } = await withInsights()
    const detail = async (name: string) => ({ ...(await backend.trafficDetail('app', name)), name })
    const [a, b] = [await detail('a'), await detail('b')]
    const slow = deferred<TrafficDetailView>()
    const late = deferred<TrafficDetailView>()
    const read = vi.spyOn(backend, 'trafficDetail')
      .mockReturnValueOnce(slow.promise)
      .mockResolvedValueOnce(b)
      .mockRejectedValueOnce(new Error('busy'))
      .mockReturnValueOnce(late.promise)

    const first = store.loadTrafficDetail('app', 'a', '2026-12-01', '2026-12-02')
    await store.loadTrafficDetail('domain', 'b')
    slow.resolve(a)
    expect(await first).toBeNull()
    expect(store.trafficDetail.value).toBe(b)
    expect(read.mock.calls).toEqual([['app', 'a', '2026-12-01', '2026-12-02'], ['domain', 'b', null, null]])

    expect(await store.loadTrafficDetail('node', 'c')).toBeNull()
    expect(store.trafficDetail.value).toBe(b)
    expect(store.trafficDetailError.value).toBe('busy')

    const pending = store.loadTrafficDetail('node', 'd')
    expect(store.trafficDetailBusy.value).toBe(true)
    store.closeTrafficDetail()
    late.resolve(a)
    expect(await pending).toBeNull()
    expect(store.trafficDetail.value).toBeNull()
    expect(store.trafficDetailBusy.value).toBe(false)
  })
})

describe('demo traffic scenarios', () => {
  type Sized = { upload: number; download: number }
  const bytes = (rows: Sized[]) => rows.reduce((sum, row) => sum + row.upload + row.download, 0)

  beforeEach(() => {
    vi.setSystemTime(new Date(2026, 11, 24, 15, 30))
  })

  it('selects the scenario from the page address and leaves the default alone', async () => {
    expect(demoOptionsFromUrl('?demo=latin').traffic).toBeUndefined()
    expect(demoOptionsFromUrl('?demo=traffic').traffic).toBe('history')
    expect(demoOptionsFromUrl('?demo=ios,traffic-busy').traffic).toBe('busy')
    expect(demoOptionsFromUrl('?demo=traffic-fail').traffic).toBe('fail')
    const plain = createDemoBackend()
    expect(await plain.trafficHistory('30d')).toMatchObject({ enabled: false, entries: [], recorded_since: null })
    expect((await plain.trafficDetail('app', 'Google Chrome')).links_since).toBeNull()
  })

  it('serves days, hours, insights and links that agree with each other', async () => {
    const backend = createDemoBackend({ traffic: 'history' })
    expect(await backend.appInfo()).toMatchObject({ traffic_history: true, traffic_insights: true })
    const month = await backend.trafficHistory('30d')
    expect(new Set(month.entries.map((row) => row.date)).size).toBe(30)
    expect(month.recorded_since).toBe('2026-10-11')
    expect(month.hourly_available).toBe(false)

    for (const date of ['2026-12-24', '2026-12-20']) {
      const day = await backend.trafficHistory('custom', date, date)
      expect(day.hourly_available, date).toBe(true)
      expect(bytes(day.hourly!), date).toBe(bytes(day.entries))
      expect(bytes((await backend.trafficInsights('custom', date, date)).apps), date).toBe(bytes(day.entries))
    }
    const today = await backend.trafficHistory('today')
    expect(today.hourly!.slice(16).every((slot) => slot.download === 0)).toBe(true)
    const old = await backend.trafficHistory('custom', '2026-12-10', '2026-12-10')
    expect(old).toMatchObject({ hourly_available: false, hourly: [] })
    expect(old.entries.length).toBeGreaterThan(0)

    const app = await backend.trafficDetail('app', 'Google Chrome', '2026-12-01', '2026-12-24')
    expect(app.links_since).toBe('2026-12-04')
    expect(app.daily.map((item) => item.recorded).indexOf(true)).toBe(3)
    expect(app.apps).toEqual([])
    for (const rows of [app.domains, app.nodes, app.daily]) expect(bytes(rows)).toBe(app.upload + app.download)
    expect(app.nodes.map((row) => row.name)).toContain('*direct*')
    expect(app.folded_kinds).toEqual([])
    const linked = await backend.trafficInsights('custom', '2026-12-04', '2026-12-24')
    expect(bytes(linked.apps.filter((row) => row.name === 'Google Chrome'))).toBe(app.upload + app.download)

    await backend.clearTrafficInsights()
    expect((await backend.trafficDetail('app', 'Google Chrome')).links_since).toBeNull()
    expect((await backend.trafficInsights('30d')).apps).toEqual([])
    expect((await backend.trafficHistory('30d')).entries.length).toBeGreaterThan(0)
  })

  it('tells folded domains and nodes from ones without traffic when busy', async () => {
    const backend = createDemoBackend({ traffic: 'busy' })
    const range = ['custom', '2026-12-20', '2026-12-24'] as const
    const read = async (kind: 'app' | 'domain' | 'node', name: string) => {
      const view = await backend.trafficDetail(kind, name, range[1], range[2])
      return { ...view, total: view.upload + view.download }
    }
    const listed = await backend.trafficInsights(...range)
    // Still ranked, but its links went to 其他.
    expect(listed.domains.map((row) => row.name)).toContain('site-300.example')
    const domain = await read('domain', 'site-300.example')
    expect(domain).toMatchObject({ total: 0, folded_kinds: ['app', 'domain', 'node'] })
    expect(domain.daily.every((day) => day.recorded)).toBe(true)
    expect((await read('domain', 'site-010.example')).total).toBeGreaterThan(0)

    const nodes = [...new Set((await backend.trafficHistory(...range)).entries.filter((row) => !row.direct).map((row) => row.node))]
    const totals = await Promise.all(nodes.map(async (name) => (await read('node', name)).total))
    expect(totals.filter((total) => total === 0)).toHaveLength(1)

    // Folding moves bytes between names, never out of the total.
    const app = await read('app', 'App 001')
    expect(app.total).toBe(bytes(listed.apps.filter((row) => row.name === 'App 001')))
    for (const rows of [app.domains, app.nodes, app.daily]) expect(bytes(rows)).toBe(app.total)
    expect(app.domains.at(-1)?.name).toBe('*other*')
  })

  it('reaches the recorded limits when busy and rejects every read when failing', async () => {
    const busy = await createDemoBackend({ traffic: 'busy' }).trafficInsights('30d')
    expect(busy.apps).toHaveLength(101)
    expect(busy.domains).toHaveLength(301)
    expect(busy.apps[100]!.name).toBe('*other*')
    const failing = createDemoBackend({ traffic: 'fail' })
    await expect(failing.trafficHistory('today')).rejects.toThrow('流量统计没有读取')
    await expect(failing.trafficInsights('today')).rejects.toThrow()
    await expect(failing.trafficDetail('app', 'x')).rejects.toThrow()
  })
})

describe('custom nodes & chain proxy store + demo parity', () => {
  it('previews and imports multi-protocol links (including anytls://) with partial error isolation and deduplication', async () => {
    const { store } = setupLiveDemo(true)
    const startP = store.start()
    await vi.advanceTimersByTimeAsync(200)
    await startP

    const raw = [
      'anytls://secret@anytls.example.com:443?sni=anytls.example.com#US-AnyTLS',
      'anytls://secret@anytls.example.com:443#US-AnyTLS',
      'socks5://user:pass@1.2.3.4:1080#Resi-Socks',
      'ftp://unsupported.example.com:21#Bad',
    ].join('\n')

    const preview = await store.previewCustomNodesImport(raw)
    expect(preview.parsed.map((item) => item.name)).toEqual(['US-AnyTLS', 'US-AnyTLS (2)', 'Resi-Socks'])
    expect(preview.parsed[0]?.protocol).toBe('anytls')
    expect(preview.errors).toHaveLength(1)

    const importP = store.importCustomNodes(raw, { kind: 'profile_group', group: null })
    await vi.advanceTimersByTimeAsync(200)
    const result = await importP
    expect(result?.imported).toHaveLength(3)
    expect(result?.errors).toHaveLength(1)
    expect(store.hasCustomNodes.value).toBe(true)
    expect(store.snapshot.value.node_catalog.some((g) => g.name === LANDING_GROUP_NAME)).toBe(true)

    // Toggling overlay off must remove the injected landing group cleanly
    const overlayOffP = store.setCustomNodesOverlay(false)
    await vi.advanceTimersByTimeAsync(200)
    await overlayOffP
    expect(store.customNodes.value.overlay_enabled).toBe(false)
    expect(store.snapshot.value.node_catalog.some((g) => g.name === LANDING_GROUP_NAME)).toBe(false)
  })

  it('supports SOCKS5 form save, rejects dialer cycles, auto-activates pure custom mode, and saves landing rules', async () => {
    const { store } = setupLiveDemo(false)
    const startP = store.start()
    await vi.advanceTimersByTimeAsync(200)
    await startP
    expect(store.hasProfiles.value).toBe(false)
    expect(store.customProfileActive.value).toBe(false)

    // Save node A via SOCKS5 quick form -> auto-activates pure custom mode
    const saveA = store.saveCustomNode({
      simple: {
        name: 'Home-Socks',
        protocol: 'socks5',
        server: '198.51.100.10',
        port: 1080,
        username: 'u',
        password: 'p',
        tls: false,
        skip_cert_verify: false,
        udp: true,
      },
      dialer: { kind: 'direct' },
    })
    await vi.advanceTimersByTimeAsync(200)
    await saveA
    expect(store.customProfileActive.value).toBe(true)
    expect(store.snapshot.value.active_id).toBe(CUSTOM_PROFILE_ID)
    const nodeA = store.customNodes.value.nodes[0]!

    // Save node B chained via node A
    const saveB = store.saveCustomNode({
      raw_yaml: 'name: Exit-AnyTLS\ntype: anytls\nserver: 203.0.113.5\nport: 443\npassword: pwd',
      dialer: { kind: 'custom_node', id: nodeA.id },
    })
    await vi.advanceTimersByTimeAsync(200)
    await saveB
    const nodeB = store.customNodes.value.nodes[1]!

    // Attempting to chain node A back through node B must be rejected
    const cycleP = store.saveCustomNode({
      id: nodeA.id,
      dialer: { kind: 'custom_node', id: nodeB.id },
    })
    await vi.advanceTimersByTimeAsync(200)
    const cycleRes = await cycleP
    expect(cycleRes).toBeUndefined()
    expect(store.lastRunError.value).toContain('循环引用')

    // Save AI preset + custom domain landing rules
    const rulesP = store.saveLandingRules(true, [
      { id: '', enabled: true, rule: { kind: 'preset', id: 'ai' }, target: { kind: 'custom_group' } },
      { id: '', enabled: true, rule: { kind: 'domain', pattern: 'claude.ai' }, target: { kind: 'custom_node', id: nodeB.id } },
    ])
    await vi.advanceTimersByTimeAsync(200)
    await rulesP
    expect(store.customNodes.value.rules).toHaveLength(2)
    expect(store.customNodes.value.rules[0]?.id).toBeTruthy()
  })
})

describe('UX parity & polish store + demo contract (T7)', () => {
  it('decouples manual exit IP lookup from autoExitIp and tracks stale state on switches', async () => {
    const { backend, store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()
    const exitSpy = vi.spyOn(backend, 'exitIp')

    expect(store.autoExitIp.value).toBe(false)
    // Disconnected manual lookup never invokes backend.
    expect(await store.queryExitIp({ manual: true })).toBeUndefined()
    expect(exitSpy).not.toHaveBeenCalled()

    // Connect: autoExitIp is false so no background lookup occurs.
    const connecting = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await connecting
    await flushPromises()
    expect(store.connected.value).toBe(true)
    expect(exitSpy).not.toHaveBeenCalled()

    // Non-manual call stays gated on autoExitIp.
    expect(await store.queryExitIp()).toBeUndefined()
    expect(exitSpy).not.toHaveBeenCalled()

    // Manual call succeeds while autoExitIp is false.
    const manualLookup = store.queryExitIp({ manual: true })
    await vi.advanceTimersByTimeAsync(400)
    const info = await manualLookup
    expect(info?.ip).toBe('203.0.113.42')
    expect(store.exitIp.value?.ip).toBe('203.0.113.42')
    expect(store.exitIpStale.value).toBe(false)
    expect(exitSpy).toHaveBeenCalledTimes(1)

    // Switching nodes marks stale without triggering an automatic re-query.
    const switching = store.selectNode('节点选择', '日本 01')
    await vi.advanceTimersByTimeAsync(200)
    await switching
    await flushPromises()
    expect(store.exitIpStale.value).toBe(true)
    expect(exitSpy).toHaveBeenCalledTimes(1)

    // Manual refresh clears stale state and returns updated region.
    const refreshLookup = store.queryExitIp({ manual: true })
    await vi.advanceTimersByTimeAsync(400)
    await refreshLookup
    expect(store.exitIpStale.value).toBe(false)
    expect(store.exitIp.value?.region).toBe('Japan')
    expect(exitSpy).toHaveBeenCalledTimes(2)

    // Disconnecting clears previous session's exit IP so reconnecting never displays a stale session as fresh.
    const disconnecting = store.disconnect()
    await vi.advanceTimersByTimeAsync(400)
    await disconnecting
    await flushPromises()
    expect(store.connected.value).toBe(false)
    expect(store.exitIp.value).toBeNull()
    expect(store.exitIpStale.value).toBe(false)
    expect(store.exitIpError.value).toBeNull()

    const reconnecting = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await reconnecting
    await flushPromises()
    expect(store.connected.value).toBe(true)
    expect(store.exitIp.value).toBeNull()
    expect(exitSpy).toHaveBeenCalledTimes(2)

    // A rejection from an in-flight manual query after disconnecting must not populate exitIpError.
    let rejectInFlight!: (reason: Error) => void
    exitSpy.mockReturnValueOnce(
      new Promise((_, reject) => {
        rejectInFlight = reject
      }),
    )
    const inFlight = store.queryExitIp({ manual: true })
    await flushPromises()
    expect(store.exitIpBusy.value).toBe(true)
    const disc2 = store.disconnect()
    await vi.advanceTimersByTimeAsync(400)
    await disc2
    await flushPromises()
    rejectInFlight(new Error('网络中断'))
    await inFlight
    await flushPromises()
    expect(store.connected.value).toBe(false)
    expect(store.exitIpBusy.value).toBe(false)
    expect(store.exitIp.value).toBeNull()
    expect(store.exitIpError.value).toBeNull()
  })

  it('persists reactive per-group favorite nodes across store instances', () => {
    const { store } = setupLiveDemo(true)
    expect(store.isFavoriteNode('节点选择', '香港 01')).toBe(false)
    expect(store.toggleFavoriteNode('节点选择', '香港 01')).toBe(true)
    expect(store.isFavoriteNode('节点选择', '香港 01')).toBe(true)
    expect(store.groupFavorites('节点选择').has('香港 01')).toBe(true)
    expect(localStorage.getItem(FAVORITE_NODES_STORAGE_KEY)).toContain('香港 01')

    // Second store instance loads persisted favorites on creation.
    const { store: reloaded } = setupLiveDemo(true)
    expect(reloaded.isFavoriteNode('节点选择', '香港 01')).toBe(true)

    expect(store.toggleFavoriteNode('节点选择', '香港 01')).toBe(false)
    expect(store.isFavoriteNode('节点选择', '香港 01')).toBe(false)
  })

  it('stages clash:// install links with pending_name and confirms or cancels cleanly', async () => {
    const { store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()

    const stageP = store.stageInstallLink(
      'clash://install-config?url=https%3A%2F%2Fsub.example.org%2Fclash&name=My+Airport',
    )
    await vi.advanceTimersByTimeAsync(100)
    await stageP
    expect(store.snapshot.value.pending_url).toBe('https://sub.example.org/clash')
    expect(store.snapshot.value.pending_name).toBe('My Airport')

    const confirmP = store.confirmInstall()
    await vi.advanceTimersByTimeAsync(200)
    await confirmP
    expect(store.snapshot.value.pending_url).toBeNull()
    expect(store.snapshot.value.pending_name).toBeNull()
    expect(store.snapshot.value.profiles.some((p) => p.name === 'My Airport' && p.source === 'https://sub.example.org/clash')).toBe(true)

    // Invalid scheme is rejected without setting pending_url.
    const badP = store.stageInstallLink('clash://install-config?url=javascript%3Aalert(1)')
    await vi.advanceTimersByTimeAsync(100)
    await badP
    expect(store.snapshot.value.pending_url).toBeNull()
    expect(store.snapshot.value.input_error).toBeTruthy()
  })

  it('hot-switches runtime log level offline and live, and persists show_tray_speed behavior', async () => {
    const { store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()

    // Offline log level change saves without live application.
    const offlineP = store.setRuntimeLogLevel('warning')
    await vi.advanceTimersByTimeAsync(100)
    const offline = await offlineP
    expect(offline?.applied_live).toBe(false)
    expect(store.snapshot.value.settings.log_level).toBe('warning')

    // Connect and hot-switch to debug so gcKernel immediately succeeds.
    const connP = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await connP
    const liveP = store.setRuntimeLogLevel('debug')
    await vi.advanceTimersByTimeAsync(100)
    const live = await liveP
    expect(live?.applied_live).toBe(true)
    expect(store.snapshot.value.settings.log_level).toBe('debug')

    const gcP = store.gcKernel()
    await vi.advanceTimersByTimeAsync(120)
    expect(await gcP).toBe(true)

    const quiet = store.setRuntimeLogLevel('silent')
    await vi.advanceTimersByTimeAsync(100)
    const logs = (await quiet)?.snapshot.logs ?? []
    expect(logs.some(row => row.level === 'debug' && row.message.includes('内存回收'))).toBe(true)
    expect(logs.some(row => row.message.includes('已切换为 silent'))).toBe(false)

    // macOS tray speed preference roundtrips via setBehavior.
    expect(store.showTraySpeed.value).toBe(false)
    await store.setBehavior(true, false, false, true)
    expect(store.showTraySpeed.value).toBe(true)
    expect(store.app.value?.show_tray_speed).toBe(true)
  })

  it('tests custom nodes directly and exports share URI or YAML fallback', async () => {
    const { store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()

    const imp = store.importCustomNodes(
      'anytls://secret@anytls.example.com:443?sni=anytls.example.com#US-AnyTLS',
    )
    await vi.advanceTimersByTimeAsync(200)
    const imported = await imp
    const anytlsId = imported!.imported[0]!.id

    const saveWg = store.saveCustomNode({
      raw_yaml: 'name: WG-Node\ntype: wireguard\nserver: 198.51.100.2\nport: 51820\nip: 10.0.0.2/32',
    })
    await vi.advanceTimersByTimeAsync(200)
    await saveWg
    const wgId = store.customNodes.value.nodes.find((n) => n.name === 'WG-Node')!.id

    // Disconnected test reports clear error.
    expect(await store.testCustomNode(anytlsId)).toBeUndefined()
    expect(store.lastRunError.value).toContain('连接')

    // Share URI succeeds for AnyTLS and degrades cleanly for WireGuard.
    const anytlsShare = await store.exportNodeShare(anytlsId)
    expect(anytlsShare?.uri).toContain('anytls://')
    expect(anytlsShare?.reason).toBeNull()
    expect(anytlsShare?.yaml).toContain('anytls')

    const wgShare = await store.exportNodeShare(wgId)
    expect(wgShare?.uri).toBeNull()
    expect(wgShare?.reason).toContain('wireguard')
    expect(wgShare?.yaml).toContain('wireguard')

    // Connected direct tests populate customNodeDelays.
    const connP = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await connP

    const oneP = store.testCustomNode(anytlsId)
    await vi.advanceTimersByTimeAsync(200)
    const one = await oneP
    expect(one?.failed).toBe(false)
    expect(typeof one?.delay_ms).toBe('number')
    expect(store.customNodeDelays.value[anytlsId]?.delay_ms).toBe(one?.delay_ms)

    const allP = store.testAllCustomNodes()
    await vi.advanceTimersByTimeAsync(250)
    const all = await allP
    expect(all?.length).toBe(2)

    // When overlay is disabled so no custom node is injected, testAllCustomNodes toasts the explicit reason as info (not green timeout summary).
    const offOverlayP = store.setCustomNodesOverlay(false)
    await vi.advanceTimersByTimeAsync(120)
    await offOverlayP
    store.toasts.value = []
    const blockedAllP = store.testAllCustomNodes()
    await vi.advanceTimersByTimeAsync(250)
    const blockedAll = await blockedAllP
    expect(blockedAll?.every((item) => item.failed && Boolean(item.error))).toBe(true)
    expect(store.toasts.value).toHaveLength(1)
    expect(store.toasts.value[0]?.tone).toBe('info')
    expect(store.toasts.value[0]?.text).toContain('未注入')
    expect(store.toasts.value[0]?.text).not.toContain('超时')
  })

  it('supports encrypted backup v2 roundtrip locally and via WebDAV without leaking secrets or corrupting state', async () => {
    const { backend, store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()

    await backend.setWebdav('https://dav.example.com/billow', 'me', 'pw')
    const testP = backend.testWebdav()
    await vi.advanceTimersByTimeAsync(200)
    expect((await testP).available).toBe(true)

    const uploadP = store.uploadBackup('s3cret-pass')
    await vi.advanceTimersByTimeAsync(250)
    const remoteName = await uploadP
    expect(remoteName).toBeTruthy()

    // Inspecting remote encrypted backup without passphrase shows metadata only, zero profiles.
    const metaP = store.inspectRemoteBackup(remoteName!)
    await vi.advanceTimersByTimeAsync(150)
    const meta = await metaP
    expect(meta.encrypted).toBe(true)
    expect(meta.profiles).toEqual([])
    expect(meta.device).toBe('demo')

    // Wrong passphrase is rejected cleanly without altering current profiles.
    const beforeNames = store.snapshot.value.profiles.map((p) => p.name)
    const badInspectP = store.inspectRemoteBackup(remoteName!, 'wrong-pass')
    const badInspectResult = badInspectP.catch((error: Error) => error)
    await vi.advanceTimersByTimeAsync(150)
    const badInspectErr = await badInspectResult
    expect(badInspectErr).toBeInstanceOf(Error)
    expect((badInspectErr as Error).message).toContain('口令不正确')

    const badRestoreP = store.restoreRemoteBackup(remoteName!, 'wrong-pass')
    await vi.advanceTimersByTimeAsync(200)
    expect(await badRestoreP).toBeUndefined()
    expect(store.lastRunError.value).toContain('口令不正确')
    expect(store.snapshot.value.profiles.map((p) => p.name)).toEqual(beforeNames)

    // Correct passphrase decrypts details and restores state.
    const okMetaP = store.inspectRemoteBackup(remoteName!, 's3cret-pass')
    await vi.advanceTimersByTimeAsync(150)
    const okMeta = await okMetaP
    expect(okMeta.encrypted).toBe(true)
    expect(okMeta.profiles.length).toBeGreaterThan(0)

    // Local encrypted backup text roundtrip & tamper detection.
    const plainLocal = JSON.stringify({
      format: 'billow-backup',
      version: 1,
      app_version: '0.2.0',
      platform: 'desktop',
      device: 'local-pc',
      created_ms: 1_700_000_000_000,
      profiles: {
        next_id: 2,
        active_id: 'p1',
        profiles: [
          {
            id: 'p1',
            name: 'Encrypted Local Sub',
            kind: 'subscription',
            source: 'https://secret-sub.example.com/token=xyz',
            user_agent: '',
            content: '',
            override_text: '',
          },
        ],
        settings: {},
        tun_wanted: false,
        excluded_packages: [],
        included_packages: [],
        app_mode: 'exclude',
        chosen_mode: 'rule',
      },
      shell: { theme: 'dark', close_to_tray: true, silent_start: false, language: 'zh-CN' },
    })
    const encryptedLocal = encryptDemoBackupText(plainLocal, 'local-secret')
    expect(encryptedLocal).not.toContain('secret-sub.example.com')
    expect(encryptedLocal).not.toContain('Encrypted Local Sub')

    const localMetaP = store.inspectBackupText(encryptedLocal)
    await vi.advanceTimersByTimeAsync(100)
    const localMeta = await localMetaP
    expect(localMeta.encrypted).toBe(true)
    expect(localMeta.profiles).toEqual([])

    // Tampered payload is reported as damaged, distinct from wrong passphrase.
    const parsedEnv = JSON.parse(encryptedLocal) as Record<string, unknown>
    parsedEnv.payload = String(parsedEnv.payload).replace(
      'BEGIN AGE ENCRYPTED FILE-----\n',
      'BEGIN AGE ENCRYPTED FILE-----\nXXXX',
    )
    const tampered = JSON.stringify(parsedEnv)
    const tamperP = store.inspectBackupText(tampered, 'local-secret').catch((error: Error) => error)
    await vi.advanceTimersByTimeAsync(100)
    expect(((await tamperP) as Error).message).toContain('已损坏')

    // Valid local encrypted restore replaces profiles cleanly.
    const restoreLocalP = store.restoreBackup(encryptedLocal, 'local-secret')
    await vi.advanceTimersByTimeAsync(200)
    await restoreLocalP
    expect(store.snapshot.value.profiles.map((p) => p.name)).toEqual(['Encrypted Local Sub'])

    // Empty-string passphrase fails closed instead of silently downgrading to plaintext on both Tauri and Demo backends.
    expect(normalizeBackupWritePassphrase(undefined)).toBeNull()
    expect(normalizeBackupWritePassphrase(null)).toBeNull()
    expect(normalizeBackupWritePassphrase('secret')).toBe('secret')
    expect(() => normalizeBackupWritePassphrase('')).toThrow('口令')

    await expect(backend.exportBackup('')).rejects.toThrow('口令')
    await expect(backend.uploadBackup('')).rejects.toThrow('口令')

    const hadTauri = '__TAURI_INTERNALS__' in window
    const prevTauri = (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__
    ;(window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {}
    try {
      const tauriBackend = createBackend()
      expect(tauriBackend.live).toBe(true)
      await expect(tauriBackend.exportBackup('')).rejects.toThrow('口令')
      await expect(tauriBackend.uploadBackup('')).rejects.toThrow('口令')
    } finally {
      if (hadTauri) {
        ;(window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = prevTauri
      } else {
        delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__
      }
    }
  })

  it('checks and authorizes Linux TUN status, bounds DNS session history, and indexes new settings & i18n', async () => {
    const linuxBackend = createDemoBackend({ os: 'linux', linuxTunReady: false, linuxPkexecAvailable: true })
    const scope = effectScope()
    const linuxStore = scope.run(() => createStore(linuxBackend))!
    cleanup.push(() => { linuxStore.stop(); scope.stop() })
    await linuxStore.start()
    await flushPromises()

    const beforeTun = await linuxStore.linuxTunStatus()
    expect(beforeTun.supported).toBe(true)
    expect(beforeTun.ready).toBe(false)
    expect(beforeTun.sudo_command).toContain('setcap')

    const authP = linuxStore.authorizeLinuxTun()
    await vi.advanceTimersByTimeAsync(200)
    const afterTun = await authP
    expect(afterTun?.ready).toBe(true)

    // Bounded DNS session history (max 20, deduped, newest first).
    for (let i = 1; i <= 25; i += 1) {
      linuxStore.recordDnsHistory(`host-${i}.example.com`, 'A')
    }
    linuxStore.recordDnsHistory('host-10.example.com', 'A')
    expect(linuxStore.dnsQueryHistory.value).toHaveLength(20)
    expect(linuxStore.dnsQueryHistory.value[0]?.name).toBe('host-10.example.com')
    linuxStore.clearDnsHistory()
    expect(linuxStore.dnsQueryHistory.value).toHaveLength(0)

    // SystemProxySettings.guard defaults & normalization.
    expect(defaultSystemProxy().guard).toBe(false)
    expect(normalizeSnapshot({ settings: { system_proxy: { guard: true } } }).settings.system_proxy.guard).toBe(true)

    // Settings catalog platform visibility for new entries.
    const macCtx = { android: false, ios: false, windows: false, linux: false, mac: true }
    const linuxCtx = { android: false, ios: false, windows: false, linux: true, mac: false }
    expect(searchSettings('状态栏', macCtx).map((e) => e.id)).toContain('tray-speed')
    expect(searchSettings('状态栏', linuxCtx).map((e) => e.id)).not.toContain('tray-speed')
    expect(searchSettings('守卫', linuxCtx).map((e) => e.id)).toContain('proxy-guard')
    expect(searchSettings('pkexec', linuxCtx).map((e) => e.id)).toContain('tun-linux-auth')
    expect(searchSettings('pkexec', macCtx).map((e) => e.id)).not.toContain('tun-linux-auth')

    // Bilingual i18n coverage for new keys and UI strings.
    applyLocale('en')
    expect(t('backup.encrypt.toggle')).toBe('Encrypt backup with passphrase')
    expect(t('exitIp.detect')).toBe('Detect exit IP')
    expect(t('customNodes.share.title')).toBe('Share custom node')
    expect(tr('系统代理守卫')).toBe('System proxy guard')
    expect(tr('状态栏显示实时速率')).toBe('Show live speed in menu bar')
    expect(tr('Linux TUN 权限授权')).toBe('Linux TUN permissions')
  })
})

describe('T2 decoupled node tests, exit IP signature, settings catalog/save, and DNS prefill', () => {
  it('normalizes NodeTestEvent.run_id and RemoteBackup.encrypted across Tauri & demo contracts', async () => {
    expect(
      normalizeNodeTest({ node: 'HK-01', delay: 42, failed: false, tested: 1, total: 5, run_id: 9 }),
    ).toEqual({ node: 'HK-01', delay: 42, failed: false, tested: 1, total: 5, run_id: 9 })
    expect(
      normalizeNodeTest({ node: 'HK-01', delay: null, failed: true, tested: 1, total: 5 }),
    ).toEqual({ node: 'HK-01', delay: null, failed: true, tested: 1, total: 5, run_id: null })

    expect(
      normalizeRemoteBackup({
        name: 'billow-backup-enc-mac-20261208-120000.json',
        device: 'mac',
        modified: null,
        size: 1024,
        encrypted: true,
      }),
    ).toMatchObject({ name: 'billow-backup-enc-mac-20261208-120000.json', encrypted: true })
    expect(
      normalizeRemoteBackup({
        name: 'billow-backup-enc-mac-20261208-120000.json',
        device: 'mac',
        modified: null,
        size: 1024,
      }),
    ).toMatchObject({ encrypted: true })
    expect(
      normalizeRemoteBackup({
        name: 'billow-backup-mac-20261208-120000.json',
        device: 'mac',
        modified: null,
        size: 512,
      }),
    ).toMatchObject({ encrypted: false })

    // Demo WebDAV marks encrypted uploads with billow-backup-enc- prefix and encrypted=true.
    const backend = createDemoBackend()
    await backend.setWebdav('https://dav.example.com/billow', 'u', 'p')
    const testP = backend.testWebdav()
    await vi.advanceTimersByTimeAsync(200)
    expect((await testP).available).toBe(true)

    const encUpload = backend.uploadBackup('pass123')
    await vi.advanceTimersByTimeAsync(250)
    const encName = await encUpload
    expect(encName).toMatch(/^billow-backup-enc-/)

    const plainUpload = backend.uploadBackup()
    await vi.advanceTimersByTimeAsync(250)
    const plainName = await plainUpload
    expect(plainName).toMatch(/^billow-backup-demo-/)

    const listP = backend.listRemoteBackups()
    await vi.advanceTimersByTimeAsync(150)
    const listed = await listP
    expect(listed.find((b) => b.name === encName)?.encrypted).toBe(true)
    expect(listed.find((b) => b.name === plainName)?.encrypted).toBe(false)
  })

  it('decouples runNodeTest from the global mutation queue and keeps live poll() traffic flowing', async () => {
    const { backend, store } = setupLiveDemo(true)
    await store.start()
    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    await flushPromises()

    const testGate = deferred<Snapshot>()
    vi.spyOn(backend, 'testAll').mockReturnValueOnce(testGate.promise)
    const stateSpy = vi.spyOn(backend, 'state')
    let tick = 0
    stateSpy.mockImplementation(async () => ({
      ...store.snapshot.value,
      upload: 100 + tick * 50,
      download: 500 + ++tick * 100,
    }))

    const runningTest = store.testAll()
    await flushPromises()
    expect(store.testing.value).toBe(true)
    expect(store.busy.testAll).toBe(true)

    // Mutating operations (selectNode, setMode) complete immediately without waiting on testAll.
    const switchP = store.selectNode('节点选择', '日本 01')
    await vi.advanceTimersByTimeAsync(120)
    await switchP
    expect(store.snapshot.value.node_catalog.find((g) => g.name === '节点选择')?.now).toBe('日本 01')

    const modeP = store.setMode('global')
    await vi.advanceTimersByTimeAsync(120)
    await modeP
    expect(store.snapshot.value.mode).toBe('global')
    expect(store.testing.value).toBe(true)

    // Live polling continues updating traffic samples while testing is active.
    const samplesBefore = store.trafficSamples.value
    stateSpy.mockClear()
    await vi.advanceTimersByTimeAsync(2000)
    await flushPromises()
    expect(stateSpy).toHaveBeenCalled()
    expect(store.trafficSamples.value).toBeGreaterThan(samplesBefore)
    expect(store.traffic.value.down.at(-1)).toBeGreaterThanOrEqual(600)

    testGate.resolve(store.snapshot.value)
    await runningTest
    expect(store.testing.value).toBe(false)
    expect(store.busy.testAll).toBeUndefined()
  })

  it('supports cancelNodeTest(), retestFailedNodes(), and discards late node-test events across epochs/run_id', async () => {
    const { backend, store } = setupLiveDemo(true)
    let emitNodeTest!: (event: NodeTestEvent) => void
    vi.spyOn(backend, 'onNodeTest').mockImplementation(async (handler) => {
      emitNodeTest = handler
      return () => {}
    })
    await store.start()
    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    await flushPromises()

    // Idle cancel is a clean false no-op.
    expect(await store.cancelNodeTest()).toBe(false)

    // Run 1: receives run_id=1 event, then user cancels.
    const run1Gate = deferred<Snapshot>()
    vi.spyOn(backend, 'testAll').mockReturnValueOnce(run1Gate.promise)
    const cancelSpy = vi.spyOn(backend, 'cancelNodeTest').mockResolvedValueOnce(true)

    const run1 = store.testAll()
    await flushPromises()
    emitNodeTest({ node: '香港 01', delay: 45, failed: false, tested: 1, total: 5, run_id: 1 })
    expect(store.testResults.value['香港 01']).toEqual({ delay: 45, failed: false })

    expect(await store.cancelNodeTest()).toBe(true)
    expect(cancelSpy).toHaveBeenCalledTimes(1)
    expect(store.testing.value).toBe(false)
    expect(store.activeTest.value).toBeNull()
    expect(store.busy.testAll).toBeUndefined()
    expect(store.testResults.value).toEqual({})

    // Late event from cancelled run_id=1 while idle is ignored.
    emitNodeTest({ node: '香港 02', delay: 80, failed: false, tested: 2, total: 5, run_id: 1 })
    expect(store.testResults.value).toEqual({})

    // Start Run 2 immediately; stale event from run_id=1 must STILL be dropped even while Run 2 is active.
    const run2Gate = deferred<Snapshot>()
    vi.spyOn(backend, 'testAll').mockReturnValueOnce(run2Gate.promise)
    const run2 = store.testAll()
    await flushPromises()
    emitNodeTest({ node: '日本 01', delay: 999, failed: false, tested: 3, total: 5, run_id: 1 })
    expect(store.testResults.value['日本 01']).toBeUndefined()

    emitNodeTest({ node: '日本 01', delay: 32, failed: false, tested: 1, total: 5, run_id: 2 })
    expect(store.testResults.value['日本 01']).toEqual({ delay: 32, failed: false })

    // Resolving cancelled Run 1 does NOT clobber active Run 2 (including its busy flag).
    run1Gate.resolve({ ...store.snapshot.value, nodes_error: 'stale error from run 1' })
    expect(await run1).toBeUndefined()
    expect(store.testing.value).toBe(true)
    expect(store.busy.testAll).toBe(true)
    expect(store.snapshot.value.nodes_error).toBeNull()

    // Disconnecting mid-test invalidates Run 2, cancels on backend, and discards Run 2's late resolution.
    cancelSpy.mockResolvedValueOnce(true)
    const disc = store.disconnect()
    await vi.advanceTimersByTimeAsync(350)
    await disc
    expect(store.testing.value).toBe(false)
    expect(cancelSpy).toHaveBeenCalledTimes(2)
    run2Gate.resolve({ ...store.snapshot.value, connected: true })
    expect(await run2).toBeUndefined()
    expect(store.connected.value).toBe(false)
  })

  it('retires late run_id=1 events after cancel-before-first-event and supersedes stale run_id when run_id=2 arrives', async () => {
    const { backend, store } = setupLiveDemo(true)
    let emitNodeTest!: (event: NodeTestEvent) => void
    vi.spyOn(backend, 'onNodeTest').mockImplementation(async (handler) => {
      emitNodeTest = handler
      return () => {}
    })
    await store.start()
    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    await flushPromises()

    // Scenario A: cancel Run 1 before any event arrives, then a late run_id=1 event arrives while idle.
    const run1Gate = deferred<Snapshot>()
    vi.spyOn(backend, 'testAll').mockReturnValueOnce(run1Gate.promise)
    vi.spyOn(backend, 'cancelNodeTest').mockResolvedValue(true)

    const run1 = store.testAll()
    await flushPromises()
    expect(await store.cancelNodeTest()).toBe(true)
    expect(store.testing.value).toBe(false)

    // Late run_id=1 event while idle advances retiredRunId and is ignored.
    emitNodeTest({ node: '香港 01', delay: 888, failed: false, tested: 1, total: 5, run_id: 1 })
    expect(store.testResults.value).toEqual({})

    // Start Run 2: further late run_id=1 events are rejected immediately, while run_id=2 events apply.
    const run2Gate = deferred<Snapshot>()
    vi.spyOn(backend, 'testAll').mockReturnValueOnce(run2Gate.promise)
    const run2 = store.testAll()
    await flushPromises()
    emitNodeTest({ node: '香港 02', delay: 777, failed: false, tested: 2, total: 5, run_id: 1 })
    expect(store.testResults.value['香港 02']).toBeUndefined()
    emitNodeTest({ node: '日本 01', delay: 28, failed: false, tested: 1, total: 5, run_id: 2 })
    expect(store.testResults.value['日本 01']).toEqual({ delay: 28, failed: false })
    expect(store.busy.testAll).toBe(true)

    // Settling cancelled Run 1 leaves Run 2 active and busy.
    run1Gate.resolve(store.snapshot.value)
    expect(await run1).toBeUndefined()
    expect(store.busy.testAll).toBe(true)

    run2Gate.resolve(store.snapshot.value)
    await run2
    expect(store.busy.testAll).toBeUndefined()

    // Scenario B: cancel Run 3 before first event, start Run 4 immediately before any idle event,
    // late run_id=3 arrives first and is superseded & cleared once run_id=4 arrives.
    const run3Gate = deferred<Snapshot>()
    const run4Gate = deferred<Snapshot>()
    vi.spyOn(backend, 'testAll')
      .mockReturnValueOnce(run3Gate.promise)
      .mockReturnValueOnce(run4Gate.promise)

    const run3 = store.testAll()
    await flushPromises()
    expect(await store.cancelNodeTest()).toBe(true)

    const run4 = store.testAll()
    await flushPromises()
    emitNodeTest({ node: '美国 01', delay: 666, failed: false, tested: 1, total: 5, run_id: 3 })
    expect(store.testResults.value['美国 01']).toEqual({ delay: 666, failed: false })

    // Real Run 4 event (run_id=4 > 3) retires run_id=3, clears stale run_id=3 results, and records run_id=4.
    emitNodeTest({ node: '新加坡 01', delay: 41, failed: false, tested: 1, total: 5, run_id: 4 })
    expect(store.testResults.value).toEqual({ '新加坡 01': { delay: 41, failed: false } })

    // Any subsequent late run_id=3 event is rejected.
    emitNodeTest({ node: '美国 02', delay: 555, failed: false, tested: 2, total: 5, run_id: 3 })
    expect(store.testResults.value['美国 02']).toBeUndefined()

    run3Gate.resolve(store.snapshot.value)
    expect(await run3).toBeUndefined()
    expect(store.busy.testAll).toBe(true)

    run4Gate.resolve(store.snapshot.value)
    await run4
    expect(store.testing.value).toBe(false)
    expect(store.busy.testAll).toBeUndefined()
  })

  it('retests only failed nodes globally or for one group via demo backend and cancels on profile switch', async () => {
    const { backend, store } = setupLiveDemo(true)
    await store.start()
    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    await flushPromises()

    // No failed nodes yet -> retestFailedNodes returns undefined without calling backend.
    const failedSpy = vi.spyOn(backend, 'testFailedNodes')
    expect(await store.retestFailedNodes()).toBeUndefined()
    expect(failedSpy).not.toHaveBeenCalled()

    // Run real demo testAll -> produces failed nodes (e.g. 新加坡 01).
    const allP = store.testAll()
    await vi.advanceTimersByTimeAsync(2500)
    await allP
    await flushPromises()
    const failedBefore = store.snapshot.value.node_catalog
      .find((g) => g.name === '节点选择')!
      .nodes.filter((n) => n.failed)
    expect(failedBefore.length).toBeGreaterThan(0)

    // Retest failed nodes for 节点选择 only.
    const retestP = store.retestFailedNodes('节点选择')
    expect(store.activeTest.value).toEqual({ kind: 'failed', group: '节点选择' })
    await vi.advanceTimersByTimeAsync(500)
    const retested = await retestP
    expect(retested).toBeDefined()
    expect(failedSpy).toHaveBeenCalledWith('节点选择')
    const failedAfter = store.snapshot.value.node_catalog
      .find((g) => g.name === '节点选择')!
      .nodes.filter((n) => n.failed)
    expect(failedAfter).toHaveLength(0)

    // Profile switch cancels an in-flight demo test cleanly.
    const cancelSpy = vi.spyOn(backend, 'cancelNodeTest')
    const inFlight = store.testAll()
    await vi.advanceTimersByTimeAsync(150)
    expect(store.testing.value).toBe(true)
    const switchP = store.enable('p2')
    await vi.advanceTimersByTimeAsync(800)
    await switchP
    expect(await inFlight).toBeUndefined()
    expect(cancelSpy).toHaveBeenCalled()
    expect(store.testing.value).toBe(false)
    expect(store.snapshot.value.active_id).toBe('p2')
  })

  it('converges exitIpSignature to mode, profile, and primary exit resolution chain only', async () => {
    const { store } = setupLiveDemo(true)
    await store.start()
    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    await flushPromises()

    const lookup = store.queryExitIp({ manual: true })
    await vi.advanceTimersByTimeAsync(400)
    await lookup
    expect(store.exitIpStale.value).toBe(false)

    const initialSig = store.exitIpSignature.value
    expect(initialSig).toContain('节点选择=香港 01')
    expect(initialSig).not.toContain('OpenAI=')
    expect(initialSig).not.toContain('流媒体=')

    // Switching an unrelated secondary group MUST NOT change exitIpSignature or mark stale.
    const secondarySwitch = store.selectNode('OpenAI', '日本 01')
    await vi.advanceTimersByTimeAsync(200)
    await secondarySwitch
    await flushPromises()
    expect(store.exitIpSignature.value).toBe(initialSig)
    expect(store.exitIpStale.value).toBe(false)

    // Switching primary group to nested auto group tracks the nested chain.
    const toAuto = store.selectNode('节点选择', '自动选择')
    await vi.advanceTimersByTimeAsync(200)
    await toAuto
    await flushPromises()
    expect(store.exitIpSignature.value).toContain('节点选择=自动选择|>自动选择=')
    expect(store.exitIpStale.value).toBe(true)

    // Refresh clears stale; now changing the nested 自动选择 group DOES mark stale.
    const refresh = store.queryExitIp({ manual: true })
    await vi.advanceTimersByTimeAsync(400)
    await refresh
    expect(store.exitIpStale.value).toBe(false)
    const pinAuto = store.selectNode('自动选择', '新加坡 01')
    await vi.advanceTimersByTimeAsync(200)
    await pinAuto
    await flushPromises()
    expect(store.exitIpSignature.value).toContain('自动选择=新加坡 01|新加坡 01')
    expect(store.exitIpStale.value).toBe(true)

    // Direct mode resolves to DIRECT regardless of proxy group selections.
    const toDirect = store.setMode('direct')
    await vi.advanceTimersByTimeAsync(200)
    await toDirect
    await flushPromises()
    expect(store.exitIpSignature.value).toBe('p1|direct|DIRECT')
  })

  it('opens DNS query dialog with normalized prefill and resets prefill on close', () => {
    const { store } = setup()
    expect(store.dnsQueryOpen.value).toBe(false)
    expect(store.dnsQueryPrefill.value).toBeNull()

    store.openDnsQuery('  api.openai.com.  ')
    expect(store.dnsQueryOpen.value).toBe(true)
    expect(store.dnsQueryPrefill.value).toBe('api.openai.com')

    store.openDnsQuery('https://www.google.com/search?q=1')
    expect(store.dnsQueryPrefill.value).toBe('www.google.com')

    store.openDnsQuery('github.com:443')
    expect(store.dnsQueryPrefill.value).toBe('github.com')

    store.dnsQueryOpen.value = false
    // Flush watcher
    return flushPromises().then(() => {
      expect(store.dnsQueryPrefill.value).toBeNull()
      store.openDnsQuery()
      expect(store.dnsQueryOpen.value).toBe(true)
      expect(store.dnsQueryPrefill.value).toBeNull()
    })
  })

  it('filters settings catalog by platform, compact mode, edition, and exposes engine entry & prerequisites', () => {
    const desktopCtx = { android: false, ios: false, windows: true, linux: false, mac: false }
    const mobileCompactCtx = { android: true, ios: false, windows: false, linux: false, mac: false, compact: true }
    const iosCtx = { android: false, ios: true, windows: false, linux: false, mac: false, compact: true }

    // Kernel engine entry is indexed and searchable across platforms.
    expect(searchSettings('引擎', desktopCtx).map((e) => e.id)).toContain('kernel-engine')
    expect(searchSettings('engine', iosCtx).map((e) => e.id)).toContain('kernel-engine')

    // Compact viewport hides keyboard shortcuts; mobile platforms hide extra-ports.
    expect(searchSettings('快捷键', desktopCtx).map((e) => e.id)).toContain('shortcuts')
    expect(searchSettings('快捷键', { ...desktopCtx, compact: true })).toEqual([])
    expect(searchSettings('socks-port', desktopCtx).map((e) => e.id)).toContain('extra-ports')
    expect(searchSettings('socks-port', mobileCompactCtx)).toEqual([])
    expect(searchSettings('socks-port', iosCtx)).toEqual([])

    // Rust single-engine edition and iOS hide Mihomo channel/update entries.
    expect(searchSettings('更新渠道', { ...desktopCtx, edition: 'mihomo' }).map((e) => e.id)).toContain('kernel-channel')
    expect(searchSettings('更新渠道', { ...desktopCtx, edition: 'rust' })).toEqual([])
    expect(searchSettings('更新渠道', iosCtx)).toEqual([])
    expect(searchSettings('检查更新', { ...desktopCtx, edition: 'rust' })).toEqual([])

    // Unavailable autostart and non-debug log level filter cleanly when passed in context.
    expect(searchSettings('开机自启', { ...desktopCtx, autostartAvailable: false })).toEqual([])
    expect(searchSettings('回收内存', { ...desktopCtx, debugLogging: false })).toEqual([])
    expect(entryById('kernel-gc')?.requires?.setting).toBe('log-level')
    expect(entryById('pac-script')?.requires?.setting).toBe('proxy-mode')
    expect(entryById('sniffer-options')?.requires?.setting).toBe('sniffer')
  })

  it('classifies immediate, hot-reload, and next-connect effects in useSettingsSave', async () => {
    const base = emptySnapshot()
    expect(classifySettingsEffect({ close_connections_on_switch: false }, base)).toBe('immediate')
    expect(classifySettingsEffect({ test_url: 'https://cp.cloudflare.com/generate_204' }, base)).toBe('immediate')
    expect(classifySettingsEffect({ system_proxy: defaultSystemProxy() }, { ...base, system_proxy: true })).toBe('immediate')
    expect(classifySettingsEffect({ system_proxy: defaultSystemProxy() }, { ...base, system_proxy: false })).toBe('next-connect')
    expect(classifySettingsEffect({ mixed_port: 7891 }, { ...base, kernel_running: false, connected: false })).toBe('next-connect')
    expect(classifySettingsEffect({ mixed_port: 7891 }, { ...base, kernel_running: true, connected: true })).toBe('hot-reload')
    expect(classifySettingsEffect({ dns: base.settings.dns }, { ...base, kernel_running: true, connected: true })).toBe('next-connect')

    const { store } = setupLiveDemo(true)
    await store.start()
    let api!: ReturnType<typeof useSettingsSave>
    const Harness = defineComponent({
      setup() {
        provide(STORE, store)
        return () => null
      },
    })
    const Child = defineComponent({
      setup() {
        api = useSettingsSave()
        return () => null
      },
    })
    const wrapper = mount(
      defineComponent({
        components: { Harness, Child },
        setup() {
          provide(STORE, store)
          return {}
        },
        template: '<Child />',
      }),
    )
    cleanup.push(() => wrapper.unmount())

    // Disconnected kernel setting -> next-connect toast & lastFeedback.
    store.toasts.value = []
    const p1 = api.save({ mixed_port: 7891 })
    await vi.advanceTimersByTimeAsync(350)
    await p1
    expect(api.lastFeedback.value?.effect).toBe('next-connect')
    expect(store.toasts.value.some((toast) => toast.text === settingsEffectMessage('next-connect'))).toBe(true)

    // Immediate setting stays quiet by default, while recording lastFeedback.
    store.toasts.value = []
    const p2 = api.save({ close_connections_on_switch: false })
    await vi.advanceTimersByTimeAsync(350)
    await p2
    expect(api.lastFeedback.value?.effect).toBe('immediate')
    expect(store.toasts.value).toHaveLength(0)

    // Connected kernel setting -> hot-reload toast & lastFeedback.
    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    store.toasts.value = []
    const p3 = api.save({ allow_lan: true })
    await vi.advanceTimersByTimeAsync(350)
    await p3
    expect(api.lastFeedback.value?.effect).toBe('hot-reload')
    expect(store.toasts.value.some((toast) => toast.text === settingsEffectMessage('hot-reload'))).toBe(true)
  })
})

describe('Competitive parity & UX upgrade store + demo + catalog contract (T6)', () => {
  it('migrates favorite_nodes and home_pinned_groups once from localStorage to backend and syncs updates', async () => {
    localStorage.setItem(FAVORITE_NODES_STORAGE_KEY, JSON.stringify({ 节点选择: ['香港 01', '日本 01'] }))
    localStorage.setItem(HOME_PINNED_GROUPS_STORAGE_KEY, JSON.stringify(['节点选择', '流媒体']))

    const backend = createDemoBackend()
    const setFavSpy = vi.spyOn(backend, 'setFavoriteNodes')
    const setPinSpy = vi.spyOn(backend, 'setHomePinnedGroups')
    const scope = effectScope()
    const store = scope.run(() => createStore(backend))!
    cleanup.push(() => {
      store.stop()
      scope.stop()
    })

    await store.start()
    await flushPromises()

    expect(setFavSpy).toHaveBeenCalledTimes(1)
    expect(setPinSpy).toHaveBeenCalledTimes(1)
    expect(localStorage.getItem(FAVORITE_NODES_MIGRATED_KEY)).toBe('1')
    expect(localStorage.getItem(HOME_PINNED_GROUPS_MIGRATED_KEY)).toBe('1')
    expect((await backend.shell()).favorite_nodes).toEqual({ 节点选择: ['香港 01', '日本 01'] })
    expect((await backend.shell()).home_pinned_groups).toEqual(['节点选择', '流媒体'])
    expect(store.isHomeGroupPinned('流媒体')).toBe(true)

    // Subsequent toggle updates backend immediately.
    store.toggleHomePinnedGroup('流媒体')
    await flushPromises()
    expect(store.homePinnedGroups.value).toEqual(['节点选择'])
    expect((await backend.shell()).home_pinned_groups).toEqual(['节点选择'])

    // Second start with an empty backend MUST NOT re-migrate once migration flag is set.
    const emptyBackend = createDemoBackend()
    const emptyFavSpy = vi.spyOn(emptyBackend, 'setFavoriteNodes')
    const emptyPinSpy = vi.spyOn(emptyBackend, 'setHomePinnedGroups')
    const scope2 = effectScope()
    const store2 = scope2.run(() => createStore(emptyBackend))!
    cleanup.push(() => {
      store2.stop()
      scope2.stop()
    })
    await store2.start()
    await flushPromises()
    expect(emptyFavSpy).not.toHaveBeenCalled()
    expect(emptyPinSpy).not.toHaveBeenCalled()
    expect(store2.favoriteNodes.value).toEqual({})
    expect(store2.homePinnedGroups.value).toEqual([])
    // Stale localStorage cache is cleared to match authoritative empty backend state.
    expect(localStorage.getItem(FAVORITE_NODES_STORAGE_KEY)).toBeNull()
    expect(localStorage.getItem(HOME_PINNED_GROUPS_STORAGE_KEY)).toBeNull()
  })

  it('defers migration flags until IPC resolves and serializes/coalesces rapid preference writes', async () => {
    localStorage.setItem(FAVORITE_NODES_STORAGE_KEY, JSON.stringify({ 节点选择: ['香港 01'] }))
    localStorage.setItem(HOME_PINNED_GROUPS_STORAGE_KEY, JSON.stringify(['流媒体']))

    // 1. Transient IPC failure must NOT set migrated flags, allowing retry on next startup.
    const failingBackend = createDemoBackend()
    vi.spyOn(failingBackend, 'setFavoriteNodes').mockRejectedValueOnce(new Error('disk busy'))
    vi.spyOn(failingBackend, 'setHomePinnedGroups').mockRejectedValueOnce(new Error('disk busy'))
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const scope1 = effectScope()
    const store1 = scope1.run(() => createStore(failingBackend))!
    cleanup.push(() => {
      store1.stop()
      scope1.stop()
      errSpy.mockRestore()
    })
    await store1.start()
    await flushPromises()
    expect(localStorage.getItem(FAVORITE_NODES_MIGRATED_KEY)).toBeNull()
    expect(localStorage.getItem(HOME_PINNED_GROUPS_MIGRATED_KEY)).toBeNull()

    // 2. Next startup retries migration and sets flags only after IPC resolves.
    const backend = createDemoBackend()
    const favCalls: Record<string, string[]>[] = []
    const pinCalls: string[][] = []
    const origSetFav = backend.setFavoriteNodes.bind(backend)
    const origSetPin = backend.setHomePinnedGroups.bind(backend)
    const favFirst = deferred<Awaited<ReturnType<typeof origSetFav>>>()
    const pinFirst = deferred<Awaited<ReturnType<typeof origSetPin>>>()
    let favCount = 0
    let pinCount = 0
    vi.spyOn(backend, 'setFavoriteNodes').mockImplementation(async (map) => {
      favCalls.push(structuredClone(map))
      favCount += 1
      if (favCount === 1) return favFirst.promise
      return origSetFav(map)
    })
    vi.spyOn(backend, 'setHomePinnedGroups').mockImplementation(async (groups) => {
      pinCalls.push([...groups])
      pinCount += 1
      if (pinCount === 1) return pinFirst.promise
      return origSetPin(groups)
    })

    const scope2 = effectScope()
    const store2 = scope2.run(() => createStore(backend))!
    cleanup.push(() => {
      store2.stop()
      scope2.stop()
    })
    await store2.start()
    await flushPromises()

    // Migration IPC is still in flight -> flags must not be set yet.
    expect(favCalls).toHaveLength(1)
    expect(pinCalls).toHaveLength(1)
    expect(localStorage.getItem(FAVORITE_NODES_MIGRATED_KEY)).toBeNull()
    expect(localStorage.getItem(HOME_PINNED_GROUPS_MIGRATED_KEY)).toBeNull()

    // Rapid clicks while first write is in flight must serialize & coalesce to latest value.
    store2.toggleFavoriteNode('节点选择', '日本 01')
    store2.toggleFavoriteNode('节点选择', '新加坡 01')
    store2.setHomePinnedGroups(['节点选择'])
    store2.setHomePinnedGroups(['节点选择', '自动选择'])
    await flushPromises()
    expect(favCalls).toHaveLength(1)
    expect(pinCalls).toHaveLength(1)

    // Complete first in-flight writes -> coalesced latest writes flush next and mark migrated.
    favFirst.resolve(await origSetFav({ 节点选择: ['香港 01'] }))
    pinFirst.resolve(await origSetPin(['流媒体']))
    await flushPromises()

    expect(favCalls).toEqual([
      { 节点选择: ['香港 01'] },
      { 节点选择: ['香港 01', '日本 01', '新加坡 01'] },
    ])
    expect(pinCalls).toEqual([['流媒体'], ['节点选择', '自动选择']])
    expect(localStorage.getItem(FAVORITE_NODES_MIGRATED_KEY)).toBe('1')
    expect(localStorage.getItem(HOME_PINNED_GROUPS_MIGRATED_KEY)).toBe('1')
    expect((await backend.shell()).favorite_nodes).toEqual({
      节点选择: ['香港 01', '日本 01', '新加坡 01'],
    })
    expect((await backend.shell()).home_pinned_groups).toEqual(['节点选择', '自动选择'])
  })

  it('preserves manual exit IP results when turning off auto_exit_ip and supports explicit clearExitIp', async () => {
    const { store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()

    const conn = store.connect()
    await vi.advanceTimersByTimeAsync(700)
    await conn
    await flushPromises()

    // Trigger manual query while auto_exit_ip is off.
    const lookup = store.queryExitIp({ manual: true })
    await vi.advanceTimersByTimeAsync(400)
    await lookup
    expect(store.exitIp.value?.ip).toBe('203.0.113.42')
    expect(store.exitIpManual.value).toBe(true)

    // Toggle auto_exit_ip on then off: manual result must NOT be wiped.
    await store.setAutoExitIp(true)
    await flushPromises()
    await store.setAutoExitIp(false)
    await flushPromises()
    expect(store.exitIp.value?.ip).toBe('203.0.113.42')

    // Explicit dismiss clears it.
    store.clearExitIp()
    expect(store.exitIp.value).toBeNull()
    expect(store.exitIpManual.value).toBe(false)
  })

  it('exercises R1 override library, remote JS SHA-256 confirmation, R2 visual rules, and R3 snapshots/rollback', async () => {
    const { store } = setupLiveDemo(true)
    await store.start()
    await flushPromises()

    // R1: add local global override & remote JS override.
    const saveLocal = store.saveOverrideItem({
      name: 'Global DNS',
      source_kind: 'local',
      global: true,
      enabled: true,
      content: 'dns:\n  ipv6: true',
    })
    await vi.advanceTimersByTimeAsync(100)
    await saveLocal
    expect(store.overrideLibrary.value).toHaveLength(1)

    const saveRemote = store.saveOverrideItem({
      name: 'Remote Script',
      source_kind: 'remote',
      global: false,
      enabled: true,
      url: 'https://example.com/override.js',
    })
    await vi.advanceTimersByTimeAsync(100)
    await saveRemote
    const remoteItem = store.overrideLibrary.value.find((item) => item.name === 'Remote Script')!
    expect(remoteItem.source_kind).toBe('remote')

    // Refresh remote JS -> requires explicit SHA-256 confirmation before execution.
    const refreshP = store.refreshOverrideItem(remoteItem.id)
    await vi.advanceTimersByTimeAsync(200)
    await refreshP
    const refreshed = store.overrideLibrary.value.find((item) => item.id === remoteItem.id)!
    expect(refreshed.kind).toBe('script')
    expect(refreshed.needs_script_confirmation).toBe(true)

    // Preview without allowUnconfirmed skips the remote JS step.
    const skippedPreviewP = store.previewOverrideItem('p1', refreshed.id, false)
    await vi.advanceTimersByTimeAsync(150)
    const skippedPreview = await skippedPreviewP
    expect(skippedPreview.steps?.[0]?.skipped_reason).toBeTruthy()

    // Confirm script SHA-256 -> needs_script_confirmation clears.
    const confirmP = store.confirmOverrideScript(refreshed.id, refreshed.content_sha256)
    await vi.advanceTimersByTimeAsync(100)
    await confirmP
    const confirmed = store.overrideLibrary.value.find((item) => item.id === refreshed.id)!
    expect(confirmed.needs_script_confirmation).toBe(false)

    // Attach to profile & reorder library.
    const bindP = store.setProfileOverrides('p1', [refreshed.id])
    await vi.advanceTimersByTimeAsync(100)
    await bindP
    expect(store.snapshot.value.profiles[0]?.override_ids).toEqual([refreshed.id])

    // R2: visual rules with missing target policy produce warning without crashing.
    const addRuleP = store.addVisualRule({
      id: '',
      enabled: true,
      scope: { kind: 'global' },
      rule_type: 'DOMAIN-SUFFIX',
      value: 'example.org',
      policy: 'NonExistentGroup',
      no_resolve: false,
      note: 'test',
    })
    await vi.advanceTimersByTimeAsync(100)
    await addRuleP
    expect(store.visualRules.value.rules).toHaveLength(1)
    expect(store.visualRuleWarnings.value).toHaveLength(1)

    // R3: edit profile YAML -> automatic yaml_edit snapshot -> diff -> reversible rollback.
    const originalContent = await store.backend.content('p1')
    const saveYamlP = store.saveContent('p1', `${originalContent}\n# edited`)
    await vi.advanceTimersByTimeAsync(150)
    await saveYamlP
    const snaps = await store.listSnapshots('p1')
    const yamlSnap = snaps.find((s) => s.trigger === 'yaml_edit')
    expect(yamlSnap).toBeTruthy()

    const diffView = await store.snapshotDiff(yamlSnap!.id)
    expect(diffView.current_text).toContain('# edited')
    expect(diffView.snapshot_text).not.toContain('# edited')

    const rollbackP = store.rollbackSnapshot(yamlSnap!.id)
    await vi.advanceTimersByTimeAsync(150)
    await rollbackP
    expect(await store.backend.content('p1')).toBe(originalContent)
    const snapsAfter = await store.listSnapshots('p1')
    expect(snapsAfter.some((s) => s.trigger === 'manual_rollback')).toBe(true)

    // R7: reorder profiles & openDataDir.
    const initialIds = store.snapshot.value.profiles.map((p) => p.id)
    const reversed = [...initialIds].reverse()
    const reorderP = store.reorderProfiles(reversed)
    await vi.advanceTimersByTimeAsync(100)
    await reorderP
    expect(store.snapshot.value.profiles.map((p) => p.id)).toEqual(reversed)
    expect(await store.openDataDir()).toBeTruthy()
  })

  it('tracks a single Windows service repair and replaces stale errors without touching takeover preferences', async () => {
    const backend = createDemoBackend({ os: 'windows', winServiceState: 'needs_repair' })
    const store = createStore(backend)
    cleanup.push(() => store.stop())
    await store.start()
    await flushPromises()
    const before = store.snapshot.value
    const initial = await backend.winServiceStatus()
    const read = vi.spyOn(backend, 'winServiceStatus')
    const first = deferred<typeof initial>()
    const repair = vi.spyOn(backend, 'repairWinService').mockReturnValueOnce(first.promise)
    const pending = store.repairWinService()
    await store.repairWinService()
    expect(repair).toHaveBeenCalledTimes(1)
    expect(store.winServiceStage.value).toBe('Authorize')
    read.mockResolvedValueOnce({ ...initial, detail: 'progress:Stop' })
    await vi.advanceTimersByTimeAsync(150)
    expect(store.winServiceStage.value).toBe('Stop')
    read.mockResolvedValueOnce({ ...initial, detail: 'progress:Start' })
    await vi.advanceTimersByTimeAsync(150)
    expect(store.winServiceStage.value).toBe('Start')
    read.mockResolvedValueOnce({ ...initial, detail: 'progress:Cancelling' })
    await vi.advanceTimersByTimeAsync(150)
    expect(store.winServiceStage.value).toBe('Cancelling')
    await store.repairWinService()
    expect(repair).toHaveBeenCalledTimes(1)
    expect(store.busy.winService).toBe(true)
    first.resolve({ ...initial, detail: 'service:Pipe:109' })
    expect(await pending).toBeUndefined()
    expect(store.winService.value).toEqual(initial)
    expect(store.winServiceStage.value).toBeNull()
    expect(store.toasts.value.map(item => item.tone)).toEqual(['error'])
    expect(store.toasts.value[0]?.text).toContain('Win32 109')
    const retry = store.repairWinService()
    await vi.advanceTimersByTimeAsync(150)
    expect((await retry)?.state).toBe('running')
    expect(store.winServiceFailure.value).toBeNull()
    expect(store.winServiceHistory.value[0]).toContain('Win32 109')
    expect(store.toasts.value.map(item => item.tone)).toEqual(['success'])
    expect(store.snapshot.value.tun_wanted).toBe(before.tun_wanted)
    expect(store.snapshot.value.tun).toBe(false)
    expect(store.snapshot.value.system_proxy).toBe(before.system_proxy)
  })

  it('does not re-prompt after Windows service authorization is cancelled or report stale running status as repaired', async () => {
    const backend = createDemoBackend({ os: 'windows', winServiceState: 'needs_repair' })
    const store = createStore(backend)
    cleanup.push(() => store.stop())
    const initial = await backend.winServiceStatus()
    const read = vi.spyOn(backend, 'winServiceStatus')
    const repair = vi.spyOn(backend, 'repairWinService').mockRejectedValueOnce('service:Authorize:1223')
    await store.repairWinService()
    await vi.advanceTimersByTimeAsync(1000)
    expect(repair).toHaveBeenCalledTimes(1)
    expect(read).toHaveBeenCalledTimes(1)
    expect(store.toasts.value[0]?.text).toContain('已取消授权')
    expect(store.toasts.value[0]?.tone).toBe('info')
    repair.mockResolvedValueOnce({ ...initial, detail: null, state: 'running' })
    await store.repairWinService()
    expect(store.toasts.value.map(item => item.tone)).toEqual(['error'])
    expect(store.winService.value?.state).toBe('needs_repair')
    repair.mockRejectedValueOnce(new Error('C:/Users/private/profile?token=secret'))
    await store.repairWinService()
    expect(JSON.stringify([store.toasts.value, store.winServiceHistory.value])).not.toMatch(/secret|private/)
  })

  it.each([
    ['Stop', 1460, '等待进程退出'],
    ['Start', 1053, '启动超时'],
    ['Runtime', 2, 'wintun.dll'],
    ['Policy', 32, '文件仍被占用'],
    ['Version', 5, '管理员权限'],
    ['Register', 5, '管理员权限'],
    ['Pipe', 109, '服务通信未就绪'],
  ])('shows Windows service recovery advice at %s', async (stage, code, advice) => {
    const backend = createDemoBackend({ os: 'windows', winServiceState: 'needs_repair' })
    const store = createStore(backend)
    cleanup.push(() => store.stop())
    vi.spyOn(backend, 'repairWinService').mockRejectedValueOnce(new Error(`service:${stage}:${code}`))
    await store.repairWinService()
    expect(store.toasts.value).toHaveLength(1)
    expect(store.toasts.value[0]?.text).toContain(advice)
    expect(store.toasts.value[0]?.text).toContain(`Win32 ${code}`)
    expect(store.winServiceHistory.value[0]).toContain(advice)
  })

  it('keeps GEO save exceptions and input errors out of logs and notifications even when clearing URLs', async () => {
    const { store, backend } = setupLiveDemo()
    const secret = 'https://name:pass@private.invalid/?token=secret'
    const log = vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.spyOn(backend, 'saveSettings')
      .mockRejectedValueOnce(new Error(secret))
      .mockResolvedValueOnce({ ...emptySnapshot(), input_error: secret })
    await store.saveSettings({ geo_urls: store.snapshot.value.settings.geo_urls })
    await store.saveSettings({ geo_urls: store.snapshot.value.settings.geo_urls })
    expect(log.mock.calls[0]?.[0].message).not.toContain(secret)
    expect(store.snapshot.value.input_error).toContain('GEO')
    expect(JSON.stringify(store.toasts.value)).not.toContain('secret')
  })

  it('exercises R4 Windows service, R5 Wi-Fi scene, R6 WebDAV auto-sync & conflict, and catalog platform gating', async () => {
    // R4 Windows service on Windows demo
    const winBackend = createDemoBackend({
      os: 'windows',
      winServiceState: 'needs_repair',
      wifiCurrentSsid: 'Home-5G',
      syncConflict: true,
    })
    const scope = effectScope()
    const winStore = scope.run(() => createStore(winBackend))!
    cleanup.push(() => {
      winStore.stop()
      scope.stop()
    })
    await winStore.start()
    await flushPromises()

    expect(winStore.isWindows.value).toBe(true)
    expect(winStore.winService.value?.state).toBe('needs_repair')
    const repairP = winStore.repairWinService()
    await vi.advanceTimersByTimeAsync(150)
    await repairP
    expect(winStore.winService.value?.state).toBe('running')

    const uninstallP = winStore.uninstallWinService()
    await vi.advanceTimersByTimeAsync(150)
    await uninstallP
    expect(winStore.winService.value?.state).toBe('not_installed')

    // R5 Wi-Fi scene activates on matching trusted SSID and yields to manual mode override.
    await winStore.saveWifiSceneSettings({
      enabled: true,
      trusted_ssids: ['Home-5G'],
      action: 'direct',
    })
    expect(winStore.wifiScene.value.active).toBe(true)
    expect(winStore.wifiScene.value.active_ssid).toBe('Home-5G')
    expect(winStore.snapshot.value.mode).toBe('direct')

    const manualModeP = winStore.setMode('rule')
    await vi.advanceTimersByTimeAsync(150)
    await manualModeP
    expect(winStore.wifiScene.value.overridden).toBe(true)
    expect(winStore.wifiScene.value.active).toBe(false)

    // R6 WebDAV auto-sync conflict resolution
    expect(winStore.syncStatus.value.phase).toBe('conflict')
    expect(winStore.syncStatus.value.conflict?.remote_rev).toBe(4)
    const resolveP = winStore.resolveWebdavSyncConflict('use_remote')
    await vi.advanceTimersByTimeAsync(200)
    await resolveP
    expect(winStore.syncStatus.value.phase).toBe('synced')
    expect(winStore.syncStatus.value.conflict).toBeNull()

    // R6: Headless Linux without secret store rejects encrypted auto-sync.
    const linuxBackend = createDemoBackend({ os: 'linux', secretStoreAvailable: false })
    const scope2 = effectScope()
    const linuxStore = scope2.run(() => createStore(linuxBackend))!
    cleanup.push(() => {
      linuxStore.stop()
      scope2.stop()
    })
    await linuxStore.start()
    await flushPromises()
    expect(linuxStore.syncStatus.value.secret_store_available).toBe(false)
    const refused = await linuxStore.setWebdavSyncSettings(true, 15, 10, true)
    expect(refused).toBeUndefined()
    expect(linuxStore.lastRunError.value).toContain('安全凭据库')

    // Settings catalog platform gating (R4–R7).
    const winCtx = { android: false, ios: false, windows: true, linux: false, mac: false }
    const macCtx = { android: false, ios: false, windows: false, linux: false, mac: true }
    const iosCtx = { android: false, ios: true, windows: false, linux: false, mac: false }
    expect(searchSettings('后台服务', winCtx).some((e) => e.id === 'win-service')).toBe(true)
    expect(searchSettings('后台服务', macCtx).some((e) => e.id === 'win-service')).toBe(false)
    expect(searchSettings('后台服务', iosCtx).some((e) => e.id === 'win-service')).toBe(false)
    expect(searchSettings('Wi-Fi', macCtx).some((e) => e.id === 'wifi-scene')).toBe(true)
    expect(searchSettings('Wi-Fi', iosCtx).some((e) => e.id === 'wifi-scene')).toBe(true)
    expect(searchSettings('自动云同步', macCtx).some((e) => e.id === 'webdav-auto-sync')).toBe(true)
    expect(searchSettings('数据目录', macCtx).some((e) => e.id === 'data-dir')).toBe(true)
    expect(entryById('win-service')?.tab).toBe('tun')
    expect(entryById('wifi-scene')?.tab).toBe('network')
    expect(entryById('webdav-auto-sync')?.tab).toBe('backup')
    expect(entryById('data-dir')?.tab).toBe('about')
  })
})

describe('diagnostics and protection data layer (R1–R7, R9)', () => {
  async function connectDemo(store: Store) {
    const connecting = store.connect()
    await vi.advanceTimersByTimeAsync(800)
    await connecting
    await flushPromises()
    expect(store.snapshot.value.connected).toBe(true)
  }

  it('keeps every new preference off and the payload shapes unchanged by default', async () => {
    const { store } = setupLiveDemo()
    await store.start()
    await flushPromises()
    const app = store.app.value!
    expect(app.exit_ip_details).toBe(false)
    expect(app.insecure_node_marks).toBe(false)
    expect(app.traffic_insights).toBe(false)
    expect(app.home_today_usage).toBe(false)
    const snap = store.snapshot.value
    expect(snap.settings.node_probe).toBe(false)
    expect(snap.settings.kill_switch).toBe(false)
    expect('kill_switch_blocking' in snap).toBe(false)
    const nodes = snap.node_catalog.flatMap((group) => group.nodes)
    expect(nodes.some((node) => 'insecure' in node || 'auto_hidden' in node)).toBe(false)
    expect(store.killSwitchBlock.value.blocking).toBe(false)
    expect(store.networkCheck.value).toBeNull()
    // Nothing reads Kill Switch status or insights until a screen asks.
    expect(store.killSwitch.value).toBeNull()
    expect(store.trafficInsights.value).toBeNull()

    // The normalizers only add the optional fields when the backend sent them.
    const raw = normalizeSnapshot({ ...snap, kill_switch_blocking: false })
    expect('kill_switch_blocking' in raw).toBe(false)
    expect(normalizeSnapshot({ ...snap, kill_switch_blocking: true }).kill_switch_blocking).toBe(true)
    expect(normalizeExitIp({ ip: '1.2.3.4', region: 'HK', isp: 'x', service: 'ip.sb', time_ms: 1 })).toEqual({
      ip: '1.2.3.4', region: 'HK', isp: 'x', service: 'ip.sb', time_ms: 1,
    })
    expect(normalizeExitIp({ ip: '1.2.3.4', time_ms: 1, asn_org: 'Org', ip_type: 'Datacenter', risk: 'LOW', country_code: 'hk' })).toMatchObject({
      asn_org: 'Org', ip_type: 'datacenter', risk: 'low', country_code: 'HK',
    })
  })

  it('stores each preference through its own command and refreshes what depends on it', async () => {
    const { backend, store } = setupLiveDemo()
    await store.start()
    await flushPromises()
    const insecure = vi.spyOn(backend, 'setInsecureNodeMarks')
    await store.setInsecureNodeMarks(true)
    await vi.advanceTimersByTimeAsync(200)
    await flushPromises()
    expect(insecure).toHaveBeenCalledWith(true)
    expect(store.app.value?.insecure_node_marks).toBe(true)
    const marked = store.snapshot.value.node_catalog.flatMap((group) => group.nodes).filter((node) => node.insecure)
    expect(marked.length).toBeGreaterThan(0)
    expect(marked.every((node) => node.insecure!.includes('plaintext'))).toBe(true)

    await store.setExitIpDetails(true)
    await store.setHomeTodayUsage(true)
    expect(store.app.value).toMatchObject({ exit_ip_details: true, home_today_usage: true })
    await connectDemo(store)
    const lookup = store.queryExitIp({ manual: true })
    await vi.advanceTimersByTimeAsync(400)
    await lookup
    expect(store.exitIp.value).toMatchObject({ ip: '203.0.113.42', ip_type: 'datacenter', risk: 'low', country_code: 'HK' })
    await store.setExitIpDetails(false)
    expect(store.exitIp.value).toEqual({
      ip: '203.0.113.42', region: store.exitIp.value!.region, isp: 'AS15169 Google LLC', service: 'ip.sb', time_ms: store.exitIp.value!.time_ms,
    })
  })

  it('reads insights only while they are on, and clearing the history clears them too', async () => {
    const { backend, store } = setupLiveDemo()
    await store.start()
    await flushPromises()
    const read = vi.spyOn(backend, 'trafficInsights')
    expect(await store.loadTrafficInsights('today')).toBeNull()
    expect(read).not.toHaveBeenCalled()

    await store.setTrafficInsights(true)
    const view = await store.loadTrafficInsights('7d')
    expect(read).toHaveBeenCalledWith('7d', null, null)
    expect(view?.apps.map((row) => row.name)).toContain('*unknown*')
    expect(view?.domains.map((row) => row.name)).toContain('*other*')
    expect(view!.proxy + view!.direct).toBeGreaterThan(0)

    await store.clearTrafficInsights()
    expect(store.trafficInsights.value).toEqual({ apps: [], domains: [], proxy: 0, direct: 0 })
    await store.setTrafficInsights(false)
    await store.setTrafficInsights(true)
    expect((await store.loadTrafficInsights())?.apps.length).toBeGreaterThan(0)
    await store.clearTrafficHistory()
    expect((await store.loadTrafficInsights())?.apps).toEqual([])
  })

  it('follows the kill-switch-blocking event and lifts the block with 恢复网络', async () => {
    const backend = createDemoBackend({ killSwitchBlocking: true })
    let emit: ((event: { blocking: boolean; reason: string | null }) => void) | null = null
    const listen = backend.onKillSwitchBlocking!.bind(backend)
    backend.onKillSwitchBlocking = async (handler) => {
      emit = handler
      return listen(handler)
    }
    const scope = effectScope()
    const store = scope.run(() => createStore(backend))!
    cleanup.push(() => { store.stop(); scope.stop() })
    await store.start()
    await flushPromises()
    // The snapshot alone shows the block when the event was missed.
    expect(store.snapshot.value.kill_switch_blocking).toBe(true)
    expect(store.killSwitchBlock.value.blocking).toBe(true)

    emit!({ blocking: true, reason: '内核异常退出（exit 1）' })
    expect(store.killSwitchBlock.value).toEqual({ blocking: true, reason: '内核异常退出（exit 1）' })

    const restore = vi.spyOn(backend, 'restoreNetwork')
    const done = store.restoreNetwork()
    await vi.advanceTimersByTimeAsync(400)
    await done
    expect(restore).toHaveBeenCalledTimes(1)
    expect(store.killSwitchBlock.value.blocking).toBe(false)
    expect(store.snapshot.value.connected).toBe(false)
    expect('kill_switch_blocking' in store.snapshot.value).toBe(false)
  })

  it('reports Kill Switch support and refuses to turn it on where it cannot block', async () => {
    const { store } = setupLiveDemo()
    await store.start()
    const status = await store.loadKillSwitch()
    expect(status).toMatchObject({ enabled: false, supported: true, needs_tun: true, blocking: false })
    const on = store.setKillSwitch(true, true)
    await vi.advanceTimersByTimeAsync(300)
    await on
    expect(store.killSwitch.value).toMatchObject({ enabled: true, allow_lan: true })
    expect(store.snapshot.value.settings.kill_switch).toBe(true)
    // A later settings save keeps the device-local Kill Switch as it is.
    const save = store.saveSettings({ allow_lan: true })
    await vi.advanceTimersByTimeAsync(400)
    await save
    expect(store.snapshot.value.settings.kill_switch).toBe(true)

    const unsupported = createDemoBackend({ killSwitchUnsupported: 'mihomo_linux' })
    const scope = effectScope()
    const other = scope.run(() => createStore(unsupported))!
    cleanup.push(() => { other.stop(); scope.stop() })
    await other.start()
    expect(await other.loadKillSwitch()).toMatchObject({ supported: false, reason: 'mihomo_linux' })
    const refused = other.setKillSwitch(true)
    await vi.advanceTimersByTimeAsync(300)
    expect(await refused).toBeUndefined()
    expect(other.snapshot.value.settings.kill_switch).toBe(false)
    expect(other.toasts.value.some((toast) => toast.tone === 'error')).toBe(true)
  })

  it('saves the automatic test options of a profile', async () => {
    const { backend, store } = setupLiveDemo()
    await store.start()
    const id = store.snapshot.value.profiles[0]!.id
    const call = vi.spyOn(backend, 'setProfileAutoOptions')
    const saving = store.setProfileAutoOptions(id, true, true, 42)
    await vi.advanceTimersByTimeAsync(300)
    await saving
    expect(call).toHaveBeenCalledWith(id, true, true, 10)
    expect(store.snapshot.value.profiles[0]).toMatchObject({ auto_test: true, auto_hide_timeouts: true, hide_threshold: 10 })
    const restoring = store.restoreAutoHidden(id)
    await vi.advanceTimersByTimeAsync(300)
    await restoring
  })

  it('shows the home banner with 恢复网络 only while the Kill Switch blocks', async () => {
    const quiet = mount(App, { props: { backend: createDemoBackend(), width: 1200 }, attachTo: document.body })
    try {
      await vi.advanceTimersByTimeAsync(100)
      await flushPromises()
      expect(quiet.find('[data-testid="kill-switch-banner"]').exists()).toBe(false)
    } finally {
      quiet.unmount()
    }

    const backend = createDemoBackend({ killSwitchBlocking: true })
    const wrapper = mount(App, { props: { backend, width: 1200 }, attachTo: document.body })
    try {
      await vi.advanceTimersByTimeAsync(100)
      await flushPromises()
      const banner = wrapper.get('[data-testid="kill-switch-banner"]')
      expect(banner.text()).toContain('Kill Switch 正在阻断网络')
      // Other pages stay as they were.
      const store = (wrapper.vm as unknown as { store: Store }).store
      store.go('settings')
      await flushPromises()
      expect(wrapper.find('[data-testid="kill-switch-banner"]').exists()).toBe(false)
      store.go('home')
      await flushPromises()
      await wrapper.get('[data-testid="kill-switch-restore"]').trigger('click')
      await vi.advanceTimersByTimeAsync(400)
      await flushPromises()
      expect(wrapper.find('[data-testid="kill-switch-banner"]').exists()).toBe(false)
    } finally {
      wrapper.unmount()
    }
  })

  it('lists the new rows in settings search', () => {
    const desktop = { android: false, windows: true, linux: false, mac: false }
    const android = { android: true, windows: false, linux: false, mac: false }
    expect(searchSettings('kill switch', desktop).map((entry) => entry.id)).toEqual(['kill-switch'])
    expect(searchSettings('kill switch', android).map((entry) => entry.id)).toEqual(['kill-switch-vpn'])
    expect(searchSettings('泄漏', desktop).map((entry) => entry.id)).toContain('leak-test')
    expect(searchSettings('netflix', desktop).map((entry) => entry.id)).toContain('service-check')
    expect(searchSettings('不安全', desktop).map((entry) => entry.id)).toContain('insecure-node-marks')
    expect(searchSettings('按节点', desktop).map((entry) => entry.id)).toContain('node-probe')
    expect(searchSettings('ipapi', desktop).map((entry) => entry.id)).toContain('exit-ip-details')
    expect(entryById('traffic-insights')?.requires?.setting).toBe('traffic-history')
    expect(entryById('home-today-usage')?.requires?.setting).toBe('traffic-history')
  })

  it('exposes cross-page launch signals and T7 demo/store parity actions (R1–R8)', async () => {
    const { store } = setupLiveDemo()
    await store.start()
    await flushPromises()

    // Cross-page launch signals
    store.openProfilesAction('visual-rules', 'p1')
    expect(store.page.value).toBe('profiles')
    expect(store.profilesActionRequest.value).toMatchObject({ action: 'visual-rules', profileId: 'p1' })
    store.clearProfilesAction()
    expect(store.profilesActionRequest.value).toBeNull()

    store.openRulesMatcher({ target: 'example.cn', resolveDns: true })
    expect(store.page.value).toBe('rules')
    expect(store.rulesMatcherRequest.value).toMatchObject({ target: 'example.cn', resolveDns: true })
    store.clearRulesMatcher()
    expect(store.rulesMatcherRequest.value).toBeNull()

    store.openBandwidthTest({ node: '香港 01' })
    expect(store.bandwidthTestRequest.value).toMatchObject({ node: '香港 01', label: '香港 01' })
    store.closeBandwidthTest()
    expect(store.bandwidthTestRequest.value).toBeNull()

    expect(resolvePage('troubleshooting')).toBe('logs')
    expect(resolvePage('nodes')).toBe('proxies')
    expect(resolvePage('unknown-page')).toBe('home')
    expect(store.troubleshootingRequest.value).toBeNull()
    store.openTroubleshooting()
    const firstTroubleId = store.troubleshootingRequest.value?.id ?? 0
    expect(firstTroubleId).toBeGreaterThan(0)
    store.openTroubleshooting()
    expect(store.troubleshootingRequest.value?.id).toBe(firstTroubleId + 1)
    store.clearTroubleshooting()
    expect(store.troubleshootingRequest.value).toBeNull()

    // Duplicate, export YAML, manual checkpoint, full pipeline preview, composite profile
    const beforeCount = store.snapshot.value.profiles.length
    const dupTask = store.duplicateProfile('p1')
    await vi.advanceTimersByTimeAsync(100)
    await dupTask
    expect(store.snapshot.value.profiles.length).toBe(beforeCount + 1)

    const exportedPath = await store.exportProfileYaml('p1')
    expect(exportedPath).toContain('billow-profile-')

    const checkpoint = await store.createManualSnapshot('workspace', null, '修改规则前')
    expect(checkpoint.trigger).toBe('manual_checkpoint')
    expect(checkpoint.summary).toBe('修改规则前')

    const previewTask = store.previewFullOverridePipeline('p1', '+rules:\n  - DOMAIN,a.com,DIRECT')
    await vi.advanceTimersByTimeAsync(150)
    const preview = await previewTask
    expect(preview.stages.map((s) => s.stage)).toEqual([
      'raw',
      'global_overrides',
      'profile_overrides',
      'inline_override',
      'visual_rules',
    ])

    const compTask = store.saveCompositeProfile({
      name: '组合主力',
      config: {
        member_ids: ['p1', 'p2'],
        include_custom_nodes: false,
        include_keywords: [],
        exclude_keywords: [],
        dedup: 'prefix_source',
        auto_resync: true,
      },
    })
    await vi.advanceTimersByTimeAsync(100)
    await compTask
    const comp = store.snapshot.value.profiles.find((p) => p.kind === 'composite')
    expect(comp?.name).toBe('组合主力')

    // Desktop process enumeration & split routing
    const procs = await store.listDesktopProcesses()
    expect(procs.supported).toBe(true)
    expect(procs.processes.some((p) => p.protected)).toBe(true)
    const splitTask = store.setDesktopAppSplit({ enabled: true, mode: 'exclude', processes: ['firefox', 'Billow'] })
    await vi.advanceTimersByTimeAsync(150)
    await splitTask
    expect(store.snapshot.value.settings.desktop_app_split).toEqual({
      enabled: true,
      mode: 'exclude',
      processes: ['firefox'],
    })

    // Node detail, DNS compare, concurrent service probe group & bounded bandwidth test
    const detail = await store.nodeDetail('香港 01')
    expect(detail.name).toBe('香港 01')
    expect(detail.has_sensitive_fields).toBe(true)

    await connectDemo(store)
    const compareTask = store.dnsCompareQuery('example.com', 'A')
    await vi.advanceTimersByTimeAsync(120)
    const compare = await compareTask
    expect(compare.direct.answers.length).toBeGreaterThan(0)
    expect(compare.proxy.answers.length).toBeGreaterThan(0)

    const enableProbe = store.saveSettings({ node_probe: true })
    await vi.advanceTimersByTimeAsync(350)
    await enableProbe

    const groupProbeTask = store.serviceProbeGroup(['香港 01', '日本 01'], ['chatgpt', 'netflix'], store.nextProbeRunId())
    await vi.advanceTimersByTimeAsync(500)
    const groupProbe = await groupProbeTask
    expect(groupProbe.map((item) => item.node)).toEqual(['香港 01', '日本 01'])

    const seenProgress: number[] = []
    const bwRunId = store.nextBandwidthRunId()
    const offBw = store.onBandwidthTestProgress((ev) => seenProgress.push(ev.bytes_received), bwRunId)
    const bwTask = store.bandwidthTest({ sourceId: 'cloudflare', runId: bwRunId })
    await vi.advanceTimersByTimeAsync(500)
    const bwResult = await bwTask
    offBw()
    expect(bwResult.bytes_received).toBeGreaterThan(0)
    expect(bwResult.avg_bps).toBeGreaterThan(0)
    expect(seenProgress.length).toBeGreaterThan(0)
  })

  it('demo speed test covers full, download-only, failing and cancelled runs', async () => {
    vi.useFakeTimers()
    const run = async (bandwidth: 'upload-fail' | 'fail' | undefined, options: BandwidthTestOptions, cancelAfter?: number) => {
      const backend = createDemoBackend({ bandwidth })
      const connecting = backend.connect()
      await vi.advanceTimersByTimeAsync(1000)
      await connecting
      const events: BandwidthTestProgress[] = []
      await backend.onBandwidthTestProgress!((event) => events.push(event))
      const task = backend.bandwidthTest(options).catch((error: Error) => error)
      if (cancelAfter !== undefined) {
        await vi.advanceTimersByTimeAsync(cancelAfter)
        await backend.cancelBandwidthTest()
      }
      await vi.advanceTimersByTimeAsync(1000)
      return { result: await task, events }
    }
    const cap = 50 * 1024 * 1024

    const full = await run(undefined, { maxBytes: cap })
    expect(full.result).toMatchObject({ stop_reason: 'max_bytes', upload: { stop_reason: 'max_bytes' }, idle_latency_ms: 46.2, total_bytes: cap })
    expect((full.result as BandwidthTestResult).bytes_received).toBeGreaterThan(25 * 1024 * 1024)
    expect([...new Set(full.events.map((event) => event.phase))]).toEqual(['latency', 'download', 'upload'])
    expect(full.events.filter((event) => event.done)).toHaveLength(1)

    const single = await run(undefined, { maxBytes: cap, downloadOnly: true })
    expect(single.result).toMatchObject({ upload: null, upload_error: null, idle_latency_ms: 46.2 })
    const hetzner = await run(undefined, { maxBytes: cap, sourceId: 'hetzner' })
    expect(hetzner.result).toMatchObject({ upload: null, idle_latency_ms: null, bytes_received: cap })

    const uploadFailed = await run('upload-fail', {})
    expect(uploadFailed.result).toMatchObject({ stop_reason: 'max_bytes', upload: null, upload_error: 'http_503', download_error: null })
    expect((await run('fail', {})).result).toBeInstanceOf(Error)

    const cancelled = await run(undefined, {}, 380)
    expect(cancelled.result).toMatchObject({ stop_reason: 'cancelled', download_stop_reason: 'max_bytes', upload: { stop_reason: 'cancelled' } })
    expect(cancelled.events.at(-1)).toMatchObject({ done: true, stop_reason: 'cancelled' })

    expect(demoOptionsFromUrl('?demo=bandwidth-upload-fail').bandwidth).toBe('upload-fail')
    expect(demoOptionsFromUrl('?demo=traffic').bandwidth).toBeUndefined()
  })

  describe('speed tests of several tabs on one backend', () => {
    /** Two tabs. Requests of the first take `delay` ms to arrive. */
    async function twoTabs(delay = { start: 0, cancel: 0 }) {
      const backend = createDemoBackend({ bandwidth: 'slow' })
      const later = (ms: number) => (ms ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve())
      const far = {
        ...backend,
        bandwidthTest: async (options?: BandwidthTestOptions) => { await later(delay.start); return backend.bandwidthTest(options) },
        cancelBandwidthTest: async (id?: string | null) => { await later(delay.cancel); return backend.cancelBandwidthTest(id) },
      }
      const tabs = [far, backend].map((own) => {
        const scope = effectScope()
        const store = scope.run(() => createStore(own))!
        cleanup.push(() => { store.stop(); scope.stop() })
        const events: BandwidthTestProgress[] = []
        const run = () => {
          const runId = store.nextBandwidthRunId()
          store.onBandwidthTestProgress((event) => events.push(event), runId)
          return store.bandwidthTest({ runId })
        }
        return { store, events, run }
      })
      for (const { store } of tabs) void store.start()
      await vi.advanceTimersByTimeAsync(50)
      await connectDemo(tabs[0]!.store)
      return { backend, a: tabs[0]!, b: tabs[1]! }
    }

    it('shows only the progress of its own test, although the run ids repeat', async () => {
      const { a, b } = await twoTabs({ start: 3000, cancel: 0 })
      const testB = b.run()
      // The test of the first tab has the same run id and is still on its way.
      const testA = a.run()
      await vi.advanceTimersByTimeAsync(2500)
      expect(b.events.length).toBeGreaterThan(3)
      expect(a.events).toEqual([])
      void a.store.cancelBandwidthTest()
      await vi.advanceTimersByTimeAsync(10_000)
      await testA
      expect(await testB).toMatchObject({ stop_reason: 'max_bytes' })
      expect(a.events).toEqual([])
      expect(new Set(b.events.map((event) => `${event.run_id} ${event.test_id}`)).size).toBe(1)
      expect(b.events.at(-1)).toMatchObject({ run_id: 1, done: true, stop_reason: 'max_bytes' })
    })

    it('keeps filtering events without a test id by their run id', async () => {
      const { backend } = setupLiveDemo()
      let emit!: (event: BandwidthTestProgress) => void
      vi.spyOn(backend, 'onBandwidthTestProgress').mockImplementation(async (handler) => { emit = handler; return () => {} })
      vi.spyOn(backend, 'bandwidthTest').mockReturnValue(new Promise(() => {}))
      const store = createStore(backend)
      cleanup.push(() => store.stop())
      void store.start()
      await vi.advanceTimersByTimeAsync(50)
      const seen: (number | null)[] = []
      store.onBandwidthTestProgress((event) => seen.push(event.run_id))
      void store.bandwidthTest({ runId: 2 })
      for (const run_id of [1, 2]) emit(normalizeBandwidthTestProgress({ run_id, url: 'https://example.com' })!)
      emit(normalizeBandwidthTestProgress({ run_id: 2, test_id: 'another tab', url: 'https://example.com' })!)
      expect(seen).toEqual([2])
    })

    it('never cancels the test of another tab, however late the cancel arrives', async () => {
      const { a, b } = await twoTabs({ start: 0, cancel: 300 })
      const testA = a.run()
      await vi.advanceTimersByTimeAsync(100)
      void a.store.cancelBandwidthTest()
      await vi.advanceTimersByTimeAsync(100)
      const testB = b.run()
      await vi.advanceTimersByTimeAsync(10_000)
      expect(await testA).toMatchObject({ stop_reason: 'cancelled' })
      expect(await testB).toMatchObject({ stop_reason: 'max_bytes' })
    })

    it('cancels a test whose start arrives after the cancel, without superseding the running one', async () => {
      const { a, b } = await twoTabs({ start: 500, cancel: 0 })
      const testA = a.run()
      void a.store.cancelBandwidthTest()
      const testB = b.run()
      await vi.advanceTimersByTimeAsync(10_000)
      expect(await testA).toMatchObject({ stop_reason: 'cancelled', total_bytes: 0 })
      expect(await testB).toMatchObject({ stop_reason: 'max_bytes' })
    })

    it('starts the next test of a tab once the cancel has arrived, so that the earlier one cannot supersede it', async () => {
      const delay = { start: 500, cancel: 700 }
      const { a } = await twoTabs(delay)
      const first = a.run()
      void a.store.cancelBandwidthTest()
      // Sent at once, this one would arrive before the first and be superseded by it.
      delay.start = 0
      // Nor may a test given up while waiting let the next one through early.
      const waiting = a.run().catch((error: Error) => error)
      void a.store.cancelBandwidthTest()
      const second = a.run()
      await vi.advanceTimersByTimeAsync(10_000)
      expect(await first).toMatchObject({ stop_reason: 'cancelled' })
      expect(await waiting).toBeInstanceOf(Error)
      expect(await second).toMatchObject({ stop_reason: 'max_bytes' })
    })
  })

  it('names every speed test anew, also without randomUUID, and sends only a failed cancel again', async () => {
    const { backend, store } = setupLiveDemo()
    void store.start()
    await vi.advanceTimersByTimeAsync(50)
    const finish: (() => void)[] = []
    const run = vi.spyOn(backend, 'bandwidthTest').mockImplementation(() => new Promise((_, reject) => finish.push(() => reject(new Error('over')))))
    const cancel = vi.spyOn(backend, 'cancelBandwidthTest').mockResolvedValue(false)
    const id = (call: number) => run.mock.calls[call]![0]!.testId!

    expect(await store.cancelBandwidthTest()).toBe(false)
    expect(cancel, 'nothing of this tab is running').not.toHaveBeenCalled()

    const first = store.bandwidthTest({ runId: 1 }).catch(() => null)
    cancel.mockRejectedValueOnce(new Error('offline'))
    void store.cancelBandwidthTest()
    void store.cancelBandwidthTest()
    await vi.advanceTimersByTimeAsync(3000)
    expect(cancel.mock.calls).toEqual([[id(0)], [id(0)]])
    finish[0]!()
    await first

    vi.stubGlobal('crypto', { getRandomValues: crypto.getRandomValues.bind(crypto) })
    try {
      const second = store.bandwidthTest({ runId: 2 }).catch(() => null)
      cancel.mockRejectedValue(new Error('offline'))
      void store.cancelBandwidthTest()
      await vi.advanceTimersByTimeAsync(700)
      expect(id(1)).toMatch(/^[0-9a-f]{32}$/)
      expect(id(1)).not.toBe(id(0))
      finish[1]!()
      await second
      const sent = cancel.mock.calls.length
      await vi.advanceTimersByTimeAsync(5000)
      expect(cancel, 'the test is over').toHaveBeenCalledTimes(sent)
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('demo applyBackup restores custom_nodes before resolving active_id = __custom__', async () => {
    const backupText = JSON.stringify({
      format: 'billow-backup',
      version: 1,
      app_version: '0.2.0',
      platform: 'desktop',
      device: 'local-pc',
      created_ms: 1_700_000_000_000,
      profiles: {
        next_id: 2,
        active_id: CUSTOM_PROFILE_ID,
        profiles: [],
        custom_nodes: {
          nodes: [
            {
              id: 'cn-1',
              name: '自建测试',
              node_type: 'vless',
              server: '1.2.3.4',
              port: 443,
              enabled: true,
              raw_yaml: 'name: 自建测试\ntype: vless\nserver: 1.2.3.4\nport: 443\nuuid: 11111111-2222-3333-4444-555555555555',
              dialer: null,
              source: 'manual',
              created_ms: 1_700_000_000_000,
            },
          ],
          overlay_enabled: false,
          rules_enabled: false,
          rules: [],
        },
        settings: {},
        tun_wanted: false,
        excluded_packages: [],
        included_packages: [],
        app_mode: 'exclude',
        chosen_mode: 'rule',
      },
      shell: { theme: 'system', close_to_tray: true, silent_start: false, language: 'zh-CN' },
    })

    // Restore into a fresh demo backend whose local custom_nodes list is empty.
    const target = createDemoBackend({ profiles: false })
    expect((await target.state()).custom_nodes.nodes).toHaveLength(0)

    const restoring = target.restoreBackup(backupText)
    await vi.runAllTimersAsync()
    const restored = await restoring
    expect(restored.custom_nodes.nodes.some((node) => node.enabled)).toBe(true)
    expect(restored.active_id).toBe(CUSTOM_PROFILE_ID)
  })

  it('keeps Tailscale opt-in by default, preserves existing Tailscale setups, deactivates safely while keeping nodes, and auto-enables on new Tailscale node (R8)', async () => {
    // 1. Fresh unconfigured store defaults to disabled and redirects openSettings('tailscale').
    const { store } = setupLiveDemo(true)
    const startP = store.start()
    await vi.advanceTimersByTimeAsync(200)
    await startP
    expect(store.tailscaleFeatureEnabled.value).toBe(false)
    store.openSettings('tailscale')
    expect(store.settingsTab.value).toBe('general')
    expect(store.settingsFocus.value).toBe('tailscale-feature')

    // 2. Adding an enabled Tailscale custom node auto-enables the feature.
    const importP = store.importCustomNodes('name: OfficeTS\ntype: tailscale\nhostname: billow\nauth-key: tskey-1\nudp: true')
    await vi.advanceTimersByTimeAsync(200)
    await importP
    expect(store.tailscaleFeatureEnabled.value).toBe(true)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('true')

    // 3. Configure routing + bypass + cached status, then disable Tailscale: active config is turned off while local node data stays saved.
    const saveP = store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '100.80.1.2' },
      tailscale_routing: { ...store.snapshot.value.settings.tailscale_routing, enabled: true, node_name: 'OfficeTS' },
    })
    await vi.advanceTimersByTimeAsync(400)
    await saveP
    store.tailscaleStatuses.value = { OfficeTS: {} as never }
    store.openSettings('tailscale')
    expect(store.settingsTab.value).toBe('tailscale')

    const disableP = store.setTailscaleFeatureEnabled(false)
    await vi.advanceTimersByTimeAsync(400)
    await flushPromises()
    await vi.advanceTimersByTimeAsync(200)
    await flushPromises()
    await disableP
    expect(store.tailscaleFeatureEnabled.value).toBe(false)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('false')
    expect(store.settingsTab.value).toBe('general')
    expect(store.tailscaleStatuses.value).toEqual({})
    expect(store.snapshot.value.settings.tailscale_routing.enabled).toBe(false)
    expect(store.snapshot.value.settings.system_proxy.tailscale_bypass || '').toBe('')
    const savedNode = store.snapshot.value.custom_nodes.nodes.find((n) => n.name === 'OfficeTS')
    expect(savedNode).toBeTruthy()
    expect(savedNode!.enabled).toBe(false)

    // 4. Re-enabling that saved Tailscale custom node automatically re-enables the feature.
    const reenableP = store.setCustomNodeEnabled(savedNode!.id, true)
    await vi.advanceTimersByTimeAsync(200)
    await reenableP
    expect(store.tailscaleFeatureEnabled.value).toBe(true)

    // 5. Existing-user preservation: when localStorage has no explicit preference, a snapshot with existing Tailscale config auto-preserves enabled=true.
    localStorage.clear()
    const legacy = setupLiveDemo(true)
    const legacySnap = await legacy.backend.state()
    vi.spyOn(legacy.backend, 'state').mockResolvedValue({
      ...legacySnap,
      settings: {
        ...legacySnap.settings,
        system_proxy: { ...legacySnap.settings.system_proxy, tailscale_bypass: 'network' },
      },
    })
    const legacyStart = legacy.store.start()
    await vi.advanceTimersByTimeAsync(200)
    await legacyStart
    expect(legacy.store.tailscaleFeatureEnabled.value).toBe(true)

    // 6. Explicit disable in localStorage is respected even if local (disabled) Tailscale nodes exist in the snapshot.
    localStorage.setItem('billow.tailscale.enabled', 'false')
    const explicitOff = setupLiveDemo(true)
    const offSnap = await explicitOff.backend.state()
    vi.spyOn(explicitOff.backend, 'state').mockResolvedValue({
      ...offSnap,
      custom_nodes: {
        ...offSnap.custom_nodes,
        nodes: [{ ...savedNode!, enabled: false }],
      },
    })
    const offStart = explicitOff.store.start()
    await vi.advanceTimersByTimeAsync(200)
    await offStart
    expect(explicitOff.store.tailscaleFeatureEnabled.value).toBe(false)
  })

  it('keeps Tailscale enabled and visible when backend deactivation fails or returns input_error (R8)', async () => {
    const { store, backend } = setupLiveDemo(true)
    const startP = store.start()
    await vi.advanceTimersByTimeAsync(200)
    await startP

    const importP = store.importCustomNodes('name: OfficeTS\ntype: tailscale\nhostname: billow\nauth-key: tskey-1\nudp: true')
    await vi.advanceTimersByTimeAsync(200)
    await importP
    expect(store.tailscaleFeatureEnabled.value).toBe(true)

    const saveP = store.saveSettings({
      system_proxy: { ...store.snapshot.value.settings.system_proxy, tailscale_bypass: '100.80.1.2' },
      tailscale_routing: { ...store.snapshot.value.settings.tailscale_routing, enabled: true, node_name: 'OfficeTS' },
    })
    await vi.advanceTimersByTimeAsync(400)
    await saveP
    store.tailscaleStatuses.value = { OfficeTS: {} as never }
    store.openSettings('tailscale')
    expect(store.settingsTab.value).toBe('tailscale')

    const originalSave = backend.saveSettings.bind(backend)
    const originalToggle = backend.setCustomNodeEnabled.bind(backend)

    // 1. saveSettings throws -> must not hide Tailscale or persist disabled state.
    store.toasts.value = []
    const saveThrowSpy = vi.spyOn(backend, 'saveSettings').mockRejectedValueOnce(new Error('save failed'))
    const res1 = await store.setTailscaleFeatureEnabled(false)
    expect(res1).toBe(false)
    expect(store.tailscaleFeatureEnabled.value).toBe(true)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('true')
    expect(store.tailscaleStatuses.value).toHaveProperty('OfficeTS')
    expect(store.settingsTab.value).toBe('tailscale')
    expect(store.busy['tailscale:feature']).toBeFalsy()
    expect(store.toasts.value.some((item) => item.text.includes('已关闭 Tailscale'))).toBe(false)
    saveThrowSpy.mockRestore()

    // 2. saveSettings returns input_error -> must not hide Tailscale or persist disabled state.
    store.toasts.value = []
    const saveInputErrSpy = vi.spyOn(backend, 'saveSettings').mockResolvedValueOnce({
      ...store.snapshot.value,
      input_error: '校验失败',
    })
    const res2 = await store.setTailscaleFeatureEnabled(false)
    expect(res2).toBe(false)
    expect(store.tailscaleFeatureEnabled.value).toBe(true)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('true')
    expect(store.tailscaleStatuses.value).toHaveProperty('OfficeTS')
    expect(store.settingsTab.value).toBe('tailscale')
    expect(store.toasts.value.some((item) => item.text.includes('已关闭 Tailscale'))).toBe(false)
    saveInputErrSpy.mockRestore()

    // 3. saveSettings succeeds, but setCustomNodeEnabled throws -> node still active, so Tailscale stays enabled.
    store.toasts.value = []
    const toggleThrowSpy = vi.spyOn(backend, 'setCustomNodeEnabled').mockRejectedValueOnce(new Error('node toggle failed'))
    const res3P = store.setTailscaleFeatureEnabled(false)
    await vi.advanceTimersByTimeAsync(400)
    await flushPromises()
    const res3 = await res3P
    expect(res3).toBe(false)
    expect(store.tailscaleFeatureEnabled.value).toBe(true)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('true')
    expect(store.tailscaleStatuses.value).toHaveProperty('OfficeTS')
    expect(store.settingsTab.value).toBe('tailscale')
    expect(store.toasts.value.some((item) => item.text.includes('已关闭 Tailscale'))).toBe(false)
    toggleThrowSpy.mockRestore()

    // 4. setCustomNodeEnabled returns input_error -> stays enabled and surfaces the error.
    store.toasts.value = []
    const toggleInputErrSpy = vi.spyOn(backend, 'setCustomNodeEnabled').mockResolvedValueOnce({
      ...store.snapshot.value,
      input_error: '节点停用失败',
    })
    const res4 = await store.setTailscaleFeatureEnabled(false)
    expect(res4).toBe(false)
    expect(store.tailscaleFeatureEnabled.value).toBe(true)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('true')
    expect(store.tailscaleStatuses.value).toHaveProperty('OfficeTS')
    expect(store.toasts.value.some((item) => item.text.includes('节点停用失败'))).toBe(true)
    expect(store.toasts.value.some((item) => item.text.includes('已关闭 Tailscale'))).toBe(false)
    toggleInputErrSpy.mockRestore()

    // 5. Once backend calls succeed, Tailscale deactivates cleanly and persists disabled state.
    backend.saveSettings = originalSave
    backend.setCustomNodeEnabled = originalToggle
    store.toasts.value = []
    const res5P = store.setTailscaleFeatureEnabled(false)
    await vi.advanceTimersByTimeAsync(400)
    await flushPromises()
    const res5 = await res5P
    expect(res5).toBe(true)
    expect(store.tailscaleFeatureEnabled.value).toBe(false)
    expect(localStorage.getItem('billow.tailscale.enabled')).toBe('false')
    expect(store.tailscaleStatuses.value).toEqual({})
    expect(store.settingsTab.value).toBe('general')
    expect(store.toasts.value.some((item) => item.text.includes('已关闭 Tailscale'))).toBe(true)
  })
})
