import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { effectScope } from 'vue'
import App from '../App.vue'
import { createDemoBackend } from './demo'
import { looksLikeCustomNodeInput } from './links'
import { createStore, type Store } from './store'
import { CUSTOM_PROFILE_ID, LANDING_GROUP_NAME, emptySnapshot, type Snapshot, type TrafficHistoryView } from './types'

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
  vi.restoreAllMocks()
  vi.useRealTimers()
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
      auto_exit_ip: false, traffic_history: false, data_dir: null,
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
