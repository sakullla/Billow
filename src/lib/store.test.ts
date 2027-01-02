import { flushPromises } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { effectScope } from 'vue'
import {
  createBackend,
  normalizeBackupWritePassphrase,
  type NodeTestEvent,
} from './backend'
import { createDemoBackend, encryptDemoBackupText } from './demo'
import { applyLocale } from './i18n'
import {
  FAVORITE_NODES_MIGRATED_KEY,
  FAVORITE_NODES_STORAGE_KEY,
  HOME_PINNED_GROUPS_MIGRATED_KEY,
  HOME_PINNED_GROUPS_STORAGE_KEY,
} from './proxyFilters'
import { createStore } from './store'
import {
  CUSTOM_PROFILE_ID,
  LANDING_GROUP_NAME,
  emptySnapshot,
  type Snapshot,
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

function setupLiveDemo(profiles = true, statistics = true) {
  const backend = createDemoBackend({ profiles, statistics })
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

  it('keeps the final live profile when an older download returns after rapid switches', async () => {
    const { backend, state, store } = setup()
    const initial = await createDemoBackend().state()
    const [first, second] = initial.profiles
    const live = (id: string) => ({
      ...initial, connected: true, kernel_running: true, tun: true, active_id: id,
      profiles: initial.profiles.map(item => ({ ...item, current: item.id === id, failure: null })),
    })
    state.mockResolvedValue(live(first!.id))
    await store.start()
    const download = deferred<Snapshot>()
    vi.spyOn(backend, 'refresh').mockReturnValue(download.promise)
    vi.spyOn(backend, 'enable').mockImplementation(async id => live(id))
    const refresh = store.update(first!.id)
    await flushPromises()
    await Promise.all([store.enable(second!.id), store.enable(first!.id), store.enable(second!.id)])
    state.mockResolvedValue(live(second!.id))
    download.resolve({ ...live(first!.id), connected: false, tun: false })
    expect(await refresh).toBe(true)
    expect(store.snapshot.value).toMatchObject({ active_id: second!.id, connected: true, tun: true })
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

  it('drops a poll that was asked before an action finished, so the new setting does not flip back', async () => {
    const { store, backend, state } = setup()
    await store.start()
    const before = store.snapshot.value
    const pending = deferred<Snapshot>()
    state.mockReturnValueOnce(pending.promise)
    await vi.advanceTimersByTimeAsync(1000)
    const after = { ...before, settings: { ...before.settings, allow_lan: !before.settings.allow_lan } }
    vi.spyOn(backend, 'saveSettings').mockResolvedValue(after)
    await store.saveSettings({ allow_lan: after.settings.allow_lan })
    expect(store.snapshot.value.settings.allow_lan).toBe(after.settings.allow_lan)
    pending.resolve(before)
    await vi.advanceTimersByTimeAsync(0)
    expect(store.snapshot.value.settings.allow_lan).toBe(after.settings.allow_lan)
    // The next poll applies as usual.
    state.mockResolvedValueOnce({ ...after, notice: 'next' })
    await vi.advanceTimersByTimeAsync(3000)
    expect(store.snapshot.value.notice).toBe('next')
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
})

describe('T2 decoupled node tests, exit IP signature, settings catalog/save, and DNS prefill', () => {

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
})

describe('diagnostics and protection data layer (R1–R7, R9)', () => {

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
})

describe('node retest, unused group and custom rule hints (R8–R10)', () => {
  const UNUSED = '当前规则没有用到这个代理组，网络出口不会改变'

  async function open(options: Parameters<typeof createDemoBackend>[0] = {}) {
    const backend = createDemoBackend(options)
    const scope = effectScope()
    const store = scope.run(() => createStore(backend))!
    cleanup.push(() => { store.stop(); scope.stop() })
    const settle = async <T>(action: Promise<T>, ms = 700) => {
      await vi.advanceTimersByTimeAsync(ms)
      const result = await action
      await flushPromises()
      return result
    }
    await settle(store.start())
    await settle(store.connect(), 1100)
    expect(store.snapshot.value.connected).toBe(true)
    const toasts = () => store.toasts.value.map((item) => item.text)
    const nodesOf = (group: string) => store.snapshot.value.node_catalog.find((item) => item.name === group)!
    const pick = (group: string) => {
      const item = nodesOf(group)
      return settle(store.selectNode(group, item.nodes.find((node) => node.name !== item.now)!.name))
    }
    return { backend, store, toasts, nodesOf, pick, settle }
  }

  it('says once per group that a switch does not change the exit, and links to the rules', async () => {
    const { backend, store, toasts, pick } = await open({ big: true })
    const usage = vi.spyOn(backend, 'groupUsage')
    await pick('策略组 1')
    expect(toasts()).toContain(UNUSED)
    const hint = store.toasts.value.find((item) => item.text === UNUSED)!
    expect(hint.action?.label).toBe('查看规则')
    hint.action!.onClick()
    expect([store.page.value, store.tabs.rules]).toEqual(['rules', 'running'])

    await pick('策略组 1')
    expect(usage).toHaveBeenCalledTimes(1)
  })

  it('points at the network when a whole batch fails, not for a single node', async () => {
    const { store, toasts, nodesOf, settle } = await open({ nodeTest: 'timeout' })
    const network = () => toasts().filter((message) => message.includes('请检查网络连接'))
    await settle(store.testNode(nodesOf('自动选择').nodes[0]!.name), 5000)
    expect(nodesOf('自动选择').nodes[0]!.failed).toBe(true)
    expect(network()).toEqual([])
    await settle(store.testGroup('自动选择'), 5000)
    expect(network()).toEqual([`全部 ${nodesOf('自动选择').nodes.length} 个节点都没有响应，请检查网络连接`])
  })

  it('finds the custom rule of a connection and opens it for editing', async () => {
    const { store } = await open({ customRule: true })
    const hit = store.snapshot.value.connections.find((row) => row.host === 'api.github.com')!
    const rule = await store.customRuleOf(hit)
    expect(rule?.id).toBe('vr1')
    expect(await store.customRuleOf({ rule: 'Match', rule_payload: '', chains: ['DIRECT'] })).toBeNull()

    expect(store.duplicateRuleOf({ scope: { kind: 'global' }, rule_type: 'DOMAIN-SUFFIX', value: 'GitHub.com' })?.id).toBe('vr1')
    expect(store.duplicateRuleOf({ scope: { kind: 'global' }, rule_type: 'DOMAIN-SUFFIX', value: 'GitHub.com' }, 'vr1')).toBeNull()

    store.openRulesAction('custom', { editRuleId: rule!.id })
    expect(store.rulesActionRequest.value).toMatchObject({ tab: 'custom', editRuleId: 'vr1', prefill: null })
    store.openRulesAction('custom')
    expect(store.rulesActionRequest.value?.editRuleId).toBeNull()
  })

  it('persists homeLayout & websiteCheckTargets with single-source sync and legacy backup compatibility', async () => {
    const { backend, store, settle } = await open()
    expect(store.homeLayout.value.hidden).toEqual([])
    expect(store.websiteCheckTargets.value.length).toBe(5)

    // Hiding exit_ip & today_usage via homeLayout updates AppInfo single-source flags.
    await store.setHomeLayout({
      order: ['websites', 'groups', 'traffic', 'runtime', 'plan', 'today_usage', 'exit_ip', 'tailscale'],
      hidden: ['exit_ip', 'today_usage'],
    })
    await flushPromises()
    expect(store.homeLayout.value.order[0]).toBe('websites')
    expect(store.app.value?.auto_exit_ip).toBe(false)
    expect(store.app.value?.home_today_usage).toBe(false)

    // Turning autoExitIp back on from Settings updates homeLayout.hidden cleanly.
    await store.setAutoExitIp(true)
    await flushPromises()
    expect(store.app.value?.auto_exit_ip).toBe(true)
    expect(store.homeLayout.value.hidden).not.toContain('exit_ip')
    expect(store.homeLayout.value.hidden).toContain('today_usage')

    // Custom website targets persist and prune invalid URLs.
    await store.setWebsiteCheckTargets([
      { id: 'gh', name: 'GitHub', url: 'https://github.com' },
      { id: 'bad', name: 'Bad', url: 'javascript:alert(1)' },
    ])
    await flushPromises()
    expect(store.websiteCheckTargets.value).toEqual([
      { id: 'gh', name: 'GitHub', url: 'https://github.com' },
    ])

    // Legacy backup JSON missing home_layout / website_check_targets / floating_window restores cleanly.
    const legacyBackup = JSON.stringify({
      format: 'billow-backup',
      version: 1,
      app_version: '0.1.95',
      platform: 'desktop',
      device: 'Legacy-PC',
      created_ms: Date.now(),
      profiles: {
        active_id: null,
        profiles: [],
        settings: store.snapshot.value.settings,
        tun_wanted: false,
        excluded_packages: [],
        included_packages: [],
        app_mode: 'exclude',
        chosen_mode: 'rule',
      },
      shell: {
        theme: 'dark',
        palette: 'sapphire',
        close_to_tray: true,
        silent_start: false,
        language: 'zh-CN',
        auto_exit_ip: false,
        home_today_usage: true,
      },
    })
    await settle(backend.restoreBackup(legacyBackup))
    const restoredShell = await backend.shell()
    const restoredApp = await backend.appInfo()
    expect(restoredApp.auto_exit_ip).toBe(false)
    expect(restoredApp.home_today_usage).toBe(true)
    expect(restoredShell.home_layout?.hidden).toContain('exit_ip')
    expect(restoredShell.home_layout?.hidden).not.toContain('today_usage')
    expect(restoredShell.website_check_targets?.length).toBe(5)

    // Reset restores defaults.
    await store.resetHomeLayout()
    await flushPromises()
    expect(store.homeLayout.value.hidden).toEqual([])
    expect(store.app.value?.auto_exit_ip).toBe(true)
    expect(store.app.value?.home_today_usage).toBe(true)
  })

  it('runs website connectivity probe strictly on-demand, streams results, cancels, and marks stale on switch/disconnect', async () => {
    const backend = createDemoBackend({ profiles: true })
    const probeSpy = vi.spyOn(backend, 'websiteProbe')
    const scope = effectScope()
    const store = scope.run(() => createStore(backend))!
    cleanup.push(() => { store.stop(); scope.stop() })
    const settle = async <T>(action: Promise<T>, ms = 700) => {
      await vi.advanceTimersByTimeAsync(ms)
      const result = await action
      await flushPromises()
      return result
    }

    await settle(store.start())
    await settle(store.connect(), 1100)
    // Zero silent background probing before user clicks test.
    expect(probeSpy).not.toHaveBeenCalled()
    expect(Object.keys(store.websiteProbeResults.value)).toEqual([])

    const results = await settle(store.runWebsiteProbe(), 500)
    expect(probeSpy).toHaveBeenCalledTimes(1)
    expect(results.length).toBe(5)
    expect(store.websiteProbeResults.value.google?.ok).toBe(true)
    expect(store.websiteProbeStale.value).toBe(false)

    // Switching node marks existing results stale.
    const primary = store.snapshot.value.node_catalog.find((g) => g.name === '节点选择')!
    const nextNode = primary.nodes.find((n) => n.name !== primary.now)!.name
    await settle(store.selectNode('节点选择', nextNode))
    expect(store.websiteProbeStale.value).toBe(true)

    // Re-running clears stale; cancellation aborts an in-flight probe cleanly.
    const inflight = store.runWebsiteProbe()
    expect(store.websiteProbeBusy.value).toBe(true)
    expect(await store.cancelWebsiteProbe()).toBe(true)
    expect(store.websiteProbeBusy.value).toBe(false)
    await settle(inflight, 500)

    await settle(store.runWebsiteProbe(), 500)
    expect(store.websiteProbeStale.value).toBe(false)
    await settle(store.disconnect(), 500)
    expect(store.websiteProbeStale.value).toBe(true)

    // Offline manual probe does not invoke backend.
    probeSpy.mockClear()
    expect(await store.runWebsiteProbe()).toEqual([])
    expect(probeSpy).not.toHaveBeenCalled()

    // Custom targets passed directly to backend.websiteProbe are capped at 12 while keeping invalid_url errors.
    await settle(store.connect(), 1100)
    const oversized = Array.from({ length: 15 }, (_, idx) => ({
      id: `custom-${idx}`,
      name: `Custom ${idx}`,
      url: idx === 0 ? 'javascript:alert(1)' : `https://site${idx}.example.com`,
    }))
    const capped = await settle(backend.websiteProbe!(oversized, 99), 1000)
    expect(capped.length).toBe(12)
    expect(capped[0]).toMatchObject({ id: 'custom-0', ok: false, error: 'invalid_url' })
    expect(capped[11]?.id).toBe('custom-11')
  })

  it('syncs floating_window across shell-changed events and manual backup restores', async () => {
    const backend = createDemoBackend({ profiles: true, os: 'windows' })
    const scope = effectScope()
    const store = scope.run(() => createStore(backend))!
    cleanup.push(() => { store.stop(); scope.stop() })
    const settle = async <T>(action: Promise<T>, ms = 400) => {
      await vi.advanceTimersByTimeAsync(ms)
      const result = await action
      await flushPromises()
      return result
    }

    await settle(store.start())
    expect(store.app.value?.floating_window).toBe(false)

    // External toggle (e.g. tray or floating window context menu) pushes shell-changed.
    await backend.setFloatingWindow!(true)
    await flushPromises()
    expect(store.app.value?.floating_window).toBe(true)

    // External disable pushes shell-changed back to false.
    await backend.setFloatingWindow!(false)
    await flushPromises()
    expect(store.app.value?.floating_window).toBe(false)

    // Manual backup restore updating floating_window syncs immediately via shell-changed.
    const backupWithFloating = JSON.stringify({
      format: 'billow-backup',
      version: 1,
      app_version: '0.1.96',
      platform: 'desktop',
      device: 'Win-PC',
      created_ms: Date.now(),
      profiles: {
        active_id: null,
        profiles: [],
        settings: store.snapshot.value.settings,
        tun_wanted: false,
        excluded_packages: [],
        included_packages: [],
        app_mode: 'exclude',
        chosen_mode: 'rule',
      },
      shell: {
        theme: 'dark',
        palette: 'sapphire',
        close_to_tray: true,
        silent_start: false,
        language: 'zh-CN',
        floating_window: true,
      },
    })
    await settle(backend.restoreBackup(backupWithFloating))
    expect(store.app.value?.floating_window).toBe(true)
  })

  it('tracks up to 10 session latency samples per node across single and batch tests including timeouts', async () => {
    const { store, nodesOf, settle } = await open()
    const nodeName = nodesOf('自动选择').nodes[0]!.name
    expect(store.nodeDelaySamples(nodeName)).toEqual([])

    // Run 12 tests for the same node; history caps cleanly at 10 most recent samples.
    for (let i = 0; i < 12; i += 1) {
      await settle(store.testNode(nodeName), 5000)
    }
    const samples = store.nodeDelaySamples(nodeName)
    expect(samples.length).toBe(10)
    expect(samples.every((s) => typeof s.at === 'number' && (s.failed || typeof s.delay === 'number'))).toBe(true)

    // Timeout batch also records failed samples with delay: null.
    const { store: timeoutStore, nodesOf: timeoutNodesOf, settle: timeoutSettle } = await open({ nodeTest: 'timeout' })
    const failedNode = timeoutNodesOf('自动选择').nodes[0]!.name
    await timeoutSettle(timeoutStore.testNode(failedNode), 5000)
    const failedSamples = timeoutStore.nodeDelaySamples(failedNode)
    expect(failedSamples.length).toBe(1)
    expect(failedSamples[0]).toMatchObject({ delay: null, failed: true })

    // Group test fallback (without progress events) skips nested group names & reserved policies while recording real nodes.
    const { backend: skipBackend, store: skipStore, settle: skipSettle } = await open()
    const baseGroup = skipStore.snapshot.value.node_catalog.find((g) => g.name === '节点选择')!
    const groupNames = new Set(skipStore.snapshot.value.node_catalog.map((g) => g.name))
    const realNode = baseGroup.nodes.find(
      (n) => !groupNames.has(n.name) && n.name !== 'REJECT' && n.name !== 'REJECT-DROP' && n.name !== 'PASS',
    )!
    baseGroup.nodes.push(
      { name: 'REJECT', selected: false, delay_ms: null, failed: false, node_type: 'Reject', tags: [] },
      { name: 'PASS', selected: false, delay_ms: null, failed: false, node_type: 'Pass', tags: [] },
    )
    vi.spyOn(skipBackend, 'testGroup').mockImplementation(async (group) => {
      const snap = structuredClone(skipStore.snapshot.value)
      const g = snap.node_catalog.find((item) => item.name === group)!
      g.nodes = g.nodes.map((n) =>
        n.name === realNode.name
          ? { ...n, delay_ms: 88, failed: false }
          : n.name === '自动选择' || n.name === 'REJECT' || n.name === 'PASS'
            ? { ...n, delay_ms: 12, failed: false }
            : n,
      )
      return snap
    })
    await skipSettle(skipStore.testGroup('节点选择'), 500)
    expect(skipStore.nodeDelaySamples(realNode.name).at(-1)).toMatchObject({ delay: 88, failed: false })
    expect(skipStore.nodeDelaySamples('自动选择')).toEqual([])
    expect(skipStore.nodeDelaySamples('REJECT')).toEqual([])
    expect(skipStore.nodeDelaySamples('PASS')).toEqual([])
  })

  it('wires R4–R11 store actions (custom inbounds, WSL 2, LAN guard, unlock-all, exit guard, CLI shims, MCP)', async () => {
    const { store, settle } = await open({ os: 'windows', smart: true })

    // Defaults: active capabilities stay off.
    expect(store.lanGuard.value.settings.enabled).toBe(false)
    expect(store.exitGuard.value.config.enabled).toBe(false)
    expect(store.mcpStatus.value.httpEnabled).toBe(false)
    expect(store.mcpStatus.value.permissionTier).toBe('readonly')

    // Custom inbounds & WSL 2 proxy
    await settle(
      store.setCustomInbounds([
        {
          id: 'in-1',
          name: 'Dev-JP',
          enabled: true,
          protocol: 'mixed',
          port: 7895,
          allow_lan: false,
          udp: true,
          bypass_lan: true,
          target_type: 'group',
          target: '节点选择',
          fail_closed: true,
        },
      ]),
    )
    expect(store.snapshot.value.settings.custom_inbounds).toHaveLength(1)

    await settle(
      store.setWslProxy({
        enabled: true,
        port: 7898,
        target_type: 'default',
        target: null,
        bypass_lan: true,
        udp: true,
        fail_closed: true,
      }),
    )
    expect(store.snapshot.value.settings.wsl_proxy?.enabled).toBe(true)

    // LAN exposure guard
    await store.setLanGuard({
      enabled: true,
      policy: 'trusted_only',
      trusted_ssids: ['Home-5G'],
      trusted_gateways: [],
      trusted_cidrs: [],
      trusted_interfaces: [],
      trusted_dns_suffixes: [],
      allow_private_and_domain: false,
    })
    expect(store.lanGuard.value.status.narrowed).toBe(true)

    // CLI shims
    await store.setCliShims({
      version: 1,
      pathEnabled: true,
      shims: [
        {
          name: 'claude',
          enabled: true,
          target: '节点选择',
          strict: true,
          inheritChildren: true,
          allowQuic: false,
          bypassTailscale: false,
          bypassLan: false,
          prependArgs: [],
        },
      ],
    })
    expect(store.cliShims.value.pathEnabled).toBe(true)
    expect(store.cliShims.value.shims[0]?.name).toBe('claude')

    // MCP server config & token reset
    const mcpNext = await store.setMcpConfig({ httpEnabled: true, permissionTier: 'controlled_write' })
    expect(mcpNext?.httpEnabled).toBe(true)
    expect(mcpNext?.httpListenAddr).toMatch(/^127\.0\.0\.1:/)
    const reset = await store.mcpResetToken()
    expect(reset?.tokenMasked).toContain('blw_****')

    // Emergency unlock-all resets kill switch & preserves LAN guard
    await settle(store.saveSettings({ persistent_kill_switch: true }))
    const report = await settle(store.emergencyUnlockAll())
    expect(report?.lan_guard_preserved).toBe(true)
    expect(store.snapshot.value.settings.persistent_kill_switch).toBe(false)
  })
})
