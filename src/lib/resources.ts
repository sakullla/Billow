import { computed, effectScope, reactive, ref, shallowRef, watch } from 'vue'
import { geoKeys, geoOrigin, type GeoKey, type GeoOrigin, type GeoUpdate } from './geo'
import { tr } from './i18n'
import { runPool } from './pool'
import type { Store } from './store'
import type { GeoFile, ProviderRow, VisualProxyProvider, VisualRuleProvider } from './types'

/**
 * Proxy sets, rule sets and the GEO databases. 配置 and 规则 show them on two pages, so what is
 * read, what is running and what is being saved live here, once per store:
 *
 * - A GEO update reloads the kernel config, which aborts provider requests. It therefore waits
 *   for every running set update, and set updates started meanwhile wait for it.
 * - Custom sets of both kinds are saved as one object. Saves run one at a time, each on top of
 *   the latest saved state.
 *
 * Work goes on when its page closes. A stopped kernel or another profile ends it.
 */

export type SetKind = 'proxy' | 'rule'
export type SetAction = 'update' | 'healthcheck'

export interface SetProgress {
  state: 'pending' | 'error' | 'success'
  action: SetAction
  reason: string | null
  /** A failed set being tried again keeps its place among the issues until it is done. */
  retrying?: boolean
}

export interface GeoStatus {
  origin: GeoOrigin
  state: 'pending' | 'success' | 'failed'
  error?: string
  sync?: GeoUpdate['sync']
}

export interface CustomSets {
  proxy: VisualProxyProvider
  rule: VisualRuleProvider
}

/** Inline sets carry their content in the config; there is nothing to fetch. */
export const isInlineSet = (row: ProviderRow) => row.vehicle.toLowerCase().includes('inline')

/** Mihomo reports year 1 for a set it never fetched. */
export function setUpdatedMs(row: ProviderRow): number | null {
  const ms = Date.parse(row.updated_at)
  return Number.isNaN(ms) || ms < 86_400_000 ? null : ms
}

const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error))

/** Any number of set updates at a time, or one GEO update alone. */
export function createUpdateGate() {
  const sets = new Set<symbol>()
  let geo = false
  let waiting: (() => void)[] = []

  const changed = () => new Promise<void>((resolve) => waiting.push(resolve))
  function wake() {
    const resume = waiting
    waiting = []
    resume.forEach((resolve) => resolve())
  }

  return {
    async forSets<T>(job: () => Promise<T>): Promise<T> {
      while (geo) await changed()
      const token = Symbol('set update')
      sets.add(token)
      try {
        return await job()
      } finally {
        if (sets.delete(token)) wake()
      }
    },
    async forGeo<T>(job: () => Promise<T>): Promise<T> {
      while (geo || sets.size) await changed()
      geo = true
      try {
        return await job()
      } finally {
        geo = false
        wake()
      }
    },
    /** The kernel is gone, and with it the requests GEO was waiting for. */
    dropSets() {
      sets.clear()
      wake()
    },
  }
}

function createResources(store: Store) {
  const snap = store.snapshot
  const running = () => snap.value.kernel_running

  // ── Sets the kernel loaded ──
  const rows = shallowRef<ProviderRow[]>([])
  const error = ref<string | null>(null)
  const loading = ref(false)
  const loaded = ref(false)
  const ruleDataVersion = ref(0)
  const progress = reactive<Record<string, SetProgress>>({})
  const idle = () => ({ running: false, action: null as SetAction | null, done: 0, total: 0 })
  const batch = reactive({ proxy: idle(), rule: idle() })
  const gate = createUpdateGate()
  /** Moves on when the kernel stops or the profile changes; older answers are dropped. */
  let session = 0
  let loadVersion = 0
  let viewers = 0

  const keyOf = (row: ProviderRow) => `${row.kind}:${row.name}`
  const progressOf = (row: ProviderRow): SetProgress | null => progress[keyOf(row)] ?? null
  const isPending = (row: ProviderRow) => progressOf(row)?.state === 'pending'
  const rowsOf = (kind: SetKind) => rows.value.filter((row) => row.kind === kind)
  const kindBusy = (kind: SetKind) =>
    batch[kind].running || rowsOf(kind).some(isPending)
  const rowBusy = (row: ProviderRow) => batch[row.kind].running || isPending(row)
  const needsAttention = (row: ProviderRow) => {
    const state = progressOf(row)
    return state?.state === 'error' || Boolean(state?.retrying)
  }
  const failedRows = (kind: SetKind) =>
    rowsOf(kind).filter((row) => {
      const state = progressOf(row)
      return state?.state === 'error' && (state.action === 'healthcheck' || !isInlineSet(row))
    })

  async function load(quiet = false) {
    if (snap.value.connected && snap.value.packet_controller_ready === false) {
      error.value = null
      loading.value = true
      return
    }
    const version = ++loadVersion
    if (!quiet) loading.value = true
    try {
      const result = await store.backend.providers()
      if (version !== loadVersion) return
      error.value = result.error
      // A read failure must not leave the last round's rows on screen.
      rows.value = result.error ? [] : result.providers
    } catch (reason) {
      if (version !== loadVersion) return
      error.value = errorText(reason)
      rows.value = []
    } finally {
      if (version === loadVersion) {
        loading.value = false
        loaded.value = true
      }
    }
  }

  /** After a job; a page that comes back reads the list itself. */
  async function reload() {
    if (viewers) await load(true)
  }

  async function act(row: ProviderRow, action: SetAction, at: number): Promise<boolean> {
    if (isPending(row)) return false
    const key = keyOf(row)
    progress[key] = { state: 'pending', action, reason: null, retrying: progressOf(row)?.state === 'error' }
    try {
      await store.backend.providerAction(row.kind, row.name, action)
      if (at !== session) return false
      progress[key] = { state: 'success', action, reason: null }
      return true
    } catch (reason) {
      if (at !== session) return false
      progress[key] = { state: 'error', action, reason: errorText(reason) }
      return false
    }
  }

  /** Update or check one set. */
  async function runOne(row: ProviderRow, action: SetAction): Promise<boolean> {
    if (!running() || rowBusy(row) || (action === 'update' && isInlineSet(row))) return false
    const at = session
    const ok = await gate.forSets(() => (at === session ? act(row, action, at) : Promise.resolve(false)))
    if (at !== session) return false
    if (!ok) {
      const reason = progressOf(row)?.reason
      if (reason) store.toast(`${row.name}：${reason}`, 'error')
      return false
    }
    if (row.kind === 'rule' && action === 'update') ruleDataVersion.value++
    store.toast(
      action === 'update' ? tr('{0} 已更新', { 0: row.name }) : tr('{0} 健康检查完成', { 0: row.name }),
      'success',
    )
    await reload()
    if (action === 'healthcheck') void store.refresh()
    return at === session
  }

  async function retryOne(row: ProviderRow) {
    const state = progressOf(row)
    if (state?.state === 'error') await runOne(row, state.action)
  }

  /** Three proxy sets or four rule sets at a time; one failure leaves the others alone. */
  async function runBatch(kind: SetKind, action: SetAction, options: { onlyFailed?: boolean; quiet?: boolean } = {}) {
    if (!running() || kindBusy(kind)) return
    const jobs = options.onlyFailed
      ? failedRows(kind).map((row) => ({ row, action: progressOf(row)!.action }))
      : rowsOf(kind)
          .filter((row) => action === 'healthcheck' || !isInlineSet(row))
          .map((row) => ({ row, action }))
    if (!jobs.length) return

    const at = session
    const onlyChecks = jobs.every((job) => job.action === 'healthcheck')
    Object.assign(batch[kind], { running: true, action: onlyChecks ? 'healthcheck' : 'update', done: 0, total: jobs.length })
    try {
      const { done, failed } = await gate.forSets(() =>
        runPool(
          jobs,
          {
            concurrency: kind === 'rule' ? 4 : 3,
            shouldStop: () => at !== session || !running(),
            onProgress: (count) => {
              if (at === session) batch[kind].done = count
            },
          },
          (job) => act(job.row, job.action, at),
        ),
      )
      if (at !== session) return
      if (kind === 'rule' && done > failed) ruleDataVersion.value++
      if (running()) {
        await reload()
        if (at === session && jobs.some((job) => job.action === 'healthcheck')) void store.refresh()
      }
      if (options.quiet || at !== session) return
      const counts = { 0: done, 1: jobs.length, 2: failed }
      const message = onlyChecks
        ? failed
          ? tr('健康检查完成：{0}/{1}，{2} 个失败', counts)
          : tr('已完成 {0}/{1} 个代理集健康检查', counts)
        : failed
          ? tr('更新完成：{0}/{1}，{2} 个失败', counts)
          : tr('已更新 {0}/{1} 个{2}', { 0: done, 1: jobs.length, 2: kind === 'proxy' ? tr('代理集') : tr('规则集') })
      store.toast(message, failed ? 'error' : 'success')
    } finally {
      if (at === session) Object.assign(batch[kind], { running: false, action: null })
    }
  }

  // ── GEO databases ──
  const geoFiles = shallowRef<GeoFile[]>([])
  const geoStatus = reactive<Record<string, GeoStatus>>({})
  const geoBusy = ref(false)
  const activationFailed = computed(() => Object.values(geoStatus).some((row) => row.sync === 'failed'))
  const failedGeo = computed(() => geoKeys.filter((key) => geoStatus[key]?.state === 'failed'))
  let geoVersion = 0

  async function loadGeo() {
    // Reopening the panel must not invalidate the running batch's progress.
    if (geoBusy.value) return
    const version = ++geoVersion
    try {
      const files = await store.backend.geoFiles()
      if (version === geoVersion) geoFiles.value = files
    } catch {
      // Keep the last known files on a transient read failure.
    }
  }

  // The old kernel's activation result is no longer current. A failed download
  // or rolled-back file still needs a retry even after a successful reconnect.
  function retireGeoActivation(keep: readonly string[] = []) {
    for (const [key, row] of Object.entries(geoStatus)) {
      if (!keep.includes(key) && (row.sync === 'failed' || row.sync === 'reconnect')) delete geoStatus[key]
    }
  }
  watch(
    [store.connectionSessionId, running, store.connected, () => snap.value.packet_controller_ready, () => snap.value.failure],
    ([, live, connected, ready]) => {
      if (live && connected && ready !== false && !snap.value.failure) retireGeoActivation()
    },
  )

  /** Runs once no set is being updated, on whichever page that was started. */
  async function updateGeo(keys: readonly GeoKey[] = geoKeys, jsdelivrOnce = false) {
    if (geoBusy.value || !keys.length) return
    const targets = [...keys]
    const version = ++geoVersion
    geoBusy.value = true
    let reread = false
    for (const key of targets) {
      geoStatus[key] = { state: 'pending', origin: jsdelivrOnce ? 'jsdelivr' : geoOrigin(snap.value.settings, key) }
    }
    const report = ({ file, error: failure, mirror, sync }: GeoUpdate, activationError = false) => {
      if (version !== geoVersion || !geoBusy.value || !targets.includes(file.key as GeoKey)) return
      geoStatus[file.key] = {
        origin: mirror ?? geoStatus[file.key]!.origin,
        state: failure ? 'failed' : 'success',
        error: failure ?? undefined,
        sync: failure ? null : sync ?? (activationError ? 'failed' : null),
      }
      geoFiles.value = geoFiles.value.map((old) => (old.key === file.key ? file : old))
    }
    try {
      await gate.forGeo(async () => {
        const result = await store.backend.upgradeGeo(targets, jsdelivrOnce, report)
        for (const item of result.results) report(item, result.activation_failed)
        geoFiles.value = result.files
        if (!result.activation_failed && result.results.some((item) => !item.error && item.sync === 'synced')) {
          retireGeoActivation(targets)
          ruleDataVersion.value++
          void reload()
        }
      })
    } catch {
      // Native errors may contain a full URL. Keep the finished downloads and read the rest again.
      reread = true
    } finally {
      for (const key of targets) {
        const row = geoStatus[key]!
        if (row.state === 'pending') row.state = 'failed'
        if (row.sync === 'pending' || (reread && row.state === 'success' && !row.sync)) row.sync = 'failed'
      }
      geoBusy.value = false
    }
    if (reread) await loadGeo()
  }

  // ── "Update all" of one page: its sets, then for rules the GEO databases ──
  const idleRun = () => ({ active: false, sets: 0, geo: [] as GeoKey[], geoStarted: false, reported: false })
  const runs = reactive({ proxy: idleRun(), rule: idleRun() })
  const failedCount = (kind: SetKind) => failedRows(kind).length + (kind === 'rule' ? failedGeo.value.length : 0)

  async function updateAll(kind: SetKind, options: { geo?: boolean; onlyFailed?: boolean } = {}) {
    const run = runs[kind]
    if (run.active || kindBusy(kind) || (kind === 'rule' && geoBusy.value)) return
    const targets = !running()
      ? []
      : options.onlyFailed
        ? failedRows(kind)
        : rowsOf(kind).filter((row) => !isInlineSet(row))
    const geo = kind !== 'rule' || !options.geo ? [] : options.onlyFailed ? [...failedGeo.value] : [...geoKeys]
    if (!targets.length && !geo.length) return

    const at = session
    Object.assign(run, { active: true, sets: targets.length, geo, geoStarted: false, reported: options.onlyFailed ? run.reported : false })
    try {
      if (targets.length) await runBatch(kind, 'update', { onlyFailed: options.onlyFailed, quiet: true })
      if (at !== session) return
      if (geo.length) {
        run.geoStarted = true
        await updateGeo(geo)
      }
      if (at !== session) return
      const failed = failedCount(kind)
      run.reported = failed > 0
      if (geo.length && activationFailed.value) {
        store.toast(tr('文件已下载，同步或重载失败。请重新连接。'), 'error')
      } else if (options.onlyFailed) {
        store.toast(failed ? tr('重试完成，仍有 {0} 项失败', { 0: failed }) : tr('全部失败项已重试成功'), failed ? 'error' : 'success')
      } else if (failed) {
        store.toast(tr('全部更新完成，有 {0} 项失败，可点击重试', { 0: failed }), 'error')
      } else {
        store.toast(
          kind === 'proxy' ? tr('已更新全部代理集') : geo.length ? tr('已更新全部规则集与 GEO 数据库') : tr('已更新全部规则集'),
          'success',
        )
      }
    } finally {
      if (at === session) run.active = false
    }
  }

  /** Finished and total parts of the running "update all", or null. */
  function updateProgress(kind: SetKind): { done: number; total: number } | null {
    const run = runs[kind]
    if (!run.active) return null
    const sets = run.sets ? (run.geoStarted || !batch[kind].running ? run.sets : batch[kind].done) : 0
    const geo = run.geoStarted ? run.geo.filter((key) => geoStatus[key]?.state !== 'pending').length : 0
    return { done: sets + geo, total: run.sets + run.geo.length }
  }

  // ── Custom sets ──
  let saves: Promise<unknown> = Promise.resolve()

  /** Saves of custom sets one after the other, whichever page or dialog asks. */
  function inTurn<T>(job: () => Promise<T>): Promise<T> {
    const task = saves.then(job)
    saves = task.catch(() => undefined)
    return task
  }

  /**
   * Change the custom sets of one kind. `change` gets the list as it is saved right now, not as
   * the page last saw it, and may throw to refuse. Returns the reason it failed, or null.
   */
  function changeCustom<K extends SetKind>(
    kind: K,
    change: (list: readonly CustomSets[K][]) => CustomSets[K][],
  ): Promise<string | null> {
    return inTurn(async () => {
      const latest = await store.backend.state().catch(() => snap.value)
      const state = latest.visual_providers
      const field = kind === 'rule' ? 'rule_providers' : 'proxy_providers'
      let list: CustomSets[K][]
      try {
        list = change(state[field] as unknown as CustomSets[K][])
      } catch (reason) {
        return errorText(reason)
      }
      const saved = await store.saveVisualProviders({ ...state, [field]: list })
      if (!saved) return store.lastRunError.value || tr('操作没有完成')
      if (running()) void reload()
      return null
    })
  }

  /**
   * Save the form of a custom set. Only what the form changed goes on top of the saved set, so a
   * switch flipped elsewhere meanwhile stays; a set deleted meanwhile is added again.
   */
  function saveCustom<K extends SetKind>(kind: K, base: CustomSets[K] | null, entry: CustomSets[K]): Promise<string | null> {
    return changeCustom(kind, (list) => {
      const name = entry.name.toLowerCase()
      if (list.some((item) => item.id !== base?.id && item.name.toLowerCase() === name)) {
        throw new Error(
          kind === 'rule'
            ? tr('规则集名称「{0}」已存在，请使用唯一名称', { 0: entry.name })
            : tr('代理集名称「{0}」已存在，请使用唯一名称', { 0: entry.name }),
        )
      }
      const current = base && list.find((item) => item.id === base.id)
      if (!base || !current) return [...list, { ...entry, id: '' }]
      const changed = Object.fromEntries(
        Object.entries(entry).filter(([key, value]) => JSON.stringify(value) !== JSON.stringify(base[key as keyof CustomSets[K]])),
      )
      return list.map((item) => (item.id === base.id ? { ...current, ...changed } : item))
    })
  }

  const setCustomEnabled = <K extends SetKind>(kind: K, id: string, enabled: boolean) =>
    changeCustom(kind, (list) => list.map((item) => (item.id === id ? { ...item, enabled } : item)))
  const removeCustom = <K extends SetKind>(kind: K, id: string) =>
    changeCustom(kind, (list) => list.filter((item) => item.id !== id))

  /** Curated packs write the same object, so they take their turn too. */
  const applyPack = (id: string, policy: string, enabled: boolean) =>
    inTurn(async () => {
      const saved = await store.applyCuratedRulePack(id, policy, enabled)
      if (saved && running()) void reload()
      return Boolean(saved)
    })

  // A stopped kernel drops the rows instead of showing the last session; a hot reload that
  // keeps it running, as after a GEO update, keeps them.
  watch(
    [() => snap.value.kernel_running, () => snap.value.active_id, () => snap.value.packet_controller_ready],
    ([isRunning]) => {
      session += 1
      loadVersion += 1
      gate.dropSets()
      rows.value = []
      error.value = null
      loading.value = false
      loaded.value = false
      for (const key of Object.keys(progress)) delete progress[key]
      for (const kind of ['proxy', 'rule'] as const) {
        Object.assign(batch[kind], idle())
        Object.assign(runs[kind], idleRun())
      }
      if (isRunning && viewers) void load()
    },
  )

  /** "Updated" is news only once; what still runs or failed stays. */
  function forgetFinished() {
    for (const [key, item] of Object.entries(progress)) if (item.state === 'success') delete progress[key]
    if (geoBusy.value || failedGeo.value.length || activationFailed.value) return
    for (const key of Object.keys(geoStatus)) if (geoStatus[key]!.sync !== 'reconnect') delete geoStatus[key]
  }

  /** A page showing the sets calls this once mounted and the returned function when it goes. */
  function view(): () => void {
    viewers += 1
    forgetFinished()
    void load(rows.value.length > 0)
    return () => {
      viewers -= 1
    }
  }

  return {
    rows, error, loading, loaded, batch, runs,
    rowsOf, progressOf, isPending, rowBusy, kindBusy, needsAttention, failedRows, failedCount,
    load, view, runOne, retryOne, runBatch, updateAll, updateProgress,
    geoFiles, geoStatus, geoBusy, activationFailed, failedGeo, loadGeo, updateGeo, ruleDataVersion,
    saveCustom, setCustomEnabled, removeCustom, applyPack,
    /** Session the rows belong to; compare after an await. */
    session: () => session,
  }
}

export type Resources = ReturnType<typeof createResources>

const shared = new WeakMap<Store, Resources>()

/** The one instance of a store. Detached from the calling component, which may close first. */
export function useResources(store: Store): Resources {
  let resources = shared.get(store)
  if (!resources) {
    resources = effectScope(true).run(() => createResources(store))!
    shared.set(store, resources)
  }
  return resources
}
