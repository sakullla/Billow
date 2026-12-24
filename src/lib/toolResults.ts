import { ref } from 'vue'
import {
  normalizeBandwidthTestResult,
  normalizeLeakCheck,
  normalizeServiceProbeResult,
  PROBE_SERVICES,
  type BandwidthTestResult,
  type LeakCheck,
  type LeakCheckId,
  type ServiceProbeResult,
} from './types'

/**
 * Results and preferences of the tools, kept on this device only.
 *
 * Each slot is one localStorage entry holding `{ version, data }`. Whatever is
 * read goes through the slot's parser, so a damaged, foreign or newer entry
 * falls back to the default. When a write fails (storage full or blocked) the
 * value stays in memory and the tool keeps working until the page closes.
 * Nothing here reaches a backup or sync.
 */

const PREFIX = 'billow:tool-results:'

export interface ToolSlot<T> {
  /** The stored value. Reactive: a computed reading it follows later writes. */
  read(): T
  /** Store a value; false when it could only be kept in memory. */
  write(value: T): boolean
  clear(): void
}

export function createToolSlot<T>(
  name: string,
  version: number,
  /** Turn unknown JSON into a valid value; also used for the default (`undefined`). */
  parse: (raw: unknown) => T,
): ToolSlot<T> {
  const key = PREFIX + name
  const revision = ref(0)
  let memory: { value: T } | null = null

  return {
    read() {
      void revision.value
      if (memory) return memory.value
      try {
        const stored: unknown = JSON.parse(localStorage.getItem(key) ?? 'null')
        if (isRecord(stored) && stored.version === version) return parse(stored.data)
      } catch {
        // Unreadable storage or JSON means there is no stored value.
      }
      return parse(undefined)
    },
    write(value) {
      const clean = parse(value)
      try {
        localStorage.setItem(key, JSON.stringify({ version, data: clean }))
        memory = null
      } catch {
        memory = { value: clean }
      }
      revision.value += 1
      return memory === null
    },
    clear() {
      memory = null
      try {
        localStorage.removeItem(key)
      } catch {
        // A blocked storage keeps the old entry; hide it for this session.
        memory = { value: parse(undefined) }
      }
      revision.value += 1
    },
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T {
  return allowed.includes(value as T) ? (value as T) : allowed[0]!
}

// ── Traffic stats ──

/** The first entry of each list is the default. */
export const TRAFFIC_PERIODS = ['day', 'week', 'month', 'custom'] as const
export const TRAFFIC_GROUPINGS = ['profile', 'group', 'node', 'app', 'domain'] as const

export type TrafficPeriodKind = (typeof TRAFFIC_PERIODS)[number]
export type TrafficStatsGrouping = (typeof TRAFFIC_GROUPINGS)[number]

/** The last used period kind and grouping. Dates are left out: reopening starts at the current period. */
export interface TrafficPreferences {
  period: TrafficPeriodKind
  grouping: TrafficStatsGrouping
}

export const trafficPreferences = createToolSlot<TrafficPreferences>('traffic-preferences', 1, (raw) => {
  const value = isRecord(raw) ? raw : {}
  return {
    period: oneOf(value.period, TRAFFIC_PERIODS),
    grouping: oneOf(value.grouping, TRAFFIC_GROUPINGS),
  }
})

// ── Speed test ──

/** The first entry is the default. */
export const BANDWIDTH_UNITS = ['mbps', 'mbytes'] as const
export type BandwidthUnit = (typeof BANDWIDTH_UNITS)[number]

export const bandwidthUnit = createToolSlot<BandwidthUnit>('bandwidth-unit', 1, (raw) => oneOf(raw, BANDWIDTH_UNITS))

export const BANDWIDTH_HISTORY_LIMIT = 50

export interface BandwidthHistoryEntry {
  id: string
  /** When the run finished, in Unix milliseconds. */
  at: number
  /** `null`: the current exit. */
  node: string | null
  /** Name shown for the target when the run started. */
  label: string | null
  /** `custom` for a custom address. */
  source_id: string
  download_only: boolean
  max_bytes: number
  max_duration_ms: number
  /** What the result depends on: the exit in use or, for a node, the profile that defines it. */
  signature?: string
  /** `result.url` has no query or fragment. */
  result: BandwidthTestResult
}

/** Origin and path only: the query or fragment of a custom address may hold a token. */
function publicAddress(raw: string): string {
  try {
    const url = new URL(raw)
    return url.origin === 'null' ? '' : url.origin + url.pathname
  } catch {
    return ''
  }
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value ? value : null
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0
}

function parseHistoryEntry(raw: unknown): BandwidthHistoryEntry | null {
  if (!isRecord(raw) || !isRecord(raw.result)) return null
  const id = text(raw.id)
  const at = count(raw.at)
  const result = normalizeBandwidthTestResult(raw.result)
  if (!id || !at || result.stop_reason === 'cancelled') return null
  return {
    id,
    at,
    node: text(raw.node),
    label: text(raw.label),
    source_id: text(raw.source_id) ?? 'custom',
    download_only: raw.download_only === true,
    max_bytes: count(raw.max_bytes),
    max_duration_ms: count(raw.max_duration_ms),
    signature: text(raw.signature) ?? '',
    result: { ...result, url: publicAddress(result.url) },
  }
}

/** Newest first. Use the functions below to change it. */
export const bandwidthHistory = createToolSlot<BandwidthHistoryEntry[]>('bandwidth-history', 1, (raw) => {
  const seen = new Set<string>()
  return (Array.isArray(raw) ? raw : [])
    .flatMap((item) => parseHistoryEntry(item) ?? [])
    .filter((entry) => !seen.has(entry.id) && seen.add(entry.id))
    .slice(0, BANDWIDTH_HISTORY_LIMIT)
})

/** Record a finished run. Cancelled runs are not results: they return `null` and leave the history alone. */
export function addBandwidthResult(
  run: Omit<BandwidthHistoryEntry, 'id' | 'at'>,
  at = Date.now(),
): BandwidthHistoryEntry | null {
  const history = bandwidthHistory.read()
  let id = String(at)
  for (let copy = 2; history.some((entry) => entry.id === id); copy += 1) id = `${at}-${copy}`
  const entry = parseHistoryEntry({ ...run, id, at })
  if (entry) bandwidthHistory.write([entry, ...history])
  return entry
}

export function removeBandwidthResult(id: string): void {
  bandwidthHistory.write(bandwidthHistory.read().filter((entry) => entry.id !== id))
}

// ── Network check ──

/** Which services the user checks. An empty or unknown list means all of them. */
export const checkedServices = createToolSlot<string[]>('checked-services', 1, (raw) => {
  const known = PROBE_SERVICES.map((service) => service.id as string)
  const chosen = known.filter((id) => Array.isArray(raw) && raw.includes(id))
  return chosen.length ? chosen : known
})

/** Where the traffic left when a result was measured. */
export interface CheckExit {
  name: string
  ip: string | null
}

/**
 * One service verdict. Single services can be checked again, so each carries its
 * own time, exit and `signature`: the exit (or, for a node, the profile) it was measured on.
 */
export interface CheckedService extends ServiceProbeResult {
  at: number
  signature: string
  /** `null` for a node, and when an older version did not record it. */
  exit: CheckExit | null
  /** Shared by the results of one run, however long it took. Missing in older entries. */
  batch?: number
}

/**
 * The backend's one word for a stopped check (`REASON_CANCELLED` in `probe.rs`). It comes as the
 * reason of a service, as the error of a node that never got its turn, or as the error of the whole call.
 */
export const isCancellation = (code: string | null | undefined) => code === 'cancelled'

/** A cancelled check only marks an empty slot: it measured nothing. */
export const isMeasured = (item: ServiceProbeResult) => !isCancellation(item.reason)

export const cancelledResult = (id: string): ServiceProbeResult =>
  ({ id, name: PROBE_SERVICES.find((service) => service.id === id)?.name ?? id, status: 'failed', region: null, reason: 'cancelled', elapsed_ms: 0 })

export interface ServiceCheckRun {
  /** `null`: the current exit. */
  node: string | null
  services: string[]
  items: CheckedService[]
  /** Message of the last failed request, as the backend sent it. */
  error: string | null
}

export interface ServiceCheckRecord {
  /** Time and exit of the newest result. Without any result: when the check was tried. */
  at: number
  /** Group or node name shown as the target; `null` for the current exit. */
  label: string | null
  exit: CheckExit | null
  runs: ServiceCheckRun[]
}

export interface LeakCheckRecord {
  at: number
  signature: string
  exit: CheckExit | null
  checks: LeakCheck[]
}

const LEAK_IDS: readonly LeakCheckId[] = ['dns', 'ipv6', 'webrtc']
const SERVICE_RECORD_LIMIT = 5

function parseExit(raw: unknown): CheckExit | null {
  const name = isRecord(raw) ? text(raw.name) : null
  return name && isRecord(raw) ? { name, ip: text(raw.ip) } : null
}

function parseRun(raw: unknown, recordedAt: number): ServiceCheckRun[] {
  if (!isRecord(raw)) return []
  const items = (Array.isArray(raw.items) ? raw.items : []).flatMap((item: unknown) => {
    const result = normalizeServiceProbeResult(item)
    if (!result || !isRecord(item) || !count(item.at)) return []
    return [{ ...result, at: count(item.at), signature: text(item.signature) ?? '', exit: parseExit(item.exit), ...(count(item.batch) ? { batch: count(item.batch) } : {}) }]
  })
  const services = (Array.isArray(raw.services) ? raw.services : []).filter((id): id is string => typeof id === 'string')
  const error = text(raw.error)
  if (!isCancellation(error)) return [{ node: text(raw.node), services, items, error }]
  // Earlier versions kept the cancelling of a waiting node as its error.
  const missing = services.filter((id) => !items.some((item) => item.id === id))
  const cancelled = missing.map((id): CheckedService => ({ ...cancelledResult(id), at: recordedAt, signature: '', exit: null }))
  return [{ node: text(raw.node), services, items: [...items, ...cancelled], error: null }]
}

/** The same nodes in any order are the same target. */
export function checkTargetKey(nodes: readonly (string | null)[]): string {
  return JSON.stringify(nodes.filter((node) => node !== null).sort())
}

const recordKey = (record: Pick<ServiceCheckRecord, 'runs'>) => checkTargetKey(record.runs.map((run) => run.node))

/**
 * Entries of the first format kept one exit per record, that of the last request.
 * It belongs to the results of that request only, and to none when it failed.
 */
const LEGACY_REQUEST_MS = 60_000
function adoptLegacyExit(raw: Record<string, unknown>, runs: ServiceCheckRun[]) {
  const hasExit = (item: unknown) => isRecord(item) && 'exit' in item
  const rawRuns = (Array.isArray(raw.runs) ? raw.runs : []).filter(isRecord)
  if (rawRuns.some((run) => Array.isArray(run.items) && run.items.some(hasExit))) return
  const exit = parseExit(raw.exit)
  const last = newestResult(runs)
  if (!exit || !last || runs.some((run) => run.error) || count(raw.at) - last.at > LEGACY_REQUEST_MS) return
  for (const item of runs.flatMap((run) => (run.node === null ? run.items : []))) {
    if (item.signature === last.signature && last.at - item.at <= LEGACY_REQUEST_MS) item.exit = exit
  }
}

function newestResult(runs: readonly ServiceCheckRun[]): CheckedService | null {
  const measured = runs.flatMap((run) => run.items).filter(isMeasured)
  return measured.reduce<CheckedService | null>((last, item) => (last && last.at >= item.at ? last : item), null)
}

/** The latest service check of the last few targets, newest first. */
export const serviceChecks = createToolSlot<ServiceCheckRecord[]>('service-checks', 1, (raw) =>
  (Array.isArray(raw) ? raw : []).flatMap((item: unknown) => {
    if (!isRecord(item)) return []
    const at = count(item.at)
    const runs = (Array.isArray(item.runs) ? item.runs : []).flatMap((run: unknown) => parseRun(run, at))
    if (!at || !runs.length) return []
    adoptLegacyExit(item, runs)
    const last = newestResult(runs)
    return [{ at: last?.at ?? at, label: text(item.label), exit: last?.exit ?? null, runs }]
  }).slice(0, SERVICE_RECORD_LIMIT))

/** `at` only counts while there is no result; see `ServiceCheckRecord`. */
export function saveServiceCheck(record: Omit<ServiceCheckRecord, 'exit'>): void {
  const key = recordKey(record)
  serviceChecks.write([{ ...record, exit: null }, ...serviceChecks.read().filter((item) => recordKey(item) !== key)])
}

/** The last check of exactly these nodes; an empty list is the current exit. */
export function findServiceCheck(nodes: readonly string[]): ServiceCheckRecord | null {
  const key = checkTargetKey(nodes)
  return serviceChecks.read().find((item) => recordKey(item) === key) ?? null
}

/** The latest leak check. It always measures the current exit. */
export const lastLeakCheck = createToolSlot<LeakCheckRecord | null>('leak-check', 1, (raw) => {
  if (!isRecord(raw) || !count(raw.at)) return null
  const stored = Array.isArray(raw.checks) ? raw.checks.filter(isRecord) : []
  const checks = LEAK_IDS.flatMap((id) => {
    const check = stored.find((item) => item.id === id)
    return check ? [normalizeLeakCheck(check, id)] : []
  })
  return checks.length ? { at: count(raw.at), signature: text(raw.signature) ?? '', exit: parseExit(raw.exit), checks } : null
})
