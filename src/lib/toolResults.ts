import { ref } from 'vue'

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
