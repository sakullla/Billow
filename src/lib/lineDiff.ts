/**
 * Bounded line-level diff shared by override preview (`ProfilesView.vue`,
 * `OverrideLibraryModal.vue`) and configuration snapshot comparison
 * (`SnapshotsModal.vue`). Caps both the LCS DP table (`maxCells`) and the
 * emitted line count (`maxLines`) so large subscription YAMLs stay fast and
 * bounded in memory.
 */

export interface DiffLine {
  kind: 'context' | 'add' | 'remove' | 'hunk'
  text: string
  oldLine?: number
  newLine?: number
}

export interface LineDiffResult {
  lines: DiffLine[]
  added: number
  removed: number
  truncated: boolean
}

export interface LineDiffOptions {
  /** Number of unchanged context lines kept around each change block (default 2). */
  context?: number
  /** Maximum emitted diff lines before marking `truncated = true` (default 400). */
  maxLines?: number
  /** Maximum LCS DP table cells before falling back to linear remove+add (default 250_000). */
  maxCells?: number
}

export const DEFAULT_DIFF_CONTEXT = 2
export const DEFAULT_DIFF_MAX_LINES = 400
export const DEFAULT_DIFF_MAX_CELLS = 250_000

function normalizeLineEndings(text: string): string {
  return text.includes('\r') ? text.replace(/\r\n/g, '\n').replace(/\r/g, '\n') : text
}

export function computeLineDiff(
  beforeText: string,
  afterText: string,
  options: LineDiffOptions = {},
): LineDiffResult {
  const beforeNorm = normalizeLineEndings(beforeText)
  const afterNorm = normalizeLineEndings(afterText)
  if (beforeNorm === afterNorm) {
    return { lines: [], added: 0, removed: 0, truncated: false }
  }

  const context = Math.max(0, Math.floor(options.context ?? DEFAULT_DIFF_CONTEXT))
  const maxLines = Math.max(1, Math.floor(options.maxLines ?? DEFAULT_DIFF_MAX_LINES))
  const maxCells = Math.max(0, Math.floor(options.maxCells ?? DEFAULT_DIFF_MAX_CELLS))

  const a = beforeNorm === '' ? [] : beforeNorm.split('\n')
  const b = afterNorm === '' ? [] : afterNorm.split('\n')

  let prefix = 0
  const minLen = Math.min(a.length, b.length)
  while (prefix < minLen && a[prefix] === b[prefix]) prefix++

  let suffix = 0
  while (
    suffix < minLen - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++
  }

  const aMid = a.slice(prefix, a.length - suffix)
  const bMid = b.slice(prefix, b.length - suffix)
  const ops: DiffLine[] = []
  let added = 0
  let removed = 0

  for (let i = 0; i < prefix; i++) {
    ops.push({ kind: 'context', text: a[i]!, oldLine: i + 1, newLine: i + 1 })
  }

  if (aMid.length * bMid.length <= maxCells) {
    const m = aMid.length
    const n = bMid.length
    const dp = new Uint32Array((m + 1) * (n + 1))
    const stride = n + 1
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (aMid[i] === bMid[j]) {
          dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)]! + 1
        } else {
          const down = dp[(i + 1) * stride + j]!
          const right = dp[i * stride + (j + 1)]!
          dp[i * stride + j] = down >= right ? down : right
        }
      }
    }
    let i = 0
    let j = 0
    while (i < m && j < n) {
      if (aMid[i] === bMid[j]) {
        ops.push({ kind: 'context', text: aMid[i]!, oldLine: prefix + i + 1, newLine: prefix + j + 1 })
        i++
        j++
      } else if (dp[(i + 1) * stride + j]! >= dp[i * stride + (j + 1)]!) {
        ops.push({ kind: 'remove', text: aMid[i]!, oldLine: prefix + i + 1 })
        removed++
        i++
      } else {
        ops.push({ kind: 'add', text: bMid[j]!, newLine: prefix + j + 1 })
        added++
        j++
      }
    }
    while (i < m) {
      ops.push({ kind: 'remove', text: aMid[i]!, oldLine: prefix + i + 1 })
      removed++
      i++
    }
    while (j < n) {
      ops.push({ kind: 'add', text: bMid[j]!, newLine: prefix + j + 1 })
      added++
      j++
    }
  } else {
    for (let i = 0; i < aMid.length; i++) {
      ops.push({ kind: 'remove', text: aMid[i]!, oldLine: prefix + i + 1 })
      removed++
    }
    for (let j = 0; j < bMid.length; j++) {
      ops.push({ kind: 'add', text: bMid[j]!, newLine: prefix + j + 1 })
      added++
    }
  }

  for (let i = 0; i < suffix; i++) {
    const oldIdx = a.length - suffix + i
    const newIdx = b.length - suffix + i
    ops.push({ kind: 'context', text: a[oldIdx]!, oldLine: oldIdx + 1, newLine: newIdx + 1 })
  }

  const keep = new Uint8Array(ops.length)
  for (let idx = 0; idx < ops.length; idx++) {
    if (ops[idx]!.kind !== 'context') {
      const lo = Math.max(0, idx - context)
      const hi = Math.min(ops.length - 1, idx + context)
      for (let k = lo; k <= hi; k++) keep[k] = 1
    }
  }

  const lines: DiffLine[] = []
  let truncated = false
  let prevKept = -1
  for (let idx = 0; idx < ops.length; idx++) {
    if (!keep[idx]) continue
    if (prevKept >= 0 && idx > prevKept + 1) {
      if (lines.length >= maxLines) {
        truncated = true
        break
      }
      lines.push({ kind: 'hunk', text: '…' })
    }
    if (lines.length >= maxLines) {
      truncated = true
      break
    }
    lines.push(ops[idx]!)
    prevKept = idx
  }

  return { lines, added, removed, truncated }
}
