import { describe, expect, it } from 'vitest'
import { computeLineDiff } from './lineDiff'

describe('computeLineDiff', () => {
  it('returns an empty diff for identical texts (including CRLF normalization)', () => {
    expect(computeLineDiff('a\nb\nc', 'a\nb\nc')).toEqual({
      lines: [],
      added: 0,
      removed: 0,
      truncated: false,
    })
    expect(computeLineDiff('a\r\nb\r\n', 'a\nb\n')).toEqual({
      lines: [],
      added: 0,
      removed: 0,
      truncated: false,
    })
  })

  it('tracks insertions, deletions, replacements, and 1-based line numbers', () => {
    const before = ['mixed-port: 7890', 'mode: rule', 'allow-lan: false'].join('\n')
    const after = ['mixed-port: 7890', 'mode: global', 'allow-lan: false', 'ipv6: true'].join('\n')
    const diff = computeLineDiff(before, after)

    expect(diff.added).toBe(2)
    expect(diff.removed).toBe(1)
    expect(diff.truncated).toBe(false)
    expect(diff.lines).toEqual([
      { kind: 'context', text: 'mixed-port: 7890', oldLine: 1, newLine: 1 },
      { kind: 'remove', text: 'mode: rule', oldLine: 2 },
      { kind: 'add', text: 'mode: global', newLine: 2 },
      { kind: 'context', text: 'allow-lan: false', oldLine: 3, newLine: 3 },
      { kind: 'add', text: 'ipv6: true', newLine: 4 },
    ])
  })

  it('emits hunk separators between distant edits and respects context size', () => {
    const before = Array.from({ length: 12 }, (_, i) => `line-${i + 1}`)
    const after = [...before]
    after[0] = 'line-1-edited'
    after[11] = 'line-12-edited'

    const diff = computeLineDiff(before.join('\n'), after.join('\n'), { context: 1 })
    expect(diff.added).toBe(2)
    expect(diff.removed).toBe(2)
    expect(diff.lines.some((line) => line.kind === 'hunk')).toBe(true)
    expect(diff.lines.map((line) => line.kind)).toEqual([
      'remove',
      'add',
      'context',
      'hunk',
      'context',
      'remove',
      'add',
    ])
  })

  it('falls back safely when the middle block exceeds maxCells and truncates at maxLines', () => {
    const before = Array.from({ length: 30 }, (_, i) => `old-${i}`).join('\n')
    const after = Array.from({ length: 30 }, (_, i) => `new-${i}`).join('\n')

    const diff = computeLineDiff(before, after, { maxCells: 100, maxLines: 10 })
    expect(diff.removed).toBe(30)
    expect(diff.added).toBe(30)
    expect(diff.truncated).toBe(true)
    expect(diff.lines).toHaveLength(10)
    expect(diff.lines.every((line) => line.kind === 'remove')).toBe(true)
  })

  it('handles empty before or after inputs cleanly', () => {
    const fromEmpty = computeLineDiff('', 'a\nb')
    expect(fromEmpty.added).toBe(2)
    expect(fromEmpty.removed).toBe(0)
    expect(fromEmpty.lines.map((l) => [l.kind, l.newLine])).toEqual([
      ['add', 1],
      ['add', 2],
    ])

    const toEmpty = computeLineDiff('a\nb', '')
    expect(toEmpty.added).toBe(0)
    expect(toEmpty.removed).toBe(2)
    expect(toEmpty.lines.map((l) => [l.kind, l.oldLine])).toEqual([
      ['remove', 1],
      ['remove', 2],
    ])
  })
})
