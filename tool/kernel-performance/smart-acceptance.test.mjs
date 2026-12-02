import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { assess, freeze, rescuedBeforeFailure } from './smart-baseline.mjs'
import { statistics } from './evidence.mjs'
import { healthSite } from './smart-fixture.mjs'

async function report(name) {
  const bytes = await readFile(new URL('evidence/' + name + '.json', import.meta.url))
  return { data: JSON.parse(bytes), sha256: createHash('sha256').update(bytes).digest('hex') }
}

test('recorded macOS candidate meets the bounds derived from the paired control binaries', async () => {
  const { data: baseline, sha256 } = await report('smart-loopback-baseline')
  const { data: candidate } = await report('smart-macos-candidate')
  assert.equal(candidate.baselineSha256, sha256)
  assert.deepEqual(candidate.environment, baseline.environment)
  assert.deepEqual(candidate.workload, baseline.workload)
  assert.deepEqual(candidate.limits, freeze(baseline.runs))
  assert.deepEqual(candidate.checks, [])
  assert.deepEqual(assess(candidate.runs, candidate.limits), [])
  for (const [experiment, policies] of [[baseline, ['fixed', 'url-test']], [candidate, ['smart', 'smart-single']]]) {
    for (const policy of policies) {
      const runs = experiment.runs.filter((r) => r.policy === policy)
      assert.deepEqual(runs.map((r) => r.round), [0, 1, 2])
      for (const r of runs) {
        const receipts = r.receipts.filter((item) => item.protocol !== 'probe')
        const seen = new Map(receipts.map((item) => [item.id, item.exit]))
        assert.equal(seen.size, receipts.length)
        for (const [phase, count] of baseline.workload.phases) {
          const { rows } = r.phases[phase]
          assert.equal(rows.length, count)
          for (const row of rows.filter((item) => item.ok)) assert.equal(seen.get(row.id), row.exit)
        }
      }
    }
  }
  for (const run of candidate.runs.filter((r) => r.policy === 'smart')) assert.ok(rescuedBeforeFailure(run))
})

test('numbered datagrams on each established flow match origin receipts, timing and probe bytes', async () => {
  const { data: baseline, sha256 } = await report('smart-udp-stream-baseline')
  const { data: candidate } = await report('smart-udp-stream-candidate')
  const { data: tcp } = await report('smart-macos-candidate')
  assert.equal(candidate.baselineSha256, sha256)
  assert.equal(candidate.build.sha256, tcp.build.sha256)
  assert.deepEqual(candidate.environment, baseline.environment)
  assert.deepEqual(candidate.workload, baseline.workload)
  assert.equal(candidate.probeBytesLimit, Math.max(...baseline.runs.map((r) => r.metrics.probeBytes)))
  assert.deepEqual(candidate.runs.map((r) => [r.policy, r.round]), [['smart', 0], ['smart', 1], ['smart', 2]])
  for (const r of [...baseline.runs, ...candidate.runs]) {
    assert.deepEqual(r.checks, [])
    assert.equal(r.packets.length, candidate.workload.packets)
    assert.deepEqual(r.packets.map((p) => p.id), r.receipts.map((p) => p.id))
    assert.equal(new Set(r.receipts.map((p) => p.exit)).size, 1)
    const sent = new Map(r.packets.map((p) => [p.id, p.atMs]))
    assert.equal(sent.size, r.packets.length)
    const expected = r.receipts.filter((p) => !(p.phase === 'udp-drop-A' && p.exit === 'A'))
    const signature = (p) => [p.id, p.exit].join('/')
    assert.deepEqual(expected.map(signature).sort(), r.replies.map(signature).sort())
    const gaps = r.replies.slice(1).map((p, i) => p.atMs - r.replies[i].atMs)
    assert.deepEqual(statistics(gaps), r.metrics.gapsMs)
    assert.deepEqual(statistics(r.replies.map((p) => p.atMs - sent.get(p.id))), r.metrics.rttMs)
    assert.ok(r.probes.every((p) => p.mode === healthSite))
    assert.equal(r.probes.reduce((total, p) => total + p.upBytes + p.downBytes, 0), r.metrics.probeBytes)
    assert.ok(r.metrics.probeBytes <= candidate.probeBytesLimit)
  }
})
