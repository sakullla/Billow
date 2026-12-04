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

async function checkLoopback(controlFile, candidateFile) {
  const { data: baseline, sha256 } = await report(controlFile)
  const { data: candidate } = await report(candidateFile)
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
}

async function checkUdp(candidateFile, tcpFile) {
  const { data: baseline, sha256 } = await report('smart-udp-stream-baseline')
  const { data: candidate } = await report(candidateFile)
  const { data: tcp } = await report(tcpFile)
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
}

async function checkJitter(candidateFile, tcpFile, expectedViolations) {
  const { freezeJitter, jitterGate, jitterMetrics } = await import('./smart-jitter.mjs')
  const { data: baseline, sha256 } = await report('smart-jitter-baseline')
  const { data: candidate } = await report(candidateFile)
  const { data: platform } = await report(tcpFile)
  assert.equal(candidate.baselineSha256, sha256)
  assert.equal(candidate.build.sha256, platform.build.sha256)
  assert.deepEqual(candidate.environment, baseline.environment)
  assert.deepEqual(candidate.workload, baseline.workload)
  assert.deepEqual(candidate.limits, freezeJitter(baseline.runs))
  assert.deepEqual(candidate.runs.map((r) => [r.policy, r.round]), [['smart', 0], ['smart', 1], ['smart', 2]])
  for (const r of [...baseline.runs, ...candidate.runs]) {
    const checks = []
    for (const [phase, { rows, receipts, metrics, probes, qdisc }] of Object.entries(r.phases)) {
      const control = baseline.runs.find((c) => c.round === r.round && c.policy === 'fixed')
      assert.deepEqual(rows.map((row) => row.delayMs), control.phases[phase].rows.map((row) => row.delayMs))
      for (const exit of ['A', 'B']) {
        assert.deepEqual(rows.slice(0, 8).map((row) => row.delayMs[exit]).sort((a, b) => a - b), baseline.workload.stepDelayMs)
        assert.deepEqual(rows.slice(8).map((row) => row.delayMs[exit]).sort((a, b) => a - b), baseline.workload.stepDelayMs)
        const end = qdisc.after.find((q) => q.exit === exit)
        if (metrics.exits[exit]) assert.ok(end.packets > qdisc.before.find((q) => q.exit === exit).packets)
        assert.equal(end.drops, 0)
      }
      assert.equal(rows.every((row) => row.delayMs.A === row.delayMs.B), phase === 'shared')
      assert.deepEqual(metrics, jitterMetrics(rows, receipts))
      assert.equal(metrics.verified, baseline.workload.slots)
      assert.equal(metrics.receipts, metrics.verified)
      assert.equal(probes, 0)
      for (const row of rows) assert.ok(row.syns[row.exit] >= 1)
      if (r.policy === 'smart') checks.push(...jitterGate(metrics, candidate.limits[phase]).map((k) => phase + ': ' + k))
    }
    assert.deepEqual(r.checks, checks)
  }
  for (const r of candidate.runs) assert.deepEqual(r.checks, expectedViolations)
}

const finalDirectory = 'smart-final-e03c4f25/'
const finalCommit = 'e03c4f25c9300762b089bacf933aee7198421941'

test('historical d4a365d loopback and UDP receipts satisfy their original budgets', async () => {
  await checkLoopback('smart-loopback-baseline', 'smart-macos-candidate')
  await checkUdp('smart-udp-stream-candidate', 'smart-macos-candidate')
})

test('historical healthy shared jitter exceeds its frozen switching limit in all three rounds', async () => {
  await checkJitter('smart-jitter-d4a365d', 'smart-platform/linux-d4a365d', ['shared: learnedSwitches'])
})

test('e03c4f25 loopback, sustained UDP and independent/shared jitter satisfy the original controls', async () => {
  await checkLoopback('smart-loopback-baseline', finalDirectory + 'macos-loopback')
  await checkLoopback('smart-platform/linux-baseline', finalDirectory + 'linux-loopback')
  await checkUdp(finalDirectory + 'macos-udp', finalDirectory + 'macos-loopback')
  await checkJitter(finalDirectory + 'linux-jitter', finalDirectory + 'linux-loopback', [])
})

test('integrated release identities, TUN route receipts and independent review data are traceable', async () => {
  const { data: identity } = await report(finalDirectory + 'identity')
  assert.equal(identity.commit, finalCommit)
  for (const [filename, record] of Object.entries(identity.measurements)) {
    const platform = filename.split('-')[0]
    const { sha256 } = await report(finalDirectory + filename.replace(/\.json$/, ''))
    assert.equal(sha256, record.sha256)
    assert.equal(record.binarySha256, identity.builds[platform].sha256)
  }
  for (const platform of ['macos', 'linux']) {
    const { data: run } = await report(finalDirectory + platform + '-loopback')
    assert.equal(run.build.commit, finalCommit)
    assert.equal(run.build.sha256, identity.builds[platform].sha256)
  }
  for (const name of ['checkpoint-retry', 'background-retry', 'clear-control']) {
    const { data: outcome } = await report(finalDirectory + 'macos-' + name)
    assert.equal(outcome.commit, finalCommit)
    assert.equal(outcome.binary_sha256, identity.builds.macos.sha256)
    assert.equal(outcome.busy.first, 500)
    assert.equal(outcome.busy.still_locked_retry, 500)
    assert.equal(outcome.busy.writable_retry, 204)
    assert.equal(outcome.busy.after_restart, name === 'clear-control' ? '' : 'B')
  }
  const { data: route } = await report(finalDirectory + 'linux-route')
  assert.deepEqual(route.cases.map((r) => r.state), ['initial-a', 'changed-b', 'private-route-only', 'restored-a'])
  for (const r of route.cases) {
    assert.ok(r.tries[0].ok && r.settled)
    assert.ok(route.receipts.includes(r.tries[0].id) && route.receipts.includes(r.state + '-settled'))
  }
  assert.equal(new Set(route.receipts).size, 8)
  const { data: review } = await report(finalDirectory + 'independent-review')
  assert.equal(review.binary_sha256, identity.independentReview.sha256)
  assert.equal(review.cases.flatMap((c) => c.rows).length, 320)
  for (const c of review.cases) {
    // Each case finishes with one independent request to the alternative exit.
    assert.deepEqual(c.receipts.slice(0, -1).map(([phase, exit]) => [phase, exit]), c.rows.map((r) => [r.phase, r.exit]))
    assert.equal(c.receipts.at(-1)[1], c.direct_alternative.exit)
  }
  for (const c of review.cases.filter((c) => ['response', 'bulk'].includes(c.mode))) {
    for (const [phase, exit] of [['warm', 'B'], ['changed', 'A'], ['reversed', 'B']]) {
      const rows = c.rows.filter((r) => r.phase === phase)
      assert.equal(rows.length, 32)
      assert.ok(rows.slice(-30).every((r) => r.exit === exit))
    }
  }
  for (const c of review.cases.filter((c) => c.mode.includes('_worse'))) {
    for (const phase of ['warm', 'changed']) {
      const rows = c.rows.filter((r) => r.phase === phase)
      assert.equal(rows.length, 32)
      assert.ok(rows.filter((r) => r.exit === 'B').length <= 2)
    }
  }
  assert.equal(identity.integration.reduce((n, s) => n + s.passed, 0), 619)
  assert.equal(identity.integration.reduce((n, s) => n + s.ignored, 0), 4)
})
