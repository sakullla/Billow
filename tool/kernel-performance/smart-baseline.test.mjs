import assert from 'node:assert/strict'
import net from 'node:net'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { assess, config, defaultWorkload, freeze, rescuedBeforeFailure, summarisePhase, udpRequest } from './smart-baseline.mjs'
import { healthSite, readBytes, readHeader, shape, sites, startSmartFixture } from './smart-fixture.mjs'

const dest = (name) => Buffer.concat([Buffer.from([5, 1, 0, 3, name.length]), Buffer.from(name), Buffer.from([0, 80])])

async function sendToExit(port, site, id, deadlineMs = 1200) {
  const socket = net.connect(port, '127.0.0.1')
  socket.on('error', () => {})
  const timer = setTimeout(() => socket.destroy(), deadlineMs)
  try {
    socket.write(Buffer.from([5, 1, 0]))
    assert.deepEqual(await readBytes(socket, 2), Buffer.from([5, 0]))
    socket.write(dest(site))
    const reply = await readBytes(socket, 10)
    if (reply[1]) return { ok: false }
    socket.write('POST /submit HTTP/1.1\r\nHost: ' + site + '\r\nConnection: close\r\nX-Measurement-Id: ' + id +
      '\r\nContent-Length: ' + id.length + '\r\n\r\n' + id)
    return { ok: true, header: (await readHeader(socket)).toString(), body: (await readBytes(socket, id.length)).toString() }
  } finally {
    clearTimeout(timer)
    socket.destroy()
  }
}

test('the health endpoint stays reachable through both exits throughout faults', () => {
  for (const phase of ['shared-burst', 'all-down', 'cross-site', 'hang-A', 'slow-body']) {
    assert.deepEqual(shape(phase, 'A', healthSite), { dial: 2 })
    assert.deepEqual(shape(phase, 'B', healthSite), { dial: 28 })
  }
  assert.ok(shape('cross-site', 'B', sites[0]).first > shape('cross-site', 'A', sites[0]).first)
  assert.ok(shape('cross-site', 'A', sites[1]).first > shape('cross-site', 'B', sites[1]).first)
  assert.ok(shape('slow-body', 'A', sites[0]).chunk > 0)
  assert.equal(shape('slow-body', 'A', sites[0]).first, undefined)
})

test('two sites report real deliveries on each exit and an unavailable incumbent cannot receive a submission', async () => {
  const fixture = await startSmartFixture()
  try {
    fixture.setPhase('healthy')
    for (const exit of ['A', 'B']) {
      const r = await sendToExit(fixture.peers[exit], sites[0], 'same-id')
      assert.equal(r.ok, true)
      assert.equal(r.body, 'same-id')
      assert.match(r.header, new RegExp('X-Measurement-Exit: ' + exit))
    }
    const stats = summarisePhase('healthy', [{ id: 'same-id', exit: 'A', ok: true, elapsedMs: 20, firstMs: 2 }], fixture)
    assert.equal(stats.duplicates, 1)
    assert.equal(stats.originVerified, 1)
    fixture.setPhase('hang-incumbent', 'B')
    await assert.rejects(sendToExit(fixture.peers.B, sites[1], 'never-arrives', 100), /socket closure/)
    assert.equal(fixture.attempts.at(-1).behavior, 'silent')
    assert.equal((await sendToExit(fixture.peers.A, sites[1], 'rescued')).body, 'rescued')
    assert.deepEqual(fixture.receipts.filter((r) => r.phase === 'hang-incumbent').map((r) => r.id), ['rescued'])
  } finally { await fixture.close() }
})

test('a UDP drop is recorded at the destination while association success alone does not pass', async () => {
  const fixture = await startSmartFixture()
  try {
    for (const exit of ['A', 'B']) {
      const result = await udpRequest(fixture.peers[exit], 'udp-drop-A', exit, 80)
      assert.equal(result.ok, exit === 'B')
      assert.equal(result.exit, exit === 'B' ? 'B' : null)
    }
    assert.deepEqual(fixture.receipts.map(({ exit, id }) => [exit, id]), [['A', 'A'], ['B', 'B']])
  } finally { await fixture.close() }
})

test('disabling spare dials preserves the Smart group and both candidates', () => {
  const ports = { mixed: 21821, controller: 21822 }
  const peers = { A: 21823, B: 21824 }
  assert.equal(config('smart-single', ports, peers), config('smart', ports, peers))
  assert.match(config('fixed', ports, peers), /proxies: \[B\]/)
})

test('the frozen bounds are reproducible and unchanged url-test data cannot pass Smart acceptance', async () => {
  const control = JSON.parse(await readFile(new URL('./evidence/smart-loopback-baseline.json', import.meta.url)))
  assert.deepEqual(control.workload, defaultWorkload)
  assert.deepEqual(freeze(control.runs), control.limits)
  const mislabelled = control.runs.filter((r) => r.policy === 'url-test').map((r) => ({ ...r, policy: 'smart' }))
  const failures = assess(mislabelled, control.limits)
  assert.ok(failures.includes('smart/missing-same-request-rescue'))
  assert.ok(failures.some((f) => f.endsWith('/preferred-exit')))
  assert.ok(failures.some((f) => f.endsWith('/learned-performance')))
})


async function controlsAsSmart() {
  const control = JSON.parse(await readFile(new URL('./evidence/smart-loopback-baseline.json', import.meta.url)))
  return { limits: control.limits, runs: control.runs.filter((r) => r.policy === 'url-test').map((r) => ({ ...r, policy: 'smart' })) }
}

test('silent UDP loss, successful but alternating exits and excess unanswered probes each fail separately', async () => {
  const { runs, limits } = await controlsAsSmart()
  const run = runs[0]
  const phase = run.phases['common-slow']
  const visits = phase.rows.slice(phase.rows.length / 2).filter((r) => r.site === sites[0])
  visits[1].exit = visits[0].exit === 'A' ? 'B' : 'A'
  for (let i = 0; i <= limits.probeAttemptsPerRoundMax; i++) {
    run.attempts.push({ phase: 'healthy', site: healthSite, exit: 'B', started: i, ended: i + 1 })
  }
  const failures = assess(runs, limits)
  for (const expected of ['udp-drop-A/missing-recovery', 'common-slow/route-churn', 'probe-budget']) {
    assert.ok(failures.includes('smart/round-0/' + expected))
  }
})

test('a rescue needs an overlapping pending handshake in every paired round', async () => {
  const { runs, limits } = await controlsAsSmart()
  for (const run of runs) {
    const phase = run.phases['hang-incumbent']
    const row = phase.rows[0]
    const exit = phase.incumbent === 'A' ? 'B' : 'A'
    Object.assign(row, { ok: true, exit })
    const primary = run.attempts.find((a) => a.phase === 'hang-incumbent' && a.site === row.site)
    primary.ended = primary.started + 420
    run.receipts.push({ phase: 'hang-incumbent', id: row.id, exit })
    run.attempts.push({ phase: 'hang-incumbent', site: row.site, exit, behavior: 'connect', started: primary.ended + 1, ended: primary.ended + 5 })
    assert.equal(rescuedBeforeFailure(run), false)
    run.attempts.at(-1).started = primary.started + 60
    assert.equal(rescuedBeforeFailure(run), true)
  }
  assert.ok(!assess(runs, limits).includes('smart/missing-same-request-rescue'))
  runs.at(-1).phases['hang-incumbent'].rows[0].ok = false
  assert.ok(assess(runs, limits).includes('smart/missing-same-request-rescue'))
})
