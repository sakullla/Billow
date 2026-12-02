import { createHash } from 'node:crypto'
import dgram from 'node:dgram'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { cpus, release, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { writeAtomic } from '../kernel-compat/manifest.mjs'
import { allocatePorts } from '../kernel-compat/ports.mjs'
import { startKernel } from './benchmark.mjs'
import { desktopBuildTarget, loadCandidateBuilds, snapshotCandidate } from './candidate-build.mjs'
import { statistics } from './evidence.mjs'
import { host } from './loopback.mjs'
import { bindUdp, bodyBytes, dnsAnswer, dnsQuery, healthSite, readBytes, readHeader, sites, startSmartFixture } from './smart-fixture.mjs'

const roundMs = (value) => Math.round(value * 100) / 100
const digest = (b) => createHash('sha256').update(b).digest('hex')
const bodyHash = digest(Buffer.alloc(bodyBytes, 0x55))
const phases = [
  ['cold', 1], ['healthy', 12], ['login-burst', 8], ['hang-incumbent', 1], ['cross-site', 24], ['slow-first', 12], ['slow-body', 8],
  ['common-slow', 12], ['hang-A', 8], ['all-down', 3], ['recovered', 6], ['shared-burst', 12],
  ['udp-echo', 4], ['udp-drop-A', 4], ['udp-recovered', 4],
]
export const defaultWorkload = { version: 2, seed: 20261202, rounds: 3, deadlineMs: 1200, udpWaitMs: 180, phases }
const policies = { fixed: 'select', 'url-test': 'url-test', smart: 'smart', 'smart-single': 'smart' }

export function config(policy, ports, peers) {
  if (!Object.hasOwn(policies, policy)) throw new Error('unsupported measurement policy')
  return [
    'allow-lan: false', 'bind-address: 127.0.0.1', 'mode: rule', 'log-level: warning',
    'mixed-port: ' + ports.mixed, 'external-controller: 127.0.0.1:' + ports.controller,
    'proxies:', ...['A', 'B'].map((name) =>
      '  - { name: ' + name + ', type: socks5, server: 127.0.0.1, port: ' + peers[name] + ', udp: true }'),
    'proxy-groups:', '  - name: measured', '    type: ' + policies[policy],
    '    proxies: ' + (policy === 'fixed' ? '[B]' : '[A, B]'),
    ...(policy === 'fixed' ? [] : ['    url: http://' + healthSite + '/generate_204', '    interval: 3600', '    lazy: false']),
    'rules:', '  - MATCH,measured', '',
  ].join('\n')
}

export async function tcpRequest(port, site, id, big, timeoutMs) {
  const start = performance.now()
  const socket = net.connect(port, host)
  socket.on('error', () => {})
  socket.setNoDelay(true)
  const timer = setTimeout(() => socket.destroy(new Error('deadline')), timeoutMs)
  const row = { id, site, ok: false, exit: null, firstMs: null, bytes: 0 }
  try {
    socket.write('CONNECT ' + site + ':80 HTTP/1.1\r\nHost: ' + site + ':80\r\n\r\n')
    const head = (await readHeader(socket)).toString()
    if (!/^HTTP\/1\.[01] 200 /.test(head)) throw new Error(head.split('\r\n')[0])
    socket.write('POST /' + (big ? 'body' : 'submit') + ' HTTP/1.1\r\nHost: ' + site +
      '\r\nConnection: close\r\nX-Measurement-Id: ' + id + '\r\nContent-Length: ' + Buffer.byteLength(id) + '\r\n\r\n' + id)
    const first = await readBytes(socket, 1)
    row.firstMs = roundMs(performance.now() - start)
    socket.unshift(first)
    const response = (await readHeader(socket)).toString()
    row.exit = /\r\nX-Measurement-Exit: ([AB])\r\n/i.exec(response)?.[1] ?? null
    if (!/^HTTP\/1\.[01] 200 /.test(response) || !row.exit) throw new Error('invalid origin response')
    const hash = createHash('sha256')
    let lastBodyAt = null
    row.longestBodyGapMs = 0
    for await (const chunk of socket) {
      const now = performance.now()
      if (lastBodyAt !== null) row.longestBodyGapMs = Math.max(row.longestBodyGapMs, roundMs(now - lastBodyAt))
      lastBodyAt = now
      hash.update(chunk)
      row.bytes += chunk.length
    }
    if (hash.digest('hex') !== (big ? bodyHash : digest(id))) throw new Error('body digest mismatch')
    row.ok = true
  } catch (err) {
    row.error = err.message
  } finally {
    clearTimeout(timer)
    socket.destroy()
  }
  row.elapsedMs = roundMs(performance.now() - start)
  return row
}

export async function udpRequest(port, phase, id, waitMs) {
  const start = performance.now()
  const socket = net.connect(port, host)
  socket.on('error', () => {})
  const udp = dgram.createSocket('udp4')
  const timer = setTimeout(() => socket.destroy(new Error('association deadline')), 1200)
  const row = { id, site: '192.0.2.1', ok: false, exit: null, firstMs: null }
  try {
    await bindUdp(udp)
    socket.write(Buffer.from([5, 1, 0]))
    if (!(await readBytes(socket, 2)).equals(Buffer.from([5, 0]))) throw new Error('SOCKS auth failed')
    socket.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    const relay = await readBytes(socket, 10)
    if (relay[1] || relay[3] !== 1) throw new Error('SOCKS UDP association failed')
    const target = Buffer.from([0, 0, 0, 1, 192, 0, 2, 1, 0, 53])
    const query = dnsQuery(id, phase)
    const received = once(udp, 'message', { signal: AbortSignal.timeout(waitMs) })
    udp.send(Buffer.concat([target, query]), relay.readUInt16BE(8), host)
    const [packet] = await received
    const exit = ['A', 'B'].find((member) => packet.subarray(10).equals(dnsAnswer(query, member)))
    if (!packet.subarray(0, 10).equals(target) || !exit) throw new Error('invalid DNS response')
    row.exit = exit
    row.ok = true
    row.firstMs = roundMs(performance.now() - start)
  } catch (err) {
    row.error = err.name === 'AbortError' ? 'no echo before deadline' : err.message
  } finally {
    clearTimeout(timer)
    socket.destroy()
    udp.close()
  }
  row.elapsedMs = roundMs(performance.now() - start)
  return row
}

export async function ready(kernel, controller) {
  for (let i = 0; i < 200; i++) {
    if (kernel.failure()) throw new Error(JSON.stringify(kernel.failure()))
    try {
      const r = await fetch('http://' + host + ':' + controller + '/version', { signal: AbortSignal.timeout(250) })
      if (r.ok) return
    } catch {}
    await delay(25)
  }
  throw new Error('controller readiness timeout')
}

function peakAttempts(events) {
  const bounds = events.flatMap((e) => [[e.started, 1], [e.ended ?? Infinity, -1]])
  bounds.sort(([a, ai], [b, bi]) => a - b || ai - bi)
  let peak = 0
  let count = 0
  for (const [, diff] of bounds) {
    count += diff
    peak = Math.max(peak, count)
  }
  return peak
}

export function summarisePhase(name, rows, fixture) {
  const receipts = fixture.receipts.filter((r) => r.phase === name && r.protocol !== 'probe')
  const probes = fixture.attempts.filter((a) => a.phase === name && a.site === healthSite)
  const phaseAttempts = fixture.attempts.filter((a) => a.phase === name && a.site !== healthSite)
  const successes = rows.filter((r) => r.ok)
  const duplicates = receipts.length - new Set(receipts.map((r) => r.id)).size
  const verified = successes.filter((r) => receipts.some((entry) => entry.id === r.id && entry.exit === r.exit))
  return {
    requested: rows.length, succeeded: successes.length, originVerified: verified.length, originReceipts: receipts.length, duplicates,
    attempts: phaseAttempts.length, probes: probes.length, peakInFlight: peakAttempts(phaseAttempts),
    extraDials: name.startsWith('udp-') ? null : Math.max(0, phaseAttempts.length - rows.length),
    firstMs: statistics(successes.map((r) => r.firstMs)),
    elapsedMs: statistics(rows.map((r) => r.elapsedMs)),
    successfulElapsedMs: statistics(successes.map((r) => r.elapsedMs)),
    sameRequestRescues: verified.filter((r) => r.attemptedExits?.includes('A') && r.exit === 'B' && name === 'hang-A').length,
  }
}

async function runRound(kernelPath, policy, round, workload) {
  const dir = await mkdtemp(join(tmpdir(), 'billow-smart-measure-'))
  const fixture = await startSmartFixture()
  let kernel
  try {
    const ports = await allocatePorts({ mixed: true, controller: true })
    const path = join(dir, 'config.yaml')
    await writeFile(path, config(policy, ports, fixture.peers))
    const env = { ...process.env }
    delete env.BILLOW_SMART_DISABLE_BACKUP
    if (policy === 'smart-single') env.BILLOW_SMART_DISABLE_BACKUP = '1'
    kernel = await startKernel({ path: kernelPath, engine: 'rust' }, ports.mixed, path, dir, env)
    await ready(kernel, ports.controller)
    const groups = {}
    for (const [phase, count] of workload.phases) {
      const incumbent = phase === 'hang-incumbent' ? groups['login-burst'].rows.find((r) => r.ok)?.exit : undefined
      if (phase === 'hang-incumbent' && !incumbent) throw new Error('could not determine healthy incumbent')
      fixture.setPhase(phase, incumbent)
      const send = (i) => {
        const id = [round, phase, i].join('-')
        if (phase.startsWith('udp-')) return udpRequest(ports.mixed, phase, id, workload.udpWaitMs)
        const site = ['login-burst', 'hang-incumbent'].includes(phase) ? sites[0] : sites[(workload.seed + round + i) % sites.length]
        return tcpRequest(ports.mixed, site, id, phase === 'slow-body', workload.deadlineMs)
      }
      const rows = []
      if (phase === 'shared-burst' || phase === 'login-burst') rows.push(...await Promise.all(Array.from({ length: count }, (_, i) => send(i))))
      else for (let i = 0; i < count; i++) {
        const before = fixture.attempts.length
        const row = await send(i)
        row.attemptedExits = fixture.attempts.slice(before).filter((a) => a.site === row.site).map((a) => a.exit)
        rows.push(row)
      }
      groups[phase] = { rows, ...(incumbent ? { incumbent } : {}) }
    }
    await kernel.stop()
    kernel = null
    for (const [name, entry] of Object.entries(groups)) entry.metrics = summarisePhase(name, entry.rows, fixture)
    const base = fixture.phaseStarts[0].at
    return {
      round, policy, phases: groups,
      timeline: fixture.phaseStarts.map(({ at, ...phase }) => ({ ...phase, atMs: roundMs(at - base) })),
      attempts: fixture.attempts.map((a) => ({ ...a, started: roundMs(a.started - base), ended: a.ended === null ? null : roundMs(a.ended - base) })),
      receipts: fixture.receipts,
    }
  } finally {
    try { if (kernel) await kernel.stop() } finally {
      await fixture.close()
      await rm(dir, { recursive: true, force: true })
    }
  }
}

// Freeze thresholds exclusively from control runs. Measure cold starts separately;
// never fill unsuccessful requests into the latency distribution as zero.
function lateRows(rows) {
  return rows.slice(Math.floor(rows.length / 2))
}

function siteChanges(rows, site) {
  const visits = lateRows(rows).filter((r) => r.site === site && r.ok)
  return visits.reduce((n, r, i) => n + Number(i > 0 && visits[i - 1].exit !== r.exit), 0)
}

function recoveredViaB(run) {
  const rows = lateRows(run.phases['udp-drop-A'].rows)
  const successes = rows.filter((r) => r.ok && r.exit === 'B' && run.receipts.some((f) =>
    f.protocol === 'udp' && f.phase === 'udp-drop-A' && f.exit === 'B' && f.id === r.id))
  return successes.length / rows.length
}

export function rescuedBeforeFailure(run) {
  const { incumbent, rows } = run.phases['hang-incumbent']
  const row = rows[0]
  const attempts = run.attempts.filter((a) => a.phase === 'hang-incumbent' && a.site === row.site)
  const primary = attempts[0]
  const backup = attempts[1]
  return row.ok && row.exit !== incumbent && primary?.exit === incumbent && primary.behavior === 'silent' &&
    primary.ended !== null && backup?.exit === row.exit && backup.behavior === 'connect' &&
    backup.started >= primary.started && backup.started < primary.ended &&
    run.receipts.some((r) => r.phase === 'hang-incumbent' && r.exit === row.exit && r.id === row.id)
}

export function freeze(runs) {
  const fixed = runs.filter((r) => r.policy === 'fixed')
  const auto = runs.filter((r) => r.policy === 'url-test')
  if (!fixed.length || fixed.length !== auto.length) throw new Error('need paired control rounds')
  for (const r of runs) {
    for (const [phase, data] of Object.entries(r.phases)) {
      const { metrics: m } = data
      if (m.duplicates || m.originVerified !== m.succeeded) throw new Error('unverified or duplicate delivery at ' + phase)
      if (phase === 'all-down' || phase === 'hang-incumbent') {
        if (m.succeeded || m.originReceipts) throw new Error('failed control reached origin at ' + phase)
      } else if (['hang-A', 'udp-drop-A'].includes(phase) && r.policy === 'url-test') {
        if (m.succeeded === m.requested) throw new Error('control failed to exercise the injected fault: ' + phase)
      } else if (m.succeeded !== m.requested) throw new Error('unexpected control error at ' + r.policy + '/' + phase)
    }
  }
  const healthy = runs.map((r) => r.phases.healthy.metrics.successfulElapsedMs.p95)
  const noise = statistics(healthy)
  const slowLimits = {}
  for (const phase of ['cross-site', 'slow-first', 'slow-body']) {
    const late = auto.map((r) => {
      const rows = r.phases[phase].rows
      return statistics(rows.slice(Math.floor(rows.length / 2)).map((a) => a.elapsedMs)).p95
    })
    // An improvement must exceed the variation across the three control runs.
    const observed = statistics(late)
    slowLimits[phase] = roundMs(observed.min - observed.spread)
  }
  const baselineRescue = Math.max(...auto.map((r) => r.phases['hang-A'].metrics.succeeded / r.phases['hang-A'].metrics.requested))
  return {
    controlHealthyP95Ms: noise, learnedP95BelowMs: slowLimits,
    probeAttemptsPerRoundMax: Math.max(...runs.map((r) => r.attempts.filter((a) => a.site === healthSite).length)),
    commonSlowLateChangesMax: Math.max(...runs.flatMap((r) => sites.map((site) => siteChanges(r.phases['common-slow'].rows, site)))),
    udpLateHealthyExitSuccessRateMin: Math.min(...fixed.map(recoveredViaB)),
    pendingDialRescuesRequired: fixed.length,
    healthyP95LimitMs: Math.ceil(noise.max + noise.spread), healthySuccessRate: 1,
    hangASuccessRateMustExceed: baselineRescue,
    duplicatesMax: 0, unverifiableSuccessesMax: 0, allDownOriginReceiptsMax: 0,
    peakBusinessDialsPerRequestMax: 2, extraDialsPerOriginalMax: 1,
    sharedBurstPeakDialsMax: Math.max(...runs.map((r) => r.phases['shared-burst'].metrics.peakInFlight)) + 1,
  }
}

export function assess(runs, limits) {
  const failures = []
  for (const run of runs) {
    const fail = (what) => failures.push(run.policy + '/round-' + run.round + '/' + what)
    if (run.attempts.filter((a) => a.site === healthSite).length > limits.probeAttemptsPerRoundMax) fail('probe-budget')
    if (recoveredViaB(run) < limits.udpLateHealthyExitSuccessRateMin) fail('udp-drop-A/missing-recovery')
    if (sites.some((site) => siteChanges(run.phases['common-slow'].rows, site) > limits.commonSlowLateChangesMax)) fail('common-slow/route-churn')
    for (const [phase, { rows, metrics: m }] of Object.entries(run.phases)) {
      if (m.duplicates > limits.duplicatesMax || m.succeeded - m.originVerified > limits.unverifiableSuccessesMax) fail(phase + '/delivery')
      if (m.extraDials > limits.extraDialsPerOriginalMax * rows.length) fail(phase + '/extra-work')
      if (rows.some((r) => r.attemptedExits?.length > limits.peakBusinessDialsPerRequestMax)) fail(phase + '/attempt-limit')
      if (phase === 'all-down' && (m.succeeded || m.originReceipts > limits.allDownOriginReceiptsMax)) fail(phase + '/unexpected-success')
      if (['cross-site', 'slow-first', 'slow-body'].includes(phase)) {
        const tail = rows.slice(Math.floor(rows.length / 2))
        if (m.succeeded !== rows.length || statistics(tail.map((r) => r.elapsedMs)).p95 >= limits.learnedP95BelowMs[phase]) fail(phase + '/learned-performance')
        if (phase === 'cross-site') {
          for (const [site, preferred] of [[sites[0], 'A'], [sites[1], 'B']]) {
            const visits = tail.filter((r) => r.site === site)
            if (visits.filter((r) => r.exit === preferred).length <= visits.length / 2) fail(phase + '/' + site + '/preferred-exit')
          }
        }
      }
      if (['cold', 'common-slow', 'recovered', 'shared-burst', 'udp-echo', 'udp-recovered'].includes(phase) && m.succeeded !== m.requested) fail(phase + '/availability')
      if (phase === 'healthy' && (m.succeeded / m.requested < limits.healthySuccessRate || m.successfulElapsedMs?.p95 > limits.healthyP95LimitMs)) fail(phase + '/availability-or-latency')
      if (phase === 'shared-burst' && m.peakInFlight > limits.sharedBurstPeakDialsMax) fail(phase + '/peak')
      if (phase === 'login-burst' && (m.succeeded !== m.requested || new Set(rows.map((r) => r.exit)).size !== 1)) fail(phase + '/affinity')
      if (run.policy === 'smart' && phase === 'hang-A' && m.succeeded / m.requested <= limits.hangASuccessRateMustExceed) fail(phase + '/success-rate')
    }
  }
  const smart = runs.filter((r) => r.policy === 'smart')
  if (smart.filter(rescuedBeforeFailure).length < limits.pendingDialRescuesRequired) failures.push('smart/missing-same-request-rescue')
  return failures
}

async function cli() {
  const { values } = parseArgs({ options: { catalog: { type: 'string' }, out: { type: 'string' }, baseline: { type: 'string' } } })
  if (!values.catalog || !values.out) throw new Error('--catalog <candidate-builds.json> --out <report.json> [--baseline <frozen control report>]')
  const catalogPath = resolve(values.catalog)
  const catalog = JSON.parse(await readFile(catalogPath, 'utf8'))
  const { platform, executable } = desktopBuildTarget()
  const build = (await loadCandidateBuilds(catalogPath, { ...catalog, platforms: [platform] }))[platform]
  const binary = await snapshotCandidate(build.artifact, build, executable)
  try {
    const control = values.baseline ? JSON.parse(await readFile(values.baseline, 'utf8')) : null
    if (control && control.format !== 'billow-smart-baseline-v2') throw new Error('expected frozen control report')
    const environment = { os: process.platform, release: release(), arch: process.arch, cpu: cpus()[0].model, node: process.version }
    if (control && JSON.stringify(control.environment) !== JSON.stringify(environment)) throw new Error('baseline environment mismatch')
    const workload = control?.workload ?? defaultWorkload
    const runs = []
    for (let round = 0; round < workload.rounds; round++) {
      const order = control ? (round % 2 ? ['smart-single', 'smart'] : ['smart', 'smart-single']) : (round % 2 ? ['url-test', 'fixed'] : ['fixed', 'url-test'])
      for (const policy of order) runs.push(await runRound(binary.path, policy, round, workload))
    }
    const data = {
      format: control ? 'billow-smart-candidate-v2' : 'billow-smart-baseline-v2',
      capturedAt: new Date().toISOString(), environment, workload,
      build: { commit: catalog.commit, version: catalog.version, sha256: build.sha256, target: build.target, source: build.source },
      limits: control?.limits ?? freeze(runs), runs,
    }
    if (control) {
      data.baselineSha256 = digest(await readFile(values.baseline))
      data.checks = assess(runs, data.limits)
    }
    await writeAtomic(resolve(values.out), JSON.stringify(data) + '\n')
    if (data.checks?.length) {
      console.error('Candidate exceeded frozen bounds: ' + data.checks.join(', '))
      process.exitCode = 1
    }
  } finally { await binary.close() }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  cli().catch((e) => { console.error(e); process.exitCode = 1 })
}
