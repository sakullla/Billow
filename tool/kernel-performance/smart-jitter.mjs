import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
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
import { config, ready, tcpRequest } from './smart-baseline.mjs'
import { healthSite, sites, startSmartFixture } from './smart-fixture.mjs'

const exits = ['A', 'B']
const phases = ['shared', 'independent']
const workload = { rounds: 3, slots: 16, warmupSlots: 8, seed: 20261202, stepDelayMs: [85, 90, 95, 100, 105, 110, 115, 120], deadlineMs: 1800 }
const format = 'billow-smart-jitter-v1'
const oldCommit = '296c43e1194c2172d451736456515e4db8d587e7'
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b)
const tc = (...args) => execFileSync('tc', args, { encoding: 'utf8' }).trim()

// Each eight-slot block covers the entire range. Independent exits get separate
// seeded permutations; every policy receives identical round-specific schedules.
function waveform(round, phase, exit) {
  let seed = (workload.seed + (round + 1) * 7907 + phases.indexOf(phase) * 1381 +
    (phase === 'independent' && exit === 'B' ? 49201 : 0)) >>> 0
  const result = []
  while (result.length < workload.slots) {
    const block = [...workload.stepDelayMs]
    for (let i = block.length - 1; i > 0; i--) {
      seed ^= seed << 13
      seed ^= seed >>> 17
      seed ^= seed << 5
      const j = (seed >>> 0) % (i + 1)
      ;[block[i], block[j]] = [block[j], block[i]]
    }
    result.push(...block)
  }
  return result
}

async function privateLoopback() {
  if (process.platform !== 'linux' || !equal(await readdir('/sys/class/net'), ['lo']) ||
      (await readFile('/proc/net/route', 'utf8')).trim().split('\n').length !== 1 ||
      !JSON.parse(tc('-j', 'qdisc', 'show', 'dev', 'lo')).every((q) => q.kind === 'noqueue')) {
    throw new Error('use a disposable Linux container with --network none and NET_ADMIN')
  }
}

function install(peers) {
  tc('qdisc', 'replace', 'dev', 'lo', 'root', 'handle', '1:', 'prio', 'bands', '3', 'priomap', ...Array(16).fill('0'))
  for (const [i, exit] of exits.entries()) {
    const band = String(i + 2)
    tc('qdisc', 'replace', 'dev', 'lo', 'parent', '1:' + band, 'handle', band + '0:', 'netem', 'delay', '100ms')
    const flower = ['dev', 'lo', 'protocol', 'ip', 'parent', '1:']
    tc('filter', 'add', ...flower, 'pref', String(5 + i), 'flower', 'ip_proto', 'tcp', 'dst_port', String(peers[exit]),
      'tcp_flags', '0x02/0x12', 'action', 'pass')
    tc('filter', 'add', ...flower, 'pref', String(10 + i), 'flower', 'ip_proto', 'tcp', 'src_port', String(peers[exit]), 'flowid', '1:' + band)
  }
}

function synCounts() {
  const filters = JSON.parse(tc('-j', '-s', 'filter', 'show', 'dev', 'lo', 'parent', '1:'))
  return Object.fromEntries(exits.map((exit, i) => [exit, filters.find((f) =>
    f.pref === 5 + i && f.options?.actions)?.options.actions[0].stats.packets]))
}

function counters() {
  return JSON.parse(tc('-j', '-s', 'qdisc', 'show', 'dev', 'lo')).filter((q) => q.kind === 'netem')
    .map(({ handle, bytes, packets, drops }) => ({ exit: handle === '20:' ? 'A' : 'B', bytes, packets, drops }))
}

function changes(rows) {
  const delivered = rows.filter((r) => r.ok)
  return delivered.slice(1).filter((r, i) => r.exit !== delivered[i].exit).length
}

export function jitterMetrics(rows, receipts) {
  const successful = rows.filter((r) => r.ok)
  const verified = successful.filter((r) =>
    receipts.filter((entry) => entry.id === r.id).length === 1 && receipts.some((entry) => entry.id === r.id && entry.exit === r.exit))
  const syns = (r) => r.syns.A + r.syns.B
  const extra = (data) => data.reduce((sum, r) => sum + Math.max(0, syns(r) - 1), 0)
  const learned = rows.slice(workload.warmupSlots)
  return {
    requested: rows.length, succeeded: successful.length, failed: rows.length - successful.length,
    timeouts: rows.filter((r) => r.error === 'deadline').length, verified: verified.length,
    receipts: receipts.length, duplicates: receipts.length - new Set(receipts.map((r) => r.id)).size,
    exits: Object.fromEntries(exits.map((exit) => [exit, successful.filter((r) => r.exit === exit).length])),
    switches: changes(rows), learnedSwitches: changes(learned), extraDials: extra(rows), learnedExtraDials: extra(learned),
    maxDials: Math.max(...rows.map(syns)), elapsedMs: statistics(rows.map((r) => r.elapsedMs)),
    successfulElapsedMs: statistics(successful.map((r) => r.elapsedMs)), firstMs: statistics(successful.map((r) => r.firstMs)),
  }
}

async function trial(binary, policy, round) {
  await privateLoopback()
  const directory = await mkdtemp(join(tmpdir(), 'billow-smart-jitter-'))
  const fixture = await startSmartFixture()
  let kernel
  let installed = false
  try {
    install(fixture.peers)
    installed = true
    const ports = await allocatePorts({ mixed: true, controller: true })
    const path = join(directory, 'config.yaml')
    await writeFile(path, config(policy, ports, fixture.peers))
    kernel = await startKernel({ path: binary, engine: 'rust' }, ports.mixed, path, directory)
    await ready(kernel, ports.controller)
    await delay(1500) // Initial health probes finish before per-request SYN accounting.
    const result = { policy, round, startupProbes: fixture.receipts.filter((r) => r.protocol === 'probe'), phases: {}, checks: [] }
    for (const phase of phases) {
      fixture.setPhase(phase)
      const schedule = exits.map((exit) => waveform(round, phase, exit))
      const before = counters()
      const rows = []
      for (let slot = 0; slot < workload.slots; slot++) {
        const delayMs = {}
        for (const [i, exit] of exits.entries()) {
          delayMs[exit] = schedule[i][slot]
          tc('qdisc', 'change', 'dev', 'lo', 'parent', '1:' + (i + 2), 'handle', (i + 2) + '0:', 'netem', 'delay', delayMs[exit] + 'ms')
        }
        const start = synCounts()
        const row = await tcpRequest(ports.mixed, sites[0], [round, phase, slot].join('-'), false, workload.deadlineMs)
        const end = synCounts()
        rows.push({ ...row, delayMs, syns: { A: end.A - start.A, B: end.B - start.B } })
      }
      const receipts = fixture.receipts.filter((r) => r.phase === phase && r.protocol === 'tcp')
      const probes = fixture.attempts.filter((r) => r.phase === phase && r.site === healthSite).length
      const after = counters()
      const metrics = jitterMetrics(rows, receipts)
      result.phases[phase] = { rows, receipts, probes, qdisc: { before, after }, metrics }
      if (probes || !exits.every((exit) => !metrics.exits[exit] || after.find((q) => q.exit === exit).packets > before.find((q) => q.exit === exit).packets) ||
          rows.some((r) => r.ok && !(r.syns[r.exit] >= 1)) || after.some((q) => q.drops)) result.checks.push(phase + ': traffic accounting')
      if (metrics.verified !== workload.slots || metrics.receipts !== workload.slots || metrics.duplicates) result.checks.push(phase + ': delivery')
    }
    return result
  } finally {
    try { if (kernel) await kernel.stop() } finally {
      try { await fixture.close() } finally {
        if (installed) tc('qdisc', 'del', 'dev', 'lo', 'root')
        await rm(directory, { recursive: true, force: true })
      }
    }
  }
}

export function freezeJitter(runs) {
  for (let round = 0; round < workload.rounds; round++) for (const policy of ['fixed', 'url-test']) {
    if (runs.filter((r) => r.round === round && r.policy === policy && !r.checks.length).length !== 1) throw new Error('incomplete control')
  }
  if (runs.length !== 2 * workload.rounds) throw new Error('unexpected control count')
  return Object.fromEntries(phases.map((phase) => {
    const metrics = runs.map((r) => r.phases[phase].metrics)
    const p95 = statistics(metrics.map((m) => m.elapsedMs.p95))
    return [phase, { elapsedP95Ms: Math.ceil(p95.max + p95.spread), maxDials: 2,
      learnedExtraDials: 1, learnedSwitches: Math.max(...metrics.map((m) => m.learnedSwitches)) + 1 }]
  }))
}

export function jitterGate(metrics, limits) {
  return Object.keys(limits).filter((key) => (key === 'elapsedP95Ms' ? metrics.elapsedMs.p95 : metrics[key]) > limits[key])
}

async function main() {
  const { values } = parseArgs({ options: { catalog: { type: 'string' }, baseline: { type: 'string' }, out: { type: 'string' } } })
  if (!values.catalog || !values.out) throw new Error('--catalog <file> --out <file> [--baseline <frozen.json>]')
  const catalog = JSON.parse(await readFile(values.catalog, 'utf8'))
  const { platform, executable } = desktopBuildTarget()
  const build = (await loadCandidateBuilds(resolve(values.catalog), { ...catalog, platforms: [platform] }))[platform]
  const environment = { os: process.platform, arch: process.arch, release: release(), cpu: cpus()[0].model, node: process.version, tc: tc('-V') }
  const baseBytes = values.baseline && await readFile(values.baseline)
  const base = baseBytes && JSON.parse(baseBytes)
  if (base ? base.format !== format || base.build.commit !== oldCommit || !equal(base.workload, workload) ||
      !equal(base.environment, environment) || !equal(freezeJitter(base.runs), base.limits) : catalog.commit !== oldCommit) throw new Error('incompatible control')
  const snapshot = await snapshotCandidate(build.artifact, build, executable)
  try {
    const runs = []
    for (let round = 0; round < workload.rounds; round++) {
      for (const policy of base ? ['smart'] : round % 2 ? ['url-test', 'fixed'] : ['fixed', 'url-test']) runs.push(await trial(snapshot.path, policy, round))
    }
    const limits = base?.limits ?? freezeJitter(runs)
    if (base) for (const run of runs) for (const phase of phases) {
      run.checks.push(...jitterGate(run.phases[phase].metrics, limits[phase]).map((key) => phase + ': ' + key))
    }
    const data = { format, capturedAt: new Date().toISOString(), environment, workload,
      build: { commit: catalog.commit, sha256: build.sha256, target: build.target }, limits,
      ...(base && { baselineSha256: createHash('sha256').update(baseBytes).digest('hex') }), runs }
    await writeAtomic(resolve(values.out), JSON.stringify(data) + '\n')
    for (const r of runs) console.log(r.round, r.policy, r.checks)
    if (runs.some((r) => r.checks.length)) process.exitCode = 1
  } finally { await snapshot.close() }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) await main()
