#!/usr/bin/env node
import { execFile, spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { availableParallelism, cpus, release, tmpdir, totalmem } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs, promisify } from 'node:util'
import { reserveMixedPort, reservePort } from '../kernel-compat/ports.mjs'
import { CLI_PROFILES, describeKernel, identifyKernel } from '../kernel-compat/runner.mjs'
import { resolveBaseline } from '../kernel-compat/baseline.mjs'
import { writeAtomic } from '../kernel-compat/manifest.mjs'
import { host, requestThrough, startFixture } from './loopback.mjs'
import { candidateBuildsPath, candidateHead, candidateKernelVersion, desktopBuildTarget, loadCandidateBuilds, snapshotCandidate } from './candidate-build.mjs'
import { baselineBuilds, summariseBaseline, verifyDelivery } from './evidence.mjs'

const run = promisify(execFile)
const seconds = 1000
const megabyte = 1024 * 1024
const digest = (data) => createHash('sha256').update(data).digest('hex')
const defaultDelivery = fileURLToPath(new URL('./.cache/reports/delivery.json', import.meta.url))

export function configText({ mixed, controller, upstream, alternate, secret, rules, selection = 'benchmark' }) {
  return [
    `mixed-port: ${mixed}`,
    'allow-lan: false',
    `bind-address: ${host}`,
    `external-controller: ${host}:${controller}`,
    `secret: ${JSON.stringify(secret)}`,
    'mode: rule',
    'log-level: warning',
    'proxies:',
    `  - { name: primary, type: http, server: ${host}, port: ${upstream} }`,
    `  - { name: alternate, type: http, server: ${host}, port: ${alternate} }`,
    'proxy-groups:',
    '  - { name: benchmark, type: select, proxies: [primary, alternate] }',
    'rules:',
    ...Array.from({ length: rules }, (_, index) => `  - DOMAIN,benchmark-${index}.invalid,REJECT`),
    `  - MATCH,${selection}`,
    '',
  ].join('\n')
}

async function identifyInputs(paths) {
  const identifiers = [
    ['rust-0.1.3', 'rust', paths.rust013],
    ['rust-0.1.4', 'rust', paths.rust014],
    ['mihomo', 'mihomo', paths.mihomo],
  ]
  if (paths.candidate) identifiers.push(['candidate', 'rust', paths.candidate])
  const pinned = await resolveBaseline()
  if (pinned.status !== 'locked') throw new Error(`could not verify the Mihomo baseline: ${pinned.reason}`)

  return Promise.all(identifiers.map(async ([id, kind, path]) => {
    const expected = baselineBuilds[id]?.version ?? paths.candidateVersion
    const result = await identifyKernel(await describeKernel(path ?? (kind === 'mihomo' ? pinned.binary : null), kind))
    if (result.status !== 'built' || !result.version || (expected && expected !== result.version)) {
      throw new Error(`${id}: expected ${expected ?? 'a versioned kernel'}, received ${result.version ?? result.reason ?? result.status}`)
    }
    if (kind === 'mihomo' && result.sha256 !== pinned.binarySha256) throw new Error('provided Mihomo binary does not match the pinned desktop build')
    return { id, ...result, ...(kind === 'mihomo' ? { archiveSha256: pinned.archiveSha256 } : {}) }
  }))
}

export async function startKernel(engine, mixedPort, configPath, dir, env = process.env) {
  const args = CLI_PROFILES[engine.engine].runArgs(dir, configPath, mixedPort)
  const launchAt = performance.now()
  const child = spawn(engine.path, args, { cwd: dir, env, stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true })
  let stderr = ''
  let terminated = null
  child.stderr.setEncoding('utf8').on('data', (part) => { stderr = (stderr + part).slice(-4000) })
  const exited = new Promise((resolve) => {
    function record(result) {
      terminated = result
      resolve(result)
    }
    child.once('exit', (code, signal) => record({ code, signal }))
    child.once('error', (error) => record({ error: error.message }))
  })
  await Promise.race([exited, new Promise((resolve) => child.once('spawn', resolve))])
  return {
    pid: child.pid,
    launchAt,
    failure: () => terminated && { ...terminated, stderr },
    async stop() {
      if (!terminated) {
        child.kill()
        await Promise.race([exited, delay(2 * seconds, null, { ref: false })])
      }
      if (!terminated) {
        child.kill('SIGKILL')
        await Promise.race([exited, delay(2 * seconds, null, { ref: false })])
      }
      if (!terminated) throw new Error(`kernel pid ${child.pid} remained after stop`)
      return terminated
    },
  }
}

async function awaitProbe(port, fixture, wantedExit, timeoutMs, kernel) {
  const start = performance.now()
  let attempts = 0
  let last
  do {
    if (kernel?.failure()) throw new Error(`kernel stopped before a successful request: ${JSON.stringify(kernel.failure())}`)
    attempts += 1
    last = await requestThrough(port, fixture, { wantedExit, timeoutMs: Math.min(timeoutMs, 1500) })
    if (last.ok) return { ...last, attempts, waitMs: performance.now() - start }
    await delay(20)
  } while (performance.now() - start < timeoutMs)
  return { ...last, attempts, waitMs: performance.now() - start }
}

async function control(port, secret, route, { method = 'GET', body } = {}) {
  const response = await fetch(`http://${host}:${port}${route}`, {
    method,
    headers: { Authorization: `Bearer ${secret}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(8 * seconds),
  })
  const text = await response.text()
  let data = null
  if (text && response.headers.get('content-type')?.includes('application/json')) data = JSON.parse(text)
  return { status: response.status, ok: response.ok, data }
}

async function sampleResources(pid, port, secret) {
  const requestedAt = Date.now()
  try {
    let metrics
    if (process.platform === 'win32') {
      const script = `$p = Get-Process -Id ${pid} -ErrorAction Stop; [ordered]@{ rssBytes = $p.WorkingSet64; peakRssBytes = $p.PeakWorkingSet64; privateBytes = $p.PrivateMemorySize64; cpuMs = $p.TotalProcessorTime.TotalMilliseconds; handles = $p.HandleCount; threads = $p.Threads.Count } | ConvertTo-Json -Compress`
      const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 8 * seconds, windowsHide: true })
      metrics = JSON.parse(stdout)
    } else {
      const { stdout } = await run('ps', ['-p', String(pid), '-o', 'rss=', '-o', 'time='], { timeout: 5 * seconds })
      const [rss, cpu] = stdout.trim().split(/\s+/)
      const fields = cpu.replace('-', ':').split(':').map(Number).reverse()
      const factor = [1, 60, 3600, 86400]
      metrics = { rssBytes: Number(rss) * 1024, cpuMs: seconds * fields.reduce((sum, n, index) => sum + n * factor[index], 0) }
      if (process.platform === 'linux') {
        const status = await readFile(`/proc/${pid}/status`, 'utf8')
        const hwm = /^VmHWM:\s+(\d+)\s+kB/m.exec(status)
        const threads = /^Threads:\s+(\d+)/m.exec(status)
        if (hwm) metrics.peakRssBytes = Number(hwm[1]) * 1024
        if (threads) metrics.threads = Number(threads[1])
      }
      if (!Number.isFinite(metrics.rssBytes) || !Number.isFinite(metrics.cpuMs)) throw new Error('unable to parse process usage')
    }
    const connections = await control(port, secret, '/connections').catch((error) => ({ error: error.message }))
    return {
      at: new Date().toISOString(),
      collectionMs: Date.now() - requestedAt,
      pid,
      ...metrics,
      connections: connections.ok && connections.data ? connections.data.connections?.length ?? 0 : null,
      connectionStatus: connections.status ?? connections.error,
    }
  } catch (error) {
    return { at: new Date().toISOString(), collectionMs: Date.now() - requestedAt, pid, error: error.message }
  }
}

export function overlapsPayload(probe, transfer) {
  const window = transfer.payloadWindow
  return Boolean(window && window.endMs > window.startMs && probe.startedMs < window.endMs && probe.finishedMs > window.startMs)
}

export async function measureDirection(port, fixture, kind) {
  const timeOrigin = performance.now()
  let short = []
  const transfer = await requestThrough(port, fixture, {
    kind, timeOrigin, timeoutMs: 20 * seconds,
    onFirstByte() {
      short = Array.from({ length: 5 }, (_, index) => (async () => {
        if (index) await delay(index * 10)
        return requestThrough(port, fixture, { timeOrigin })
      })())
    },
  })
  const probes = await Promise.all(short)
  return { transfer, probes: probes.map((probe) => ({ ...probe, overlapped: overlapsPayload(probe, transfer) })) }
}

async function measureNetwork(port, fixture, conditions) {
  const result = {}
  for (const [label, shape] of Object.entries(conditions)) {
    fixture.primary.shape(shape)
    const before = fixture.primary.counters.connections
    const download = await measureDirection(port, fixture, 'download')
    const upload = await measureDirection(port, fixture, 'upload')
    result[label] = { shape, download, upload, relayConnections: fixture.primary.counters.connections - before }
  }
  return result
}

async function measureInterruption(port, fixture, kernel, outageMs) {
  let outage = null
  const refusedBefore = fixture.primary.counters.refused
  try {
    const transfer = await requestThrough(port, fixture, {
      kind: 'download',
      onFirstByte() {
        const cutAt = performance.now()
        fixture.primary.disconnect(true)
        const during = requestThrough(port, fixture, { timeoutMs: Math.min(Math.floor(outageMs * 0.8), 1000) })
        const reopened = delay(outageMs).then(() => {
          fixture.primary.disconnect(false)
          return performance.now()
        })
        outage = { cutAt, during, reopened }
      },
    })
    if (!outage) return { cut: false, transfer, during: null, after: null, actualOutageMs: null, refusedConnections: 0 }
    const [during, openAt] = await Promise.all([outage.during, outage.reopened])
    const after = await awaitProbe(port, fixture, 'primary', 7 * seconds, kernel)
    return {
      cut: true,
      transfer,
      during,
      after,
      actualOutageMs: openAt - outage.cutAt,
      refusedConnections: fixture.primary.counters.refused - refusedBefore,
    }
  } finally {
    fixture.primary.disconnect(false)
    fixture.primary.shape({ delayMs: 0, jitterMs: 0 })
  }
}

async function measureActivity(port, fixture, resources, minimumMs, intervalMs) {
  const before = await resources()
  const started = performance.now()
  const deadline = started + minimumMs
  let requests = 0
  let failures = 0
  let deliveredBytes = 0
  let sampled = false
  const active = (async () => {
    while (!sampled || performance.now() < deadline) {
      const result = await requestThrough(port, fixture, { kind: 'download' })
      requests += 1
      if (result.ok) deliveredBytes += result.deliveredBytes
      else {
        failures += 1
        await delay(25)
      }
    }
  })()
  const samples = []
  do {
    await delay(Math.min(50, Math.floor(minimumMs / 4)))
    samples.push(await resources())
    sampled = true
    const remaining = deadline - performance.now()
    if (remaining <= intervalMs) break
    await delay(intervalMs)
  } while (performance.now() < deadline)
  await active
  const durationMs = performance.now() - started
  const after = await resources()
  return { before, samples, after, requests, failures, deliveredBytes, durationMs }
}

async function measureAction(port, fixture, action, wantedExit, expected) {
  const start = performance.now()
  const response = await action()
  const acknowledgementMs = performance.now() - start
  const firstRequest = await awaitProbe(port, fixture, wantedExit, 7 * seconds)
  return { acknowledgementMs, status: response.status, expectedResponse: response.ok === expected, firstRequest, toUsableMs: performance.now() - start }
}

async function measureSample(engine, fixture, workload, round) {
  const dir = await mkdtemp(join(tmpdir(), 'billow-bench-'))
  const output = { engine: engine.id, round }
  let kernel
  try {
    const mixed = await reserveMixedPort()
    let controller = await reservePort()
    while (controller === mixed) controller = await reservePort()
    const secret = randomBytes(20).toString('hex')
    const settings = { mixed, controller, secret, upstream: fixture.primary.port, alternate: fixture.alternate.port, rules: workload.rules }
    const configPath = join(dir, 'config.yaml')
    const normalConfig = configText({ ...settings, rules: 0 })
    const largeConfig = configText(settings)
    const start = async (config) => {
      await writeFile(configPath, config)
      kernel = await startKernel(engine, mixed, configPath, dir)
      const request = await awaitProbe(mixed, fixture, 'primary', 30 * seconds, kernel)
      if (!request.ok) throw new Error(`proxy did not become usable: ${request.error}`)
      return { toUsableMs: performance.now() - kernel.launchAt, firstRequest: request }
    }
    output.startup = await start(normalConfig)
    output.startup.process = await sampleResources(kernel.pid, controller, secret)
    const stoppedAt = performance.now()
    output.stop = await kernel.stop()
    kernel = null
    output.stop.elapsedMs = performance.now() - stoppedAt
    output.largeStartup = await start(largeConfig)
    const resources = () => sampleResources(kernel.pid, controller, secret)
    output.largeStartup.process = await resources()
    await delay(workload.idleMs)
    output.idle = await resources()
    output.network = await measureNetwork(mixed, fixture, workload.network)
    output.interruption = await measureInterruption(mixed, fixture, kernel, workload.outageMs)
    output.active = await measureActivity(mixed, fixture, resources, workload.activityMs, workload.resourceIntervalMs)
    await delay(workload.idleMs)
    output.settled = await resources()
    output.lifecycle = []
    for (let cycle = 0; cycle < workload.cycles; cycle += 1) {
      const selection = await measureAction(mixed, fixture, () => control(controller, secret, '/proxies/benchmark', { method: 'PUT', body: { name: 'alternate' } }), 'alternate', true)
      const badConfig = 'proxies: [\n'
      const directConfig = configText({ ...settings, selection: 'primary' })
      const reloadConfig = (payload) => control(controller, secret, '/configs?force=true', { method: 'PUT', body: { payload } })
      const failedReload = await measureAction(mixed, fixture, () => reloadConfig(badConfig), 'alternate', false)
      const reload = await measureAction(mixed, fixture, () => reloadConfig(directConfig), 'primary', true)
      const restored = await reloadConfig(largeConfig)
      const reset = await measureAction(mixed, fixture, () => control(controller, secret, '/proxies/benchmark', { method: 'PUT', body: { name: 'primary' } }), 'primary', true)
      await delay(workload.idleMs)
      output.lifecycle.push({ selection, failedReload, reload, restoreStatus: restored.status, reset, after: await resources() })
    }
    output.running = !kernel.failure()
  } catch (error) {
    output.error = error.message
  } finally {
    if (kernel) output.cleanup = await kernel.stop()
    fixture.primary.disconnect(false)
    fixture.primary.shape({ delayMs: 0, jitterMs: 0 })
    await rm(dir, { recursive: true, force: true })
  }
  return output
}

async function collect(values) {
  const integer = (key, fallback, minimum, maximum) => {
    const value = Number(values[key] ?? fallback)
    if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new Error(`--${key}: expected an integer between ${minimum} and ${maximum}`)
    return value
  }
  const rounds = integer('rounds', 3, 1, 12)
  const oneWayMs = integer('delay-ms', 60, 1, 500)
  const jitterMs = integer('jitter-ms', 20, 0, oneWayMs)
  const workload = {
    path: 'kernel mixed HTTP CONNECT → HTTP outbound loopback relay → verified HTTP endpoint',
    impairment: 'TCP byte stream pacing and controlled connection interruption',
    rounds,
    rules: integer('rules', 20000, 1, 100000),
    payloadBytes: integer('payload-mib', 8, 1, 64) * megabyte,
    idleMs: integer('idle-ms', 500, 0, 60000),
    activityMs: integer('activity-ms', 800, 10, 86400 * seconds),
    resourceIntervalMs: integer('resource-interval-ms', 5000, 250, 60 * seconds),
    outageMs: integer('outage-ms', 300, 50, 5000),
    cycles: integer('cycles', 3, 1, 50),
    network: {
      normal: { delayMs: 0, jitterMs: 0 },
      delay: { delayMs: oneWayMs, jitterMs: 0 },
      jitter: { delayMs: oneWayMs, jitterMs },
    },
  }
  if (!values['rust-013'] || !values['rust-014']) throw new Error('collection needs --rust-013 and --rust-014 release executables')
  if (Boolean(values.candidate) !== Boolean(values.commit)) throw new Error('--candidate and --commit must be provided together')
  const releaseOrigin = values.origin?.trim()
  if (!releaseOrigin) throw new Error('--origin must identify how the Rust release executables were obtained')
  let candidate
  if (values.candidate) {
    const commit = await candidateHead()
    if (values.commit !== commit) throw new Error('--commit must match the measured candidate checkout')
    const version = await candidateKernelVersion(commit)
    const { platform, target, executable } = desktopBuildTarget()
    const builds = await loadCandidateBuilds(candidateBuildsPath(values['candidate-builds']), { commit, version, platforms: [platform] })
    const build = builds[platform]
    if (build.target !== target) throw new Error(`candidate build target ${build.target} does not match this runner (${target})`)
    const snapshot = await snapshotCandidate(values.candidate, build, executable)
    candidate = { ...snapshot, version, commit, target, source: build.source }
  }
  try {
    await collectLoopback(values, workload, releaseOrigin, candidate)
  } finally {
    await candidate?.close()
  }
}

async function collectLoopback(values, workload, releaseOrigin, candidate) {
  const engines = await identifyInputs({ rust013: values['rust-013'], rust014: values['rust-014'], mihomo: values.mihomo, candidate: candidate?.path, candidateVersion: candidate?.version })
  const fixture = await startFixture(workload.payloadBytes)
  workload.payloadSha256 = fixture.payloadSha256
  workload.rulesSha256 = digest(configText({ mixed: 0, controller: 0, upstream: 0, alternate: 0, secret: '', rules: workload.rules }))
  const report = {
    format: 'billow-loopback-benchmark-v2',
    at: new Date().toISOString(),
    platform: process.platform,
    arch: process.arch,
    host: { osRelease: release(), cpu: cpus()[0]?.model ?? null, logicalCpus: availableParallelism(), memoryBytes: totalmem(), node: process.version },
    workload,
    engines: engines.map(({ path, status, ...engine }) => ({
      ...engine,
      sourceRef: baselineBuilds[engine.id]?.sourceRef ?? candidate.commit,
      ...(engine.engine === 'rust' && { profile: 'release', origin: engine.id === 'candidate' ? candidate.source : releaseOrigin }),
      ...(engine.id === 'candidate' && { target: candidate.target }),
    })),
    samples: [],
    pending: [
      'wire-level RTT, loss, congestion, and reordering on actual network interfaces',
      'native system proxy and TUN/VPN, including UDP',
      'full application connect, node/profile changes, lock, suspend, and Wi-Fi/cellular recovery',
      'production subscriptions and provider churn with realistic long-run and background workloads',
      'physical iOS Network Extension Physical Footprint and system termination evidence',
    ],
  }
  try {
    for (let round = 0; round < workload.rounds; round += 1) {
      for (let index = 0; index < engines.length; index += 1) {
        const engine = engines[(index + round) % engines.length]
        console.error(`round ${round + 1}/${workload.rounds} ${engine.id}`)
        report.samples.push(await measureSample(engine, fixture, workload, round + 1))
      }
    }
  } finally {
    await fixture.close()
  }
  report.summary = summariseBaseline(report.samples)
  const content = `${JSON.stringify(report, null, 2)}\n`
  if (values.out) await writeAtomic(resolve(values.out), content)
  else process.stdout.write(content)
  if (report.samples.some((sample) => sample.error || !sample.running)) process.exitCode = 1
}

async function main(args) {
  const flags = Object.fromEntries(['rust-013', 'rust-014', 'mihomo', 'candidate', 'candidate-builds', 'commit', 'origin', 'out', 'rounds', 'rules', 'payload-mib', 'delay-ms', 'jitter-ms', 'idle-ms', 'activity-ms', 'resource-interval-ms', 'outage-ms', 'cycles', 'evidence'].map((key) => [key, { type: 'string' }]))
  const { values } = parseArgs({ args, options: { collect: { type: 'boolean' }, verify: { type: 'boolean' }, ...flags } })
  if (values.collect === values.verify) throw new Error('choose --collect or --verify')
  if (values.verify) {
    const result = await verifyDelivery(resolve(values.evidence ?? process.env.BILLOW_PERFORMANCE_EVIDENCE ?? defaultDelivery), { buildsPath: candidateBuildsPath(values['candidate-builds']) })
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    if (!result.ok) process.exitCode = 1
    return
  }
  await collect(values)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message)
    process.exitCode = 1
  })
}
