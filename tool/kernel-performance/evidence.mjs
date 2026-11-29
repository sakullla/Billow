import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, realpath } from 'node:fs/promises'
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const sha256 = (value) => createHash('sha256').update(value).digest('hex')
const run = promisify(execFile)
const repo = fileURLToPath(new URL('../../', import.meta.url))
const fullCommit = /^[0-9a-f]{40}$/
const fullSha256 = /^[0-9a-f]{64}$/
export const baselineBuilds = {
  'rust-0.1.3': { version: '0.1.3', sourceRef: '9e6337b51c077663af61f74ad37b5cd23a547efc' },
  'rust-0.1.4': { version: '0.1.4', sourceRef: '196ebc789e3960993abca243dbc94d1dfd8961cb' },
  mihomo: { version: 'v1.19.34', sourceRef: 'v1.19.34' },
}
const mihomoMobileRef = '0455d0d28c4526937380505153e65a843d8612e8'
const engineIds = [...Object.keys(baselineBuilds), 'candidate']

export async function candidateHead() {
  const { stdout } = await run('git', ['-C', repo, 'rev-parse', '--verify', 'HEAD^{commit}'], { timeout: 5000, windowsHide: true })
  const commit = stdout.trim()
  if (!fullCommit.test(commit)) throw new Error('Git checkout did not identify a candidate commit')
  return commit
}

export async function candidateKernelVersion(commit) {
  const { stdout } = await run('git', ['-C', repo, 'show', `${commit}:native-kernel/Cargo.toml`], { timeout: 5000, windowsHide: true })
  const workspacePackage = stdout.split(/^\s*\[/m).find((section) => section.startsWith('workspace.package]'))
  const version = /^version\s*=\s*"([^"]+)"\s*$/m.exec(workspacePackage ?? '')?.[1]
  if (!version) throw new Error('candidate Git commit does not identify its native kernel version')
  return version
}

export function statistics(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b)
  if (!sorted.length) return null
  const middle = Math.floor(sorted.length / 2)
  return {
    count: sorted.length,
    min: sorted[0],
    median: sorted.length % 2 === 1 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2,
    p95: sorted[Math.ceil(0.95 * sorted.length) - 1],
    max: sorted.at(-1),
    spread: sorted.at(-1) - sorted[0],
  }
}

// Keep counts alongside the timing distributions so errors and missing
// samples cannot turn into small, favorable numbers.
export function summariseBaseline(samples) {
  const byEngine = Object.groupBy(samples, (sample) => sample.engine)
  const engines = {}
  for (const [id, runs] of Object.entries(byEngine)) {
    const healthy = runs.filter((run) => run.running && !run.error)
    const result = {
      sampleCount: runs.length,
      completed: healthy.length,
      errors: runs.flatMap((run) => run.error ? [run.error] : []),
      startupMs: statistics(healthy.map((run) => run.startup.toUsableMs)),
      largeStartupMs: statistics(healthy.map((run) => run.largeStartup.toUsableMs)),
      idleRssBytes: statistics(healthy.map((run) => run.idle.rssBytes)),
      activeRssBytes: statistics(healthy.flatMap((run) => run.active.samples.map((sample) => sample.rssBytes))),
      peakRssBytes: statistics(healthy.map((run) => run.lifecycle.at(-1)?.after.peakRssBytes)),
      settledRssBytes: statistics(healthy.map((run) => run.settled.rssBytes)),
      activeCpuMs: statistics(healthy.map((run) => run.active.after.cpuMs - run.active.before.cpuMs)),
      activeCpuMsPerGiB: statistics(healthy.map((run) => (run.active.after.cpuMs - run.active.before.cpuMs) * (1024 ** 3) / run.active.deliveredBytes)),
      activeFailures: healthy.reduce((count, run) => count + run.active.failures, 0),
      resourceSampleErrors: healthy.flatMap((run) => [run.startup.process, run.largeStartup.process, run.idle, run.active.before, ...run.active.samples, run.active.after, run.settled, ...run.lifecycle.map((cycle) => cycle.after)].filter((process) => process.error).map((process) => process.error)),
      verifiedInterruptions: healthy.filter((run) => run.interruption.cut && !run.interruption.transfer.ok && !run.interruption.during?.ok && run.interruption.refusedConnections > 0 && run.interruption.after?.ok).length,
      outageRecoveryMs: statistics(healthy.map((run) => run.interruption.after?.ok ? run.interruption.after.waitMs : null)),
      switchingMs: statistics(healthy.flatMap((run) => run.lifecycle.map((cycle) => cycle.selection.firstRequest.ok && cycle.selection.expectedResponse ? cycle.selection.toUsableMs : null))),
      reloadMs: statistics(healthy.flatMap((run) => run.lifecycle.map((cycle) => cycle.reload.firstRequest.ok && cycle.reload.expectedResponse ? cycle.reload.toUsableMs : null))),
      failedReloadPreserved: healthy.reduce((count, run) => count + run.lifecycle.filter((cycle) => cycle.failedReload.expectedResponse && cycle.failedReload.firstRequest.ok).length, 0),
      conditions: {},
    }
    for (const label of ['normal', 'delay', 'jitter']) {
      const conditions = healthy.map((run) => run.network[label])
      result.conditions[label] = Object.fromEntries(['download', 'upload'].map((direction) => {
        const series = conditions.map((condition) => condition[direction])
        const transfers = series.filter((sample) => sample.transfer.ok).map((sample) => sample.transfer)
        const probes = series.flatMap((sample) => sample.probes.filter((probe) => probe.overlapped))
        return [direction, {
          throughputMbps: statistics(transfers.map((transfer) => transfer.effectiveMbps)),
          longestGapMs: statistics(transfers.map((transfer) => transfer.largestGapMs)),
          transferSuccess: { kind: 'verified payload', passed: transfers.length, total: series.length },
          concurrentProbeLatencyMs: statistics(probes.filter((probe) => probe.ok).map((probe) => probe.elapsedMs)),
          concurrentProbeSuccess: { kind: 'overlapped probes', passed: probes.filter((probe) => probe.ok).length, total: probes.length },
        }]
      }))
    }
    engines[id] = result
  }
  return { interpretation: 'Baseline min/max bracket the observed runs. Select candidate thresholds from repeated, comparable observations before measuring candidates.', engines }
}

const platformEntries = {
  windows: ['system-proxy', 'tun'],
  macos: ['system-proxy', 'tun'],
  linux: ['system-proxy', 'tun'],
  android: ['vpn'],
  ios: ['vpn'],
}

const networkChecks = {
  'normal.download-mbps': 'higher',
  'normal.upload-mbps': 'higher',
  'normal.short-p95-ms': 'lower',
  'high-rtt.download-mbps': 'higher',
  'high-rtt.upload-mbps': 'higher',
  'high-rtt.short-p95-ms': 'lower',
  'jitter.download-stall-ms': 'lower',
  'loss.transfer-success': 'higher',
  'interruption.recovery-ms': 'lower',
}

const resourceChecks = {
  'cold-start.peak-bytes': 'lower',
  'large-rules.peak-bytes': 'lower',
  'idle.memory-bytes': 'lower',
  'active.memory-bytes': 'lower',
  'active.cpu-ms': 'lower',
  'long-run.recovered-memory-growth-bytes': 'lower',
}

const operationChecks = {
  'connect.usable-ms': 'lower',
  'switch-node.usable-ms': 'lower',
  'switch-profile.usable-ms': 'lower',
  'resume.usable-ms': 'lower',
  'switch-network.usable-ms': 'lower',
  'daily.success': 'higher',
}

export function requiredChecks(platform) {
  return {
    ...Object.fromEntries(platformEntries[platform].flatMap((entry) => Object.entries(networkChecks).map(([metric, direction]) => [`${entry}.${metric}`, direction]))),
    ...resourceChecks,
    ...operationChecks,
  }
}

function compareValues(values, direction, goal, metric) {
  const successRate = metric.endsWith('.success') || metric.endsWith('-success')
  if (!engineIds.every((id) => Array.isArray(values?.[id]) && values[id].length >= 3 && values[id].every((value) => Number.isFinite(value) && value >= 0 && (!successRate || value <= 1)))) {
    return { error: successRate ? 'expected at least three observed success fractions between 0 and 1' : 'expected at least three nonnegative observations for each baseline and candidate' }
  }
  const baselines = Object.fromEntries(engineIds.map((id) => [id, statistics(values[id])]))
  const candidate = baselines.candidate.median
  const previous = [baselines['rust-0.1.3'], baselines['rust-0.1.4']]
  const threshold = direction === 'higher'
    ? Math.max(...previous.map((report) => goal === 'improve' ? report.max : report.min))
    : Math.min(...previous.map((report) => goal === 'improve' ? report.min : report.max))
  const passed = direction === 'higher'
    ? (goal === 'improve' ? candidate > threshold : candidate >= threshold)
    : (goal === 'improve' ? candidate < threshold : candidate <= threshold)
  return { candidate, threshold, passed }
}

function isText(value) {
  return typeof value === 'string' && Boolean(value.trim())
}

async function readObservationFile(root, ref) {
  if (!isText(ref?.path) || isAbsolute(ref.path) || !fullSha256.test(ref.sha256)) throw new Error('expected relative path and SHA256')
  const file = await realpath(resolve(root, ref.path))
  const name = relative(root, file)
  if (!name || isAbsolute(name) || name === '..' || name.startsWith(`..${sep}`)) throw new Error('evidence path lies outside its report directory')
  const bytes = await readFile(file)
  if (sha256(bytes) !== ref.sha256) throw new Error('evidence checksum differs')
  const raw = JSON.parse(bytes.toString('utf8'))
  if (raw?.format !== 'billow-performance-observations-v1') throw new Error('expected structured raw performance observations')
  return raw
}

function readEngineObservations(raw, { platform, commit, kernelVersion, required, footprints, captureIds }) {
  if (raw.platform !== platform) throw new Error(`raw platform ${raw.platform ?? '(missing)'} does not match ${platform}`)
  if (!isText(raw.environment)) throw new Error('raw device and environment identity is required')
  const engine = raw.engine
  const id = engine?.id
  if (!engineIds.includes(id) || !fullSha256.test(engine.sha256) || !isText(engine.version)) throw new Error('invalid raw engine identity')
  const mobile = platform === 'android' || platform === 'ios'
  const expected = id === 'candidate' ? { version: kernelVersion, sourceRef: commit } : baselineBuilds[id]
  const sourceRef = id === 'mihomo' && mobile ? mihomoMobileRef : expected.sourceRef
  if (engine.sourceRef !== sourceRef || engine.version !== expected.version) throw new Error(`${id}: raw engine version or source ref differs from the required build`)
  if (!Array.isArray(raw.observations) || !raw.observations.length) throw new Error('missing raw observations')

  const scopes = new Map()
  const stamps = new Map()
  for (const row of raw.observations) {
    const { scenario, round, captureId, capturedAt, workload, metrics } = row ?? {}
    if (!required.has(scenario) && !(id === 'candidate' && (scenario === 'failed-reload' || (platform === 'ios' && footprints.includes(scenario))))) {
      throw new Error(`${id}: unknown or inapplicable raw scenario ${scenario}`)
    }
    if (!Number.isSafeInteger(round) || round <= 0 || !isText(captureId) || !isText(capturedAt) || !Number.isFinite(Date.parse(capturedAt)) || !isText(workload) || !metrics || typeof metrics !== 'object' || Array.isArray(metrics)) {
      throw new Error(`${id}: ${scenario} must identify the observation, round, time, workload and measured fields`)
    }
    if (!scopes.has(scenario)) scopes.set(scenario, new Map())
    if (!stamps.has(scenario)) stamps.set(scenario, new Set())
    const timestamp = Date.parse(capturedAt)
    if (scopes.get(scenario).has(round) || captureIds.has(captureId) || stamps.get(scenario).has(timestamp)) throw new Error(`${id}: duplicate raw ${scenario} round or capture`)
    scopes.get(scenario).set(round, row)
    stamps.get(scenario).add(timestamp)
    captureIds.add(captureId)
  }
  return { ...engine, environment: raw.environment, scopes }
}

function pairedValues(engines, scenario, field) {
  const rows = engines.map((engine) => engine.scopes.get(scenario))
  const rounds = [...(rows[0]?.keys() ?? [])]
  if (rounds.length < 3 || rows.some((observations) => observations?.size !== rounds.length || rounds.some((round) => !observations.has(round)))) throw new Error('requires at least three matching, distinct rounds for all four builds')
  const compatible = rounds.every((round) => rows.every((observations) => observations.get(round).workload === rows[0].get(round).workload))
  if (!compatible) throw new Error('raw workloads differ between paired builds')
  return Object.fromEntries(engines.map((engine, index) => [engine.id, rounds.map((round) => rows[index].get(round).metrics[field])]))
}

function verifyRecovery(candidate, platform, errors) {
  const recovered = [...(candidate.scopes.get('long-run')?.values() ?? [])]
  const finiteNonnegative = (value) => Number.isFinite(value) && value >= 0
  for (const { round, metrics } of recovered) {
    if (!Number.isFinite(metrics['duration-hours']) || metrics['duration-hours'] <= 0 || metrics['expired-flows'] !== 0 || metrics['expired-queues'] !== 0 || metrics['unexpected-stops'] !== 0) {
      errors.push(`${platform}: long-run round ${round} lacks measured non-termination and resource recovery`)
    }
    if (!finiteNonnegative(metrics['idle-noise-bytes']) || !finiteNonnegative(metrics['recovered-memory-growth-bytes']) || metrics['recovered-memory-growth-bytes'] > metrics['idle-noise-bytes']) {
      errors.push(`${platform}: long-run round ${round} recovered idle memory exceeds measured idle variation`)
    }
  }
  const failedReloads = [...(candidate.scopes.get('failed-reload')?.values() ?? [])]
  if (failedReloads.length < 3 || failedReloads.some(({ metrics }) => !Number.isInteger(metrics.status) || metrics.status < 400 || metrics.status >= 600 || !isText(metrics['before-exit']) || metrics['before-exit'] !== metrics['after-exit'] || metrics['after-request-verified'] !== true)) {
    errors.push(`${platform}: requires three distinct failed reloads with the original observed exit still usable`)
  }
}

const footprintScenarios = ['startup', 'locked-idle', 'concurrent-forwarding', 'reload', 'network-switch', 'repeated-recovery'].map((name) => `physical-footprint.${name}`)

function verifyFootprint(candidate, errors) {
  const devices = new Set()
  for (const scenario of footprintScenarios) {
    const captured = [...(candidate.scopes.get(scenario)?.values() ?? [])]
    if (!captured.length || captured.some(({ metrics }) => !isText(metrics['physical-device']) || metrics.instrument !== 'Physical Footprint' || metrics['termination-count'] !== 0 || !Number.isFinite(metrics['peak-bytes']) || metrics['peak-bytes'] <= 0 || metrics['peak-bytes'] > 40_000_000)) {
      errors.push(`ios: ${scenario} requires candidate physical device measurements within 40,000,000 bytes and no system termination`)
    }
    for (const { metrics } of captured) devices.add(metrics['physical-device'])
  }
  if (devices.size !== 1) errors.push('ios: use the same physical device for all footprint scenarios')
}

export async function verifyDelivery(path) {
  const errors = []
  let report
  try {
    report = JSON.parse(await readFile(path, 'utf8'))
  } catch (error) {
    return { ok: false, errors: [`cannot read performance delivery evidence ${path}: ${error.message}`] }
  }
  if (report?.format !== 'billow-performance-delivery-v2' || !fullCommit.test(report.commit)) {
    return { ok: false, errors: ['delivery evidence format and full candidate commit are required'] }
  }
  let kernelVersion
  try {
    const head = await candidateHead()
    if (report.commit !== head) return { ok: false, errors: [`delivery evidence is for ${report.commit}, checked-out candidate is ${head}`] }
    kernelVersion = await candidateKernelVersion(head)
  } catch (error) {
    return { ok: false, errors: [`cannot verify the checked-out candidate: ${error.message}`] }
  }
  const root = await realpath(dirname(path))
  const captureIds = new Set()
  for (const platform of Object.keys(platformEntries)) {
    const evidence = report.platforms?.[platform]
    if (!Array.isArray(evidence?.sources) || evidence.sources.length !== engineIds.length) {
      errors.push(`${platform}: one raw observation file for each of the four builds is required`)
      continue
    }
    const checks = Object.entries(requiredChecks(platform)).map(([metric, direction]) => {
      const boundary = metric.lastIndexOf('.')
      return { metric, direction, scenario: metric.slice(0, boundary), field: metric.slice(boundary + 1) }
    })
    const required = new Set(checks.map(({ scenario }) => scenario))
    const loaded = []
    for (const ref of evidence.sources) {
      try {
        const raw = await readObservationFile(root, ref)
        loaded.push(readEngineObservations(raw, { platform, commit: report.commit, kernelVersion, required, footprints: footprintScenarios, captureIds }))
      } catch (error) {
        errors.push(`${platform}: ${ref?.path ?? 'reference'}: ${error.message}`)
      }
    }
    if (loaded.length !== engineIds.length) continue
    if (new Set(loaded.map((engine) => engine.id)).size !== engineIds.length || new Set(loaded.map((engine) => engine.sha256)).size !== engineIds.length) {
      errors.push(`${platform}: need four distinct engine identities and binary hashes`)
      continue
    }
    if (new Set(loaded.map((engine) => engine.environment)).size !== 1) {
      errors.push(`${platform}: raw builds were not measured in the same environment`)
      continue
    }
    const improved = new Set()
    for (const { metric, direction, scenario, field } of checks) {
      const goal = evidence.goals?.[metric]
      if (!['maintain', 'improve'].includes(goal)) {
        errors.push(`${platform}: missing comparison goal for ${metric}`)
        continue
      }
      try {
        const values = pairedValues(loaded, scenario, field)
        const comparison = compareValues(values, direction, goal, metric)
        if (comparison.error) errors.push(`${platform}: ${metric}: ${comparison.error}`)
        else if (!comparison.passed) errors.push(`${platform}: ${metric} candidate median ${comparison.candidate} did not meet ${goal} envelope ${comparison.threshold}`)
        else if (goal === 'improve') improved.add(metric)
      } catch (error) {
        errors.push(`${platform}: ${metric}: ${error.message}`)
      }
    }
    for (const entry of platformEntries[platform]) {
      if (!improved.has(`${entry}.high-rtt.download-mbps`) && !improved.has(`${entry}.high-rtt.upload-mbps`)) errors.push(`${platform}: ${entry} requires measured high-RTT throughput improvement`)
      if (![`${entry}.jitter.download-stall-ms`, `${entry}.loss.transfer-success`, `${entry}.interruption.recovery-ms`].some((key) => improved.has(key))) errors.push(`${platform}: ${entry} requires measured stability improvement`)
    }
    if (!Object.keys(resourceChecks).some((key) => improved.has(key))) errors.push(`${platform}: requires measured resource improvement`)
    if (!Object.keys(operationChecks).filter((key) => key.endsWith('.usable-ms')).some((key) => improved.has(key))) errors.push(`${platform}: requires measured daily latency improvement`)
    const candidate = loaded.find((engine) => engine.id === 'candidate')
    verifyRecovery(candidate, platform, errors)
    if (platform === 'ios') verifyFootprint(candidate, errors)
  }
  return { ok: errors.length === 0, commit: report.commit, errors }
}
