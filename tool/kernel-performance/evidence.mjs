import { createHash } from 'node:crypto'
import { readFile, realpath } from 'node:fs/promises'
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path'

const sha256 = (value) => createHash('sha256').update(value).digest('hex')
const baselineVersions = { 'rust-0.1.3': '0.1.3', 'rust-0.1.4': '0.1.4', mihomo: 'v1.19.34' }
const engineIds = [...Object.keys(baselineVersions), 'candidate']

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

async function validateReferences(root, references, label, errors) {
  if (!Array.isArray(references) || references.length === 0) {
    errors.push(`${label}: evidence references are required`)
    return
  }
  for (const ref of references) {
    try {
      if (typeof ref?.path !== 'string' || isAbsolute(ref.path) || !/^[0-9a-f]{64}$/.test(ref.sha256)) throw new Error('expected relative path and SHA256')
      const file = await realpath(resolve(root, ref.path))
      const name = relative(root, file)
      if (!name || isAbsolute(name) || name === '..' || name.startsWith(`..${sep}`)) throw new Error('evidence path lies outside its report directory')
      if (sha256(await readFile(file)) !== ref.sha256) throw new Error('evidence checksum differs')
    } catch (error) {
      errors.push(`${label}: ${ref?.path ?? 'reference'}: ${error.message}`)
    }
  }
}

export async function verifyDelivery(path) {
  const errors = []
  let report
  try {
    report = JSON.parse(await readFile(path, 'utf8'))
  } catch (error) {
    return { ok: false, errors: [`cannot read performance delivery evidence ${path}: ${error.message}`] }
  }
  if (report?.format !== 'billow-performance-delivery-v1' || !/^[0-9a-f]{40}$/.test(report.commit)) {
    return { ok: false, errors: ['delivery evidence format and full candidate commit are required'] }
  }
  const root = await realpath(dirname(path))
  for (const platform of Object.keys(platformEntries)) {
    const evidence = report.platforms?.[platform]
    if (!evidence || !evidence.environment?.trim?.()) {
      errors.push(`${platform}: platform/device, network setup, and matched workload evidence are required`)
      continue
    }
    for (const id of engineIds) {
      const engine = evidence.engines?.[id]
      if (!/^[0-9a-f]{64}$/.test(engine?.sha256) || !engine.version?.trim?.() || (baselineVersions[id] && engine.version !== baselineVersions[id]) || (id === 'candidate' && engine.commit !== report.commit)) {
        errors.push(`${platform}: invalid ${id} build identity`)
      }
    }
    await validateReferences(root, evidence.sources, platform, errors)
    const improved = new Set()
    for (const [metric, direction] of Object.entries(requiredChecks(platform))) {
      const check = evidence.checks?.[metric]
      if (!check || !['maintain', 'improve'].includes(check.goal)) {
        errors.push(`${platform}: missing candidate check or comparison goal for ${metric}`)
        continue
      }
      const comparison = compareValues(check.values, direction, check.goal, metric)
      if (comparison.error) errors.push(`${platform}: ${metric}: ${comparison.error}`)
      else if (!comparison.passed) errors.push(`${platform}: ${metric} candidate median ${comparison.candidate} did not meet ${check.goal} envelope ${comparison.threshold}`)
      else if (check.goal === 'improve') improved.add(metric)
    }
    for (const entry of platformEntries[platform]) {
      if (!improved.has(`${entry}.high-rtt.download-mbps`) && !improved.has(`${entry}.high-rtt.upload-mbps`)) errors.push(`${platform}: ${entry} requires measured high-RTT throughput improvement`)
      if (![`${entry}.jitter.download-stall-ms`, `${entry}.loss.transfer-success`, `${entry}.interruption.recovery-ms`].some((key) => improved.has(key))) errors.push(`${platform}: ${entry} requires measured stability improvement`)
    }
    if (!Object.keys(resourceChecks).some((key) => improved.has(key))) errors.push(`${platform}: requires measured resource improvement`)
    if (!Object.keys(operationChecks).filter((key) => key.endsWith('.usable-ms')).some((key) => improved.has(key))) errors.push(`${platform}: requires measured daily latency improvement`)
    const recovery = evidence.recovery
    if (recovery?.expiredFlows !== 0 || recovery?.expiredQueues !== 0 || recovery?.unexpectedStops !== 0 || !Number.isFinite(recovery?.durationHours) || recovery.durationHours <= 0 || recovery?.failedReloadPreserved !== true) {
      errors.push(`${platform}: requires measured long-run recovery and failed-reload preservation evidence`)
    }
    const recoveredGrowth = evidence.checks?.['long-run.recovered-memory-growth-bytes']?.values?.candidate
    if (!Number.isFinite(recovery?.idleNoiseBytes) || recovery.idleNoiseBytes < 0 || !Array.isArray(recoveredGrowth) || recoveredGrowth.some((bytes) => bytes > recovery.idleNoiseBytes)) {
      errors.push(`${platform}: recovered idle memory growth must be within the measured idle variation`)
    }
  }
  const ios = report.platforms?.ios?.physicalFootprint
  const scenarios = ['startup', 'locked-idle', 'concurrent-forwarding', 'reload', 'network-switch', 'repeated-recovery']
  if (!ios?.physicalDevice?.trim?.() || ios?.instrument !== 'Physical Footprint' || ios?.terminationCount !== 0 || scenarios.some((key) => !Number.isFinite(ios?.peaks?.[key]) || ios.peaks[key] <= 0 || ios.peaks[key] > 40_000_000)) {
    errors.push('ios: all six physical device Network Extension peaks must be within 40,000,000 bytes with no system termination')
  }
  return { ok: errors.length === 0, commit: report.commit, errors }
}
