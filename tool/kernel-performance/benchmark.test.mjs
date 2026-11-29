import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { configText, measureDirection, overlapsPayload } from './benchmark.mjs'
import { baselineBuilds, candidateHead, candidateKernelVersion, requiredChecks, statistics, verifyDelivery } from './evidence.mjs'
import { requestThrough, startFixture } from './loopback.mjs'

test('verifies upload and download payloads and the selected exit', async (t) => {
  const fixture = await startFixture(1024 * 1024)
  t.after(() => fixture.close())
  const download = await requestThrough(fixture.primary.port, fixture, { kind: 'download' })
  assert.equal(download.ok, true, download.error)
  assert.equal(download.deliveredBytes, fixture.payload.length)
  const upload = await requestThrough(fixture.alternate.port, fixture, { kind: 'upload', wantedExit: 'alternate' })
  assert.equal(upload.ok, true, upload.error)
  assert.equal(upload.deliveredBytes, fixture.payload.length)
  const wrongExit = await requestThrough(fixture.alternate.port, fixture)
  assert.equal(wrongExit.ok, false)
  assert.match(wrongExit.error, /expected primary exit/)
})

test('delays data on the outbound peer, interrupts an in-flight transfer and restores new requests', async (t) => {
  const fixture = await startFixture(4 * 1024 * 1024)
  t.after(() => fixture.close())
  fixture.primary.shape({ delayMs: 25, jitterMs: 3 })
  const probe = await requestThrough(fixture.primary.port, fixture)
  assert.equal(probe.ok, true, probe.error)
  assert.ok(probe.firstByteMs >= 80, probe.firstByteMs)
  const interrupted = await requestThrough(fixture.primary.port, fixture, {
    kind: 'download',
    onFirstByte: () => fixture.primary.disconnect(true),
  })
  assert.equal(interrupted.ok, false)
  assert.ok(interrupted.deliveredBytes > 0)
  assert.ok(interrupted.deliveredBytes < fixture.payload.length)
  const during = await requestThrough(fixture.primary.port, fixture)
  assert.equal(during.ok, false)
  assert.equal(fixture.primary.counters.refused, 1)
  fixture.primary.disconnect(false)
  const restored = await requestThrough(fixture.primary.port, fixture)
  assert.equal(restored.ok, true, restored.error)
})

test('upload timing measures received payload rather than the short acknowledgement', async (t) => {
  const fixture = await startFixture(8 * 1024 * 1024)
  t.after(() => fixture.close())
  fixture.primary.shape({ delayMs: 30, jitterMs: 10 })
  const { transfer, probes } = await measureDirection(fixture.primary.port, fixture, 'upload')
  assert.equal(transfer.ok, true, transfer.error)
  assert.equal(transfer.deliveredBytes, fixture.payload.length)
  assert.ok(transfer.payloadWindow.chunks > 1)
  assert.ok(transfer.largestGapMs > 0)
  assert.ok(transfer.payloadWindow.endMs < transfer.startedMs + transfer.responseFirstByteMs)
  assert.ok(probes.some((probe) => probe.overlapped))
  assert.ok(probes[0].startedMs >= transfer.payloadWindow.startMs)
})

test('counts short requests only when their interval intersects the payload window', () => {
  const transfer = { finishedMs: 150, payloadWindow: { startMs: 50, endMs: 100 } }
  assert.equal(overlapsPayload({ startedMs: 15, finishedMs: 30 }, transfer), false)
  assert.equal(overlapsPayload({ startedMs: 25, finishedMs: 50 }, transfer), false)
  assert.equal(overlapsPayload({ startedMs: 110, finishedMs: 140 }, transfer), false)
  assert.equal(overlapsPayload({ startedMs: 100, finishedMs: 125 }, transfer), false)
  assert.equal(overlapsPayload({ startedMs: 30, finishedMs: 80 }, transfer), true)
  assert.equal(overlapsPayload({ startedMs: 75, finishedMs: 110 }, transfer), true)
  assert.equal(overlapsPayload({ startedMs: 25, finishedMs: 80 }, { payloadWindow: { startMs: 50, endMs: 50 } }), false)
  assert.equal(overlapsPayload({ startedMs: 25, finishedMs: 80 }, { payloadWindow: null }), false)
})

test('generates isolated mixed and controller endpoints and a reproducible large rule workload', () => {
  const options = { mixed: 1234, controller: 1235, upstream: 1236, alternate: 1237, secret: 'test', rules: 3 }
  const config = configText(options)
  assert.match(config, /mixed-port: 1234/)
  assert.match(config, /external-controller: 127\.0\.0\.1:1235/)
  assert.equal(config.match(/^  - DOMAIN,/gm).length, 3)
  assert.match(config, /MATCH,benchmark/)
  assert.match(configText({ ...options, selection: 'primary' }), /MATCH,primary/)
})

test('statistics leave missing values out and retain measured zero', () => {
  assert.deepEqual(statistics([null, 4, 2, 0]), { count: 3, min: 0, median: 2, p95: 4, max: 4, spread: 4 })
  assert.equal(statistics([null, NaN]), null)
})

async function deliveryFixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'billow-performance-test-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const hash = (value) => createHash('sha256').update(value).digest('hex')
  const commit = await candidateHead()
  const kernelVersion = await candidateKernelVersion(commit)
  const path = join(directory, 'delivery.json')
  const manifest = { format: 'billow-performance-delivery-v2', commit, platforms: {} }
  const rawFiles = {}
  async function saveRaw(platform, id, raw) {
    const file = `${platform}-${id}.json`
    const content = typeof raw === 'string' ? raw : JSON.stringify(raw)
    await writeFile(join(directory, file), content)
    return { path: file, sha256: hash(content) }
  }
  for (const platform of ['windows', 'macos', 'linux', 'android', 'ios']) {
    const checks = requiredChecks(platform)
    rawFiles[platform] = {}
    const sources = []
    for (const id of [...Object.keys(baselineBuilds), 'candidate']) {
      const scopes = {}
      for (const [metric, direction] of Object.entries(checks)) {
        const boundary = metric.lastIndexOf('.')
        const scenario = metric.slice(0, boundary)
        const field = metric.slice(boundary + 1)
        const rate = /[.-]success$/.test(metric)
        const baseline = rate ? [0.6, 0.7, 0.8] : [3, 4, 5]
        const candidate = rate ? [0.9, 0.95, 1] : direction === 'lower' ? [1, 2, 2] : [6, 7, 8]
        scopes[scenario] ??= [{}, {}, {}]
        for (let index = 0; index < 3; index += 1) scopes[scenario][index][field] = (id === 'candidate' ? candidate : baseline)[index]
      }
      if (id === 'candidate') {
        for (const metrics of scopes['long-run']) Object.assign(metrics, { 'duration-hours': 2, 'expired-flows': 0, 'expired-queues': 0, 'unexpected-stops': 0, 'idle-noise-bytes': 2 })
        scopes['failed-reload'] = Array.from({ length: 3 }, () => ({ status: 400, 'before-exit': 'alpha', 'after-exit': 'alpha', 'after-request-verified': true }))
        if (platform === 'ios') {
          for (const name of ['startup', 'locked-idle', 'concurrent-forwarding', 'reload', 'network-switch', 'repeated-recovery']) {
            scopes[`physical-footprint.${name}`] = [{ 'physical-device': 'test device', instrument: 'Physical Footprint', 'termination-count': 0, 'peak-bytes': 40_000_000 }]
          }
        }
      }
      const expected = baselineBuilds[id] ?? { version: kernelVersion, sourceRef: commit }
      const mobile = platform === 'ios' || platform === 'android'
      const raw = {
        format: 'billow-performance-observations-v1',
        platform,
        environment: `test fixture ${platform}`,
        engine: {
          ...expected,
          id,
          sourceRef: id === 'mihomo' && mobile ? '0455d0d28c4526937380505153e65a843d8612e8' : expected.sourceRef,
          sha256: hash(`${platform}-${id}`),
        },
        observations: Object.entries(scopes).flatMap(([scenario, rounds]) => rounds.map((metrics, index) => ({
          scenario,
          round: index + 1,
          capturedAt: new Date(Date.UTC(2026, 10, 29, 3, 0, index)).toISOString(),
          captureId: `${platform}-${id}-${scenario}-${index}`, workload: scenario, metrics,
        }))),
      }
      const index = sources.length
      sources.push(await saveRaw(platform, id, raw))
      rawFiles[platform][id] = { raw, index }
    }
    manifest.platforms[platform] = { goals: Object.fromEntries(Object.keys(checks).map((metric) => [metric, 'improve'])), sources }
  }
  function verify() {
    return writeFile(path, JSON.stringify(manifest)).then(() => verifyDelivery(path))
  }
  async function edit(platform, id, change) {
    const { raw, index } = rawFiles[platform][id]
    const edited = structuredClone(raw)
    const content = change(edited) ?? edited
    manifest.platforms[platform].sources[index] = await saveRaw(platform, id, content)
  }
  return { manifest, verify, edit, rawFiles, commit }
}

test('derives comparisons, recovery and footprint from hashed per-engine raw observations', async (t) => {
  const fixture = await deliveryFixture(t)
  assert.deepEqual(await fixture.verify(), { ok: true, commit: fixture.commit, errors: [] })
  const { manifest } = fixture
  // A forged delivery summary cannot override the observations used for comparison.
  manifest.platforms.windows.checks = { 'tun.high-rtt.download-mbps': { values: { candidate: [20, 20, 20] } } }
  await fixture.edit('windows', 'candidate', (raw) => {
    for (const row of raw.observations.filter(({ scenario }) => scenario === 'tun.high-rtt')) row.metrics['download-mbps'] = 5
  })
  await fixture.edit('ios', 'candidate', (raw) => {
    raw.observations.find(({ scenario }) => scenario === 'physical-footprint.reload').metrics['peak-bytes'] = 40_000_001
  })
  await fixture.edit('macos', 'candidate', (raw) => {
    raw.observations.find(({ scenario, round }) => scenario === 'long-run' && round === 2).metrics['idle-noise-bytes'] = 1
  })
  manifest.platforms.linux.sources[0].sha256 = '0'.repeat(64)
  delete manifest.platforms.android
  const invalid = await fixture.verify()
  assert.equal(invalid.ok, false)
  assert.match(invalid.errors.join('\n'), /windows: tun\.high-rtt\.download-mbps/)
  assert.match(invalid.errors.join('\n'), /linux: linux-rust-0\.1\.3\.json: evidence checksum differs/)
  assert.match(invalid.errors.join('\n'), /macos: long-run round 2 recovered idle memory exceeds measured idle variation/)
  assert.match(invalid.errors.join('\n'), /android: one raw observation file/)
  assert.match(invalid.errors.join('\n'), /ios: physical-footprint\.reload requires candidate physical device/)
})

test('rejects stale candidate identities, cross-platform sources, mismatched workloads and duplicated rounds', async (t) => {
  const fixture = await deliveryFixture(t)
  const stale = (fixture.commit[0] === '1' ? '2' : '1').repeat(40)
  fixture.manifest.commit = stale
  assert.match((await fixture.verify()).errors.join('\n'), /checked-out candidate/)
  fixture.manifest.commit = fixture.commit
  await fixture.edit('windows', 'candidate', (raw) => { raw.engine.sourceRef = stale })
  await fixture.edit('macos', 'candidate', (raw) => {
    raw.engine.sha256 = fixture.rawFiles.macos['rust-0.1.4'].raw.engine.sha256
  })
  await fixture.edit('linux', 'candidate', (raw) => {
    raw.observations.find(({ scenario, round }) => scenario === 'tun.high-rtt' && round === 2).workload = 'different RTT'
  })
  await fixture.edit('android', 'candidate', (raw) => {
    const rounds = raw.observations.filter(({ scenario }) => scenario === 'vpn.high-rtt')
    rounds[1].captureId = rounds[0].captureId
  })
  fixture.manifest.platforms.ios.sources[0] = fixture.manifest.platforms.android.sources[0]
  const invalid = await fixture.verify()
  assert.equal(invalid.ok, false)
  assert.match(invalid.errors.join('\n'), /windows: .* candidate: raw engine version or source ref/)
  assert.match(invalid.errors.join('\n'), /macos: need four distinct engine identities and binary hashes/)
  assert.match(invalid.errors.join('\n'), /linux: tun\.high-rtt\.download-mbps: raw workloads differ/)
  assert.match(invalid.errors.join('\n'), /android: .* duplicate raw vpn\.high-rtt round or capture/)
  assert.match(invalid.errors.join('\n'), /ios: .* raw platform android does not match ios/)
})

test('valid source hashes cannot make placeholders or unpaired rounds count as evidence', async (t) => {
  const fixture = await deliveryFixture(t)
  await fixture.edit('windows', 'candidate', () => 'a checksum only proves this placeholder exists')
  await fixture.edit('linux', 'candidate', (raw) => {
    raw.observations.find(({ scenario, round }) => scenario === 'tun.high-rtt' && round === 2).round = 4
  })
  await fixture.edit('android', 'candidate', (raw) => { raw.engine.version = 'unrelated kernel version' })
  const invalid = await fixture.verify()
  assert.equal(invalid.ok, false)
  assert.match(invalid.errors.join('\n'), /windows: windows-candidate\.json:/)
  assert.match(invalid.errors.join('\n'), /linux: tun\.high-rtt\.download-mbps: requires at least three matching, distinct rounds/)
  assert.match(invalid.errors.join('\n'), /android: .* candidate: raw engine version or source ref/)
})
