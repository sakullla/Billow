import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { configText } from './benchmark.mjs'
import { requiredChecks, statistics, verifyDelivery } from './evidence.mjs'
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

test('delivery verification checks platform coverage, repeated results, source hashes and iOS footprint limits', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'billow-performance-test-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const source = 'controlled fixture evidence\n'
  const sha256 = createHash('sha256').update(source).digest('hex')
  const commit = '1'.repeat(40)
  const path = join(directory, 'delivery.json')
  await writeFile(join(directory, 'raw.txt'), source)
  const engines = {
    'rust-0.1.3': { sha256, version: '0.1.3' },
    'rust-0.1.4': { sha256, version: '0.1.4' },
    mihomo: { sha256, version: 'v1.19.34' },
    candidate: { sha256, version: '0.1.4', commit },
  }
  const report = { format: 'billow-performance-delivery-v1', commit, platforms: {} }
  for (const platform of ['windows', 'macos', 'linux', 'android', 'ios']) {
    const checks = Object.fromEntries(Object.entries(requiredChecks(platform)).map(([metric, direction]) => {
      const rate = /[.-]success$/.test(metric)
      const baseline = rate ? [0.6, 0.7, 0.8] : [3, 4, 5]
      const candidate = rate ? [0.9, 0.95, 1] : direction === 'lower' ? [1, 2, 2] : [6, 7, 8]
      return [metric, { goal: 'improve', values: { 'rust-0.1.3': baseline, 'rust-0.1.4': baseline, mihomo: baseline, candidate } }]
    }))
    report.platforms[platform] = {
      environment: 'test fixture',
      engines,
      checks,
      sources: [{ path: 'raw.txt', sha256 }],
      recovery: { expiredFlows: 0, expiredQueues: 0, unexpectedStops: 0, durationHours: 2, idleNoiseBytes: 2, failedReloadPreserved: true },
    }
  }
  report.platforms.ios.physicalFootprint = {
    physicalDevice: 'test device',
    instrument: 'Physical Footprint',
    terminationCount: 0,
    peaks: { startup: 40_000_000, 'locked-idle': 30_000_000, 'concurrent-forwarding': 38_000_000, reload: 36_000_000, 'network-switch': 34_000_000, 'repeated-recovery': 34_000_000 },
  }
  await writeFile(path, JSON.stringify(report))
  assert.deepEqual(await verifyDelivery(path), { ok: true, commit, errors: [] })

  report.platforms.ios.physicalFootprint.peaks.reload = 40_000_001
  report.platforms.windows.checks['tun.high-rtt.download-mbps'].values.candidate = [5, 5, 5]
  report.platforms.linux.sources[0].sha256 = '0'.repeat(64)
  report.platforms.macos.recovery.idleNoiseBytes = 1
  delete report.platforms.android
  await writeFile(path, JSON.stringify(report))
  const invalid = await verifyDelivery(path)
  assert.equal(invalid.ok, false)
  assert.match(invalid.errors.join('\n'), /windows: tun\.high-rtt\.download-mbps/)
  assert.match(invalid.errors.join('\n'), /linux: raw\.txt: evidence checksum differs/)
  assert.match(invalid.errors.join('\n'), /macos: recovered idle memory growth/)
  assert.match(invalid.errors.join('\n'), /android: platform\/device/)
  assert.match(invalid.errors.join('\n'), /ios: all six physical device/)
})
