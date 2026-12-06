import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, rmdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { readInventory, verifyRecords } from './parity-matrix.mjs'
import { cargoBuildArgs } from './parity-evidence.mjs'
import { sha256 } from './manifest.mjs'
import { loadFixture } from './fixture.mjs'

const commit = 'a'.repeat(40)
const sourceTree = 'b'.repeat(40)
const kernelVersion = '0.1.4'
const candidate = { commit, sourceTree, kernelVersion }

test('inventory includes group-specific options, defaults and failure boundaries', async () => {
  const inventory = await readInventory()
  assert.deepEqual(Object.keys(inventory.platforms).sort(), ['android', 'ios', 'linux', 'macos', 'windows'])
  const rows = new Map(inventory.entries.map((item) => [item.id, item]))
  assert.equal(rows.size, inventory.entries.length)
  assert.equal(rows.get('configFields/mode').referenceDefault.expression, 'T.Rule')
  assert.equal(rows.get('configFields/dns/fallback-filter/geoip-code').referenceDefault.expression, '"CN"')
  assert.match(rows.get('groups/url-test/tolerance').source, /outboundgroup\/urltest\.go:/)
  assert.match(rows.get('groups/select/default-selected').source, /outboundgroup\/selector\.go:/)
  const strategy = rows.get('groups/load-balance/strategy')
  assert.match(strategy.source, /outboundgroup\/loadbalance\.go:/)
  assert.deepEqual(strategy.referenceDefault, { expression: '"consistent-hashing"', source: 'adapter/outboundgroup/loadbalance.go:295' })
  assert.deepEqual(strategy.cases, ['default', 'behavior', 'invalid-value-rejection'])
  assert.ok(rows.get('groups/load-balance/hash-key').cases.includes('invalid-value-rejection'))
  assert.deepEqual(rows.get('groups/url-test/lazy').cases, ['default', 'behavior'])
  assert.equal(rows.get('groups/url-test/lazy').referenceDefault.expression, 'true')
  assert.equal(rows.get('groups/select/empty-fallback').referenceDefault.expression, '"COMPATIBLE"')
  assert.ok(rows.get('groups/fallback').cases.includes('filtered-empty-fallback'))
  assert.ok(rows.get('groups/select').cases.includes('invalid-member-rejection'))
  assert.deepEqual(rows.get('groups/relay').cases, ['removed-type-rejection'])
  assert.equal(rows.get('controller/POST /configs/geo').source, 'hub/route/configs.go:30')
  assert.deepEqual(rows.get('host/ios-packet-tunnel').applicability.platforms, ['ios'])
  assert.ok(inventory.entries.some((item) => item.id.startsWith('unmapped/')))
})

test('direct is attributed to the real constructor and routing marks have platform-specific behavior', async () => {
  const inventory = await readInventory()
  const rows = new Map(inventory.entries.map((item) => [item.id, item]))
  assert.match(rows.get('proxies/direct').source, /^adapter\/parser\.go:/)
  assert.deepEqual(rows.get('proxies/direct').applicability.platforms.sort(), ['android', 'ios', 'linux', 'macos', 'windows'])
  for (const id of ['proxies/direct/routing-mark', 'proxies/socks5/routing-mark', 'configFields/routing-mark']) {
    const row = rows.get(id)
    assert.deepEqual(row.platformCases.windows, ['accepted-no-effect'])
    assert.deepEqual(row.platformCases.ios, ['accepted-no-effect'])
    assert.ok(row.platformCases.linux.includes('applies-socket-mark'))
    assert.ok(row.platformCases.linux.includes('rejected-without-permission'))
    assert.match(row.referencePlatformBehavior.nonLinuxNoEffect[0], /^component\/dialer\/mark_nonlinux\.go:/)
  }
  assert.match(rows.get('listeners/mixed/routing-mark').referencePlatformBehavior.nonLinuxNoEffect[1], /^common\/sockopt\/mark_other\.go:5$/)
})

test('DNS, REJECT and REMATCH accept the mark without applying it to an outbound socket on any platform', async () => {
  const inventory = await readInventory()
  const cases = {
    reject: { storedInBase: false, lines: [47, 29, 37] },
    dns: { storedInBase: true, lines: [156, 28, 110] },
    rematch: { storedInBase: false, lines: [42, 25, 30] },
  }
  for (const [proxy, { storedInBase, lines }] of Object.entries(cases)) {
    const row = inventory.entries.find((item) => item.id === `proxies/${proxy}/routing-mark`)
    assert.deepEqual(row.applicability.platforms, Object.keys(inventory.platforms))
    assert.deepEqual(row.cases, ['accepted-no-effect'])
    assert.equal(row.platformCases, undefined)
    assert.deepEqual(row.referencePlatformBehavior, {
      noProxySocketMark: lines.map((line) => `adapter/outbound/${proxy}.go:${line}`),
      storedInBase,
    })
  }
})

function elfImage(marker) {
  const bytes = Buffer.alloc(80, marker)
  Buffer.from('7f454c460201', 'hex').copy(bytes)
  bytes.writeUInt16LE(62, 18)
  return bytes
}

async function fixtureEvidence(t) {
  const root = await mkdtemp(join(tmpdir(), 'billow-parity-'))
  const paths = new Set()
  const store = async (path, bytes) => {
    paths.add(path)
    await writeFile(join(root, path), bytes)
    return { path, sha256: sha256(bytes) }
  }
  const json = (path, value) => store(path, `${JSON.stringify(value)}\n`)
  t.after(async () => {
    for (const path of paths) await rm(join(root, path), { force: true })
    await rmdir(root)
  })
  const asset = 'mihomo-linux-amd64-v1.19.34.gz'
  const mihomo = elfImage(1)
  const rust = elfImage(2)
  const binary = await store('billow-kernel', rust)
  const archive = await store(asset, gzipSync(mihomo))
  const target = 'x86_64-unknown-linux-gnu'
  const output = `/build/${target}/release/billow-kernel`
  const compiled = [
    { reason: 'compiler-artifact', executable: output, manifest_path: '/source/native-kernel/crates/billow-kernel-cli/Cargo.toml', target: { name: 'billow-kernel', kind: ['bin'] }, features: ['desktop-tun'], fresh: false, profile: { opt_level: '3' } },
    { reason: 'build-finished', success: true },
  ]
  const transcript = await store('cargo.jsonl', `${compiled.map((event) => JSON.stringify(event)).join('\n')}\n`)
  const receipt = { format: 'kernel-parity-cargo-build', version: 1, target, ...candidate,
    argv: ['cargo', ...cargoBuildArgs(target)], output, binarySha256: binary.sha256, transcript }
  const fixturePath = 'direct-echo.yaml'
  await store(fixturePath, await readFile(new URL('./fixtures/direct-echo.yaml', import.meta.url)))
  const fixture = await loadFixture(join(root, fixturePath))
  const marker = 'billowt1-a-13572468.probe.invalid'
  const observation = (engine) => ({
    role: 'kernel', engine, status: 'built', markers: { a: marker },
    run: { configAccepted: true, flow: { ...fixture.expect.flow,
      steps: [{ step: 'a', category: 'reached-echo', marker, responseStatus: 200,
        responseBody: { marker, receivedBytes: 92, path: '/probe' }, receipt: { value: marker, path: '/probe', method: 'GET', bodyBytes: 92 } }] } },
  })
  const report = {
    format: 'kernel-compat-report', version: 1, host: { platform: 'linux', arch: 'x64' },
    endpoints: [
      { role: 'kernel', engine: 'mihomo', status: 'built', version: 'v1.19.34', sha256: sha256(mihomo) },
      { role: 'kernel', engine: 'rust', status: 'built', version: kernelVersion, sha256: binary.sha256 },
    ],
    cases: [{ id: 'fixtures/direct-echo.yaml', fixture: { expect: fixture.expect, sha256: fixture.sha256,
      requests: [{ id: 'a', method: 'connect', protocol: 'http' }] }, endpoints: [observation('mihomo'), observation('rust')] }],
  }
  const inventory = {
    platforms: { linux: { target, asset, archiveSha256: archive.sha256, version: 'v1.19.34' } },
    entries: [{ id: 'flow', cases: ['behavior'], evidenceType: 'runtime', applicability: { platforms: ['linux'] } }],
    probes: [{ kind: 'runtime', collector: 'kernel-compat-report', case: 'behavior', entries: ['flow'], platforms: ['linux'], fixture: fixturePath }],
  }
  const run = { platform: 'linux', kind: 'runtime', collector: 'kernel-compat-report', target, candidate: { binary }, reference: { archive } }
  const records = { format: 'kernel-parity-records', version: 2, candidateCommit: commit, runs: [run] }
  const save = async () => {
    run.rawReport = await json('process.json', report)
    run.candidate.receipt = await json('build.json', receipt)
  }
  await save()
  const verify = () => verifyRecords(inventory, records, { root, candidateInfo: (id) => id === commit && candidate })
  return { verify, inventory, records, report, receipt, run, root, save, store }
}

test('ties a registered scenario to the checked-in fixture, pinned archive, fresh build and echoed payloads', async (t) => {
  const { verify, inventory, report, save } = await fixtureEvidence(t)
  assert.deepEqual(await verify(), { ok: true, required: 1, passed: 1, notApplicable: 0, issues: [] })
  inventory.probes.push({ ...inventory.probes[0], fixture: 'broken-probe.yaml' })
  report.cases.push({ id: 'fixtures/broken-probe.yaml' })
  await save()
  const partial = await verify()
  assert.equal(partial.passed, 1)
  assert.equal(partial.ok, false)
  assert.match(partial.issues.join('\n'), /broken-probe\.yaml/)
})

test('runtime results cannot pass a package or device-only case', async (t) => {
  const { verify, inventory } = await fixtureEvidence(t)
  for (const kind of ['package', 'device']) {
    inventory.entries[0].evidenceType = kind
    assert.match((await verify()).issues.join('\n'), /collector cannot prove this case/)
  }
})

test('blocks an invented input and expected result even with recalculated hashes', async (t) => {
  const { verify, report, save } = await fixtureEvidence(t)
  report.cases[0].fixture.expect = { accept: true, flow: {}, control: {} }
  await save()
  assert.match((await verify()).issues.join('\n'), /does not identify the fixed checked-in fixture/)
  assert.equal((await verify()).passed, 0)
})

test('blocks replacing both binaries or reusing another commit’s build proof', async (t) => {
  const { verify, report, receipt, run, save, store } = await fixtureEvidence(t)
  report.endpoints[1].sha256 = report.endpoints[0].sha256
  await save()
  assert.match((await verify()).issues.join('\n'), /does not name the verified rust executable/)
  receipt.commit = 'f'.repeat(40)
  await save()
  assert.match((await verify()).issues.join('\n'), /does not identify the locked release build/)
  run.reference.archive = await store('other.gz', gzipSync(elfImage(3)))
  assert.match((await verify()).issues.join('\n'), /differs from the pinned release/)
})

test('blocks tampered artifact bytes, parse-only claims and requests lacking echo receipts', async (t) => {
  const { verify, report, run, save, store } = await fixtureEvidence(t)
  await store(run.candidate.binary.path, elfImage(4))
  assert.match((await verify()).issues.join('\n'), /empty or altered artifact billow-kernel/)
  await store(run.candidate.binary.path, elfImage(2))
  report.cases[0].endpoints[1].run.flow.steps = []
  await save()
  assert.match((await verify()).issues.join('\n'), /flow:client-response/)
  report.format = 'kernel-parity-observations'
  await save()
  assert.match((await verify()).issues.join('\n'), /unexpected raw process differential report/)
})

test('an echo receipt cannot cover an error, timeout or wrong client payload', async (t) => {
  const { verify, report, save } = await fixtureEvidence(t)
  const observed = report.cases[0].endpoints[1].run.flow.steps
  const step = observed[0]
  for (const invalid of [{ responseStatus: 502 }, { category: 'timeout' }, { error: 'incomplete response' }, { responseBody: null },
    { responseBody: { ...step.responseBody, marker: 'unrelated' } }, { responseBody: { ...step.responseBody, receivedBytes: 1 } }]) {
    observed[0] = { ...step, ...invalid }
    await save()
    const result = await verify()
    assert.match(result.issues.join('\n'), /flow:client-response/)
    assert.equal(result.passed, 0)
  }
})

test('fabricated applicability and pass assertions cannot close the real inventory', async (t) => {
  const { records, run, root, store } = await fixtureEvidence(t)
  const inventory = await readInventory()
  run.rawReport = await store('fake.json', JSON.stringify({
    format: 'kernel-parity-observations', version: 1, command: 'no command executed',
    cases: inventory.entries.map((row, index) => index % 2
      ? { id: row.id, status: 'not-applicable', upstreamSource: 'fake/file.go:999', basis: 'fake' }
      : { id: row.id, status: 'pass', input: true, expected: true, actual: { mihomo: true, rust: true } }),
  }))
  const wrongArchive = await verifyRecords(inventory, records, { root, candidateInfo: () => candidate })
  assert.match(wrongArchive.issues[0], /differs from the pinned release/)
  const testPlatform = { ...inventory.platforms.linux, archiveSha256: run.reference.archive.sha256 }
  const result = await verifyRecords({ ...inventory, platforms: { ...inventory.platforms, linux: testPlatform } }, records, {
    root, candidateInfo: () => candidate,
  })
  assert.equal(result.ok, false)
  assert.equal(result.passed, 0)
  assert.match(result.issues[0], /unexpected raw process differential report/)
  assert.ok(result.required > 10000)
  assert.ok(result.notApplicable < 30)
})
