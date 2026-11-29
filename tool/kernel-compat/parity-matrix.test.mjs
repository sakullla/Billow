import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, rmdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { readInventory, verifyRecords } from './parity-matrix.mjs'
import { sha256 } from './manifest.mjs'

const candidateCommit = 'a'.repeat(40)
const archiveHash = 'b'.repeat(64)
const referenceHash = 'c'.repeat(64)
const candidateHash = 'd'.repeat(64)

test('inventory links shipped platform pins, nested options, defaults and device cases', async () => {
  const inventory = await readInventory()
  assert.deepEqual(Object.keys(inventory.platforms).sort(), ['android', 'ios', 'linux', 'macos', 'windows'])
  const rows = new Map(inventory.entries.map((item) => [item.id, item]))
  assert.equal(rows.size, inventory.entries.length)
  assert.equal(rows.get('configFields/mode').referenceDefault.expression, 'T.Rule')
  assert.deepEqual(rows.get('configFields/dns/enable').cases, ['default', 'behavior'])
  assert.match(rows.get('configFields/dns/default-nameserver').referenceDefault.expression, /114\.114\.114\.114/)
  assert.equal(rows.get('configFields/dns/fallback-filter/geoip-code').referenceDefault.expression, '"CN"')
  assert.ok(rows.has('proxies/socks5/routing-mark'))
  assert.ok(rows.has('proxies/hysteria2/realm-opts.realm-id'))
  assert.ok(rows.has('listeners/mixed/udp'))
  assert.ok(rows.has('configFields/rule-providers/behavior'))
  assert.equal(rows.get('controller/POST /configs/geo').source, 'hub/route/configs.go:30')
  assert.ok(rows.has('controller/GET /providers/proxies/{providerName}/{name}/healthcheck'))
  assert.deepEqual(rows.get('host/ios-packet-tunnel').applicability.platforms, ['ios'])
  assert.ok(inventory.entries.some((item) => item.id.startsWith('unmapped/')))
})

async function deviceRecord(t) {
  const root = await mkdtemp(join(tmpdir(), 'billow-parity-'))
  const path = 'raw.json'
  t.after(async () => {
    await rm(join(root, path), { force: true })
    await rmdir(root)
  })
  const inventory = {
    platforms: { ios: { version: 'v1.19.34', target: 'aarch64-apple-ios', archiveSha256: archiveHash, sourceCommit: candidateCommit } },
    entries: [{ id: 'vpn', cases: ['tcp'], evidenceType: 'device', applicability: { platforms: ['ios'], basis: 'Packet Tunnel' } }],
  }
  const run = {
    format: 'kernel-parity-observations', version: 1, platform: 'ios', target: 'aarch64-apple-ios', kind: 'device', candidateCommit, candidateSha256: candidateHash,
    referenceVersion: 'v1.19.34', referenceSourceCommit: candidateCommit, referenceArchiveSha256: archiveHash, referenceSha256: referenceHash,
    command: 'install both editions and compare the routed echo request',
    cases: [{ id: 'vpn', case: 'tcp', status: 'pass', input: 'marked request', expected: 'echoed', actual: { mihomo: 'echoed', rust: 'echoed' } }],
  }
  const descriptor = { path }
  const records = { format: 'kernel-parity-records', version: 1, candidateCommit, runs: [descriptor] }
  const save = async (evidence = run) => {
    const serialized = JSON.stringify(evidence)
    await writeFile(join(root, path), serialized)
    descriptor.sha256 = sha256(serialized)
  }
  await save()
  return { inventory, records, run, root, path, save, verify: () => verifyRecords(inventory, records, { root, candidateMatches: (commit) => commit === candidateCommit }) }
}

test('matches complete observations to the current candidate and exact platform', async (t) => {
  const { verify } = await deviceRecord(t)
  assert.deepEqual(await verify(), { ok: true, required: 1, passed: 1, notApplicable: 0, issues: [] })
})

test('blocks missing and outdated observations even if the run parsed successfully', async (t) => {
  const { verify, records, run, save } = await deviceRecord(t)
  run.cases[0].id = 'unrelated'
  await save()
  assert.match((await verify()).issues.join('\n'), /unknown or out-of-scope observation/)
  assert.match((await verify()).issues.join('\n'), /evidence missing/)
  await save({ format: 't22-differential', results: [{ id: 'pass', status: 'pass' }] })
  assert.match((await verify()).issues.join('\n'), /expected bound runtime observations/)
  records.candidateCommit = 'f'.repeat(40)
  await assert.rejects(verify, /candidate does not match/)
})

test('blocks altered evidence, incorrect pins and execution kinds too weak for the row', async (t) => {
  const { verify, run, root, path, save } = await deviceRecord(t)
  await writeFile(join(root, path), 'edited')
  assert.match((await verify()).issues.join('\n'), /digest has changed/)
  run.referenceVersion = 'v1.0.0'
  await save()
  assert.match((await verify()).issues.join('\n'), /shipped Mihomo pin/)
  run.referenceVersion = 'v1.19.34'
  run.kind = 'runtime'
  await save()
  assert.match((await verify()).issues.join('\n'), /wrong evidence type/)
})

test('requires pinned applicability evidence for missing platform behavior', async (t) => {
  const { verify, inventory, run, save } = await deviceRecord(t)
  run.cases[0].status = 'not-applicable'
  await save()
  assert.match((await verify()).issues.join('\n'), /missing pinned platform basis/)
  delete inventory.entries[0].applicability.basis
  run.cases[0] = { id: 'vpn', case: 'tcp', status: 'not-applicable', basis: 'Excluded by the embedded entry point', upstreamSource: 'hub/route/server.go' }
  await save()
  assert.deepEqual(await verify(), { ok: true, required: 1, passed: 0, notApplicable: 1, issues: [] })
})

test('a different raw commit or unequal engine result cannot pass', async (t) => {
  const { verify, run, save } = await deviceRecord(t)
  run.candidateCommit = 'f'.repeat(40)
  await save()
  assert.match((await verify()).issues.join('\n'), /candidate commit and both runtime artifact hashes/)
  run.candidateCommit = candidateCommit
  run.cases[0].actual.rust = 'blocked'
  await save()
  assert.match((await verify()).issues.join('\n'), /missing equivalent runtime observations/)
})
