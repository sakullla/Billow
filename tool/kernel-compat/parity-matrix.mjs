#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { isAbsolute, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import { RUST_TARGETS } from '../prepare_desktop_runtime.mjs'
import release from '../../.github/scripts/release-request.cjs'
import { loadRustMapping } from './capability.mjs'
import { readJson, readManifests, repoRoot, sha256, writeAtomic } from './manifest.mjs'

const evidencePath = (name) => resolve(repoRoot, 'tool/kernel-compat/evidence', name)
const baselineReport = 'parity-rust-v0.1.4-windows-x64.json'
const commitPattern = /^[0-9a-f]{40}$/
const shaPattern = /^[0-9a-f]{64}$/
const text = (value) => typeof value === 'string' && value.trim().length > 0
const runtimeKinds = new Set(['runtime', 'package', 'device'])

async function platformReferences() {
  const [{ desktop, android, check }, ios, rust] = await Promise.all([
    readManifests(),
    readJson(resolve(repoRoot, 'tool/ios/mihomo-ios.json')),
    readJson(resolve(repoRoot, 'src-tauri/tauri.rust.mobile.conf.json')),
  ])
  if (!check.ok) throw new Error(check.errors.join('; '))
  if (ios.version !== android.version || ios.commit !== android.commit || ios.sha256 !== android.sha256) {
    throw new Error('Android and iOS Mihomo source pins differ; refresh their capability inventories separately')
  }
  const { matrix } = release.releaseRequest({ eventName: 'push', ref: `refs/tags/rust-v${rust.version}`, rustVersion: rust.version })
  return Object.fromEntries(matrix.map(({ platform, target, mobile }) => {
    if (mobile) {
      const pin = platform === 'ios' ? ios : android
      const manifest = platform === 'ios' ? 'tool/ios/mihomo-ios.json' : 'src-tauri/android-kernel.json'
      return [platform, { target, manifest, version: pin.version, sourceCommit: pin.commit, archiveSha256: pin.sha256, tags: pin.tags }]
    }
    const key = Object.keys(RUST_TARGETS).find((name) => RUST_TARGETS[name] === target)
    const pin = desktop.targets[key]
    if (!pin) throw new Error(`Desktop runtime baseline is missing for ${target}`)
    return [platform, { target, manifest: 'src-tauri/desktop-kernel.json', version: desktop.version, archiveSha256: pin.sha256, asset: pin.asset }]
  }))
}

export function buildInventory(index, mapping, platforms, supplement) {
  const rows = new Map()
  const allPlatforms = Object.keys(platforms)
  const paths = {
    configFields: 'tool/kernel-compat/runner.mjs',
    proxies: 'native-kernel/crates/billow-kernel/tests/mihomo_peers.rs',
    listeners: 'tool/kernel-compat/runner.mjs',
    groups: 'tool/kernel-compat/t23-differential.mjs',
    rules: 'tool/kernel-compat/t24-differential.mjs',
  }
  function add(id, source, verification, { platforms: required = allPlatforms, platformBasis: basis, evidenceType = 'runtime', cases = ['behavior'], ...notes } = {}) {
    if (!text(id) || rows.has(id)) throw new Error(`Missing or duplicate inventory item: ${id}`)
    if (!required.length || required.some((platform) => !platforms[platform])) throw new Error(`${id}: invalid platform scope`)
    if (required !== allPlatforms && !text(basis)) throw new Error(`${id}: platform scope needs a source`)
    rows.set(id, { id, source, verification, applicability: { platforms: required, basis }, evidenceType, cases, ...notes })
  }

  function addNested(id, fields, verification, evidenceType) {
    for (const field of fields) {
      const key = `${id}/${field.yaml ?? field.name}`
      const override = field.referenceDefault ? { referenceDefault: field.referenceDefault, cases: ['default', 'behavior'] } : {}
      add(key, `config/config.go:${field.line}`, verification, { evidenceType, ...override })
      if (field.nested) addNested(key, field.nested, verification, evidenceType)
    }
  }

  const configVerifier = (key) => {
    if (key === 'dns' || key === 'hosts') return 'tool/kernel-compat/t22-differential.mjs'
    if (key === 'rules' || key === 'rule-providers' || key.startsWith('geo')) return 'tool/kernel-compat/t24-differential.mjs'
    if (key === 'proxy-groups') return paths.groups
    if (key === 'proxy-providers') return 'tool/kernel-compat/t5-differential.mjs'
    if (key === 'tun') return 'tool/engine-switch.md and observed packets on the system interface'
    if (key === 'tls' || key.startsWith('external-controller')) return 'tool/kernel-compat/t25-differential.mjs'
    return paths.configFields
  }
  for (const [category, verify] of Object.entries(paths)) {
    for (const entry of index[category]) {
      const key = entry.name ?? entry.type
      const verification = category === 'configFields' ? configVerifier(key) : verify
      const previous = mapping[category]?.[key]
      const history = previous ? { status: previous.status, refs: previous.evidence ?? [] } : undefined
      const id = `${category}/${key}`
      const options = entry.referenceOptions ?? []
      const evidenceType = key === 'tun' ? 'package' : 'runtime'
      add(id, entry.source, verification, { history, evidenceType, ...(entry.referenceDefault && { referenceDefault: entry.referenceDefault }),
        ...(entry.referenceDefault && { cases: ['default', 'behavior'] }) })
      addNested(id, entry.nested?.fields ?? [], verification, evidenceType)
      for (const option of options) {
        add(`${id}/${option.name}`, option.source, verification, { evidenceType })
      }
      for (const gap of new Set([...(previous?.notImplemented ?? []), ...(previous?.rejectedAtLoad ?? [])])) {
        add(`${id}/prior-gap/${gap}`, entry.source, verification, { evidenceType,
          history: { status: 'reported-gap', refs: ['tool/kernel-compat/evidence/rust-mapping.json', ...history.refs] } })
      }
    }
  }

  for (const [key, observed] of Object.entries({ ...mapping.controller.endpoints, ...mapping.controller.notImplemented })) {
    add(`controller/${key}`, 'hub/route/', 'tool/kernel-compat/t25-differential.mjs', {
      history: { status: observed.status, refs: observed.evidence ?? [] },
    })
  }
  for (const route of index.controllerRoutes) {
    add(`controller/${route.method} ${route.path}`, route.source, 'tool/kernel-compat/t25-differential.mjs')
  }
  for (const category of ['transports', 'resolverSemantics', 'fakeIp', 'server', 'engineIntegration']) {
    for (const label of Object.keys(mapping.dns[category] ?? {})) {
      add(`dns/${category}/${label}`, 'dns/', 'tool/kernel-compat/t22-differential.mjs')
    }
  }
  for (const label of mapping.dns.notImplemented) {
    add(`dns/prior-gap/${label}`, 'dns/', 'tool/kernel-compat/t22-differential.mjs', {
      history: { status: 'reported-gap', refs: ['tool/kernel-compat/evidence/rust-mapping.json'] },
    })
  }
  for (const entry of index.unmapped.filter((item) => item.kind !== 'rust-scope')) {
    add(`unmapped/${entry.kind}/${entry.name}`, entry.source, 'Review the pinned parser and exercise its behavior', { note: entry.reason })
  }
  for (const { id, source, verification, ...options } of supplement) add(id, source, verification, options)
  return { format: 'kernel-parity-inventory', version: 1, platforms, buildConstraints: index.platforms.gated, entries: [...rows.values()] }
}

export async function readInventory() {
  const [index, platforms, supplement, baseline] = await Promise.all([
    readJson(evidencePath('source-capabilities.json')),
    platformReferences(),
    readJson(new URL('./parity-cases.json', import.meta.url)),
    readJson(evidencePath(baselineReport)),
  ])
  const mobile = platforms.android
  if (index.upstream.version !== mobile.version || index.upstream.commit !== mobile.sourceCommit
    || index.upstream.archiveSha256 !== mobile.archiveSha256 || !index.controllerRoutes?.length
    || !index.proxies.some((entry) => entry.referenceOptions?.length)) {
    throw new Error('The capability index does not match the pinned Mihomo source; regenerate source-capabilities.json')
  }
  const inventory = buildInventory(index, loadRustMapping(), platforms, supplement)
  const byId = new Map(inventory.entries.map((entry) => [entry.id, entry]))
  for (const { id, ...observation } of baseline.inventoryObservations) {
    const row = byId.get(id)
    if (!row) throw new Error(`${baselineReport} names unknown inventory entry ${id}`)
    row.baselineObservations ??= []
    row.baselineObservations.push(observation)
  }
  return { ...inventory, baselineReport: `tool/kernel-compat/evidence/${baselineReport}` }
}

function localArtifact(root, path) {
  if (!text(path) || isAbsolute(path)) throw new Error('evidence must be a repository-relative path')
  const full = resolve(root, path)
  if (!full.startsWith(`${resolve(root)}${sep}`)) throw new Error('evidence path leaves the repository')
  return full
}

const evidenceKey = (id, platform, scenario) => JSON.stringify([id, platform, scenario])

export async function verifyRecords(inventory, records, { root = repoRoot, candidateMatches = matchesCheckout } = {}) {
  if (records?.format !== 'kernel-parity-records' || records.version !== 1 || !Array.isArray(records.runs)) {
    throw new Error('Expected kernel-parity-records version 1 and a runs list')
  }
  const commit = records.candidateCommit
  if (!commitPattern.test(commit) || !candidateMatches(commit, root)) throw new Error('the evidence candidate does not match the product under verification')
  const covered = new Set()
  const inapplicable = new Set()
  const issues = []
  const rows = new Map(inventory.entries.map((row) => [row.id, row]))

  for (const descriptor of records.runs) {
    let run
    try {
      const artifact = (await readFile(localArtifact(root, descriptor?.path), 'utf8')).replaceAll('\r\n', '\n')
      if (!artifact.length || sha256(artifact) !== descriptor.sha256) throw new Error('raw evidence is empty or its digest has changed')
      run = JSON.parse(artifact)
      if (run?.format !== 'kernel-parity-observations' || run.version !== 1) throw new Error('expected bound runtime observations, not a legacy differential or parse-only report')
      const reference = inventory.platforms[run.platform]
      if (!reference || run.target !== reference.target || run.referenceVersion !== reference.version
        || run.referenceArchiveSha256 !== reference.archiveSha256 || (reference.sourceCommit && run.referenceSourceCommit !== reference.sourceCommit)) {
        throw new Error('platform or reference does not match the shipped Mihomo pin')
      }
      if (run.candidateCommit !== commit || !shaPattern.test(run.candidateSha256) || !shaPattern.test(run.referenceSha256)) {
        throw new Error('candidate commit and both runtime artifact hashes are required')
      }
      if (!runtimeKinds.has(run.kind) || !text(run.command) || !Array.isArray(run.cases) || !run.cases.length) {
        throw new Error('a runtime procedure and its case observations are required')
      }
    } catch (error) {
      issues.push(`${descriptor?.path ?? 'missing artifact'}: ${error.message}`)
      continue
    }

    for (const observation of run.cases) {
      const row = rows.get(observation?.id)
      if (!row || !row.applicability.platforms.includes(run.platform) || !row.cases.includes(observation.case)) {
        issues.push(`${run.platform}/${observation?.id}/${observation?.case}: unknown or out-of-scope observation`)
        continue
      }
      const key = evidenceKey(row.id, run.platform, observation.case)
      if (observation.status === 'not-applicable') {
        if (!row.applicability.basis && text(observation.basis) && text(observation.upstreamSource)) inapplicable.add(key)
        else issues.push(`${run.platform}/${row.id}/${observation.case}: missing pinned platform basis or conflicts with known applicability`)
      } else if (observation.status === 'pass') {
        const adequate = row.evidenceType === 'runtime' || run.kind === row.evidenceType || (row.evidenceType === 'package' && run.kind === 'device')
        const actual = observation.actual
        if (adequate && observation.input != null && observation.expected != null
          && actual && Object.hasOwn(actual, 'mihomo') && Object.hasOwn(actual, 'rust')
          && isDeepStrictEqual(actual.mihomo, observation.expected) && isDeepStrictEqual(actual.rust, observation.expected)) covered.add(key)
        else issues.push(`${run.platform}/${row.id}/${observation.case}: missing equivalent runtime observations or wrong evidence type`)
      } else {
        issues.push(`${run.platform}/${row.id}/${observation.case}: ${observation.status ?? 'unknown status'}`)
      }
    }
  }

  let required = 0
  for (const row of inventory.entries) {
    for (const platform of row.applicability.platforms) {
      for (const scenario of row.cases) {
        required += 1
        const key = evidenceKey(row.id, platform, scenario)
        if (covered.has(key) && inapplicable.has(key)) issues.push(`${platform}/${row.id}/${scenario}: conflicting pass and not-applicable observations`)
        if (!covered.has(key) && !inapplicable.has(key)) issues.push(`${platform}/${row.id}/${scenario}: evidence missing`)
      }
    }
  }
  return { ok: issues.length === 0, required, passed: covered.size, notApplicable: inapplicable.size, issues }
}

function matchesCheckout(commit, root) {
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
  // The evidence is committed after measuring the candidate. Evidence-only commits keep the measured product tree intact.
  const allowed = ['docs/testing/', 'tool/kernel-compat/evidence/', 'tool/kernel-performance/evidence/']
  try {
    if (git('rev-parse', '--verify', `${commit}^{commit}`) !== commit) return false
    const paths = git('diff', '--name-only', '--no-renames', '-z', commit, '--').split('\0').filter(Boolean)
    return paths.every((path) => allowed.some((prefix) => path.startsWith(prefix)))
  } catch {
    return false
  }
}

async function main(args) {
  const [command, file, path] = args
  if (!['--inventory', '--verify'].includes(command) || (file && (file !== (command === '--verify' ? '--records' : '--out') || !path)) || args.length > 3) {
    throw new Error('Usage: parity-matrix.mjs --inventory [--out <json>] | --verify [--records <json>]')
  }
  const inventory = await readInventory()
  if (command === '--inventory') {
    const json = `${JSON.stringify(inventory, null, 2)}\n`
    if (path) await writeAtomic(resolve(path), json)
    else process.stdout.write(json)
    return
  }
  const recordsPath = path ? resolve(path) : evidencePath('parity-final.json')
  const records = await readJson(recordsPath)
  const result = await verifyRecords(inventory, records)
  console.log(`Parity matrix: ${result.passed} passed, ${result.notApplicable} not applicable, ${result.required} required`)
  if (!result.ok) {
    console.error(result.issues.slice(0, 25).join('\n'))
    if (result.issues.length > 25) console.error(`... ${result.issues.length - 25} more issues`)
    process.exitCode = 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message)
    process.exitCode = 1
  })
}
