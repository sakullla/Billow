#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { RUST_TARGETS } from '../prepare_desktop_runtime.mjs'
import release from '../../.github/scripts/release-request.cjs'
import { loadRustMapping } from './capability.mjs'
import { readJson, readManifests, repoRoot, writeAtomic } from './manifest.mjs'
import { collectRuntime, verifyRuntimeRun } from './parity-evidence.mjs'

const evidencePath = (name) => resolve(repoRoot, 'tool/kernel-compat/evidence', name)
const baselineReport = 'parity-rust-v0.1.4-windows-x64.json'
const commitPattern = /^[0-9a-f]{40}$/
const text = (value) => typeof value === 'string' && value.trim().length > 0
const casesFor = (row, platform) => row.platformCases?.[platform] ?? row.cases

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
      const name = field.yaml ?? field.name
      const key = `${id}/${name}`
      const override = field.referenceDefault ? { referenceDefault: field.referenceDefault, cases: ['default', 'behavior'] } : {}
      const platform = name === 'listen-routing-mark' ? markSemantics(false) : {}
      add(key, `config/config.go:${field.line}`, verification, { evidenceType, ...override, ...platform })
      if (field.nested) addNested(key, field.nested, verification, evidenceType)
    }
  }

  function markSemantics(dial, proxy) {
    const sources = index.platforms.routingMark
    const noMark = Object.hasOwn(sources.noProxySocketMark, proxy) ? sources.noProxySocketMark[proxy] : null
    if (noMark) {
      return {
        cases: ['accepted-no-effect'],
        referencePlatformBehavior: { noProxySocketMark: noMark.sources, storedInBase: noMark.storedInBase },
      }
    }
    return {
      platformCases: {
        windows: ['accepted-no-effect'], macos: ['accepted-no-effect'], ios: ['accepted-no-effect'],
        linux: dial ? ['applies-socket-mark', 'rejected-without-permission', 'loopback-no-effect'] : ['applies-socket-mark', 'rejected-without-permission'],
        android: dial ? ['rejected-without-permission', 'loopback-no-effect'] : ['rejected-without-permission'],
      },
      referencePlatformBehavior: dial
        ? { nonLinuxNoEffect: [sources.dialOther], linuxMarkAndPermission: [sources.dialLinux, sources.socketLinux], linuxLoopbackNoEffect: [sources.dialLoopback], socketHookNoEffect: [sources.dialSocketHook] }
        : { nonLinuxNoEffect: [sources.listen, sources.socketOther], linuxMarkAndPermission: [sources.listen, sources.socketLinux] },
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
      const cases = entry.referenceDefault ? ['default', 'behavior'] : ['behavior']
      if (category === 'groups') {
        if (key === 'relay') cases.splice(0, cases.length, 'removed-type-rejection')
        else cases.push('invalid-member-rejection', 'filtered-empty-fallback')
      }
      if (category === 'proxies') cases.push('outbound-failure')
      if (category === 'listeners') cases.push('listener-failure')
      if (category === 'rules' && key !== 'MATCH') cases.push('nonmatch-fallback')
      if (category === 'configFields' && ['rule-providers', 'proxy-providers'].includes(key)) cases.push('failed-update-keeps-active')
      const marking = category === 'configFields' && key.endsWith('routing-mark') ? markSemantics(key === 'routing-mark') : {}
      add(id, entry.source, verification, { history, evidenceType, cases, referenceDefault: entry.referenceDefault, ...marking })
      addNested(id, entry.nested?.fields ?? [], verification, evidenceType)
      for (const option of options) {
        const optionCases = option.referenceDefault ? ['default', 'behavior'] : ['behavior']
        if (category === 'groups' && ['strategy', 'hash-key', 'empty-fallback'].includes(option.name)) optionCases.push('invalid-value-rejection')
        const markingOption = option.name === 'routing-mark' && ['proxies', 'listeners'].includes(category)
          ? markSemantics(category === 'proxies', category === 'proxies' ? key : undefined) : {}
        add(`${id}/${option.name}`, option.source, verification, { evidenceType, cases: optionCases, referenceDefault: option.referenceDefault, ...markingOption })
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
  return { format: 'kernel-parity-inventory', version: 1, platforms, entries: [...rows.values()] }
}

export async function readInventory() {
  const [index, platforms, supplement, baseline, probes] = await Promise.all([
    readJson(evidencePath('source-capabilities.json')),
    platformReferences(),
    readJson(new URL('./parity-cases.json', import.meta.url)),
    readJson(evidencePath(baselineReport)),
    readJson(new URL('./parity-probes.json', import.meta.url)),
  ])
  const mobile = platforms.android
  if (index.upstream.version !== mobile.version || index.upstream.commit !== mobile.sourceCommit
    || index.upstream.archiveSha256 !== mobile.archiveSha256 || !index.controllerRoutes?.length
    || !index.proxies.some((entry) => entry.referenceOptions?.length) || !index.platforms.routingMark?.noProxySocketMark) {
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
  for (const probe of probes) {
    for (const id of probe.entries) {
      const row = byId.get(id)
      if (!row || probe.platforms.some((platform) => !row.applicability.platforms.includes(platform) || !casesFor(row, platform).includes(probe.case))) {
        throw new Error(`probe ${probe.fixture}: unknown or out-of-scope case ${id}/${probe.case}`)
      }
      row.probes ??= []
      row.probes.push(probe.fixture)
    }
  }
  return { ...inventory, probes, baselineReport: `tool/kernel-compat/evidence/${baselineReport}` }
}

const evidenceKey = (id, platform, scenario) => JSON.stringify([id, platform, scenario])

export async function verifyRecords(inventory, records, { root = repoRoot, candidateInfo = checkoutCandidate } = {}) {
  if (records?.format !== 'kernel-parity-records' || records.version !== 2 || !Array.isArray(records.runs)) {
    throw new Error('Expected kernel-parity-records version 2 with raw runs and build artifacts')
  }
  const commit = records.candidateCommit
  const candidate = commitPattern.test(commit) && candidateInfo(commit, root)
  if (!candidate) throw new Error('the evidence candidate does not match the product under verification')
  const covered = new Set()
  const issues = []
  const rows = new Map(inventory.entries.map((row) => [row.id, row]))

  for (const run of records.runs) {
    let proved
    try {
      const platform = inventory.platforms[run?.platform]
      if (!platform) throw new Error('run does not name a supported platform')
      const observation = await verifyRuntimeRun(root, run, platform, candidate, inventory.probes)
      proved = observation.proved
      issues.push(...observation.issues.map((issue) => `${run.platform}/${issue}`))
    } catch (error) {
      issues.push(`${run?.platform ?? 'unknown platform'}/${run?.rawReport?.path ?? 'missing artifact'}: ${error.message}`)
      continue
    }

    for (const observation of proved) {
      const row = rows.get(observation.id)
      if (!row || !row.applicability.platforms.includes(run.platform) || !casesFor(row, run.platform).includes(observation.case)
        || row.evidenceType !== run.kind) {
        issues.push(`${run.platform}/${observation.id}/${observation.case}: collector cannot prove this case`)
      } else covered.add(evidenceKey(row.id, run.platform, observation.case))
    }
  }

  let required = 0
  let notApplicable = 0
  const platforms = Object.keys(inventory.platforms)
  for (const row of inventory.entries) {
    notApplicable += platforms.length - row.applicability.platforms.length
    for (const platform of row.applicability.platforms) {
      for (const scenario of casesFor(row, platform)) {
        required += 1
        const key = evidenceKey(row.id, platform, scenario)
        if (!covered.has(key)) issues.push(`${platform}/${row.id}/${scenario}: evidence missing`)
      }
    }
  }
  return { ok: issues.length === 0, required, passed: covered.size, notApplicable, issues }
}

function checkoutCandidate(commit, root) {
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
  // The evidence is committed after measuring the candidate. Evidence-only commits keep the measured product tree intact.
  const allowed = ['docs/testing/', 'tool/kernel-compat/evidence/', 'tool/kernel-performance/evidence/']
  const inventoryInputs = new Set(['tool/kernel-compat/evidence/source-capabilities.json', 'tool/kernel-compat/evidence/rust-mapping.json'])
  const reportOnly = (path) => !inventoryInputs.has(path) && allowed.some((prefix) => path.startsWith(prefix))
  try {
    if (git('rev-parse', '--verify', `${commit}^{commit}`) !== commit) return null
    const paths = git('diff', '--name-only', '--no-renames', '-z', commit, '--').split('\0').filter(Boolean)
    const untracked = git('ls-files', '--others', '--exclude-standard', '-z', '--', 'src', 'src-tauri', 'native-kernel', 'tool/kernel-compat').split('\0').filter(Boolean)
    if ([...paths, ...untracked].some((path) => !reportOnly(path))) return null
    const sourceTree = git('rev-parse', `${commit}^{tree}`)
    const section = git('show', `${commit}:native-kernel/Cargo.toml`).split(/^\[/m).find((value) => value.startsWith('workspace.package]'))
    const kernelVersion = /^version\s*=\s*"([^"]+)"/m.exec(section ?? '')?.[1]
    return kernelVersion ? { commit, sourceTree, kernelVersion } : null
  } catch {
    return null
  }
}

async function main(args) {
  const [command, ...options] = args
  const flag = command === '--verify' ? '--records' : '--out'
  if (!['--inventory', '--verify', '--collect-runtime'].includes(command)
    || options.length % 2 || (command !== '--verify' && options.length > 2)
    || options.some((value, index) => index % 2 === 0 ? value !== flag : !value || value.startsWith('--'))) {
    throw new Error('Usage: parity-matrix.mjs --inventory [--out <json>] | --collect-runtime [--out <json>] | --verify [--records <json>]...')
  }
  const inventory = await readInventory()
  const path = options[1]
  if (command === '--inventory') {
    const json = `${JSON.stringify(inventory, null, 2)}\n`
    if (path) await writeAtomic(resolve(path), json)
    else process.stdout.write(json)
    return
  }
  if (command === '--collect-runtime') {
    const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim()
    const candidate = checkoutCandidate(commit, repoRoot)
    if (!candidate) throw new Error('runtime collection requires a clean candidate checkout')
    const records = await collectRuntime(repoRoot, candidate, inventory)
    if (!checkoutCandidate(commit, repoRoot)) throw new Error('the checkout changed during runtime collection')
    const json = `${JSON.stringify(records, null, 2)}\n`
    if (path) await writeAtomic(resolve(path), json)
    else process.stdout.write(json)
    return
  }
  const paths = options.filter((_, index) => index % 2 === 1)
  const indices = await Promise.all((paths.length ? paths.map((path) => resolve(path)) : [evidencePath('parity-final.json')]).map(readJson))
  const [first] = indices
  if (indices.some((index) => index?.format !== 'kernel-parity-records' || index.version !== 2
    || index.candidateCommit !== first.candidateCommit || !Array.isArray(index.runs))) {
    throw new Error('All record indices must use kernel-parity-records version 2 and identify the same candidate commit')
  }
  const records = { ...first, runs: indices.flatMap((index) => index.runs) }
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
