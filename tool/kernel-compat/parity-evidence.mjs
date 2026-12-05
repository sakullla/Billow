import { execFile } from 'node:child_process'
import { mkdtemp, readFile, realpath } from 'node:fs/promises'
import { basename, isAbsolute, relative, resolve, sep } from 'node:path'
import { isDeepStrictEqual, promisify } from 'node:util'
import { extractBinary, resolveBaseline } from './baseline.mjs'
import { loadFixture, requestIdentity } from './fixture.mjs'
import { defaultCacheDir, ensureDir, sha256, writeAtomic } from './manifest.mjs'
import { classify, requestOutcomeMatches, runDifferential } from './runner.mjs'
import { socksAddress, socksReplyLength } from './process.mjs'

export const shaPattern = /^[0-9a-f]{64}$/

export async function localPath(root, path) {
  if (typeof path !== 'string' || !path || isAbsolute(path)) throw new Error('artifact path must be repository-relative')
  const full = await realpath(resolve(root, path))
  const relativePath = relative(await realpath(root), full)
  if (!relativePath || relativePath === '..' || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath)) {
    throw new Error('artifact path leaves the repository')
  }
  return full
}

export async function artifactBytes(root, descriptor, { lf = false } = {}) {
  if (!shaPattern.test(descriptor?.sha256)) throw new Error('artifact checksum is required')
  let bytes = await readFile(await localPath(root, descriptor.path))
  if (lf) bytes = Buffer.from(bytes.toString('utf8').replaceAll('\r\n', '\n'))
  if (!bytes.length || sha256(bytes) !== descriptor.sha256) throw new Error(`empty or altered artifact ${descriptor.path}`)
  return bytes
}

export const readRecord = async (root, descriptor) => JSON.parse(await artifactBytes(root, descriptor, { lf: true }))

// The receipt is created during a fresh Cargo invocation from the target checkout. The Cargo
// event and output file are independent of the process report that names the executable.
export function cargoBuildArgs(target) {
  return ['build', '--release', '--locked', '--manifest-path', 'native-kernel/Cargo.toml', '-p', 'billow-kernel-cli',
    '--features', 'desktop-tun', '--target', target, '--message-format=json-render-diagnostics']
}

function hasTargetHeader(bytes, target) {
  if (target === 'x86_64-pc-windows-msvc') {
    if (bytes.length < 64 || bytes.subarray(0, 2).toString() !== 'MZ') return false
    const header = bytes.readUInt32LE(60)
    return header + 6 <= bytes.length && bytes.readUInt32LE(header) === 0x00004550 && bytes.readUInt16LE(header + 4) === 0x8664
  }
  if (target === 'x86_64-unknown-linux-gnu') {
    return bytes.length >= 64 && bytes.subarray(0, 4).toString('hex') === '7f454c46' && bytes[4] === 2 && bytes[5] === 1
      && bytes.readUInt16LE(18) === 62
  }
  if (target === 'aarch64-apple-darwin') {
    return bytes.length >= 32 && bytes.readUInt32LE(0) === 0xfeedfacf && bytes.readUInt32LE(4) === 0x0100000c
  }
  return false
}

export async function verifyDesktopBuild(root, run, platform, candidate) {
  const asset = platform.asset
  if (!asset) throw new Error('no installed mobile build collector is registered for this platform')
  const archive = await artifactBytes(root, run.reference?.archive)
  if (run.reference.archive.sha256 !== platform.archiveSha256) throw new Error('Mihomo archive differs from the pinned release')
  const mihomo = extractBinary(asset, archive)
  if (!hasTargetHeader(mihomo, platform.target)) throw new Error('Mihomo archive does not contain the expected target executable')
  const rust = await artifactBytes(root, run.candidate?.binary)
  if (!hasTargetHeader(rust, platform.target)) throw new Error('Rust build artifact is not an executable for the release target')
  const referenceSha256 = sha256(mihomo)
  if (referenceSha256 === run.candidate.binary.sha256) throw new Error('candidate and Mihomo reference cannot be the same executable')
  const receipt = await readRecord(root, run.candidate.receipt)
  if (receipt.format !== 'kernel-parity-cargo-build' || receipt.version !== 1 || receipt.target !== platform.target
    || receipt.commit !== candidate.commit || receipt.sourceTree !== candidate.sourceTree || receipt.kernelVersion !== candidate.kernelVersion
    || receipt.binarySha256 !== run.candidate.binary.sha256 || !isDeepStrictEqual(receipt.argv, ['cargo', ...cargoBuildArgs(platform.target)])) {
    throw new Error('Rust build receipt does not identify the locked release build of this candidate')
  }
  const events = (await artifactBytes(root, receipt.transcript, { lf: true })).toString('utf8').trim().split('\n').map((line) => JSON.parse(line))
  const output = platform.target.endsWith('windows-msvc') ? 'billow-kernel.exe' : 'billow-kernel'
  const artifact = events.some((event) => {
    const executable = event.executable?.replaceAll('\\', '/')
    return event.reason === 'compiler-artifact' && event.target?.name === 'billow-kernel' && event.target.kind?.includes('bin')
      && event.manifest_path?.replaceAll('\\', '/').endsWith('/native-kernel/crates/billow-kernel-cli/Cargo.toml')
      && event.features?.includes('desktop-tun') && event.fresh === false && ['1', '2', '3', 's', 'z'].includes(event.profile?.opt_level)
      && executable?.endsWith(`/${platform.target}/release/${output}`) && receipt.output === executable
  })
  if (!artifact || !events.some((event) => event.reason === 'build-finished' && event.success === true)) {
    throw new Error('Cargo transcript does not show a fresh, successful candidate executable build')
  }
  return { mihomo: referenceSha256, rust: run.candidate.binary.sha256 }
}

function verifyProcessReport(report, run, platform, candidate, digests) {
  const os = { windows: 'win32', macos: 'darwin', linux: 'linux' }[run.platform]
  const arch = platform.target.startsWith('aarch64-') ? 'arm64' : 'x64'
  if (report.format !== 'kernel-compat-report' || report.version !== 1 || report.host?.platform !== os || report.host?.arch !== arch
    || !Array.isArray(report.cases)) throw new Error('unexpected raw process differential report or host')
  for (const [engine, version] of [['mihomo', platform.version], ['rust', candidate.kernelVersion]]) {
    const matching = report.endpoints?.filter((endpoint) => endpoint.engine === engine && endpoint.role === 'kernel') ?? []
    if (matching.length !== 1 || matching[0].status !== 'built' || matching[0].version !== version || matching[0].sha256 !== digests[engine]
      || matching[0].prefixArgs?.length) throw new Error(`raw differential does not name the verified ${engine} executable`)
  }
}

async function verifyFixture(report, root, path) {
  const fixtureFile = await localPath(root, path)
  const fixture = await loadFixture(fixtureFile)
  const fixtureId = `fixtures/${basename(path)}`
  const matches = report.cases.filter((entry) => entry.id === fixtureId && entry.fixture?.sha256 === fixture.sha256)
  if (matches.length !== 1 || !isDeepStrictEqual(matches[0].fixture.expect, fixture.expect)) throw new Error('raw result does not identify the fixed checked-in fixture')
  const raw = matches[0]
  const requests = fixture.flow.map(requestIdentity)
  if (!isDeepStrictEqual(raw.fixture.requests, requests)) throw new Error('raw requests differ from the checked-in fixture')
  for (const engine of ['mihomo', 'rust']) {
    const observations = raw.endpoints?.filter((endpoint) => endpoint.engine === engine && endpoint.role === 'kernel') ?? []
    if (observations.length !== 1) throw new Error(`missing unique ${engine} fixture observation`)
    const observation = observations[0]
    const { status, category } = classify(observation, observation, fixture.expect)
    if (status !== 'pass') throw new Error(`${engine} raw result failed the checked-in fixture (${category})`)
    if (!fixture.expect.accept) {
      const exit = observation.preflight?.check?.exit
      if (!Number.isInteger(exit) || exit === 0 || observation.preflight.check.timedOut) throw new Error(`${engine} did not reject the fixture during its config check`)
    } else {
      const observed = observation.run.flow.steps
      const exercised = fixture.flow.filter(({ referenceOnly }) => !referenceOnly)
      if (observed.length !== exercised.length) throw new Error(`${engine} did not exercise every fixture request`)
      for (const [index, request] of exercised.entries()) {
        const step = observed[index]
        if (step.step !== request.id || !requestOutcomeMatches(request.outcome, step)) throw new Error(`${engine} did not observe the expected result for ${request.id}`)
        if (request.inbound !== 'mixed') {
          const port = observation.ports?.[request.inbound]
          const active = Object.values(observation.ports ?? {}).filter(Number.isInteger)
          if (!Number.isInteger(port) || port < 1 || port > 65535 || step.proxyPort !== port || active.filter((other) => other === port).length !== 1) {
            throw new Error(`${engine} did not exercise a distinct ${request.inbound} port`)
          }
        }
        if (request.protocol === 'socks5') {
          const target = request.connectHost ?? observation.markers?.[request.id]
          const port = request.connectPort ?? report.echo?.port
          if (typeof target !== 'string' || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SOCKS5 destination is missing')
          const header = Buffer.concat([Buffer.from([5, 1, 0]), socksAddress(target), Buffer.alloc(2)])
          header.writeUInt16BE(port, header.length - 2)
          const reply = Buffer.from(step.socks5?.reply ?? '', 'hex')
          if (step.socks5?.request !== header.toString('hex') || step.socks5?.method !== '0500'
            || reply.toString('hex') !== step.socks5?.reply || reply[1] !== 0 || socksReplyLength(reply) !== reply.length) {
            throw new Error(`${engine} did not record a successful SOCKS5 CONNECT for ${request.id}`)
          }
        }
      }
      const echoes = observed.filter((step) => step.category === 'reached-echo')
      if (echoes.length !== fixture.expect.flow.echoSawMarkers || echoes.some((step) => (
        !fixture.flow.some((request) => request.id === step.step && request.valueOf)
        || typeof step.marker !== 'string' || step.marker.length === 0 || step.marker !== observation.markers?.[step.step]
        || step.marker !== step.receipt?.value || step.receipt.path !== fixture.requestTarget.path || step.receipt.method !== 'GET'
        || !Number.isInteger(step.receipt?.bodyBytes) || step.receipt.bodyBytes <= 0
      ))) throw new Error(`${engine} lacks independently observed echo receipts for this fixture`)
    }
  }
}

export async function verifyRuntimeRun(root, run, platform, candidate, probes) {
  if (run.kind !== 'runtime' || run.collector !== 'kernel-compat-report') throw new Error('no fixed collector is registered for this kind of observation')
  if (run.target !== platform.target) throw new Error('run target differs from the release matrix')
  const raw = await readRecord(root, run.rawReport)
  const digests = await verifyDesktopBuild(root, run, platform, candidate)
  verifyProcessReport(raw, run, platform, candidate, digests)
  const proved = []
  const issues = []
  const checked = new Map()
  for (const probe of probes) {
    if (probe.kind !== run.kind || probe.collector !== run.collector || !probe.platforms.includes(run.platform)) continue
    // A combined report can contain other existing diagnostic fixtures. They close no rows
    // until a checked-in probe links them to the relevant capabilities and scenarios.
    if (!raw.cases.some((entry) => entry.id === `fixtures/${basename(probe.fixture)}`)) continue
    if (!checked.has(probe.fixture)) {
      try {
        await verifyFixture(raw, root, probe.fixture)
        checked.set(probe.fixture, true)
      } catch (error) {
        issues.push(`${probe.fixture}: ${error.message}`)
        checked.set(probe.fixture, false)
      }
    }
    if (checked.get(probe.fixture)) for (const id of probe.entries) proved.push({ id, case: probe.case })
  }
  if (!proved.length && !issues.length) throw new Error('raw run has no observations for a registered fixture')
  return { proved, issues }
}

export async function collectRuntime(root, candidate, inventory) {
  const name = { win32: 'windows', darwin: 'macos', linux: 'linux' }[process.platform]
  const platform = inventory.platforms[name]
  if (!platform?.asset) throw new Error('runtime collection requires a supported desktop release host')
  const expectedArch = platform.target.startsWith('aarch64-') ? 'arm64' : 'x64'
  if (expectedArch !== process.arch) throw new Error(`release target ${platform.target} needs a ${expectedArch} observer`)
  const fixtures = [...new Set(inventory.probes.filter((probe) => probe.kind === 'runtime' && probe.collector === 'kernel-compat-report'
    && probe.platforms.includes(name)).map((probe) => probe.fixture))]
  if (!fixtures.length) throw new Error('no checked-in runtime fixtures for this host')

  const cache = await ensureDir(resolve(defaultCacheDir, 'release-evidence'))
  const work = await mkdtemp(resolve(cache, `${name}-`))
  const baseline = await resolveBaseline()
  if (baseline.status !== 'locked' || baseline.archiveSha256 !== platform.archiveSha256) throw new Error('Mihomo release reference did not resolve to the pinned archive')
  const archive = resolve(defaultCacheDir, 'baseline', baseline.version, baseline.asset)
  const command = cargoBuildArgs(platform.target)
  const targetDir = resolve(work, 'target')
  const { stdout } = await promisify(execFile)('cargo', command, { cwd: root, env: { ...process.env, CARGO_TARGET_DIR: targetDir, CARGO_INCREMENTAL: '0' },
    timeout: 30 * 60_000, maxBuffer: 64 * 1024 * 1024, windowsHide: true })
  const rust = resolve(targetDir, platform.target, 'release', name === 'windows' ? 'billow-kernel.exe' : 'billow-kernel')
  const rel = (path) => relative(root, path).replaceAll('\\', '/')
  const binary = { path: rel(rust), sha256: sha256(await readFile(rust)) }
  const transcriptBytes = stdout.replaceAll('\r\n', '\n')
  const transcript = await writeAtomic(resolve(work, 'cargo.jsonl'), transcriptBytes)
  const output = transcriptBytes.trim().split('\n').map((line) => JSON.parse(line)).find((event) => event.target?.name === 'billow-kernel' && event.executable)?.executable
  if (!output) throw new Error('successful Cargo run did not identify the billow-kernel executable')
  const receiptValue = {
    format: 'kernel-parity-cargo-build', version: 1, target: platform.target, ...candidate, argv: ['cargo', ...command],
    output: output.replaceAll('\\', '/'), binarySha256: binary.sha256, transcript: { path: rel(transcript), sha256: sha256(transcriptBytes) },
  }
  const receiptBytes = `${JSON.stringify(receiptValue, null, 2)}\n`
  const receipt = await writeAtomic(resolve(work, 'build.json'), receiptBytes)
  const outcome = await runDifferential({ kernels: [{ engine: 'mihomo', path: baseline.binary }, { engine: 'rust', path: rust }],
    fixtures: fixtures.map((path) => resolve(root, path)), reportDir: work, reportName: 'process.json' })
  const reportBytes = await readFile(outcome.path)
  const run = { platform: name, target: platform.target, kind: 'runtime', collector: 'kernel-compat-report',
    reference: { archive: { path: rel(archive), sha256: platform.archiveSha256 } },
    candidate: { binary, receipt: { path: rel(receipt), sha256: sha256(receiptBytes) } },
    rawReport: { path: rel(outcome.path), sha256: sha256(reportBytes) } }
  return { format: 'kernel-parity-records', version: 2, candidateCommit: candidate.commit, runs: [run] }
}
