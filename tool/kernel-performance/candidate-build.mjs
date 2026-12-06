import { execFile, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs, promisify } from 'node:util'
import { architectureKey, repoRoot, sha256, writeAtomic } from '../kernel-compat/manifest.mjs'

const run = promisify(execFile)
const fullCommit = /^[0-9a-f]{40}$/
const fullSha256 = /^[0-9a-f]{64}$/
const catalogFormat = 'billow-performance-candidate-builds-v1'
const defaultCatalog = resolve(repoRoot, 'tool/kernel-performance/.cache/reports/candidate-build/candidate-builds.json')
const targets = {
  windows: /^(aarch64|x86_64|i686)-pc-windows-msvc$/,
  macos: /^(aarch64|x86_64)-apple-darwin$/,
  linux: /^(aarch64|x86_64|i686)-unknown-linux-gnu$|^armv7-unknown-linux-gnueabihf$/,
  android: /^aarch64-linux-android$/,
  ios: /^aarch64-apple-ios$/,
}

export function candidateBuildsPath(option) {
  return resolve(option ?? process.env.BILLOW_PERFORMANCE_CANDIDATE_BUILDS ?? defaultCatalog)
}

export function desktopBuildTarget() {
  const platform = { win32: 'windows', darwin: 'macos', linux: 'linux' }[process.platform]
  const arch = architectureKey()
  const target = {
    windows: `${arch}-pc-windows-msvc`,
    macos: `${arch}-apple-darwin`,
    linux: `${arch}-unknown-linux-${arch === 'armv7' ? 'gnueabihf' : 'gnu'}`,
  }[platform]
  if (!targets[platform]?.test(target)) throw new Error(`no packaged desktop build target for ${process.platform}/${process.arch}`)
  return { platform, target, executable: platform === 'windows' ? 'billow-kernel.exe' : 'billow-kernel' }
}

export async function candidateHead() {
  const { stdout } = await run('git', ['-C', repoRoot, 'rev-parse', '--verify', 'HEAD^{commit}'], { timeout: 5000, windowsHide: true })
  const commit = stdout.trim()
  if (!fullCommit.test(commit)) throw new Error('Git checkout did not identify a candidate commit')
  return commit
}

export async function candidateKernelVersion(commit) {
  const { stdout } = await run('git', ['-C', repoRoot, 'show', `${commit}:native-kernel/Cargo.toml`], { timeout: 5000, windowsHide: true })
  const workspacePackage = stdout.split(/^\s*\[/m).find((section) => section.startsWith('workspace.package]'))
  const version = /^version\s*=\s*"([^"]+)"\s*$/m.exec(workspacePackage ?? '')?.[1]
  if (!version) throw new Error('candidate Git commit does not identify its native kernel version')
  return version
}

async function hashArtifact(path) {
  const digest = createHash('sha256')
  for await (const bytes of createReadStream(path)) digest.update(bytes)
  return digest.digest('hex')
}

export async function loadCandidateBuilds(path, { commit, version, platforms }) {
  let catalog
  try {
    catalog = JSON.parse(await readFile(path, 'utf8'))
  } catch (error) {
    throw new Error(`cannot read independently supplied candidate build catalog ${path}: ${error.message}`)
  }
  if (catalog?.format !== catalogFormat || catalog.commit !== commit || catalog.version !== version) {
    throw new Error(`candidate build catalog does not match checked-out commit ${commit} and kernel version ${version}`)
  }

  const root = await realpath(dirname(path))
  const builds = {}
  for (const platform of platforms) {
    const record = catalog.platforms?.[platform]
    if (!targets[platform]?.test(record?.target) || !fullSha256.test(record?.sha256) || typeof record?.artifact !== 'string' || isAbsolute(record.artifact) || typeof record.source !== 'string' || !record.source.trim()) {
      throw new Error(`${platform}: missing candidate target, build source, artifact and SHA-256 in build catalog`)
    }
    const artifact = await realpath(resolve(root, record.artifact))
    const name = relative(root, artifact)
    if (!name || isAbsolute(name) || name === '..' || name.startsWith(`..${sep}`)) throw new Error(`${platform}: candidate build artifact must be inside the catalog directory`)
    if (await hashArtifact(artifact) !== record.sha256) throw new Error(`${platform}: candidate build artifact differs from the recorded SHA-256`)
    builds[platform] = { ...record, artifact }
  }
  if (new Set(Object.values(builds).map((build) => build.sha256)).size !== platforms.length) throw new Error('build catalog must identify a distinct artifact for each platform')
  return builds
}

export async function snapshotCandidate(path, build, executable) {
  const bytes = await readFile(path)
  if (!bytes.length || sha256(bytes) !== build.sha256) throw new Error('candidate executable differs from the current build artifact SHA-256')
  const directory = await mkdtemp(join(tmpdir(), 'billow-perf-candidate-'))
  const file = join(directory, executable)
  try {
    await writeFile(file, bytes, { mode: 0o755, flag: 'wx' })
    return { path: file, close: () => rm(directory, { recursive: true, force: true }) }
  } catch (error) {
    await rm(directory, { recursive: true, force: true })
    throw error
  }
}

async function runCargo(args, cwd) {
  await new Promise((resolveBuild, reject) => {
    const child = spawn('cargo', args, { cwd, stdio: 'inherit', windowsHide: true })
    child.once('error', reject)
    child.once('exit', (code, signal) => {
      if (code === 0) resolveBuild()
      else reject(new Error(`candidate cargo build failed (${signal ?? code})`))
    })
  })
}

async function buildDesktopCandidate(out) {
  const { platform, target, executable } = desktopBuildTarget()
  const commit = await candidateHead()
  const version = await candidateKernelVersion(commit)
  const scratch = await mkdtemp(join(tmpdir(), 'billow-perf-build-'))
  try {
    const archive = join(scratch, 'source.tar')
    const buildDir = join(scratch, 'target')
    await run('git', ['-C', repoRoot, 'archive', `--output=${archive}`, commit, 'native-kernel'], { windowsHide: true })
    await run('tar', ['-xf', archive, '-C', scratch], { windowsHide: true })
    const args = [
      'build', '--release', '--locked',
      '--config', join(scratch, 'native-kernel/.cargo/desktop-release.toml'),
      '--manifest-path', join(scratch, 'native-kernel/Cargo.toml'),
      '-p', 'billow-kernel-cli', '--features', 'desktop-tun', '--target', target, '--target-dir', buildDir,
    ]
    await runCargo(args, scratch)
    const bytes = await readFile(join(buildDir, target, 'release', executable))
    if (!bytes.length) throw new Error('candidate cargo build produced an empty kernel')
    const hash = sha256(bytes)
    const filename = `${platform}/${hash}/${executable}`
    const artifact = resolve(out, filename)
    await mkdir(dirname(artifact), { recursive: true })
    await writeAtomic(artifact, bytes)
    await chmod(artifact, 0o755)
    const catalog = {
      format: catalogFormat,
      commit,
      version,
      platforms: { [platform]: { target, artifact: filename, sha256: hash, source: `git archive ${commit}; cargo build --release --locked --config native-kernel/.cargo/desktop-release.toml -p billow-kernel-cli --features desktop-tun --target ${target}` } },
    }
    const path = resolve(out, 'candidate-builds.json')
    await writeAtomic(path, `${JSON.stringify(catalog, null, 2)}\n`)
    console.log(path)
  } finally {
    await rm(scratch, { recursive: true, force: true })
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { values } = parseArgs({ options: { out: { type: 'string' } } })
    if (!values.out) throw new Error('use --out <build artifact directory>')
    await buildDesktopCandidate(resolve(values.out))
  } catch (error) {
    console.error(error.message)
    process.exitCode = 1
  }
}
