#!/usr/bin/env node
// Builds the Rust kernel staticlib for the iOS Packet Tunnel extension
// (T7) and copies it where the BillowRust "Resolve Rust kernel" phase looks
// for it:
//
//   src-tauri/gen/apple/Externals/arm64/<device|simulator>/rust/libapp.a
//
// Usage:
//   node tool/ios/build-rust-kernel.mjs --platform device|simulator|all
//   [--profile release|debug] [--out path/to/libapp.a]
//   [--target aarch64-apple-ios|aarch64-apple-ios-sim|x86_64-apple-ios]
//
// The archive is the `billow-kernel` staticlib built with `--features
// ios-vpn`, which is the only configuration that compiles the userspace IP
// stack and exports the billow_ios_vpn_* C ABI. Nothing is downloaded: the
// workspace's Cargo.lock is the source of truth, so this works offline.
//
// The script verifies the archive really exports billow_ios_vpn_start_batch and
// fails loudly instead of letting the extension build an unlinked binary.

import { execFileSync } from 'node:child_process'
import { closeSync, copyFileSync, existsSync, mkdirSync, openSync, readSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const workspace = join(root, 'native-kernel')

const platforms = {
  device: { target: 'aarch64-apple-ios', dir: 'device' },
  simulator: { target: 'aarch64-apple-ios-sim', dir: 'simulator' },
}

function parseArgs(argv) {
  const options = { platform: 'device', profile: 'release', out: null, target: null }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    switch (arg) {
      case '--platform':
        options.platform = argv[++index]
        break
      case '--profile':
        options.profile = argv[++index]
        break
      case '--out':
        options.out = resolve(argv[++index])
        break
      case '--target':
        options.target = argv[++index]
        break
      default:
        throw new Error(`unknown argument ${arg}`)
    }
  }
  if (!['device', 'simulator', 'all'].includes(options.platform)) {
    throw new Error(`unknown platform ${options.platform}`)
  }
  if (!['release', 'debug'].includes(options.profile)) {
    throw new Error(`unknown profile ${options.profile}`)
  }
  return options
}

/** Whether the archive exports the data-plane entry point. */
function exportsKernel(archive) {
  // `nm` from a newer LLVM often cannot read the archive's index; a grep over
  // the symbol table is enough for this presence check. Keep only a chunk
  // and the bytes needed to match names spanning two reads.
  let missing = ['billow_ios_vpn_start_batch', 'billow_ios_vpn_drain'].map(name => Buffer.from(name))
  const overlap = Math.max(...missing.map(name => name.length)) - 1
  const chunk = Buffer.alloc(128 * 1024)
  const fd = openSync(archive, 'r')
  try {
    let retained = 0
    while (missing.length > 0) {
      const count = readSync(fd, chunk, retained, chunk.length - retained)
      if (count === 0) return false
      const end = retained + count
      const bytes = chunk.subarray(0, end)
      missing = missing.filter(name => !bytes.includes(name))
      retained = Math.min(end, overlap)
      chunk.copyWithin(0, end - retained, end)
    }
    return true
  } finally {
    closeSync(fd)
  }
}

function build(target, profile, out) {
  const args = [
    'rustc',
    '--locked',
    '--manifest-path',
    join(workspace, 'Cargo.toml'),
    '--package',
    'billow-kernel',
    '--lib',
    '--crate-type',
    'staticlib',
    '--features',
    'ios-vpn',
    '--target',
    target,
  ]
  if (profile === 'release') {
    args.push('--release')
  }
  console.log(`== cargo ${args.join(' ')}`)
  execFileSync('cargo', args, {
    stdio: 'inherit',
    cwd: workspace,
    env: { ...process.env, IPHONEOS_DEPLOYMENT_TARGET: process.env.IPHONEOS_DEPLOYMENT_TARGET || '15.0' },
  })

  const metadata = JSON.parse(
    execFileSync('cargo', ['metadata', '--no-deps', '--format-version', '1', '--manifest-path', join(workspace, 'Cargo.toml')], {
      cwd: workspace,
      encoding: 'utf8',
    }),
  )
  const archive = join(metadata.target_directory, target, profile, 'libbillow_kernel.a')
  if (!existsSync(archive)) {
    throw new Error(`archive not found: ${archive}`)
  }
  if (!exportsKernel(archive)) {
    throw new Error(
      `archive ${archive} does not export billow_ios_vpn_*: build with --features ios-vpn`,
    )
  }
  mkdirSync(dirname(out), { recursive: true })
  copyFileSync(archive, out)
  const size = statSync(out).size
  console.log(`rust kernel: ${out} (${(size / 1024 / 1024).toFixed(1)} MiB, ${target}, ${profile})`)
  return out
}

const options = parseArgs(process.argv.slice(2))
const targets =
  options.platform === 'all'
    ? [
        { target: platforms.device.target, out: join(root, 'src-tauri/gen/apple/Externals/arm64/device/rust/libapp.a') },
        { target: platforms.simulator.target, out: join(root, 'src-tauri/gen/apple/Externals/arm64/simulator/rust/libapp.a') },
      ]
    : [
        {
          target: options.target || platforms[options.platform].target,
          out: options.out || join(root, `src-tauri/gen/apple/Externals/arm64/${platforms[options.platform].dir}/rust/libapp.a`),
        },
      ]

for (const { target, out } of targets) {
  build(target, options.profile, out)
}
