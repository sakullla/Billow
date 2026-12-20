import { test } from 'node:test'
import assert from 'node:assert/strict'
import request from './release-request.cjs'
const { releaseRequest } = request

test('matching version tag builds every supported installer', () => {
  const result = releaseRequest({ eventName: 'push', ref: 'refs/tags/v0.1.16', version: '0.1.16' })
  assert.equal(result.tag, 'v0.1.16')
  assert.deepEqual([...new Set(result.matrix.map(target => target.platform))], ['windows', 'macos', 'linux', 'android', 'ios'])
  assert.equal(result.matrix.find(target => target.platform === 'ios').os, 'macos-26')
  assert.equal(result.matrix.length, 5)
  assert.ok(result.matrix.every(target => target.edition === 'mihomo'))
  for (const target of result.matrix) {
    const [, cargoArgs] = target.args.split(' -- ')
    assert.equal(cargoArgs, target.mobile ? undefined : '--locked --config=profile.release.package.billow.codegen-units=4')
  }
})

test('Rust has its own version tag and all its installers use that edition', () => {
  const options = { eventName: 'push', ref: 'refs/tags/rust-v0.1.0', version: '0.1.66', rustVersion: '0.1.0' }
  const result = releaseRequest(options)
  assert.equal(result.tag, 'rust-v0.1.0')
  assert.equal(result.version, '0.1.0')
  assert.equal(result.matrix.length, 5)
  assert.ok(result.matrix.every(target => target.edition === 'rust'))
  assert.match(result.matrix.find(target => target.platform === 'android').args, /tauri\.rust\.mobile\.conf\.json/)
  assert.match(result.matrix.find(target => target.platform === 'windows').args, /tauri\.rust\.conf\.json/)
  assert.throws(() => releaseRequest({ ...options, ref: 'refs/tags/rust-v0.1.66' }))
  assert.throws(() => releaseRequest({ ...options, ref: 'refs/tags/v0.1.0' }))
})

test('recovery selects only failed platforms without changing the target version', () => {
  const result = releaseRequest({ eventName: 'workflow_dispatch', ref: 'refs/heads/main', version: '0.1.16',
    inputs: { tag: 'v0.1.16', platforms: 'macos,linux', appimage_compression: 'zstd', macos_runner: 'macos-15' } })
  assert.deepEqual(result.matrix.map(target => target.platform), ['macos', 'linux'])
  assert.equal(result.matrix[0].target, 'aarch64-apple-darwin')
  assert.equal(result.matrix[0].os, 'macos-15')
  assert.equal(result.matrix[1].appimageCompression, 'zstd')
})

test('server-only recovery requires a pinned Linux release on main', () => {
  const sha = 'b'.repeat(40)
  const options = { eventName: 'workflow_dispatch', ref: 'refs/heads/main', rustVersion: '0.1.45', sha }
  const inputs = { tag: 'rust-v0.1.45', platforms: 'linux', source_sha: sha, web_server_only: 'true' }
  assert.equal(releaseRequest({ ...options, inputs }).tag, inputs.tag)
  for (const change of [{ platforms: 'all' }, { source_sha: '' }, { source_sha: 'c'.repeat(40) }]) {
    assert.throws(() => releaseRequest({ ...options, inputs: { ...inputs, ...change } }))
  }
  assert.throws(() => releaseRequest({ ...options, ref: 'refs/heads/other', inputs }))
})

test('iOS capacity recovery switches only the build host and keeps the tagged ARM64 target', () => {
  const sha = 'c'.repeat(40)
  const inputs = { tag: 'rust-v0.1.43', platforms: 'ios', source_sha: sha }
  const options = { eventName: 'workflow_dispatch', ref: 'refs/heads/main', rustVersion: '0.1.43', sha }
  const recover = changes => releaseRequest({ ...options, inputs: { ...inputs, ios_runner: 'macos-26-intel', ...changes } })
  const original = releaseRequest({ ...options, inputs })
  assert.equal(original.matrix[0].os, 'macos-26')
  assert.equal(original.matrix[0].target, 'aarch64-apple-ios')
  assert.deepEqual(recover({}), { ...original, matrix: [{ ...original.matrix[0], os: 'macos-26-intel' }] })
  assert.throws(() => recover({ ios_runner: 'self-hosted' }))
  assert.throws(() => recover({ platforms: 'all' }))
  assert.throws(() => recover({ source_sha: '' }))
})

test('release and recovery reject mismatched versions, untrusted events, and arbitrary runners', () => {
  const valid = { eventName: 'workflow_dispatch', ref: 'refs/heads/main', version: '0.1.16', inputs: { tag: 'v0.1.16' } }
  for (const change of [
    { eventName: 'pull_request' }, { version: '0.1.16-beta' },
    { eventName: 'push' }, { inputs: { tag: 'main' } }, { inputs: { tag: 'v0.1.15' } },
    { inputs: { tag: 'v0.1.16', platforms: 'other' } },
    { inputs: { tag: 'v0.1.16', macos_runner: 'self-hosted' } },
    { inputs: { tag: 'v0.1.16', appimage_compression: 'unknown' } },
  ]) assert.throws(() => releaseRequest({ ...valid, ...change }))
  const sha = 'a'.repeat(40)
  const forwarded = { ...valid, sha, inputs: { ...valid.inputs, source_sha: sha } }
  assert.equal(releaseRequest(forwarded).tag, 'v0.1.16')
  assert.throws(() => releaseRequest({ ...forwarded, ref: 'refs/heads/other' }), /must build on main/)
  assert.throws(() => releaseRequest({ ...forwarded, sha: 'b'.repeat(40) }), /tag moved/)
})

test('prebuilt recovery is explicit, checksummed, and limited to macOS', () => {
  const inputs = { tag: 'v0.1.16', platforms: 'macos,linux', macos_manifest_sha256: 'a'.repeat(64) }
  const options = { eventName: 'workflow_dispatch', ref: 'refs/heads/main', version: '0.1.16', inputs }
  const result = releaseRequest(options)
  assert.equal(result.matrix[0].prebuiltMacos, true)
  assert.equal(result.matrix[0].os, 'ubuntu-22.04')
  assert.equal(result.matrix[1].prebuiltMacos, false)
  assert.throws(() => releaseRequest({ ...options, eventName: 'push', ref: 'refs/tags/v0.1.16' }))
  assert.throws(() => releaseRequest({ ...options, inputs: { ...inputs, macos_manifest_sha256: 'bad' } }))
  assert.throws(() => releaseRequest({ ...options, inputs: { ...inputs, platforms: 'linux' } }))
})

test('rejects compressors absent from the distributed AppImage tool', () => {
  for (const appimage_compression of ['gzip', 'xz']) {
    assert.throws(() => releaseRequest({ eventName: 'workflow_dispatch', version: '0.1.16',
      inputs: { tag: 'v0.1.16', platforms: 'linux', appimage_compression } }), /compression/)
  }
})
