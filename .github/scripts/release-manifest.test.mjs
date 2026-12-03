import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createManifest } from './release-manifest.mjs'

function fixture() {
  const names = ['Billow_0.1.0_x64-setup.exe', 'Billow_0.1.0_aarch64.dmg',
    'Billow_0.1.0_aarch64.app.tar.gz', 'Billow_0.1.0_amd64.AppImage',
    'Billow_0.1.0_amd64.deb', 'Billow_0.1.0_arm64.apk', 'Billow_0.1.0_arm64.ipa']
  const signed = names.filter((name) => !/\.(dmg|apk|ipa)$/.test(name))
  const assets = [...names, ...signed.map((name) => `${name}.sig`)].map((name) => ({
    name, size: 100, browser_download_url: `https://github.com/sakullla/Billow/releases/download/v0.1.0/${name}`,
  }))
  return {
    release: { draft: true, tag_name: 'v0.1.0', assets, body: 'Notes' },
    signatures: Object.fromEntries(signed.map((name) => [`${name}.sig`, 'c2lnbmF0dXJl'])),
  }
}

test('all installer types map to their matching updater packages', () => {
  const { release, signatures } = fixture()
  const result = createManifest(release, signatures, 'sakullla/Billow', '0.1.0')
  assert.equal(Object.keys(result.platforms).length, 7)
  assert.match(result.platforms['linux-x86_64-deb'].url, /\.deb$/)
  assert.match(result.platforms['darwin-aarch64'].url, /\.app\.tar\.gz$/)
  assert.match(result.mobile.ios, /\/v0\.1\.0\/Billow_0\.1\.0_arm64\.ipa$/)
})

test('the two manifests point to independent versioned releases', () => {
  const { release, signatures } = fixture()
  assert.throws(() => createManifest(release, signatures, 'sakullla/Billow', '0.1.0', 'rust'))
  const rustRelease = { ...release, tag_name: 'rust-v0.1.0', assets: release.assets.map(asset => ({
    ...asset, name: asset.name.replace(/^Billow_/, 'Billow-Rust_'),
    browser_download_url: asset.browser_download_url.replace('/v0.1.0/Billow_', '/rust-v0.1.0/Billow-Rust_'),
  })) }
  for (const [key, value] of Object.entries(signatures)) signatures[key.replace(/^Billow_/, 'Billow-Rust_')] = value
  const rust = createManifest(rustRelease, signatures, 'sakullla/Billow', '0.1.0', 'rust')
  const mihomo = createManifest(release, signatures, 'sakullla/Billow', '0.1.0', 'mihomo')
  assert.ok(Object.values(rust.platforms).every(entry => entry.url.includes('/Billow-Rust_')))
  assert.ok(Object.values(mihomo.platforms).every(entry => entry.url.includes('/Billow_')))
  assert.match(rust.mobile.ios, /\/rust-v0\.1\.0\/Billow-Rust_0\.1\.0_arm64\.ipa$/)
  assert.throws(() => createManifest(rustRelease, signatures, 'sakullla/Billow', '0.1.0'))
})

test('draft asset URLs become stable version URLs in the public manifest', () => {
  const { release, signatures } = fixture()
  for (const asset of release.assets) asset.browser_download_url = asset.browser_download_url.replace('/v0.1.0/', '/untagged-f9f630ed161dbfe5ea6e/')
  const result = createManifest(release, signatures, 'sakullla/Billow', '0.1.0')
  for (const platform of Object.values(result.platforms)) assert.match(platform.url, /\/v0\.1\.0\/Billow_0\.1\.0_/)
})

for (const mutation of [
  (release) => { release.assets = release.assets.filter((a) => !a.name.endsWith('.apk')) },
  (release) => { release.assets = release.assets.filter((a) => !a.name.endsWith('.exe.sig')) },
  (release) => { release.assets[0].browser_download_url = 'https://example.com/app.exe' },
  (release) => { release.assets[0].size = 0 },
  (release) => { release.draft = false },
  (release) => { release.assets.push(release.assets[0]) },
]) {
  test(`incomplete or invalid release is rejected: ${mutation}`, () => {
    const { release, signatures } = fixture()
    mutation(release)
    assert.throws(() => createManifest(release, signatures, 'sakullla/Billow', '0.1.0'))
  })
}
