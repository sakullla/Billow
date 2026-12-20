// Scope the codegen override to the desktop app. Dependencies, mobile builds,
// and the separately built Rust kernel use their own release profiles.
const desktopCargoArgs = '-- --locked --config=profile.release.package.billow.codegen-units=4'
const targets = [
  { os: 'windows-latest', platform: 'windows', target: 'x86_64-pc-windows-msvc', mobile: '', args: `--target x86_64-pc-windows-msvc --bundles nsis ${desktopCargoArgs}` },
  { os: 'macos-15', platform: 'macos', target: 'aarch64-apple-darwin', mobile: '', args: `--target aarch64-apple-darwin --bundles app,dmg ${desktopCargoArgs}` },
  { os: 'ubuntu-22.04', platform: 'linux', target: 'x86_64-unknown-linux-gnu', mobile: '', args: `--verbose --verbose --target x86_64-unknown-linux-gnu --bundles deb,appimage ${desktopCargoArgs}` },
  { os: 'ubuntu-22.04', platform: 'android', target: 'aarch64-linux-android', mobile: 'android', args: '--target aarch64 --apk --split-per-abi' },
  // App Store Connect only accepts builds from the iOS 26+ SDK.
  { os: 'macos-26', platform: 'ios', target: 'aarch64-apple-ios', mobile: 'ios', args: '' },
]

function releaseRequest({ eventName, ref, inputs = {}, version, rustVersion, sha }) {
  const requested = eventName === 'push' ? /^refs\/tags\/(.+)$/.exec(ref ?? '')?.[1] : inputs.tag
  const edition = requested?.startsWith('rust-v') ? 'rust' : 'mihomo'
  version = edition === 'rust' ? rustVersion : version
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('Only stable SemVer releases are supported')
  const tag = `${edition === 'rust' ? 'rust-v' : 'v'}${version}`
  if (eventName === 'push') {
    if (ref !== `refs/tags/${tag}`) throw new Error('Release requires the matching version tag')
  } else if (eventName === 'workflow_dispatch') {
    if (inputs.tag !== tag) throw new Error('Recovery requires the matching existing version tag')
    if (inputs.source_sha) {
      if (ref !== 'refs/heads/main') throw new Error('Forwarded releases must build on main')
      if (inputs.source_sha !== sha) throw new Error('Release tag moved before the build')
    }
  } else throw new Error('Unsupported release event')
  if (String(inputs.web_server_only) === 'true' &&
      (eventName !== 'workflow_dispatch' || !inputs.source_sha || inputs.platforms !== 'linux')) {
    throw new Error('Server-only recovery requires a pinned Linux release on main')
  }
  const names = eventName === 'workflow_dispatch' && inputs.platforms && inputs.platforms !== 'all'
    ? [...new Set(inputs.platforms.split(',').map(value => value.trim()))]
    : targets.map(target => target.platform)
  if (!names.length || names.some(name => !targets.some(target => target.platform === name))) throw new Error('Unknown release platform')
  const compression = inputs.appimage_compression || 'zstd'
  if (compression !== 'zstd') throw new Error('Unknown AppImage compression')
  const macosRunner = inputs.macos_runner || 'macos-15'
  if (!['macos-15', 'macos-latest'].includes(macosRunner)) throw new Error('Unsupported macOS runner')
  const iosRunner = inputs.ios_runner || 'macos-26'
  if (iosRunner !== 'macos-26' && (iosRunner !== 'macos-26-intel' || eventName !== 'workflow_dispatch'
      || inputs.platforms !== 'ios' || !inputs.source_sha)) {
    throw new Error('Alternate iOS runner requires a pinned iOS-only recovery')
  }
  const prebuilt = inputs.macos_manifest_sha256 || ''
  if (prebuilt && (edition === 'rust' || eventName !== 'workflow_dispatch' || !names.includes('macos') || !/^[a-f0-9]{64}$/.test(prebuilt))) throw new Error('Invalid macOS recovery manifest')
  const matrix = targets.filter(target => names.includes(target.platform)).map(target => {
      const usePrebuilt = edition === 'mihomo' && target.platform === 'macos' && Boolean(prebuilt)
      const config = target.platform === 'android' ? 'tauri.rust.mobile.conf.json' : 'tauri.rust.conf.json'
      const rustConfig = edition === 'rust' && target.platform !== 'ios' ? `--config src-tauri/${config} ` : ''
      return {
        ...target,
        edition,
        product: edition === 'rust' ? 'Billow-Rust' : 'Billow',
        args: rustConfig + target.args,
        os: target.platform === 'ios' ? iosRunner
          : target.platform === 'macos' ? (usePrebuilt ? 'ubuntu-22.04' : macosRunner) : target.os,
        prebuiltMacos: usePrebuilt,
        macosManifestSha256: usePrebuilt ? prebuilt : '',
        appimageCompression: compression,
      }
  })
  return { tag, edition, version, matrix }
}

module.exports = { releaseRequest }
