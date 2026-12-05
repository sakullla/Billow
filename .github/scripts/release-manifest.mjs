// One writer assembles the updater manifest after every platform has uploaded.
// Exported separately so release completeness and URL checks run in ordinary CI.
export function createManifest(release, signatures, repo, version, edition = 'mihomo') {
  const tag = `${edition === 'rust' ? 'rust-v' : 'v'}${version}`
  if (!release.draft || release.tag_name !== tag) throw new Error('Expected this edition’s versioned draft release')
  const assets = release.assets
  const product = { mihomo: 'Billow', rust: 'Billow-Rust' }[edition]
  if (!product) throw new Error('Unknown release edition')
  const prefixForEdition = `${product}_${version}_`
  const select = (pattern) => {
    const found = assets.filter((asset) => asset.name.startsWith(prefixForEdition) && pattern.test(asset.name))
    if (found.length !== 1 || found[0].size <= 0) throw new Error(`Expected one nonempty asset matching ${pattern}`)
    const asset = found[0]
    const expected = `https://github.com/${repo}/releases/download/${tag}/${asset.name}`
    // GitHub assigns untagged-* URLs to draft assets, even with tag_name set.
    // Publish-time URLs use the chosen version tag; never ship temporary URLs.
    const prefix = `https://github.com/${repo}/releases/download/`
    const parts = asset.browser_download_url.startsWith(prefix)
      ? asset.browser_download_url.slice(prefix.length).split('/') : []
    const temporary = parts.length === 2 && /^untagged-[a-f0-9]+$/.test(parts[0]) && parts[1] === asset.name
    if (asset.browser_download_url !== expected && !temporary) throw new Error(`Unexpected asset URL: ${asset.name}`)
    return { ...asset, browser_download_url: expected }
  }
  select(/_aarch64\.dmg$/)
  select(/_amd64\.deb$/)
  const mobile = {
    android: select(/_arm64\.apk$/).browser_download_url,
    ios: select(/_arm64\.ipa$/).browser_download_url,
  }
  const platforms = {}
  for (const [targets, pattern] of [
    [['windows-x86_64', 'windows-x86_64-nsis'], /_x64-setup\.exe$/],
    [['linux-x86_64', 'linux-x86_64-appimage'], /_amd64\.AppImage$/],
    [['linux-x86_64-deb'], /_amd64\.deb$/],
    [['darwin-aarch64', 'darwin-aarch64-app'], /_aarch64\.app\.tar\.gz$/],
  ]) {
    const asset = select(pattern)
    const signatureAsset = assets.find((item) => item.name === `${asset.name}.sig`)
    const signature = signatures[signatureAsset?.name]?.trim()
    if (!signatureAsset?.size || !signature || !/^[A-Za-z0-9+/=]+$/.test(signature)) {
      throw new Error(`Missing or invalid update signature: ${asset.name}`)
    }
    for (const target of targets) platforms[target] = { url: asset.browser_download_url, signature }
  }
  return { version, notes: release.body ?? '', pub_date: new Date().toISOString(), platforms, mobile }
}
