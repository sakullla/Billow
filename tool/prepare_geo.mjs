import { readFile, writeFile, mkdir, rm } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'
import { downloadBytes } from './build_download.mjs'
import { packResource } from './pack_resource.mjs'

// First launch must not need a working proxy to download its routing databases.
const root = fileURLToPath(new URL('../', import.meta.url))

export async function prepareGeo(target) {
  const manifest = JSON.parse(await readFile(resolve(root, 'src-tauri/android-geo.json'), 'utf8'))
  const headers = { 'User-Agent': 'Billow-build' }
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN
  if (token) headers.Authorization = `Bearer ${token}`
  let commit = process.env.BILLOW_GEO_REVISION
  const api = `https://api.github.com/repos/${manifest.repository}`
  if (!commit) {
    const revision = await downloadBytes(`${api}/commits/${manifest.ref}`, { headers, timeout: 30000 })
    commit = JSON.parse(revision).sha
  }
  if (!/^[a-f0-9]{40}$/.test(commit)) throw new Error('Invalid GEO revision')
  let tree
  async function fetchGeoFile(name, timeout) {
    try {
      return await downloadBytes(`https://raw.githubusercontent.com/${manifest.repository}/${commit}/${name}`, { timeout })
    } catch {
      // Use the Git object from the same commit when the raw CDN is unavailable.
      tree ??= JSON.parse(await downloadBytes(`${api}/git/trees/${commit}`, { headers })).tree
      const entry = tree.find(item => item.path === name && item.type === 'blob')
      if (!entry) throw new Error(`Missing GEO source file: ${name}`)
      const blob = JSON.parse(await downloadBytes(`${api}/git/blobs/${entry.sha}`, { headers, timeout }))
      const bytes = Buffer.from(blob.content, 'base64')
      if (blob.encoding !== 'base64' || bytes.length !== entry.size) {
        throw new Error(`Invalid GEO source file: ${name}`)
      }
      return bytes
    }
  }
  const provenance = { repository: manifest.repository, commit, fetchedAt: new Date().toISOString(), files: [] }
  await mkdir(target, { recursive: true })
  const cache = resolve(root, 'src-tauri/.runtime-cache/geo')
  await mkdir(cache, { recursive: true })
  const sha = bytes => createHash('sha256').update(bytes).digest('hex')
  for (const entry of manifest.files) {
    // Resolve the latest revision on every build, then use one immutable snapshot.
    const checksum = await fetchGeoFile(`${entry.source}.sha256sum`, 30000)
    const expected = checksum.toString().trim().split(/\s+/)[0]
    if (!/^[a-f0-9]{64}$/.test(expected)) throw new Error(`Invalid GEO checksum: ${entry.name}`)
    const path = resolve(cache, expected)
    let bytes = await readFile(path).catch(() => null)
    if (!bytes || sha(bytes) !== expected) {
      bytes = await readFile(resolve(target, entry.name)).catch(() => null)
      if (!bytes || sha(bytes) !== expected) {
        console.log(`Downloading bundled ${entry.name}`)
        bytes = await fetchGeoFile(entry.source)
        if (sha(bytes) !== expected) throw new Error(`GEO checksum mismatch: ${entry.name}`)
      }
      await writeFile(path, bytes)
    }
    const packed = await packResource(bytes, entry.name, target, resolve(cache, 'packed'))
    await rm(resolve(target, entry.name), { force: true })
    provenance.files.push({ ...entry, sha256: expected, packed })
    console.log(`Verified bundled ${entry.name}`)
  }
  await writeFile(resolve(target, 'build.json'), JSON.stringify(provenance, null, 2))
}
