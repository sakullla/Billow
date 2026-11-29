const branch = 'release-feeds'
const path = 'latest-rust.json'

function readVersion(version) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('Invalid release feed version')
  return version.split('.').map(BigInt)
}

export async function publishRustFeed(github, repo, commit, manifest) {
  const nextVersion = readVersion(manifest.version)
  try {
    await github.rest.git.getRef({ ...repo, ref: `heads/${branch}` })
  } catch (error) {
    if (error.status !== 404) throw error
    await github.rest.git.createRef({ ...repo, ref: `refs/heads/${branch}`, sha: commit })
  }

  let current
  try {
    const { data } = await github.rest.repos.getContent({ ...repo, path, ref: branch })
    current = data
  } catch (error) {
    if (error.status !== 404) throw error
  }
  if (current) {
    const existing = JSON.parse(Buffer.from(current.content, 'base64'))
    const existingVersion = readVersion(existing.version)
    const changed = nextVersion.findIndex((part, index) => part !== existingVersion[index])
    if (changed === -1 || nextVersion[changed] < existingVersion[changed]) return
  }
  await github.rest.repos.createOrUpdateFileContents({
    ...repo, path, branch, sha: current?.sha,
    message: `Publish Billow Rust v${manifest.version} update feed`,
    content: Buffer.from(JSON.stringify(manifest, null, 2)).toString('base64'),
  })
}
