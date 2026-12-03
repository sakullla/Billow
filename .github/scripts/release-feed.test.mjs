import assert from 'node:assert/strict'
import { test } from 'node:test'
import { publishRustFeed } from './release-feed.mjs'

const missing = () => Object.assign(new Error('Not found'), { status: 404 })
const repo = { owner: 'sakullla', repo: 'Billow' }

test('initial Rust publish creates the branch and one update document', async () => {
  const calls = []
  const github = { rest: {
    git: { getRef: async () => { throw missing() }, createRef: async (args) => calls.push(args) },
    repos: { getContent: async () => { throw missing() }, createOrUpdateFileContents: async (args) => calls.push(args) },
  } }
  const feed = { version: '0.1.0', platforms: {} }
  await publishRustFeed(github, repo, 'tag-commit', feed)
  assert.deepEqual(calls[0], { ...repo, ref: 'refs/heads/release-feeds', sha: 'tag-commit' })
  assert.equal(calls[1].branch, 'release-feeds')
  assert.equal(calls[1].path, 'latest-rust.json')
  assert.deepEqual(JSON.parse(Buffer.from(calls[1].content, 'base64')), feed)
})

test('recovery and slower releases do not overwrite a newer Rust feed', async () => {
  const updates = []
  const github = { rest: {
    git: { getRef: async () => ({}) },
    repos: {
      getContent: async () => ({ data: { sha: 'existing-blob', content: Buffer.from('{"version":"0.10.2"}').toString('base64') } }),
      createOrUpdateFileContents: async (args) => updates.push(args),
    },
  } }
  await publishRustFeed(github, repo, 'tag-commit', { version: '0.9.99' })
  await publishRustFeed(github, repo, 'tag-commit', { version: '0.10.2' })
  assert.equal(updates.length, 0)
  await publishRustFeed(github, repo, 'tag-commit', { version: '0.10.3' })
  assert.equal(updates[0].sha, 'existing-blob')
})
