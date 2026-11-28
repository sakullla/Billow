import { readdir } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { edition } from './release_edition.mjs'

const apk = process.argv[2]
const paths = apk
  ? execFileSync('unzip', ['-Z1', apk], { encoding: 'utf8' }).split(/\r?\n/)
  : await readdir(new URL('../src-tauri/resources/runtime/', import.meta.url))
const mihomo = paths.some(path => apk ? /^lib\/[^/]+\/libmihomo\.so$/.test(path) : path === 'kernel.br')
const rust = paths.some(path => apk ? /^lib\/[^/]+\/libbillow_kernel\.so$/.test(path) : /^billow-kernel(?:\.exe)?$/.test(path))
if (edition === 'development' || mihomo !== (edition === 'mihomo') || rust !== (edition === 'rust')) {
  throw new Error(`Unexpected kernel contents for ${edition} (Mihomo: ${mihomo}, Rust: ${rust})`)
}
