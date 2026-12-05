// Builds the native Rust kernel as an Android PIE executable named
// `libbillow_kernel.so`, matching the existing `libmihomo.so` packaging so the
// app can start either engine as a process from nativeLibraryDir.
import { readFile, writeFile, mkdir, copyFile, chmod } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'

const triple = 'aarch64-linux-android'
const root = fileURLToPath(new URL('../', import.meta.url))
const target = resolve(root, 'src-tauri/gen/android/app/src/main/jniLibs/arm64-v8a/libbillow_kernel.so')
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex')

export function androidKernelCompiler(gradle, platform) {
  const minSdk = gradle.match(/^\s*minSdk\s*=\s*(\d+)\s*$/m)?.[1]
  if (!minSdk) throw new Error('Android application minSdk is missing')
  return `${triple}${minSdk}-clang${platform === 'win32' ? '.cmd' : ''}`
}

async function workspaceVersion() {
  const manifest = await readFile(resolve(root, 'native-kernel/Cargo.toml'), 'utf8')
  const block = manifest.match(/\[workspace\.package\]([\s\S]*?)(?:\n\[|$)/)
  const version = block?.[1].match(/version\s*=\s*"([^"]+)"/)?.[1]
  if (!version) throw new Error('native-kernel workspace version is missing')
  return version
}

export async function prepareAndroidRustKernel() {
  const version = await workspaceVersion()
  const ndk = process.env.NDK_HOME || process.env.ANDROID_NDK_HOME || process.env.ANDROID_NDK_ROOT
  if (!ndk) throw new Error('Android NDK is required to build the native Rust kernel')
  const windows = process.platform === 'win32'
  const host = process.platform === 'darwin' ? 'darwin-x86_64' : windows ? 'windows-x86_64' : 'linux-x86_64'
  const toolchain = resolve(ndk, 'toolchains/llvm/prebuilt', host, 'bin')
  const gradle = await readFile(resolve(root, 'src-tauri/gen/android/app/build.gradle.kts'), 'utf8')
  const linker = resolve(toolchain, androidKernelCompiler(gradle, process.platform))
  const ar = resolve(toolchain, windows ? 'llvm-ar.exe' : 'llvm-ar')
  const targetDir = process.env.CARGO_TARGET_DIR ? resolve(process.env.CARGO_TARGET_DIR) : resolve(root, 'native-kernel/target')
  // Let Cargo check the source and toolchain before reusing a build.
  execFileSync('cargo', [
    'build', '--release', '--locked',
    '--manifest-path', resolve(root, 'native-kernel/Cargo.toml'),
    '-p', 'billow-kernel-cli', '--features', 'android-vpn',
    '--target', triple, '--target-dir', targetDir,
  ], {
    cwd: root,
    stdio: 'inherit',
    env: {
      ...process.env,
      CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER: linker,
      CARGO_TARGET_AARCH64_LINUX_ANDROID_AR: ar,
      CC_aarch64_linux_android: linker,
      AR_aarch64_linux_android: ar,
    },
  })
  const source = resolve(targetDir, triple, 'release', 'billow-kernel')
  const binary = await readFile(source)
  if (binary.subarray(0, 4).toString('hex') !== '7f454c46') throw new Error('Native Rust kernel is not ELF')
  const existing = await readFile(target).catch(() => null)
  if (!existing?.equals(binary)) {
    await mkdir(resolve(target, '..'), { recursive: true })
    await copyFile(source, target)
    await chmod(target, 0o755)
  }
  const metadataPath = resolve(root, 'src-tauri/gen/android/app/src/main/assets/billow-kernel.json')
  const metadata = JSON.stringify({ version, triple, sha256: sha(binary) }, null, 2)
  if (await readFile(metadataPath, 'utf8').catch(() => null) !== metadata) {
    await mkdir(resolve(metadataPath, '..'), { recursive: true })
    await writeFile(metadataPath, metadata)
  }
  console.log(`Prepared native Rust kernel ${version} for Android (${triple})`)
}

if (['android', 'androideabi'].includes(process.env.TAURI_ENV_PLATFORM) || process.argv.includes('--force')) {
  await prepareAndroidRustKernel()
}
