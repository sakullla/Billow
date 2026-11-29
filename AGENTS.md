# Repository Guidelines

## Project Structure & Module Organization

Billow is a Vue 3 and Tauri 2 proxy client for desktop, Android, and iOS. It ships separate Mihomo and Billow Rust editions from the same `main` branch.

- `src/views/` contains page components; `src/components/` holds reusable UI elements.
- `src/lib/` contains backend bindings, shared types, state, formatting helpers, and the demo backend. Global styles live in `src/styles.css`.
- `src-tauri/src/` contains Rust modules for profiles, kernel management, networking, diagnostics, and shell behavior.
- `native-kernel/` contains the Billow Rust kernel, its CLI, and its protocol and tunnel tests.
- `src-tauri/gen/android/` includes Android Kotlin integration. `src-tauri/gen/apple/` includes the iOS host and Packet Tunnel extensions. Tauri permissions, capabilities, and icons have dedicated directories under `src-tauri/`.
- Frontend tests sit beside source files as `*.test.ts`; Rust tests live inside modules. Product requirements are in `docs/requirements/`.

## Build, Test, and Development Commands

Run commands from the repository root. Install Node.js/npm and Rust 1.90 or newer; native builds also need platform-specific Tauri prerequisites.

- `npm install`: install frontend dependencies.
- `npm run dev`: start Vite on port 1420.
- `npm run tauri -- dev`: launch the native app with the development frontend.
- `npm run build`: type-check Vue/TypeScript and generate `dist/`.
- `npm test`: run frontend tests once.
- `cargo test --manifest-path src-tauri/Cargo.toml`: run Rust tests.
- `npm run build:windows`, `npm run build:macos`, `npm run build:linux`, or `npm run build:android`: package for the corresponding platform with its required toolchain.

## Coding Style & Naming Conventions

Use two-space indentation, single quotes, and no semicolons in TypeScript. Prefer Vue `<script setup lang="ts">`, PascalCase component filenames, and camelCase functions and variables. Preserve backend payload field names at the binding boundary. TypeScript strict checking is enabled.

Use four-space indentation and snake_case functions/modules in Rust. No ESLint or Prettier configuration is checked in; follow surrounding code.

## Testing Guidelines

Frontend tests use Vitest, Vue Test Utils, and happy-dom. Name files `*.test.ts` and describe observable behavior in test cases. Use the demo backend and controlled timers for UI scenarios. Rust uses `#[cfg(test)]` modules and `#[test]` functions. Add regression coverage for changed behavior; no numeric coverage threshold is configured. Run relevant tests and the frontend build before submitting.

## Commit & Pull Request Guidelines

Recent history uses `feat:` and `fix:` prefixes, often with Chinese descriptions. Keep commits focused and summaries specific. Pull requests should explain behavior changes, link relevant issues or requirements, report validation commands/results, and include screenshots for UI changes. Identify affected platforms and any untested native behavior.

## Release Guidelines

Develop both editions from `main`. Each edition has its own stable SemVer, Git tag, installers, and update feed. Bump the edition being released.

| Edition | Version files | Tag and notes | Update metadata |
| --- | --- | --- | --- |
| Mihomo | `package.json`, `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml` | `v<version>`, `docs/releases/v<version>.md` | `latest.json` on the latest Mihomo GitHub release |
| Billow Rust | `src-tauri/tauri.rust.mobile.conf.json`, `native-kernel/Cargo.toml` | `rust-v<version>`, `docs/releases/rust-v<version>.md` | `latest-rust.json` on the Rust GitHub release and on `release-feeds` |

1. Keep each release scoped to a cohesive set of user-visible changes. Update the affected lockfiles with the corresponding version files.
2. Review `git log <previous-tag>..HEAD` for the same edition and write concise Chinese notes with `### 新功能`, `### 问题修复`, and `### 优化与调整` as applicable. `.github/scripts/release-notes.mjs` adds installer notes and the comparison link.
3. Run `npm test`, `npm run build`, `node --test .github/scripts/*.test.mjs`, and `cargo test --manifest-path src-tauri/Cargo.toml --locked`. For Rust kernel changes, also run the affected `native-kernel` test suites with the platform features they cover.
4. Push the release commit to `main`, verify that main CI succeeded for that SHA, and push the matching edition tag at that SHA. Watch the `Release` run with `gh run watch <run-id> --exit-status` until it completes.
5. Confirm the GitHub release is published and its installers and update metadata match the edition. Verify the ARM64 Android APK and iOS IPA alongside the desktop installers. The IPA includes the corresponding Packet Tunnel extension and bundled GEO data. The GitHub IPA is ad-hoc signed for users to re-sign with profiles that include Network Extensions and App Groups.
