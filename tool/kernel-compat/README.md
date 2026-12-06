# Kernel compatibility harness

The harness compares Billow Rust with the Mihomo build pinned in the app manifests. The [capability index](source-capabilities.json) describes the pinned upstream configuration surface. The [Rust coverage mapping](rust-mapping.json) records the implementation status of each entry.

Run from the repository root:

```sh
node tool/kernel-compat/baseline.mjs --json
cargo build --release --manifest-path native-kernel/Cargo.toml --locked -p billow-kernel-cli
node tool/kernel-compat/runner.mjs --rust "$BILLOW_KERNEL" --mihomo "$MIHOMO"
node --test tool/kernel-compat/*.test.mjs
```

Use absolute paths for the two executables. The baseline command verifies the pinned binary before returning its path. The runner uses independent local endpoints to check where traffic actually arrives.

Generate a fresh inventory and keep any runtime reports in a local directory:

```sh
work=$(mktemp -d)
node tool/kernel-compat/parity-matrix.mjs --inventory --out "$work/inventory.json"
node tool/kernel-compat/parity-matrix.mjs --collect-runtime --out "$work/records.json"
node tool/kernel-compat/parity-matrix.mjs --verify --records "$work/records.json"
```

Collect from a clean release checkout on the platform being tested. Add `--records` for each additional report from the same candidate commit. Refresh the static source index after changing the shipped Mihomo pins:

```sh
node tool/kernel-compat/capability.mjs --out tool/kernel-compat/source-capabilities.json
```
