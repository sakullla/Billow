# Kernel compatibility harness

The harness compares Billow Rust with the Mihomo build pinned in the app manifests. The [capability index](source-capabilities.json) describes the pinned upstream configuration surface. The [Rust coverage mapping](rust-mapping.json) records the implementation status of each entry.

Run from the repository root:

```sh
node tool/kernel-compat/baseline.mjs --json
cargo build --release --manifest-path native-kernel/Cargo.toml --locked -p billow-kernel-cli
work=$(mktemp -d)
node tool/kernel-compat/runner.mjs --rust "$BILLOW_KERNEL" --mihomo "$MIHOMO" \
  --fixture tool/kernel-compat/fixtures/full-config.yaml --report-dir "$work"
node --test tool/kernel-compat/*.test.mjs
```

Use absolute paths for the two executables. The baseline command verifies the pinned binary before returning its path. The runner uses independent local endpoints to check where traffic actually arrives.

## Scenario entry points

- [YAML differential fixtures](fixtures/) cover direct and forwarded requests, rule rejection, controller switching and standard inbounds. `full-config.yaml` combines static hosts, a selector and an HTTP forwarding request.
- [Combined differential](t5-differential.mjs) exercises Fake-IP, rules, providers, policy groups, the controller and traffic through controlled protocol peers using one configuration. The DNS, policy group, rule/GEO and controller differentials are `t22-differential.mjs` through `t25-differential.mjs`.
- [Real Mihomo peers](../../native-kernel/crates/billow-kernel/tests/mihomo_peers.rs) check protocol interoperability. The kernel integration suites in the same directory also exercise the Android, iOS and desktop tunnel data planes. [Linux TUN policy](linux-tun-policy.py) exercises actual routes and interface handover in a disposable network namespace.
- [Client workflow tests](../../src/App.daily-workflows.test.ts) exercise the UI with the demo backend. The [engine switching guide](../engine-switch.md) and [Apple device guide](../ios/verify-device.md) cover packaged application checks.

On Linux, run the TUN scenarios with a CLI built with `desktop-tun`.

```sh
sudo unshare -n python3 tool/kernel-compat/linux-tun-policy.py "$BILLOW_KERNEL"
sudo unshare -n python3 tool/kernel-compat/linux-tun-policy.py "$BILLOW_KERNEL" --patch
sudo unshare -n python3 tool/kernel-compat/linux-tun-policy.py "$BILLOW_KERNEL" --proxy-handover "$MIHOMO"
```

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
