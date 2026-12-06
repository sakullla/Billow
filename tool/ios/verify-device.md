# Apple VPN device verification

Use a signed build containing the target Packet Tunnel extension and the matching App Group entitlement. Confirm the app version and selected Rust or Mihomo extension in the app before testing.

1. In Settings, prepare the active subscription and connect through the normal VPN entry. Verify that the system shows the tunnel connected and a real request reaches a controlled origin.
2. Verify a TCP HTTP request and UDP DNS request from a separate app. Record the first successful request after connecting, waking from lock, switching networks and reconnecting.
3. Reload a valid configuration while connected, then try an invalid update. Verify that the valid reload takes effect and a failed reload preserves the last working traffic path.
4. Stop and reconnect several times. Compare actual reachability with the app status and record the time and system termination reason if the extension stops unexpectedly.
5. For Rust, measure the Packet Tunnel process in Instruments with VM Tracker during startup, idle, concurrent forwarding, reload, network changes and repeated stop/start. Record the highest Physical Footprint and the idle value after each cycle. See the [memory acceptance criteria](../../docs/testing/2026-11-23-ios-rust-extension-memory.md).

The Rust status payload includes `generation`, `reloads`, `peakRssBytes`, `tcpFlows` and `queuedPackets` when the extension exposes live counters. Use these to investigate resource recovery, alongside the system footprint samples.
