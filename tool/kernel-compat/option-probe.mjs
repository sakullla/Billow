#!/usr/bin/env node
// Option matrix: how the Rust kernel classifies every proxy option the mapping
// marks as not implemented, compared with the pinned Mihomo binary.
//
//   node tool/kernel-compat/option-probe.mjs --rust <billow-kernel> \
//     [--mihomo <mihomo>] [--out tool/kernel-compat/.cache/reports/option-matrix.txt]
//
// Three groups: implemented options must load, and "not implemented" has two
// shapes:
//
// - `noop`: Mihomo accepts the value and does nothing with it (a disabled
//   boolean, an empty block, a TLS-only option without TLS). Rejecting those
//   would reject a valid configuration (R2), so the Rust kernel must accept
//   them; with `--mihomo` both verdicts are compared.
// - `enabled`: the value changes behaviour (or would, once implemented). Mihomo
//   accepts it and the Rust kernel must reject it naming the field, so no
//   unimplemented behaviour is silently skipped.
// - `impl`: an option that was a registered gap and now has an implementation;
//   it must load (its behaviour is covered by the native-kernel tests).
//
// The run exits 1 when a no-op or implemented form is rejected, when an
// enabled form is accepted, or (with `--mihomo`) when the two engines disagree
// on a no-op or Mihomo rejects a case this matrix calls valid.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { loadRustMapping } from './capability.mjs'

const mapping = loadRustMapping()

// Bases per family: `off` has no TLS, `on` turns it on (null when the family has
// no TLS at all, which makes TLS-only options permanent no-ops there).
const bases = {
  socks5: { off: 'server: 127.0.0.1, port: 1', on: 'server: 127.0.0.1, port: 1, tls: true' },
  http: { off: 'server: 127.0.0.1, port: 1', on: 'server: 127.0.0.1, port: 1, tls: true' },
  ss: { off: 'server: 127.0.0.1, port: 1, cipher: aes-256-gcm, password: p', on: null },
  trojan: { off: 'server: 127.0.0.1, port: 1, password: p', on: 'server: 127.0.0.1, port: 1, password: p' },
  vless: {
    off: 'server: 127.0.0.1, port: 1, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68',
    on: 'server: 127.0.0.1, port: 1, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, tls: true',
  },
  anytls: { off: 'server: 127.0.0.1, port: 1, password: p', on: 'server: 127.0.0.1, port: 1, password: p' },
  vmess: {
    off: 'server: 127.0.0.1, port: 1, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, alterId: 0, cipher: auto',
    on: 'server: 127.0.0.1, port: 1, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, alterId: 0, cipher: auto, tls: true',
  },
  snell: { off: 'server: 127.0.0.1, port: 1, psk: p, version: 2', on: null },
  trusttunnel: {
    off: 'server: 127.0.0.1, port: 1, username: u, password: p',
    on: 'server: 127.0.0.1, port: 1, username: u, password: p',
  },
  'gost-relay': {
    off: 'server: 127.0.0.1, port: 1',
    on: 'server: 127.0.0.1, port: 1, tls: true',
  },
  ssh: { off: 'server: 127.0.0.1, port: 1, username: u', on: null },
  ssr: {
    off: 'server: 127.0.0.1, port: 1, cipher: aes-256-cfb, password: p, protocol: origin, obfs: plain',
    on: null,
  },
  tuic: {
    off: 'server: 127.0.0.1, port: 1, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, password: p',
    on: 'server: 127.0.0.1, port: 1, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, password: p',
  },
  hysteria: {
    off: 'server: 127.0.0.1, port: 1, up: 50 Mbps, down: 50 Mbps',
    on: 'server: 127.0.0.1, port: 1, up: 50 Mbps, down: 50 Mbps',
  },
  hysteria2: {
    off: 'server: 127.0.0.1, port: 1, password: p',
    on: 'server: 127.0.0.1, port: 1, password: p',
  },
  // T13/T17 families: the pinned types have no TLS options.
  mieru: {
    off: 'server: 127.0.0.1, port: 1, transport: TCP, username: u, password: p',
    on: null,
  },
  sudoku: { off: 'server: 127.0.0.1, port: 1, key: k', on: null },
  // T20: the pinned type requires a peer when no listener is configured.
  easytier: {
    off: "network-name: n, network-secret: s, peers: ['tcp://127.0.0.1:2']",
    on: null,
  },
  shadowquic: {
    off: 'server: 127.0.0.1, port: 1, username: alice, password: p',
    on: null,
  },
  // T16: the transport adapters load and reject their documented gaps; the
  // bases satisfy each pinned type's required fields (a WireGuard peer and an
  // inline CA). A real self-signed CA fixture is used so Mihomo parses it.
  wireguard: {
    off: 'ip: 10.13.13.2, private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, peers: [{server: 127.0.0.1, port: 1, public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, allowed-ips: [0.0.0.0/0]}]',
    on: 'ip: 10.13.13.2, private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, peers: [{server: 127.0.0.1, port: 1, public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, allowed-ips: [0.0.0.0/0]}]',
  },
  // T18: the pinned masque type is a Cloudflare WARP CONNECT-IP client, so
  // its base carries the required key pair and local address. The P-256 key
  // and endpoint SPKI are throwaway test material (nothing is registered with
  // them): both engines only parse them under `-t`.
  masque: {
    off: `server: 127.0.0.1, port: 1, udp: true, private-key: 'MHcCAQEEIDKh56LbUI7PTfKO5ojiPkNrK2H8jcLrmfdlhv3TsqRzoAoGCCqGSM49AwEHoUQDQgAEMAUkhPqJXQGTsDj6a3yC7F2zxIWXs6UJCc/Mwr6wL3GWgqbrP6tvB52ZUbnalrJXSxMwUFXDTHNqxPhpzzUawA==', public-key: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMAUkhPqJXQGTsDj6a3yC7F2zxIWXs6UJCc/Mwr6wL3GWgqbrP6tvB52ZUbnalrJXSxMwUFXDTHNqxPhpzzUawA==', ip: 172.16.0.2`,
    on: `server: 127.0.0.1, port: 1, udp: true, private-key: 'MHcCAQEEIDKh56LbUI7PTfKO5ojiPkNrK2H8jcLrmfdlhv3TsqRzoAoGCCqGSM49AwEHoUQDQgAEMAUkhPqJXQGTsDj6a3yC7F2zxIWXs6UJCc/Mwr6wL3GWgqbrP6tvB52ZUbnalrJXSxMwUFXDTHNqxPhpzzUawA==', public-key: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMAUkhPqJXQGTsDj6a3yC7F2zxIWXs6UJCc/Mwr6wL3GWgqbrP6tvB52ZUbnalrJXSxMwUFXDTHNqxPhpzzUawA==', ip: 172.16.0.2, sni: consumer-masque.cloudflareclient.com`,
  },
  openvpn: {
    off: 'server: 127.0.0.1, port: 1, username: u, password: p, ca: "-----BEGIN CERTIFICATE-----\\nMIIBeDCCAR6gAwIBAgIUNGxTOw8p4EwO9gCDn0yLtj+cTSEwCgYIKoZIzj0EAwIw\\nIjEgMB4GA1UEAwwXQmlsbG93IE9wdGlvbiBNYXRyaXggQ0EwHhcNMjYxMTIxMjMx\\nNzE5WhcNMzYxMTE4MjMxNzE5WjAiMSAwHgYDVQQDDBdCaWxsb3cgT3B0aW9uIE1h\\ndHJpeCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCwKe7m/tSYnofl9zXGB\\n6imRADX7EOIt14x3sj8Q/Q6z8LFfLclUHxwQhCKZVSLU0OFzZ0OEX8E4JfzTh5Fz\\nvEijMjAwMB0GA1UdDgQWBBQ0WIDTOFy2zdCN8RfgUCVQqwz69DAPBgNVHRMBAf8E\\nBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIAXkgPSMN+BkP+IuwAiVTPUx/r8sv2v4\\nR/iS/uiN/Q0XAiEA2sVdFi6rQvNnpbPOlU0qXOPYZOK4KKNG/w4+o+JVVrA=\\n-----END CERTIFICATE-----"',
    on: 'server: 127.0.0.1, port: 1, username: u, password: p, ca: "-----BEGIN CERTIFICATE-----\\nMIIBeDCCAR6gAwIBAgIUNGxTOw8p4EwO9gCDn0yLtj+cTSEwCgYIKoZIzj0EAwIw\\nIjEgMB4GA1UEAwwXQmlsbG93IE9wdGlvbiBNYXRyaXggQ0EwHhcNMjYxMTIxMjMx\\nNzE5WhcNMzYxMTE4MjMxNzE5WjAiMSAwHgYDVQQDDBdCaWxsb3cgT3B0aW9uIE1h\\ndHJpeCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCwKe7m/tSYnofl9zXGB\\n6imRADX7EOIt14x3sj8Q/Q6z8LFfLclUHxwQhCKZVSLU0OFzZ0OEX8E4JfzTh5Fz\\nvEijMjAwMB0GA1UdDgQWBBQ0WIDTOFy2zdCN8RfgUCVQqwz69DAPBgNVHRMBAf8E\\nBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIAXkgPSMN+BkP+IuwAiVTPUx/r8sv2v4\\nR/iS/uiN/Q0XAiEA2sVdFi6rQvNnpbPOlU0qXOPYZOK4KKNG/w4+o+JVVrA=\\n-----END CERTIFICATE-----"',
  },
}

const tlsOnly = new Set([
  'sni',
  'skip-cert-verify',
  'alpn',
  'name-cert-verify',
  'fingerprint',
  'certificate',
  'private-key',
  'client-fingerprint',
  'ech-opts',
  'reality-opts',
])

const booleans = new Set([
  'udp',
  'tfo',
  'mptcp',
  'smux',
  'packet-addr',
  'xudp',
  'disable-reuse',
  'udp-over-tcp',
  'reduce-rtt',
  'fast-open',
  'udp-over-stream',
  'disable-mtu-discovery',
])

const pin = 'a'.repeat(64)

const valueFor = (key) => {
  if (booleans.has(key)) return 'true'
  if (key === 'ip-version') return 'ipv4'
  if (key === 'fingerprint') return pin // Mihomo validates a SHA-256 pin
  if (key === 'client-fingerprint') return 'chrome'
  if (key === 'certificate') return 'cert.pem'
  if (key === 'private-key') return 'key.pem'
  if (key === 'name-cert-verify') return 'example.org'
  if (key === 'udp-over-tcp-version') return '2'
  if (key === 'flow') return 'xtls-rprx-vision'
  if (key === 'plugin') return 'kcptun'
  if (key === 'interface-name') return 'eth0'
  if (key === 'routing-mark') return '100'
  if (key === 'client-metadata') return 'm'
  if (key === 'idle-session-check-interval' || key === 'idle-session-timeout') return '30'
  if (key === 'min-idle-session') return '1'
  if (key === 'ech-opts') return '{enable: true, query-server-name: cover.test}'
  if (key === 'packet-encoding') return 'xudp'
  if (key === 'ws-headers') return '{X-Probe: yes}'
  if (key === 'network') return 'grpc'
  if (key === 'protocol') return 'auth_chain_a'
  if (key === 'obfs') return 'tls1.2_ticket_auth'
  if (key === 'ss-opts') return '{enabled: true, password: p}'
  if (key === 'jls-opts') return '{password: p, username: u}'
  if (key === 'shadow-tls-opts' || key === 'restls-opts') return '{password: p}'
  if (key === 'reality-opts') return `{public-key: ${pin}}`
  return '{enabled: true}'
}

// Transport blocks only matter when their `network` is selected; the matrix's
// bases use the default network, so their content is a no-op for Mihomo.
const transportBlocks = new Set(['grpc-opts', 'http-opts', 'h2-opts', 'xhttp-opts'])

// Keys the pinned type declares but the kernel does not implement; every
// enabled row must name one of them for its family, so a rejection is only
// allowed for a registered gap.
const registered = (type, key) => (mapping.proxies[type]?.notImplemented ?? []).some((entry) => entry.replace(/:.*$/, '') === key)

// Enabled forms: one per (family, key) from the mapping's `notImplemented`.
const enabled = []
for (const [type, entry] of Object.entries(mapping.proxies)) {
  // T10's families are exercised explicitly below; the generic valueFor()
  // shapes do not match their required fields (`protocol`, `ports`, ...).
  // shadowquic is explicit for the same reason: `quic-versions` is a list and
  // `up`/`down` are rate strings.
  if (['tuic', 'hysteria', 'hysteria2', 'shadowquic', 'wireguard', 'openvpn', 'masque', 'easytier'].includes(type)) continue
  for (const option of entry.notImplemented ?? []) {
    const parsed = /^([a-z0-9.-]+)(?::\s*true)?$/.exec(option)
    if (!parsed) continue
    const key = parsed[1]
    // Transport sub-options are exercised by their peer tests. Plugin
    // options require a valid plugin and are covered by explicit forms below.
    if (key.includes('.')) continue
    if (transportBlocks.has(key) || key === 'plugin-opts') continue
    // Families without a comparable base (masque) are named in `skipped`.
    if (!bases[type]) continue
    let base = tlsOnly.has(key) ? bases[type].on : bases[type].off
    if (!base) continue // the family has no TLS, so a TLS-only key cannot be enabled
    // SSR's protocol/obfs are required fields: replace the base value instead
    // of appending a duplicate key.
    if (type === 'ssr' && key === 'protocol') {
      base = 'server: 127.0.0.1, port: 1, cipher: aes-256-cfb, password: p, obfs: plain'
    }
    if (type === 'ssr' && key === 'obfs') {
      base = 'server: 127.0.0.1, port: 1, cipher: aes-256-cfb, password: p, protocol: origin'
    }
    enabled.push({ type, key, base, option: `${key}: ${valueFor(key)}` })
  }
}
const uniqueEnabled = [...new Map(enabled.map((entry) => [`${entry.type}/${entry.key}`, entry])).values()]

// T13/T17 families: explicit forms, because some rejected values are not
// booleans (`multiplexing: MULTIPLEXING_LOW`, `http-mask-mode: stream`) and
// the generic `{enabled: true}` shape would be a YAML type error.
const t13Enabled = [
  ['mieru', 'multiplexing', 'multiplexing: MULTIPLEXING_LOW'],
  ['mieru', 'traffic-pattern', 'traffic-pattern: AbCd'],
  // sudoku: `multiplex: on` is implemented (session mux) and T33 added the UoT
  // association, so only the HTTP tunnel modes remain an enabled-rejection row.
  ['sudoku', 'http-mask-mode', 'http-mask-mode: stream'],
].map(([type, key, option]) => ({ type, key, base: bases[type].off, option }))
// T15 shadowquic: explicit enabled forms (a list for `quic-versions` and rate
// strings for `up`/`down`).
const t15Enabled = [
  // T32 implemented the Brutal/BBR knobs; `zero-rtt` and QUIC v2 remain
  // named residuals.
  ['shadowquic', 'zero-rtt', 'zero-rtt: true'],
  ['shadowquic', 'quic-versions', 'quic-versions: [v2]'],
].map(([type, key, option]) => ({ type, key, base: bases[type].off, option }))
// T16 families: explicit forms, because the generic `{enabled: true}` shape is
// not valid for `amnezia-wg-option`, `ip-stack`, `dns` or `dialer-proxy`.
const t16Enabled = [
  ['wireguard', 'amnezia-wg-option', 'amnezia-wg-option: {jc: 4}'],
  ['wireguard', 'remote-dns-resolve', 'remote-dns-resolve: true'],
  ['wireguard', 'dns', 'dns: [1.1.1.1]'],
  ['wireguard', 'refresh-server-ip-interval', 'refresh-server-ip-interval: 10'],
  ['wireguard', 'dialer-proxy', 'dialer-proxy: p'],
  ['openvpn', 'tls-auth', 'tls-auth: secret'],
  ['openvpn', 'tls-crypt', 'tls-crypt: secret'],
  ['openvpn', 'tls-crypt-v2', 'tls-crypt-v2: secret'],
  ['openvpn', 'comp-lzo', 'comp-lzo: yes'],
  ['openvpn', 'cipher', 'cipher: AES-128-CBC'],
  ['openvpn', 'data-ciphers', 'data-ciphers: [AES-128-CBC]'],
  ['openvpn', 'dev', 'dev: tap'],
  ['openvpn', 'remote-dns-resolve', 'remote-dns-resolve: true'],
  ['openvpn', 'dns', 'dns: [1.1.1.1]'],
  ['openvpn', 'dialer-proxy', 'dialer-proxy: p'],
].map(([type, key, option]) => ({ type, key, base: bases[type].off, option }))
// T18 masque: the pinned WARP shape loads; the modes and QUIC/stack knobs it
// does not implement must be rejected by name.
const t18Enabled = [
  // T33 implemented bbr-profile and bbr_meta_v1 (both load; the `impl` rows
  // below keep the load contract). The h2 CONNECT-IP transport, h3-l4proxy and
  // the gVisor stack stay named residuals.
  ['masque', 'network', 'network: h2'],
  ['masque', 'network', 'network: h3-l4proxy'],
  ['masque', 'ip-stack.mode', 'ip-stack: {mode: gvisor}'],
  ['masque', 'dialer-proxy', 'dialer-proxy: hop'],
].map(([type, key, option]) => ({ type, key, base: bases[type].off, option }))
// T20 easytier: values are explicit because several are lists/strings/ints.
const t20Enabled = [
  ['easytier', 'hostname', 'hostname: node'],
  ['easytier', 'ipv4', 'ipv4: 10.144.0.2/24'],
  ['easytier', 'dhcp', 'dhcp: true'],
  ['easytier', 'mapped-listeners', "mapped-listeners: ['tcp://127.0.0.1:3']"],
  ['easytier', 'exit-nodes', "exit-nodes: ['10.144.0.9']"],
  ['easytier', 'proxy-networks', "proxy-networks: ['10.0.0.0/24']"],
  ['easytier', 'accept-dns', 'accept-dns: true'],
  ['easytier', 'enable-exit-node', 'enable-exit-node: true'],
  ['easytier', 'private-mode', 'private-mode: true'],
  ['easytier', 'latency-first', 'latency-first: true'],
  ['easytier', 'enable-kcp-proxy', 'enable-kcp-proxy: true'],
  ['easytier', 'enable-quic-proxy', 'enable-quic-proxy: true'],
  ['easytier', 'tld-dns-zone', 'tld-dns-zone: et.internal'],
  ['easytier', 'tfo', 'tfo: true'],
  ['easytier', 'mptcp', 'mptcp: true'],
  ['easytier', 'interface-name', 'interface-name: eth0'],
  ['easytier', 'routing-mark', 'routing-mark: 100'],
  ['easytier', 'ip-version', 'ip-version: ipv4'],
  ['easytier', 'dialer-proxy', 'dialer-proxy: hop'],
  // The source only enables data encryption through the secure session.
  ['easytier', 'enable-encryption', 'enable-encryption: true'],
  ['easytier', 'local-private-key', 'local-private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='],
].map(([type, key, option]) => ({ type, key, base: bases[type].off, option }))
const allEnabled = [...uniqueEnabled, ...t13Enabled, ...t15Enabled, ...t16Enabled, ...t18Enabled, ...t20Enabled]

// No-op forms Mihomo accepts (checked against the binary when provided).
const noops = []
const add = (type, key, value, base = bases[type].off) => noops.push({ type, key, base, option: `${key}: ${value}` })
for (const type of ['socks5', 'http']) {
  for (const key of ['skip-cert-verify', 'sni', 'alpn', 'fingerprint', 'certificate', 'private-key', 'name-cert-verify']) {
    const value = key === 'skip-cert-verify' ? 'true' : key === 'alpn' ? '[h2]' : key === 'fingerprint' ? 'chrome' : key === 'certificate' ? 'x.pem' : key === 'private-key' ? 'k.pem' : 'example.org'
    add(type, key, value)
  }
}
for (const type of ['socks5', 'http', 'trojan', 'vless', 'anytls']) {
  add(type, 'smux', '{enabled: false}')
  add(type, 'tfo', 'false')
  add(type, 'mptcp', 'false')
  add(type, 'interface-name', "''")
  add(type, 'routing-mark', '0')
}
for (const type of ['socks5', 'trojan', 'vless', 'anytls', 'vmess']) {
  add(type, 'ech-opts', '{enable: false}')
  add(type, 'ech-opts', '{enable: false, config: x}')
}
for (const type of ['socks5', 'trojan', 'vless', 'anytls', 'vmess']) add(type, 'smux', '{enabled: true, protocol: h2mux}')
for (const type of ['socks5', 'trojan', 'vless']) add(type, 'smux', '{enabled: false}')
for (const type of ['socks5', 'trojan', 'vless']) add(type, 'grpc-opts', '{}')
for (const type of ['trojan', 'vless']) {
  add(type, 'grpc-opts', '{grpc-service-name: svc}')
  add(type, 'http-opts', '{path: [/x]}')
  add(type, 'h2-opts', '{host: [h.example]}')
  add(type, 'xhttp-opts', '{path: /x}')
}
for (const type of ['trojan', 'vless']) {
  add(type, 'http-opts', '{}')
  add(type, 'h2-opts', '{}')
}
// `reality-opts` and `jls-opts` require fields, so their empty form is invalid
// in Mihomo; both engines must reject it (covered by the enabled group).
add('trojan', 'shadow-tls-opts', '{}')
add('trojan', 'restls-opts', '{}')
add('vless', 'xhttp-opts', '{}')
add('vless', 'ech-opts', '{enable: true}') // TLS is off here: Mihomo ignores it
add('trojan', 'ss-opts', '{}')
add('ss', 'plugin', "''")
add('ss', 'plugin-opts', '{}')
add('ss', 'plugin-opts', '{mode: tls}')
add('ss', 'client-fingerprint', 'chrome') // no TLS on ss, and the plugin is refused
add('ss', 'udp-over-tcp', 'false')
for (const type of ['socks5', 'vless', 'anytls']) add(type, 'udp', 'false')
add('vless', 'packet-addr', 'false')
add('vless', 'xudp', 'false')
add('anytls', 'disable-reuse', 'false')
add('anytls', 'idle-session-timeout', '0')
add('socks5', 'bogus', '1')
// Keys another proxy type declares: the pinned decoder ignores them here.
for (const type of ['socks5', 'http']) {
  add(type, 'jls-opts', '{}')
  add(type, 'shadow-tls-opts', '{password: p}')
  add(type, 'restls-opts', '{password: p}')
  add(type, 'ech-opts', '{enable: true}')
  add(type, 'udp-over-tcp', 'true')
  add(type, 'udp-over-tcp-version', '2')
  add(type, 'ss-opts', '{enabled: true, password: p}')
}
for (const type of ['ss']) {
  add(type, 'shadow-tls-opts', '{password: p}')
  add(type, 'jls-opts', '{password: p, username: u}')
  add(type, 'restls-opts', '{password: p}')
  add(type, 'ech-opts', '{enable: true}')
}
for (const type of ['trojan', 'vless', 'anytls']) add(type, 'udp-over-tcp', 'true')
add('trojan', 'bogus', '{a: b}')
add('vless', 'ss-opts', '{enabled: true, password: p}')
add('anytls', 'client-metadata', "''")
// T11 families: no-op forms accepted by both engines.
for (const type of ['gost-relay', 'ssh', 'ssr']) {
  add(type, 'tfo', 'false')
  add(type, 'mptcp', 'false')
  add(type, 'interface-name', "''")
  add(type, 'routing-mark', '0')
  add(type, 'ip-version', "''")
}
for (const type of ['gost-relay', 'ssr']) add(type, 'udp', 'false')
add('gost-relay', 'forward', 'false')
add('gost-relay', 'mux', 'false')
for (const key of ['sni', 'skip-cert-verify', 'name-cert-verify', 'fingerprint', 'certificate', 'private-key', 'client-fingerprint']) {
  const value = key === 'skip-cert-verify' ? 'true' : key === 'fingerprint' ? 'chrome' : key === 'certificate' ? 'x.pem' : key === 'private-key' ? 'k.pem' : 'example.org'
  add('gost-relay', key, value)
}
add('ssh', 'private-key', "''")
add('ssh', 'private-key-passphrase', "''")
add('ssh', 'host-key', '[]')
add('ssh', 'host-key-algorithms', '[]')
add('ssr', 'protocol-param', "''")
add('ssr', 'obfs-param', "''")
// T18 masque: the pinned WARP shape's no-op forms (the endpoint key pin is the
// only verification, so name and TLS options do not change behaviour; the
// stack selection is wire-invisible and the resolver is opt-in).
for (const [key, value] of [
  ['sni', 'example.org'],
  ['skip-cert-verify', 'true'],
  ['name-cert-verify', 'example.org'],
  ['handshake-timeout', '5'],
  ['mtu', '1280'],
  ['uri', 'https://cloudflareaccess.com'],
  ['ipv6', 'fd00::2'],
  ['ip-stack', '{mode: auto}'],
  ['ip-stack', '{mode: mips}'],
  ['ip-stack', '{congestion-controller: cubic}'],
  ['remote-dns-resolve', 'false'],
  ['dns', '[]'],
  ['network', "''"],
]) {
  add('masque', key, value)
}

// T10 families: no-op forms accepted by both engines.
for (const type of ['tuic', 'hysteria', 'hysteria2']) {
  add(type, 'tfo', 'false')
  add(type, 'mptcp', 'false')
  add(type, 'interface-name', "''")
  add(type, 'routing-mark', '0')
  add(type, 'ip-version', "''")
}
for (const key of ['reduce-rtt', 'fast-open', 'udp-over-stream', 'disable-mtu-discovery']) add('tuic', key, 'false')
add('tuic', 'max-open-streams', '0')
for (const key of ['fast-open', 'disable-mtu-discovery']) add('hysteria', key, 'false')
add('hysteria', 'recv-window', '0')
add('hysteria', 'recv-window-conn', '0')
add('hysteria', 'hop-interval', '0')
add('hysteria', 'ports', "''")
add('hysteria', 'obfs', "''")
add('hysteria', 'protocol', 'udp')
add('hysteria2', 'up', "''")
add('hysteria2', 'down', "''")
add('hysteria2', 'ports', "''")
add('hysteria2', 'hop-interval', "''")
add('hysteria2', 'obfs', "''")
add('hysteria2', 'obfs-password', "''")
add('hysteria2', 'udp-mtu', '0')
add('hysteria2', 'cwnd', '0')
add('hysteria2', 'bbr-profile', "''")
add('hysteria2', 'realm-opts', '{enable: false}')
add('hysteria2', 'obfs-min-packet-size', '0')
add('hysteria2', 'obfs-max-packet-size', '0')

// T13/T17 families: no-op forms accepted by both engines.
for (const type of ['mieru', 'sudoku']) {
  add(type, 'udp', 'false')
  add(type, 'tfo', 'false')
  add(type, 'mptcp', 'false')
  add(type, 'interface-name', "''")
  add(type, 'routing-mark', '0')
  add(type, 'ip-version', "''")
}
add('mieru', 'multiplexing', 'MULTIPLEXING_OFF')
add('mieru', 'handshake-mode', 'HANDSHAKE_STANDARD')
add('mieru', 'handshake-mode', 'HANDSHAKE_NO_WAIT')
add('sudoku', 'multiplex', 'off')
add('sudoku', 'http-mask-mode', 'legacy')
add('sudoku', 'httpmask', '{disable: false}')
add('sudoku', 'enable-pure-downlink', 'true')
add('sudoku', 'http-mask', 'true')

// T15 shadowquic: no-op forms accepted by both engines.
for (const type of ['shadowquic']) {
  add(type, 'tfo', 'false')
  add(type, 'mptcp', 'false')
  // T28: accepted by both engines; a QUIC server socket is UDP, so the pinned
  // packet dialer never applies the TCP-only TFO/MPTCP options either.
  add(type, 'tfo', 'true')
  add(type, 'mptcp', 'true')
  add(type, 'interface-name', "''")
  add(type, 'routing-mark', '0')
  add(type, 'ip-version', "''")
  add(type, 'zero-rtt', 'false')
  add(type, 'udp-over-stream', 'false')
  add(type, 'disable-mtu-discovery', 'false')
  add(type, 'cwnd', '0')
  add(type, 'cwnd', '32')
  add(type, 'up', "''")
  add(type, 'down', "''")
  add(type, 'keep-alive-interval', '0')
  add(type, 'recv-window', '0')
  add(type, 'recv-window-conn', '0')
  add(type, 'max-datagram-frame-size', '0')
  add(type, 'max-open-streams', '0')
  add(type, 'quic-versions', '[]')
  // The pinned ShadowQuicOption does not declare tls/skip-cert-verify/udp;
  // Mihomo ignores them and the kernel leaves them unread for the same reason.
  add(type, 'skip-cert-verify', 'true')
  add(type, 'udp', 'false')
}
// T16 families: no-op forms accepted by both engines.
for (const type of ['wireguard', 'openvpn']) {
  add(type, 'udp', 'false')
  add(type, 'tfo', 'false')
  add(type, 'mptcp', 'false')
  add(type, 'interface-name', "''")
  add(type, 'routing-mark', '0')
  add(type, 'ip-version', "''")
  add(type, 'ip-stack', '{}')
}
add('wireguard', 'workers', '0')
add('wireguard', 'mtu', '0')
add('wireguard', 'persistent-keepalive', '0')
add('openvpn', 'comp-lzo', 'no')
add('openvpn', 'ping', '0')
add('openvpn', 'ping-restart', '0')
add('openvpn', 'tran-window', '0')
add('openvpn', 'handshake-timeout', '0')
add('openvpn', 'mtu', '0')
add('openvpn', 'key-direction', "''")

// T20 easytier: disabled booleans and the secure-mode/encryption combinations
// the source accepts (encryption is only meaningful together with secure mode).
for (const key of [
  'dhcp',
  'accept-dns',
  'enable-exit-node',
  'private-mode',
  'latency-first',
  'disable-p2p',
  'enable-kcp-proxy',
  'disable-kcp-input',
  'enable-quic-proxy',
  'disable-quic-input',
  'tfo',
  'mptcp',
]) {
  add('easytier', key, 'false')
}
add('easytier', 'udp', 'false')
add('easytier', 'no-listener', 'false')
add('easytier', 'interface-name', "''")
add('easytier', 'routing-mark', '0')
add('easytier', 'ip-version', "''")
add('easytier', 'secure-mode', 'true')
add('easytier', 'secure-mode', 'false')
add('easytier', 'enable-encryption', 'false')
add('easytier', 'enable-encryption', 'true, secure-mode: true')
add('easytier', 'encryption-algorithm', 'chacha20')
add('easytier', 'mtu', '1280')
add('easytier', 'mtu', '0')
add('easytier', 'state-dir', 'easytier/probe')
add('easytier', 'instance-name', 'probe')

// Implemented forms: options that used to be registered gaps and now have a
// real implementation. They must load in the Rust kernel (and in Mihomo when
// the base shape matches); the unit/integration tests in native-kernel cover
// the behaviour, this group only keeps the option matrix honest.
const implemented = []
const firstBatch = ['socks5', 'http', 'ss', 'trojan', 'vless', 'anytls', 'vmess', 'snell', 'trusttunnel', 'gost-relay', 'ssh', 'ssr', 'tuic', 'hysteria', 'hysteria2']
const tlsFamilies = ['socks5', 'http', 'trojan', 'vless', 'anytls', 'vmess', 'trusttunnel', 'gost-relay', 'tuic', 'hysteria', 'hysteria2']
const basicOption = 'tfo: true, mptcp: true, interface-name: lo0, routing-mark: 100, ip-version: ipv4'
for (const type of firstBatch) {
  const base = ['tuic', 'hysteria', 'hysteria2'].includes(type) ? bases[type].on : bases[type].off
  implemented.push({ type, key: 'basic-options', base, option: basicOption })
}
for (const type of tlsFamilies) {
  implemented.push({ type, key: 'fingerprint', base: bases[type].on, option: `fingerprint: ${pin}` })
  implemented.push({ type, key: 'name-cert-verify', base: bases[type].on, option: 'name-cert-verify: example.org' })
}
for (const type of ['tuic', 'hysteria', 'hysteria2']) {
  implemented.push({ type, key: 'ech-opts', base: bases[type].on, option: `sni: cover.test, ech-opts: ${valueFor('ech-opts')}` })
}
for (const [type, key, option] of [
  ['tuic', 'congestion-controller', 'congestion-controller: bbr'],
  ['tuic', 'cwnd', 'cwnd: 32'],
  ['tuic', 'recv-window-conn', 'recv-window-conn: 1024'],
  ['tuic', 'recv-window', 'recv-window: 1024'],
  ['tuic', 'disable-mtu-discovery', 'disable-mtu-discovery: true'],
  ['hysteria', 'recv-window-conn', 'recv-window-conn: 1024'],
  ['hysteria', 'recv-window', 'recv-window: 1024'],
  ['hysteria', 'disable-mtu-discovery', 'disable-mtu-discovery: true'],
  ['hysteria2', 'cwnd', 'cwnd: 32'],
  ['hysteria2', 'initial-stream-receive-window', 'initial-stream-receive-window: 1024'],
  ['hysteria2', 'max-stream-receive-window', 'max-stream-receive-window: 1024'],
  ['hysteria2', 'initial-connection-receive-window', 'initial-connection-receive-window: 1024'],
  ['hysteria2', 'max-connection-receive-window', 'max-connection-receive-window: 1024'],
]) {
  implemented.push({ type, key, base: bases[type].on, option })
}

// T30: datagram/UoT/session/fingerprint closure for vless, anytls, ss, vmess
// and hysteria2's uTLS name. Each form must load (behaviour is covered by the
// protocol and mihomo peer tests).
for (const [type, key, base, option] of [
  ['vless', 'udp', bases.vless.on, 'udp: true'],
  ['vless', 'xudp', bases.vless.on, 'udp: true, xudp: true'],
  ['vless', 'packet-addr', bases.vless.on, 'udp: true, packet-encoding: packetaddr'],
  ['vless', 'packet-encoding', bases.vless.on, 'udp: true, packet-encoding: xudp'],
  ['vless', 'client-fingerprint', bases.vless.on, 'client-fingerprint: chrome'],
  ['anytls', 'udp', bases.anytls.off, 'udp: true'],
  ['anytls', 'client-metadata', bases.anytls.off, 'client-metadata: m'],
  ['anytls', 'idle-session-check-interval', bases.anytls.off, 'idle-session-check-interval: 30'],
  ['anytls', 'idle-session-timeout', bases.anytls.off, 'idle-session-timeout: 30'],
  ['anytls', 'min-idle-session', bases.anytls.off, 'min-idle-session: 1'],
  ['anytls', 'disable-reuse', bases.anytls.off, 'disable-reuse: true'],
  ['anytls', 'client-fingerprint', bases.anytls.off, 'client-fingerprint: chrome'],
  ['anytls', 'jls-opts', bases.anytls.off, 'jls-opts: {username: u, password: p}'],
  ['anytls', 'shadow-tls-opts', bases.anytls.off, 'shadow-tls-opts: {password: p, version: 1}'],
  ['ss', 'udp-over-tcp', bases.ss.off, 'udp-over-tcp: true'],
  ['ss', 'udp-over-tcp-version', bases.ss.off, 'udp-over-tcp: true, udp-over-tcp-version: 2'],
  ['ss', 'plugin: obfs/http', bases.ss.off, 'plugin: obfs, plugin-opts: {mode: http, host: cover.test}'],
  ['ss', 'plugin: obfs/tls', bases.ss.off, 'plugin: obfs, plugin-opts: {mode: tls}'],
  ['ss', 'plugin: v2ray-plugin', bases.ss.off, 'plugin: v2ray-plugin, plugin-opts: {mode: websocket, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}'],
  ['ss', 'plugin: gost-plugin', bases.ss.off, 'plugin: gost-plugin, plugin-opts: {mode: websocket, tls: true, host: cover.test}'],
  ['vmess', 'udp', bases.vmess.off, 'udp: true'],
  ['vmess', 'packet-addr', bases.vmess.off, 'udp: true, packet-encoding: packetaddr'],
  ['vmess', 'xudp', bases.vmess.off, 'udp: true, packet-encoding: xudp'],
  ['vmess', 'packet-encoding', bases.vmess.off, 'udp: true, packet-encoding: xudp'],
  ['vmess', 'client-fingerprint', bases.vmess.on, 'client-fingerprint: chrome'],
  ['hysteria2', 'client-fingerprint', bases.hysteria2.on, 'client-fingerprint: chrome'],
  ['hysteria2', 'up', bases.hysteria2.on, 'up: 50 Mbps'],
  ['hysteria2', 'ports', bases.hysteria2.on, 'ports: "443,8443"'],
  ['hysteria2', 'hop-interval', bases.hysteria2.on, 'hop-interval: 10'],
  ['hysteria2', 'realm-opts', bases.hysteria2.on, 'realm-opts: {enable: true, server-url: "https://realm.example", stun-servers: ["stun.example:3478"]}'],
  ['hysteria2', 'obfs: gecko', bases.hysteria2.on, 'obfs: gecko, obfs-password: p, obfs-min-packet-size: 512, obfs-max-packet-size: 1200'],
  ['hysteria2', 'udp-mtu', bases.hysteria2.on, 'udp-mtu: 1200'],
  ['hysteria2', 'bbr-profile', bases.hysteria2.on, 'bbr-profile: standard'],
  ['vmess', 'mkcp-opts', bases.vmess.off, 'network: mkcp, mkcp-opts: {mtu: 1350, seed: s, header: srtp}'],
  ['vmess', 'mekya-opts', bases.vmess.on, 'network: mekya, mekya-opts: {url: "https://127.0.0.1:443/"}'],
  ['vmess', 'tlsmirror-opts', bases.vmess.on, 'tlsmirror-opts: {primary-key: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}'],
]) {
  implemented.push({ type, key, base, option })
}

// T32: TUIC v4/UDP/UoT and the hysteria v1 transport options. Each form must
// load in both engines (behaviour is covered by the peer/unit tests).
for (const [type, key, option] of [
  ['tuic', 'token', 'token: legacy'],
  ['tuic', 'udp-relay-mode', 'udp-relay-mode: quic'],
  ['tuic', 'fast-open', 'fast-open: true'],
  ['tuic', 'reduce-rtt', 'reduce-rtt: true'],
  ['tuic', 'udp-over-stream', 'udp-over-stream: true, udp-over-stream-version: 2'],
  ['tuic', 'bbr-profile', 'bbr-profile: standard'],
  ['tuic', 'congestion-controller:bbr_meta_v1', 'congestion-controller: bbr_meta_v1'],
  ['tuic', 'max-datagram-frame-size', 'max-datagram-frame-size: 1400'],
  ['tuic', 'max-udp-relay-packet-size', 'max-udp-relay-packet-size: 1252'],
  ['tuic', 'client-fingerprint', 'client-fingerprint: chrome'],
  ['hysteria', 'ports', 'ports: "443,8443"'],
  ['hysteria', 'hop-interval', 'hop-interval: 10'],
  ['hysteria', 'obfs', 'obfs: xplus'],
  ['hysteria', 'protocol', 'protocol: wechat'],
  ['hysteria', 'fast-open', 'fast-open: true'],
  ['hysteria', 'client-fingerprint', 'client-fingerprint: chrome'],
  ['shadowquic', 'congestion-controller', 'congestion-controller: bbr'],
  ['shadowquic', 'congestion-controller:bbr_meta_v1', 'congestion-controller: bbr_meta_v1'],
  ['shadowquic', 'bbr-profile', 'bbr-profile: aggressive'],
  ['shadowquic', 'cwnd', 'cwnd: 64'],
  ['shadowquic', 'up', 'up: 50 Mbps'],
  ['shadowquic', 'down', 'down: 50 Mbps'],
]) {
  const base = type === 'shadowquic' ? bases.shadowquic.off : bases[type].on
  implemented.push({ type, key, base, option })
}

// T31 repair: a hysteria2 `dialer-proxy` chain is accepted at load (the pinned
// client accepts it) and refused only by the association at dial time, so the
// config must load; a load-time rejection here would hide that regression.
implemented.push({
  type: 'hysteria2',
  key: 'dialer-proxy',
  base: bases.hysteria2.on,
  option: 'dialer-proxy: hop',
  extra: '  - {name: hop, type: socks5, server: 127.0.0.1, port: 1080}\n',
})

// T28 second batch: the shared stream dialer families (mieru/sudoku) now take
// the BasicOption knobs, the shadowquic QUIC endpoint applies the UDP-relevant
// ones, masque maps its QUIC controller, and trojan implements `ss-opts`.
for (const type of ['mieru', 'sudoku']) {
  implemented.push({ type, key: 'basic-options', base: bases[type].off, option: basicOption })
}
// T35: the WireGuard userspace carrier applies interface-name/routing-mark to
// its UDP socket and ip-version to peer/target resolution; tfo/mptcp are
// TCP-only and therefore no-ops on a UDP carrier (pinned semantics).
implemented.push({ type: 'wireguard', key: 'basic-options', base: bases.wireguard.on, option: basicOption })
for (const [key, option] of [['tfo', 'tfo: true'], ['mptcp', 'mptcp: true'], ['interface-name', 'interface-name: lo0'], ['routing-mark', 'routing-mark: 100'], ['ip-version', 'ip-version: ipv4']]) {
  implemented.push({ type: 'wireguard', key, base: bases.wireguard.on, option })
}
for (const [key, option] of [['tfo', 'tfo: true'], ['mptcp', 'mptcp: true'], ['interface-name', 'interface-name: lo0'], ['routing-mark', 'routing-mark: 100'], ['ip-version', 'ip-version: ipv4']]) {
  implemented.push({ type: 'openvpn', key, base: bases.openvpn.on, option })
}
for (const type of ['wireguard', 'openvpn']) {
  implemented.push({ type, key: 'ip-stack.mode', base: bases[type].on, option: 'ip-stack: {mode: gvisor}' })
  implemented.push({ type, key: 'ip-stack.congestion-controller', base: bases[type].on, option: 'ip-stack: {congestion-controller: bbr}' })
}
implemented.push({
  type: 'shadowquic',
  key: 'basic-options',
  base: bases.shadowquic.off,
  option: 'interface-name: lo0, routing-mark: 100, ip-version: ipv4',
})
implemented.push({
  type: 'masque',
  key: 'congestion-controller',
  base: bases.masque.off,
  option: 'congestion-controller: bbr, cwnd: 32',
})
implemented.push({
  type: 'trojan',
  key: 'ss-opts',
  base: bases.trojan.off,
  option: 'ss-opts: {enabled: true, method: AES-256-GCM, password: p}',
})
for (const type of ['trojan', 'vless', 'vmess']) {
  const serverName = type === 'trojan' ? 'sni' : 'servername'
  implemented.push({
    type,
    key: 'reality-opts',
    base: bases[type].on,
    option: `network: grpc, ${serverName}: cover.test, client-fingerprint: chrome, reality-opts: {public-key: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc', short-id: '0123', support-x25519mlkem768: true}`,
  })
}

// T33: trojan's shared ShadowTLS/JLS layer and uTLS name, trusttunnel's
// `_udp2` packet stream and its uTLS name, and gost-relay's uTLS name. Each
// form must load in the Rust kernel (the peer tests cover the behaviour).
for (const [type, key, base, option] of [
  ['trojan', 'shadow-tls-opts', bases.trojan.off, 'shadow-tls-opts: {password: p, version: 1}'],
  ['trojan', 'jls-opts', bases.trojan.off, 'jls-opts: {username: u, password: p}'],
  ['trojan', 'client-fingerprint', bases.trojan.off, 'client-fingerprint: chrome'],
  ['trusttunnel', 'udp', bases.trusttunnel.off, 'udp: true'],
  ['trusttunnel', 'client-fingerprint', bases.trusttunnel.off, 'client-fingerprint: chrome'],
  ['gost-relay', 'client-fingerprint', bases['gost-relay'].on, 'client-fingerprint: chrome'],
  ['masque', 'bbr-profile', bases.masque.off, 'bbr-profile: standard'],
  ['masque', 'congestion-controller:bbr_meta_v1', bases.masque.off, 'congestion-controller: bbr_meta_v1'],
  ['sudoku', 'udp', bases.sudoku.off, 'udp: true'],
  ['mieru', 'udp', bases.mieru.off, 'udp: true'],
]) {
  implemented.push({ type, key, base, option })
}

// Enabled forms: every one must be rejected by name.

function parseArgs(argv) {
  const options = { rust: null, mihomo: null, out: null }
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === '--rust') options.rust = argv[++index]
    else if (argv[index] === '--mihomo') options.mihomo = argv[++index]
    else if (argv[index] === '--out') options.out = argv[++index]
    else throw new Error(`unknown argument ${argv[index]}`)
  }
  if (!options.rust) throw new Error('provide --rust <billow-kernel binary>')
  return options
}

const options = parseArgs(process.argv.slice(2))
const binary = resolve(options.rust)
const mihomo = options.mihomo ? resolve(options.mihomo) : null
const help = spawnSync(binary, ['--help'], { encoding: 'utf8' })
if (help.status !== 0 || !help.stdout.includes('--strict')) {
  throw new Error('the Rust option probe needs a billow-kernel binary with --check --strict')
}
const dir = mkdtempSync(join(tmpdir(), 'kernel-option-probe-'))
const lines = []
const problems = []
let rustPort = 17991

function runCase({ type, key, base, option }, expectReject, group) {
  const config = join(dir, `${group}-${type}-${key}.yaml`.replace(/[^a-z0-9.-]/gi, '-'))
  writeFileSync(
    config,
    `mixed-port: 1\nproxies:\n  - {name: p, type: ${type}, ${base}, ${option}}\nrules:\n  - 'MATCH,p'\n`,
  )
  rustPort = rustPort === 17991 ? 17992 : 17991
  const rust = spawnSync(binary, [config, '--check', '--strict', '--port', String(rustPort)], { encoding: 'utf8' })
  const rustRejected = rust.status !== 0
  const rustNamed = `${rust.stderr}`.includes(`'${key}'`)
  let mihomoVerdict = '-'
  if (mihomo) {
    const peerDir = mkdtempSync(join(dir, 'peer-'))
    const run = spawnSync(mihomo, ['-t', '-d', peerDir, '-f', config], { encoding: 'utf8' })
    mihomoVerdict = run.status === 0 ? 'accept' : 'reject'
    rmSync(peerDir, { recursive: true, force: true })
  }
  const label = `${group.padEnd(7)} ${type.padEnd(7)} ${key.padEnd(28)}`
  const verdict = `rust=${rustRejected ? 'reject' : 'accept'} mihomo=${mihomoVerdict}`
  if (expectReject) {
    if (!rustRejected || !rustNamed) problems.push(`${type}/${key}: an enabled option was accepted or not named`)
    if (!registered(type, key)) problems.push(`${type}/${key}: rejected but not registered as notImplemented`)
    // A form Mihomo itself rejects needs no implementation; both engines
    // rejecting it is the correct outcome and is recorded as such.
  } else {
    if (rustRejected) problems.push(`${type}/${key}: a no-op form was rejected (${`${rust.stderr}`.trim().split('\n')[0] ?? ''})`)
    if (mihomo && mihomoVerdict !== 'accept') problems.push(`${type}/${key}: Mihomo rejects a case listed as a no-op`)
  }
  lines.push(`${label} ${verdict}${rustRejected && rustNamed ? '' : expectReject ? '' : ''}`)
}

function runImplemented({ type, key, base, option, extra = '' }) {
  const config = join(dir, `impl-${type}-${key}.yaml`.replace(/[^a-z0-9.-]/gi, '-'))
  writeFileSync(
    config,
    `mixed-port: 1\nproxies:\n  - {name: p, type: ${type}, ${base}, ${option}}\n${extra}rules:\n  - 'MATCH,p'\n`,
  )
  rustPort = rustPort === 17991 ? 17992 : 17991
  const rust = spawnSync(binary, [config, '--check', '--strict', '--port', String(rustPort)], { encoding: 'utf8' })
  const rustRejected = rust.status !== 0
  let mihomoVerdict = '-'
  if (mihomo) {
    const peerDir = mkdtempSync(join(dir, 'peer-'))
    const run = spawnSync(mihomo, ['-t', '-d', peerDir, '-f', config], { encoding: 'utf8' })
    mihomoVerdict = run.status === 0 ? 'accept' : 'reject'
    rmSync(peerDir, { recursive: true, force: true })
  }
  if (rustRejected) {
    problems.push(`${type}/${key}: an implemented option was rejected (${`${rust.stderr}`.trim().split('\n')[0] ?? ''})`)
  }
  if (mihomo && mihomoVerdict !== 'accept') {
    problems.push(`${type}/${key}: Mihomo rejects a case listed as implemented`)
  }
  lines.push(`impl    ${type.padEnd(7)} ${key.padEnd(28)} rust=${rustRejected ? 'reject' : 'accept'} mihomo=${mihomoVerdict}`)
}

// Rows can enter through both the general option table and a family table.
// Keep different values for a field, but launch each identical probe once.
function uniqueCases(cases) {
  return [...new Map(cases.map((entry) => [
    JSON.stringify([entry.type, entry.key, entry.base, entry.option, entry.extra ?? '']), entry,
  ])).values()]
}

const noopCases = uniqueCases(noops)
const implementedCases = uniqueCases(implemented)
const enabledCases = uniqueCases(allEnabled)
for (const entry of noopCases) runCase(entry, false, 'noop')
for (const entry of implementedCases) runImplemented(entry)
for (const entry of enabledCases) runCase(entry, true, 'enabled')

// A family the matrix cannot compare: its pinned base configuration itself
// selects behaviour this kernel rejects, so every row would report the base's
// rejection instead of the option under test. It is named here rather than
// dropped silently.
const skipped = []
const header = [
  '# Proxy option matrix: no-op forms must load, enabled forms must be rejected.',
  `# rust: ${binary}`,
  `# mihomo: ${mihomo ?? '(not provided: only the Rust verdict was checked)'}`,
  `# no-op cases: ${noopCases.length}, implemented cases: ${implementedCases.length}, enabled cases: ${enabledCases.length}, problems: ${problems.length}`,
  '# note: client-fingerprint `impl` rows are approximations (closest rustls profile, no uTLS ClientHello); see t30-option-closure.json `approximations_counted_as_residual`.',
  '# command: node tool/kernel-compat/option-probe.mjs --rust <billow-kernel> --mihomo <mihomo>',
  ...skipped.map(([type, reason]) => `# skipped: ${type} (- ${reason})`),
  '',
]
const text = [...header, ...lines, ...(problems.length ? ['', ...problems.map((problem) => `PROBLEM ${problem}`)] : [])].join('\n') + '\n'
if (options.out) writeFileSync(options.out, text)
process.stdout.write(text)
if (problems.length) {
  console.error(`${problems.length} option-matrix problem(s)`)
  process.exitCode = 1
}
