# Billow native Rust kernel

An embeddable proxy engine plus a standalone process entry. No Tauri or other
GUI dependency; the library crate also builds as a `staticlib` so the iOS
Network Extension (T3/T7) can link it directly.

The engine provides mixed and dedicated HTTP and SOCKS listeners (SOCKS4/4a
CONNECT, SOCKS5 CONNECT and UDP ASSOCIATE), a strict subset of the clash
configuration, `DIRECT`/`REJECT` and the protocol outbounds below with their
transports and UDP associations. T9 added `vmess` (AEAD header), `snell`
(v1-v3) and `trusttunnel` (TLS + HTTP/2 CONNECT). T11 added `gost-relay`
(relay v2: TCP/TLS/auth/`forward`), `ssh` (password and inline-PEM key auth,
host-key pinning, `direct-tcpip`) and `ssr` (every pinned stream cipher,
protocol plugin and obfs plugin, plus the UDP association). T12 completed the
SSR plugin layers and the gost-relay UDP association and smux session. T10
added the QUIC families `tuic` (v5 `uuid`/`password`), `hysteria` (v1) and
`hysteria2` (HTTP/3 auth + TCP/UDP), all over `quinn` 0.11. T27 implemented the
per-outbound `BasicOption` dialer knobs, the TLS certificate-identity options,
the QUIC congestion/window tuning and socks5 `UDP ASSOCIATE`. T32 closed the
remaining TUIC/ShadowQUIC/Hysteria-v1 options: TUIC v4 (`token`/BLAKE3), both
UDP relay carriers, `udp-over-stream`, datagram sizing, `fast-open` and
`bbr-profile`; ShadowQUIC's private Brutal negotiation plus its
`congestion-controller`/`cwnd`/`bbr-profile`; and Hysteria v1 port hopping, the
XPlus obfuscator, the `wechat` transport, `fast-open` and the `udp=1` session.
Hysteria v1 and Hysteria2 support port hopping through packet-capable
`dialer-proxy` routes. V1 replaces the direct UDP socket or relay association
and retains the existing QUIC connection. V2 changes the destination port
on the same socket or association. A relay that binds to one destination,
such as plain VMess UDP or Gost Relay, cannot carry a multi-port Hysteria2
session.
The residuals are `shadowquic zero-rtt`/QUIC v2 and Hysteria v1 `faketcp` at
dial time.
T33 closed the masque/mieru/sudoku/trojan/trusttunnel/gost option rows it
could implement: trojan now shares the T31 anytls ShadowTLS/JLS layer
(`shadow-tls-opts` v1/v2, `jls-opts`) and applies `client-fingerprint`; the
masque `_udp2`-style `bbr-profile` and `bbr_meta_v1` controller load (quinn
BBR approximation, like T32's QUIC families); trusttunnel implements the
`_udp2` h2 packet stream (a domain destination resolves through the session
`hosts`/DNS and the proxy's `ip-version`, as the pinned `ResolveUDP` does)
and `client-fingerprint`; gost-relay applies
`client-fingerprint`; sudoku implements the KIP `StartUoT` association.
The remaining rows are named residuals with pinned-source citations:
masque `network: h2`/`h3-l4proxy` and `ip-stack.mode: gvisor`, mieru
`udp`/`multiplexing`/`traffic-pattern`, and sudoku `http-mask-mode`
(the local verification output).
T13 added `mieru`
(single-session TCP, an independent implementation of the published protocol).
T17 added `sudoku` as a translation of the pinned GPL-3.0 `transport/sudoku`
(TCP with the legacy HTTP mask, the pure and packed downlink codecs, the three
record AEAD methods, the session mux and the KIP `StartUoT` UDP association;
the HTTP tunnel modes are rejected by name), so the kernel workspace is now GPL-3.0-only (see
[License](#license) and `THIRD_PARTY_NOTICES.md`). T14 added
`masque` as an RFC 9298 CONNECT-UDP client over HTTP/3, reusing the T10
`quinn` profile for the UDP association. T18 added the pinned Cloudflare WARP
shape: RFC 9484 CONNECT-IP with the key-derived client certificate, endpoint-key
pinning, `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT` capsules, IPv4/IPv6 packets in
HTTP Datagrams, a minimal in-tree IPv4/IPv6/UDP stack and tunnel DNS. T21 added
TCP over CONNECT-IP with an in-tree minimal TCP client (active open, data/ACK,
retransmission, half-close); the RFC 9298 CONNECT-UDP subset still carries UDP
only, and the `h2`/`h3-l4proxy` modes stay rejected by name. T15 added `shadowquic`: the JLS ClientHello /
ServerHello random seal is an independent implementation of the locked
`jls-tls` algorithm, injected into rustls's own ClientHello through a
recorded-random replay, over the same `quinn` transport. T16 added the
protocol halves of `wireguard` (Noise IK handshake, cookie reply, transport
keys, replay window and keepalive, verified against the locked
`metacubex/wireguard-go` device) and `openvpn` (UDP/TCP control channel,
TLS 1.2/1.3 client authentication, key-method 2 and the AEAD data channel,
verified against OpenVPN 2.7.9). T19 added the mesh adapters: `tailscale`
(Noise IK registration, streaming network maps, MagicDNS and a DERP
carrier for WireGuard TCP/UDP) and `zerotier` (identity proof of work,
planet/moon parsing, VL1 armor and HELLO/OK/WHOIS/ECHO, VL2 frame payload).
T35 wires both packet families into a shared userspace L3 stack
(`src/outbound/l3/`, smoltcp over a bounded IP-packet device): `dial()` returns
a real TCP stream and the TUN/UDP paths get a real UDP association. WireGuard
peers handshake lazily (the first packet or the selected dial), so one dead
peer does not block another; TCP dials over the 16-socket limit wait in a
bounded queue and sockets carry a 60 s timeout/30 s keepalive. TCP and UDP
round trips are verified against the locked `wireguard-go` device, including
two peers selected by `allowed-ips` and a live/dead peer pair. OpenVPN is
verified against 2.7.9 over both UDP and TCP framing, with `PUSH_REPLY`
timers/DNS and `ping`/`ping-restart`; the default `--dev null` peer covers the
control/key path, and an opt-in Docker peer runs a real `--dev tun0` server with
TCP/UDP echo, verified end to end (see `tests/openvpn_docker.rs`). Device/TUN ownership stays with the device layer. T20 translates EasyTier's locked LGPL-3.0-or-later source for the
cleartext host/discovery path: the real `DefaultHasher`-based
`network_secret_digest`, peer-manager frame, `HandshakeRequest`,
`PeerManagerHeader` and PingPong are implemented and verified against the
pinned wasm core. The Noise XX handshake and secure-datagram AES-GCM/ChaCha20
data path are also translated and verified against the pinned core with
`secure-mode: true`/`enable-encryption: true`. `outbound/easytier.rs` is an
LGPL derivative; the workspace is distributed under GPL-3.0-only. See
`THIRD_PARTY_NOTICES.md` and
`third_party/EasyTier-LGPL-3.0.txt`. The T10/T14/T15/T16/T19/T20
families are partial: their gaps are named in
[Not implemented](#not-implemented) and in
`tool/kernel-compat/rust-mapping.json`.
T22 added DNS and `hosts`: the pinned domain trie, UDP/TCP/DoT/DoH upstreams,
nameserver policies, fallback filters, `respect-rules`, the three enhanced
modes, fake-ip allocation and destination rebuild, and the optional DNS server
on `dns.listen` (see [DNS and hosts](#dns-and-hosts-t22)). T25 implements the
Billow-consumed RESTful control interface (see [Control API](#control-api-t25)):
`/version`, `/configs` (GET/PATCH/PUT reload), `/proxies` (list/detail/select/
delay), `/rules`, `/connections` (list + close), `/providers/proxies` and
`/providers/rules` (list/update), `/logs`, `/traffic`, `/memory`, `secret`
auth, CORS, and the TCP/Unix/TLS controller listeners. **Not implemented
yet** (rejected with
`[unsupported]`, never ignored): `redir`/`tproxy`, the
families listed under
[Protocol families outside this slice](#protocol-families-outside-this-slice),
and the protocol options listed in [Not implemented](#not-implemented). T24
implements the rule types, rule/proxy providers, GEO/MRS reads and Billow's
effective override configuration, T23 implements proxy groups, selection and
health checks (`select`/`url-test`/`fallback`/`load-balance`, nested groups,
provider `use`, filters, latency probes and a selection cache), and T25 exposes
the control API. The remaining configuration-plane ownership is split across
T22/T25 and is named at each boundary.

T7 added the iOS Packet Tunnel data plane; T26 generalised the same userspace
stack behind `--features device-vpn`, with `ios-vpn`, `android-vpn` and
`desktop-tun` as the three device entries (all off by default, so other builds
and the mixed listener are unchanged). `src/ios_vpn.rs` is the `billow_ios_vpn_*` C ABI of
`src-tauri/gen/apple/network-extension/RustExtension/include/billow_ios_vpn.h`,
and `src/tunnel/` is the shared userspace IP stack. It terminates the device's TCP
(passive open in `tunnel/tcp_server.rs`) and UDP (the same outbound
associations the mixed listener uses, including the SOCKS5 relay) in userspace, routes every flow through
the engine (rules, proxy groups, `dialer-proxy`, DIRECT, `:53` DNS hijack
through the configured resolver), and shares `outbound/ipstack` with MASQUE so
a desktop TUN (T6) can reuse the same codec. `IN-TYPE,TUN` now loads and
matches. Bounds (flows, queues, associations, buffers) and the
`billow_ios_vpn_stats` high-water counters are recorded in
the local verification output; the device memory/reclaim entry
(R3/R4) is `docs/testing/2026-11-23-ios-rust-extension-memory.md`. Everything
was verified on macOS and in the iOS simulator; no physical device was
available, so the extension's device peak and termination evidence are pending.

T26 added the Android VpnService entry behind `--features android-vpn`
(`src/android_vpn.rs`). Android's host process owns the `VpnService` TUN
`ParcelFileDescriptor`, clears `FD_CLOEXEC` and reports the fd; the Rust host
`profile.rs`/`process` launch then passes it as `--tun-fd <fd>` instead of
writing `tun.file-descriptor` into the YAML (the YAML `tun` block is stripped
for this engine on Android/iOS; desktop keeps it, see T34 below). The CLI starts `AndroidVpn`, whose reader
thread polls the fd and feeds `Tunnel::ingest`, and whose bounded writer queue
writes emitted IP packets back. `stop`/`Drop` joins both threads, closes the
fd and stops the engine. The host stops the Android Rust child before it
closes its own descriptor on disconnect, engine switch and a failed restart
(a reload of the same stripped YAML would otherwise be a no-op); on a revoke
the system invalidates the fd first, the pump reports `running: false`, and the
CLI exits non-zero so the host no longer sees a live process with a dead data
plane. The `billow_android_vpn_*` C ABI in the same module is the in-process
embed point (`start(fd, home)`, `stop`, `reload`, `stats`); a successful
`start` takes the fd and a failed one leaves it open for the caller to close
once. The packaged Android kernel uses the `--tun-fd` process route. Host-side
tests use a `UnixDatagram` pair as the packet descriptor and cover TCP
bidirectional data, UDP, DNS hijack, reload, stop/release, revoked fd, failed
start ownership and invalid fds (`tests/android_tunnel.rs`), and the host
wiring is covered in `src-tauri/src/profile.rs` tests. The Android target build
needs the NDK and is not available in this environment; the exact failure and
the device entry are recorded in
the local verification output, and real-device
traffic remains pending.

T34 adds the desktop TUN data plane behind `--features desktop-tun` and the
CLI's `--tun`. The kernel parses `tun` strictly (`enable`, `device`, `stack`,
`mtu`, `auto-route`, `auto-detect-interface`, `strict-route`, `dns-hijack`,
`dns-mode`, `inet6-address`, `iproute2-table-index` (default 2022; 0 and
reserved 253/254/255 rejected), `iproute2-rule-index` (default 9000; 0
rejected), `route-address`, `route-exclude-address`, and the legacy
`inet4-route-address`, `inet6-route-address`, `inet4-route-exclude-address` and
`inet6-route-exclude-address`). The desktop runner combines all configured
prefixes and applies inclusions and exclusions by actual IP family. The
controller preserves the individual list keys. Billow's desktop settings show
the combined profile ranges. An explicit settings override replaces all three
spellings for that list.
The kernel uses its in-tree userspace IP stack for `mips`, `mixed`, `gvisor`
and `system`. The controller reports `system` as `mixed`. Unknown keys and
non-53 `dns-hijack` entries are rejected. An enabled block is retained for
desktop `Engine::Rust`. `dns-hijack` is parsed into an address-port set with
pinned `ShouldHijackDns` matching (exact target, or an unspecified entry for
any target on port 53); the device DNS addresses (`tun4+1:53`, `tun6+1:53`)
are appended as pinned does, so an unlisted target goes through the normal
flow while `dns-mode: native` is still answered. `src/desktop_tun/`
creates macOS `utun` (control socket + `UTUN_OPT_IFNAME`;
`tun.device: utunN` maps to Darwin `sc_unit = N + 1`, empty/non-matching is
`0` = auto; 4-byte big-endian `AF_INET`/`AF_INET6` framing), Linux
`/dev/net/tun` (`TUNSETIFF`, `IFF_TUN|IFF_NO_PI`, raw IP) or Windows Wintun
(the shipped `wintun.dll`; a full send ring is a counted drop). The IPv4
address is derived from `dns.fake-ip-range` (pinned: address part narrowed to
/30; absent = `198.18.0.1/30`), IPv6 uses `tun.inet6-address` (default
`fdfe:dcba:9876::1/126`), `ipv6: false` clears the IPv6 address/routes/DNS and
`tun.mtu` absent means 9000. Routes follow pinned `BuildAutoRouteRanges`: a
non-empty `route-address` installs only those prefixes (macOS also adds the TUN
subnet); otherwise macOS installs the sub-ranges `1.0.0.0/8` … `128.0.0.0/1`
(IPv6 mirrors it with `100::/8` … `8000::/1`). Linux installs the routes in a
dedicated policy table (default 2022). Its policy rules (base 9000, offsets
0, 1, 2 and 10) preserve more specific main-table routes for non-DNS traffic
and honor sockets bound to a physical source address. Unbound connections to
other destinations and port 53 use the tunnel when its table covers the
destination. The IPv4 TUN subnet has its own destination rule. The runner
checks for occupied priorities and tables before touching the device; a missing table
(`FIB table does not exist.`/`Dump terminated`) is treated as empty, and other
precheck failures are wrapped as `desktop-tun: Linux route precheck failed`.
`route-exclude-address` is a CIDR set difference that stays covered by the main
table. Windows sets the
interface metric to 0 and installs `add route prefix=... interface=...
metric=0`, restoring `metric=automatic` on teardown. `dns-mode: native|hijack`
points the system resolver at `tun4+1`/`tun6+1` (Linux `resolvectl`, Windows
`netsh` with saved restore, macOS `networksetup` service lookup/save; a utun
has no networksetup service, so macOS warns and leaves DNS unchanged); the
default is disabled. On Linux, `strict-route` with `auto-route` installs an
IPv6 unreachable policy at the configured rule priority when the TUN device
has no IPv6 address. The rule stays installed across strict-to-strict device
replacements and rollback, including changes of policy priority. Turning off
strict routing or stopping the tunnel releases it.
A dual-stack TUN keeps its normal IPv6 routing. macOS and Windows still
require a detected physical interface for strict mode and report the limited
semantics in a warning. `auto-detect-interface` parses
`route -n get default` / `ip route show default` / the Windows PowerShell route
probe and installs that interface as the process-wide default bind for
kernel-originated sockets: proxy-server dials, DIRECT TCP/UDP, DNS queries,
mKCP, provider downloads and group/controller DIRECT probes. Desktop TUN
monitors the uplink when auto-route or auto-detection is active, including
profiles without Smart or system DNS. When auto-detection is enabled, new
outbound sockets use the newly selected interface. Path-change events clear
upstream DNS state and retire reusable carriers for proxy and TUN traffic.
Desktop proxy profiles, including subscription-backed groups, detect the
change without TUN and leave unrelated DIRECT connections alone. Wake on an
unchanged path leaves active streams intact. The Linux
`tool/kernel-compat/linux-tun-policy.py --handover` probe verifies that the
remote server sees the expected source address after a switch in either
direction. WireGuard and
OpenVPN carrier sockets now bind through `outbound::bind_udp` /
`udp_socket_std_blocking` / `tcp_stream_std_blocking`, so a desktop TUN does not
capture them (T35). Tailscale uses the shared TCP dialer for control and
DERP, and the shared UDP socket helpers for LAN discovery. EasyTier retains its own sockets. The reader thread feeds `Tunnel::ingest` (the
same T7 stack), the bounded device sink/writer thread writes replies, and stop
(including a partial route/DNS apply) removes exactly the
routes/addresses/DNS changes this process added, clears the bind and closes the
device. The host writes `tun.enable` from its TUN switch and launches the Rust
process with `--tun`; `--check` validates the configuration and never creates a
device. Configuration strictness, utun framing, the fd pump over a
`UnixDatagram` pair, DNS-hijack targeting, route and DNS planning/rollback are
covered by `tests/desktop_tunnel.rs`; `tests/cli/desktop.rs` proves `--check`/
`--tun --check` do not create a device. Real `utun` creation needs root or the
`TunGrant` setuid authorization and is an `#[ignore]`d test here; Linux and
Windows device/DNS/route execution compiles by `cfg` but has no run on this
host, so their real-device acceptance remains pending.

## License

The kernel workspace is **GPL-3.0-only**. The `sudoku` outbound is a
translation of Mihomo's GPL-3.0 `transport/sudoku`; no permissive licence can
cover that derivative, so `native-kernel/Cargo.toml` declares
`license = "GPL-3.0-only"`, `COPYING.GPL-3.0` carries the full text (identical
to the repository root `LICENSE`), and `THIRD_PARTY_NOTICES.md` lists every
translated file and its upstream source. A binary that links `billow-kernel`
must therefore be distributed under the GPL-3.0, including source availability
for the combined work. `src/keys.rs` (`sudoku_seed`) and `src/proxies.rs`
(`SudokuOutbound`, `parse_sudoku`) are mixed files: the GPL-derived item
carries its own `SPDX-License-Identifier: GPL-3.0-only` header and the rest of
the file is original MIT code. The other vendored or derived material and its
licences
(Go standard library `math/rand` data under BSD-3-Clause, `jls-tls`, the Rust
crate licences) are recorded in the same notices file.

## Layout

```
native-kernel/
├── Cargo.toml, Cargo.lock          # workspace (resolver 2), lockfile committed
└── crates/
    ├── billow-kernel/              # library (rlib + staticlib)
    │   ├── src/config.rs           # strict YAML/rule/provider parsing
    │   ├── src/dns.rs              # hosts, DNS clients (UDP/TCP/DoT/DoH), policies,
    │   │                           # fake-ip, DNS server, rule-time resolution
    │   ├── src/geodata.rs          # MRS, GeoSite.dat/GeoIP.dat protobuf, MaxMind DB
    │   ├── src/provider.rs         # file/http/inline providers, filters, generation swaps
    │   ├── src/proxies.rs          # strict `proxies:` option tables
    │   ├── src/outbound/           # socks5, http, ss, trojan, vless, anytls, vmess, snell,
    │   │                           # trusttunnel, gost-relay, ssh, ssr, mieru, sudoku,
    │   │                           # masque
    │   │                           # (CONNECT-UDP; CONNECT-IP in masque_ip with
    │   │                           # ipstack, the WARP key/certificate in warp
    │   │                           # and the TCP client in tcp),
    │   │                           # shadowquic + jls (recorded-random TLS hook),
    │   │                           # wireguard (Noise IK/transport), openvpn
    │   │                           # (control/TLS/key-method 2/AEAD data channel),
    │   │                           # tailscale (registration, maps, DERP + WireGuard),
    │   │                           # zerotier (identity/planet/VL1/VL2) and
    │   │                           # easytier (LGPL cleartext host/discovery),
    │   │                           # quic, h3 + tls, ws, h2
    │   ├── src/keys.rs             # EVP_BytesToKey, HKDF-SHA1, trojan key, uuid
    │   ├── src/rules.rs            # compiled rule set, logic, SUB-RULE, RULE-SET
    │   ├── src/inbound.rs          # SOCKS4/4a, SOCKS5 and HTTP handshakes, authentication
    │   ├── src/engine.rs           # listener, sessions, bounded relay, lifecycle
    │   ├── src/ios_vpn.rs          # billow_ios_vpn_* C ABI (feature `ios-vpn`)
    │   ├── src/android_vpn.rs      # VpnService fd pump + billow_android_vpn_* ABI
    │   │                           # (feature `android-vpn`, CLI `--tun-fd`)
    │   ├── src/desktop_tun/        # desktop TUN: utun//dev/net/tun/Wintun device,
    │   │                           # route planning/rollback and the bounded pump
    │   │                           # (feature `desktop-tun`, CLI `--tun`)
    │   ├── src/tunnel/             # shared userspace IPv4/IPv6 data plane (feature
    │   │                           # `device-vpn`): passive TCP (tcp_server.rs),
    │   │                           # UDP associations (udp.rs), rule/group/outbound
    │   │                           # routing (route.rs), device config staging
    │   │                           # (stage.rs)
    │   ├── src/identity.rs         # uuid / pid / version / listener / config digest
    │   ├── examples/embed.rs       # embedding example
    │   └── tests/                  # config, resources (rules/providers/GEO/updates),
    │                               # protocols (loopback peers), sessions,
    │                               # mihomo_peers (pinned Mihomo),
    │                               # ios_tunnel/android_tunnel (device data planes),
    │                               # quic_peers (QUIC including ShadowQUIC recovery),
    │                               # wireguard_peer/openvpn_peer (controlled peers),
    │                               # data/shadowquic-jls.txt (locked JLS hello vectors),
    │                               # cli/family args, common/ helpers
    └── billow-kernel-cli/          # binary `billow-kernel`
        └── tests/cli.rs            # drives the real process: inbound, outbound, restart
```

## Supported configuration

Top-level keys: `mixed-port` (HTTP and SOCKS4/4a/5), `port` (HTTP),
`socks-port` (SOCKS4/4a/5), `allow-lan`,
`bind-address`, `mode: rule`, `log-level`, `authentication`, `tls` (extra
trust roots, plus `certificate`/`private-key` for the controller TLS listener),
`external-controller`, `external-controller-unix`, `external-controller-tls`,
`external-controller-cors`, `secret`, `proxies`, `proxy-groups`, `profile`
(`store-selected`), `rules`, `sub-rules`,
`rule-providers`, `proxy-providers`, `geodata-mode`, `geodata-loader`,
`geosite-matcher`, `geo-auto-update` (`false` only), `geo-update-interval`
(parsed), `hosts` and `dns` (T22), `tun` (T34, desktop), and `ipv6` (general
switch, default `true`).
Each standard TCP listener has its own port, authentication follows the profile,
and routing exposes the names `DEFAULT-MIXED`, `DEFAULT-HTTP` and `DEFAULT-SOCKS`.
An omitted or zero YAML port disables that listener. A profile can run only DNS,
a controller, named listeners or TUN. The CLI's explicit `--port 0` still requests
an ephemeral mixed port. `PATCH /configs` can enable, move or disable each port.

SOCKS4 CONNECT accepts an IPv4 destination. SOCKS4a carries the domain through
routing and resolution. Both report `Socks4` in active connections and match
`IN-TYPE,SOCKS4` and `IN-TYPE,SOCKS`. The client-supplied USERID is available
to `IN-USER`. On a listener requiring authentication it matches only accounts
configured with an empty password. Listener-specific users take precedence
over global authentication exemptions.

The mixed and SOCKS ports also accept SOCKS5-framed UDP on their TCP port
number. Standard UDP requests use the `DEFAULT-SOCKS` rule name. A named
mixed or SOCKS listener keeps its own name and honors `udp: false`.
Clients subject to inbound authentication obtain a private UDP relay through
an authenticated TCP `UDP ASSOCIATE`. Source admission and configured
authentication exemptions also apply to datagrams on the shared port.

Named `mixed`, `http` and `socks` listeners accept TLS with a
`certificate` and `private-key` pair in PEM or in files resolved from the
configuration directory. A listener configured this way accepts HTTP/1.1 or
SOCKS over TLS on its TCP port. It rejects an incomplete key pair at load.
`client-auth-type` and `client-auth-cert` control client-certificate
verification. A client CA alone requires a verified client certificate.
SOCKS UDP still uses a private relay negotiated through TLS when client
certificates are mandatory. Direct datagrams to that listener port are
disabled in that mode. A valid replacement of a file-backed key pair takes
effect for new full handshakes. An incomplete replacement keeps the previous
identity, and established connections remain open. Reload the profile when
changing the client CA or listener policy. ECH and REALITY inbound settings
remain open.

When enabled, `sniffer` inspects HTTP Host and TLS SNI on SOCKS, HTTP and
TCP forwarding listeners as well as TUN. `override-destination: false`
uses the name for routing while preserving the original dial target.
The HTTP sniffer reads `Host` or the authority in HTTP/1 request targets and
can decode `:authority` in cleartext HTTP/2 HEADERS and CONTINUATION frames.
HPACK decoding supports the dynamic table and shares the Huffman decoder
used by QPACK.
TCP proxy listeners bound the read-ahead and forward any buffered bytes
once the route is established, including when inspection times out. TCP
sniffing allows one second for initial data and a separate one-second window
for an incomplete header, bounded by the flow's dial deadline. TUN stops
waiting if the device ends its upload before completing the header. After six
failed TCP inspections for the same destination IP and port, new connections
proceed to routing without the sniff wait for ten minutes. The profile keeps
up to 128 such entries, allocates the cache on the first failure, and lets
`force-domain` override the skip. A reported path change, loss of connectivity,
or a change to the bound outbound interface clears this history and discards
late results from the previous path. On desktop, route monitoring also covers
profiles that only configure DNS or TCP sniffing. QUIC
Initial sniffing also works on TUN, SOCKS5 UDP and UDP forwarding listeners.
The SOCKS5 relay assembles fragmented ClientHello data per destination,
falls back to ordinary routing after three seconds, and preserves the
client's original reply address when rewriting the target.
`/connections` reports the name in
`metadata.sniffHost`. `PATCH /configs` can suspend or resume sniffing for
new flows while the profile enables it.
`skip-src-address` and `skip-dst-address` accept CIDRs, `geoip:` codes and
`rule-set:` references to IP-CIDR or classical rule providers. Address checks
use the IP already present on the flow. Rule-provider and GEO updates apply
to new flows as soon as the replacement is accepted.
An omitted or empty port list selects port 80 for HTTP and port 443 for
TLS and QUIC.

Billow's `profile.rs` effective YAML (`prepare`/`apply_settings`/
`strip_launcher_tun`/`ensure_tun_dns`/`finish_yaml_for`) is the input shape this
loader is tested against. T5 generates that artifact from the real
`kernel_yaml_for(Engine::Rust, tun_enable=false)` steps
(`tool/kernel-compat/t5-effective.mjs`, profile fixture
`fixtures/t5-billow-profile.json`) and loads it with `--check`. For the desktop
Rust engine the `tun` block is kept
(T34 creates the device) and loads with `--check`; the Android/iOS artifact has
it stripped and the Android fd arrives as `--tun-fd`; a `tun` block that reaches
the loader is validated strictly, and only a launch with `--tun` (feature
`desktop-tun`) creates a device, `geox-url` selects the database sources, `port: 0`/`socks-port: 0`/`redir-port: 0`/
`tproxy-port: 0` are inert disabled listeners.
`tcp-concurrent` and the global keep-alive keys configure outbound TCP.
`GET /configs` reports the configured keep-alive values. A zero interval or
idle value uses the default 15-second socket setting when keep-alive is on.
`find-process-mode` controls socket-owner lookup. The controller keys
load (T25), and `hosts`/`dns` load through the T22 runtime (see
[DNS and hosts](#dns-and-hosts-t22)). `proxy-groups` is implemented by T23
(see [Proxy groups](#proxy-groups-t23)); `tests/resources.rs` keeps the
replica fixture, and a rule naming a group resolves to `Action::Group`.
the local verification output records the combined
differential and the two generated artifacts.

Rules (T24): `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`,
`DOMAIN-WILDCARD`, `GEOSITE`, `GEOIP`, `SRC-GEOIP`, `IP-ASN`, `SRC-IP-ASN`,
`IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `IP-SUFFIX`, `SRC-IP-SUFFIX`,
`SRC-PORT`, `DST-PORT`, `IN-PORT`, `PROCESS-NAME`, `PROCESS-PATH`,
`PROCESS-NAME-REGEX`, `PROCESS-PATH-REGEX`, `PROCESS-NAME-WILDCARD`,
`PROCESS-PATH-WILDCARD`, `NETWORK`, `IN-TYPE`, `REMATCH-NAME`, `SUB-RULE`,
`AND`, `OR`, `NOT`, `RULE-SET` and `MATCH`. Outbounds include `DIRECT`,
`REJECT`, `REJECT-DROP`, `COMPATIBLE`, `PASS`, `PASS-RULE`, and configured proxies and groups.
The optional `no-resolve`/`src` parameters are accepted
on IP/GEOIP/IP-ASN/RULE-SET rules. Evaluation resolves a destination name
lazily when the first IP-based rule that is allowed to resolve is reached
(pinned `RuleMatchHelper.ResolveIP`), then continues with that address; a
`no-resolve` rule never queries DNS, and a failed lookup is remembered so later
IP rules do not retry. Rules run in order and fall through to `DIRECT` when
no rule selects an outbound. `SUB-RULE` uses the same outermost-group syntax
as the pinned parser (`SUB-RULE,(NETWORK,TCP),branch`); circular references
are rejected. A direct or group-selected `PASS` continues the outer list,
including after a `MATCH`. `PASS-RULE` continues only the list called via an
explicit `SUB-RULE`. Elsewhere `PASS-RULE` closes the connection. A named
`type: reject` retains its name in groups and the controller, closes TCP,
and discards UDP. Both PASS markers also close TCP and discard UDP when
selected by a forced outbound.
The standard proxy listener defaults to `127.0.0.1`. With `allow-lan: true`
and a wildcard `bind-address`, it accepts IPv4 and IPv6 on the same port.
An omitted or empty `listen` on an ordinary named listener and a hostless
`tunnels` address also use a wildcard. An IPv4 wildcard falls back to IPv4
when the host cannot create a dual-stack socket.
Top-level `tunnels` also accept `hostname:port` in both configuration forms.
The OS resolves listener hostnames at startup and during a full configuration
reload. Each name is resolved once per configuration, with the first IPv4
address preferred when available. A failed lookup or bind leaves the active
configuration in place during reload.

Changing `allow-lan` on a fixed proxy port can rebind an overlapping wildcard
or specific address during reload. Accepted TCP streams keep their sockets.
If the replacement bind fails, Billow attempts to reopen the previous listeners
and reports any restoration failure to the controller log.

Domain and process regex rules match case-insensitively and accept lookaround
and backreferences, including in classical rule providers. Ordinary patterns
use the linear-time matcher. A rule that exhausts the backtracking limit is
treated as a miss. Unsupported syntax such as .NET balancing groups is reported
when loading the configuration or provider.

An outbound with `type: rematch` sets `target-rematch-name`,
`target-sub-rule`, or both, and then runs the rule matcher again. A named
`target-sub-rule` replaces the top-level rule list for that pass. An empty or
unknown list name uses the top-level rules. `REMATCH-NAME` compares the tag
case-sensitively and takes slash-separated names, including in classical rule
providers. A strategy group can select a rematch adapter before choosing the
actual TCP or UDP route. Encountering the same rematch adapter again ends the
flow without sending traffic to the target.

`GEOSITE,<key>`, `GEOSITE,<key>/<tag>`, `GEOSITE,<key>@attr` and
`GEOSITE,!<key>` read `GeoSite.dat` (protobuf, `@attr` filters attribute keys)
or the text `domain`/`sub_domain`/`domain_keyword` form from `--geosite-dir`.
`GEOIP,<country>` reads `GeoIP.dat` when `geodata-mode: true` (the default is
`false`, which reads `Country.mmdb`); `GEOIP,lan` is built in.
`geodata-loader` accepts `standard`/`memconservative`/`memc` for profile
compatibility. All three values use the same loader, which only opens GEO
resources when referenced and only decodes the required lists in DAT files.
`geosite-matcher` accepts `succinct`/`mph`/`hybrid`. `IP-ASN,<number>` reads `ASN.mmdb`. The `.mmdb`
reader is a minimal MaxMind DB v2 implementation (Country/ASN shapes,
`Meta-geoip0` and `sing-geoip` country shapes); malformed files are reported,
never treated as empty data.

Rule providers: `type: file|http|inline`, `behavior:
domain|ipcidr|classical`, `format: yaml|text|mrs` (default yaml), `payload`
fallback, `path`, `url`, `header`, `size-limit` and `interval` (recorded).
Provider paths (`file` and the HTTP cache `path`) follow the pinned
`C.Path.IsSafePath` rule: a relative path resolves against the configuration
file's directory and must stay under it or a `SAFE_PATHS` entry; absolute paths
outside those roots and `..` escapes are rejected by name. A domain provider
accepts `x`, `+.x`, `.x`, `*.x` and `*` labels in the middle
(`sub.*.example.com`, one label); an IP provider accepts CIDR prefixes. A
classical provider parses target-less rules. An unsupported rule type or a
malformed entry fails the load with the provider, entry and rule type named.
For `format: mrs`, the running kernel looks up domains in the serialized
trie and binary-searches the IP ranges. It reports the rule count stored in
the MRS header, as Mihomo does.
`http` providers use a bounded HTTP/1.1 GET over the platform
trust store and configured CA roots, with redirects, chunked bodies and `path`
caching. `path-in-bundle` requires a 7z bundle reader and remains unsupported.
`Kernel::update_rule_provider`/`update_all_rule_providers`
fetch again and swap the snapshot atomically: a failed update returns its
reason and keeps the previous generation, which is released when the last
session that used it finishes. Inline provider updates are a timestamp-only
no-op, as in Mihomo.

A classical provider can introduce GEOSITE, GEOIP, or IP-ASN after startup.
The kernel loads the required local databases first and fetches missing ones
from `geox-url`. It validates the databases and rules before writing either
cache and publishing the new rule snapshot. Existing GEO selectors keep
their current data while the new dependencies are added.

Proxy providers support `type: file|http|inline`, `url`, `path`, `header`,
`dialer-proxy`, `size-limit`, `interval`, and the `health-check` fields.
File and HTTP payloads can contain a YAML `proxies` list or plain or Base64
share links. The link converter is also used by the app's custom-node importer.
Repeated link names receive numeric suffixes. An update containing only
invalid links leaves the previous snapshot and cache in place.
`filter` and `exclude-filter` take backtick-separated regular expressions.
Each `filter` expression contributes its matches in payload order before the
next expression runs. `exclude-type` takes a `|`-separated list.

`override` supports `tfo`, `mptcp`, `udp`, `udp-over-tcp`, `up`, `down`,
`skip-cert-verify`, `name-cert-verify`, `interface-name`, `routing-mark`,
`ip-version`, `dialer-proxy`, `additional-prefix`, `additional-suffix` and
`proxy-name`. These options use the same protocol and platform behavior as on
inline nodes. `dialer-proxy: ''` clears the node's hop. Provider nodes are available to group
`use` and latency probes. Failed provider updates preserve the previous
snapshot.

File and HTTP proxy providers can read ASCII-armored age payloads with an
`age-secret-key` block containing X25519 or hybrid ML-KEM-768/X25519 private
keys. `CLASH_AGE_SECRET_KEY` provides additional keys and can also decrypt an
ASCII-armored kernel configuration. The HTTP provider cache stores the source
ciphertext and an unsuccessful refresh keeps the previous cache and nodes.

HTTP rule and node subscriptions without `proxy` follow the current routing
mode and rules as `IN-TYPE,INNER` traffic. An explicit `proxy` takes precedence
and uses the configured outbound or the group's current selection. On startup,
explicit routes use the local cache or inline fallback until the active
generation can fetch them. The policy for a default-route fetch during startup
or reload can use local files, caches and inline providers. Dependencies on
other uncached subscriptions may need a later refresh. Reload and stop cancel
transfers owned by the retired generation.

HTTP rule and node providers start from a usable local cache even when no
refresh interval is set. A failed candidate startup or reload leaves the
downloaded caches from the last successful start in place. New downloads
are committed after the rules compile and the required listeners bind.

`global-ua` sets the User-Agent for subscription, GEO and external UI downloads.
The default is `clash.meta/v1.19.34`, and a provider's `header.User-Agent` can
override it. HTTP rule and node providers use `etag-support` by default.
Manual and scheduled updates send an accepted ETag for the matching URL and
request headers, including after a restart. A valid `304` keeps the active
snapshot. If the cache is missing or its bytes changed, the kernel requests a
complete replacement. Set `etag-support: false` to disable conditional requests.

HTTP proxy providers expose upload, download, total quota and expiration from
`Subscription-Userinfo` through the controller's `subscriptionInfo` field. A
verified `304` can refresh these values. The last accepted values survive
responses that omit the header, failed updates and offline restarts with a
matching subscription cache.

`authentication: ["user:pass", ...]` guards the mixed inbound (SOCKS5 RFC 1929
and HTTP `Proxy-Authorization: Basic`). `tls: {custom-cert: [...], certificate:
<dir>}` adds trust anchors for outbound TLS: they are built into the kernel
instance at start and used by every TLS dial of that instance (the platform
store stays the base, and a second kernel in the same process keeps its own
anchors). `skip-cert-verify: true` accepts any certificate instead. The
per-proxy TLS identities are implemented: `fingerprint` is a SHA-256
certificate pin (a leaf match is accepted, a non-leaf match verifies the chain
with the pinned certificate as the anchor), `name-cert-verify` verifies the
chain against a name that differs from SNI, and `certificate`/`private-key`
add a client certificate from inline PEM or a file loaded at handshake time.
`client-fingerprint` is accepted as an approximation only (the closest rustls
profile; no uTLS ClientHello, so it is counted as a residual, not parity). The
private-CA case is covered
by `tests/protocols.rs::custom_ca_roots_are_installed_for_outbound_tls`; the
T27 identity cases are `fingerprint_pins_the_leaf_certificate` and
`name_cert_verify_checks_the_configured_name`.
Process rules accept metadata supplied by the embedding host (`Target::with_process`).
Linux, Windows, macOS and the Android VPN host can also look up the owner of a local socket.
On Linux, Billow matches the TCP or UDP endpoints using INET_DIAG, then resolves
the socket inode through the process's visible `/proc/<pid>/fd` and `exe` links.
Linux process rules use the executable name or path. `UID` rules match nonzero
user IDs. An inaccessible process or ambiguous socket match leaves the owner unknown.
`find-process-mode: strict` performs that lookup when a process rule needs it.
`always` requests it before routing and `off` disables lookup. Listeners
with a fixed `proxy` bypass this lookup. A controller
`PATCH /configs` changes the policy for new routing decisions. Existing TCP
connections keep their route. UDP ownership observations are scoped to the flow:
repeated packets retain the complete process name, path and UID, and a new
destination checks the socket's current owner when its rules require it.

Example:

```yaml
mixed-port: 17890
allow-lan: false
mode: rule
log-level: info
authentication:
  - "alice:secret"
proxies:
  - {name: ss1, type: ss, server: 203.0.113.10, port: 8388,
     cipher: aes-256-gcm, password: "..."}
  - {name: tj1, type: trojan, server: 203.0.113.11, port: 443,
     password: "...", sni: example.org, udp: true}
  - {name: jump, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: vl1, type: vless, server: 203.0.113.12, port: 443,
     uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, tls: true, network: ws,
     ws-opts: {path: /ws}}
rules:
  - DOMAIN,blocked.example,REJECT
  - DOMAIN-SUFFIX,corp.example,tj1
  - MATCH,ss1
```

A key the pinned version declares but this kernel does not implement (a
top-level key such as `external-controller-pipe`, or a proxy option such as `obfs`)
fails when its value asks for something; a key the pinned version does not declare at all
is ignored with a warning, exactly as Mihomo's decoder ignores it, so a valid
upstream configuration is not rejected (R2). Errors are categorized by a stable tag: `invalid_yaml`,
`invalid_value`, `unsupported`, plus `bind` and `limits` at start-up. Example:

```
error: [unsupported] unsupported configuration: top-level key 'external-controller-pipe' is not implemented by the Rust kernel slice (the control API is T25; a Windows named pipe is not implemented, use external-controller, external-controller-unix or external-controller-tls)
error: [unsupported] proxies[0] (name=s1, type=vless): option 'flow' value 'xtls-rprx-vision' is not implemented
```

## DNS and hosts (T22)

`dns.rs` implements the pinned v1.19.34 resolver and `hosts` table; the engine
uses them for rule-time resolution, DIRECT dials, proxy-server names and
SOCKS5 UDP destinations.

**hosts** is a domain trie with the pinned `component/trie/domain.go` forms and
priority (exact label > `*` label > `.`/`+` suffix node): an exact name,
`*.example.com` (one label), `.example.com` (subdomains only),
`+.example.com` (the name and any depth) and `sub.*.example.com`. Values are
one IP, an IP list, or a domain that is followed (cycles are rejected at load).
The value `lan` (or `[lan]`) snapshots the machine's interface addresses
when the profile is loaded. Loopback and link-local addresses are excluded.
Both public and private IPv4 and IPv6 addresses can appear in the snapshot.
Reload the profile after an address change. A `lan` entry with no eligible
address fails validation and a failed reload preserves the previous table.
The built-in `localhost -> 127.0.0.1` exists even without a `hosts` block.
`use-system-hosts: true` reads the Windows system directory's
`drivers/etc/hosts` or `/etc/hosts` on Unix, with a five-second cache.
`hosts` is applied to rule matching even when
`dns.enable` is false, exactly like the pinned `updateHosts`.

**dns** supports `enable`, `listen`, `listen-routing-mark`, `ipv6` (+`ipv6-timeout`), `use-hosts`,
`use-system-hosts`, `respect-rules`, `nameserver`, `default-nameserver`,
`fallback`, `fallback-filter` (`geoip`, `geoip-code`, `ipcidr`, `domain`,
`geosite`), `fallback-lazy-query`, `nameserver-policy`, `proxy-server-nameserver`
(+`-policy`), `direct-nameserver` (+`-follow-policy`), `enhanced-mode`,
`fake-ip-range`/`fake-ip-range6`, `fake-ip-filter`/`-mode`/`-ttl`,
`cache-algorithm`/`cache-max-size` and `prefer-h3`.

- **DNS listener marks** on Linux and Android apply to TCP and UDP replies
  from a newly bound listener. Reloading on the same address reuses its
  sockets and their existing mark. Changing the listen address or restarting
  applies the new mark. Platforms without `SO_MARK` accept the setting as a
  no-op. A marked bind requires permission to set the socket option.
- **Upstreams** include UDP, TCP, DoT (`tls://`), DoQ (`quic://`) and DoH
  (`http://` or `https://`). Truncated UDP responses are retried over TCP.
  An explicitly selected stream proxy receives the nameserver hostname with
  TCP, DoT and DoH over HTTP/1.1 or HTTP/2. Selecting a group applies the
  current member on each new exchange. A DIRECT or layer-3 member uses
  local bootstrap resolution. An upstream fragment such as `#en0` uses a
  proxy or group of that name first. Otherwise TCP and UDP sockets bind to
  the named interface. Interface-routed streams use the full bootstrap
  address list. REJECT stops before bootstrap. Rule-routed TCP
  and packet transports also resolve the upstream locally. Local bootstrap
  uses configured hosts entries or the `default-nameserver` resolver.
  For ordinary direct TCP, DoT and HTTPS upstreams, both address families
  can connect concurrently. Within a family, the dialer tries the addresses
  in order. With `tcp-concurrent: true`, it races up to eight connections
  at a time. Only the winning socket carries the TLS handshake or DNS
  request. Pooled streams are keyed by the resolved address list.
  The same address list is available to an explicit `#DIRECT` stream.
  Rule-selected streams and ordinary UDP resolve one address, preferring IPv4
  when both families are available.
  Bootstrap A and AAAA answers have a separate cache with the configured
  capacity and eviction policy. Concurrent requests for the same upstream name
  share a lookup. An expired address remains usable while a refresh runs.
  With IPv6 enabled globally, a named upstream can be reached over IPv6 even
  when `dns.ipv6` disables AAAA responses to clients. HTTPS
  negotiates HTTP/2 or HTTP/1.1 over the selected TCP route. `#h3=true`
  selects HTTP/3. With `prefer-h3: true`, a direct, named or rule-routed
  HTTPS upstream can negotiate TCP/TLS and QUIC concurrently. Each transport
  follows its own egress policy. The first usable session carries the DNS GET
  with a zero transaction ID. Handshakes carry no DNS query.
  Direct or interface-bound DoQ and HTTP/3 upstreams try the next resolved
  address after 300 ms of handshake silence or immediately after a failure.
  Alternate address families take turns, with up to four handshakes in progress
  within the DNS deadline. The selected QUIC session carries the query and
  the other handshakes are cancelled. Rule and proxy routes keep the address
  selected for their route.
- **EDNS Client Subnet**: The upstream query preserves the client's OPT on
  a cache miss. An upstream with `#ecs=<prefix>` adds ECS when absent.
  `&ecs-override=true` replaces an existing ECS option and preserves the
  other EDNS options and the DNSSEC OK bit. Empty or invalid prefixes leave
  the upstream usable without an ECS override. As in Mihomo, the first
  request for a question supplies upstream options for shared work and
  later requests can use the same cached answer. Each successful reply to
  an EDNS client carries its own OPT with a 1232-byte payload size.
- **System resolvers** accept `system`, `system://` and `dhcp://system` in
  upstream and bootstrap lists. A configured system resolver uses the OS
  resolver or its advertised DNS servers. With no usable uplink it fails.
  Another explicitly configured server in the same list can still answer.
  Network-change events invalidate both cached answers and discovered
  endpoints. Desktop profiles using system DNS watch the uplinks even when
  all groups use other selection strategies. A resolver change preserves
  established client connections. macOS reads scoped DNS settings, Linux and
  iOS read resolver files, and Windows enumerates active adapters with a
  gateway. Linux can use a loopback resolver such as systemd-resolved at
  `127.0.0.53`. Billow excludes its own DNS listener, including wildcard
  listeners that cover the resolver's address. The Linux runtime comparison
  covers UDP, truncated replies followed by TCP, and self-listener rejection.
  On iOS the packet tunnel's own DNS address is excluded. On Android
  10 and newer the kernel submits the DNS packet to Android's resolver on the
  app UID's default network. This supports arbitrary query types and honors
  Private DNS. The VPN service watches the selected non-VPN Internet network
  for route and resolver changes. Android 7–9 system DNS remains open.
- **DHCP resolvers** use `dhcp://<interface>` to discover the IPv4 DNS
  servers advertised on a named Linux, macOS, or Windows interface. On
  Linux and macOS, discovery reads DHCP option 6 from an offer on UDP port
  68 and needs permission to bind the port and the interface. On Windows,
  the DHCP Client API reads that option by adapter GUID using the configured
  interface name or alias. A Windows request has a three-second query
  deadline, with at most one outstanding SDK call per adapter. The OS can
  finish the call after the caller times out. Discovery leaves the lease
  and system DNS settings intact.
  DNS requests and TCP retries use the named interface. Link changes
  invalidate discovered servers and cached answers. An explicitly configured
  alternate resolver can still answer when discovery fails. Mobile retains
  the `system` and `dhcp://system` spellings for the system resolver.
- **Certificate verification** uses the upstream hostname by default. A
  nonempty `#name-cert-verify=resolver.example` verifies the certificate chain
  for that name, even when combined with `skip-cert-verify=true`. SNI and
  HTTP authority still identify the configured upstream. The Mihomo key
  `tls.custom-certifactes` accepts a list of inline PEM trust anchors.
  DoT and HTTP/2 connection reuse respects the verification name and skip setting.
- **Selection** mirrors the pinned resolver: a `nameserver-policy` match wins
  first. Plain-domain keys use trie specificity. `geosite:` supports negation
  and attribute selectors. `rule-set:` consults the current domain or classical
  provider on each policy lookup. Policy groups retain their declaration order. A
  matching `fallback-filter.domain`/`geosite` sends the query only to the
  fallback, and otherwise main and fallback race. A main answer that is LAN is
  never replaced; an address inside `fallback-filter.ipcidr`, or failing the
  `fallback-filter.geoip` matcher, falls back. `geoip-code` keeps a leading
  `!` (the pinned `LoadGeoIPMatcher` builds a *not* matcher and
  `dnsFallbackFilter` inverts it again), so `!CN` falls back for a CN answer
  and `CN` for a non-CN one. All servers of one list race and the first
  non-SERVFAIL/REFUSED answer wins.
- **DNS cache**. Main, direct and proxy-server resolvers cache answers by
  normalized name and query type. Concurrent top-level requests share an
  upstream exchange, which can finish after the initiating client disconnects.
  An unshared failure starts one background retry. An expired entry returns
  immediately with TTL 1 while a shared refresh runs. Failed refreshes leave
  the old answer available until eviction, explicit cache clearing or memory
  reclamation. Clearing the cache isolates subsequent queries from older writes.
  ACME challenge TXT queries always go upstream. DIRECT and proxy-server
  lookups share the main cache unless dedicated nameservers are configured.
  Each configured resolver has its own `cache-max-size` (default 4096).
  The default eviction policy is LRU. The exact value `cache-algorithm: arc`
  selects adaptive replacement, which balances recently seen and frequently
  used names. The cache drops the answer when it evicts a name. Resident
  entries and retained history together occupy at most twice the configured
  number of keys. Cache clearing also resets the eviction history.
  `POST /cache/dns/flush` retains bootstrap addresses. A configuration reload
  starts with a new bootstrap cache. Billow host notifications for a changed
  network, DNS settings, offline state or resume invalidate bootstrap answers
  as well as client answers. Up to 4096 distinct queries share background work at a time.
  Additional cold misses resolve within the caller.
- **Connections**: direct TCP and DoT upstreams reuse at most 16 idle
  connections across the configuration. They expire after ten seconds and a
  closed connection is retried on a fresh socket. `#disable-reuse=true`
  disables pooling for an upstream. Direct DoH over HTTP/2 or HTTP/3 and
  direct DoQ multiplex concurrent queries. The encrypted session pools
  isolate upstream address lists and TLS verification settings. Each pool
  holds up to 16 upstream entries for ten seconds after access. Clearing the
  DNS cache or changing networks releases idle sessions.
  Active exchanges retain their session until they finish. If a reused direct
  DoQ connection closes cleanly, resets or times out during an exchange, the
  query can retry once within its original deadline. Named and rule-routed
  upstreams select a fresh route for each query.
- **Fake-ip** allocates gateway+3 onward (`198.18.0.4` for the default range),
  wraps at the broadcast address and evicts a reused slot. Each address family
  keeps an LRU of up to 1000 entries, and `fake-ip-ttl` is set
  on answers. Both blacklist and whitelist filters accept plain domains,
  `geosite:` selectors and case-sensitive `rule-set:` provider names. Matching
  names receive real addresses in blacklist mode and synthetic addresses in whitelist mode.
  Rule mode selects the first matching `real-ip` or `fake-ip` action. An inbound destination
  that is a fake IP is mapped back to its host before rules
  (`preHandleMetadata`), then resolved through the direct/proxy resolver; an
  unknown fake IP fails with `fake DNS record <ip> missing`. `redir-host` maps
  every answer IP back to its host for the answer TTL (ten seconds for a hosts
  answer, as pinned `withHosts`), bounded at 4096 entries.
  With `profile.store-fake-ip: true`, Billow restores from `fake-ip.json`
  and its bounded journal. New mappings reach the OS before the DNS response,
  so a forced process exit can be recovered. Cache hits stay in memory.
  Flushing commits the reservations for outstanding leases before removing
  mappings. An exhausted pool returns SERVFAIL while those slots are reserved.
  Sudden device power loss can lose changes since the last filesystem sync.
  Forced-exit and flush evidence
- **DNS server**: `dns.listen` binds UDP and TCP and applies the pinned
  middleware order hosts → fake-ip → mapping → resolver in every enhanced mode.
  A hosts entry answers directly (TTL 10); a domain-valued entry replaces the
  question name with the target, resolves it through the remaining middleware
  and prepends a CNAME (TTL 10), as pinned `withHosts` does. Other record types
  use the configured upstream policy. Responses preserve unknown record data
  and include authority and additional sections. UDP replies fit the client's
  advertised EDNS size (512 bytes by default) and set TC when records are
  omitted. TCP waits up to two seconds for the first query and eight seconds
  for the next one. The server closes the connection after 128 responses.
- **Named DNS outbound**: A proxy with `type: dns` can be selected by a rule
  or group. It answers TCP DNS frames and UDP datagrams through the current
  DNS service, including on existing relay connections after a reload.
  `dns.listen` and TUN `dns-hijack` can be omitted. Replies carry the original
  transaction ID and UDP target address. UDP answers also observe the
  2048-byte relay limit. A disabled DNS service or a route that sends a DNS
  upstream back into the relay returns `SERVFAIL`.
- **respect-rules** applies rule and mode selection to UDP, TCP, TLS, DoQ
  and HTTPS upstreams, including forced HTTP/3. UDP rules see the original
  upstream name and its bootstrapped IP. Packet relays receive the numeric
  destination. A matching truncated UDP reply triggers fresh TCP selection.
  DoQ and HTTP/3 open a probe for the name and separately select the
  data route for the IP. A domain-only REJECT can match the empty probe while
  an IP or MATCH rule still permits the actual QUIC datagrams. A named
  upstream proxy or group takes precedence over the routing mode.
- **Engine integration**: IP-based rules (`GEOIP`, `IP-ASN`, `IP-CIDR`,
  `IP-SUFFIX`, IP/CIDR `RULE-SET`s and their logic combinations) resolve
  lazily in first-match order and honour `no-resolve`; a failed resolution is
  remembered. DIRECT dials use `direct-nameserver` (or the main list) when DNS
  is on; proxy server names use `proxy-server-nameserver` (+policy) when
  configured, otherwise the main list. Without `dns.enable` the OS resolver is
  the pinned `SystemResolver` equivalent.

DNS gaps include named DHCP on mobile and overlay nameservers.

## Proxy groups (T23)

`proxy-groups` implements the pinned `adapter/outboundgroup` semantics. Every
member expansion follows `GroupBase.GetProxies`: the inline `proxies` list is
the "compatible" block and comes first, then each `use` provider snapshot; a
group `filter` (backtick-separated regexes, matched case-sensitively like
`regexp2.None`) selects from named providers only, `exclude-filter` removes by
name, and `exclude-type` (`|`-separated) compares the pinned adapter name
(`Http`, `Shadowsocks`, `Socks5`, ...), not the YAML `type`. Multiple providers
with multiple filters reorder the combined list by filter and append the rest,
exactly as pinned. An empty result selects `empty-fallback` (default
`COMPATIBLE`, which routes like `DIRECT`). `include-all` implies both
`include-all-proxies` and `include-all-providers`. Inline expansion visits
proxy names in sorted order and appends a member for each matching filter.
Provider names are also sorted. Nested groups may be declared in any order
and cycles are rejected (`loop detected`). Routing, status reads and health
checks share a group's immutable member list. After a provider update, the
group rebuilds the list using the same provider snapshots that supply its
generation numbers.

A configured `GLOBAL` group keeps its own members and selection in both rule
and global modes. Without one, the automatic selector uses `DIRECT`, `REJECT`,
inline outbounds and configured groups in declaration order. In global mode
Mihomo dials the chosen outbound directly. In rule mode a group with
`disable-udp: true` is skipped for UDP rules. Billow Smart continues to apply
its own checks for a usable UDP exit.

Types: `select` (first member, `default-selected`, or a fixed selection),
`url-test` (the pinned `fast()` algorithm: lowest `LastDelayForTestUrl` among
alive members, `tolerance` keeps the current node, a fixed selection wins while
alive; a `now`/dial resolution reuses the previous computation for ten seconds,
pinned `URLTest.fastSingle` — `select` (pinned `ForceSet`, which resets only
the computation cache and keeps `fastNode` as the tolerance baseline) and a
dial-failure-triggered health check reset it, the periodic probe does not),
`fallback` (first alive member; a
fixed member that died is cleared and scanning continues) and `load-balance`
(`consistent-hashing` by default, `round-robin` or `sticky-sessions`).
Consistent hashing uses jump hash, retries dead members and then scans for a
live member. Sticky sessions cache up to 1,000 keys per group for ten minutes.
A healthy hit updates recency while preserving its original expiry. Selecting
a replacement records the new member. Round-robin cycles through live members.

With `hash-key: in-user`, both hash strategies pin an authenticated inbound
user across destinations. For traffic without a verified user, consistent
hashing uses the registrable domain or destination IP, and sticky sessions
add the source IP. Public suffixes include multi-label and private suffixes.
Round-robin rejects a nonempty hash key. The other Mihomo group types ignore
load-balance options. Native Smart rejects options that override automatic
selection and can route through a nested load-balance group. Pinned v1.19.34
removed `relay`; the Rust kernel reports that removal. Group-level
`routing-mark`, `interface-name` and `dialer-proxy` produce warnings.

Health checks: `interval`, `timeout` (milliseconds, default 5000),
`max-failed-times` (default 5), `lazy` (default true), `url` (default
`https://www.gstatic.com/generate_204` or the first `use` provider's
health-check URL) and `expected-status` (pinned `/`/`,` range syntax) are
honoured. A `select` group has no automatic probe; other types default to a
300 s interval. Pinned `HealthCheck.process` checks once immediately
(`go hc.check()`) and `baseProvider.setProxies` checks again after every
provider snapshot swap, both regardless of `lazy`; the Rust scheduler runs the
same forced probe at startup and after `Kernel::update_proxy_provider` (or an
observed generation change), for every group (nested groups have their own
tasks), its inline members and every enabled provider. Afterwards each task
probes on its own interval boundary, and `lazy` skips a boundary when that
task was not touched since the previous one. A group task uses the group
timestamp; a provider task uses the provider's own `lazy`/`lastTouch`. A real
dial touches every group on the resolved path (outer and nested) and every
`use` provider of those groups. A probe touches every nested group it dials
(pinned `Proxy.URLTest` runs the member's `DialContext`, and a group's
`DialContext` calls `GetProxies(true)`), so a nested group's lazy interval
keeps probing after the parent was probed or dialed; `now`/status reads never
touch. Probes dial through the member's full `dialer-proxy` chain (including
nested groups) and issue `HEAD`, then use the final HTTP status after any
interim responses to record the per-URL alive flag and delay.
The control API exposes the last ten samples in `history` and for each URL in
`extra`. A completed HTTP probe contributes its measured delay to `history`.
If its status misses `expected`, the corresponding `extra` sample has zero
delay and marks that URL unhealthy. Scheduled URLs retain their samples
alongside the 32 most recently observed ad hoc URLs per adapter.
The initial state matches pinned: a member with no probe record yet
is alive and its delay is `65535`. A failed dial triggers the pinned
`onDialFailed` thresholds (a connection-refused error triggers immediately,
otherwise `max-failed-times` within `timeout` trigger a health check; success
resets the count). Provider `health-check` drives `use` provider members; an
explicit group `url` registers on each provider's single `HealthCheck`
(`registerHealthCheckTask`): one interval/ticker and one deduped-by-URL extra
list per provider (the first `expected-status` wins, later filters merge), with
the provider's `lazy`/`lastTouch` and `health-check.timeout`
(`HealthCheck.execute`), while a URL equal to the provider's
`health-check.url` registers nothing. A registration activates a provider whose
`health-check.enable` is false (pinned `Initial()` starts `process()` once
`hc.interval` becomes the group interval), and that provider's `check()` probes
its own `hc.url` as well as the registered URLs in the same tick. The
registration interval is the group interval as written (pinned
`addTestUrlToProviders` runs before the parser defaults a group with inline
members to 300 s), and a provider that already has an interval keeps it.
UDP datagrams through a group with `disable-udp` are dropped and logged.

Selection persistence: `profile.store-selected` (default true) writes fixed
selections to `<cache-dir>/cache.yaml` and restores them before traffic, like
pinned `patchSelectGroup`. The file holds the same group→member map as pinned's
bbolt `cache.db` (the files are not interchangeable). Hosts pass a cache
directory through `KernelOptions`; the CLI uses the configuration directory and
warns when no directory is available. The same directory holds the
`fake-ip.json` snapshot and `fake-ip.journal` when `profile.store-fake-ip` is enabled.

Rule targets and API: a rule or `MATCH` may name a group; the engine resolves
nested groups on each dial and reports the group path in the session log.
`Kernel::group_statuses()`, `Kernel::groups().group_status(name)`,
`Kernel::select_group(group, member)` and the async
`GroupRegistry::probe_group/probe_all` are the T25-facing surface. `GroupStatus`
carries `type`, `now`, the ordered `all` list, `fixed`/`default-selected`,
`testUrl`, `expectedStatus`, `hidden`/`icon`, `emptyFallback` and per-member
alive/delay, which is what pinned `/proxies` exposes.

Not claimed: `dialer-proxy` still resolves only inline proxy names (a group or
provider proxy as the dialer target is rejected at load). Both load-balance
implementations seed their hashes per process. The assigned member can
change on restart, and a given key can select different members in the two
engines. `load-balance.Now()` is empty in both.
Evidence: `tests/groups.rs` (parsing, filters/include-all and the configured
empty fallback, nesting, selection, startup probes under the default lazy
config, probing a nested group touching its lazy tick, the ten-second url-test
computation cache, provider snapshot re-checks, extra group-URL probe
timeout/dedupe, tolerance state changes, dialer-proxy probe chains,
round-robin/consistent-hashing, provider `use`, persistence) and
the local verification output (26 pinned-Mihomo cases +
persistence, all matching; the tolerance cases sample twice because pinned
caches `fastSingle` for 10 s, `url-test-cache-window` samples at 0.9/9/12.5 s,
and the nested-touch case dials once at 1 s and reads the nested group at
11.5 s).

## Control API (T25)

`controller.rs` serves the pinned `hub/route` surface Billow consumes. A
listener starts automatically when the configuration sets
`external-controller` (TCP), `external-controller-unix` (Unix socket) or
`external-controller-tls` (TLS, using top-level `tls.certificate` and
`tls.private-key`). A hostless address such as `external-controller: ":9090"`
binds every interface (`[::]:9090`, IPv4 wildcard fallback), like the pinned
`net.Listen`. A control listener that cannot bind is logged
(`External controller listen error …`) and skipped without failing the kernel
(the mixed inbound and the other listeners keep running), matching pinned
`hub/route.start*`. `external-controller-routing-mark` sets the socket mark on
new TCP and TLS control listeners on Linux and Android. A reload that keeps the
same listening socket retains its mark. Other platforms accept the setting
without applying a socket mark. The TLS listener speaks HTTP/1.1 only and
advertises only `http/1.1` in ALPN: pinned also serves h2 through Go's http server, but this
router has no HTTP/2 frame layer, so an h2 offer would negotiate a protocol
that never sends SETTINGS. `external-controller-cors` defaults to the pinned
`allow-origins: ["*"]`, `allow-private-network: true`.

Implemented endpoints (statuses and JSON shapes follow pinned v1.19.34):

| Endpoint | Methods | Notes |
| --- | --- | --- |
| `/` | GET | `{"hello":"mihomo"}` |
| `/version` | GET | `{"meta":false,"version":"<crate version>"}` (the boolean shape is pinned; the string is this kernel's version, not an upstream claim) |
| `/configs` | GET/PATCH/PUT | GET reports `mixed-port`, `tun`, `mode`, `log-level`, `ipv6`, `authentication`, and geodata fields. PATCH updates routing and process lookup modes, log level, IPv6 dial policy, unified delay, inbound auth exceptions, HTTP/SOCKS/mixed listeners and supported desktop TUN settings. PUT with `payload` reloads the profile and its DNS listener settings |
| `/proxies` | GET | `proxies` map: `DIRECT`/`REJECT`/`REJECT-DROP`/`COMPATIBLE`/`PASS`/`PASS-RULE`, inline proxies, groups; provider nodes stay under `/providers/proxies` |
| `/proxies/:name` | GET/PUT/DELETE | detail, selector update, clear `url-test`/`fallback` fixed member (a Selector answers 400 like pinned) |
| `/proxies/:name/delay` | GET | `timeout` required, `url`/`expected` parsed; 400/404/503/504 match pinned |
| `/group`, `/group/:name` | GET | list or read the configured proxy groups |
| `/group/:name/delay` | GET | probe group members under a shared timeout and return delays keyed by member |
| `/storage/:key` | GET/PUT/DELETE | raw JSON per key, 1 MiB total storage, oldest writes evicted first, persisted when a cache directory is configured |
| `/dns/query` | GET | Query the configured resolver with the pinned type mnemonics. JSON includes DNS response flags and populated record sections. Opaque record data uses generic RFC 3597 text |
| `/cache/dns/flush`, `/cache/fakeip/flush` | POST | clear the DNS or Fake-IP cache |
| `external-doh-server` path | GET/POST | DNS wire messages over HTTP, served without bearer authentication as in Mihomo |
| `/ui/` | GET | external dashboard assets from `external-ui` and `external-ui-name` |
| `/upgrade/ui` | POST | install a ZIP or tar.gz dashboard from `external-ui-url` |
| `/rules` | GET | index/type/payload/proxy/size; pinned `extra` hit counters are not tracked and omitted |
| `/connections` | GET/DELETE | live routed tunnels with pinned metadata keys, byte counters, chains, rule; DELETE closes one/all; `connections: null` when empty |
| `/connections?traffic=true&byChain=true` | GET | Billow history view with cumulative upload and download counters by subscription, exit and policy group, including closed connections. `byChain: true` identifies grouped rows. Add `independent=true` to receive an `unattributed` counter alongside route rows. Route and unattributed counters can advance before a batched aggregate update. The ordinary connection list reports live connections |
| `/providers/proxies` | GET | real proxy providers, groups' inline `proxies` providers, and the reserved `default` provider |
| `/providers/proxies/:name` | GET/PUT | detail and update; a failed update is 503 and keeps the old snapshot |
| `/providers/proxies/:name/healthcheck` | GET | provider health check (a `Compatible` group probes its inline members in the background; `default` is a 204 no-op) |
| `/providers/proxies/:p/:name` | GET/healthcheck | provider node detail/latency; a group's `Compatible` provider exposes its inline members. `default` exposes `DIRECT`, `REJECT`, inline outbounds and configured groups in declaration order |
| `/providers/rules` | GET | behavior/format/ruleCount/vehicleType/updatedAt (inline providers report `format: ""` and `payload`) |
| `/providers/rules/:name` | PUT | re-read one provider; 503 on failure with the old snapshot kept |
| `/logs` | GET (stream/WS) | NDJSON `{"type","payload"}` (or `format=structured`), level filter; `level` is validated against the pinned `error`/`warning`/`info`/`debug`/`silent` keys before the 200 stream starts (a bogus level is the pinned 400 `Body invalid`), and the CLI forwards tracing events to the bus |
| `/traffic` | GET (stream/WS) | `{"up","down","upTotal","downTotal"}` each second |
| `/memory` | GET (stream/WS) | `{"inuse","oslimit"}`; `inuse` is the current process RSS or working set on Linux, Android, Apple and Windows |
| `/debug/gc` | PUT | Available with `log-level: debug`. Reclaims expired DNS state and asks the allocator to release unused pages on glibc Linux, Android API 28 or newer, and Windows. |

The traffic, memory, connections and logs WebSockets answer client Ping
frames and acknowledge Close frames. A closed dashboard releases its stream
without waiting for the next snapshot. Traffic and memory streams reuse
their JSON buffer between samples.

The Billow HTTP stream at `/traffic?summary=true` includes
`connectionCount`, `elapsedMicros` for the current subscription interval and
`sampledMicros` from one monotonic clock shared by the controller's traffic
streams. The first frame has an interval of zero. Android uses the shared
clock and cumulative totals to carry short transfers across the one-second
foreground and two-second widget subscriptions.

Auth: when `secret` is non-empty, TCP/TLS requests need
`Authorization: Bearer <secret>`; a WebSocket upgrade may use `?token=`; the
Unix socket is unauthenticated (pinned starts it with an empty secret and
relies on the socket permission, here `0666`). Routing resolves before auth, so
an unknown path is the pinned plain-text `404 page not found` even without
credentials, and a wrong method is 405 with `Allow`. CORS headers are added to
every response (`Vary: Origin`), and preflight `OPTIONS` answers 200 without
auth.

Reload (`PUT /configs`) builds a complete replacement generation (providers,
GEO, DNS, hosts, groups, rules) and only then swaps it; a failure leaves the old
generation live. Provider reads and the reload build use blocking file/socket
I/O (`std::net::TcpStream` with 15s connect / 30s read); both run on a
`spawn_blocking` worker so the controller's current_thread runtime keeps
accepting and answering `/version`, `/traffic`, `/proxies` and `/connections`
while a provider stalls. In-flight sessions keep the generation they started
with, so a reload frees the previous rules/providers/DNS objects when their
last session ends. Full reloads pre-bind replacement mixed, named TCP/UDP,
DNS and TCP/TLS controller sockets before committing the configuration.
TCP connections accepted before the change can continue on the previous
generation. With the CLI's `--tun` device owner, PATCH can update the supported
TUN fields and apply them to the device and routes. Include `"enable":true` in
the `tun` object to keep TUN running. Like Mihomo v1.19.34, an object missing
`enable` disables it, `"tun":null` leaves it alone, a null option retains its
value, and an empty list clears that option. TUN-only changes preserve the mixed
inbound's UDP associations. Active TUN settings on embedded hosts require the
host to update its device. Stack names in controller readback are compatibility
values; the packet pump uses Billow's userspace stack.

Named `listeners` support mixed, HTTP CONNECT, SOCKS4/4a, SOCKS5 and fixed-target
TCP/UDP tunnel entries. The top-level `tunnels` field accepts Mihomo's
string and mapping forms. On Windows, `external-controller-pipe` starts
a local named pipe under the process's Windows access controls. Address
changes on that pipe and on Unix sockets require a restart. Addresses
that overlap a live socket on the same port can fail pre-bind. Other
inbound server protocols and the controller's GEO updater, core updater,
restart and profiling handlers remain compatibility gaps.

HTTP providers without a YAML `path` use a cache under the profile directory.
For rule and proxy providers with a positive `interval` (seconds), startup
loads a usable cache immediately. The first background check uses the remaining
cache lifetime, or runs immediately if overdue. Failed refreshes keep the
active rules or nodes and retry with backoff capped at the configured interval.
On a background check or a manual proxy-provider refresh, an identical
response advances `updatedAt` and the cache timestamp while preserving the
active snapshot. Zero or omitted intervals disable polling.
The controller can also request an update. When the initial download fails,
a provider can start with its configured fallback or an empty set.

File rule and proxy providers watch their configured paths, including when
`interval` is zero or absent. A write or atomic replacement is debounced for
100 ms. Identical bytes advance the check timestamp and keep the current
snapshot on a watched update or a manual proxy-provider refresh. If a new
proxy payload produces the same ordered nodes and settings, the provider
publishes its refresh and performs its configured health check while groups
reuse the existing member list. If the file is removed or an update fails
validation, the previous snapshot continues serving traffic.
A cold start with a missing file uses its fallback or waits with an empty
provider. A full reload that lacks both the file and a fallback keeps the
running configuration. The watcher also rechecks metadata when native events
are unavailable.

## Protocol outbounds

Every proxy establishes a real TCP connection to the configured server
(optionally over TLS / WebSocket), performs the handshake and hands a byte
stream to the session. A failed handshake, TLS verification or authentication
aborts the session and the client receives the inbound failure reply. The
identities of the servers are logged as the session exit.

| type | transport options implemented | UDP | verified against the pinned Mihomo |
| --- | --- | --- | --- |
| `socks5` | plain, `tls: true` (+ `sni`, `skip-cert-verify`, `alpn`), RFC 1929 auth; the server socket is dialled by the shared dialer so `BasicOption` knobs apply | `udp: true`: RFC 1928 `UDP ASSOCIATE` (mixed inbound and TUN data plane) | `listeners: type: socks` (with users), wrong password |
| `http` | plain, `tls: true`, Basic auth, extra `headers` | no | `listeners: type: http` (with users) |
| `ss` | AEAD 2017 AES-GCM, ChaCha20-Poly1305 and XChaCha20-Poly1305. AEAD 2022 `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` and `2022-blake3-chacha20-poly1305` | `udp: true` enables encrypted datagrams. `udp-over-tcp` carries datagrams over TCP (UoT v1/v2) | Mihomo Shadowsocks TCP and UDP listeners |
| `trojan` | TLS, `network: tcp` / `ws` (`ws-opts.path`, `headers`, `v2ray-http-upgrade`), optional `ss-opts` Shadowsocks AEAD layer (`aes-128/192/256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`; every other name the pinned `core.PickCipher` accepts, including `DUMMY`, is rejected by name; the legacy AEAD names it does not accept are rejected by both engines) | `udp: true`: `addr|len|CRLF|payload` frames over the TLS stream | `listeners: type: trojan`, wrong password, untrusted certificate (TCP and UDP) |
| `vless` | `tls: true`, `network: tcp` / `ws` (`ws-opts.path`), `encryption: none`, `udp` with XUDP (pinned default) or `packet-encoding: packetaddr\|packet` | `udp: true`: XUDP mux frames, packet-addr records; `udp: false` is TCP-only | `listeners: type: vless` (tcp, `ws-path`, XUDP and packet-addr UDP echo), wrong uuid |
| `anytls` | TLS, protocol version 2, idle-session pool (`client-metadata`, `idle-session-*`, `min-idle-session`, `disable-reuse`). Per outbound, keep up to 16 idle carriers or a larger configured `min-idle-session` | `udp: true`: UoT v2 carries an address in every frame. Ordinary SOCKS5 UDP routing shares a stream for destinations using the same selected outbound. The server connection follows the TCP `dialer-proxy` chain | `listeners: type: anytls` TCP/UoT echo, two destinations on one stream through a SOCKS5 hop, dead-hop chain, wrong password, untrusted certificate |
| `vmess` | AEAD request header (`alterId: 0`), `cipher: auto`/`aes-128-gcm`/`chacha20-poly1305`/`none`, `tls: true`, `tlsmirror-opts` (carrier TLS + hidden AES-GCM records), `network: tcp`/`ws` (`ws-opts.path`, `headers`)/`mkcp`/`kcp`/`mekya`, `mkcp-opts` (MTU/TTI/capacity/buffers, `seed` AES-128-GCM, all six camouflage headers), `mekya-opts` (HTTP/2 bundle requests + nested KCP), `sni`/`servername`, `udp` with plain `command 2`, packet-addr or XUDP | `udp: true`: one record per datagram in all three pinned modes; plain `command 2` opens one association per destination and the server connection follows the single-SOCKS5 `dialer-proxy` hop like TCP | `listeners: type: vmess` (aes-128-gcm, chacha20-poly1305, domain target, plain/packet-addr/XUDP UDP echo, one association with two destinations, dead-hop chain, `mkcp-config` and `mekya-config`), wrong uuid |
| `snell` | v1–v3 with optional HTTP obfuscation on v2/v3. v6 supports `default`, `unshaped`, `unsafe-raw` and `reuse` | v6 supports UDP over its TCP record stream | Mihomo Snell listeners, including v6 default TCP and UDP |
| `trusttunnel` | TLS + HTTP/2 `CONNECT`, Basic `Proxy-Authorization`, ALPN `h2`, `sni`, `skip-cert-verify` | no | `listeners: type: trusttunnel` (`network: [tcp]`), wrong password |
| `gost-relay` | relay v2 over TCP, `tls: true` (`sni`, `skip-cert-verify`), `username`/`password`, `forward` (no address feature), `mux` (smux v1 session, one stream per dial) | `udp: true`: one association bound to the target, `length(u16 BE) || payload` frames | controlled relay-v2 server (header vectors, auth/forward/TLS/status, UDP and smux cases); no Mihomo listener exists |
| `ssh` | password and inline-PEM public-key auth, `private-key-passphrase`, `host-key` pinning, `host-key-algorithms`, one `direct-tcpip` channel per dial; the server socket is dialled by the shared dialer (BasicOption applies) | no | controlled `russh` server (password/key/host-key/basic-option cases); no Mihomo listener exists |
| `ssr` | stream ciphers (`rc4-md5`, `aes-128/192/256-cfb`, `aes-128/192/256-ctr`, `chacha20`, `chacha20-ietf`, `xchacha20`, `none`), every protocol plugin (`origin`, `auth_sha1_v4`, `auth_aes128_md5`, `auth_aes128_sha1`, `auth_chain_a`, `auth_chain_b`), every obfs plugin (`plain`, `http_simple`, `http_post`, `random_head`, `tls1.2_ticket_auth`, `tls1.2_ticket_fastauth`) | `udp: true`: the pinned `cipher.PacketConn` + `protocol.PacketConn` association (no obfs, as in the pinned outbound). Pinned limit: `auth_aes128_*` datagrams are sealed with the derived user key but opened with the cipher key, so `protocol-param` breaks the UDP path; the UDP cases use no `protocol-param` | pinned Go cipher vectors; the Go plugin peer, which the *pinned* client packages also accept for all 36 protocol/obfs combinations; wrong-password and UDP cases; no Mihomo listener exists |
| `tuic` | QUIC (`quinn` 0.11, TLS 1.3, ALPN `h3`), v5 `uuid`/`password` authentication via the TLS exporter, v4 `token` authentication, pooled TCP and UoT streams, `ip`/`sni`/`skip-cert-verify`/`disable-sni`/`heartbeat-interval`/`request-timeout` (bounds the auth/Connect stream operations) | QUIC datagrams, QUIC uni streams, addressed UoT v1/v2 | `listeners: type: tuic` (v4/v5 TCP, UDP and wrong credentials); controlled `quinn` peer for the default suite |
| `hysteria` | QUIC (ALPN `hysteria`), binary control hello (`auth`/`auth-str`, `up`/`down`), one TCP stream per dial, `ports`/`hop-interval` (destination-port rewrite), `obfs` (XPlus), `protocol: wechat`/`wechat-video`, `fast-open`, `client-fingerprint` (rustls approximation); `protocol: faketcp` loads but is refused by name at dial time | `udp: true`: always enabled (the pinned outbound sets `UDP: true`, so a config's `udp` flag is a tolerated no-op); the pinned `udp=1` session is relayed on the mixed and TUN paths, and the QUIC server connection supports packet-capable `dialer-proxy` routes | controlled `quinn` server implementing the pinned `transport/hysteria/core` framing for TCP and the `udp=1` session, pinned Go XPlus vectors, TUN/mixed execution tests (no Mihomo listener exists) |
| `hysteria2` | QUIC (ALPN `h3`), HTTP/3 `POST /auth` (status 233) once per QUIC carrier shared by TCP and UDP, `0x401` TCP request frame with deferred response parsing, `down` (sent as `Hysteria-CC-RX`), `handshake-timeout`, `ports`/`hop-interval` (wrapped `AsyncUdpSocket` port rewrite), `obfs: salamander`/`gecko` (Gecko's 2..8-chunk long-header fragmentation and reassembly), `realm-opts` (control HTTP `/connect`, STUN discovery, HYRLMv1 punching, then QUIC over the punched socket), `up` (negotiated Brutal window and pacing), `udp` (QUIC datagram session: session/packet/fragment header, `host:port` destination per message, `udp-mtu` fragmentation with packet-id reassembly, a 10 s age on incomplete reassembly, mixed and TUN relay), `udp-mtu`, `bbr-profile` (BBR initial-window mapping, profile over `cwnd`) | UDP requires the peer's `Hysteria-UDP` response header and QUIC datagrams. The config's `udp` flag is a tolerated no-op. UDP dials can use packet-capable hops for direct server addresses. | `listeners: type: hysteria2` (users map, salamander/gecko obfs, single-port hop pool), `type: hysteria2-realm` control server + a `realm-opts` listener, wrong password (TCP and UDP), unreachable target, UDP echo (two destinations, 3000-byte fragmented datagram) |
| `mieru` | TCP single session: PBKDF2-SHA256 time-salt key, XChaCha20-Poly1305 implicit nonce with the user hint, 32-byte metadata, session/data segments, a five-second `ackClientToServer` heartbeat, `port`/`port-range`, `handshake-mode` | no | `listeners: type: mieru` (transport TCP, users map), wrong password, closed peer port, port range, idle session across the heartbeat |
| `sudoku` | table-driven obfuscation: key-derived 4x4 Sudoku table, KIP X25519 + HKDF handshake, record layer (chacha20-poly1305 / aes-128-gcm / none with epoch keys and sequence validation), legacy HTTP mask, pure and packed downlink, `table-type` (entropy/ascii/directional), `custom-table(s)` rotation, `padding-min/max`, `path-root`, `multiplex: on` session mux, `dialer-proxy` through a SOCKS5 hop (**GPL-3.0-derived translation**) | no: `udp: true` (UoT) rejected at load | `listeners: type: sudoku` (default, no mask, ascii + packed downlink, directional, custom table, table rotation, aes-128-gcm, none, private/public key material, two-stream and concurrent session mux, a `dialer-proxy` chain through a recording SOCKS5 hop, `multiplex: on` over that chain, wrong key, mismatched table type); pinned Go codec differential in `tool/kernel-compat/peers/sudoku-vectors` |
| `masque` | two shapes over HTTP/3 (`quinn` 0.11, TLS 1.3, ALPN `h3`): (1) RFC 9484 CONNECT-IP for the pinned Cloudflare WARP configuration — base64 SEC1 P-256 client key → the pinned adapter's self-signed client certificate, `public-key` (DER SPKI) pinning the endpoint, `:protocol cf-connect-ip`, `uri` (default `https://cloudflareaccess.com`), `capsule-protocol: ?1`, a `ROUTE_ADVERTISEMENT` for every IPv4/IPv6 destination, `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT` parsing, whole IP packets in HTTP Datagrams (quarter stream ID + context ID 0), a minimal IPv4/IPv6/UDP stack with header/UDP checksums and a per-destination UDP flow table (32 flows, LRU eviction), `mtu` (default 1280), `ip-stack` mode selection, tunnel DNS (`remote-dns-resolve`/`dns`) and TCP termination with the in-tree minimal client (`src/outbound/tcp.rs`: active open, SYN/SYN-ACK/ACK, data/ACK, FIN/RST, MSS/window limits, RTO backoff and fast retransmit, reordering, half-close; one tunnel and one connection per `dial`); (2) the RFC 9298 CONNECT-UDP subset (`:protocol connect-udp`, one request stream per destination, `DATAGRAM` capsules, UDP only by protocol) | `udp: true` for both shapes; TCP needs the WARP CONNECT-IP shape (CONNECT-UDP cannot carry TCP) | controlled HTTP/3 peers in `tests/quic_peers.rs` (CONNECT-IP: request shape, client certificate and SPKI, endpoint pin, route advertisement, ADDRESS_ASSIGN, IPv4/IPv6 UDP echo with an independent IP codec, tunnel DNS, missing datagram settings, ADDRESS_REQUEST, 403, TCP echo/refusal/timeout/half-close with an independent TCP codec; CONNECT-UDP: request headers, per-destination flows, capsule echo, refusal, missing extended CONNECT/capsule negotiation, untrusted certificate, peer-FIN reopen, 32 closed flows then a new destination) plus the shipped CLI's SOCKS5 UDP ASSOCIATE and HTTP CONNECT (TCP) tunnels in `family_cli.rs`; no Mihomo listener exists and a WARP registration endpoint is not reachable offline |

The mieru module the pinned outbound wraps is GPL-3.0: this repository contains
no mieru source, links no mieru code and derives nothing from its
implementation beyond the published protocol description (`docs/protocol.md`
in that module) and wire observations against the pinned binary, which is used
only as the controlled peer.

`sudoku` is different: under the Owner authorization recorded in
`docs/sakullla-workflow/2026-11-20-native-rust-kernel/02-technical-solution.md`
(T17 recipe), T17 translated the pinned GPL-3.0
`transport/sudoku` (Mihomo v1.19.34, commit
`0455d0d28c4526937380505153e65a843d8612e8`) into
`src/outbound/sudoku/`. Every file carries `SPDX-License-Identifier:
GPL-3.0-only` with the upstream path, the workspace `license` field is
`GPL-3.0-only`, and `COPYING.GPL-3.0` plus `THIRD_PARTY_NOTICES.md` record the
file list and the GPL-3.0 obligations of distributing a binary that links this
crate. The translation and its verification are in
`native-kernel/THIRD_PARTY_NOTICES.md`; the earlier removal audit is
the local verification output.

Every outbound also parses Mihomo's `BasicOption` socket knobs. `tfo`,
`mptcp`, `interface-name`, `routing-mark` and `ip-version` are applied to the
connection to the proxy server (TCP dial, UDP association socket and the QUIC
endpoint; SSH now hands the shared dialer's stream to
`russh::client::connect_stream`): `ip-version` filters/orders the resolved
addresses, `interface-name` binds the socket (Linux `SO_BINDTODEVICE`, macOS/iOS
`IP_BOUND_IF`/`IPV6_BOUND_IF`, Windows `IP_UNICAST_IF`/`IPV6_UNICAST_IF`;
other platforms fail the dial with the option named), `routing-mark` is `SO_MARK` on Linux and accepted+logged elsewhere (as
the pinned dialer does), `mptcp` uses `IPPROTO_MPTCP` on Linux with a TCP
fallback, and `tfo` (only when `tfo: true`) sets Linux
`TCP_FASTOPEN_CONNECT` / macOS `TCP_FASTOPEN` and logs once with a normal
connect on other platforms. The mesh adapters
(wireguard/openvpn/masque/mieru/sudoku/shadowquic/easytier) still name forms
they cannot apply. T27 evidence: the local verification output.

Top-level `interface-name` and `routing-mark` set the defaults for shared
outbound sockets, DNS, probes and provider downloads. Explicit node settings
take precedence, followed by profile defaults and then the TUN uplink for
interface selection. `GET /configs` reports both values. `PATCH /configs`
changes `interface-name` for new sockets, and an empty string restores
automatic interface selection. Established sockets keep their original
binding. Marking uses Linux `SO_MARK`. Adapters that manage their own sockets
or keep their own tunnel registry still have coverage gaps for these defaults.
SOCKS UDP keeps local and remote destinations on separate sockets so a
loopback request cannot bypass the remote destination's interface binding.

`dialer-proxy` can name an inline proxy, a group or a built-in outbound.
For a group, the kernel selects a member for the next proxy's server when
establishing a connection. Selectors and provider-backed groups use their
current members. A cycle or a rejected member fails the connection before
opening the proxy socket. `DIRECT` ends the chain at the current proxy.

The local hop can use any implemented TCP outbound. Stream layers above it
can use SOCKS5, HTTP CONNECT or Shadowsocks, and the exit can also use Sudoku.
For native datagrams, the implemented chained transports require a single
SOCKS5 UDP relay. Some UDP-over-TCP transports have separate stream support.
For a dynamically selected member, the transport checks the selected path
before dialing. Hysteria v1, Hysteria2, TUIC and ShadowQUIC can traverse
packet-capable dialer hops. Hysteria2 Realm uses the selected dialer for both
its TCP control stream and its UDP association for STUN, punching and QUIC.

### UDP

The mixed inbound serves SOCKS5 `UDP ASSOCIATE`: the reply names the relay
socket, each datagram carries the RFC 1928 address header, and every datagram
is evaluated by the same rule set as TCP before it is forwarded. Per family:

| family | UDP behaviour |
| --- | --- |
| `DIRECT` / `REJECT` | forwarded from one unconnected UDP socket per address family (wildcard-bound, so a loopback listener still reaches remote targets) / dropped before any socket |
| `ss` with `udp: true` | AEAD-2017 datagrams to the server (directly, or through one SOCKS5 `dialer-proxy` hop), replies decrypted and returned with their source address |
| `trojan` with `udp: true` | command `3` over TLS (the server connection is established through the `dialer-proxy` chain like TCP), `addr|length|CRLF|payload` frames both ways |
| `socks5` with `udp: true` | RFC 1928 `UDP ASSOCIATE`: the control connection stays open and datagrams travel through the server relay (also the TUN data-plane transport); a `dialer-proxy` chain is rejected at load time because the association dials the server directly |
| `vless` with `udp: true` | XUDP mux frames (default) or packet-addr records over the TLS/WS stream |
| `anytls` with `udp: true` | UoT v2 over a dedicated AnyTLS stream per destination; the server connection follows the single-SOCKS5 `dialer-proxy` hop like TCP |
| `vmess` with `udp: true` | plain `command 2` (one association per destination), packet-addr or XUDP, one record per datagram; the server connection follows the single-SOCKS5 `dialer-proxy` hop like TCP |
| `hysteria` / `hysteria2` | QUIC datagram session (pinned `udp=1` session id / HTTP/3 session and fragment headers), always enabled like the pinned outbound (a config's `udp` flag is a tolerated no-op); the QUIC server connection supports packet-capable `dialer-proxy` routes |
| `tuic` | QUIC datagram session (`native` Packet / `quic` uni-stream relay) or `udp-over-stream` v1/v2. UoT packets carry their destination in each frame, and ordinary SOCKS5 UDP routing shares a stream for destinations using the same selected outbound. TUIC's QUIC server connection supports packet-capable `dialer-proxy` routes |
| `ss` with `udp: true, udp-over-tcp: true` | sing UoT v1 by default or explicit v2, with the packet address carried in each frame. Ordinary SOCKS5 UDP routing shares a stream for destinations using the same selected outbound |
| `http` | **no association**: `udp: true` is not an http option |

`vless`, `anytls`, `vmess`, `hysteria` and `hysteria2` UDP are implemented as
above. The Hysteria families support these QUIC associations on both the mixed
and TUN paths.
`gost-relay` and the mesh families are still missing a TUN transport even
though `udp_enabled()` says yes; that path-specific gap is registered for T28.
Fragmented datagrams (`FRAG != 0`) are dropped. Destination names follow the
same path as TCP: a fake-ip/redir-host mapping is applied first, the rule set
may resolve the name lazily, and a DIRECT send uses `direct-nameserver` (or the
main DNS list) when `dns.enable` is true, the OS resolver otherwise. Proxy
datagrams keep the domain, as the pinned adapters do. For a chained association the *server* name is resolved
once and the whole address set is kept: a multi-A record (or a server answering
from another of its addresses) is accepted, while a reply from an address the
name did not resolve to is dropped. A resolver that returns only one family
(`AI_ADDRCONFIG` on a host without global IPv6, for example) yields a
single-entry set, which is what this host does for `localhost`. Memory per association is bounded: one 64 KiB client
datagram buffer and one 64 KiB reply buffer per active transport; the
destination-bound UoT/plain families (`anytls`, `ss` UoT, `vmess` plain) hold one
64 KiB reader buffer per open destination rather than one per session, as the
pinned outbound does. The association ends with its control connection or after
`Limits.udp_idle_timeout` (default 60 s), and closing it aborts every
per-destination reader task.

### Protocol families outside this slice

The pinned parser lists 28 outbound types, matching the status recorded in
`tool/kernel-compat/rust-mapping.json`:

- **implemented (11)**: `ss`, `socks5`, `http`, `trojan`, `vless`, `anytls`,
  `vmess`, `snell`, `trusttunnel`, `gost-relay`, `ssr`;
- **partial (10)**: `ssh` (one client per dial, no private-key file paths),
  `mieru` (TCP slice), `sudoku` (TCP, legacy HTTP mask, pure/packed downlink and
  the session mux; the HTTP tunnel modes and UoT are rejected, and the module
  is a GPL-3.0-derived translation) and `masque` (CONNECT-UDP for UDP;
  CONNECT-IP for UDP and TCP with a minimal in-tree TCP client; `h2`,
  `h3-l4proxy`, gVisor and the pinned TCP-stack behaviour are not reproduced),
  `tuic`, `hysteria` and
  `hysteria2` (their T10 gaps), `shadowquic` (TCP/UDP, JLS and the private
  Brutal/congestion options, but `zero-rtt` and QUIC `v2` are rejected), and
  `wireguard` (TCP/UDP through the shared smoltcp stack, lazy peers, verified
  against the locked device; AmneziaWG and mips/gVisor stack modes rejected)
  and `openvpn` (TCP/UDP through the same stack, UDP and TCP framing verified;
  the controlled server runs `--dev null`, so payload delivery through a real
  tunnel is not verified);
- **partial (2 more)**: `tailscale` (browser or auth-key registration, DNS and TCP/UDP
  over DERP or verified local UDP paths, without direct NAT traversal) and `zerotier`
  (identity/planet/VL1/VL2 protocol halves; the controller membership exchange
  is T22/T23, the TCP fallback transport is rejected and the tunnel needs T6/T7);
- **partial (1 more)**: `easytier` (cleartext host/discovery plus Noise
  XX/secure-datagram AES-GCM/ChaCha20, translated from the locked LGPL source
  and verified against the pinned core; the tunnel needs T6/T7);
- **built-ins (4)**: `direct`, `dns`, `reject` and `rematch` as `proxies`
  entries. The `dns` adapter sends selected traffic to the T22 resolver.

Every unimplemented type is rejected by name at load time, so no configuration
is silently reduced:

| families | why not here | task / decision |
| --- | --- | --- |
| `wireguard`, `openvpn` (residual options) | the protocol halves are implemented (`src/outbound/wireguard.rs`, `src/outbound/openvpn.rs`) and TCP/UDP terminate in the shared smoltcp stack (`src/outbound/l3/`). AmneziaWG, stack DNS and endpoint refresh remain rejected by name; `ip-stack.mode`/congestion-controller names load and map to the in-tree smoltcp stack; the OpenVPN payload path is verified against an opt-in Docker `--dev tun0` peer | **T16** transport; **T35** userspace TCP/UDP stack, multi-peer `allowed-ips` selection and both UDP consumers. WireGuard is verified end to end against the locked device; OpenVPN payload delivery is not claimed |
| `tailscale` | `src/outbound/tailscale/` implements a userspace node with the Rust WireGuard carrier | Tested with a local ts2021 control server, DERP relay and independent WireGuard echo device. See [Tailscale outbound](#tailscale-outbound) for limits. |
| `zerotier` | The identity, planet, VL1 and VL2 adapters are verified against the locked Go module | The tunnel still requires the device layer. TCP fallback is rejected. |
| `easytier` | `src/outbound/easytier.rs` is an LGPL-3.0-or-later translation of the locked EasyTier source: cleartext host/discovery, Noise XX and secure-datagram AES-GCM/ChaCha20; the userspace IP stack/TUN and OSPF/route identity belong to T6/T7 | **T20 partial**: cleartext and secure handshakes/encrypted data verified against the pinned core; distribution must honor LGPL |

T13 delivered `mieru` in the single-session TCP slice: an independent
implementation of the published protocol (the module is GPL-3.0, so no mieru
code is vendored or linked; only the pinned binary runs it as a peer). T17
delivered `sudoku` as an explicitly GPL-3.0-derived translation of the pinned
`transport/sudoku` (Owner authorization recorded in the T17 recipe,
`docs/sakullla-workflow/2026-11-20-native-rust-kernel/02-technical-solution.md`);
its
HTTP tunnel modes and UoT are rejected by name, and the licence obligations are
in [License](#license). Both families' rejected pieces are named in
[Not implemented](#not-implemented).

T14's `masque` is the RFC 9298 CONNECT-UDP subset and T18's is the pinned
Cloudflare WARP CONNECT-IP client, both written from the RFCs over the same
`quinn`/`rustls` stack as T10 (no `h3`/`connect-ip-go`/mipstack/gVisor code is
vendored, linked or copied). The pinned `adapter/outbound/masque.go` pins the
endpoint's ECDSA key, presents a certificate generated from the base64 private
key, sends `:protocol cf-connect-ip` and terminates the returned IP packets in a
userspace stack (`connect-ip-go`/mipstack or gVisor), which is how it serves both
TCP and UDP. This kernel implements that shape's data path for UDP:
`src/outbound/warp.rs` parses the SEC1 P-256 key and the SPKI pin (DER/base64
written out, signature from `ring`), builds the one-day self-signed certificate,
and installs a verifier that compares the endpoint certificate's
SubjectPublicKeyInfo with `public-key` (the chain and name are not verified,
exactly like the pinned `InsecureSkipVerify` + pin; `skip-cert-verify: true`
drops the pin). `src/outbound/masque_ip.rs` opens the CONNECT-IP request, sends
`ROUTE_ADVERTISEMENT` for `0.0.0.0`–`255.255.255.255` and `::`–the all-ones
address, reads `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT`, and carries IP packets as
HTTP Datagrams (QUIC DATAGRAM frames with the quarter stream ID and context ID
0; inbound `DATAGRAM` capsules are accepted too). `src/outbound/ipstack.rs` is
the minimal stack: IPv4 (20-byte headers, header checksum, fragments refused),
IPv6 (40-byte headers, extension headers refused), UDP checksums both ways, and
a UDP socket table keyed by the local source port, so replies reach the SOCKS5
association. `ip`/`ipv6` are the local addresses, `mtu` bounds one packet,
`ip-stack.mode auto|mips` selects the stack (the in-tree UDP-only one; gVisor is
the pinned build-tagged dependency and is refused), `remote-dns-resolve`/`dns`
send A/AAAA queries through the tunnel, and TCP is refused by name because a TCP
state machine is not part of this kernel. The request stream accepts capsules in
DATA frames up to 2 KiB (larger frames fail the association, a local bound) and
at most 32 UDP flows are open per association (the least recently used is
evicted). The CONNECT-UDP subset still serves a plain server: one request stream
per destination (`:protocol connect-udp`,
`/.well-known/masque/udp/<host>/<port>/`), `DATAGRAM` capsules with context ID
0, one maximal UDP datagram per capsule, and reclaimed closed flows. Memory: one
CONNECT-IP association is bounded by T10's QUIC windows (512 KiB stream receive,
2 MiB connection receive, 2 MiB send), 64 KiB datagram receive/send buffers, one
request stream with a 2 KiB frame and a 3 KiB capsule bound, four queued inbound
packets, 32 flows and at most eight held datagrams during a DNS lookup; the
worst case is recorded in the local verification output
(about 5.2 MB decimal per association) and T7 must cap concurrent associations.
The T14 bound is in the local verification output.

T21 adds TCP to the CONNECT-IP path. `src/outbound/tcp.rs` is a minimal
active-open client: SYN with an MSS option of `mtu` minus the IP and TCP
headers (40 bytes for IPv4, 60 for IPv6), SYN-ACK/ACK,
data/ACK bounded by the peer's MSS and advertised window, FIN/RST and
half-close, in-order delivery with a bounded out-of-order map, retransmission of
the oldest unacked segment with an RFC 6298-style fixed 1 s initial RTO and
exponential backoff (8 retries), fast retransmit after three duplicate ACKs and
immediate ACKs. It does not negotiate window scaling, SACK or timestamps, has no
RTT estimation, congestion control or zero-window persist timer, and only opens
connections (no passive or simultaneous open); those limits are named in
[Not implemented](#not-implemented) and the local verification output. Each
`dial` opens its own tunnel and one TCP connection (no pooling): the actor in
`masque_ip.rs` shares the CONNECT-IP handshake, capsules and datagram framing
with the UDP path, feeds inbound IP packets to the state machine, and turns the
application's writes into packets. A target host is resolved like the UDP path
(literal, local resolver, or an A/AAAA query through the tunnel with
`remote-dns-resolve`). The RFC 9298 CONNECT-UDP subset cannot carry TCP at all
(RFC 9298 is UDP-only), so a TCP dial through that shape is refused by name and
the WARP shape is required. Memory: a TCP dial is one tunnel (~5.14 MB of
analytic bounds, dominated by the QUIC windows) plus the TCP buffers (64 KiB
send, 64 KiB receive, bounded channels), recorded for T7 as ~5.24 MB decimal per
concurrent dial in the local verification output.

T15's `shadowquic` is an independent implementation of the JLS random seal,
written from the locked `jls-tls` behaviour and observed on the wire. JLS is not
an RFC 6066 extension: it replaces the 32-byte TLS 1.3 ClientHello/ServerHello
`random` with `AES-256-GCM(SHA-256(password || hello-with-zero-random),
SHA-256(username || hello-with-zero-random), random[0..16])`. `rustls` does not
expose a ClientHello hook, so the client builds the hello twice with a recorded
OS-seeded randomness stream and substitutes the one fill that produced the
`random`; the replay is checked byte-for-byte against the dry hello before the
connection proceeds. The locked `jls-tls` package is used only by
`tool/kernel-compat/peers/shadowquic-jls-vectors` to emit real hello vectors
(`native-kernel/crates/billow-kernel/tests/data/shadowquic-jls.txt`); no Go
code is linked or copied. The pinned `jls-tls` package is BSD-3-Clause
(Copyright 2009 The Go Authors); its complete copyright, conditions and
disclaimer are in `native-kernel/THIRD_PARTY_NOTICES.md`. The transport framing
provenance, the black-box observation matrix and the no-copy audit — including
the residual caveat that the first framing constants were confirmed against the
pinned GPL source — are in
`native-kernel/THIRD_PARTY_NOTICES.md`; no GPL-3.0 source is vendored,
linked, or copied. The QUIC wire format is ordinary QUIC v1 (the pinned
`jls-quic-go` modifications are the server-side camouflage forwarding and the
TLS hook), so `quinn` carries it unchanged. TCP uses `CommandConnect` + a
SOCKS5 address; UDP uses `CommandAssociateDatagram` + QUIC datagrams or
`CommandAssociateStream` + one uni stream per destination. QUIC datagram
payloads are bounded by the path MTU as well as `max-datagram-frame-size`
(quinn starts at 1200 bytes); a larger payload fails with a named error and
`udp-over-stream` carries large packets as `u16`-length frames. A peer-stopped
uni stream is detected on the next write and reopened; a closed control stream
is rebuilt with all live target ids re-registered. Both paths are covered by
`tests/quic_peers/shadowquic_stream.rs` against an independent quinn peer. `quinn-proto` and
`typenum` became direct dependencies for the session wrapper and the 32-byte
GCM nonce; both versions were already in the lockfile (no new download).
`recv-window-conn`/`recv-window` default to the kernel's T7 budget (512 KiB
stream / 2 MiB connection) instead of the pinned 1.57 MiB / 6.4 MiB initial
windows; these are local flow-control choices, not wire fields. `rustls` still
verifies the CertificateVerify signature after JLS
authentication (the pinned Go client skips it), but a real server's camouflage
certificate is a valid key pair, so the handshake succeeds; the pinned peer
tests confirm it. A JLS failure aborts before any shadowquic request is sent,
even if `skip-cert-verify` was supplied (the pinned type does not declare that
key, so it is ignored like Mihomo ignores it).

The remaining gaps are named in [Not implemented](#not-implemented):
`ssh` rejects private-key file paths and opens one SSH client per dial;
`gost-relay` rejects only `client-fingerprint` among the TLS identities; the
`BasicOption` transport knobs are implemented for these families (T27). `ssh` uses `russh` 0.56 with the `ring` backend; `russh` 0.64
requires Rust 1.89 and its default `aws-lc-rs` backend would add a C/CMake
build, so it is not used. `russh` 0.56 declares MSRV 1.85 but its transitive
`home` 0.5.12 declares 1.88 and the Windows-only `pageant` 0.2.5 declares 1.89
(`uuid` 1.29.3 already declared 1.89 in the previous lock), so T11 raised the
workspace `rust-version` to 1.89 instead of shipping an inconsistent MSRV.
`03-execution-plan.md`
defines T9/T11 (non-QUIC), T10 (QUIC), T16 (device-family protocol halves;
device/TUN and the IP stack remain T6/T7) and the configuration-plane tasks
T22 (DNS/hosts), T24 (rules/providers/GEO) and T25 (control interface). T22,
T23 and T25 are implemented; the remaining boundaries are named below. The capability index
records each family at the status the kernel actually reaches: `implemented`,
`partial` (with the missing options named) or `unimplemented`; none can be
reported as compatible.

### HTTP/1.1 and HTTP/2 transports

VLESS and VMess support `network: http` and `network: h2` for TCP and
UDP, including through `dialer-proxy`. Both work over TLS or cleartext.
The HTTP/1.1 transport puts the first proxy request in the HTTP body and
then forwards raw bytes. `http-opts` selects the method, request paths and
header values. If several paths or values are supplied, one is chosen
per connection.

The HTTP/2 transport uses a PUT stream with `Accept-Encoding: identity`.
`h2-opts.host` supplies the list of request authorities, with
`www.example.com` as the default, and `h2-opts.path` defaults to `/`.
TLS uses ALPN `h2` and keeps the configured certificate verification and
ECH behavior. The HTTP/2 connection is released with the tunnel.

### VLESS XHTTP

`network: xhttp` supports TCP and UDP through `dialer-proxy` over
HTTP/1.1, HTTP/2 and HTTP/3. Select HTTP/1.1 with `alpn: [http/1.1]`
or HTTP/3 with `tls: true` and `alpn: [h3]`. The HTTP/3 endpoint
requires UDP reachability from the selected dialer. HTTP/1.1 and
HTTP/2 also accept cleartext. Set `xhttp-opts.mode` to `stream-one`, `stream-up`, or
`packet-up`. The default `auto` uses `packet-up` with ordinary TLS and
cleartext. The client can upload before the download response headers arrive.
Packet uploads are bounded, numbered and acknowledged in order.

`xhttp-opts` controls the HTTP host, path, headers, session and sequence
placement, body/header/cookie uploads, padding, and the size and timing of
packet batches. Split HTTP/1.1 modes open separate connections through the
same dialer chain. Packet uploads reuse a keep-alive connection and reopen
it between batches if the server closes it. A failed request that may have
reached the server ends the tunnel to avoid duplicate upload data.

`download-settings` can independently override the download protocol,
path, headers, server, port and ordinary TLS options for `stream-up`
or `packet-up`. Share links translate recognized `extra` fields into XHTTP
settings, including session placement, padding, XMUX and split download.
In a YAML node, the XHTTP options are read from their explicit fields.

Set `xhttp-opts.reuse-settings: {}` to enable XMUX. Configure
`max-connections`, `max-concurrency`, `c-max-reuse-times`,
`h-max-request-times` and `h-max-reusable-secs` with an integer or range.
The request budget counts XHTTP session checkouts, including a packet-up
session that sends multiple POSTs. `h-keep-alive-period` sets the HTTP/2
or QUIC keepalive interval in seconds. Zero uses the protocol default,
and a negative value disables it. Separate download endpoints can set
their own `reuse-settings`.

HTTP/2 and HTTP/3 can share an active connection across sessions.
HTTP/1.1 reuses an idle connection after both sides finish the HTTP
message. Each pool respects the route and TLS trust context and evicts
idle connections after 30 seconds. Reaching a reuse or lifetime limit
drains the connection as the current sessions finish. When a carrier
cannot accept another session, the client can open a new carrier even
after reaching the configured connection target.

`session-table` accepts `uuid`, Mihomo's named alphabets such as
`Base62` and `number`, or a custom ASCII alphabet. Named and custom
alphabets use `session-length`, which defaults to `16-32` and accepts
lengths up to 16,384. The default session ID uses 32 lowercase hex digits.
With `x-padding-obfs-mode: true`, `x-padding-method: tokenish` generates
base62 padding with the configured HPACK/QPACK Huffman byte length.

XHTTP over HTTP/1.1 or HTTP/2 supports `reality-opts` with TLS and a
DNS server name. With REALITY on upload, `auto` selects `stream-one`
for a shared endpoint and `stream-up` when `download-settings` is set.
The download endpoint inherits the upload credentials unless it supplies
its own `reality-opts`. Set `download-settings.reality-opts.public-key`
to an empty string to disable REALITY on that endpoint.

HTTP/1.1 and HTTP/2 also support `shadow-tls-opts` (versions 1 and 2) and
`jls-opts`. The download endpoint can inherit or replace the credentials.
Set `shadow-tls-opts: {}` or set both JLS credentials to empty strings to
disable the inherited mode. Each endpoint can use one security mode. An
HTTP/3 endpoint uses ordinary TLS and can share a split session with a
protected HTTP/1.1 or HTTP/2 endpoint.

XTLS Vision uses the TCP transport with TLS and carries UDP through XUDP.
XHTTP with ShadowTLS v3 or Restls remains pending.

### gRPC transport

Trojan, VLESS and VMess support `network: grpc` for TCP and UDP. Trojan
requires TLS. VLESS and VMess also support cleartext HTTP/2. TLS uses ALPN
`h2` and the regular certificate and ECH settings. The default service
path is `/GunService/Tun`. `grpc-opts.grpc-service-name` replaces the
service name, or replaces the whole path if it starts with `/`.
`grpc-user-agent` overrides the request header. A positive
`ping-interval` checks the connection after that much read-idle time in seconds.

Logical sessions share an HTTP/2 connection for the same dialer route and
trust configuration. The default is one connection per route.
`max-connections`, `min-streams` and `max-streams` follow Mihomo's
selection rules. The kernel releases idle carriers after about 30 seconds
and invalidates them on a mobile network reset. A carrier created on an
already-open intermediate hop belongs to that hop stream.
Trojan's gRPC transport currently requires its ordinary TLS mode.

### WebSocket early data

Trojan, VLESS and VMess support `ws-opts.max-early-data` with an optional
`early-data-header-name`. The client puts up to that many bytes of the
initial proxy request in the header, or appends the Base64-url encoded
bytes to the path when the header name is empty. A numeric `?ed=` option
selects `Sec-WebSocket-Protocol` and is removed from the request query.
The remaining bytes follow the upgrade in normal binary frames. With
`v2ray-http-upgrade` and `v2ray-http-upgrade-fast-open` enabled, the client
sends the remaining initial bytes with the HTTP request and checks for a
valid `101` response before returning the tunnel.

### Encrypted Client Hello

Trojan, VLESS, AnyTLS, VMess, TrustTunnel, Hysteria, Hysteria2 and TUIC
support `ech-opts: {enable: true}` for TLS 1.3. `config` takes a Base64
ECHConfigList. With no inline config, the kernel queries HTTPS records
through the proxy DNS resolver and its TTL cache, or through system DNS
when profile DNS is disabled. The lookup uses `query-server-name` when set
and otherwise uses the TLS server name. A missing configuration or a server
that declines ECH fails the connection. Certificate settings still apply.
Hysteria2 Realm uses ECH for the peer QUIC connection.
ShadowTLS, JLS, VLESS REALITY and TUIC `disable-sni` reject their combination
with ECH.

### Not implemented

Configuration-plane gaps not claimed by T24 (each is rejected with the key or
value named):
`external-controller-pipe`, `external-ui*`,
`listeners`/`tunnels`,
`geo-auto-update: true`,
an HTTP provider fetched through a configured `proxy`, compressed provider
responses, `path-in-bundle`, `override-expr`, unsupported `override.<field>`
values, and unknown MaxMind DB data types (the reader covers the
Country/ASN shapes above). Provider `health-check` fields drive the T23 health
scheduler. Rule names
`UID`, `DSCP`,
`IN-USER` and `IN-NAME` are rejected by
name; `PROCESS-NAME-WILDCARD`/`PROCESS-PATH-WILDCARD` are implemented with the
pinned `component/wildcard` semantics (case-insensitive).

Every option a proxy entry contains must be one this kernel honours: the
loader reads only implemented keys and rejects the rest with the key named.
With the pinned option tables that includes enabled Trojan/VLESS `smux`,
Trojan `reality-opts`, a non-AEAD `ss-opts.method`, `plugin`/`plugin-opts`,
VLESS `flow` outside the TCP combination and `reality-opts` outside
the TCP and XHTTP combinations above,
VLESS `shadow-tls-opts`/`restls-opts`/`jls-opts`, anytls `shadow-tls-opts: version 3`/`restls-opts`
(trojan shares the same JLS/ShadowTLS layer; JLS and ShadowTLS versions 1 and 2 are implemented: the JLS
ClientHello/ServerHello random is sealed and verified over a TCP rustls
session, ShadowTLS v1 runs the TLS 1.2 camouflage handshake and hands the raw
stream back, and ShadowTLS v2 frames the HMAC-SHA1 read digest as the first
application record with TLS 1.3 session tickets disabled so the digest ends on
the pinned server's last write), vmess
`alterId > 0`/`global-padding`/`authenticated-length` (vmess `network:
mkcp`/`kcp` and `network: mekya` are implemented over KCP, and `tlsmirror-opts`
implements the carrier/hidden TLS record layer), snell
`version: 4-6`/`reuse`/`mode`/obfs `tls`, trusttunnel
`quic`/`health-check`/`max-connections`/`min-streams`/`max-streams`/
`congestion-controller`/`cwnd`/`bbr-profile`, ssh private-key file paths, and
`udp: true` on `snell` (no UDP association; vless, anytls, vmess, socks5,
trojan, ssr, sudoku, trusttunnel, masque and the QUIC families implement
theirs). T10's families implemented their remaining options in T31/T32 and now reject
only the named residuals: `tuic` implements the v4 `token` (BLAKE3 TKN and the
v4 connect response), `udp-relay-mode` (`native` QUIC datagrams with v5
fragmentation, `quic` one packet per uni stream), `udp-over-stream` (the pinned
`sp[.v2].udp-over-tcp.arpa` UoT framing), `fast-open` (lazy v4 response),
`bbr-profile` (BBR initial-window approximation), `max-datagram-frame-size`/
`max-udp-relay-packet-size` (the pinned derivation, v5 clamped to 1168) and
`client-fingerprint` (rustls approximation); the cubic/new_reno/bbr/bbr_meta_v1/
bbr_meta_v2 controller (v1 and v2 are pinned names that map onto quinn's one
BBR sender), `cwnd`, receive windows and `disable-mtu-discovery` are applied to
quinn; `cwnd` becomes a BBR initial window of `cwnd × 1280` for TUIC and
`cwnd × 1242` for masque. A TUIC outbound pools TCP and UoT streams together
and pools QUIC datagram and uni-stream UDP associations separately. Each
carrier authenticates once. `max-open-streams` limits active streams or
associations per carrier, with 90 slots using the default of 100. Closing an
association releases its ID and sends Dissociate. Device network resets
close the pools, and the kernel retains at most one idle carrier per pool
with a 30-second idle lifetime checked every 10 seconds. `reduce-rtt` is parsed because the pinned TUIC
adapter also never configures `ClientSessionCache`, so its `DialEarly` always
falls back to a full handshake. `hysteria` implements
`ports`/`hop-interval` (comma/range expansion, pinned 10 s default,
destination-port rewriting with reply mapping), `obfs` (XPlus: 16-byte salt +
SHA-256(key‖salt) XOR), `protocol: wechat[-video]` (the 13-byte header with
XPlus or identity inside), `fast-open` (the response is replayed on the first
read) and `client-fingerprint`; `recv-window*` and `disable-mtu-discovery` are
applied. The `udp=1` session (one stream for the server-assigned session id,
`session|host|port|msg/frag|data` QUIC datagrams, message-id fragmentation) is
implemented for both the mixed inbound and the TUN data plane.
`protocol: faketcp` loads like the pinned decoder and is refused at dial time
(a raw-socket TCP stack; the pinned non-Linux build is unsupported too). `hysteria2` `ports`/`hop-interval` (a wrapped `quinn::AsyncUdpSocket` rewrites
the destination port and maps replies back), `obfs: salamander` (BLAKE2b-256
salt/XOR), `obfs: gecko` (Salamander plus the pinned long-header fragmentation,
padding and reassembly), `realm-opts` (the control HTTP `/connect`, STUN
discovery and HYRLMv1 punch run before the QUIC handshake on the same socket),
`up` (Brutal congestion and packet pacing with the upload rate capped by the
server's `Hysteria-CC-RX` response, with BBR on `auto`), `udp` (the pinned QUIC datagram session,
with `udp-mtu` bounding both the initial path MTU and per-message
fragmentation, and a 10 s age on incomplete fragment reassembly like the
pinned defragger), and `bbr-profile` (mapped to the BBR initial window, a recorded
approximation that takes precedence over `cwnd`). Realm control supports
HTTP/1.1 and ALPN HTTP/2. A Realm dialer needs
TCP and an addressed UDP association that can send to both the STUN server
and the discovered peer. `mieru` rejects `transport: UDP`,
`udp: true`, the multiplexing levels (one session per underlay) and
`traffic-pattern` (padding/nonce/low-entropy shaping). `sudoku` rejects
`udp: true` (the UDP-over-TCP/UoT association) and the HTTP tunnel modes
`http-mask-mode: stream|poll|auto|ws` (a mihomo extension over the protocol,
`transport/sudoku/obfs/httpmask/tunnel_*`); the legacy header mask, pure and
packed downlink, table rotation and `multiplex: on` are implemented, and the
module is a GPL-3.0-derived translation (`native-kernel/THIRD_PARTY_NOTICES.md`).
`masque` rejects
TCP through the RFC 9298 CONNECT-UDP subset (the protocol carries UDP only; TCP
needs the WARP CONNECT-IP shape, whose TCP client is in `src/outbound/tcp.rs`
and does not negotiate window scaling/SACK/timestamps, passive open or urgent
data), both non-HTTP/3 networks (`h2`, `h3-l4proxy`), `ip-stack.mode: gvisor`
(the pinned build-tagged dependency), `ip-stack.congestion-controller` beyond
validation (TCP-stack only), `bbr_meta_v1`/`bbr-profile` (quinn has one BBR
controller but no v1/profile selector) and `dialer-proxy` (a QUIC endpoint is
dialled locally), DNS name servers that are not `udp://` IP
literals, and URI templates (IP flow forwarding); its `udp: false` form loads
and refuses UDP dials while TCP still uses the tunnel. `shadowquic` implements the private mihomo Brutal
negotiation (`up`/`down` write the extension frame on its own stream and parse
the reply; the controller is selected before the handshake because quinn cannot
swap a live transport), `congestion-controller` (cubic/new_reno/bbr, with
`bbr_meta_v1` and `bbr_meta_v2` mapped onto quinn's BBR sender), `cwnd` and
`bbr-profile` (initial-window approximation). It rejects `zero-rtt` (JLS 0-RTT
needs the pinned authenticated session ticket), `quic-versions: v2` (quinn
0.11 implements v1 only) and
`dialer-proxy`; its `skip-cert-verify`/`udp`/`tls` keys are not declared by the
pinned type, so they load and are ignored exactly as Mihomo ignores them. `wireguard` rejects
`amnezia-wg-option` (AmneziaWG's header obfuscation is a different device,
implemented by the pinned `amneziawg-go`), an explicit `ip-stack` mode /
congestion controller, `remote-dns-resolve`/`dns` (the stack resolver),
`refresh-server-ip-interval` (the runtime endpoint loop) and `dialer-proxy`;
its `mtu`/`workers`/`udp`/`persistent-keepalive` and both peer forms are
accepted and used by the transport. `openvpn` rejects `tls-auth`/`tls-crypt`/
`tls-crypt-v2` (the static-key control-packet codec), `comp-lzo: yes|adaptive`
(compression), the CBC data ciphers and a non-`tun` `dev`; it implements the
AEAD data ciphers, the `data-ciphers` negotiation, inline `ca`/`cert`/`key`,
username/password, `peer-info`, UDP and TCP framing. See [Tailscale outbound](#tailscale-outbound) for
registration and routing. `zerotier` accepts the identity, planet, MTU, port, orbit, low-bandwidth and
encrypted-HELLO options, rejects an explicit `ip-stack`,
`remote-dns-resolve`/`dns`, remote trace and the TCP fallback transport
(`force`/non-empty relay) with the T6/T7/T22/T23 boundary. `easytier` accepts the
cleartext and `secure-mode`/`enable-encryption` options (Noise XX + AES-GCM/
ChaCha20); `enable-encryption: true` requires `secure-mode: true` (the source
encrypts only through the secure session) — the pair loads, while encryption
alone is rejected by name. It rejects OSPF/route host identity, KCP/QUIC,
exit-node/DNS and remaining data-plane options by name; its module is an
LGPL-3.0-or-later derivative. Every loadable mesh `dial()` names the T6/T7
gap.
`udp: false` is accepted for a family that has no UDP association because it
states the same thing this kernel does; `udp` is not a
Mihomo HTTP option at all and is rejected there. Unsupported protocol types are
listed in the error message.

The rule is mechanical: `reject_unknown` accepts only keys the parser read and
honoured, so a new option cannot be "documented as rejected" while being let
through by an option table. The only keys accepted without an effect are
boolean no-ops that ask for nothing (`udp: false`, `disable-reuse: false`,
`packet-addr: false`, `xudp: false`, `v2ray-http-upgrade-fast-open: false`),
empty blocks (`grpc-opts: {}`, `ech-opts: {enable: false}`, `smux: {enabled:
false}`, `ss-opts: {}`, `shadow-tls-opts: {}`, `restls-opts: {}`, `plugin-opts:
{}`) and TLS-only options when TLS is off (`skip-cert-verify`, `sni`, `alpn`,
`fingerprint`, `certificate`, `private-key`, `name-cert-verify`,
`client-fingerprint`, `ech-opts`). `ech-opts` is disabled unless `enable: true`
(other fields are then ignored, as in Mihomo), and `plugin-opts` is ignored
unless a plugin is configured. `vmess` requires `alterId` and `cipher` (Mihomo's
decoder reports them as unset fields when absent) and only accepts
`alterId: 0`; `snell` accepts versions 1-3 and the HTTP obfs mode; `ssr`
requires `cipher`, `password`, `protocol` and `obfs` (the pinned type declares
them without `omitempty`), accepts every value the pinned plugins register, and
passes `*-param` to the plugin that defines it (`protocol-param` names the user
id/key for `auth_aes128_*`/`auth_chain_*`, `obfs-param` the HTTP host/body and
the TLS SNI). Their
unimplemented options (`udp: true`, `packet-addr`, `xudp`, `packet-encoding`,
`global-padding`, `authenticated-length`,
`reality-opts`/`shadow-tls-opts`/`restls-opts`/`jls-opts`,
snell `version: 4-6`/`reuse`/`mode`,
and the snell obfs `tls` mode) are rejected with the key named. Keys the pinned type does not declare at all
(`smux`, `ss-opts` on vless, `udp` on http, any unknown name) are ignored, which
is what Mihomo does with them. Three cases are rejected even when "empty":
`reality-opts` and `jls-opts` require fields (Mihomo rejects the empty block),
and `reality-opts`/`shadow-tls-opts`/`restls-opts`/`jls-opts` require
`tls: true` (Mihomo rejects them without TLS, so they are not ignored). The
same keys are ignored on a type whose option table does not declare them
(`socks5`/`http`/`ss`); `anytls` applies `jls-opts` and `shadow-tls-opts` versions 1 and 2 (the pinned
default) as security modes, while ShadowTLS version 3 stays a registered
rejection with the field named.

A transport block for a transport the configuration did not select is ignored
even when it has content.

`tool/kernel-compat/option-probe.mjs` runs the matrix against the pinned
Mihomo `-t`: every no-op form (including unknown keys and disabled switches
with extra fields) must be accepted by both engines, and every enabled form
must be rejected by the kernel with the field named **and** be registered in
`rust-mapping.json` (a rejection of an unregistered key is reported as a
problem, so the matrix cannot hide an over-strict parser). Mihomo's own verdict
is recorded; forms it rejects need no implementation. The result and its counts
are in the local verification output.

### Tailscale outbound

This Rust implementation starts a device on the first connection or DNS
query. It shares that device across TCP and UDP flows and needs no external
Tailscale client. In Billow, open Settings → Tailscale → Built-in node.
For browser sign-in add the built-in node, enable it in the active profile and
start the Rust kernel. Return to Settings → Tailscale → Built-in node, select
the node, check the site, open the browser and confirm after signing in.
For unattended registration copy the template, then fill in the key before importing. Keep the YAML
private.

```yaml
proxies:
  - name: Office
    type: tailscale
    hostname: billow
    auth-key: ""
    udp: true
    accept-routes: false
dns:
  enable: true
  nameserver: [system]
  nameserver-policy:
    "+.ts.net": tailscale://Office
rules:
  - DOMAIN-SUFFIX,ts.net,Office
  - IP-CIDR,100.64.0.0/10,Office,no-resolve
  - IP-CIDR6,fd7a:115c:a1e0::/48,Office,no-resolve
  - MATCH,DIRECT
```

- The example routes the entire shared IPv4 range. Narrow it to host routes
  if your ISP uses the same addresses. Remove overlapping client bypass rules.
  A short device name works when the application sends it to the proxy.
- Use `ts://Office` or `tailscale://Office` for DNS. Peer names and extra IP
  records come from the map. Split DNS uses reachable UDP resolvers. A
  compatible exit node can serve DNS over its WireGuard peer API.
- `udp` and `accept-routes` default to false. Add explicit Billow rules for
  approved subnets. For internet traffic, select an advertising `exit-node`
  by IP or name. `auto:any` selects an available advertised exit in map ID
  order. `exit-node-allow-lan-access: true` allows on-link private IP literals
  through the physical interface when an exit route exists. Peer and approved
  subnet routes take precedence. Unroutable destinations fail closed.
- `control-url` defaults to `https://controlplane.tailscale.com`. Use an HTTPS
  origin for custom control. Plain HTTP is restricted to loopback fixtures.
  `state-dir` defaults to `tailscale` relative to the configuration directory.
  The device key file is scoped to the proxy name, control origin and auth
  key. Keep the same settings across restarts. The file contains private
  machine and node keys and must be protected. `ephemeral: true` keeps these
  keys in memory only.
- Interactive registration and node inspection use the local controller (loopback
  only, no `Origin`, bearer secret, `Cache-Control: no-store`):
  - `POST /proxies/<encoded-name>/tailscale/login` (`X-Billow-Action: tailscale-login`)
    initiates browser sign-in (`?check=1` confirms). A pending response contains
    a private `auth_url` kept in memory for five minutes.
  - `GET /proxies/<encoded-name>/tailscale/status` (`X-Billow-Action: tailscale-status`)
    returns a non-blocking snapshot of phase, self node metadata, DERP region,
    exit-node state, and peer path/route status without exposing secrets.
  - `POST /proxies/<encoded-name>/tailscale/ping` (`X-Billow-Action: tailscale-ping`)
    with `{"target": "<ip|name|domain>"}` validates reachability and measures RTT
    over the active direct UDP or DERP path.
  - `POST /proxies/<encoded-name>/tailscale/logout` (`X-Billow-Action: tailscale-logout`)
    disconnects the active session and removes only that node's persisted
    `billow-<hash>.key` file.
- `dialer-proxy` is supported for Tailscale outbounds (validating missing targets,
  self-references, and cycles). When configured, control-plane and DERP
  connections traverse the specified proxy chain without direct UDP/STUN
  probing, and fail closed if the hop is unavailable.
- WireGuard handshakes use DERP. Without `dialer-proxy`, the node shares a local
  UDP socket for RFC 5389 STUN endpoint discovery (reporting endpoints on
  `/machine/map`), DERP-relayed Disco `CallMeMaybe`, and authenticated Disco
  Ping/Pong hole punching for LAN and cross-network P2P direct UDP. Unreachable
  or blocked UDP peers fall back seamlessly to DERP without interrupting active
  sessions. Host network changes retire old paths and refresh the map.
- Tailnet Lock, inbound services (Serve/Funnel) and advertising this device as
  an exit node are unavailable. Local integration tests use a controlled network
  with a locked Go Disco/STUN peer and WireGuard echo device, without a
  production account.

## CLI

```
cargo run -p billow-kernel-cli -- <config.yaml> [--port N] [--geosite-dir DIR] \
    [--buffer-bytes N] [--max-sessions N] [--cache-dir DIR] \
    [--select GROUP=MEMBER]... [--probe-groups] [--wait-ms N] [--print-groups] [--check]
```

The standalone CLI uses the configuration directory for geodata by default.
`--geosite-dir` (alias `--geodata-dir`) selects a separate directory. At startup
and on profile reload, the kernel fetches missing or unreadable databases used
by the configuration. The `geoip`, `geosite`, `mmdb` and `asn` entries in
`geox-url` override their respective Mihomo default URLs. Downloads stream to
temporary files and the runtime validates the replacements before committing them.
Existing usable databases support offline starts. `--check` uses local data. Relative
provider paths resolve against the configuration file's directory (and must
stay under it or `SAFE_PATHS`), never the process cwd. `--check` validates the
configuration, local providers, geodata, DNS policies and proxy groups. It
compiles the declared fallback for HTTP providers offline. A successful check
prints `configuration accepted` and exits. Only a running kernel binds
listeners, fetches subscriptions and starts health checks. `--cache-dir` holds the T23 selection
cache (`profile.store-selected`; the default is the configuration directory),
`--select GROUP=MEMBER` fixes a selection before traffic, `--probe-groups` runs
every health check once, and `--wait-ms N --print-groups` waits and prints one
`GROUPS {json}` status line (type, now, all, per-member alive/delay) instead of
serving until a signal; the differential probe uses that shape. A normal run prints one identity line,
serves until SIGINT/SIGTERM (on Windows the host drives the library API; T6),
then prints a session summary:

```
instance=<uuid> pid=<pid> version=0.1.0 listen=127.0.0.1:17890 overridden_port=- config=sha256:<digest> rules=3 geosite_dir=- state_dir=-
features: mixed-inbound(tcp,http-connect,socks5); rules=inline(3 entries); rule-providers=0; proxy-providers=0; proxy-groups=0; sub-rules=0; outbounds=DIRECT,REJECT; protocols=ss1=ss,tj1=trojan,jump=socks5,vl1=vless; hosts=0; dns=off
stopped instance=<uuid> accepted=4 active=0 completed=2 rejected=2 failed=0 bytes_up=40 bytes_down=40
```

SIGINT stops accepting, closes live tunnels and joins every session task before
the process exits, so a restart can immediately rebind the same port.

## Library API

```rust
use billow_kernel::{Kernel, Limits};

let yaml = "mixed-port: 17890\nproxies:\n  - {name: p, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - 'MATCH,p'\n";
let (mut kernel, warnings) = Kernel::start_from_yaml(yaml, None, Limits::default())?;
println!("{}", kernel.identity().to_line());   // uuid, pid, version, listen, digest, features
let (action, rule) = kernel.evaluate("example.com", None);
kernel.stop()?;                                // no live sessions or tasks remain
```

Stable entry points:

- `Kernel::start(path, geosite_dir, limits)` / `Kernel::start_from_yaml(yaml, geosite_dir, limits)`
  / `Kernel::start_with_yaml(&LoadedConfig, geosite_dir, limits)` — the last one
  lets a host adjust the listener before binding and keeps the warnings.
- `Kernel::start_with_options(&LoadedConfig, geosite_dir, base_dir, limits, &KernelOptions)`
  — `KernelOptions { cache_dir, log_bus }` locates the T23 selection cache and
  optionally shares the host's `/logs` bus.
- `Kernel::identity()`, `Kernel::listen_addr()`, `Kernel::stats()`,
  `Kernel::evaluate(host, ip)`, `Kernel::config()`, `Kernel::stop()`.
- `Kernel::reload(yaml)`, `Kernel::controller_addrs()` and `Kernel::log_bus()`
  expose the T25 reload path, the bound controller addresses and the log bus.
  `KernelOptions::log_bus` lets a host logger publish engine events to `/logs`.
- `Kernel::groups()` / `Kernel::group_statuses()` / `Kernel::select_group(group, member)`
  — group list, current selection, fixed selection and per-member health for
  T25; `GroupRegistry::probe_group(name).await` / `probe_all().await` run an
  explicit latency test.
- `load_config` / `parse_rule` for validation without starting.
- `Limits { buffer_size, max_sessions, handshake_timeout, dial_timeout, half_close_timeout, udp_idle_timeout }`.

`Drop` stops a kernel that was not stopped explicitly; `stop()` is synchronous
and waits for the listener thread and all session tasks.

`examples/embed.rs` shows the same path a host (or the iOS extension) takes:
`cargo run -p billow-kernel --example embed -- <config.yaml>`. Both entries
carry protocol outbounds: `tests/protocols.rs` (`embedded_api_*`) and
`crates/billow-kernel-cli/tests/cli.rs` (`process_forwards_through_a_protocol_outbound`)
exercise a real tunnel through a configured `socks5` proxy from each side.

## Resource and concurrency invariants

- The mixed relay shares one read buffer per worker (`buffer_size`, 16 KiB by
  default). A slow writer holds at most one chunk per direction. Windows and
  Linux wait for I/O readiness during idle periods.
- The desktop CLI defaults to 4096 mixed sessions and 4096 TCP flows in
  `--tun` mode. `--max-sessions` sets both limits. The Android CLI and the
  embeddable engine default to 256 mixed sessions. Further mixed connections
  stay in the listening backlog until a slot frees. On Unix the CLI raises
  its own open-file soft limit when the existing hard limit allows it.
- Large top-level `DOMAIN`/`DOMAIN-SUFFIX` lists use an index to skip unrelated
  entries. Complex rules and lazy DNS resolution keep their configured order.
- Both relay directions run inside the session future (a `select` over two
  pinned copies); a stop request drops them with the session, so no task, buffer
  or socket outlives `stop()`.
- A tunnel ends when both directions finish; EOF is forwarded as a write-side
  shutdown (half-close). If the second direction stalls after the first ends, it
  is cut after `half_close_timeout` (default 30 s) so no session waits forever.
- A SOCKS5 UDP association owns one 64 KiB client buffer, one 64 KiB reply
  buffer per transport used and its sockets; it ends with the control
  connection or after `udp_idle_timeout`, and `stop()` joins it like any other
  session.
- Handshake and dial have their own deadlines. Handshake failures reply to the
  client (SOCKS5 reply code / HTTP status) before the socket closes.
- Every accepted connection increments `active` and decrements it exactly once;
  `stop()` joins all session tasks, so `active == 0` afterwards.

## Tests

Default suite (no external binaries; real loopback listeners):

```sh
cargo test --manifest-path native-kernel/Cargo.toml --locked
```

T22's DNS/hosts differential is separate too:
`node tool/kernel-compat/t22-differential.mjs --mihomo <binary> --rust
<billow-kernel> --out tool/kernel-compat/.cache/reports/t22-dns.json`
(see the local verification output; it starts fixed UDP/TCP/DoT/DoH DNS fixtures and
compares listener answers, fallback/policy/fake-ip behaviour, `respect-rules`
and CONNECT cases). T24's rules/providers/GEO differential needs the pinned
Mihomo binary and a loopback provider server:
`node tool/kernel-compat/t24-differential.mjs --mihomo <binary> --rust
<billow-kernel> --out tool/kernel-compat/.cache/reports/t24-differential.json`
(see the local verification output, including the `--mmdb-dir` cases). The T23
group differential runs the same pinned binary with loopback CONNECT nodes:
`node tool/kernel-compat/t23-differential.mjs --mihomo <binary> --rust
<billow-kernel> --out tool/kernel-compat/.cache/reports/t23-differential.json`
(27 cases plus persistence; see the local verification output).

- `tests/config.rs` — parsing, strict option tables, error tags.
- `tests/controller.rs` — the T25 control API over a real TCP (and Unix)
  listener: auth forms, route/405/404 semantics, CORS preflight,
  `/configs` GET/PATCH/PUT reload, selection/delay, provider update failure,
  connection listing/close and `/traffic`/`/logs` frames.
- `tests/groups.rs` — T23: every group type/field, relay rejection, cycles,
  filter/exclude/include-all expansion and the configured empty fallback,
  `use` provider members, rule targets naming a group, url-test/fallback
  failover with controlled delays, startup probing with the default lazy
  config, provider snapshot re-checks, tolerance keep/switch, nested groups,
  probe through a dialer-proxy SOCKS5 chain, load-balance
  round-robin/consistent-hashing and selection persistence across a restart.
- `tests/resources.rs` — T24: every implemented rule type against the
  connection metadata, `SUB-RULE` action selection, all rule-provider
  vehicles/formats (including MRS), proxy-provider filters, generated
  `GeoSite.dat`/`GeoIP.dat`, HTTP provider update success/failure with the old
  generation kept, concurrent updates stamping unique generations, provider
  path containment, proxy-provider filter/override semantics, the bundled
  `Country.mmdb`/`ASN.mmdb` (ignored unless `BILLOW_MMDB_DIR` is set), and
  Billow's effective YAML: its rule/provider/proxy subset loads in override
  order (including a rule naming a group) while the launcher keys are
  registered as inert-with-warning or named rejections.
- `tests/dns.rs` — T22: pinned hosts trie forms/priority and domain chains,
  strict nameserver/fake-ip/hosts rejections, UDP/TCP/DoT/DoH resolution,
  cache TTL, nameserver policy, fallback IP/domain filters, timeout, fake-ip
  pool/allocation/filter/TTL and the DNS listener, plus engine cases for
  rule-time `IP-CIDR` resolution, `no-resolve` and fake-ip destination rebuild.
- `tests/sessions.rs` — inbound sessions, half-close, stop/restart, limits.
- `tests/quic_peers.rs` — T10/T14 QUIC loopback peers: TUIC v5 (auth token,
  domain and IP targets, wrong password, v4 token rejection, unimplemented
  options, `request-timeout` bounding a blocked stream open), TUIC v4
  `fast-open` (early success and the replayed `0x04 0xff 01` rejection),
  Hysteria v1 (control hello, `auth-str` and base64 auth, wrong auth, the
  `udp=1` session, port-hopping/XPlus/faketcp rejection, rate validation), the Hysteria2 `up`
  rejection, and the MASQUE CONNECT-UDP peer (request headers and proxy
  authority, one flow per destination, capsule echo, a refused request, a peer
  without extended CONNECT, a 200 without the capsule protocol, an untrusted
  certificate, and the named TCP refusal). The peers are `quinn` servers
  written from the pinned Go framing or the RFCs; they need `openssl` for the
  loopback certificate.
- `tests/protocols.rs` — loopback peers for socks5/http/ss/trojan/vless
  (tcp, websocket, `v2ray-http-upgrade`), trojan websocket, the SOCKS5
  `UDP ASSOCIATE` relay (DIRECT, REJECT and ss datagrams), a private-CA TLS
  case for three families, positive and negative cases, plus the embedded-API
  entry. `vmess`, `snell` and `trusttunnel` have no loopback peer here: their
  wire formats are covered by the Go-pinned unit vectors in
  `src/outbound/{vmess,snell,trusttunnel}.rs` and by the real-peer cases below.
  The T11/T12 families have controlled loopback peers here: `gost-relay` (relay
  v2 header/auth/forward/TLS/status, the UDP association, and the smux session),
  `ssh` (a real `russh` server with password, Ed25519 key and pinned-host-key
  cases), `ssr` (origin/plain server plus pinned Go cipher vectors) and
  `gost-relay`'s smux session (`cli_process_tunnels_through_gost_relay_mux`;
  the SSR plugin layers run through the real binary in the controlled entry,
  `cli_process_tunnels_through_an_ssr_plugin`); they are also the explicit entry
  point of `tool/kernel-compat/family-peers.sh`.
  `random_head` locates the peer's head by scanning the CRC from the longest
  candidate: the pinned check is not unique for every length
  (`crc32(head[:n-1])` can equal the four bytes at `n-1`), and an ascending scan
  occasionally took the head one byte short and misaligned the cipher stream.
  The regression test is `random_head_length_picks_the_real_boundary`. The
  peer's address read and the client roundtrips are bounded, so a wrong
  password fails in seconds instead of leaving both sides waiting.
  `family-peers.sh` additionally builds the two independent Go SSR peers
  (`peers/ssr-server` for origin/plain and `peers/ssr-plugins` for every
  protocol and obfs plugin plus UDP), requires the *pinned* client packages to
  accept `peers/ssr-plugins` for all 36 protocol/obfs combinations, runs
  `tests/independent_peers.rs` (matrix, wrong passwords, protocol-param with
  large payloads, UDP), and builds `peers/gost-relay-harness` — the *pinned*
  `gost.NewRelayDialer` with `mux` and the UDP association — to drive the same
  gost-relay peer. The framing is therefore checked against the locked
  implementations, not only against the Rust client.
- `tests/mihomo_peers.rs` — real-peer interop: each case starts the pinned
  Mihomo v1.19.34 binary with one `listeners:` entry, the Rust kernel dials it
  as a client and the test asserts what a controlled sink received (and, for
  the negative cases, that it received nothing). The cases are `#[ignore]`d so
  the default suite reports them as ignored instead of passing or failing
  without the peer. The controlled command needs the pinned binary and the
  `openssl` CLI (or `KC_CERT_DIR`):

  ```sh
  # resolves the repo root and the pinned binary, then runs the cases serially
  tool/kernel-compat/peer-tests.sh

  # or explicitly (the cargo test process runs from native-kernel/crates/billow-kernel,
  # so a relative KC_MIHOMO_BIN would not resolve)
  KC_MIHOMO_BIN="$PWD/tool/kernel-compat/.cache/baseline/mihomo-a55a9073f9b7" \
    cargo test --manifest-path native-kernel/Cargo.toml --locked \
    --test mihomo_peers -- --ignored --test-threads=1
  ```

  Without `KC_MIHOMO_BIN` each case prints `SKIP <case> (not verified): ...` and
  returns; a skipped case is **not** a pass. `KC_KERNEL_LOG=1` prints the
  kernel's own warnings, `KC_KERNEL_LOG=debug` its debug events, and a failing
  case prints the peer's config and log. The family coverage (TCP and UDP) is
  summarised in the local verification output; T9 added
  `vmess` (aes-128-gcm, chacha20-poly1305, `none`, websocket, domain target,
  wrong uuid), `snell` (v1, v2, v3 + http obfs, wrong psk) and `trusttunnel`
  (HTTP/2 CONNECT, domain target, wrong password), 36 cases in total. T10
  added TUIC v5 and Hysteria2 against their Mihomo listeners (success and wrong
  password), 40 cases in total; Hysteria v1 has no Mihomo listener and is
  covered by `tests/quic_peers.rs`.
  T11's `gost-relay`, `ssh` and `ssr` have no Mihomo listener, so their peer
  cases live in `tests/protocols.rs` / `tests/independent_peers.rs` and are
  recorded under `controlledPeers` in
  the local verification output. The
  CLI crate also drives a real success tunnel through each of the three
  (`crates/billow-kernel-cli/tests/cli/family.rs`), not only a config load; the
  same file now drives TUIC, Hysteria v1 and Hysteria2 through the real
  `billow-kernel` process as well.

  T13 added 5 mieru cases against `listeners: type: mieru`: the TCP session,
  `port-range`, an idle session across the five-second heartbeat, a wrong
  password and a closed peer port. T17 added 16 sudoku cases against
  `listeners: type: sudoku`: the default session, no HTTP mask, ascii + packed
  downlink, directional tables, a custom table, table rotation, aes-128-gcm,
  `none`, private/public key material, two sequential and two concurrent
  session-mux streams, a `dialer-proxy` chain through a recording SOCKS5 hop,
  `multiplex: on` over the same chain (three sequential tunnels over one
  session, plus a wrong-key failure),
  a wrong key and a mismatched table type (the last two must never reach the
  sink). The locked Go codec
  (`tool/kernel-compat/peers/sudoku-vectors`, GPL-3.0, test-only) is run by
  `tests/protocols.rs::sudoku_codec_matches_the_pinned_implementation` in both
  directions (pinned encode -> Rust decode, Rust encode -> pinned decode,
  pure and packed, with and without padding) for the entropy, ascii,
  directional and custom table layouts. `peer-tests.sh` runs 66 cases in total.
  T15 added 4 shadowquic cases: TCP, UDP over QUIC datagrams, UDP over
  `udp-over-stream`, and a wrong-password case that is forwarded to the
  camouflage upstream and never reaches the sink. The JLS seal is also
  cross-checked against real hello messages from the locked Go package via
  `tool/kernel-compat/peers/shadowquic-jls-vectors`; the vectors are committed
  at `native-kernel/crates/billow-kernel/tests/data/shadowquic-jls.txt` and
  consumed by `src/outbound/jls.rs::tests::verifies_locked_jls_client_and_server_hellos`
  (a default-suite test; the generator needs `go` and the module cache).
  `tests/quic_peers/shadowquic_stream.rs` is a default-suite controlled quinn peer that
  stops a client uni stream and closes the control send half; it proves the
  client reopens the uni stream and rebuilds the control association with the
  live ids. `tool/kernel-compat/peer-tests.sh` runs 66 cases in total (the T17 sudoku
  additions included). `masque` has
  no Mihomo listener (the pinned adapter is a Cloudflare WARP client) and no
  reachable WARP endpoint offline, so its twenty default-suite cases run against
  two controlled HTTP/3 peers in `tests/quic_peers.rs` (RFC 9298 CONNECT-UDP and
  RFC 9484 CONNECT-IP, the latter requiring the client certificate and echoing
  IP/UDP packets and terminating TCP with its own codec) and are recorded under
  `families.masque` in `protocol-peers.json`; the dependency/memory boundary is
  in the local verification output (CONNECT-UDP), the local verification output
  (CONNECT-IP UDP/WARP) and the local verification output (TCP). mieru has
  no Go vector tool because the module is GPL-3.0: the client is written from
  `docs/protocol.md` and is only verified against the pinned server, with the
  locally computed PBKDF2/time-salt vectors in `src/outbound/mieru.rs`.

  Observed host behaviour: starting the peer for many cases in one test process
  occasionally ends with a case where the kernel established the tunnel but the
  sink received nothing (the peer's own log shows its listener up and no
  connection). The same cases pass in isolation and in complete runs (recorded
  in the local verification output); the suite is run
  with `--test-threads=1` and a rerun of the same command is the documented
  recovery. A rerun is never recorded as a first-attempt pass.

The cases share one process; each allocates its own loopback ports from a
process-wide registry and the suite serialises the peer runs (one kernel plus
one Mihomo process at a time), because several in flight starve a
just-accepted session on a loaded host and make a positive case look like a
missing marker.

## Provenance

See [third-party notices](THIRD_PARTY_NOTICES.md) for upstream sources and licensing.

## Controlled verification commands

```sh
# the differential harness (same fixtures against Mihomo and billow-kernel)
cargo build --release --manifest-path native-kernel/Cargo.toml --locked -p billow-kernel-cli
node tool/kernel-compat/runner.mjs \
  --mihomo tool/kernel-compat/.cache/baseline/mihomo-a55a9073f9b7 \
  --rust native-kernel/target/release/billow-kernel \
  --cache tool/kernel-compat/.cache --report-dir tool/kernel-compat/evidence

# the harness's own acceptance command
node --test tool/kernel-compat/runner.test.mjs

# T25 control API differential (auth, reload, providers, connections, streams,
# Unix socket and TLS controller)
node tool/kernel-compat/t25-differential.mjs \
  --mihomo tool/kernel-compat/.cache/baseline/mihomo-a55a9073f9b7 \
  --rust native-kernel/target/release/billow-kernel \
  --out tool/kernel-compat/.cache/reports/t25-differential.json

# T23 group/selection/health differential (27 cases + persistence)
node tool/kernel-compat/t23-differential.mjs \
  --mihomo tool/kernel-compat/.cache/baseline/mihomo-a55a9073f9b7 \
  --rust native-kernel/target/release/billow-kernel \
  --out tool/kernel-compat/.cache/reports/t23-differential.json

# controlled peers for the families with no Mihomo listener (gost-relay, ssh,
# ssr), the independent Go SSR peers (including the pinned-client cross-check)
# and the pinned SSR cipher vectors; T16 adds the wireguard-go device peer and
# the OpenVPN 2.7.9 binary peer; needs `go`
tool/kernel-compat/family-peers.sh
```

## Platform notes

- macOS arm64 is the platform where sessions and every protocol family were run
  against the pinned Mihomo (T4/T9/T10 evidence in
  the local verification output). Linux/Android compile
  from the same Unix code path; Windows compiles, but the platform session
  path (TUN/system proxy ownership, no `dup(2)` use anymore) is T6.
- The QUIC families use `quinn` 0.11.12 (quinn-proto 0.11.19, quinn-udp
  0.5.16) with `rustls` 0.23 and TLS 1.3 only. One endpoint and connection are
  created per dial; there is no connection pool yet. The dependency profile is
  recorded in `tool/kernel-compat/rust-mapping.json` (`quicProfile`)
  and `protocol-peers.json` (`t10`); T7 must measure the whole iOS extension
  against the 40,000,000-byte budget. There is no JLS crate and no
  WireGuard/mesh/OpenVPN crate in the offline cargo cache; `shadowquic`
  implements the JLS seal in-tree and the locked Go package is a vector
  generator only. T16 implements the WireGuard Noise IK/transport in-tree with
  the already-locked `blake2` 0.10.6 (new direct dependency), `x25519-dalek`,
  `chacha20poly1305` and `rand`, and the OpenVPN control/data channel with
  `rustls`+`ring`, `aes-gcm`, `chacha20poly1305`, `hmac`/`sha1` and the MD5
  already in `keys.rs`. Their peer runs are macOS arm64 only (the OpenVPN
  binary is the Homebrew 2.7.9 bottle; the WireGuard peer is built from the
  cached MIT module). The pinned GPL-3.0 adapters were read for option/wire
  facts only; no source is vendored or linked, and the audit plus its
  clean-room limits are in `native-kernel/THIRD_PARTY_NOTICES.md`.
  `quinn-proto` and `typenum` are direct dependencies because
  the JLS session wrapper needs `quinn_proto::crypto::Session` and the
  32-byte GCM nonce; both were already in the lockfile. The JLS ClientHello is
  produced by a recorded-random replay of rustls's own hello; if a future
  rustls changes the draw order the replay check aborts the connection with a
  named error instead of sending an unauthenticated request.
- Outbound TLS uses `rustls` with the platform trust store plus configured
  extra roots. Android reads the Conscrypt CA directory, with the system
  certificate directory as a fallback. `tls: {custom-cert}` roots are process-wide: a second kernel in
  the same process with different roots is rejected instead of silently keeping
  the first anchors.
- Cargo builds an `rlib` for the CLI. The iOS and macOS Packet Tunnel build
  scripts request a `staticlib` with `ios-vpn` for the C ABI. The crate has
  no Tauri, UIKit or NetworkExtension dependencies.
