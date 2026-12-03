#ifndef BILLOW_IOS_VPN_H
#define BILLOW_IOS_VPN_H

#include <stdint.h>

// C ABI of the Rust kernel on iOS (src-tauri/src/ios_vpn.rs). T6/T7 implement
// it; BillowRust reaches it through RustKernelBridge.c only after the
// "Resolve Rust kernel" phase found a libapp.a exporting
// billow_ios_vpn_start (gate: billow_ios_vpn_version + the linked flag, see
// tool/ios/README.md "Rust extension wiring").
//
// The Rust side must also soft-link the shared Swift glue of the extension so
// both engines report one error domain and the same status files:
//   _BillowVPNErrorMake(code, message) -> NSError(domain: BillowVPNError.domain, code)
//   _BillowProviderWriteStatus(json, length) -> writes status/<engine>.json
// The JSON keys are the Shared/BillowVPNError.swift ProviderMessageKey
// constants (ok, running, engine, engineId, embedded, version, error, code,
// domain, loopbackPort, loopbackListen).

// Port shared with the extension. Defined here (guarded) so this header is
// self-contained and the layout does not depend on include order with
// billow_rust_bridge.h.
#ifndef BILLOW_RUST_TUNNEL_PORT_T_DEFINED
#define BILLOW_RUST_TUNNEL_PORT_T_DEFINED
typedef struct rust_tunnel_port {
    // start(ctx, home): loads the App Group directory and prepares routing.
    int32_t (*start)(void *ctx, const char *home);
    // write(ctx, packet, length): hands one egress IP packet back; the buffer
    // is owned by the caller and stays valid only until this call returns, so
    // the callee must copy (packetFlow.writePackets is synchronous).
    int64_t (*write)(void *ctx, void *packet, uint32_t length);
    // stop(ctx): releases kernel resources.
    void (*stop)(void *ctx);
} rust_tunnel_port_t;
#endif

// 0 on success. A malloc'd human-readable *error on failure (free with
// billow_ios_vpn_free_error). port->write is used for egress; the main route
// returns output through billow_ios_vpn_drain instead.
int32_t billow_ios_vpn_start(rust_tunnel_port_t *port, void *ctx, char *home, char **error);

// Ordered bare IP packets. Both arrays and the bytes are borrowed for this
// synchronous call only. Return 0 for a successful write of the whole batch.
typedef int64_t (*billow_write_batch_fn)(void *ctx, const void *const *packets,
                                         const uint32_t *lengths, uint32_t count);
int32_t billow_ios_vpn_start_batch(billow_write_batch_fn write, void *ctx, char *home, char **error);

// Copies up to max_count IP packets into packets as
// [4-byte big-endian length][IP packet] records and returns 0 with
// *packet_count; -1 when no tunnel runs, -2 on a null argument.
// `packets` must be writable for max_count * (4 + 65535) bytes and untouched
// until the call returns; the callee neither keeps the pointer nor any
// pointer into it. The main route does not use this: libapp.a calls
// port->write for every egress packet instead.
int32_t billow_ios_vpn_drain(uint8_t *packets, uint32_t max_count, uint32_t *packet_count);

// Replays one record (as produced by drain) into the kernel input. `packet`
// and its contents stay valid only for the duration of the call.
int32_t billow_ios_vpn_write(void *packet, uint32_t length);

// The visitor synchronously feeds borrowed bare IP packets into one tunnel.
// The visitor may use the sink and its callback only during this call.
typedef int32_t (*billow_ios_ingest_fn)(const void *sink, const void *packet, uint32_t length);
typedef int32_t (*billow_ios_visit_batch_fn)(const void *batch, const void *sink, billow_ios_ingest_fn ingest);
int32_t billow_ios_vpn_write_batch(const void *batch, billow_ios_visit_batch_fn visit);

// Drop flows and DNS transport state tied to the previous network.
void billow_ios_vpn_network_changed(void);
void billow_ios_vpn_network_event(int32_t kind);

// Stops the tunnel, joins its threads and releases all buffers. No callback
// or packet pointer from earlier calls may be used afterwards.
void billow_ios_vpn_stop(void);

// Writes the kernel version (e.g. "billow-rust 0.1.0") as a C string into
// buf (size bytes, NUL-terminated) and returns its length. The extension uses
// a non-empty answer plus BILLOW_RUST_KERNEL_LINKED as the link gate.
int32_t billow_ios_vpn_version(char *buf, int32_t size);

// 1 when the active engine of the app state is the Rust kernel, 0 for
// Mihomo, -1 when no profile state is loaded yet (BillowRust reports
// hostNotReady, code 10).
int32_t billow_ios_vpn_selected(void);
// Top-level IPv6 switch of the running kernel. Zero when the tunnel is stopped.
int32_t billow_ios_vpn_ipv6_enabled(void);

// Releases an error string returned by billow_ios_vpn_start/_reload.
void billow_ios_vpn_free_error(char *error);

// Records the App Group version directory (<AppGroup>/versions/<version>/)
// before billow_ios_vpn_selected runs, because `selected` has no path
// argument. The extension calls it with the same `home` it later passes to
// billow_ios_vpn_start.
void billow_ios_vpn_set_home(const char *home);

// Reloads <home>/config.yaml. 0 on success; a rejected reload keeps the
// running generation and sets a malloc'd *error (billow_ios_vpn_free_error).
// An accepted reload closes every flow and association so the previous
// generation's rules and provider data are released (R4).
int32_t billow_ios_vpn_reload(char **error);

// Writes one JSON object with the tunnel counters and this process's peak
// RSS (ru_maxrss, bytes) and returns its length. With a buffer that is too
// small it returns the required length (including the NUL) and writes
// nothing. The extension publishes it in the status reply so R3/R4 record a
// real per-process sample.
int32_t billow_ios_vpn_stats(char *buf, int32_t size);

#endif
