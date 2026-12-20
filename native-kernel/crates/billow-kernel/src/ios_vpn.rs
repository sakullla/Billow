//! C ABI of the iOS Packet Tunnel (feature `ios-vpn`).
//!
//! The contract is `src-tauri/gen/apple/network-extension/RustExtension/include/billow_ios_vpn.h`;
//! this module is the implementation the header refers to. It is compiled only
//! with `--features ios-vpn`, so desktop and Android builds neither compile
//! the tunnel nor export these symbols.
//!
//! Ownership rules (all of them are in the header):
//! * `start` failure: `*error` is a `malloc` string the caller frees with
//!   `billow_ios_vpn_free_error` (which is `free`);
//! * `drain`: the caller's buffer is only borrowed for the call;
//! * `write`: the packet bytes are copied before the call returns;
//! * `port->write`: called synchronously from a tunnel thread with a packet
//!   that is valid only for the call (the Swift side copies it into
//!   `packetFlow.writePackets`);
//! * `stop`: after it returns no callback or buffer from earlier calls may be
//!   used.

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::tunnel::stage::{stage_config, Staged};
use crate::tunnel::{PacketSink, Tunnel, TunnelOptions, EGRESS_BATCH};

/// The kernel version string the extension reports (`billow-rust 0.1.0`).
pub const VERSION_PREFIX: &str = "billow-rust";

/// Mirrors `rust_tunnel_port_t` in `billow_ios_vpn.h`.
#[repr(C)]
pub struct RustTunnelPort {
    pub start: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> i32>,
    pub write: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, u32) -> i64>,
    pub stop: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// Egress through the extension's `port->write` (packetFlow.writePackets).
struct CallbackSink {
    ctx: *mut c_void,
    write: unsafe extern "C" fn(*mut c_void, *mut c_void, u32) -> i64,
}

// The context is the Swift `NEPacketTunnelProvider` (kept alive by the
// extension for the lifetime of the tunnel) and `packetFlow.writePackets` is
// documented as callable from any thread. The tunnel never keeps a packet
// pointer past the call, which is the contract in `billow_ios_vpn.h`.
unsafe impl Send for CallbackSink {}
unsafe impl Sync for CallbackSink {}

impl PacketSink for CallbackSink {
    fn emit(&self, packet: &[u8]) -> bool {
        if packet.is_empty() || packet.len() > u32::MAX as usize {
            return false;
        }
        // `write` is documented to copy; the mutable pointer only matches the
        // C signature.
        let rc = unsafe {
            (self.write)(
                self.ctx,
                packet.as_ptr() as *mut c_void,
                packet.len() as u32,
            )
        };
        rc >= 0
    }
}

/// Synchronous callback. Both arrays and all packet bytes are borrowed only
/// until return. Zero means the host accepted the whole batch.
pub type WriteBatch = unsafe extern "C" fn(*mut c_void, *const *const u8, *const u32, u32) -> i64;

struct BatchSink {
    ctx: *mut c_void,
    write: WriteBatch,
}

// Same provider lifetime and synchronous packetFlow contract as CallbackSink.
unsafe impl Send for BatchSink {}
unsafe impl Sync for BatchSink {}

impl PacketSink for BatchSink {
    fn emit(&self, packet: &[u8]) -> bool {
        let Ok(len) = u32::try_from(packet.len()) else { return false };
        len > 0 && unsafe { (self.write)(self.ctx, &packet.as_ptr(), &len, 1) == 0 }
    }

    fn emit_batch(&self, packets: &mut [Vec<u8>]) -> (usize, usize) {
        if let [single] = packets {
            return if self.emit(single) { (1, single.len()) } else { (0, 0) };
        }
        let mut pointers = [std::ptr::null(); EGRESS_BATCH];
        let mut lengths = [0u32; EGRESS_BATCH];
        let mut accepted = (0, 0);
        for batch in packets.chunks(EGRESS_BATCH) {
            let mut bytes = 0;
            for (index, packet) in batch.iter().enumerate() {
                // Tunnel egress consists of bare IP packets bounded by its MTU.
                pointers[index] = packet.as_ptr();
                lengths[index] = packet.len() as u32;
                bytes += packet.len();
            }
            if unsafe { (self.write)(self.ctx, pointers.as_ptr(), lengths.as_ptr(), batch.len() as u32) } == 0 {
                accepted.0 += batch.len();
                accepted.1 += bytes;
            }
        }
        accepted
    }
}

struct State {
    /// Shared so drain/write/reload can release the global lock before a
    /// potentially blocking engine call.
    tunnel: Option<Arc<Tunnel>>,
    home: Option<PathBuf>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(State {
            tunnel: None,
            home: None,
        })
    })
}

static RUNNING: AtomicBool = AtomicBool::new(false);

fn lock() -> std::sync::MutexGuard<'static, State> {
    state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `malloc` an error string; the caller frees it (`free`).
unsafe fn set_error(error: *mut *mut c_char, message: &str) {
    if error.is_null() {
        return;
    }
    let text = CString::new(message.replace('\0', " ")).unwrap_or_default();
    let bytes = text.as_bytes_with_nul();
    let buffer = libc::malloc(bytes.len()) as *mut c_char;
    if buffer.is_null() {
        *error = std::ptr::null_mut();
        return;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buffer, bytes.len());
    *error = buffer;
}

/// The App Group container of `home` (`<container>/versions/<version>/`).
fn container_of(home: &Path) -> Option<PathBuf> {
    let versions = home.parent()?;
    if versions.file_name()? != "versions" {
        return None;
    }
    versions.parent().map(Path::to_path_buf)
}

/// Read `engine.json` (written by the host when the engine is selected):
/// `{"selected": "rust" | "mihomo"}`.
fn selected_at(home: &Path) -> i32 {
    let Some(container) = container_of(home) else {
        return -1;
    };
    let path = container.join("engine.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return -1;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return -1;
    };
    match value
        .get("selected")
        .and_then(|value| value.as_str())
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        Some("rust") => 1,
        Some(_) => 0,
        None => -1,
    }
}

/// Device source addresses are the job of the OS; the tunnel only needs the
/// configuration and the App Group directory.
fn tunnel_options_with(
    home: &Path,
    yaml: Option<&str>,
    env_mtu: Option<&str>,
    env_dns_hijack: Option<&str>,
) -> TunnelOptions {
    // The extension may tune MTU / dns_hijack through the environment or
    // through `tun:` in the shared `config.yaml` (before staging removes
    // `tun.enable: true`), without changing the C ABI.
    let mut options = TunnelOptions {
        cache_dir: container_of(home).map(|container| container.join("cache").join("rust")),
        tcp_buffer_limit: if cfg!(target_os = "ios") { Some(32 * 1024) } else { None },
        ..TunnelOptions::default()
    };
    options.apply_config_and_env(yaml, env_mtu, env_dns_hijack);
    options
}

fn tunnel_options(home: &Path, yaml: Option<&str>) -> TunnelOptions {
    let env_mtu = std::env::var("BILLOW_TUNNEL_MTU").ok();
    let env_dns_hijack = std::env::var("BILLOW_TUNNEL_DNS_HIJACK").ok();
    tunnel_options_with(home, yaml, env_mtu.as_deref(), env_dns_hijack.as_deref())
}

fn stage_apple_config(home: &Path, yaml: &str) -> Result<Staged, String> {
    stage_config(home, yaml, true)
}

fn runtime_geodata(home: &Path) -> Result<PathBuf, String> {
    // Keep the resource version verifiable for system starts and rollbacks.
    // GEO also accepts named local lists without a fixed file extension.
    let cache = home.join(".billow-geodata");
    std::fs::create_dir_all(&cache)
        .map_err(|error| format!("GEO cache {}: {error}", cache.display()))?;
    let entries = std::fs::read_dir(home)
        .map_err(|error| format!("GEO assets {}: {error}", home.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("GEO assets {}: {error}", home.display()))?;
        let name = entry.file_name();
        if matches!(name.to_str(), Some("config.yaml" | "config.rust.yaml" | "manifest.json")) {
            continue;
        }
        if name.to_str().is_some_and(|name| name.eq_ignore_ascii_case("BundleMRS.7z")) {
            continue;
        }
        let source = entry.path();
        if source.is_file() {
            crate::provider::seed_resource_cache(&source, &cache.join(name))
                .map_err(|error| format!("GEO cache seed {}: {error}", source.display()))?;
        }
    }
    Ok(cache)
}

/// `int32_t billow_ios_vpn_start(rust_tunnel_port_t *port, void *ctx, char *home, char **error)`.
///
/// Reads `<home>/config.yaml`, starts the engine and the packet data plane.
/// Returns 0 on success and sets a `malloc`'d `*error` otherwise. A tunnel
/// that is already running is stopped first (the extension always calls stop,
/// this only makes a restart safe).
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_start(
    port: *mut RustTunnelPort,
    ctx: *mut c_void,
    home: *mut c_char,
    error: *mut *mut c_char,
) -> i32 {
    let sink: Option<Arc<dyn PacketSink>> = if !port.is_null() && !ctx.is_null() {
        let write = (*port).write;
        match write {
            Some(write) => Some(Arc::new(CallbackSink { ctx, write })),
            None => None,
        }
    } else {
        None
    };
    start_with_sink(sink, home, error)
}

/// Start with an ordered batch callback. The legacy port layout stays stable.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_start_batch(
    write: Option<WriteBatch>,
    ctx: *mut c_void,
    home: *mut c_char,
    error: *mut *mut c_char,
) -> i32 {
    let Some(write) = write.filter(|_| !ctx.is_null()) else {
        set_error(error, "billow_ios_vpn_start_batch: missing packet callback or context");
        return 2;
    };
    start_with_sink(Some(Arc::new(BatchSink { ctx, write })), home, error)
}

unsafe fn start_with_sink(
    sink: Option<Arc<dyn PacketSink>>,
    home: *mut c_char,
    error: *mut *mut c_char,
) -> i32 {
    if !error.is_null() {
        *error = std::ptr::null_mut();
    }
    if home.is_null() {
        set_error(error, "billow_ios_vpn_start: home is null");
        return 2;
    }
    let home = match CStr::from_ptr(home).to_str() {
        Ok(text) => PathBuf::from(text),
        Err(_) => {
            set_error(error, "billow_ios_vpn_start: home is not UTF-8");
            return 2;
        }
    };
    let previous = {
        let mut guard = lock();
        guard.home = Some(home.clone());
        guard.tunnel.take()
    };
    // Stop the previous generation outside the global lock: `stop` waits for
    // the engine tasks and must not block drain/write/status on other threads.
    if let Some(tunnel) = previous {
        tunnel.stop();
    }
    let config_path = home.join("config.yaml");
    let yaml = match std::fs::read_to_string(&config_path) {
        Ok(yaml) => yaml,
        Err(read_error) => {
            set_error(
                error,
                &format!(
                    "billow_ios_vpn_start: read {}: {read_error}",
                    config_path.display()
                ),
            );
            return 1;
        }
    };
    let mut options = tunnel_options(&home, Some(&yaml));
    let staged = match stage_apple_config(&home, &yaml) {
        Ok(staged) => staged,
        Err(message) => {
            set_error(error, &format!("billow_ios_vpn_start: {message}"));
            return 1;
        }
    };
    drop(yaml);
    options.geodata_dir = match runtime_geodata(&home) {
        Ok(path) => Some(path),
        Err(message) => {
            set_error(error, &format!("billow_ios_vpn_start: {message}"));
            return 1;
        }
    };
    match Tunnel::start_at(&staged.yaml, staged.path, home.clone(), options, sink) {
        Ok(tunnel) => {
            let mut guard = lock();
            guard.home = Some(home);
            guard.tunnel = Some(Arc::new(tunnel));
            RUNNING.store(true, Ordering::Relaxed);
            0
        }
        Err(message) => {
            set_error(error, &format!("billow_ios_vpn_start: {message}"));
            1
        }
    }
}

/// `int32_t billow_ios_vpn_drain(uint8_t *packets, uint32_t max_count, uint32_t *packet_count)`.
///
/// Copies up to `max_count` records into `packets` (see the header: the buffer
/// must hold `max_count` records of up to `4 + 65535` bytes) and stores the
/// count. Returns 0, -1 when no tunnel runs, -2 on a null argument.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_drain(
    packets: *mut u8,
    max_count: u32,
    packet_count: *mut u32,
) -> i32 {
    if packets.is_null() || packet_count.is_null() {
        return -2;
    }
    *packet_count = 0;
    let tunnel = lock().tunnel.clone();
    let Some(tunnel) = tunnel else {
        return -1;
    };
    // The ABI has no buffer length; clamp the record count so a wrong caller
    // cannot create an unbounded slice.
    let max_count = max_count.min(1024);
    let capacity = max_count as usize * (4 + 65_535);
    let buffer = std::slice::from_raw_parts_mut(packets, capacity);
    let count = tunnel.drain_into(buffer, max_count as usize);
    *packet_count = count as u32;
    0
}

/// `int32_t billow_ios_vpn_write(void *packet, uint32_t length)`.
///
/// Feeds one record (as produced by `drain`, `[4-byte big-endian length][IP
/// packet]`) or one bare IP packet from the device. Returns 0 accepted, -1 when
/// no tunnel runs, -2 for a malformed record.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_write(packet: *mut c_void, length: u32) -> i32 {
    if packet.is_null() || length == 0 {
        return -2;
    }
    let bytes = std::slice::from_raw_parts(packet as *const u8, length as usize);
    // Either a record ([4-byte big-endian length][IP packet]) or a bare IP
    // packet. A bare packet starts with an IP version nibble (4 or 6), which a
    // plausible length prefix never does (that would be a 1 GiB record).
    let bare = matches!(bytes.first().map(|byte| byte >> 4), Some(4) | Some(6));
    let payload = if !bare && bytes.len() > 4 {
        let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if declared == bytes.len() - 4 {
            &bytes[4..]
        } else {
            return -2;
        }
    } else {
        bytes
    };
    let tunnel = lock().tunnel.clone();
    let Some(tunnel) = tunnel else {
        return -1;
    };
    match tunnel.ingest(payload) {
        crate::tunnel::Ingest::Accepted => 0,
        // A named rejection still consumed the packet; the caller's loop must
        // not treat it as a fatal engine error (only -1 is fatal).
        crate::tunnel::Ingest::Dropped(_) => 0,
    }
}

type IngestPacket = unsafe extern "C" fn(*const c_void, *const c_void, u32) -> i32;
type VisitBatch = unsafe extern "C" fn(*const c_void, *const c_void, IngestPacket) -> i32;

/// Ingest a batch while retaining the tunnel once. The synchronous visitor
/// borrows each packet's bytes and must not retain the sink or callback.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_write_batch(
    batch: *const c_void,
    visit: Option<VisitBatch>,
) -> i32 {
    let (Some(visit), Some(tunnel)) = (visit, lock().tunnel.clone()) else { return -1 };
    visit(batch, Arc::as_ptr(&tunnel).cast(), ingest_packet)
}

unsafe extern "C" fn ingest_packet(sink: *const c_void, packet: *const c_void, length: u32) -> i32 {
    if packet.is_null() || length == 0 {
        return -2;
    }
    let tunnel = &*sink.cast::<Tunnel>();
    let bytes = std::slice::from_raw_parts(packet.cast::<u8>(), length as usize);
    let _ = tunnel.ingest(bytes);
    0
}

/// Called after the underlying network has become usable again or changed routes.
#[no_mangle]
pub extern "C" fn billow_ios_vpn_network_changed() {
    let tunnel = lock().tunnel.clone();
    if let Some(tunnel) = tunnel {
        tunnel.network_changed();
    }
}

/// Host lifecycle events: 0 is an explicit loss of path, 1 a route change, 2 wake, 3 sleep.
#[no_mangle]
pub extern "C" fn billow_ios_vpn_network_event(kind: i32) {
    use crate::network_lifecycle::NetworkEvent;
    let event = match kind {
        0 => NetworkEvent::Offline,
        1 => NetworkEvent::Changed,
        2 => NetworkEvent::Resume,
        3 => NetworkEvent::Sleep,
        _ => return,
    };
    let tunnel = lock().tunnel.clone();
    if let Some(tunnel) = tunnel { tunnel.network_event(event); }
}

/// `void billow_ios_vpn_stop(void)`: stops the data plane and the engine and
/// releases every buffer.
#[no_mangle]
pub extern "C" fn billow_ios_vpn_stop() {
    let tunnel = {
        let mut guard = lock();
        guard.tunnel.take()
    };
    RUNNING.store(false, Ordering::Relaxed);
    // `stop` joins the data-plane tasks and the engine supervisor before it
    // returns (bounded by the tunnel's stop timeout), matching the header
    // contract: no callback or buffer from an earlier call is used afterwards.
    if let Some(tunnel) = tunnel {
        tunnel.stop();
    }
}

/// `int32_t billow_ios_vpn_version(char *buf, int32_t size)`: writes
/// `billow-rust <version>` as a NUL-terminated string and returns its length.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_version(buf: *mut c_char, size: i32) -> i32 {
    if buf.is_null() || size <= 0 {
        return 0;
    }
    let text = format!("{VERSION_PREFIX} {}", crate::engine::VERSION);
    let bytes = text.as_bytes();
    let count = bytes.len().min(size as usize - 1);
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, count);
    *buf.add(count) = 0;
    count as i32
}

/// `int32_t billow_ios_vpn_selected(void)`: 1 when the app state selects the
/// Rust kernel, 0 for Mihomo, -1 when the host never wrote `engine.json`.
/// The App Group directory comes from the last [`billow_ios_vpn_set_home`].
#[no_mangle]
pub extern "C" fn billow_ios_vpn_selected() -> i32 {
    let home = lock().home.clone();
    match home.as_deref() {
        Some(home) => selected_at(home),
        None => -1,
    }
}

/// The active configuration controls the IPv6 route installed by NetworkExtension.
#[no_mangle]
pub extern "C" fn billow_ios_vpn_ipv6_enabled() -> i32 {
    i32::from(lock().tunnel.as_ref().is_some_and(|tunnel| tunnel.ipv6_enabled()))
}

/// Records the App Group version directory before `selected` runs (the
/// extension calls this with the validated `<AppGroup>/versions/<version>`
/// path). Safe to call repeatedly.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_set_home(home: *const c_char) {
    if home.is_null() {
        return;
    }
    if let Ok(text) = CStr::from_ptr(home).to_str() {
        lock().home = Some(PathBuf::from(text));
    }
}

/// `int32_t billow_ios_vpn_reload(char **error)`: reloads `<home>/config.yaml`.
/// A rejected reload keeps the running generation; an accepted one closes every
/// flow so the previous generation is released. Returns 0 on success.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_reload(error: *mut *mut c_char) -> i32 {
    if !error.is_null() {
        *error = std::ptr::null_mut();
    }
    let (tunnel, home) = {
        let guard = lock();
        (guard.tunnel.clone(), guard.home.clone())
    };
    let Some(tunnel) = tunnel else {
        set_error(error, "billow_ios_vpn_reload: no tunnel is running");
        return -1;
    };
    // The host may have switched versions or edited the shared config while
    // this session stayed alive: restage `config.yaml` before re-reading the
    // Rust-specific file the tunnel actually runs.
    let mut reloaded_options = None;
    if let Some(home) = home {
        match std::fs::read_to_string(home.join("config.yaml")) {
            Ok(yaml) => {
                reloaded_options = Some(tunnel_options(&home, Some(&yaml)));
                if let Err(message) = stage_apple_config(&home, &yaml) {
                    set_error(error, &format!("billow_ios_vpn_reload: {message}"));
                    return 1;
                }
            }
            Err(read_error) => {
                set_error(
                    error,
                    &format!(
                        "billow_ios_vpn_reload: read {}: {read_error}",
                        home.join("config.yaml").display()
                    ),
                );
                return 1;
            }
        }
    }
    match tunnel.reload() {
        Ok(warnings) => {
            if let Some(options) = reloaded_options {
                tunnel.update_tuning(options.mtu, options.dns_hijack);
            }
            for warning in &warnings {
                tracing::warn!(warning, "reload warning");
            }
            0
        }
        Err(message) => {
            set_error(error, &format!("billow_ios_vpn_reload: {message}"));
            1
        }
    }
}

/// `int32_t billow_ios_vpn_stats(char *buf, int32_t size)`: writes one JSON
/// object with the tunnel counters and the process peak RSS (`ru_maxrss`, the
/// value R3/R4 record) and returns its length, or the required length when the
/// buffer is too small.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_stats(buf: *mut c_char, size: i32) -> i32 {
    let json = stats_json();
    let bytes = json.as_bytes();
    if buf.is_null() || size <= 0 {
        return bytes.len() as i32;
    }
    if bytes.len() + 1 > size as usize {
        return (bytes.len() + 1) as i32;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len());
    *buf.add(bytes.len()) = 0;
    bytes.len() as i32
}

fn stats_json() -> String {
    let (running, stats, controller_port, (upload, download)) = {
        let tunnel = lock().tunnel.clone();
        (
            tunnel.is_some(),
            tunnel.as_ref().map(|tunnel| tunnel.stats()),
            tunnel.as_ref().and_then(|tunnel| tunnel.controller_port()),
            tunnel.as_ref().map_or((0, 0), |tunnel| tunnel.traffic_totals()),
        )
    };
    let peak = peak_rss_bytes();
    let resident = crate::controller::rss_bytes();
    let (footprint, peak_footprint) = footprint_bytes();
    match stats {
        Some(stats) => format!(
            concat!(
                "{{\"running\":{},\"version\":\"{} {}\",",
                "\"generation\":{},\"reloads\":{},\"peakRssBytes\":{},\"residentBytes\":{},",
                "\"footprintBytes\":{},\"peakFootprintBytes\":{},\"controllerPort\":{},",
                "\"inPackets\":{},\"inBytes\":{},\"outPackets\":{},\"outBytes\":{},",
                "\"uploadTotal\":{},\"downloadTotal\":{},",
                "\"tcpOpened\":{},\"tcpClosed\":{},\"tcpRejected\":{},\"tcpFlows\":{},",
                "\"tcpFlowHigh\":{},\"udpDatagrams\":{},\"udpReplies\":{},\"udpFlows\":{},",
                "\"udpFlowHigh\":{},\"dnsQueries\":{},\"dnsFailures\":{},",
                "\"invalidPackets\":{},\"fragments\":{},\"unsupportedProtocols\":{},",
                "\"icmpDropped\":{},\"droppedInbound\":{},\"droppedEgress\":{},",
                "\"queueHigh\":{},\"queuedPackets\":{}}}"
            ),
            running,
            VERSION_PREFIX,
            crate::engine::VERSION,
            stats.generation,
            stats.reloads,
            peak,
            resident,
            footprint,
            peak_footprint,
            controller_port.unwrap_or(0),
            stats.in_packets,
            stats.in_bytes,
            stats.out_packets,
            stats.out_bytes,
            upload,
            download,
            stats.tcp_opened,
            stats.tcp_closed,
            stats.tcp_rejected,
            stats.tcp_flows,
            stats.tcp_flow_high,
            stats.udp_datagrams,
            stats.udp_replies,
            stats.udp_flows,
            stats.udp_flow_high,
            stats.dns_queries,
            stats.dns_failures,
            stats.invalid_packets,
            stats.fragments,
            stats.unsupported_protocols,
            stats.icmp_dropped,
            stats.dropped_inbound,
            stats.dropped_egress,
            stats.queue_high,
            stats.queued_packets,
        ),
        None => format!(
            "{{\"running\":{},\"version\":\"{} {}\",\"peakRssBytes\":{}}}",
            running,
            VERSION_PREFIX,
            crate::engine::VERSION,
            peak
        ),
    }
}

fn footprint_bytes() -> (u64, u64) {
    #[cfg(target_vendor = "apple")]
    {
        extern "C" {
            fn billow_apple_footprint_bytes(peak: *mut u64) -> u64;
        }
        let mut peak = 0;
        let current = unsafe { billow_apple_footprint_bytes(&mut peak) };
        (current, peak)
    }
    #[cfg(not(target_vendor = "apple"))]
    (0, 0)
}

/// Peak resident set size of this process in bytes (`ru_maxrss` is bytes on
/// Darwin). 0 when the platform does not report it.
fn peak_rss_bytes() -> u64 {
    #[cfg(unix)]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
        if rc == 0 {
            let usage = unsafe { usage.assume_init() };
            return usage.ru_maxrss.max(0) as u64;
        }
    }
    0
}

/// `void billow_ios_vpn_free_error(char *error)`.
#[no_mangle]
pub unsafe extern "C" fn billow_ios_vpn_free_error(error: *mut c_char) {
    if !error.is_null() {
        libc::free(error as *mut c_void);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_string_is_reported() {
        let mut buf = [0i8; 32];
        let length = unsafe { billow_ios_vpn_version(buf.as_mut_ptr(), 32) };
        let text = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap();
        assert_eq!(text, format!("{VERSION_PREFIX} {}", crate::engine::VERSION));
        assert_eq!(length as usize, text.len());
    }

    #[test]
    fn egress_batch_preserves_order_and_counts_refused_packets() {
        unsafe extern "C" fn write(
            ctx: *mut c_void,
            packets: *const *const u8,
            lengths: *const u32,
            count: u32,
        ) -> i64 {
            let batches = &mut *ctx.cast::<Vec<Vec<Vec<u8>>>>();
            let batch: Vec<_> = (0..count as usize).map(|i| {
                std::slice::from_raw_parts(*packets.add(i), *lengths.add(i) as usize).to_vec()
            }).collect();
            batches.push(batch);
            if batches.len() == 2 { -1 } else { 0 }
        }
        let mut seen: Vec<Vec<Vec<u8>>> = Vec::new();
        let sink = BatchSink { ctx: std::ptr::from_mut(&mut seen).cast(), write };
        let mut packets: Vec<_> = (0..65u8).map(|i| vec![if i % 2 == 0 { 0x45 } else { 0x60 }, i]).collect();
        let (accepted, bytes) = sink.emit_batch(&mut packets);
        assert_eq!((accepted, bytes), (33, 66));
        assert_eq!(seen.iter().map(Vec::len).collect::<Vec<_>>(), [32, 32, 1]);
        assert_eq!(seen.into_iter().flatten().collect::<Vec<_>>(), packets);
    }

    #[test]
    fn version_refuses_a_small_buffer() {
        let mut buf = [0i8; 4];
        let length = unsafe { billow_ios_vpn_version(buf.as_mut_ptr(), 4) };
        assert_eq!(length, 3);
        assert_eq!(
            unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap(),
            "bil"
        );
    }

    #[test]
    fn selected_follows_the_host_state_file() {
        let root = std::env::temp_dir().join(format!("billow-t7-{}", std::process::id()));
        let home = root.join("versions").join("v1");
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(selected_at(&home), -1);
        std::fs::write(root.join("engine.json"), r#"{"selected":"rust"}"#).unwrap();
        assert_eq!(selected_at(&home), 1);
        std::fs::write(root.join("engine.json"), r#"{"selected":"mihomo"}"#).unwrap();
        assert_eq!(selected_at(&home), 0);
        std::fs::write(root.join("engine.json"), "not json").unwrap();
        assert_eq!(selected_at(&home), -1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn error_strings_are_allocated_and_released() {
        let mut error: *mut c_char = std::ptr::null_mut();
        unsafe {
            set_error(&mut error, "boom");
            assert!(!error.is_null());
            assert_eq!(CStr::from_ptr(error).to_str().unwrap(), "boom");
            billow_ios_vpn_free_error(error);
        }
        let mut error: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            billow_ios_vpn_start(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut error,
            )
        };
        assert_eq!(rc, 2);
        assert!(!error.is_null());
        unsafe { billow_ios_vpn_free_error(error) };
    }

    #[test]
    fn start_without_a_config_reports_the_path() {
        let root = std::env::temp_dir().join(format!("billow-t7-missing-{}", std::process::id()));
        let home = root.join("versions").join("v1");
        std::fs::create_dir_all(&home).unwrap();
        let home_c = CString::new(home.display().to_string()).unwrap();
        let mut error: *mut c_char = std::ptr::null_mut();
        let mut port = RustTunnelPort {
            start: None,
            write: None,
            stop: None,
        };
        let rc = unsafe {
            billow_ios_vpn_start(
                &mut port as *mut RustTunnelPort,
                std::ptr::null_mut(),
                home_c.as_ptr() as *mut c_char,
                &mut error as *mut *mut c_char,
            )
        };
        assert_eq!(rc, 1);
        let message = unsafe { CStr::from_ptr(error).to_str().unwrap().to_string() };
        assert!(message.contains("config.yaml"), "{message}");
        unsafe { billow_ios_vpn_free_error(error) };
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn drain_and_write_need_a_running_tunnel() {
        let mut count = 0u32;
        let mut buffer = [0u8; 16];
        let drain = unsafe { billow_ios_vpn_drain(buffer.as_mut_ptr(), 1, &mut count) };
        assert_eq!(drain, -1);
        let write = unsafe { billow_ios_vpn_write(buffer.as_mut_ptr() as *mut c_void, 4) };
        assert_eq!(write, -1);
        let mut error: *mut c_char = std::ptr::null_mut();
        assert_eq!(unsafe { billow_ios_vpn_reload(&mut error) }, -1);
        unsafe { billow_ios_vpn_free_error(error) };
    }

    #[test]
    fn stats_without_a_tunnel_report_the_process() {
        let mut buf = vec![0i8; 512];
        let length = unsafe { billow_ios_vpn_stats(buf.as_mut_ptr(), 512) };
        assert!(length > 0);
        let text = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap();
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["running"], serde_json::Value::Bool(false));
        assert!(text.contains("peakRssBytes"));
    }

    fn stage_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "billow-t7-stage-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn geodata_cache_keeps_the_resource_version_readable_after_updates() {
        let home = stage_dir("geo-cache");
        let source = home.join("GeoSite.dat");
        let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(12_345);
        std::fs::write(&source, b"bundled GEO").unwrap();
        std::fs::File::open(&source).unwrap().set_modified(modified).unwrap();
        std::fs::write(home.join("custom-list"), b"local GEO").unwrap();
        std::fs::write(home.join("config.yaml"), b"rules: []\n").unwrap();

        let cache = runtime_geodata(&home).unwrap();
        assert_eq!(std::fs::metadata(cache.join("GeoSite.dat")).unwrap().modified().unwrap(), modified);
        assert_eq!(std::fs::read(cache.join("custom-list")).unwrap(), b"local GEO");
        assert!(!cache.join("config.yaml").exists());

        let updated = cache.join("GeoSite.dat");
        std::fs::write(&updated, b"downloaded GEO").unwrap();
        assert_eq!(runtime_geodata(&home).unwrap(), cache);
        assert_eq!(std::fs::read(&updated).unwrap(), b"downloaded GEO");
        assert_eq!(std::fs::read(&source).unwrap(), b"bundled GEO");
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn staging_strips_enabled_tun_and_keeps_mixed_port() {
        let home = stage_dir("tun");
        let yaml = "mixed-port: 17890\n\
                    tun:\n  enable: true\n  stack: gvisor\n\
                    rules:\n  - MATCH,DIRECT\n";
        let staged = stage_apple_config(&home, yaml).unwrap();
        let value: serde_yaml::Value = serde_yaml::from_str(&staged.yaml).unwrap();
        assert_eq!(
            value.get("mixed-port").and_then(serde_yaml::Value::as_u64),
            Some(17_890)
        );
        assert!(value.get("tun").is_none(), "{}", staged.yaml);
        assert!(staged.path.ends_with("config.rust.yaml"));
        assert!(std::fs::read_to_string(&staged.path)
            .unwrap()
            .contains("mixed-port"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn apple_fake_ip_default_and_cache_location_survive_resource_version_change() {
        let root = stage_dir("fake-ip");
        let yaml = "mixed-port: 17890\ndns: {enable: true, enhanced-mode: fake-ip}\n";
        for (version, profile, expected) in [
            ("v1", "", true),
            ("v2", "profile: {store-fake-ip: false}\n", false),
            ("v3", "profile: null\n", true),
        ] {
            let home = root.join("versions").join(version);
            std::fs::create_dir_all(&home).unwrap();
            let staged = stage_apple_config(&home, &format!("{yaml}{profile}")).unwrap();
            let value: serde_yaml::Value = serde_yaml::from_str(&staged.yaml).unwrap();
            assert_eq!(value["profile"]["store-fake-ip"].as_bool(), Some(expected));
            assert_eq!(tunnel_options(&home, None).cache_dir, Some(root.join("cache/rust")));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn staging_preserves_enabled_tcp_sniffing() {
        use crate::config::load_config;

        let home = stage_dir("sniffer");
        let yaml = "mixed-port: 17893\n\
                    sniffer:\n  enable: true\n  sniff:\n    HTTP:\n      ports: [80]\n\
                    rules:\n  - MATCH,DIRECT\n";
        let staged = stage_apple_config(&home, yaml).unwrap();
        let value: serde_yaml::Value = serde_yaml::from_str(&staged.yaml).unwrap();
        assert_eq!(
            value.get("mixed-port").and_then(serde_yaml::Value::as_u64),
            Some(17_893)
        );
        assert_eq!(value["sniffer"]["enable"].as_bool(), Some(true));
        load_config(&staged.yaml, "config.rust.yaml").expect("staged config must load");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn compact_staging_preserves_device_overrides_and_config_values() {
        use crate::config::{load_profile_config, parse_config_document, PACKET_CONFIG_JSON};

        let home = stage_dir("compact");
        let document = r#"{"mixed-port":17890,"tun":{"enable":true},"dns":{"enable":true,"enhanced-mode":"fake-ip"},"proxies":[ {"name":"s 🌊","<<":{"type":"ss","server":"example.com","port":443,"cipher":"aes-128-gcm","password":"000001"}}, {"name":"unknown","type":"unavailable-example"} ],"meta":[1.2345678901234567,18446744073709551615],"rules":["MATCH,s 🌊"]}"#;
        let staged = stage_apple_config(&home, &format!("{PACKET_CONFIG_JSON}{document}\n")).unwrap();
        assert!(staged.yaml.starts_with(PACKET_CONFIG_JSON));
        assert!(staged.yaml.contains(r#""proxies":[ {"name":"s 🌊","<<":"#));
        assert_eq!(std::fs::read_to_string(&staged.path).unwrap(), staged.yaml);
        let value = parse_config_document(staged.yaml.as_bytes()).unwrap();
        let mut expected: serde_yaml::Value = serde_yaml::from_str(document).unwrap();
        expected.as_mapping_mut().unwrap().remove("tun");
        expected["profile"]["store-fake-ip"] = serde_yaml::Value::Bool(true);
        assert_eq!(value, expected);
        let loaded = load_profile_config(&staged.yaml, "config.rust.yaml").unwrap();
        let yaml = serde_yaml::to_string(&expected).unwrap();
        let reference = load_profile_config(&yaml, "config.yaml").unwrap();
        assert_eq!(loaded.config.proxies, reference.config.proxies);
        assert!(loaded.config.profile.store_fake_ip);

        let inherited = r#"{"<<":{"proxies":[{"name":"inherited","type":"direct"}]},"rules":["MATCH,inherited"]}"#;
        let loaded = load_profile_config(&format!("{PACKET_CONFIG_JSON}{inherited}"), "config.rust.yaml").unwrap();
        assert_eq!(loaded.config.proxies[0].name, "inherited");

        for (invalid, diagnostic) in [
            (r#"{"proxies":[],"proxies":[]}"#, "duplicate entry"),
            (r#"{"proxies":[{"name":"a","name":"b","type":"direct"}]}"#, "duplicate entry"),
            (r#"{"proxies":[{"name":"a","type":"direct"},{"name":"a","type":"direct"}]}"#, "duplicate proxy name"),
        ] {
            let error = load_profile_config(&format!("{PACKET_CONFIG_JSON}{invalid}"), "config.rust.yaml").unwrap_err();
            assert!(error.to_string().contains(diagnostic), "{error}");
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn legacy_staging_compacts_proxy_lists_and_preserves_yaml_aliases() {
        use crate::config::{PACKET_CONFIG_JSON, load_config, parse_config_document};

        let home = stage_dir("legacy-node-list");
        for yaml in [
            "mixed-port: 0\r\nproxies:\r\n- name: 西 Ω\r\n  type: direct\r\n- {name: '0123', type: direct}\r\nrules: ['MATCH,西 Ω']\r\n",
            "{proxies: [{name: '🌊', type: direct}], rules: ['MATCH,🌊']}\n",
            "  proxies:\n    - name: example\n      type: direct\n  rules: ['MATCH,example']\n",
        ] {
            let staged = stage_apple_config(&home, yaml).unwrap();
            assert!(staged.yaml.starts_with(PACKET_CONFIG_JSON), "{yaml}");
            assert_eq!(parse_config_document(staged.yaml.as_bytes()).unwrap(), parse_config_document(yaml.as_bytes()).unwrap());
            let actual = load_config(&staged.yaml, "staged.yaml").unwrap().config;
            let expected = load_config(yaml, "source.yaml").unwrap().config;
            assert_eq!(actual.proxies, expected.proxies);
            assert_eq!(actual.rules, expected.rules);
        }

        let alias = "base: &node {type: direct}\nproxies:\n  - {name: inherited, <<: *node}\nrules: ['MATCH,inherited']\n";
        let staged = stage_apple_config(&home, alias).unwrap();
        assert!(!staged.yaml.starts_with(PACKET_CONFIG_JSON));
        assert_eq!(load_config(&staged.yaml, "staged.yaml").unwrap().config.proxies[0].name, "inherited");
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn staging_keeps_a_disabled_tun_block_for_the_config_loader() {
        let home = stage_dir("tun-off");
        let yaml = "mixed-port: 17891\ntun:\n  enable: false\nrules:\n  - MATCH,DIRECT\n";
        let staged = stage_apple_config(&home, yaml).unwrap();
        let value: serde_yaml::Value = serde_yaml::from_str(&staged.yaml).unwrap();
        assert_eq!(
            value
                .get("tun")
                .and_then(|tun| tun.get("enable"))
                .and_then(serde_yaml::Value::as_bool),
            Some(false)
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn staging_keeps_provider_paths_distinct_and_copies_external_files() {
        let root = stage_dir("providers");
        let home = root.join("versions").join("v1");
        std::fs::create_dir_all(&home).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("ads.mrs"), b"mrs-bytes").unwrap();
        std::fs::create_dir_all(outside.join("other")).unwrap();
        std::fs::write(outside.join("other/ads.mrs"), b"other-bytes").unwrap();
        for (name, payload) in [("one", b"payload: [one.example]"), ("two", b"payload: [two.example]")] {
            let directory = home.join(name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("rules.yaml"), payload).unwrap();
        }
        let yaml = format!(
            "mixed-port: 17892\n\
             rule-providers:\n  ads:\n    type: file\n    behavior: domain\n    format: mrs\n    path: '{}'\n  other:\n    type: file\n    behavior: domain\n    format: mrs\n    path: '{}'\n  one:\n    type: file\n    behavior: domain\n    path: one/rules.yaml\n  two:\n    type: file\n    behavior: domain\n    path: two/rules.yaml\n\
             proxy-providers:\n  local:\n    type: file\n    path: '{}'\n  cloud:\n    type: http\n    url: https://example.test/proxies.yaml\n    path: seed.yaml\n\
             rules:\n  - RULE-SET,ads,DIRECT\n  - MATCH,DIRECT\n",
            outside.join("ads.mrs").display(),
            outside.join("other/ads.mrs").display(),
            outside.join("proxies.yaml").display()
        );
        std::fs::write(outside.join("proxies.yaml"), b"proxies: []\n").unwrap();
        std::fs::write(home.join("seed.yaml"), b"proxies: []\n").unwrap();
        let staged = stage_apple_config(&home, &yaml).unwrap();
        let value: serde_yaml::Value = serde_yaml::from_str(&staged.yaml).unwrap();
        let first = Path::new(value["rule-providers"]["ads"]["path"].as_str().unwrap());
        let second = Path::new(value["rule-providers"]["other"]["path"].as_str().unwrap());
        assert_ne!(first, second);
        for (relative, bytes) in [(first, b"mrs-bytes".as_slice()), (second, b"other-bytes".as_slice())] {
            assert!(relative.starts_with(".billow-staged-providers"));
            assert_eq!(relative.file_name().unwrap(), "ads.mrs");
            assert_eq!(std::fs::read(home.join(relative)).unwrap(), bytes);
        }
        assert_eq!(value["rule-providers"]["one"]["path"].as_str(), Some("one/rules.yaml"));
        assert_eq!(value["rule-providers"]["two"]["path"].as_str(), Some("two/rules.yaml"));
        let proxies = value["proxy-providers"]["local"]["path"].as_str().unwrap();
        assert_eq!(std::fs::read(home.join(proxies)).unwrap(), b"proxies: []\n");
        let cache = Path::new(value["proxy-providers"]["cloud"]["path"].as_str().unwrap());
        assert!(cache.starts_with(".billow-http-provider-caches"));
        assert_eq!(std::fs::read(home.join(cache)).unwrap(), b"proxies: []\n");
        std::fs::write(home.join(cache), b"updated cache").unwrap();
        let with_nodes = format!("{yaml}proxies: [{{name: fixture, type: direct}}]\n");
        let staged = stage_apple_config(&home, &with_nodes).unwrap();
        assert!(staged.yaml.starts_with(crate::config::PACKET_CONFIG_JSON));
        let staged = crate::config::parse_config_document(staged.yaml.as_bytes()).unwrap();
        assert_eq!(staged["rule-providers"], value["rule-providers"]);
        assert_eq!(staged["proxy-providers"], value["proxy-providers"]);
        assert_eq!(std::fs::read(home.join(cache)).unwrap(), b"updated cache");
        assert_eq!(std::fs::read(home.join("seed.yaml")).unwrap(), b"proxies: []\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_rejects_non_mapping_configuration() {
        let home = stage_dir("bad");
        let error = stage_apple_config(&home, "- just\n- a\n- list\n").unwrap_err();
        assert!(error.contains("top level must be a mapping"), "{error}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn apple_tunnel_options_read_custom_mtu_and_dns_hijack_from_config_and_env() {
        use std::net::SocketAddr;

        let root = stage_dir("apple-tuning");
        let home = root.join("versions").join("v1");
        std::fs::create_dir_all(&home).unwrap();

        // Default behavior when neither config nor env specifies overrides.
        let defaults = tunnel_options_with(&home, Some("mixed-port: 0\nrules:\n  - MATCH,DIRECT\n"), None, None);
        assert_eq!(defaults.mtu, crate::tunnel::DEFAULT_MTU);
        assert_eq!(defaults.dns_hijack, vec![SocketAddr::from(([0, 0, 0, 0], 53))]);

        // Config YAML overrides defaults even when tun.enable is true (stripped during staging).
        let yaml = "mixed-port: 0\ntun:\n  enable: true\n  mtu: 1440\n  dns-hijack:\n    - 198.18.0.1:53\n    - tcp://198.18.0.1:53\n    - udp://1.1.1.1:53\nrules:\n  - MATCH,DIRECT\n";
        let from_config = tunnel_options_with(&home, Some(yaml), None, None);
        assert_eq!(from_config.mtu, 1440);
        assert_eq!(
            from_config.dns_hijack,
            vec![
                SocketAddr::from(([198, 18, 0, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ]
        );
        // Staging removes tun.enable: true while the extracted TunnelOptions keep custom tuning.
        let staged = stage_apple_config(&home, yaml).unwrap();
        let tunnel = Tunnel::start_at(&staged.yaml, staged.path, home.clone(), from_config, None).unwrap();
        assert_eq!(tunnel.current_mtu(), 1440);
        assert_eq!(
            tunnel.current_dns_hijack(),
            vec![
                SocketAddr::from(([198, 18, 0, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ]
        );

        // Reload with updated config applies new tuning.
        let next_yaml = "mixed-port: 0\ntun:\n  enable: false\n  mtu: 9000\n  dns-hijack:\n    - any:53\nrules:\n  - MATCH,DIRECT\n";
        let next_opts = tunnel_options_with(&home, Some(next_yaml), None, None);
        let _ = stage_apple_config(&home, next_yaml).unwrap();
        tunnel.reload().unwrap();
        tunnel.update_tuning(next_opts.mtu, next_opts.dns_hijack);
        assert_eq!(tunnel.current_mtu(), 9000);
        assert_eq!(tunnel.current_dns_hijack(), vec![SocketAddr::from(([0, 0, 0, 0], 53))]);
        tunnel.stop();

        // Environment overrides config; invalid env values fall back to config/defaults.
        let env_opts = tunnel_options_with(&home, Some(yaml), Some("576"), Some("none"));
        assert_eq!(env_opts.mtu, 576);
        assert!(env_opts.dns_hijack.is_empty());

        let fallback_opts = tunnel_options_with(&home, Some(yaml), Some("500"), Some("not-a-socket"));
        assert_eq!(fallback_opts.mtu, 1440);
        assert_eq!(
            fallback_opts.dns_hijack,
            vec![
                SocketAddr::from(([198, 18, 0, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ]
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
