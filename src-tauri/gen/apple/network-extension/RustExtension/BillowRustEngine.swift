import Foundation
import NetworkExtension

// libapp.a (src-tauri/src/ios_vpn.rs) is reached only through C shims
// (RustKernelBridge.c, declared in billow_rust_bridge.h and visible via the
// bridging header); Swift calls them directly and never names a Rust symbol
// with @_silgen_name, which the linker would reject. billow_rust_free is an
// ordinary C function (BillowRustBridge.c) seen through the bridging header.

/// Kernel gate: libapp.a only provides the billow_ios_vpn_* entry points,
/// reached through RustKernelBridge.c.
enum RustKernel {
    private static let lock = NSLock()
    private static var cached: Bool?

    /// Whether libapp.a was found and linked (RustKernelBridge.c compiled
    /// with BILLOW_RUST_KERNEL_LINKED by the "Resolve Rust kernel" phase).
    static var linked: Bool {
        lock.lock()
        defer { lock.unlock() }
        if let cached {
            return cached
        }
        var buf = [CChar](repeating: 0, count: 32)
        let length = buf.withUnsafeMutableBufferPointer { billow_rust_kernel_version($0.baseAddress, Int32($0.count)) }
        let linked = length > 0 && billow_rust_kernel_image_present() == 1
        cached = linked
        return linked
    }

    static var version: String {
        guard linked else { return "billow-rust (unlinked)" }
        var buf = [CChar](repeating: 0, count: 32)
        _ = buf.withUnsafeMutableBufferPointer { billow_rust_kernel_version($0.baseAddress, Int32($0.count)) }
        return String(cString: buf)
    }
}

/// Data plane of the Rust extension. Swift owns readPackets and the tunnel
/// settings; the Rust kernel (libapp.a) owns routing, DNS and egress. Each
/// readPackets batch is borrowed by the Rust tunnel for one synchronous call.
final class BillowRustEngine {
    private weak var provider: NEPacketTunnelProvider?
    private var pump: PacketPump?
    private var resourceLease: AppGroupResourceLease?
    private var stateLock = NSLock()
    private var failed = false
    private var stopping = false
    private var envOverridesMTU = false
    private var envOverridesDnsHijack = false
    private(set) var version: String?
    private(set) var resourceDir: URL?
    private(set) var appliedTuning = TunnelNetworkTuning()
    private(set) var embeddedVersion: String?
    private(set) var lastError: NSError?
    private(set) var startedAt: Date?
    private let log = BillowLog("rust")

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
    }

    static var kernelLinked: Bool { RustKernel.linked }
    static func rustEngineVersion() -> String { RustKernel.version }

    /// Successful starts in this process (diagnostics only).
    static var startCount = 0

    /// Validates the App Group version for this engine and starts libapp.a.
    func start(store: AppGroupStore,
               requestedVersion: String?,
               tuningOverrides: TunnelTuningOverrides = TunnelTuningOverrides()) throws {
        let id = BillowEngineIdentity.engine
        let (manifest, dir, lease) = try store.acquireResources(requestedVersion, expectedEngine: id)
        resourceLease = lease
        version = manifest.version
        resourceDir = dir
        guard let provider else {
            throw BillowVPNError.make(.tunnelSetupFailed, "provider deallocated")
        }
        guard Self.kernelLinked else {
            throw BillowVPNError.make(.engineNotAvailable,
                                      "libapp.a not linked into BillowRust (run tool/ios/build.sh)")
        }
        // The selected-engine state lives in the App Group (engine.json); the
        // C ABI has no path argument, so it is recorded here first.
        dir.path.withCString { billow_rust_kernel_set_home($0) }
        // 1 = the app state selects the Rust kernel; the host only starts this
        // extension when it is selected, so 0 is allowed too (the extension is
        // still startable and reportable). -1 means the app never wrote its
        // state: Billow must be launched once (code 10, hostNotReady).
        if billow_rust_kernel_selected() == -1 {
            throw BillowVPNError.make(.hostNotReady, "app state not loaded; start Billow once")
        }
        let configURL = dir.appendingPathComponent(AppGroupLayout.configFile)
        let tuning = ProviderSupport.loadTunnelTuning(configURL: configURL, overrides: tuningOverrides)
        syncKernelEnvironment(overrides: tuningOverrides)
        embeddedVersion = Self.rustEngineVersion()
        let ctx = Unmanaged.passUnretained(provider).toOpaque()
        let home = strdup(dir.path)!
        var error: UnsafeMutablePointer<CChar>?
        let rc = billow_rust_kernel_start(ctx, home, writePacketBatch, &error)
        free(home)
        guard rc == 0 else {
            clearKernelEnvironmentOverrides()
            let text = error.map { String(cString: $0) } ?? "billow_ios_vpn_start failed (\(rc))"
            if let error {
                free(error)
            }
            throw BillowVPNError.make(.engineStartFailed, text)
        }
        appliedTuning = tuning
        Self.startCount += 1
        startedAt = Date()
        log.info("rust engine \(self.embeddedVersion ?? "?") started")
    }

    /// Starts the readPackets pump (Swift side of the data path).
    func startMainPump() {
        guard let provider, pump == nil else { return }
        let pump = PacketPump(flow: provider.packetFlow, ingest: rustIngest) { [weak self] error in
            self?.recordFailure(error ?? BillowVPNError.make(.engineStopped, "rust packet pump stopped"))
        }
        self.pump = pump
        pump.start()
    }

    func recordFailure(_ error: NSError) {
        stateLock.lock()
        let first = !failed
        failed = true
        if first { lastError = error }
        stateLock.unlock()
        if first {
            log.error("rust engine failure: \(error.localizedDescription)")
            failedHandler?(error)
        }
    }

    /// Called once with the first unrecoverable error.
    var failedHandler: ((NSError) -> Void)?

    /// Reloads `<App Group>/versions/<active>/config.yaml` in place. A rejected
    /// reload keeps the running generation (thrown as engineStartFailed with
    /// the Rust message).
    func reload(tuningOverrides: TunnelTuningOverrides = TunnelTuningOverrides()) throws {
        guard Self.kernelLinked else {
            throw BillowVPNError.make(.engineNotAvailable, "libapp.a not linked into BillowRust")
        }
        let configURL = resourceDir?.appendingPathComponent(AppGroupLayout.configFile)
        let nextTuning = ProviderSupport.loadTunnelTuning(configURL: configURL, overrides: tuningOverrides)
        let previousEnv = snapshotKernelEnvironment()
        syncKernelEnvironment(overrides: tuningOverrides)
        var error: UnsafeMutablePointer<CChar>?
        let rc = billow_rust_kernel_reload(&error)
        guard rc == 0 else {
            restoreKernelEnvironment(previousEnv)
            let text = error.map { String(cString: $0) } ?? "billow_ios_vpn_reload failed (\(rc))"
            if let error {
                free(error)
            }
            throw BillowVPNError.make(.engineStartFailed, text)
        }
        appliedTuning = nextTuning
        log.info("rust engine configuration reloaded")
    }

    private struct KernelEnvironmentSnapshot {
        let mtuValue: String?
        let dnsHijackValue: String?
        let overridesMTU: Bool
        let overridesDnsHijack: Bool
    }

    private func snapshotKernelEnvironment() -> KernelEnvironmentSnapshot {
        KernelEnvironmentSnapshot(
            mtuValue: getenv("BILLOW_TUNNEL_MTU").map { String(cString: $0) },
            dnsHijackValue: getenv("BILLOW_TUNNEL_DNS_HIJACK").map { String(cString: $0) },
            overridesMTU: envOverridesMTU,
            overridesDnsHijack: envOverridesDnsHijack
        )
    }

    private func restoreKernelEnvironment(_ snapshot: KernelEnvironmentSnapshot) {
        if let mtu = snapshot.mtuValue {
            setenv("BILLOW_TUNNEL_MTU", mtu, 1)
        } else {
            unsetenv("BILLOW_TUNNEL_MTU")
        }
        if let dns = snapshot.dnsHijackValue {
            setenv("BILLOW_TUNNEL_DNS_HIJACK", dns, 1)
        } else {
            unsetenv("BILLOW_TUNNEL_DNS_HIJACK")
        }
        envOverridesMTU = snapshot.overridesMTU
        envOverridesDnsHijack = snapshot.overridesDnsHijack
    }

    private func syncKernelEnvironment(overrides: TunnelTuningOverrides) {
        if overrides.hasMTU {
            if let mtu = overrides.mtu {
                setenv("BILLOW_TUNNEL_MTU", "\(mtu)", 1)
                envOverridesMTU = true
            } else {
                unsetenv("BILLOW_TUNNEL_MTU")
                envOverridesMTU = false
            }
        } else if envOverridesMTU {
            unsetenv("BILLOW_TUNNEL_MTU")
            envOverridesMTU = false
        }

        if overrides.hasDnsHijack {
            if let entries = overrides.dnsHijack {
                if entries.isEmpty {
                    setenv("BILLOW_TUNNEL_DNS_HIJACK", "[]", 1)
                    envOverridesDnsHijack = true
                } else if let data = try? JSONSerialization.data(withJSONObject: entries),
                          let json = String(data: data, encoding: .utf8) {
                    setenv("BILLOW_TUNNEL_DNS_HIJACK", json, 1)
                    envOverridesDnsHijack = true
                }
            } else {
                unsetenv("BILLOW_TUNNEL_DNS_HIJACK")
                envOverridesDnsHijack = false
            }
        } else if envOverridesDnsHijack {
            unsetenv("BILLOW_TUNNEL_DNS_HIJACK")
            envOverridesDnsHijack = false
        }
    }

    private func clearKernelEnvironmentOverrides() {
        if envOverridesMTU {
            unsetenv("BILLOW_TUNNEL_MTU")
            envOverridesMTU = false
        }
        if envOverridesDnsHijack {
            unsetenv("BILLOW_TUNNEL_DNS_HIJACK")
            envOverridesDnsHijack = false
        }
    }

    /// Packet counters and memory metrics for this extension process, published
    /// in the status reply and the App Group status file.
    static func statsJSON() -> String? {
        guard kernelLinked else { return nil }
        // The usual JSON fits in one call, so the kernel samples memory and
        // packet counters only once. A larger payload returns the capacity it needs.
        var buffer = [CChar](repeating: 0, count: 1024)
        for _ in 0..<3 {
            let length = Int(billow_rust_kernel_stats(&buffer, Int32(buffer.count)))
            guard length > 0 else { return nil }
            if length < buffer.count { return String(cString: buffer) }
            guard length <= Int(Int32.max) - 64 else { return nil }
            buffer = [CChar](repeating: 0, count: length + 64)
        }
        return nil
    }

    /// `statsJSON()` decoded into the shared status model so the provider
    /// reply and `status/rust.json` expose the same counters (R4). Unlike a
    /// reply-only value, every `ProviderStatus` snapshot keeps it, including
    /// the one taken before teardown on stop/failure.
    static func statsSnapshot() -> ProviderStats? {
        guard let json = statsJSON(), let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(ProviderStats.self, from: data)
    }

    func shutdown() {
        stateLock.lock()
        stopping = true
        stateLock.unlock()
        pump?.stop()
        pump = nil
        if Self.kernelLinked {
            billow_rust_kernel_stop()
        }
        clearKernelEnvironmentOverrides()
        resourceDir = nil
        appliedTuning = TunnelNetworkTuning()
        resourceLease = nil
    }

    var status: ProviderStatus {
        stateLock.lock()
        let running = !failed && startedAt != nil && !stopping
        let error = lastError
        stateLock.unlock()
        return ProviderStatus(
            extensionId: BillowEngineIdentity.bundleId,
            engine: BillowEngineIdentity.engine,
            embeddedVersion: embeddedVersion,
            running: running,
            version: version,
            loopbackPort: nil,
            loopbackListen: nil,
            lastError: error?.localizedDescription,
            errorCode: error?.code,
            startedAt: startedAt,
            stats: Self.statsSnapshot(),
            hasResourceLease: resourceLease != nil
        )
    }
}

/// Feed one batch without retaining individual packet pointers or copying Data.
func rustIngest(_ flow: NEPacketTunnelFlow, _ packets: [Data]) -> Int32 {
    withUnsafePointer(to: packets) { batch in
        billow_rust_kernel_write_batch(batch) { context, sink, ingest in
            guard let context, let ingest else { return -1 }
            for packet in context.assumingMemoryBound(to: [Data].self).pointee {
                guard packet.count >= 20, let size = UInt32(exactly: packet.count) else { continue }
                let result = packet.withUnsafeBytes { bytes in
                    ingest(sink, bytes.baseAddress, size)
                }
                if result < 0 { return result }
            }
            return 0
        }
    }
}
