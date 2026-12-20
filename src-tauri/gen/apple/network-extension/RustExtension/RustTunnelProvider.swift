import Foundation
import NetworkExtension

/// Packet Tunnel extension for the Billow Rust kernel.
///
/// Start order follows Network Extension semantics: validate resources and
/// start libapp.a first, then apply settings, then the packet pump, and call
/// `completionHandler` exactly once. A start failure (missing App Group,
/// missing libapp.a -> code 4, config rejected by Rust -> code 2) is reported
/// to the host through the completion error and the App Group status file, so
/// the host's engine selector can show a stable state for each engine.
final class RustTunnelProvider: NEPacketTunnelProvider {
    private struct AppliedNetworkConfig: Equatable {
        var ipv6Enabled: Bool
        var tuning: TunnelNetworkTuning
    }

    private let log = BillowLog("rust")
    private var engine: BillowRustEngine?
    private var groupId: String?
    private var pathMonitor: TunnelPathMonitor?
    private var stopping = false
    private var pendingStart: ((Error?) -> Void)?
    private var updatingRoutes = false
    private var appliedNetworkConfig: AppliedNetworkConfig?
    private let commandQueue = DispatchQueue(label: "billow.rust.commands")

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        commandQueue.async {
            guard self.engine == nil, self.pendingStart == nil else {
                completionHandler(BillowVPNError.make(.tunnelSetupFailed, "Tunnel already starting or running"))
                return
            }
            self.pendingStart = completionHandler
            let startOverrides = ProviderSupport.tuningOverrides(from: options)
            self.start(requestedVersion: options?[AppGroupLayout.versionKey] as? String,
                       startOverrides: startOverrides)
        }
    }

    private func start(requestedVersion: String?, startOverrides: TunnelTuningOverrides) {
        stopping = false
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        groupId = BillowEngineIdentity.appGroup(from: proto)
        guard let group = groupId, let store = AppGroupStore(groupId: group) else {
            completeStart(error: BillowVPNError.make(.resourceInvalid, "App Group unavailable"))
            return
        }
        let eng = BillowRustEngine(provider: self)
        engine = eng
        eng.failedHandler = { [weak self, weak eng] error in
            guard let self, let eng else { return }
            self.commandQueue.async {
                guard self.engine === eng else { return }
                self.handleRuntimeFailure(error)
            }
        }
        let tuningOverrides = ProviderSupport.mergedTuningOverrides(
            base: proto?.providerConfiguration,
            override: startOverrides
        )
        do {
            try eng.start(store: store, requestedVersion: requestedVersion, tuningOverrides: tuningOverrides)
        } catch {
            let ns = error as NSError
            let mapped = ns.domain == BillowVPNError.domain
                ? ns
                : BillowVPNError.make(BillowVPNError.classify(error), "\(error)", underlying: error)
            teardown()
            completeStart(error: mapped)
            return
        }
        let networkConfig = AppliedNetworkConfig(
            ipv6Enabled: billow_rust_kernel_ipv6_enabled() != 0,
            tuning: eng.appliedTuning
        )
        let settings = ProviderSupport.networkSettings(ipv6Enabled: networkConfig.ipv6Enabled,
                                                       tuning: networkConfig.tuning)
        setTunnelNetworkSettings(settings) { [weak self, weak eng] error in
            guard let self, let eng else { return }
            self.commandQueue.async {
                guard self.engine === eng, !self.stopping else { return }
                if let error {
                    self.teardown()
                    self.completeStart(error: BillowVPNError.make(.tunnelSetupFailed,
                                                                  "setTunnelNetworkSettings: \(error)",
                                                                  underlying: error))
                    return
                }
                self.appliedNetworkConfig = networkConfig
                eng.startMainPump()
                self.startPathMonitor()
                self.completeStart(error: nil)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        commandQueue.async {
            self.log.info("stopTunnel reason=\(reason.rawValue)")
            let snapshot = self.engine?.status
            self.teardown()
            self.completeStart(error: BillowVPNError.make(.engineStopped, "Tunnel stopped before start completed"))
            self.publishStatus(snapshot: snapshot, running: false)
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        commandQueue.async { [weak self] in
            guard let self else {
                completionHandler?(nil)
                return
            }
            guard let object = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
                  let raw = object[ProviderMessageKey.command] as? String,
                  let command = ProviderCommand(rawValue: raw)
            else {
                completionHandler?(self.reply(error: BillowVPNError.make(.unsupportedCommand,
                                                                         "unparsable provider message")))
                return
            }
            switch command {
            case .status:
                // The host decodes the reply as `ProviderStatus`, the same
                // shape as status/rust.json; `stats` carries the live counters
                // and the extension's memory metrics.
                completionHandler?(ProviderSupport.encodeStatus(currentStatus()))
            case .reload:
                guard let engine = self.engine else {
                    completionHandler?(self.reply(error: BillowVPNError.make(.engineStopped,
                                                                             "no running engine")))
                    return
                }
                guard !updatingRoutes else {
                    completionHandler?(reply(error: BillowVPNError.make(.providerFailed, "Updating tunnel routes")))
                    return
                }
                let reloadOverrides = ProviderSupport.tuningOverrides(from: object)
                let previousConfig = self.appliedNetworkConfig ?? AppliedNetworkConfig(
                    ipv6Enabled: billow_rust_kernel_ipv6_enabled() != 0,
                    tuning: engine.appliedTuning
                )
                do {
                    try engine.reload(tuningOverrides: reloadOverrides)
                    let nextConfig = AppliedNetworkConfig(
                        ipv6Enabled: billow_rust_kernel_ipv6_enabled() != 0,
                        tuning: engine.appliedTuning
                    )
                    guard nextConfig != previousConfig else {
                        publishStatus(running: true)
                        completionHandler?(reply(error: nil))
                        return
                    }
                    updatingRoutes = true
                    let settings = ProviderSupport.networkSettings(ipv6Enabled: nextConfig.ipv6Enabled,
                                                                   tuning: nextConfig.tuning)
                    setTunnelNetworkSettings(settings) { error in
                        self.commandQueue.async {
                            guard self.engine === engine && !self.stopping else {
                                completionHandler?(self.reply(error: BillowVPNError.make(.engineStopped, "Tunnel stopped during reload")))
                                return
                            }
                            self.updatingRoutes = false
                            if let error {
                                let failure = BillowVPNError.make(.tunnelSetupFailed, error.localizedDescription, underlying: error)
                                self.handleRuntimeFailure(failure)
                                completionHandler?(self.reply(error: failure))
                            } else {
                                self.appliedNetworkConfig = nextConfig
                                self.publishStatus(running: true)
                                completionHandler?(self.reply(error: nil))
                            }
                        }
                    }
                } catch let error as NSError {
                    completionHandler?(self.reply(error: error))
                }
            default:
                completionHandler?(self.reply(error: BillowVPNError.make(.unsupportedCommand,
                                                                         "\(command.rawValue) is applied by the host or libapp.a")))
            }
        }
    }

    // MARK: - Path changes

    private func startPathMonitor() {
        let monitor = TunnelPathMonitor()
        pathMonitor = monitor
        monitor.start(on: commandQueue, offline: { [weak self] in
            guard let self, !self.stopping else { return }
            billow_rust_kernel_network_event(0)
        }) { [weak self] in
            guard let self, !self.stopping else { return }
            billow_rust_kernel_network_changed()
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        commandQueue.async { [weak self] in
            if let self, !self.stopping { billow_rust_kernel_network_event(3) }
            completionHandler()
        }
    }

    override func wake() {
        commandQueue.async { [weak self] in
            guard let self, !self.stopping else { return }
            billow_rust_kernel_network_event(2)
        }
    }

    // MARK: - Completion and failure

    private func completeStart(error: Error?) {
        guard let completionHandler = pendingStart else { return }
        pendingStart = nil
        if let error {
            log.error("startTunnel failed: \(error.localizedDescription)")
        }
        publishStatus(lastError: error as NSError?)
        completionHandler(error)
    }

    /// Unrecoverable runtime failure after a successful start: stop the
    /// engine, publish the status and cancel the tunnel with the error (the
    /// host sees NEVPNConnection.lastDisconnectError). Start was already
    /// completed, so no completion handler is called here.
    private func handleRuntimeFailure(_ error: NSError) {
        guard !stopping else { return }
        log.error("runtime failure: \(error.localizedDescription)")
        // Snapshot first: teardown() drops the engine and the status file must
        // still carry the structured state and the error code.
        let snapshot = engine?.status
        teardown()
        publishStatus(snapshot: snapshot, lastError: error)
        cancelTunnelWithError(error)
    }

    private func teardown() {
        stopping = true
        pathMonitor?.cancel()
        pathMonitor = nil
        engine?.shutdown()
        engine = nil
        updatingRoutes = false
        appliedNetworkConfig = nil
    }

    private func reply(error: Error?) -> Data? {
        var body: [String: Any] = [ProviderMessageKey.ok: error == nil, ProviderMessageKey.running: engine != nil]
        if let error = error as NSError? {
            body[ProviderMessageKey.error] = error.localizedDescription
            body[ProviderMessageKey.errorCode] = error.code
        }
        return try? JSONSerialization.data(withJSONObject: body)
    }

    /// Writes status/rust.json. `snapshot` is the structured engine state
    /// taken before teardown so a failure still names the engine/version.
    private func publishStatus(snapshot: ProviderStatus? = nil, lastError: NSError? = nil,
                               running: Bool? = nil) {
        var status = snapshot ?? currentStatus()
        if let running {
            status.running = running
            status.stats?.running = running
        }
        if let lastError {
            status.lastError = lastError.localizedDescription
            status.errorCode = lastError.code
            status.running = false
            status.stats?.running = false
        }
        ProviderSupport.writeStatus(status, groupId: groupId)
    }

    /// The same `ProviderStatus` for the reply and the status file. Before a
    /// successful start the engine has no stats; a running engine adds the
    /// live counters (`ProviderStats`).
    private func currentStatus() -> ProviderStatus {
        engine?.status ?? ProviderStatus(
            extensionId: BillowEngineIdentity.bundleId,
            engine: BillowEngineIdentity.engine,
            embeddedVersion: BillowRustEngine.rustEngineVersion(),
            running: false,
            version: nil,
            loopbackPort: nil,
            loopbackListen: nil,
            lastError: nil,
            errorCode: nil,
            startedAt: nil
        )
    }
}
