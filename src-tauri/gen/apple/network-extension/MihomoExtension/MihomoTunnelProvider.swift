import Foundation
import NetworkExtension

/// Packet Tunnel extension embedding MetaCubeX/mihomo v1.19.34
/// (src-tauri/gen/apple/mihomo-ios -> libmihomo_ios.a).
///
/// Swift owns the read side (PacketPump + readPackets), Go owns routing and
/// egress (gVisor stack -> GoMihomoWritePackets -> mihomoWriteCallback ->
/// packetFlow.writePackets). DNS is hijacked inside the stack (:53 goes to the
/// DNS configured in config.yaml).
final class MihomoTunnelProvider: NEPacketTunnelProvider {
    private let log = BillowLog("mihomo")
    private var engine: BillowMihomoEngine?
    private var pump: PacketPump?
    private var pathMonitor: TunnelPathMonitor?
    private var groupId: String?
    private var activeStore: AppGroupStore?
    private var appliedTuning: TunnelNetworkTuning?
    private var updatingRoutes = false
    private var stopping = false
    private var pendingStart: ((Error?) -> Void)?
    private let commandQueue = DispatchQueue(label: "billow.mihomo.commands")

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        commandQueue.async {
            guard self.engine == nil, self.pendingStart == nil else {
                completionHandler(BillowVPNError.make(.tunnelSetupFailed, "Tunnel already starting or running"))
                return
            }
            self.pendingStart = completionHandler
            let startOverrides = ProviderSupport.tuningOverrides(from: options)
            self.start(startOverrides: startOverrides)
        }
    }

    private func start(startOverrides: TunnelTuningOverrides) {
        stopping = false
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        groupId = BillowEngineIdentity.appGroup(from: proto)
        guard let group = groupId, let store = AppGroupStore(groupId: group) else {
            completeStart(error: BillowVPNError.make(.resourceInvalid, "App Group unavailable"))
            return
        }
        activeStore = store
        let eng = BillowMihomoEngine(provider: self)
        engine = eng
        do {
            try eng.start(store: store, requestedVersion: proto?.requestedVersion)
        } catch {
            completeStart(error: error)
            return
        }
        let tuningOverrides = ProviderSupport.mergedTuningOverrides(
            base: proto?.providerConfiguration,
            override: startOverrides
        )
        let configURL = eng.version.map {
            store.versionURL($0).appendingPathComponent(AppGroupLayout.configFile)
        }
        let tuning = ProviderSupport.loadTunnelTuning(configURL: configURL, overrides: tuningOverrides)
        configureNetwork(tuning: tuning) { [self, eng] error in
            self.commandQueue.async { [self, eng] in
                guard self.engine === eng, !self.stopping else { return }
                if let error {
                    self.completeStart(error: BillowVPNError.make(.tunnelSetupFailed,
                                                                 "setTunnelNetworkSettings: \(error)",
                                                                 underlying: error))
                    return
                }
                self.appliedTuning = tuning
                let pump = PacketPump(flow: self.packetFlow, ingest: mihomoIngest) { [weak self, weak eng] failure in
                    guard let self, let eng else { return }
                    self.commandQueue.async {
                        guard self.engine === eng else { return }
                        self.handlePumpFailure(failure)
                    }
                }
                self.pump = pump
                pump.start()
                eng.markRunning()
                self.startPathMonitor()
                self.completeStart(error: nil)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        commandQueue.async {
            self.log.info("stopTunnel reason=\(reason.rawValue)")
            let snapshot = self.engine?.status()
            self.teardown()
            let start = self.pendingStart
            self.pendingStart = nil
            start?(BillowVPNError.make(.engineStopped, "Tunnel stopped before start completed"))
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
            self.handle(messageData, completionHandler: completionHandler)
        }
    }

    // MARK: - Network settings and path

    private func configureNetwork(tuning: TunnelNetworkTuning, completion: @escaping (Error?) -> Void) {
        let settings = ProviderSupport.networkSettings(ipv6Enabled: true, tuning: tuning)
        setTunnelNetworkSettings(settings, completionHandler: completion)
    }

    private func startPathMonitor() {
        let monitor = TunnelPathMonitor()
        pathMonitor = monitor
        monitor.start(on: commandQueue) { [weak self] in
            guard let self, !self.stopping, let engine = self.engine else { return }
            if engine.networkChanged() {
                self.runtimeFailure(BillowVPNError.make(.networkUnavailable, "engine could not follow the new network path"))
            }
        }
    }

    // MARK: - Commands from the host

    private func handle(_ data: Data, completionHandler: ((Data?) -> Void)?) {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let raw = object[ProviderMessageKey.command] as? String,
              let command = ProviderCommand(rawValue: raw)
        else {
            completionHandler?(reply(error: BillowVPNError.make(.unsupportedCommand, "unparsable provider message")))
            return
        }
        switch command {
        case .status:
            // Canonical `ProviderStatus`, same as status/mihomo.json, so the
            // host decodes identity/version/error from the reply.
            completionHandler?(ProviderSupport.encodeStatus(currentStatus()))
        case .reload:
            guard let engine else {
                completionHandler?(reply(error: BillowVPNError.make(.engineStopped, "engine not running")))
                return
            }
            guard !updatingRoutes else {
                completionHandler?(reply(error: BillowVPNError.make(.providerFailed, "Updating tunnel routes")))
                return
            }
            let reloadOverrides = ProviderSupport.tuningOverrides(from: object)
            let previousTuning = appliedTuning ?? TunnelNetworkTuning()
            do {
                try engine.reload()
            } catch {
                completionHandler?(reply(error: error))
                return
            }
            let configURL = engine.version.flatMap { version in
                activeStore?.versionURL(version).appendingPathComponent(AppGroupLayout.configFile)
            }
            let nextTuning = ProviderSupport.loadTunnelTuning(configURL: configURL, overrides: reloadOverrides)
            guard nextTuning != previousTuning else {
                publishStatus(running: true)
                completionHandler?(reply())
                return
            }
            updatingRoutes = true
            configureNetwork(tuning: nextTuning) { [weak self, weak engine] error in
                guard let self else {
                    completionHandler?(nil)
                    return
                }
                self.commandQueue.async {
                    guard self.engine === engine, !self.stopping else {
                        completionHandler?(self.reply(error: BillowVPNError.make(.engineStopped, "Tunnel stopped during reload")))
                        return
                    }
                    self.updatingRoutes = false
                    if let error {
                        let failure = BillowVPNError.make(.tunnelSetupFailed, error.localizedDescription, underlying: error)
                        self.runtimeFailure(failure)
                        completionHandler?(self.reply(error: failure))
                    } else {
                        self.appliedTuning = nextTuning
                        self.publishStatus(running: true)
                        completionHandler?(self.reply())
                    }
                }
            }
        case .setMode:
            // Mode changes are applied through config.yaml + reload by the host.
            completionHandler?(reply(error: BillowVPNError.make(.unsupportedCommand, "setMode: patch config and send reload")))
        case .loopback:
            completionHandler?(reply(error: BillowVPNError.make(.unsupportedCommand, "loopback is configured by the manifest")))
        }
    }

    private func replyBody() -> [String: Any] {
        [
            ProviderMessageKey.ok: true,
            ProviderMessageKey.running: engine?.isRunning == true,
        ]
    }

    private func reply(error: Error? = nil) -> Data? {
        guard let error else {
            return encode(replyBody())
        }
        let ns = error as NSError
        return encode([
            ProviderMessageKey.ok: false,
            ProviderMessageKey.error: ns.localizedDescription,
            ProviderMessageKey.errorCode: ns.code,
            ProviderMessageKey.domain: ns.domain,
        ])
    }

    private func encode(_ body: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: body)
    }

    // MARK: - Failure paths

    /// Completes start exactly once: the error is reported to the system (and
    /// the App Group status) and the engine is torn down.
    private func completeStart(error: Error?) {
        guard let completionHandler = pendingStart else { return }
        pendingStart = nil
        if let error {
            let ns = error as NSError
            let mapped = ns.domain == BillowVPNError.domain
                ? ns
                : BillowVPNError.make(BillowVPNError.classify(error), "\(error)", underlying: error)
            let snapshot = engine?.status()
            teardown()
            publishStatus(snapshot: snapshot, lastError: mapped)
            completionHandler(mapped)
            return
        }
        publishStatus()
        completionHandler(nil)
    }

    private func teardown() {
        stopping = true
        pathMonitor?.cancel()
        pathMonitor = nil
        pump?.stop()
        pump = nil
        engine?.shutdown()
        engine = nil
        updatingRoutes = false
        appliedTuning = nil
        activeStore = nil
    }

    /// The pump saw an unrecoverable read/ingest failure after start.
    private func handlePumpFailure(_ failure: NSError?) {
        guard !stopping else { return }
        let error = failure ?? BillowVPNError.make(.engineStopped, "packet pump stopped")
        runtimeFailure(error)
    }

    /// Unrecoverable runtime error (path change the engine cannot follow, or
    /// pump failure) after startTunnel succeeded. Start is already completed,
    /// so this never calls a completion handler: the error is published to the
    /// App Group and `cancelTunnelWithError` tells the system to stop the
    /// tunnel and surface the error (NEVPNConnection.lastDisconnectError). The
    /// system may restart the extension, which runs startTunnel again.
    private func runtimeFailure(_ error: NSError) {
        guard !stopping else { return }
        log.error("runtime failure: \(error.localizedDescription)")
        // Snapshot first: teardown() drops the engine, and the status file must
        // still name the engine, version, start time and error code.
        let snapshot = engine?.status()
        teardown()
        publishStatus(snapshot: snapshot, lastError: error)
        cancelTunnelWithError(error)
    }

    /// Writes status/<engine>.json. `snapshot` is the structured engine state
    /// taken *before* teardown; without it the file would only carry the
    /// error and the host could not tell which version/engine failed.
    private func publishStatus(snapshot: ProviderStatus? = nil, lastError: NSError? = nil,
                               running: Bool? = nil) {
        var status = snapshot ?? currentStatus()
        if let running {
            status.running = running
        }
        if let lastError {
            status.lastError = lastError.localizedDescription
            status.errorCode = lastError.code
            status.running = false
        }
        ProviderSupport.writeStatus(status, groupId: groupId)
    }

    private func currentStatus() -> ProviderStatus {
        engine?.status() ?? ProviderStatus(
            extensionId: BillowEngineIdentity.bundleId,
            engine: BillowEngineIdentity.engine,
            embeddedVersion: nil,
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
