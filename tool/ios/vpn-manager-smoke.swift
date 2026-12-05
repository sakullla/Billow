import NetworkExtension

@main
enum VPNManagerSmoke {
    static func main() async throws {
        var path = TunnelPathChanges<String>()
        precondition(path.observe("wifi") == .none)
        precondition(path.observe("cellular") == .schedule)
        precondition(path.observe("cellular") == .none)
        precondition(path.observe("wifi") == .cancel)
        precondition(path.observe(nil) == .none && path.offline)
        precondition(path.observe(nil) == .none && path.offline)
        precondition(path.observe("wifi") == .schedule)
        path.apply()
        precondition(!path.offline)
        precondition(path.observe("wifi") == .none)
        precondition(path.observe("cellular") == .schedule)
        path.apply()
        precondition(path.observe("cellular") == .none)
        typealias Engine = BillowVPNManager.Engine
        let tunnel = NETunnelProviderProtocol()
        precondition(Engine.matching(tunnel) == nil)
        precondition(Engine.matching(NEVPNProtocolIKEv2()) == nil)
        for engine in Engine.allCases {
            tunnel.providerBundleIdentifier = engine.bundleId
            precondition(Engine.matching(tunnel) == engine)
            tunnel.providerBundleIdentifier = engine.bundleId + ".foreign"
            precondition(Engine.matching(tunnel) == nil)
            tunnel.providerBundleIdentifier = "other." + engine.bundleId
            precondition(Engine.matching(tunnel) == nil)
        }
        print("ok: manager selects only the host's exact packet tunnel identifiers")

        #if os(macOS)
        let recovery = NETunnelProviderManager()
        precondition(!BillowVPNManager.updateRecovery(false, on: recovery))
        precondition(BillowVPNManager.updateRecovery(true, on: recovery))
        precondition(recovery.isOnDemandEnabled && recovery.onDemandRules?.first is NEOnDemandRuleConnect)
        precondition(!BillowVPNManager.updateRecovery(true, on: recovery))
        precondition(BillowVPNManager.updateRecovery(false, on: recovery))
        precondition(!recovery.isOnDemandEnabled && recovery.onDemandRules == nil)
        #endif

        for command in ["connect", "disconnect", "reload", "prepare", "prune", "select", "setRecovery"] {
            let signal = DispatchSemaphore(value: 0)
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(20)) { signal.signal() }
            let result = BillowMobileHost.waitForReply(command: command, semaphore: signal, timeout: 0)
            precondition(result == .success, "Returned before \(command) completed")
        }
        for command in ["engines", "status", "selected", "activeVersion"] {
            let result = BillowMobileHost.waitForReply(command: command, semaphore: .init(value: 0), timeout: 0)
            precondition(result == .timedOut)
        }
        try await BillowVPNManager.waitForDisconnect(timeout: .seconds(0)) { .disconnected }
        do {
            try await BillowVPNManager.waitForDisconnect(timeout: .milliseconds(1)) { .disconnecting }
            preconditionFailure("An unconfirmed stop was accepted")
        } catch let error as NSError {
            precondition(error.domain == BillowVPNError.domain && error.localizedDescription.contains("stop timed out"))
        }
        let stop = Task { try await BillowVPNManager.waitForDisconnect(timeout: .seconds(60)) { .disconnecting } }
        stop.cancel()
        do {
            try await stop.value
            preconditionFailure("A cancelled stop kept waiting")
        } catch is CancellationError {}

        var lateReply: ((Result<Data?, Error>) -> Void)?
        do {
            let _: Data? = try await BillowVPNManager.awaitResponse("Provider reload", timeout: .milliseconds(1)) {
                lateReply = $0
            }
            preconditionFailure("A provider that never replied was reported as reloaded")
        } catch let error as NSError {
            precondition(error.domain == BillowVPNError.domain && error.localizedDescription.contains("reload timed out"))
        }
        lateReply?(.success(nil))
        lateReply?(.failure(BillowVPNError.make(.providerFailed, "late duplicate")))
        let first = try await BillowVPNManager.awaitResponse("Provider reload", timeout: .seconds(1)) {
            $0(.success(1))
            $0(.success(2))
        }
        precondition(first == 1)
        print("ok: stop is bounded and cancellable; late or duplicate provider replies are ignored")
        enum PreferencesError: Error { case unavailable }
        do {
            _ = try await BillowMobileEntry.engineStates { throw PreferencesError.unavailable }
            preconditionFailure("Preference error was reported as a disconnected VPN")
        } catch PreferencesError.unavailable {}

        for reply in ["", "{}", #"{"extensionId":"rust","engine":"rust","running":true}"#,
                      #"{"extensionId":"rust","engine":"rust","running":false,"version":"staged"}"#] {
            do {
                _ = try BillowVPNManager.confirmedStatus(Data(reply.utf8))
                preconditionFailure("Connected state did not require a live running configuration")
            } catch let error as NSError {
                precondition(error.domain == BillowVPNError.domain)
            }
        }
        let live = try BillowVPNManager.confirmedStatus(Data(#"{"extensionId":"rust","engine":"rust","running":true,"version":"live"}"#.utf8))
        precondition(live.version == "live")

        for duplicates: [NEVPNStatus] in [
            [.disconnected, .connecting, .connected], [.connected, .invalid, .disconnecting],
        ] {
            precondition(BillowVPNManager.preferredIOSSession(duplicates) { $0 } == .connected)
        }
        let changing: [NEVPNStatus] = [.invalid, .reasserting, .disconnected]
        precondition(BillowVPNManager.preferredIOSSession(changing) { $0 } == .reasserting)

        var system: NEVPNStatus = .connected
        let cold = try await BillowMobileEntry.observeIOSConnection(systemStatus: { system }) {
            throw BillowVPNError.make(.providerFailed, "No status reply yet")
        }
        precondition(cold.connected && cold.details == nil && cold.warning != nil)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let staged = AppGroupStore(rootURL: root, groupId: "test")
        try FileManager.default.createDirectory(at: staged.versionURL("staged"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try Data(#"{"active":"staged"}"#.utf8).write(to: staged.currentURL)
        let coldRow = cold.engineState(engine: .rust, installed: true, packagedVersion: "bundled",
                                       store: staged, lastFailure: "stale failure")
        precondition(coldRow.connected && !coldRow.detailsAvailable && coldRow.lastError == cold.warning)
        precondition(coldRow.version == nil && coldRow.engineVersion == nil && coldRow.resourceDir == nil && coldRow.controllerPort == nil)
        let ready = try await BillowMobileEntry.observeIOSConnection(systemStatus: { system }) { live }
        precondition(ready.connected && ready.details?.version == "live" && ready.warning == nil)
        let readyRow = ready.engineState(engine: .rust, installed: true, packagedVersion: "bundled",
                                         store: staged, lastFailure: "stale failure")
        precondition(readyRow.connected && readyRow.detailsAvailable && readyRow.version == "live")
        let stopped = try await BillowMobileEntry.observeIOSConnection(systemStatus: { system }) {
            system = .disconnected
            return live
        }
        precondition(!stopped.connected && stopped.details == nil && stopped.warning == nil)
        let offline = try await BillowMobileEntry.observeIOSConnection(systemStatus: { system }) {
            preconditionFailure("A disconnected VPN should not receive provider messages")
        }
        precondition(!offline.connected && offline.details == nil)
        let offlineRow = offline.engineState(engine: .rust, installed: true, packagedVersion: "bundled",
                                             store: staged, lastFailure: nil)
        precondition(!offlineRow.connected && !offlineRow.detailsAvailable && offlineRow.controllerPort == nil)
        precondition(offlineRow.version == "staged" && offlineRow.startedAtMs == nil)
        for state: NEVPNStatus in [.connecting, .reasserting, .disconnecting] {
            do {
                _ = try await BillowMobileEntry.observeIOSConnection(systemStatus: { state }) {
                    preconditionFailure("A transitional VPN should not receive provider messages")
                }
                preconditionFailure("A changing connection was reported as disconnected")
            } catch let error as NSError {
                precondition(error.domain == BillowVPNError.domain)
            }
        }
        print("ok: iOS cold launch, duplicate managers, transitional states and disconnect during IPC")

        let dualStack = ProviderSupport.networkSettings(ipv6Enabled: true)
        let ipv6 = dualStack.ipv6Settings!
        precondition(ipv6.addresses == [ProviderSupport.tunnelIPv6])
        precondition(ipv6.networkPrefixLengths == [NSNumber(value: ProviderSupport.tunnelIPv6Prefix)])
        precondition(ipv6.includedRoutes?.first?.destinationNetworkPrefixLength == 0)
        let v4Only = ProviderSupport.networkSettings(ipv6Enabled: false)
        precondition(v4Only.ipv6Settings == nil && v4Only.ipv4Settings != nil)
        print("ok: bridge waits for writes, reports unavailable state and installs IPv6 routes on demand")
    }
}
