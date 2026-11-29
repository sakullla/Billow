import NetworkExtension

@main
enum VPNManagerSmoke {
    static func main() async throws {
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

        for command in ["connect", "disconnect", "reload", "prepare", "prune", "select"] {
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
