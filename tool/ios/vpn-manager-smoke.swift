import NetworkExtension
import Security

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

        typealias KillSwitch = BillowVPNManager.KillSwitchConfiguration
        let guarded = NETunnelProviderProtocol()
        precondition(!BillowVPNManager.updateKillSwitch(KillSwitch(enabled: false, allowLan: true), on: guarded))
        precondition(!guarded.includeAllNetworks && !guarded.excludeLocalNetworks)
        precondition(BillowVPNManager.updateKillSwitch(KillSwitch(enabled: true, allowLan: false), on: guarded))
        precondition(guarded.includeAllNetworks && !guarded.excludeLocalNetworks)
        precondition(!BillowVPNManager.updateKillSwitch(KillSwitch(enabled: true, allowLan: false), on: guarded))
        precondition(BillowVPNManager.updateKillSwitch(KillSwitch(enabled: true, allowLan: true), on: guarded))
        precondition(guarded.includeAllNetworks && guarded.excludeLocalNetworks)
        precondition(BillowVPNManager.updateKillSwitch(KillSwitch(enabled: false, allowLan: true), on: guarded))
        precondition(!guarded.includeAllNetworks && !guarded.excludeLocalNetworks)
        print("ok: kill switch sets and restores includeAllNetworks/excludeLocalNetworks")

        let tunedProto = NETunnelProviderProtocol()
        tunedProto.providerConfiguration = [
            AppGroupLayout.groupKey: "group.app.billow.client",
            ProviderSupport.TuningKey.mtu: 1400,
            ProviderSupport.TuningKey.routeExcludeAddress: ["10.0.0.0/8"],
        ]
        // Plain reload without tuning arguments must preserve previously persisted tuning keys.
        precondition(!BillowVPNManager.updateTuning(TunnelTuningOverrides(), on: tunedProto))
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.mtu] as? Int == 1400)
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.routeExcludeAddress] as? [String] == ["10.0.0.0/8"])

        // Reload with new tuning updates providerConfiguration and stays idempotent on repeat.
        let updatedTuning = TunnelTuningOverrides(
            routeExcludeAddress: ["192.168.0.0/16"],
            hasMTU: true,
            mtu: 1500,
            hasDnsHijack: true,
            dnsHijack: ["any:53"]
        )
        precondition(BillowVPNManager.updateTuning(updatedTuning, on: tunedProto))
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.mtu] as? Int == 1500)
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.routeExcludeAddress] as? [String] == ["192.168.0.0/16"])
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.dnsHijack] as? [String] == ["any:53"])
        precondition(tunedProto.providerConfiguration?[AppGroupLayout.groupKey] as? String == "group.app.billow.client")
        precondition(!BillowVPNManager.updateTuning(updatedTuning, on: tunedProto))

        // Explicit reset (mtu: 0, empty excludes/hijack) persists so OS restarts do not revert.
        let resetTuning = TunnelTuningOverrides(
            routeExcludeAddress: [],
            hasMTU: true,
            mtu: nil,
            hasDnsHijack: true,
            dnsHijack: []
        )
        precondition(BillowVPNManager.updateTuning(resetTuning, on: tunedProto))
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.mtu] as? Int == 0)
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.routeExcludeAddress] as? [String] == [])
        precondition(tunedProto.providerConfiguration?[ProviderSupport.TuningKey.dnsHijack] as? [String] == [])
        print("ok: reload tuning overrides persist to providerConfiguration without clobbering plain reloads")

        #if os(macOS)
        let recovery = NETunnelProviderManager()
        precondition(!BillowVPNManager.updateRecovery(false, on: recovery))
        precondition(BillowVPNManager.updateRecovery(true, on: recovery))
        precondition(recovery.isOnDemandEnabled && recovery.onDemandRules?.first is NEOnDemandRuleConnect)
        precondition(!BillowVPNManager.updateRecovery(true, on: recovery))
        precondition(BillowVPNManager.updateRecovery(false, on: recovery))
        precondition(!recovery.isOnDemandEnabled && recovery.onDemandRules == nil)
        try verifyOfflineResourceRetention()
        #endif

        for command in ["connect", "disconnect", "reload", "prepare", "prune", "select", "setRecovery",
                        "setOnDemand", "setKillSwitch", "secretSet", "secretDelete", "updateShortcutsIndex"] {
            let signal = DispatchSemaphore(value: 0)
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(20)) { signal.signal() }
            let result = BillowMobileHost.waitForReply(command: command, semaphore: signal, timeout: 0)
            precondition(result == .success, "Returned before \(command) completed")
        }
        for command in ["engines", "status", "selected", "activeVersion", "secretGet"] {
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
        let empty = try await BillowVPNManager.readPreferences { $0(nil, nil) }
        precondition(empty.isEmpty, "A fresh install has no saved VPN configuration")
        do {
            _ = try await BillowVPNManager.readPreferences { $0(nil, PreferencesError.unavailable) }
            preconditionFailure("A failed preference read was reported as an empty list")
        } catch PreferencesError.unavailable {}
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

        verifyTrustedWiFiOnDemand()
        verifyKeychainQueriesAndBridgeValidation()
        try verifyShortcutsIndexStore()
    }

    private static func verifyTrustedWiFiOnDemand() {
        precondition(BillowVPNManager.normalizedTrustedSsids([" Home ", "", "Office", "Home", "\n"]) == ["Home", "Office"])

        let manager = NETunnelProviderManager()
        manager.isEnabled = false
        precondition(!BillowVPNManager.updateOnDemand(enabled: false, trustedSsids: [], on: manager))
        precondition(!BillowVPNManager.updateOnDemand(enabled: true, trustedSsids: ["  ", ""], on: manager))
        precondition(!manager.isOnDemandEnabled && manager.onDemandRules == nil)

        precondition(BillowVPNManager.updateOnDemand(enabled: true, trustedSsids: ["Home", " Office ", "Home"], on: manager))
        precondition(manager.isEnabled, "Enabling On-Demand must also enable a disabled VPN profile")
        precondition(manager.isOnDemandEnabled)
        let rules = manager.onDemandRules ?? []
        precondition(rules.count == 2)
        let disconnectRule = rules[0] as? NEOnDemandRuleDisconnect
        let connectRule = rules[1] as? NEOnDemandRuleConnect
        precondition(disconnectRule?.interfaceTypeMatch == .wiFi)
        precondition(disconnectRule?.ssidMatch == ["Home", "Office"])
        precondition(connectRule?.interfaceTypeMatch == .any)

        // Idempotent when rules and isEnabled already match.
        precondition(!BillowVPNManager.updateOnDemand(enabled: true, trustedSsids: ["Home", "Office"], on: manager))

        // If iOS disables the profile while rules remain, updateOnDemand must re-enable it.
        manager.isEnabled = false
        precondition(BillowVPNManager.updateOnDemand(enabled: true, trustedSsids: ["Home", "Office"], on: manager))
        precondition(manager.isEnabled && manager.isOnDemandEnabled)

        // Updating SSID list rewrites the rule set.
        precondition(BillowVPNManager.updateOnDemand(enabled: true, trustedSsids: ["Lab"], on: manager))
        precondition((manager.onDemandRules?.first as? NEOnDemandRuleDisconnect)?.ssidMatch == ["Lab"])

        // Manual disconnect pauses On-Demand without losing the ability to clear or re-enable.
        precondition(BillowVPNManager.disableOnDemand(on: manager))
        precondition(!manager.isOnDemandEnabled)
        precondition(!BillowVPNManager.disableOnDemand(on: manager))

        // Reconnect restores On-Demand cleanly.
        precondition(BillowVPNManager.updateOnDemand(enabled: true, trustedSsids: ["Lab"], on: manager))
        precondition(manager.isOnDemandEnabled)

        // Pausing then turning off On-Demand completely clears residual rules.
        precondition(BillowVPNManager.disableOnDemand(on: manager))
        precondition(BillowVPNManager.updateOnDemand(enabled: false, trustedSsids: [], on: manager))
        precondition(!manager.isOnDemandEnabled && manager.onDemandRules == nil)
        precondition(!BillowVPNManager.updateOnDemand(enabled: false, trustedSsids: [], on: manager))
        print("ok: NEOnDemandRule trusted Wi-Fi automation writes, pauses on disconnect, and clears cleanly")
    }

    private static func verifyKeychainQueriesAndBridgeValidation() {
        let data = Data("secret-passphrase".utf8)
        let readQuery = BillowKeychainStore.readQuery(service: "app.billow.client.sync", account: "webdav")
        precondition(readQuery[kSecClass as String] as? String == (kSecClassGenericPassword as String))
        precondition(readQuery[kSecAttrService as String] as? String == "app.billow.client.sync")
        precondition(readQuery[kSecAttrAccount as String] as? String == "webdav")
        precondition(readQuery[kSecReturnData as String] as? Bool == true)
        precondition(readQuery[kSecMatchLimit as String] as? String == (kSecMatchLimitOne as String))

        let addQuery = BillowKeychainStore.addQuery(service: "app.billow.client.sync", account: "webdav", data: data)
        precondition(addQuery[kSecValueData as String] as? Data == data)
        precondition(addQuery[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String))

        let updateAttrs = BillowKeychainStore.updateAttributes(data: data)
        precondition(updateAttrs[kSecValueData as String] as? Data == data)
        precondition(updateAttrs[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String))

        func decodeReply(_ raw: String) -> [String: Any] {
            let replyData = Data(raw.utf8)
            return (try? JSONSerialization.jsonObject(with: replyData) as? [String: Any]) ?? [:]
        }
        for invalidRequest in [
            #"{"command":"secretGet"}"#,
            #"{"command":"secretSet","account":"webdav"}"#,
            #"{"command":"secretSet","account":"   ","value":"abc"}"#,
            #"{"command":"secretDelete","account":""}"#,
            #"{"command":"updateShortcutsIndex"}"#,
        ] {
            let reply = decodeReply(BillowMobileHost.handle(invalidRequest))
            precondition(reply["ok"] as? Bool == false, "Expected validation error for \(invalidRequest)")
            let error = reply["error"] as? [String: Any]
            precondition(error?["code"] as? Int == BillowVPNError.Code.configurationMissing.rawValue)
        }
        print("ok: Keychain query attributes and bridge parameter validation are enforced")
    }

    private static func verifyShortcutsIndexStore() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("billow-shortcuts-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = AppGroupStore(rootURL: root, groupId: "group.test")
        precondition(store.readShortcutsIndex() == nil)

        let rawJSON = Data(#"""
        {
          "mode": "rule",
          "activeProfileId": "p1",
          "profiles": [
            { "id": "p1", "name": "Airport A", "active": true },
            { "id": "p1", "name": "Duplicate", "active": false },
            { "id": " ", "name": "Blank ID" },
            { "id": "__custom__", "name": "Custom Nodes", "active": false }
          ],
          "groups": [
            { "name": "Proxy", "kind": "manual", "current": "HK-01", "nodes": ["HK-01", "JP-01", "HK-01", " "] },
            { "name": "EmptyGroup", "kind": "manual", "nodes": [" "] },
            { "name": "Streaming", "kind": "manual", "current": "HK-01", "nodes": ["HK-01", "US-01"] }
          ],
          "updatedAtMs": 1733746699000
        }
        """#.utf8)
        let saved = try store.writeShortcutsIndexJSON(rawJSON)
        precondition(saved.profiles.map(\.id) == ["p1", "__custom__"])
        precondition(saved.groups.map(\.name) == ["Proxy", "Streaming"])
        precondition(saved.groups[0].nodes == ["HK-01", "JP-01"])

        let loaded = store.readShortcutsIndex()
        precondition(loaded == saved)

        let hkProxyId = ShortcutsIndex.encodeNodeId(group: "Proxy", node: "HK-01")
        let hkStreamId = ShortcutsIndex.encodeNodeId(group: "Streaming", node: "HK-01")
        precondition(hkProxyId != hkStreamId)
        let decoded = ShortcutsIndex.decodeNodeId(hkStreamId)
        precondition(decoded?.group == "Streaming" && decoded?.node == "HK-01")

        let refs = saved.nodeRefs(forIdentifiers: [hkStreamId, "JP-01"])
        precondition(refs.count == 2)
        precondition(refs[0].group == "Streaming" && refs[0].name == "HK-01")
        precondition(refs[1].group == "Proxy" && refs[1].name == "JP-01")

        // Unsanitized indexes with duplicate entries or separator collisions must never trap.
        let duplicateIndex = ShortcutsIndex(
            groups: [
                .init(name: "Proxy", nodes: ["HK-01", "HK-01"]),
                .init(name: "Proxy", nodes: ["HK-01"]),
            ]
        )
        let deduped = duplicateIndex.nodeRefs(forIdentifiers: [hkProxyId])
        precondition(deduped.count == 1 && deduped[0].group == "Proxy" && deduped[0].name == "HK-01")
        print("ok: AppGroupStore persists, sanitizes, and queries shortcuts-index.json")
    }

    #if os(macOS)
    private static func verifyOfflineResourceRetention() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let staged = root.appendingPathComponent("staged", isDirectory: true)
        let store = AppGroupStore(rootURL: root.appendingPathComponent("group"), groupId: "test")
        let installer = ResourcesInstaller(store: store)
        try FileManager.default.createDirectory(at: staged, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: store.rootURL, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try Data(repeating: 7, count: 128 * 1024).write(to: staged.appendingPathComponent("Country.mmdb"))
        func save(_ port: Int, makeActive: Bool = true) throws -> String {
            try Data("mixed-port: \(port)\n".utf8).write(to: staged.appendingPathComponent("config.yaml"))
            return try installer.prepare(version: "profile", engines: [.rust], stagedDir: staged,
                                         appVersion: "smoke", makeActive: makeActive).version
        }
        func versions() throws -> Set<String> {
            Set(try FileManager.default.contentsOfDirectory(atPath: store.versionsURL.path))
        }
        let starting = try save(17890)
        var current = starting
        var previous = starting
        do {
            let (_, _, lease) = try store.acquireResources(nil, expectedEngine: "rust")
            try withExtendedLifetime(lease) {
                for port in 17891...17910 {
                    previous = current
                    current = try save(port)
                }
                let retained = try versions()
                guard retained == [starting, previous, current] else {
                    throw NSError(domain: "VPNManagerSmoke", code: 1, userInfo: [
                        NSLocalizedDescriptionKey: "Expected three versions while starting, found \(retained.count)",
                    ])
                }
                _ = try store.validatedResources(starting, expectedEngine: "rust")
            }
        }
        let unchanged = try save(17910)
        let offline = try versions()
        precondition(unchanged == current && offline == [previous, current])
        let candidate = try save(17911, makeActive: false)
        let active = try installer.activeVersion()
        let pending = try versions()
        precondition(active == current && pending == [previous, current, candidate])
        print("ok: macOS offline saves retain 3 versions while starting and 2 after the lease closes")
    }
    #endif
}
