import Foundation
import NetworkExtension

/// Host entry point for the iOS dual-tunnel feature. T6/T7 call this from the
/// Rust side (commands suggested in tool/ios/README.md); it is deliberately
/// free of UI code.
///
/// Two NETunnelProviderManager configurations coexist, one per extension
/// bundle id. The active one is stored in the shared defaults/App Group so the
/// UI can show the selected engine and Tauri can mirror it.
final class BillowVPNManager {
    static let shared = BillowVPNManager()

    enum Engine: String, CaseIterable {
        case mihomo
        case rust

        var bundleId: String { "\(Bundle.main.bundleIdentifier ?? "app.billow.client").\(rawValue)" }
        /// Directory name under the host's PlugIns (xcodegen PRODUCT_NAME).
        var bundleName: String { self == .mihomo ? "BillowMihomo" : "BillowRust" }
        var displayName: String { self == .mihomo ? "Mihomo" : "Rust" }

        static func matching(_ configuration: NEVPNProtocol?) -> Engine? {
            guard let identifier = (configuration as? NETunnelProviderProtocol)?.providerBundleIdentifier else {
                return nil
            }
            return allCases.first { $0.bundleId == identifier }
        }
    }

    enum SelectedEngineKey {
        static let appGroup = "selectedEngine"
    }

    private enum OnDemandKey {
        static let enabled = "onDemandEnabled"
        static let trustedSsids = "onDemandTrustedSsids"
    }

    struct OnDemandConfiguration: Equatable {
        var enabled: Bool
        var trustedSsids: [String]
    }

    private enum KillSwitchKey {
        static let enabled = "killSwitchEnabled"
        static let allowLan = "killSwitchAllowLan"
    }

    /// Device-local Kill Switch (R5). While enabled, every Billow Packet
    /// Tunnel configuration routes all networks through the tunnel, so the
    /// system blocks traffic when the tunnel fails until the user disconnects.
    struct KillSwitchConfiguration: Equatable {
        var enabled: Bool
        /// Keep LAN reachable outside the tunnel while blocking.
        var allowLan: Bool
    }

    private let groupId: String
    private let log = BillowLog("host")
    private let onDemandLock = NSLock()
    private var cachedOnDemand: OnDemandConfiguration?
    private let killSwitchLock = NSLock()
    private var cachedKillSwitch: KillSwitchConfiguration?

    init(groupId: String = BillowEngineIdentity.defaultAppGroup) {
        self.groupId = groupId
    }

    var appGroupId: String { groupId }

    // MARK: - Packaging

    /// Whether the appex ships in this build. `manager.status(of:)` only proves
    /// that an extension answered, so a not-yet-started or failing extension
    /// must not be reported as missing.
    func extensionBundle(_ engine: Engine) -> Bundle? {
        guard let plugins = Bundle.main.builtInPlugInsURL,
              let bundle = Bundle(url: plugins.appendingPathComponent("\(engine.bundleName).appex")),
              bundle.bundleIdentifier == engine.bundleId else { return nil }
        return bundle
    }

    func isInstalled(_ engine: Engine) -> Bool { extensionBundle(engine) != nil }

    // MARK: - Configuration management

    private func loadManagers() async throws -> [NETunnelProviderManager] {
        try await Self.readPreferences(NETunnelProviderManager.loadAllFromPreferences)
    }

    static func readPreferences(
        _ load: (@escaping @Sendable ([NETunnelProviderManager]?, Error?) -> Void) -> Void
    ) async throws -> [NETunnelProviderManager] {
        try await Self.awaitResponse("VPN preferences", timeout: .seconds(10)) { reply in
            load { managers, error in
                if let error {
                    reply(.failure(error))
                } else {
                    // NetworkExtension returns nil without error when the app has no saved VPN.
                    reply(.success(managers ?? []))
                }
            }
        }
    }

    private func existingManager(for engine: Engine) async throws -> NETunnelProviderManager? {
        let managers = try await loadManagers()
        #if os(iOS)
        let matches = managers.filter { Engine.matching($0.protocolConfiguration) == engine }
        return Self.preferredIOSSession(matches) { $0.connection.status }
        #else
        return managers.first { Engine.matching($0.protocolConfiguration) == engine }
        #endif
    }

    private func makeManager(for engine: Engine) -> NETunnelProviderManager {
        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = engine.bundleId
        proto.serverAddress = "Billow"
        _ = Self.updateKillSwitch(savedKillSwitchPreference(), on: proto)
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Billow \(engine.displayName)"
        manager.isEnabled = true
        return manager
    }

    func manager(for engine: Engine) async throws -> NETunnelProviderManager {
        if let existing = try await existingManager(for: engine) {
            return existing
        }
        let manager = makeManager(for: engine)
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        return manager
    }

    /// Writes canonical tuning override keys into `NETunnelProviderProtocol.providerConfiguration`
    /// and clears stale keys whenever a field is omitted.
    static func applyTuning(_ tuning: TunnelTuningOverrides, to configuration: inout [String: Any]) {
        for key in ProviderSupport.TuningKey.allKeys {
            configuration.removeValue(forKey: key)
        }
        if let routes = tuning.routeExcludeAddress {
            configuration[ProviderSupport.TuningKey.routeExcludeAddress] =
                TunnelNetworkTuning.normalizeRouteExcludes(routes)
        }
        if tuning.hasMTU {
            if let rawMTU = tuning.mtu {
                if let valid = TunnelNetworkTuning.normalizeMTU(rawMTU) {
                    configuration[ProviderSupport.TuningKey.mtu] = valid
                }
            } else {
                // Preserve explicit mtu: 0 reset to platform default (9000).
                configuration[ProviderSupport.TuningKey.mtu] = 0
            }
        }
        if tuning.hasDnsHijack, let entries = tuning.dnsHijack {
            configuration[ProviderSupport.TuningKey.dnsHijack] =
                TunnelNetworkTuning.normalizeDnsHijack(entries)
        }
    }

    /// Persists non-empty tuning overrides onto `proto.providerConfiguration`
    /// and returns whether any tuning key changed. Empty overrides (e.g. a
    /// plain reload without tuning arguments) preserve existing preferences.
    static func updateTuning(_ tuning: TunnelTuningOverrides,
                             on proto: NETunnelProviderProtocol) -> Bool {
        guard !tuning.isEmpty else { return false }
        let previous = proto.providerConfiguration ?? [:]
        var next = previous
        applyTuning(tuning, to: &next)
        var prevSubset: [String: Any] = [:]
        var nextSubset: [String: Any] = [:]
        for key in ProviderSupport.TuningKey.allKeys {
            if let value = previous[key] { prevSubset[key] = value }
            if let value = next[key] { nextSubset[key] = value }
        }
        guard !NSDictionary(dictionary: prevSubset).isEqual(to: nextSubset) else {
            return false
        }
        proto.providerConfiguration = next
        return true
    }

    /// Builds `startTunnel(options:)` / `startVPNTunnel(options:)` dictionary
    /// carrying an optional resource version and any explicit tuning overrides.
    static func startTunnelOptions(requestedVersion: String?,
                                   tuning: TunnelTuningOverrides) -> [String: NSObject]? {
        var options: [String: NSObject] = [:]
        if let requestedVersion {
            options[AppGroupLayout.versionKey] = requestedVersion as NSString
        }
        if let routes = tuning.routeExcludeAddress {
            options[ProviderSupport.TuningKey.routeExcludeAddress] =
                TunnelNetworkTuning.normalizeRouteExcludes(routes) as NSArray
        }
        if tuning.hasMTU {
            if let rawMTU = tuning.mtu {
                if let valid = TunnelNetworkTuning.normalizeMTU(rawMTU) {
                    options[ProviderSupport.TuningKey.mtu] = NSNumber(value: valid)
                }
            } else {
                options[ProviderSupport.TuningKey.mtu] = NSNumber(value: 0)
            }
        }
        if tuning.hasDnsHijack, let entries = tuning.dnsHijack {
            options[ProviderSupport.TuningKey.dnsHijack] =
                TunnelNetworkTuning.normalizeDnsHijack(entries) as NSArray
        }
        return options.isEmpty ? nil : options
    }

    /// Builds the JSON payload sent via `NETunnelProviderSession.sendProviderMessage`.
    static func providerMessagePayload(_ command: ProviderCommand,
                                       tuning: TunnelTuningOverrides = TunnelTuningOverrides()) -> [String: Any] {
        var payload: [String: Any] = [ProviderMessageKey.command: command.rawValue]
        if let routes = tuning.routeExcludeAddress {
            payload[ProviderSupport.TuningKey.routeExcludeAddress] =
                TunnelNetworkTuning.normalizeRouteExcludes(routes)
        }
        if tuning.hasMTU {
            if let rawMTU = tuning.mtu {
                if let valid = TunnelNetworkTuning.normalizeMTU(rawMTU) {
                    payload[ProviderSupport.TuningKey.mtu] = valid
                }
            } else {
                payload[ProviderSupport.TuningKey.mtu] = 0
            }
        }
        if tuning.hasDnsHijack, let entries = tuning.dnsHijack {
            payload[ProviderSupport.TuningKey.dnsHijack] =
                TunnelNetworkTuning.normalizeDnsHijack(entries)
        }
        return payload
    }

    /// Creates/updates the stored resources and starts the selected extension.
    /// `requestedVersion` names the App Group version prepared by
    /// ResourcesInstaller; the extension validates it again.
    func connect(engine: Engine,
                 requestedVersion: String,
                 tuning: TunnelTuningOverrides = TunnelTuningOverrides()) async throws {
        let manager = try await manager(for: engine)
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
            throw BillowVPNError.make(.configurationMissing, "protocol lost")
        }
        var config = proto.providerConfiguration ?? [:]
        config[AppGroupLayout.groupKey] = groupId
        config[AppGroupLayout.versionKey] = requestedVersion
        config[AppGroupLayout.extensionKey] = engine.bundleId
        Self.applyTuning(tuning, to: &config)
        proto.providerConfiguration = config
        // A manager saved before the Kill Switch changed must follow it on the
        // next start; the flags only take effect when a tunnel starts.
        _ = Self.updateKillSwitch(savedKillSwitchPreference(), on: proto)
        manager.protocolConfiguration = proto
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        try Task.checkCancellation()
        setSelected(engine)
        let connection = manager.connection
        #if os(macOS)
        guard let session = connection as? NETunnelProviderSession else {
            throw BillowVPNError.make(.configurationMissing, "Missing provider session")
        }
        // Only a host-initiated start pins a specific candidate. System
        // starts use the last active resources, even if preferences are older.
        try session.startTunnel(options: Self.startTunnelOptions(requestedVersion: requestedVersion, tuning: tuning))
        #else
        if let options = Self.startTunnelOptions(requestedVersion: nil, tuning: tuning) {
            try connection.startVPNTunnel(options: options)
        } else {
            try connection.startVPNTunnel()
        }
        #endif
        do {
            let deadline = DispatchTime.now() + 30
            var sawActivity = false
            while DispatchTime.now() < deadline {
                let state = connection.status
                if state == .connected {
                    guard let live = try await status(connection: connection), live.version == requestedVersion else {
                        throw BillowVPNError.make(.engineStartFailed, "The provider did not activate \(requestedVersion)")
                    }
                    #if os(iOS)
                    let saved = savedOnDemandPreference()
                    if saved.enabled, !saved.trustedSsids.isEmpty,
                       Self.updateOnDemand(enabled: true, trustedSsids: saved.trustedSsids, on: manager) {
                        try await manager.saveToPreferences()
                    }
                    #endif
                    return
                }
                if state == .invalid || (state == .disconnected && sawActivity) { break }
                if state != .disconnected { sawActivity = true }
                try await Task.sleep(nanoseconds: 250_000_000)
            }
            let detail = describeLastError(engine: engine) ?? "VPN did not connect (status \(connection.status.rawValue))"
            throw BillowVPNError.make(.engineStartFailed, detail)
        } catch {
            // A start accepted by the OS can complete after a failed check. Stop
            // that same session before reporting the failure to any caller.
            #if os(iOS)
            if Self.disableOnDemand(on: manager) {
                try? await manager.saveToPreferences()
            }
            #endif
            try await stop(connection)
            throw error
        }
    }

    func disconnect() async throws {
        let managers = try await loadManagers()
        #if os(macOS)
        // Clear the saved trigger even when the extension already stopped.
        for manager in managers where Engine.matching(manager.protocolConfiguration) == .rust {
            try await saveRecovery(false, on: manager)
        }
        #elseif os(iOS)
        // Disable On-Demand before stopping so iOS does not immediately
        // re-establish the tunnel after an explicit user disconnect.
        for manager in managers where Engine.matching(manager.protocolConfiguration) != nil {
            if Self.disableOnDemand(on: manager) {
                try await manager.saveToPreferences()
            }
        }
        #endif
        for manager in managers where manager.connection.status != .invalid && manager.connection.status != .disconnected {
            guard Engine.matching(manager.protocolConfiguration) != nil else { continue }
            try await stop(manager.connection)
        }
    }

    static func normalizedTrustedSsids(_ ssids: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for raw in ssids {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, seen.insert(trimmed).inserted else { continue }
            result.append(trimmed)
        }
        return result
    }

    /// Configures native `NEOnDemandRule` trusted-Wi-Fi automation on a manager:
    /// disconnect on trusted Wi-Fi SSIDs, connect on all other networks.
    static func updateOnDemand(enabled: Bool, trustedSsids: [String],
                               on manager: NETunnelProviderManager) -> Bool {
        let ssids = normalizedTrustedSsids(trustedSsids)
        if enabled, !ssids.isEmpty {
            if manager.isEnabled, manager.isOnDemandEnabled, let rules = manager.onDemandRules, rules.count == 2,
               let disconnectRule = rules[0] as? NEOnDemandRuleDisconnect,
               disconnectRule.interfaceTypeMatch == .wiFi,
               disconnectRule.ssidMatch == ssids,
               disconnectRule.dnsSearchDomainMatch == nil,
               disconnectRule.dnsServerAddressMatch == nil,
               disconnectRule.probeURL == nil,
               let connectRule = rules[1] as? NEOnDemandRuleConnect,
               connectRule.interfaceTypeMatch == .any,
               connectRule.dnsSearchDomainMatch == nil,
               connectRule.dnsServerAddressMatch == nil,
               connectRule.ssidMatch == nil,
               connectRule.probeURL == nil {
                return false
            }
            let disconnectRule = NEOnDemandRuleDisconnect()
            disconnectRule.interfaceTypeMatch = .wiFi
            disconnectRule.ssidMatch = ssids
            let connectRule = NEOnDemandRuleConnect()
            connectRule.interfaceTypeMatch = .any
            manager.onDemandRules = [disconnectRule, connectRule]
            manager.isOnDemandEnabled = true
            manager.isEnabled = true
            return true
        }
        guard manager.isOnDemandEnabled || !(manager.onDemandRules?.isEmpty ?? true) else {
            return false
        }
        manager.isOnDemandEnabled = false
        manager.onDemandRules = nil
        return true
    }

    /// Pauses On-Demand without clearing the user's saved trusted-Wi-Fi intent
    /// so an explicit manual disconnect does not auto-reconnect immediately.
    static func disableOnDemand(on manager: NETunnelProviderManager) -> Bool {
        guard manager.isOnDemandEnabled else { return false }
        manager.isOnDemandEnabled = false
        return true
    }

    #if os(iOS)
    @discardableResult
    func setOnDemand(enabled: Bool, trustedSsids: [String], engine: Engine? = nil) async throws -> OnDemandConfiguration {
        let normalized = Self.normalizedTrustedSsids(trustedSsids)
        let active = enabled && !normalized.isEmpty
        let config = OnDemandConfiguration(enabled: active, trustedSsids: active ? normalized : [])

        let managers = try await loadManagers()
        if active {
            let targetEngine = engine ?? selected()
            let matching = managers.filter { Engine.matching($0.protocolConfiguration) == targetEngine }
            let existingTarget = Self.preferredIOSSession(matching) { $0.connection.status }

            // Clear On-Demand on every other Billow manager, including stale
            // duplicate profiles for the same engine.
            for other in managers where other !== existingTarget && Engine.matching(other.protocolConfiguration) != nil {
                if Self.updateOnDemand(enabled: false, trustedSsids: [], on: other) {
                    try await other.saveToPreferences()
                }
            }

            if let target = existingTarget {
                if Self.updateOnDemand(enabled: true, trustedSsids: normalized, on: target) {
                    try await target.saveToPreferences()
                }
            } else {
                // Fresh install: apply On-Demand rules before the single saveToPreferences()
                // to avoid back-to-back saves without loadFromPreferences().
                let fresh = makeManager(for: targetEngine)
                _ = Self.updateOnDemand(enabled: true, trustedSsids: normalized, on: fresh)
                try await fresh.saveToPreferences()
                try await fresh.loadFromPreferences()
            }
        } else {
            for manager in managers where Engine.matching(manager.protocolConfiguration) != nil {
                if Self.updateOnDemand(enabled: false, trustedSsids: [], on: manager) {
                    try await manager.saveToPreferences()
                }
            }
        }

        // Persist local preference only after NetworkExtension preferences succeed.
        saveOnDemandPreference(config)
        return config
    }

    private func saveOnDemandPreference(_ config: OnDemandConfiguration) {
        onDemandLock.lock()
        cachedOnDemand = config
        onDemandLock.unlock()
        if let defaults = UserDefaults(suiteName: groupId) {
            defaults.set(config.enabled, forKey: OnDemandKey.enabled)
            defaults.set(config.trustedSsids, forKey: OnDemandKey.trustedSsids)
        }
    }

    private func savedOnDemandPreference() -> OnDemandConfiguration {
        onDemandLock.lock()
        let cached = cachedOnDemand
        onDemandLock.unlock()
        if let cached {
            return cached
        }
        guard let defaults = UserDefaults(suiteName: groupId) else {
            return OnDemandConfiguration(enabled: false, trustedSsids: [])
        }
        let enabled = defaults.bool(forKey: OnDemandKey.enabled)
        let ssids = Self.normalizedTrustedSsids(defaults.stringArray(forKey: OnDemandKey.trustedSsids) ?? [])
        return OnDemandConfiguration(enabled: enabled && !ssids.isEmpty, trustedSsids: enabled ? ssids : [])
    }
    #endif

    // MARK: - Kill Switch (R5)

    /// Applies the Kill Switch flags to one tunnel protocol. Returns whether
    /// anything changed so callers save preferences only when needed. Turning
    /// it off restores the system defaults (both flags false).
    static func updateKillSwitch(_ config: KillSwitchConfiguration, on proto: NEVPNProtocol) -> Bool {
        let includeAll = config.enabled
        let excludeLocal = config.enabled && config.allowLan
        guard proto.includeAllNetworks != includeAll || proto.excludeLocalNetworks != excludeLocal else {
            return false
        }
        proto.includeAllNetworks = includeAll
        proto.excludeLocalNetworks = excludeLocal
        return true
    }

    /// Sets or restores `includeAllNetworks` / `excludeLocalNetworks` on every
    /// Billow manager and stores the device-local preference, so a manager
    /// created later starts with the same protection. A running tunnel picks
    /// the change up on its next start.
    @discardableResult
    func setKillSwitch(enabled: Bool, allowLan: Bool) async throws -> KillSwitchConfiguration {
        let config = KillSwitchConfiguration(enabled: enabled, allowLan: enabled && allowLan)
        let managers = try await loadManagers()
        for manager in managers where Engine.matching(manager.protocolConfiguration) != nil {
            guard let proto = manager.protocolConfiguration else { continue }
            if Self.updateKillSwitch(config, on: proto) {
                manager.protocolConfiguration = proto
                try await manager.saveToPreferences()
            }
        }
        // Persist only after NetworkExtension accepted every manager.
        saveKillSwitchPreference(config)
        return config
    }

    func killSwitch() -> KillSwitchConfiguration { savedKillSwitchPreference() }

    private func saveKillSwitchPreference(_ config: KillSwitchConfiguration) {
        killSwitchLock.lock()
        cachedKillSwitch = config
        killSwitchLock.unlock()
        if let defaults = UserDefaults(suiteName: groupId) {
            defaults.set(config.enabled, forKey: KillSwitchKey.enabled)
            defaults.set(config.allowLan, forKey: KillSwitchKey.allowLan)
        }
    }

    private func savedKillSwitchPreference() -> KillSwitchConfiguration {
        killSwitchLock.lock()
        let cached = cachedKillSwitch
        killSwitchLock.unlock()
        if let cached { return cached }
        guard let defaults = UserDefaults(suiteName: groupId) else {
            return KillSwitchConfiguration(enabled: false, allowLan: false)
        }
        let enabled = defaults.bool(forKey: KillSwitchKey.enabled)
        return KillSwitchConfiguration(enabled: enabled,
                                       allowLan: enabled && defaults.bool(forKey: KillSwitchKey.allowLan))
    }

    #if os(macOS)
    func setRecovery(_ enabled: Bool) async throws {
        let managers = try await loadManagers().filter { Engine.matching($0.protocolConfiguration) == .rust }
        if !enabled {
            for manager in managers { try await saveRecovery(false, on: manager) }
            return
        }
        guard let connected = managers.first(where: { $0.connection.status == .connected }) else { return }
        guard let live = try await status(connection: connected.connection),
              let version = live.version, let store = AppGroupStore(groupId: groupId),
              try store.recoveryVersion(from: version, expectedEngine: Engine.rust.rawValue) != nil else {
            throw BillowVPNError.make(.providerFailed, "VPN recovery requires an active resource version")
        }
        for manager in managers where manager !== connected { try await saveRecovery(false, on: manager) }
        try await saveRecovery(true, on: connected)
    }

    private func saveRecovery(_ enabled: Bool, on manager: NETunnelProviderManager) async throws {
        if Self.updateRecovery(enabled, on: manager) { try await manager.saveToPreferences() }
    }

    static func updateRecovery(_ enabled: Bool, on manager: NETunnelProviderManager) -> Bool {
        if enabled {
            if manager.isOnDemandEnabled, let rules = manager.onDemandRules, rules.count == 1,
               rules[0] is NEOnDemandRuleConnect, rules[0].interfaceTypeMatch == .any,
               rules[0].dnsSearchDomainMatch == nil, rules[0].dnsServerAddressMatch == nil,
               rules[0].ssidMatch == nil, rules[0].probeURL == nil {
                return false
            }
            manager.onDemandRules = [NEOnDemandRuleConnect()]
            manager.isOnDemandEnabled = true
        } else {
            guard manager.isOnDemandEnabled || !(manager.onDemandRules?.isEmpty ?? true) else { return false }
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
        }
        return true
    }
    #endif

    /// One preferences read supplies the system connection and live provider
    /// for all engines in this UI sample.
    func providerSessionSnapshot() async throws -> [Engine: NEVPNConnection] {
        let managers = try await loadManagers()
        var connections: [Engine: NEVPNConnection] = [:]
        for engine in Engine.allCases {
            #if os(iOS)
            let matches = managers.filter { Engine.matching($0.protocolConfiguration) == engine }
            connections[engine] = Self.preferredIOSSession(matches) { $0.connection.status }?.connection
            #else
            connections[engine] = managers.first {
                Engine.matching($0.protocolConfiguration) == engine
            }?.connection
            #endif
        }
        return connections
    }

    /// Preferences can contain older managers for the same provider bundle.
    /// Prefer a connected session, then a changing session, over an idle one.
    static func preferredIOSSession<Session>(_ sessions: [Session],
                                             status: (Session) -> NEVPNStatus) -> Session? {
        var selected: Session?
        var highest = -1
        for session in sessions {
            let priority: Int
            switch status(session) {
            case .connected: priority = 3
            case .disconnected: priority = 1
            case .invalid: priority = 0
            default: priority = 2
            }
            if priority > highest {
                selected = session
                highest = priority
            }
        }
        return selected
    }

    func status(of engine: Engine) async throws -> ProviderStatus? {
        #if os(iOS)
        let sessions = try await providerSessionSnapshot()
        return try await status(connection: sessions[engine])
        #else
        let manager = try await existingManager(for: engine)
        return try await status(connection: manager?.connection)
        #endif
    }

    func status(connection: NEVPNConnection?) async throws -> ProviderStatus? {
        guard let connection else { return nil }
        switch connection.status {
        case .invalid, .disconnected: return nil
        case .connected: break
        default:
            throw BillowVPNError.make(.providerFailed, "VPN state is changing (\(connection.status.rawValue))")
        }
        guard let session = connection as? NETunnelProviderSession else {
            throw BillowVPNError.make(.providerFailed, "Missing provider session for connected VPN")
        }
        return try Self.confirmedStatus(try await send(.status, to: session))
    }

    static func confirmedStatus(_ data: Data?) throws -> ProviderStatus {
        guard let live = ProviderSupport.decodeStatus(data), live.running,
              let version = live.version, !version.isEmpty else {
            throw BillowVPNError.make(.providerFailed, "Connected VPN did not confirm its running configuration")
        }
        return live
    }

    func reload(engine: Engine, tuning: TunnelTuningOverrides = TunnelTuningOverrides()) async throws {
        guard let manager = try await existingManager(for: engine), manager.connection.status == .connected,
              let session = manager.connection as? NETunnelProviderSession else {
            throw BillowVPNError.make(.configurationMissing, "no session for \(engine.bundleId)")
        }
        try ProviderCommandReply.check(try await send(.reload, tuning: tuning, to: session))
        if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
           Self.updateTuning(tuning, on: proto) {
            manager.protocolConfiguration = proto
            try await manager.saveToPreferences()
        }
    }

    private func stop(_ connection: NEVPNConnection) async throws {
        connection.stopVPNTunnel()
        try await Self.waitForDisconnect { connection.status }
    }

    static func waitForDisconnect(timeout: DispatchTimeInterval = .seconds(5),
                                  status: () -> NEVPNStatus) async throws {
        let deadline = DispatchTime.now() + timeout
        while true {
            try Task.checkCancellation()
            let state = status()
            if state == .disconnected || state == .invalid { return }
            let now = DispatchTime.now()
            guard now < deadline else {
                throw BillowVPNError.make(.providerFailed, "VPN stop timed out (last status \(state.rawValue)); check the current VPN status")
            }
            try await Task.sleep(nanoseconds: min(250_000_000, deadline.uptimeNanoseconds - now.uptimeNanoseconds))
        }
    }

    /// Explains the last start failure using the provider's own status file.
    func describeLastError(engine: Engine) -> String? {
        guard let status = AppGroupStore(groupId: groupId)?.readStatus(engine: engine.rawValue),
              status.lastError != nil else {
            return nil
        }
        return "\(status.lastError ?? "") (code \(status.errorCode ?? -1))"
    }

    // MARK: - Selection

    func isConnected(engine: Engine) async throws -> Bool {
        #if os(iOS)
        let sessions = try await providerSessionSnapshot()
        return try Self.isIOSConnected(sessions[engine]?.status ?? .disconnected)
        #else
        guard let manager = try await existingManager(for: engine) else { return false }
        return manager.connection.status == .connected
        #endif
    }

    static func isIOSConnected(_ status: NEVPNStatus) throws -> Bool {
        switch status {
        case .connected: return true
        case .disconnected, .invalid: return false
        default: throw BillowVPNError.make(.providerFailed, "VPN state is changing")
        }
    }

    func setSelected(_ engine: Engine) {
        UserDefaults(suiteName: groupId)?.set(engine.rawValue, forKey: SelectedEngineKey.appGroup)
        // The Rust extension reads the selection from the App Group file system
        // (it has no UserDefaults bridge into libapp.a):
        // <AppGroup>/engine.json = {"selected": "rust" | "mihomo"}.
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: groupId
        ) else { return }
        let url = container.appendingPathComponent("engine.json")
        let body: [String: Any] = [
            "selected": engine.rawValue,
            "updatedAt": ISO8601DateFormatter().string(from: Date()),
        ]
        if let data = try? JSONSerialization.data(withJSONObject: body) {
            try? data.write(to: url, options: .atomic)
        }
    }

    func selected() -> Engine {
        if let raw = UserDefaults(suiteName: groupId)?.string(forKey: SelectedEngineKey.appGroup),
           let saved = Engine(rawValue: raw), isInstalled(saved) {
            return saved
        }
        return Engine.allCases.first(where: isInstalled) ?? .mihomo
    }

    // MARK: - Sessions

    private func send(_ command: ProviderCommand,
                      tuning: TunnelTuningOverrides = TunnelTuningOverrides(),
                      to session: NETunnelProviderSession) async throws -> Data? {
        let message = try JSONSerialization.data(
            withJSONObject: Self.providerMessagePayload(command, tuning: tuning)
        )
        let timeout: DispatchTimeInterval = command == .status ? .seconds(5) : .seconds(30)
        return try await Self.awaitResponse("Provider \(command.rawValue)", timeout: timeout) { reply in
            do {
                try session.sendProviderMessage(message) { response in reply(.success(response)) }
            } catch {
                throw BillowVPNError.make(.providerFailed, "sendProviderMessage: \(error)", underlying: error)
            }
        }
    }

    /// Accept the first reply, deadline or cancellation. A late Apple callback
    /// can finish an already closed stream safely.
    static func awaitResponse<Value>(_ operation: String, timeout: DispatchTimeInterval,
                                     request: (@escaping (Result<Value, Error>) -> Void) throws -> Void) async throws -> Value {
        try Task.checkCancellation()
        let replies = AsyncThrowingStream<Value, Error> { continuation in
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
            timer.schedule(deadline: .now() + timeout)
            timer.setEventHandler {
                continuation.finish(throwing: BillowVPNError.make(.providerFailed, "\(operation) timed out; check the current VPN status"))
            }
            continuation.onTermination = { _ in timer.cancel() }
            timer.resume()
            do {
                try request { result in
                    switch result {
                    case .success(let value):
                        continuation.yield(value)
                        continuation.finish()
                    case .failure(let error):
                        continuation.finish(throwing: error)
                    }
                }
            } catch {
                continuation.finish(throwing: error)
            }
        }
        for try await reply in replies { return reply }
        throw CancellationError()
    }
}

// Status encoding/decoding lives on ProviderSupport (Shared/ProviderSupport.swift);
// the host compiles the same file, so it must not be redeclared here. Status
// reading lives on AppGroupStore (Shared/AppGroupStore.swift).
