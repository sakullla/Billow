import AppIntents
import Foundation

// Headless Rust intent execution entry points linked from libapp.a on iOS.
// Declared in global C namespace so Swift resolves them without a bridging header.
@_silgen_name("billow_ios_intent_execute")
private func billowIOSIntentExecute(_ request: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?

@_silgen_name("billow_ios_intent_free")
private func billowIOSIntentFree(_ pointer: UnsafeMutablePointer<CChar>?)

@available(iOS 16.0, *)
private struct BillowIntentResponse: Decodable {
    struct Payload: Decodable {
        var message: String?
        var needsReload: Bool?
        var needsReconnect: Bool?
        var version: String?
    }

    struct Failure: Decodable {
        var code: Int?
        var message: String?
        var domain: String?
    }

    var ok: Bool
    var data: Payload?
    var error: Failure?
}

@available(iOS 16.0, *)
private enum BillowIntentBridge {
    /// Invokes `billow_ios_intent_execute` off the Swift cooperative thread pool
    /// so any nested `billow_mobile_request` callbacks from Rust cannot starve
    /// Swift Concurrency tasks.
    static func execute(_ request: [String: Any]) async throws -> BillowIntentResponse.Payload {
        let requestData: Data
        do {
            requestData = try JSONSerialization.data(withJSONObject: request)
        } catch {
            throw BillowVPNError.make(.configurationMissing, "Failed to encode intent request", underlying: error)
        }
        guard let requestJSON = String(data: requestData, encoding: .utf8) else {
            throw BillowVPNError.make(.configurationMissing, "Intent request is not valid UTF-8")
        }

        let replyJSON: String = try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let rawPointer = requestJSON.withCString { cString in
                    billowIOSIntentExecute(cString)
                }
                guard let rawPointer else {
                    continuation.resume(throwing: BillowVPNError.make(
                        .providerFailed,
                        "Billow intent bridge returned no response"
                    ))
                    return
                }
                defer { billowIOSIntentFree(rawPointer) }
                continuation.resume(returning: String(cString: rawPointer))
            }
        }

        guard let replyData = replyJSON.data(using: .utf8),
              let response = try? JSONDecoder().decode(BillowIntentResponse.self, from: replyData) else {
            throw BillowVPNError.make(.providerFailed, "Billow intent bridge returned invalid JSON")
        }

        guard response.ok else {
            let domain = response.error?.domain.flatMap { $0.isEmpty ? nil : $0 } ?? BillowVPNError.domain
            let code = response.error?.code ?? BillowVPNError.Code.providerFailed.rawValue
            let message = response.error?.message.flatMap { $0.isEmpty ? nil : $0 } ?? "Billow intent failed"
            throw NSError(domain: domain, code: code, userInfo: [NSLocalizedDescriptionKey: message])
        }

        let payload = response.data ?? BillowIntentResponse.Payload()
        let manager = BillowVPNManager.shared
        let engine = manager.selected()
        if payload.needsReconnect == true {
            let version: String
            if let explicit = payload.version, !explicit.isEmpty {
                version = explicit
            } else {
                guard let store = AppGroupStore(groupId: manager.appGroupId) else {
                    throw BillowVPNError.make(.resourceInvalid, "App Group unavailable (entitlement missing?)")
                }
                version = try store.activeVersion()
            }
            if try await manager.isConnected(engine: engine) {
                try await manager.disconnect()
            }
            try await manager.connect(engine: engine, requestedVersion: version)
        } else if payload.needsReload == true, try await manager.isConnected(engine: engine) {
            try await manager.reload(engine: engine)
        }
        return payload
    }

    static func shortcutsIndex() -> ShortcutsIndex {
        AppGroupStore(groupId: BillowVPNManager.shared.appGroupId)?.readShortcutsIndex() ?? ShortcutsIndex()
    }
}

@available(iOS 16.0, *)
enum BillowModeAppEnum: String, AppEnum {
    case rule
    case global
    case direct

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Outbound Mode"

    static let caseDisplayRepresentations: [BillowModeAppEnum: DisplayRepresentation] = [
        .rule: "Rule",
        .global: "Global",
        .direct: "Direct",
    ]

    var displayName: String {
        switch self {
        case .rule: return "Rule"
        case .global: return "Global"
        case .direct: return "Direct"
        }
    }
}

@available(iOS 16.0, *)
struct BillowProfileEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Billow Profile"
    static let defaultQuery = BillowProfileQuery()

    let id: String
    let name: String

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(name)")
    }
}

@available(iOS 16.0, *)
struct BillowProfileQuery: EntityStringQuery {
    func entities(for identifiers: [String]) async throws -> [BillowProfileEntity] {
        let wanted = Set(identifiers)
        return BillowIntentBridge.shortcutsIndex().profiles
            .filter { wanted.contains($0.id) }
            .map { BillowProfileEntity(id: $0.id, name: $0.name) }
    }

    func entities(matching string: String) async throws -> [BillowProfileEntity] {
        let needle = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let profiles = BillowIntentBridge.shortcutsIndex().profiles
        if needle.isEmpty {
            return profiles.map { BillowProfileEntity(id: $0.id, name: $0.name) }
        }
        return profiles
            .filter {
                $0.name.localizedCaseInsensitiveContains(needle)
                    || $0.id.localizedCaseInsensitiveContains(needle)
            }
            .map { BillowProfileEntity(id: $0.id, name: $0.name) }
    }

    func suggestedEntities() async throws -> [BillowProfileEntity] {
        BillowIntentBridge.shortcutsIndex().profiles
            .map { BillowProfileEntity(id: $0.id, name: $0.name) }
    }
}

@available(iOS 16.0, *)
struct BillowProxyGroupEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Billow Proxy Group"
    static let defaultQuery = BillowProxyGroupQuery()

    let id: String
    let name: String

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(name)")
    }
}

@available(iOS 16.0, *)
struct BillowProxyGroupQuery: EntityStringQuery {
    func entities(for identifiers: [String]) async throws -> [BillowProxyGroupEntity] {
        let wanted = Set(identifiers)
        return BillowIntentBridge.shortcutsIndex().groups
            .filter { wanted.contains($0.name) }
            .map { BillowProxyGroupEntity(id: $0.name, name: $0.name) }
    }

    func entities(matching string: String) async throws -> [BillowProxyGroupEntity] {
        let needle = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let groups = BillowIntentBridge.shortcutsIndex().groups
        if needle.isEmpty {
            return groups.map { BillowProxyGroupEntity(id: $0.name, name: $0.name) }
        }
        return groups
            .filter { $0.name.localizedCaseInsensitiveContains(needle) }
            .map { BillowProxyGroupEntity(id: $0.name, name: $0.name) }
    }

    func suggestedEntities() async throws -> [BillowProxyGroupEntity] {
        BillowIntentBridge.shortcutsIndex().groups
            .map { BillowProxyGroupEntity(id: $0.name, name: $0.name) }
    }
}

@available(iOS 16.0, *)
struct BillowProxyNodeEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Billow Proxy Node"
    static let defaultQuery = BillowProxyNodeQuery()

    let id: String
    let group: String
    let name: String

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(name)", subtitle: "\(group)")
    }
}

@available(iOS 16.0, *)
struct BillowProxyNodeQuery: EntityStringQuery {
    func entities(for identifiers: [String]) async throws -> [BillowProxyNodeEntity] {
        BillowIntentBridge.shortcutsIndex().nodeRefs(forIdentifiers: identifiers)
            .map { BillowProxyNodeEntity(id: $0.id, group: $0.group, name: $0.name) }
    }

    func entities(matching string: String) async throws -> [BillowProxyNodeEntity] {
        let needle = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let refs = BillowIntentBridge.shortcutsIndex().allNodeRefs()
        if needle.isEmpty {
            return refs.map { BillowProxyNodeEntity(id: $0.id, group: $0.group, name: $0.name) }
        }
        return refs
            .filter {
                $0.name.localizedCaseInsensitiveContains(needle)
                    || $0.group.localizedCaseInsensitiveContains(needle)
            }
            .map { BillowProxyNodeEntity(id: $0.id, group: $0.group, name: $0.name) }
    }

    func suggestedEntities() async throws -> [BillowProxyNodeEntity] {
        BillowIntentBridge.shortcutsIndex().allNodeRefs()
            .map { BillowProxyNodeEntity(id: $0.id, group: $0.group, name: $0.name) }
    }
}

/// App Intents surfaced in iOS Shortcuts and Siri. They reuse `BillowVPNManager`
/// and the headless Rust C-ABI bridge so background execution works without
/// opening the app UI.
@available(iOS 16.0, *)
struct ToggleBillowVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle Billow VPN"
    static let description = IntentDescription("Connect or disconnect Billow VPN.")
    static let openAppWhenRun = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let manager = BillowVPNManager.shared
        let engine = manager.selected()
        if try await manager.isConnected(engine: engine) {
            try await manager.disconnect()
            return .result(dialog: "Billow VPN disconnected.")
        } else {
            let installer = ResourcesInstaller()
            let version = try installer.activeVersion()
            try await manager.connect(engine: engine, requestedVersion: version)
            return .result(dialog: "Billow VPN connected.")
        }
    }
}

@available(iOS 16.0, *)
struct ConnectBillowVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Connect Billow VPN"
    static let description = IntentDescription("Start the Billow Packet Tunnel.")
    static let openAppWhenRun = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let manager = BillowVPNManager.shared
        let engine = manager.selected()
        if try await manager.isConnected(engine: engine) {
            return .result(dialog: "Billow VPN is already connected.")
        }
        let installer = ResourcesInstaller()
        let version = try installer.activeVersion()
        try await manager.connect(engine: engine, requestedVersion: version)
        return .result(dialog: "Billow VPN connected.")
    }
}

@available(iOS 16.0, *)
struct DisconnectBillowVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Disconnect Billow VPN"
    static let description = IntentDescription("Stop any active Billow Packet Tunnel.")
    static let openAppWhenRun = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await BillowVPNManager.shared.disconnect()
        return .result(dialog: "Billow VPN disconnected.")
    }
}

@available(iOS 16.0, *)
struct BillowVPNStatusIntent: AppIntent {
    static let title: LocalizedStringResource = "Get Billow VPN Status"
    static let description = IntentDescription("Check whether Billow VPN is connected.")
    static let openAppWhenRun = false

    func perform() async throws -> some IntentResult & ReturnsValue<Bool> & ProvidesDialog {
        let manager = BillowVPNManager.shared
        let engine = manager.selected()
        let connected = try await manager.isConnected(engine: engine)
        let message = connected
            ? IntentDialog("Billow VPN is connected.")
            : IntentDialog("Billow VPN is disconnected.")
        return .result(value: connected, dialog: message)
    }
}

@available(iOS 16.0, *)
struct SetBillowModeIntent: AppIntent {
    static let title: LocalizedStringResource = "Set Billow Mode"
    static let description = IntentDescription("Switch Billow outbound mode between Rule, Global, and Direct.")
    static let openAppWhenRun = false

    @Parameter(title: "Mode")
    var mode: BillowModeAppEnum

    static var parameterSummary: some ParameterSummary {
        Summary("Set Billow mode to \(\.$mode)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let payload = try await BillowIntentBridge.execute([
            "action": "setMode",
            "mode": mode.rawValue,
        ])
        let message = payload.message ?? "Billow mode set to \(mode.displayName)."
        return .result(dialog: IntentDialog("\(message)"))
    }
}

@available(iOS 16.0, *)
struct SwitchBillowProfileIntent: AppIntent {
    static let title: LocalizedStringResource = "Switch Billow Profile"
    static let description = IntentDescription("Switch the active Billow profile in the background.")
    static let openAppWhenRun = false

    @Parameter(title: "Profile")
    var profile: BillowProfileEntity

    static var parameterSummary: some ParameterSummary {
        Summary("Switch Billow to \(\.$profile)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let payload = try await BillowIntentBridge.execute([
            "action": "switchProfile",
            "profileId": profile.id,
            "profileName": profile.name,
        ])
        let message = payload.message ?? "Switched Billow profile to \(profile.name)."
        return .result(dialog: IntentDialog("\(message)"))
    }
}

@available(iOS 16.0, *)
struct SelectBillowNodeIntent: AppIntent {
    static let title: LocalizedStringResource = "Select Billow Node"
    static let description = IntentDescription("Select a proxy node in a Billow proxy group in the background.")
    static let openAppWhenRun = false

    @Parameter(title: "Group")
    var group: BillowProxyGroupEntity

    @Parameter(title: "Node")
    var node: BillowProxyNodeEntity

    static var parameterSummary: some ParameterSummary {
        Summary("Select \(\.$node) in \(\.$group)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let payload = try await BillowIntentBridge.execute([
            "action": "selectNode",
            "group": group.name,
            "node": node.name,
        ])
        let message = payload.message ?? "Selected \(node.name) in \(group.name)."
        return .result(dialog: IntentDialog("\(message)"))
    }
}

@available(iOS 16.0, *)
struct BillowShortcutsProvider: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ToggleBillowVPNIntent(),
            phrases: [
                "Toggle \(.applicationName)",
                "Toggle \(.applicationName) VPN",
            ]
        )
        AppShortcut(
            intent: ConnectBillowVPNIntent(),
            phrases: [
                "Connect \(.applicationName)",
                "Start \(.applicationName) VPN",
            ]
        )
        AppShortcut(
            intent: DisconnectBillowVPNIntent(),
            phrases: [
                "Disconnect \(.applicationName)",
                "Stop \(.applicationName) VPN",
            ]
        )
        AppShortcut(
            intent: BillowVPNStatusIntent(),
            phrases: [
                "Check \(.applicationName) status",
            ]
        )
        AppShortcut(
            intent: SetBillowModeIntent(),
            phrases: [
                "Set \(.applicationName) mode to \(\.$mode)",
                "Switch \(.applicationName) to \(\.$mode) mode",
            ]
        )
    }
}
