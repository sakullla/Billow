import Foundation
import NetworkExtension

/// Compiled into billow_iOS and called by the Tauri commands in
/// `src-tauri/src/ios_vpn.rs` through `BillowMobileBridge.swift`.
enum BillowMobileEntry {
    struct EngineState: Codable {
        var engine: String
        var installed: Bool
        var connected: Bool
        var version: String?
        var engineVersion: String?
        var resourceDir: String?
        var startedAtMs: UInt64?
        var residentBytes: UInt64?
        var controllerPort: UInt16?
        var inBytes: UInt64?
        var outBytes: UInt64?
        var lastError: String?
    }

    static func activeVersion(groupId: String = BillowVPNManager.shared.appGroupId) -> String? {
        (try? AppGroupStore(groupId: groupId)?.activeVersion()) ?? nil
    }

    static func engineStates(loadSessions: () async throws -> [BillowVPNManager.Engine: NEVPNConnection]
                             = BillowVPNManager.shared.providerSessionSnapshot) async throws -> [EngineState] {
        let manager = BillowVPNManager.shared
        let sessions = try await loadSessions()
        let store = AppGroupStore(groupId: manager.appGroupId)
        var states: [EngineState] = []
        for engine in BillowVPNManager.Engine.allCases {
            // Packaging presence and runtime state are different facts: an
            // extension that is installed but not started answers no status.
            let bundle = manager.extensionBundle(engine)
            let installed = bundle != nil
            let connection = installed ? sessions[engine] : nil
            let status = try await manager.status(connection: connection)
            let connected = status != nil
            let active = connected ? status?.version : (installed ? try? store?.activeVersion() : nil)
            let directory = active.flatMap { store?.versionURL($0) }
            let reportedVersion = status?.embeddedVersion?.replacingOccurrences(of: "^billow-rust +", with: "", options: .regularExpression)
            states.append(EngineState(
                engine: engine.rawValue,
                installed: installed,
                connected: connected,
                version: installed ? active : nil,
                engineVersion: reportedVersion ?? (bundle?.object(forInfoDictionaryKey: "BillowKernelVersion") as? String),
                resourceDir: installed ? directory?.path : nil,
                startedAtMs: status?.startedAt.map { UInt64($0.timeIntervalSince1970 * 1000) },
                residentBytes: status?.stats?.residentBytes, controllerPort: status?.stats?.controllerPort,
                inBytes: status?.stats?.inBytes, outBytes: status?.stats?.outBytes,
                lastError: status != nil ? status?.lastError : (installed ? manager.describeLastError(engine: engine) : nil)
            ))
        }
        return states
    }
}
