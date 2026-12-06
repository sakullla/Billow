import Foundation
import NetworkExtension

/// Compiled into billow_iOS and called by the Tauri commands in
/// `src-tauri/src/ios_vpn.rs` through `BillowMobileBridge.swift`.
enum BillowMobileEntry {
    struct EngineState: Codable {
        var engine: String
        var installed: Bool
        var connected: Bool
        var detailsAvailable: Bool
        var version: String?
        var engineVersion: String?
        var resourceDir: String?
        var startedAtMs: UInt64?
        var residentBytes: UInt64?
        var footprintBytes: UInt64?
        var controllerPort: UInt16?
        var inBytes: UInt64?
        var outBytes: UInt64?
        var uploadTotal: UInt64?
        var downloadTotal: UInt64?
        var lastError: String?
    }

    struct ConnectionObservation {
        var connected: Bool
        var details: ProviderStatus?
        var warning: String?

        func engineState(engine: BillowVPNManager.Engine, installed: Bool, packagedVersion: String?,
                         store: AppGroupStore?, lastFailure: @autoclosure () -> String?) -> EngineState {
            let active = connected ? details?.version : (installed ? try? store?.activeVersion() : nil)
            let directory = active.flatMap { store?.versionURL($0) }
            let reportedVersion = details?.embeddedVersion?.replacingOccurrences(of: "^billow-rust +", with: "", options: .regularExpression)
            return EngineState(
                engine: engine.rawValue, installed: installed, connected: connected,
                detailsAvailable: details != nil, version: active,
                engineVersion: reportedVersion ?? (connected && details == nil ? nil : packagedVersion),
                resourceDir: directory?.path,
                startedAtMs: details?.startedAt.map { UInt64($0.timeIntervalSince1970 * 1000) },
                residentBytes: details?.stats?.residentBytes, footprintBytes: details?.stats?.footprintBytes,
                controllerPort: details?.stats?.controllerPort,
                inBytes: details?.stats?.inBytes, outBytes: details?.stats?.outBytes,
                uploadTotal: details?.stats?.uploadTotal, downloadTotal: details?.stats?.downloadTotal,
                lastError: connected ? (warning ?? details?.lastError) : (installed ? lastFailure() : nil)
            )
        }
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
            #if os(iOS)
            let observation = try await observeIOSConnection(
                systemStatus: { connection?.status ?? .disconnected },
                details: { try await manager.status(connection: connection) }
            )
            #else
            let status = try await manager.status(connection: connection)
            let observation = ConnectionObservation(connected: status != nil, details: status)
            #endif
            states.append(observation.engineState(
                engine: engine, installed: installed,
                packagedVersion: bundle?.object(forInfoDictionaryKey: "BillowKernelVersion") as? String,
                store: store, lastFailure: manager.describeLastError(engine: engine)
            ))
        }
        return states
    }

    /// A running iOS VPN can predate the host process. Its IPC endpoint may
    /// take longer to answer than the system takes to restore its connection.
    static func observeIOSConnection(systemStatus: () -> NEVPNStatus,
                                     details: () async throws -> ProviderStatus?) async throws
        -> ConnectionObservation {
        guard try BillowVPNManager.isIOSConnected(systemStatus()) else { return ConnectionObservation(connected: false) }
        let live: ProviderStatus?
        do {
            live = try await details()
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            live = nil
        }
        // The user can stop the system VPN while the provider reply is in flight.
        guard try BillowVPNManager.isIOSConnected(systemStatus()) else { return ConnectionObservation(connected: false) }
        return ConnectionObservation(connected: true, details: live,
                                     warning: live == nil ? "VPN connected; provider details temporarily unavailable" : nil)
    }
}
