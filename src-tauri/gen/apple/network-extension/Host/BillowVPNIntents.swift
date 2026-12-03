import AppIntents
import Foundation

@available(iOS 16.0, *)
enum BillowEngineAppEnum: String, AppEnum {
    case mihomo
    case rust

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Billow Engine"

    static let caseDisplayRepresentations: [BillowEngineAppEnum: DisplayRepresentation] = [
        .mihomo: "Mihomo",
        .rust: "Rust",
    ]

    var managerEngine: BillowVPNManager.Engine {
        switch self {
        case .mihomo: return .mihomo
        case .rust: return .rust
        }
    }
}

/// App Intents surfaced in iOS Shortcuts and Siri. They reuse `BillowVPNManager`
/// directly so background execution works without opening the app.
@available(iOS 16.0, *)
struct ToggleBillowVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle Billow VPN"
    static let description = IntentDescription("Connect or disconnect the selected Billow engine.")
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
    static let description = IntentDescription("Start the selected Billow Packet Tunnel.")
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
            ? IntentDialog("Billow VPN is connected (\(engine.displayName)).")
            : IntentDialog("Billow VPN is disconnected.")
        return .result(value: connected, dialog: message)
    }
}

@available(iOS 16.0, *)
struct SelectBillowEngineIntent: AppIntent {
    static let title: LocalizedStringResource = "Select Billow Engine"
    static let description = IntentDescription("Choose which engine Billow connects with.")
    static let openAppWhenRun = false

    @Parameter(title: "Engine")
    var engine: BillowEngineAppEnum

    static var parameterSummary: some ParameterSummary {
        Summary("Use \(\.$engine)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let selected = engine.managerEngine
        guard BillowVPNManager.shared.isInstalled(selected) else {
            throw BillowVPNError.make(.engineNotAvailable, "The requested Packet Tunnel is unavailable")
        }
        BillowVPNManager.shared.setSelected(selected)
        return .result(dialog: IntentDialog("Billow engine set to \(selected.displayName)."))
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
    }
}
