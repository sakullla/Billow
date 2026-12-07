import Foundation
import NetworkExtension
#if os(macOS)
import AppKit
import Carbon
import ServiceManagement
#endif
#if os(iOS)
import UIKit
import WebKit

private final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    weak var target: WKScriptMessageHandler?

    init(_ target: WKScriptMessageHandler) {
        self.target = target
    }

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        target?.userContentController(userContentController, didReceive: message)
    }
}

/// Native iOS WebView shell adapter:
/// - configures WKWebView scrolling, zoom, link preview, and background fill;
/// - coordinates left-edge swipe back with horizontal scrollers;
/// - syncs UIUserInterfaceStyle and backdrop color with the active theme;
/// - pushes safe-area + keyboard insets through `window.__billowInsets`;
/// - exposes native haptics via `window.webkit.messageHandlers.billowNative`;
/// - forwards `NEVPNStatusDidChange` and foreground resume to the web layer.
private final class BillowIOSWebShell: NSObject, WKScriptMessageHandler, UIGestureRecognizerDelegate {
    static let shared = BillowIOSWebShell()
    private static let handlerName = "billowNative"

    private weak var webView: WKWebView?
    private weak var backGesture: UIScreenEdgePanGestureRecognizer?
    private var observing = false
    private var lastKeyboardHeight: CGFloat = 0
    private var lastInsetsJson: String?
    private var lastForegroundPush: Date = .distantPast
    private var darkMode: Bool?
    /// The web theme is "自动": leave the interface style unspecified so WKWebView keeps
    /// tracking the OS appearance through `prefers-color-scheme`.
    private var followSystem = false
    private var backdropColor: UIColor?
    private var backThresholdCrossed = false

    private lazy var selectionFeedback = UISelectionFeedbackGenerator()
    private lazy var notificationFeedback = UINotificationFeedbackGenerator()
    private lazy var lightImpact = UIImpactFeedbackGenerator(style: .light)
    private lazy var mediumImpact = UIImpactFeedbackGenerator(style: .medium)
    private lazy var heavyImpact = UIImpactFeedbackGenerator(style: .heavy)
    private lazy var softImpact = UIImpactFeedbackGenerator(style: .soft)
    private lazy var rigidImpact = UIImpactFeedbackGenerator(style: .rigid)

    func attach(to view: WKWebView) {
        let work = { [weak self, weak view] in
            guard let self, let view else { return }
            self.configureWebView(view)
            self.installObserversIfNeeded()
            self.pushInsets(force: true)
        }
        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    private func configureWebView(_ view: WKWebView) {
        let controller = view.configuration.userContentController
        controller.removeScriptMessageHandler(forName: Self.handlerName)
        controller.add(WeakScriptMessageHandler(self), name: Self.handlerName)

        self.webView = view
        view.allowsBackForwardNavigationGestures = false
        view.allowsLinkPreview = false
        view.isOpaque = false
        view.backgroundColor = .clear

        let scrollView = view.scrollView
        scrollView.bounces = false
        scrollView.alwaysBounceVertical = false
        scrollView.alwaysBounceHorizontal = false
        scrollView.showsVerticalScrollIndicator = false
        scrollView.showsHorizontalScrollIndicator = false
        scrollView.contentInsetAdjustmentBehavior = .never
        scrollView.decelerationRate = .normal
        scrollView.keyboardDismissMode = .interactive
        scrollView.pinchGestureRecognizer?.isEnabled = false
        scrollView.backgroundColor = backdropColor ?? .systemBackground

        if let dark = darkMode {
            applyTheme(dark: dark, backgroundColor: backdropColor)
        }

        if let existing = view.gestureRecognizers?.first(where: { $0.name == "BillowBack" }) as? UIScreenEdgePanGestureRecognizer {
            existing.delegate = self
            backGesture = existing
        } else {
            let back = UIScreenEdgePanGestureRecognizer(target: self, action: #selector(handleBackGesture(_:)))
            back.name = "BillowBack"
            back.edges = .left
            back.delegate = self
            view.addGestureRecognizer(back)
            scrollView.panGestureRecognizer.require(toFail: back)
            backGesture = back
        }
    }

    private func installObserversIfNeeded() {
        guard !observing else { return }
        observing = true
        let center = NotificationCenter.default
        center.addObserver(self,
                           selector: #selector(handleKeyboardChange(_:)),
                           name: UIResponder.keyboardWillChangeFrameNotification,
                           object: nil)
        center.addObserver(self,
                           selector: #selector(handleKeyboardHide(_:)),
                           name: UIResponder.keyboardWillHideNotification,
                           object: nil)
        center.addObserver(self,
                           selector: #selector(handleLayoutMetricChange(_:)),
                           name: UIDevice.orientationDidChangeNotification,
                           object: nil)
        center.addObserver(self,
                           selector: #selector(handleLayoutMetricChange(_:)),
                           name: UIWindow.didBecomeKeyNotification,
                           object: nil)
        center.addObserver(self,
                           selector: #selector(handleVPNStatusChanged(_:)),
                           name: .NEVPNStatusDidChange,
                           object: nil)
        center.addObserver(self,
                           selector: #selector(handleEnterForeground(_:)),
                           name: UIApplication.willEnterForegroundNotification,
                           object: nil)
        center.addObserver(self,
                           selector: #selector(handleEnterForeground(_:)),
                           name: UIApplication.didBecomeActiveNotification,
                           object: nil)
    }

    // MARK: - Back gesture

    @objc private func handleBackGesture(_ gesture: UIScreenEdgePanGestureRecognizer) {
        guard let view = gesture.view as? WKWebView else { return }
        let delta = gesture.translation(in: view)
        let velocity = gesture.velocity(in: view)
        let horizontal = delta.x > abs(delta.y) * 1.15

        switch gesture.state {
        case .began:
            backThresholdCrossed = false
            lightImpact.prepare()

        case .changed:
            let dx = max(0, delta.x)
            let progress = min(1.0, dx / 72.0)
            if horizontal && dx >= 48 && !backThresholdCrossed {
                backThresholdCrossed = true
                lightImpact.impactOccurred()
            } else if dx < 36 {
                backThresholdCrossed = false
            }
            let p = String(format: "%.3f", locale: Locale(identifier: "en_US_POSIX"), Double(progress))
            let x = Int(round(dx))
            view.evaluateJavaScript(
                "window.dispatchEvent(new CustomEvent('billow-ios-back-progress',{detail:{progress:\(p),x:\(x)}}))",
                completionHandler: nil
            )

        case .ended:
            let triggered = horizontal && (delta.x > 48 || (delta.x > 24 && velocity.x > 420))
            backThresholdCrossed = false
            if triggered {
                view.evaluateJavaScript("window.dispatchEvent(new Event('billow-ios-back'))", completionHandler: nil)
            } else {
                view.evaluateJavaScript("window.dispatchEvent(new Event('billow-ios-back-cancel'))", completionHandler: nil)
            }

        case .cancelled, .failed:
            backThresholdCrossed = false
            view.evaluateJavaScript("window.dispatchEvent(new Event('billow-ios-back-cancel'))", completionHandler: nil)

        default:
            break
        }
    }

    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer,
                           shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer) -> Bool {
        false
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        guard message.name == Self.handlerName,
              let body = message.body as? [String: Any],
              let type = body["type"] as? String else {
            return
        }
        switch type {
        case "theme":
            let dark = (body["dark"] as? Bool) ?? false
            let color = (body["background"] as? String).flatMap(Self.parseHexColor)
            darkMode = dark
            followSystem = (body["system"] as? Bool) ?? false
            if let color { backdropColor = color }
            applyTheme(dark: dark, backgroundColor: color ?? backdropColor)

        case "haptic":
            let style = (body["style"] as? String) ?? "light"
            triggerHaptic(style: style)

        case "requestInsets":
            pushInsets(force: true)

        default:
            break
        }
    }

    private func applyTheme(dark: Bool, backgroundColor: UIColor?) {
        guard let view = webView else { return }
        // Forcing .light/.dark while following the system would pin the WebView's
        // prefers-color-scheme, so later OS appearance changes never reach the page.
        let style: UIUserInterfaceStyle = followSystem ? .unspecified : (dark ? .dark : .light)
        view.overrideUserInterfaceStyle = style
        view.window?.overrideUserInterfaceStyle = style
        let fill = backgroundColor ?? (dark ? UIColor(red: 21.0 / 255.0, green: 24.0 / 255.0, blue: 25.0 / 255.0, alpha: 1)
                                            : UIColor(red: 244.0 / 255.0, green: 246.0 / 255.0, blue: 247.0 / 255.0, alpha: 1))
        view.scrollView.backgroundColor = fill
        view.superview?.backgroundColor = fill
        view.window?.backgroundColor = fill
    }

    private func triggerHaptic(style: String) {
        switch style {
        case "selection":
            selectionFeedback.prepare()
            selectionFeedback.selectionChanged()
        case "success":
            notificationFeedback.prepare()
            notificationFeedback.notificationOccurred(.success)
        case "warning":
            notificationFeedback.prepare()
            notificationFeedback.notificationOccurred(.warning)
        case "error":
            notificationFeedback.prepare()
            notificationFeedback.notificationOccurred(.error)
        case "medium":
            mediumImpact.prepare()
            mediumImpact.impactOccurred()
        case "heavy":
            heavyImpact.prepare()
            heavyImpact.impactOccurred()
        case "soft":
            softImpact.prepare()
            softImpact.impactOccurred()
        case "rigid":
            rigidImpact.prepare()
            rigidImpact.impactOccurred()
        default:
            lightImpact.prepare()
            lightImpact.impactOccurred()
        }
    }

    // MARK: - Safe area & keyboard insets

    @objc private func handleKeyboardChange(_ notification: Notification) {
        guard let view = webView,
              let endFrame = notification.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as? CGRect else {
            return
        }
        let converted = view.convert(endFrame, from: nil)
        let overlap = max(0, view.bounds.maxY - converted.minY)
        lastKeyboardHeight = overlap
        pushInsets(force: false)
    }

    @objc private func handleKeyboardHide(_ notification: Notification) {
        lastKeyboardHeight = 0
        pushInsets(force: false)
    }

    @objc private func handleLayoutMetricChange(_ notification: Notification) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self] in
            self?.pushInsets(force: true)
        }
    }

    private func pushInsets(force: Bool) {
        guard let view = webView else { return }
        let safe = view.window?.safeAreaInsets ?? view.safeAreaInsets
        let keyboardOpen = lastKeyboardHeight > 1
        let ime = max(0, Int(round(lastKeyboardHeight - safe.bottom)))
        let bottom = keyboardOpen ? 0 : max(0, Int(round(safe.bottom)))
        let payload = "{\"top\":\(max(0, Int(round(safe.top)))),\"right\":\(max(0, Int(round(safe.right)))),\"bottom\":\(bottom),\"left\":\(max(0, Int(round(safe.left)))),\"ime\":\(ime)}"
        if !force && payload == lastInsetsJson {
            return
        }
        lastInsetsJson = payload
        view.evaluateJavaScript("window.__billowInsets&&window.__billowInsets(\(payload))", completionHandler: nil)
    }

    // MARK: - VPN status & foreground lifecycle

    @objc private func handleVPNStatusChanged(_ notification: Notification) {
        let statusName: String
        if let connection = notification.object as? NEVPNConnection {
            switch connection.status {
            case .invalid: statusName = "invalid"
            case .disconnected: statusName = "disconnected"
            case .connecting: statusName = "connecting"
            case .connected: statusName = "connected"
            case .reasserting: statusName = "reasserting"
            case .disconnecting: statusName = "disconnecting"
            @unknown default: statusName = "unknown"
            }
        } else {
            statusName = "unknown"
        }
        DispatchQueue.main.async { [weak self] in
            guard let view = self?.webView else { return }
            view.evaluateJavaScript(
                "window.dispatchEvent(new CustomEvent('billow-ios-vpn-status',{detail:{status:'\(statusName)'}}))",
                completionHandler: nil
            )
        }
    }

    @objc private func handleEnterForeground(_ notification: Notification) {
        let now = Date()
        guard now.timeIntervalSince(lastForegroundPush) > 0.25 else { return }
        lastForegroundPush = now
        DispatchQueue.main.async { [weak self] in
            guard let self, let view = self.webView else { return }
            self.pushInsets(force: true)
            view.evaluateJavaScript("window.dispatchEvent(new Event('billow-ios-foreground'))", completionHandler: nil)
        }
    }

    private static func parseHexColor(_ raw: String) -> UIColor? {
        let hex = raw.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "#", with: "")
        guard hex.count == 6, let value = UInt64(hex, radix: 16) else { return nil }
        let r = CGFloat((value >> 16) & 0xff) / 255.0
        let g = CGFloat((value >> 8) & 0xff) / 255.0
        let b = CGFloat(value & 0xff) / 255.0
        return UIColor(red: r, green: g, blue: b, alpha: 1.0)
    }
}

@_cdecl("billow_configure_ios_gestures")
public func billowConfigureIOSGestures(_ webview: UnsafeMutableRawPointer) {
    let view = Unmanaged<WKWebView>.fromOpaque(webview).takeUnretainedValue()
    BillowIOSWebShell.shared.attach(to: view)
}
#endif

/// Reads a UTF-8 file from a `file://` URL using iOS security-scoped access
/// when required (e.g. YAML configs opened via Files / Share Sheet).
/// Returns a `malloc`'d C string released with `billow_mobile_free`, or `nil`.
@_cdecl("billow_read_scoped_file")
public func billowReadScopedFile(_ urlString: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    guard let urlString,
          let url = URL(string: String(cString: urlString)),
          url.isFileURL else {
        return nil
    }
    let accessed = url.startAccessingSecurityScopedResource()
    defer {
        if accessed {
            url.stopAccessingSecurityScopedResource()
        }
    }
    let maxBytes = 16 * 1024 * 1024
    guard let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
          (values.fileSize ?? 0) <= maxBytes,
          let data = try? Data(contentsOf: url),
          data.count <= maxBytes,
          let text = String(data: data, encoding: .utf8) else {
        return nil
    }
    return strdup(text)
}

/// C ABI between the Tauri host commands (`src-tauri/src/ios_vpn.rs`) and the
/// NetworkExtension management code in this target.
///
/// One synchronous request/response call is enough for every command: the
/// Rust side runs the call from `spawn_blocking`, while the Swift side wraps
/// the async `NETunnelProviderManager` APIs in a semaphore. Strings are UTF-8
/// JSON; the returned pointer is `malloc`'d and released by
/// `billow_mobile_free`.
///
/// Requests (keys in camelCase):
///   { "command": "engines" }
///   { "command": "prepare", "version": "v1", "engine": "rust"?, "stagedDir": "/…" }
///   { "command": "select", "engine": "mihomo" | "rust" }
///   { "command": "connect", "engine": "rust", "version": "v1" }
///   { "command": "disconnect" }
///   { "command": "status", "engine": "rust" }
///   { "command": "reload", "engine": "rust" }
///   { "command": "prune", "keeping": ["v1", "v2"] }
///   { "command": "selected" }
///
/// Responses: `{ "ok": true, "data": … }` or
/// `{ "ok": false, "error": { "code", "message", "domain" } }`. Codes are the
/// stable `BillowVPNError.Code` values (0…10); a malformed request uses 8
/// (`unsupportedCommand`) and a host timeout uses 0 (`providerFailed`).
@_cdecl("billow_mobile_request")
public func billowMobileRequest(_ request: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    guard let request else {
        return nil
    }
    let reply = BillowMobileHost.handle(String(cString: request))
    return strdup(reply)
}

@_cdecl("billow_mobile_free")
public func billowMobileFree(_ pointer: UnsafeMutablePointer<CChar>?) {
    if let pointer {
        free(pointer)
    }
}

enum BillowMobileHost {
    static let timeout: TimeInterval = 40

    static func handle(_ json: String) -> String {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let command = object["command"] as? String else {
            return encode(errorResponse(BillowVPNError.make(.unsupportedCommand,
                                                            "request is not a JSON object with a command")))
        }
        #if os(macOS)
        // Tauri setup calls this on the main thread during applicationDidFinishLaunching.
        // The open-application Apple event is only available during that callback.
        if command == "launchedAtLogin" {
            let event = NSAppleEventManager.shared().currentAppleEvent
            let login = event?.eventID == kAEOpenApplication
                && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
            return encode(success(login))
        }
        if ["loginItemStatus", "enableLoginItem", "disableLoginItem"].contains(command) {
            guard #available(macOS 13, *) else {
                return encode(errorResponse(BillowVPNError.make(.unsupportedCommand,
                    "请在系统偏好设置的登录项中添加 Billow-Rust。")))
            }
            let item = SMAppService.mainApp
            do {
                if command == "enableLoginItem" {
                    if item.status == .notRegistered { try item.register() }
                    guard item.status == .enabled else {
                        throw BillowVPNError.make(.providerFailed, "请在系统设置 → 通用 → 登录项与扩展中允许 Billow-Rust 登录时打开。")
                    }
                } else if command == "disableLoginItem", item.status != .notRegistered {
                    try item.unregister()
                }
                return encode(success(item.status == .enabled))
            } catch {
                if item.status == .requiresApproval {
                    return encode(errorResponse(BillowVPNError.make(.providerFailed,
                        "请在系统设置 → 通用 → 登录项与扩展中允许 Billow-Rust 登录时打开。")))
                }
                return encode(errorResponse(error))
            }
        }
        #endif
        let semaphore = DispatchSemaphore(value: 0)
        var response: [String: Any] = [:]
        Task {
            response = await perform(command: command, object: object)
            semaphore.signal()
        }
        if waitForReply(command: command, semaphore: semaphore, timeout: timeout) == .timedOut {
            return encode(errorResponse(BillowVPNError.make(.providerFailed,
                                                            "\(command) timed out after \(Int(timeout)) s")))
        }
        return encode(response)
    }

    static func waitForReply(command: String, semaphore: DispatchSemaphore,
                             timeout: TimeInterval) -> DispatchTimeoutResult {
        switch command {
        case "engines", "status", "activeVersion", "selected":
            return semaphore.wait(timeout: .now() + timeout)
        default:
            // Saving a VPN configuration can wait for a system permission dialog.
            // Return to Rust only after a mutating request has actually finished.
            semaphore.wait()
            return .success
        }
    }

    private static func perform(command: String,
                                object: [String: Any]) async -> [String: Any] {
        do {
            switch command {
            case "engines":
                let states = try await BillowMobileEntry.engineStates()
                return success(states.map { state in
                    var row: [String: Any] = [
                        "engine": state.engine,
                        "installed": state.installed,
                        "connected": state.connected,
                        "version": state.version.map { $0 as Any } ?? NSNull(),
                        "resourceDir": state.resourceDir.map { $0 as Any } ?? NSNull(),
                        "controllerPort": state.controllerPort.map { $0 as Any } ?? NSNull(),
                        "residentBytes": state.residentBytes.map { $0 as Any } ?? NSNull(),
                        "footprintBytes": state.footprintBytes.map { $0 as Any } ?? NSNull(),
                        "startedAtMs": state.startedAtMs.map { $0 as Any } ?? NSNull(),
                        "inBytes": state.inBytes.map { $0 as Any } ?? NSNull(),
                        "outBytes": state.outBytes.map { $0 as Any } ?? NSNull(),
                        "uploadTotal": state.uploadTotal.map { $0 as Any } ?? NSNull(),
                        "downloadTotal": state.downloadTotal.map { $0 as Any } ?? NSNull(),
                        "engineVersion": state.engineVersion.map { $0 as Any } ?? NSNull(),
                        "lastError": state.lastError.map { $0 as Any } ?? NSNull(),
                    ]
                    #if os(iOS)
                    row["detailsAvailable"] = state.detailsAvailable
                    #endif
                    return row
                })

            case "activeVersion":
                #if os(macOS)
                if let preparedFrom = object["preparedFrom"] as? String {
                    let store = AppGroupStore(groupId: BillowVPNManager.shared.appGroupId)
                    let version = try store?.recoveryVersion(from: preparedFrom, expectedEngine: "rust")
                    return success(version ?? NSNull())
                }
                #endif
                return success(BillowMobileEntry.activeVersion() ?? NSNull())

            case "prepare":
                let version = try string(object, "version")
                let staged = try string(object, "stagedDir")
                guard FileManager.default.containerURL(
                    forSecurityApplicationGroupIdentifier: BillowVPNManager.shared.appGroupId
                ) != nil else {
                    throw BillowVPNError.make(.resourceInvalid,
                                              "App Group unavailable (entitlement missing?)")
                }
                let installer = ResourcesInstaller()
                let manager = BillowVPNManager.shared
                let engines: [BillowVPNManager.Engine]
                if let raw = object["engine"] as? String, let one = BillowVPNManager.Engine(rawValue: raw) {
                    engines = [one]
                } else {
                    engines = BillowVPNManager.Engine.allCases.filter(manager.isInstalled)
                }
                guard !engines.isEmpty, engines.allSatisfy(manager.isInstalled) else {
                    throw BillowVPNError.make(.engineNotAvailable, "The requested Packet Tunnel is unavailable")
                }
                #if os(macOS)
                let preparedFrom = object["preparedFrom"] as? String
                #else
                let preparedFrom: String? = nil
                #endif
                let manifest = try installer.prepare(version: version,
                                                     engines: engines,
                                                     stagedDir: URL(fileURLWithPath: staged),
                                                     makeActive: preparedFrom == nil && (object["makeActive"] as? Bool ?? true),
                                                     identifyByContents: object["identifyByContents"] as? Bool ?? false)
                #if os(macOS)
                if let preparedFrom {
                    let expectedStart = object["startedAtMs"] as? UInt64
                    guard engines == [.rust], let live = try await manager.status(of: .rust),
                          live.version == preparedFrom,
                          expectedStart == nil || live.startedAt.map({ UInt64($0.timeIntervalSince1970 * 1000) }) == expectedStart else {
                        throw BillowVPNError.make(.providerFailed, "VPN session changed while saving settings")
                    }
                    let previous = try? installer.activeVersion()
                    try installer.store.activateVersion(manifest.version, expectedEngine: "rust", preparedFrom: preparedFrom)
                    installer.prune(keeping: [preparedFrom] + (previous.map { [$0] } ?? []))
                }
                #endif
                return success([
                    "version": manifest.version,
                    "engines": manifest.engines,
                    "files": manifest.files.count,
                ])

            #if os(macOS)
            case "setRecovery":
                guard let enabled = object["enabled"] as? Bool else {
                    throw BillowVPNError.make(.configurationMissing, "Recovery setting must be a Boolean")
                }
                try await BillowVPNManager.shared.setRecovery(enabled)
                return success([:])

            case "activate":
                let engine = try engine(object)
                let version = try string(object, "version")
                let manager = BillowVPNManager.shared
                guard let live = try await manager.status(of: engine), live.version == version else {
                    throw BillowVPNError.make(.engineStartFailed, "VPN did not confirm resource version \(version)")
                }
                guard let store = AppGroupStore(groupId: manager.appGroupId) else {
                    throw BillowVPNError.make(.resourceInvalid, "App Group unavailable")
                }
                try store.activateVersion(version, expectedEngine: engine.rawValue)
                return success([:])
            #endif

            case "select":
                let engine = try engine(object)
                let manager = BillowVPNManager.shared
                guard manager.isInstalled(engine) else {
                    throw BillowVPNError.make(.engineNotAvailable, "The requested Packet Tunnel is unavailable")
                }
                manager.setSelected(engine)
                return success(["selected": engine.rawValue])

            case "selected":
                return success(["selected": BillowVPNManager.shared.selected().rawValue])

            case "connect":
                let engine = try engine(object)
                let version = try string(object, "version")
                let manager = BillowVPNManager.shared
                try await manager.connect(engine: engine, requestedVersion: version)
                return success(["engine": engine.rawValue, "version": version, "connected": true])

            case "disconnect":
                try await BillowVPNManager.shared.disconnect()
                return success([:])

            case "status":
                let engine = try engine(object)
                let status = try await BillowVPNManager.shared.status(of: engine)
                return success(status.map(statusDictionary) ?? NSNull())

            case "reload":
                try await BillowVPNManager.shared.reload(engine: try engine(object))
                return success([:])

            case "prune":
                guard FileManager.default.containerURL(
                    forSecurityApplicationGroupIdentifier: BillowVPNManager.shared.appGroupId
                ) != nil else {
                    throw BillowVPNError.make(.resourceInvalid,
                                              "App Group unavailable (entitlement missing?)")
                }
                let keeping = object["keeping"] as? [String] ?? []
                ResourcesInstaller().prune(keeping: keeping)
                return success(["keeping": keeping])

            default:
                throw BillowVPNError.make(.unsupportedCommand, "unknown host command '\(command)'")
            }
        } catch {
            return errorResponse(error)
        }
    }

    private static func engine(_ object: [String: Any]) throws -> BillowVPNManager.Engine {
        guard let raw = object["engine"] as? String,
              let engine = BillowVPNManager.Engine(rawValue: raw) else {
            throw BillowVPNError.make(.configurationMissing,
                                      "engine must be 'mihomo' or 'rust'")
        }
        return engine
    }

    private static func string(_ object: [String: Any], _ key: String) throws -> String {
        guard let value = object[key] as? String, !value.isEmpty else {
            throw BillowVPNError.make(.configurationMissing, "\(key) is required")
        }
        return value
    }

    private static func statusDictionary(_ status: ProviderStatus) -> [String: Any] {
        [
            "extensionId": status.extensionId,
            "engine": status.engine,
            "embeddedVersion": status.embeddedVersion.map { $0 as Any } ?? NSNull(),
            "running": status.running,
            "version": status.version.map { $0 as Any } ?? NSNull(),
            "loopbackPort": status.loopbackPort.map { $0 as Any } ?? NSNull(),
            "loopbackListen": status.loopbackListen.map { $0 as Any } ?? NSNull(),
            "lastError": status.lastError.map { $0 as Any } ?? NSNull(),
            "errorCode": status.errorCode.map { $0 as Any } ?? NSNull(),
            "startedAt": status.startedAt.map { ISO8601DateFormatter().string(from: $0) as Any } ?? NSNull(),
            "stats": status.stats.map { $0.dictionary as Any } ?? NSNull(),
        ]
    }

    private static func success(_ data: Any) -> [String: Any] {
        ["ok": true, "data": data]
    }

    private static func errorResponse(_ error: Error) -> [String: Any] {
        let ns = error as NSError
        let code = ns.domain == BillowVPNError.domain
            ? ns.code
            : BillowVPNError.classify(error).rawValue
        return [
            "ok": false,
            "error": [
                "code": code,
                "message": ns.localizedDescription,
                "domain": ns.domain,
            ],
        ]
    }

    private static func encode(_ object: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: object),
              let text = String(data: data, encoding: .utf8) else {
            return #"{"ok":false,"error":{"code":0,"message":"response encoding failed","domain":"app.billow.client.vpn"}}"#
        }
        return text
    }
}
