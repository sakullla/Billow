import Darwin
import Foundation
import Network
import NetworkExtension

/// Per-target identity. The Swift sources in network-extension/Shared are
/// compiled into both extensions and the host; each target defines exactly one
/// of BILLOW_ENGINE_MIHOMO / BILLOW_ENGINE_RUST / BILLOW_ENGINE_HOST (see
/// project.yml).
enum BillowEngineIdentity {
    static var engine: String {
        #if BILLOW_ENGINE_MIHOMO
        return "mihomo"
        #elseif BILLOW_ENGINE_RUST
        return "rust"
        #elseif BILLOW_ENGINE_HOST
        // The host never writes a provider status file; it reads both engines
        // by name through AppGroupStore/BillowVPNManager. A distinct value keeps
        // an accidental write from overwriting either extension's status.
        return "host"
        #else
        #error("Define BILLOW_ENGINE_MIHOMO, BILLOW_ENGINE_RUST or BILLOW_ENGINE_HOST for this target")
        #endif
    }

    static var bundleId: String {
        Bundle.main.bundleIdentifier ?? "unknown"
    }

    /// The App Group from the entitlements (all three targets share
    /// billow_iOS/BillowMihomo/BillowRust entitlements). Host fallback when
    /// NETunnelProviderProtocol carries no App Group.
    static var defaultAppGroup: String {
        (Bundle.main.object(forInfoDictionaryKey: "BillowAppGroup") as? String) ?? "group.app.billow.client"
    }

    static func appGroup(from protocolConfiguration: NETunnelProviderProtocol?) -> String {
        let value = protocolConfiguration?.providerConfiguration?[AppGroupLayout.groupKey] as? String
        return (value?.isEmpty == false) ? value! : defaultAppGroup
    }
}

enum ProviderSupport {
    static func statusURL(groupId: String?) -> URL? {
        guard let groupId, let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId) else {
            return nil
        }
        let dir = root.appendingPathComponent("status", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("\(BillowEngineIdentity.engine).json")
    }

    static func writeStatus(_ status: ProviderStatus, groupId: String?) {
        guard let url = statusURL(groupId: groupId), let data = encodeStatus(status) else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// One encoding for the App Group status file, the provider `status` reply
    /// and the bridge: ISO-8601 dates and the camelCase `ProviderStatus` keys
    /// (including `stats`) stay identical across all three paths.
    static func encodeStatus(_ status: ProviderStatus) -> Data? {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(status)
    }

    /// Decodes the provider `status` reply or a `status/<engine>.json` file.
    /// Unknown `stats` counters are ignored, so a newer kernel stays readable.
    static func decodeStatus(_ data: Data?) -> ProviderStatus? {
        guard let data else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(ProviderStatus.self, from: data)
    }

    /// Tunnel addresses must match mihomo's sing-tun Inet4/Inet6Address
    /// (mihomo-ios/bridge.go) so the gVisor stack answers on them.
    static let tunnelIPv4 = "198.18.0.1"
    static let tunnelIPv6 = "fdfe:dcba:9876::1"
    static let tunnelIPv4Prefix = 16
    static let tunnelIPv6Prefix = 126
    static let minMTU = 576
    static let maxMTU = 9000
    static let mtu = 9000

    static func networkSettings(ipv6Enabled: Bool,
                                tuning: TunnelNetworkTuning = TunnelNetworkTuning()) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: tuning.effectiveMTU)
        let excluded = excludedRoutes(from: tuning.routeExcludeAddress)
        let ipv4 = NEIPv4Settings(addresses: [ProviderSupport.tunnelIPv4], subnetMasks: ["255.255.0.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if !excluded.ipv4.isEmpty {
            ipv4.excludedRoutes = excluded.ipv4
        }
        settings.ipv4Settings = ipv4
        if ipv6Enabled {
            let ipv6 = NEIPv6Settings(addresses: [ProviderSupport.tunnelIPv6],
                                      networkPrefixLengths: [NSNumber(value: ProviderSupport.tunnelIPv6Prefix)])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            if !excluded.ipv6.isEmpty {
                ipv6.excludedRoutes = excluded.ipv6
            }
            settings.ipv6Settings = ipv6
        }
        // The stack answers DNS on the tunnel address unless dns-hijack is
        // explicitly disabled or restricted to specific server IPs.
        if let servers = dnsServers(for: tuning.dnsHijack, ipv6Enabled: ipv6Enabled) {
            settings.dnsSettings = NEDNSSettings(servers: servers)
        }
        return settings
    }

    static func networkSettings(ipv6Enabled: Bool,
                                routeExcludeAddress: [String],
                                mtu: Int? = nil,
                                dnsHijack: [String]? = nil) -> NEPacketTunnelNetworkSettings {
        networkSettings(
            ipv6Enabled: ipv6Enabled,
            tuning: TunnelNetworkTuning(
                routeExcludeAddress: routeExcludeAddress,
                mtu: mtu,
                dnsHijack: dnsHijack
            )
        )
    }

    static func parseExcludedRoute(_ raw: String) -> ParsedExcludedRoute? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2 else { return nil }
        let host = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !host.contains("%"), !host.contains(where: \.isWhitespace) else { return nil }
        let parsedPrefix: Int?
        if parts.count == 2 {
            let rawPrefix = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !rawPrefix.isEmpty,
                  rawPrefix.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let value = Int(rawPrefix) else {
                return nil
            }
            parsedPrefix = value
        } else {
            parsedPrefix = nil
        }

        var addr4 = in_addr()
        if inet_pton(AF_INET, host, &addr4) == 1 {
            let prefix = parsedPrefix ?? 32
            guard (0...32).contains(prefix) else { return nil }
            let maskHost: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - prefix))
            let netHost = UInt32(bigEndian: addr4.s_addr) & maskHost
            return .ipv4(
                address: formatIPv4(netHost),
                subnetMask: formatIPv4(maskHost),
                prefixLength: prefix
            )
        }

        var addr6 = in6_addr()
        if inet_pton(AF_INET6, host, &addr6) == 1 {
            let prefix = parsedPrefix ?? 128
            guard (0...128).contains(prefix) else { return nil }
            var bytes = withUnsafeBytes(of: &addr6) { Array($0) }
            for i in 0..<16 {
                let bitOffset = i * 8
                if prefix <= bitOffset {
                    bytes[i] = 0
                } else if prefix < bitOffset + 8 {
                    let keep = prefix - bitOffset
                    bytes[i] &= UInt8(0xff) << UInt8(8 - keep)
                }
            }
            var masked = in6_addr()
            withUnsafeMutableBytes(of: &masked) { dest in
                dest.copyBytes(from: bytes)
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &masked, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            return .ipv6(address: String(cString: buf), prefixLength: prefix)
        }

        return nil
    }

    static func excludedRoutes(from entries: [String]) -> (ipv4: [NEIPv4Route], ipv6: [NEIPv6Route]) {
        var ipv4: [NEIPv4Route] = []
        var ipv6: [NEIPv6Route] = []
        var seen = Set<String>()
        for entry in entries {
            guard let parsed = parseExcludedRoute(entry),
                  seen.insert(parsed.canonicalCIDR).inserted else {
                continue
            }
            switch parsed {
            case .ipv4(let address, let subnetMask, _):
                ipv4.append(NEIPv4Route(destinationAddress: address, subnetMask: subnetMask))
            case .ipv6(let address, let prefixLength):
                ipv6.append(NEIPv6Route(destinationAddress: address,
                                        networkPrefixLength: NSNumber(value: prefixLength)))
            }
        }
        return (ipv4, ipv6)
    }

    static func dnsServers(for dnsHijack: [String]?, ipv6Enabled: Bool) -> [String]? {
        guard let entries = dnsHijack else {
            return [ProviderSupport.tunnelIPv4]
        }
        if entries.isEmpty {
            return nil
        }
        var specific: [String] = []
        var hasWildcard53 = false
        for raw in entries {
            guard let target = parseDnsHijackTarget(raw) else { continue }
            guard target.port == 53 else { continue }
            if target.isWildcard {
                hasWildcard53 = true
                continue
            }
            if target.isIPv6 && !ipv6Enabled { continue }
            if !specific.contains(target.host) {
                specific.append(target.host)
            }
        }
        if hasWildcard53 {
            return [ProviderSupport.tunnelIPv4]
        }
        return specific.isEmpty ? [ProviderSupport.tunnelIPv4] : specific
    }

    enum TuningKey {
        static let routeExcludeAddress = "routeExcludeAddress"
        static let mtu = "mtu"
        static let dnsHijack = "dnsHijack"
        static let allRouteExcludeKeys = ["routeExcludeAddress", "route-exclude-address", "route_exclude_address"]
        static let allDnsHijackKeys = ["dnsHijack", "dns-hijack", "dns_hijack"]
        static let allKeys = allRouteExcludeKeys + [mtu] + allDnsHijackKeys
    }

    static func tuningOverrides(from dictionary: [String: Any]?) -> TunnelTuningOverrides {
        guard let dictionary else { return TunnelTuningOverrides() }
        var overrides = TunnelTuningOverrides()
        if let rawRoutes = valueForKeys(dictionary, TuningKey.allRouteExcludeKeys) {
            if let list = stringArray(from: rawRoutes) {
                overrides.routeExcludeAddress = TunnelNetworkTuning.normalizeRouteExcludes(list)
            }
        }
        if let rawMTU = valueForKeys(dictionary, [TuningKey.mtu]), !(rawMTU is NSNull) {
            if let parsed = parseInt(rawMTU),
               parsed == 0 || (ProviderSupport.minMTU...ProviderSupport.maxMTU).contains(parsed) {
                overrides.hasMTU = true
                overrides.mtu = TunnelNetworkTuning.normalizeMTU(parsed)
            }
        }
        if let rawDns = valueForKeys(dictionary, TuningKey.allDnsHijackKeys) {
            if let list = stringArray(from: rawDns) {
                overrides.hasDnsHijack = true
                overrides.dnsHijack = TunnelNetworkTuning.normalizeDnsHijack(list)
            }
        }
        return overrides
    }

    static func mergedTuningOverrides(base: [String: Any]?,
                                      override: TunnelTuningOverrides) -> TunnelTuningOverrides {
        var merged = tuningOverrides(from: base)
        if let routes = override.routeExcludeAddress {
            merged.routeExcludeAddress = routes
        }
        if override.hasMTU {
            if let rawMTU = override.mtu {
                if let valid = TunnelNetworkTuning.normalizeMTU(rawMTU) {
                    merged.hasMTU = true
                    merged.mtu = valid
                }
            } else {
                merged.hasMTU = true
                merged.mtu = nil
            }
        }
        if override.hasDnsHijack {
            merged.hasDnsHijack = true
            merged.dnsHijack = override.dnsHijack
        }
        return merged
    }

    static func applyTuningOverrides(_ overrides: TunnelTuningOverrides,
                                     to base: TunnelNetworkTuning) -> TunnelNetworkTuning {
        var tuning = base
        if let routes = overrides.routeExcludeAddress {
            tuning.routeExcludeAddress = TunnelNetworkTuning.normalizeRouteExcludes(routes)
        }
        if overrides.hasMTU {
            if let rawMTU = overrides.mtu {
                if let valid = TunnelNetworkTuning.normalizeMTU(rawMTU) {
                    tuning.mtu = valid
                }
            } else {
                // Explicit mtu: 0 reset clears any config.yaml MTU so effectiveMTU is 9000.
                tuning.mtu = nil
            }
        }
        if overrides.hasDnsHijack {
            tuning.dnsHijack = overrides.dnsHijack.map(TunnelNetworkTuning.normalizeDnsHijack)
        }
        return tuning
    }

    static func loadTunnelTuning(configURL: URL?,
                                 overrides: TunnelTuningOverrides = TunnelTuningOverrides()) -> TunnelNetworkTuning {
        let baseTuning: TunnelNetworkTuning = autoreleasepool {
            guard let configURL,
                  let data = try? Data(contentsOf: configURL, options: .mappedIfSafe) else {
                return TunnelNetworkTuning()
            }
            return parseTunnelTuning(configData: data)
        }
        return applyTuningOverrides(overrides, to: baseTuning)
    }

    static func parseTunnelTuning(configText: String) -> TunnelNetworkTuning {
        autoreleasepool {
            parseTunnelTuning(configData: Data(configText.utf8))
        }
    }

    static func parseTunnelTuning(configData: Data) -> TunnelNetworkTuning {
        configData.withUnsafeBytes { rawBuffer in
            let bytes = rawBuffer.bindMemory(to: UInt8.self)
            guard !bytes.isEmpty else { return TunnelNetworkTuning() }

            var startIndex = 0
            if bytes.count >= 3, bytes[0] == 0xEF, bytes[1] == 0xBB, bytes[2] == 0xBF {
                startIndex = 3
            }

            if let jsonStart = findCompactJSONStart(in: bytes, from: startIndex),
               let parsed = parseCompactJSONTuning(bytes: bytes, startIndex: jsonStart) {
                return parsed
            }
            return parseYAMLTuning(bytes: bytes, startIndex: startIndex)
        }
    }

    private struct DnsHijackTarget {
        let host: String
        let port: Int
        let isWildcard: Bool
        let isIPv6: Bool
    }

    private static func parseDnsHijackTarget(_ raw: String) -> DnsHijackTarget? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let body: String
        if let range = trimmed.range(of: "://") {
            let scheme = trimmed[..<range.lowerBound].lowercased()
            guard scheme == "udp" || scheme == "tcp" else { return nil }
            body = String(trimmed[range.upperBound...])
        } else {
            body = trimmed
        }
        guard !body.isEmpty else { return nil }
        let hostPart: String
        let portPart: String
        if body.hasPrefix("[") {
            guard let close = body.firstIndex(of: "]") else { return nil }
            hostPart = String(body[body.index(after: body.startIndex)..<close])
            let remainder = body[body.index(after: close)...]
            guard remainder.hasPrefix(":") else { return nil }
            portPart = String(remainder.dropFirst())
        } else {
            guard let colon = body.lastIndex(of: ":") else { return nil }
            hostPart = String(body[..<colon])
            portPart = String(body[body.index(after: colon)...])
        }
        guard !portPart.isEmpty,
              portPart.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = Int(portPart), (1...65535).contains(port) else {
            return nil
        }
        let lowerHost = hostPart.lowercased()
        if lowerHost == "any" || lowerHost == "*" || lowerHost == "0.0.0.0" {
            return DnsHijackTarget(host: "0.0.0.0", port: port, isWildcard: true, isIPv6: false)
        }
        if lowerHost == "::" {
            return DnsHijackTarget(host: "::", port: port, isWildcard: true, isIPv6: true)
        }
        var addr4 = in_addr()
        if inet_pton(AF_INET, hostPart, &addr4) == 1 {
            let formatted = formatIPv4(UInt32(bigEndian: addr4.s_addr))
            return DnsHijackTarget(host: formatted, port: port, isWildcard: formatted == "0.0.0.0", isIPv6: false)
        }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, hostPart, &addr6) == 1 {
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            let formatted = String(cString: buf)
            return DnsHijackTarget(host: formatted, port: port, isWildcard: formatted == "::", isIPv6: true)
        }
        return nil
    }

    private static func formatIPv4(_ hostOrder: UInt32) -> String {
        "\((hostOrder >> 24) & 0xff).\((hostOrder >> 16) & 0xff).\((hostOrder >> 8) & 0xff).\(hostOrder & 0xff)"
    }

    private static func valueForKeys(_ dict: [String: Any], _ keys: [String]) -> Any? {
        for key in keys {
            if let value = dict[key] {
                return value
            }
        }
        return nil
    }

    private static func stringArray(from raw: Any) -> [String]? {
        if let list = raw as? [String] {
            return list
        }
        if let list = raw as? [Any] {
            var out: [String] = []
            for item in list {
                if let text = item as? String {
                    out.append(text)
                } else if let num = item as? NSNumber {
                    out.append(num.stringValue)
                }
            }
            return out
        }
        return nil
    }

    private static func parseInt(_ raw: Any) -> Int? {
        if let value = raw as? Int {
            return value
        }
        if let value = raw as? NSNumber {
            // Avoid treating booleans as 0/1 MTU values.
            if CFGetTypeID(value) == CFBooleanGetTypeID() { return nil }
            return value.intValue
        }
        if let text = raw as? String {
            return Int(text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return nil
    }

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private static func findCompactJSONStart(in bytes: UnsafeBufferPointer<UInt8>,
                                             from startIndex: Int) -> Int? {
        var idx = startIndex
        let count = bytes.count
        while idx < count {
            var lineEnd = idx
            while lineEnd < count && bytes[lineEnd] != 0x0A {
                lineEnd += 1
            }
            var contentStart = idx
            while contentStart < lineEnd && isASCIIWhitespace(bytes[contentStart]) {
                contentStart += 1
            }
            if contentStart == lineEnd || bytes[contentStart] == 0x23 { // empty or '#'
                idx = lineEnd < count ? lineEnd + 1 : count
                continue
            }
            return bytes[contentStart] == 0x7B ? contentStart : nil // '{'
        }
        return nil
    }

    private enum JSONTunSliceResult {
        case found(Range<Int>)
        case notFound
        case malformed
    }

    private struct JSONByteScanner {
        let bytes: UnsafeBufferPointer<UInt8>
        var index: Int

        mutating func extractTopLevelTunObject() -> JSONTunSliceResult {
            skipWhitespace()
            guard index < bytes.count, bytes[index] == 0x7B else { return .malformed }
            index += 1
            skipWhitespace()
            if index < bytes.count && bytes[index] == 0x7D {
                index += 1
                return .notFound
            }
            while index < bytes.count {
                skipWhitespace()
                guard let isTun = readKeyIsTun() else { return .malformed }
                skipWhitespace()
                guard index < bytes.count, bytes[index] == 0x3A else { return .malformed } // ':'
                index += 1
                skipWhitespace()
                guard index < bytes.count else { return .malformed }
                if isTun {
                    if bytes[index] == 0x7B { // '{'
                        let valueStart = index
                        guard skipValue() else { return .malformed }
                        return .found(valueStart..<index)
                    } else {
                        guard skipValue() else { return .malformed }
                        return .notFound
                    }
                } else {
                    guard skipValue() else { return .malformed }
                }
                skipWhitespace()
                guard index < bytes.count else { return .malformed }
                if bytes[index] == 0x2C { // ','
                    index += 1
                    continue
                }
                if bytes[index] == 0x7D { // '}'
                    index += 1
                    return .notFound
                }
                return .malformed
            }
            return .malformed
        }

        private mutating func skipWhitespace() {
            while index < bytes.count && ProviderSupport.isASCIIWhitespace(bytes[index]) {
                index += 1
            }
        }

        private mutating func readKeyIsTun() -> Bool? {
            guard index < bytes.count, bytes[index] == 0x22 else { return nil } // '"'
            index += 1
            let contentStart = index
            var hasEscape = false
            while index < bytes.count {
                let b = bytes[index]
                if b == 0x22 { // '"'
                    let contentEnd = index
                    index += 1
                    if !hasEscape {
                        return (contentEnd - contentStart) == 3
                            && bytes[contentStart] == 0x74 // 't'
                            && bytes[contentStart + 1] == 0x75 // 'u'
                            && bytes[contentStart + 2] == 0x6E // 'n'
                    }
                    // Escaped key (e.g. "\u0074un") is short; avoid allocating for long keys.
                    guard (contentEnd - contentStart) <= 24, let base = bytes.baseAddress else {
                        return false
                    }
                    let rawStart = contentStart - 1
                    let rawCount = (contentEnd + 1) - rawStart
                    return autoreleasepool {
                        let slice = Data(
                            bytesNoCopy: UnsafeMutableRawPointer(mutating: base.advanced(by: rawStart)),
                            count: rawCount,
                            deallocator: .none
                        )
                        guard let decoded = try? JSONSerialization.jsonObject(
                            with: slice,
                            options: .fragmentsAllowed
                        ) as? String else {
                            return false
                        }
                        return decoded == "tun"
                    }
                } else if b == 0x5C { // '\'
                    hasEscape = true
                    index += 1
                    guard index < bytes.count else { return nil }
                    index += 1
                } else {
                    index += 1
                }
            }
            return nil
        }

        private mutating func skipString() -> Bool {
            guard index < bytes.count, bytes[index] == 0x22 else { return false }
            index += 1
            while index < bytes.count {
                let b = bytes[index]
                index += 1
                if b == 0x22 { return true }
                if b == 0x5C {
                    guard index < bytes.count else { return false }
                    index += 1
                }
            }
            return false
        }

        private mutating func skipValue() -> Bool {
            skipWhitespace()
            guard index < bytes.count else { return false }
            let first = bytes[index]
            if first == 0x22 {
                return skipString()
            }
            if first == 0x7B || first == 0x5B { // '{' or '['
                var depth = 0
                while index < bytes.count {
                    let b = bytes[index]
                    if b == 0x22 {
                        guard skipString() else { return false }
                    } else if b == 0x7B || b == 0x5B {
                        depth += 1
                        index += 1
                    } else if b == 0x7D || b == 0x5D {
                        depth -= 1
                        index += 1
                        if depth == 0 { return true }
                    } else {
                        index += 1
                    }
                }
                return false
            }
            let start = index
            while index < bytes.count {
                let b = bytes[index]
                if b == 0x2C || b == 0x7D || b == 0x5D || ProviderSupport.isASCIIWhitespace(b) {
                    break
                }
                index += 1
            }
            return index > start
        }
    }

    private static func tuning(fromJSONObject tun: [String: Any]) -> TunnelNetworkTuning {
        var routes: [String] = []
        for key in ["route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address"] {
            if let raw = tun[key], let items = stringArray(from: raw) {
                routes.append(contentsOf: items)
            }
        }
        let mtu = tun["mtu"].flatMap(parseInt)
        let dnsHijack: [String]?
        if let rawDns = tun["dns-hijack"], !(rawDns is NSNull) {
            dnsHijack = stringArray(from: rawDns)
        } else {
            dnsHijack = nil
        }
        return TunnelNetworkTuning(routeExcludeAddress: routes, mtu: mtu, dnsHijack: dnsHijack)
    }

    private static func decodeTunJSONObject(_ bytes: UnsafeBufferPointer<UInt8>,
                                            range: Range<Int>) -> TunnelNetworkTuning? {
        guard let base = bytes.baseAddress, range.lowerBound <= range.upperBound else {
            return nil
        }
        return autoreleasepool {
            let sliceData = Data(
                bytesNoCopy: UnsafeMutableRawPointer(mutating: base.advanced(by: range.lowerBound)),
                count: range.count,
                deallocator: .none
            )
            guard let tun = try? JSONSerialization.jsonObject(with: sliceData) as? [String: Any] else {
                return nil
            }
            return tuning(fromJSONObject: tun)
        }
    }

    private static func parseCompactJSONTuning(bytes: UnsafeBufferPointer<UInt8>,
                                               startIndex: Int) -> TunnelNetworkTuning? {
        var scanner = JSONByteScanner(bytes: bytes, index: startIndex)
        switch scanner.extractTopLevelTunObject() {
        case .found(let range):
            return decodeTunJSONObject(bytes, range: range)
        case .notFound:
            return TunnelNetworkTuning()
        case .malformed:
            return nil
        }
    }

    private static func parseYAMLTuning(bytes: UnsafeBufferPointer<UInt8>,
                                        startIndex: Int) -> TunnelNetworkTuning {
        var inTun = false
        var tunIndent: Int?
        var activeListKey: String?
        var activeListKeyIndent = 0
        var routeExcludes: [String] = []
        var mtu: Int?
        var dnsHijack: [String]?

        var lineStart = startIndex
        let count = bytes.count
        while lineStart < count {
            var lineEnd = lineStart
            while lineEnd < count && bytes[lineEnd] != 0x0A {
                lineEnd += 1
            }
            let nextLineStart = lineEnd < count ? lineEnd + 1 : count
            var contentEnd = lineEnd
            if contentEnd > lineStart && bytes[contentEnd - 1] == 0x0D {
                contentEnd -= 1
            }

            if !inTun {
                // Skip blank, comment, and indented lines without allocating Strings.
                if contentEnd > lineStart {
                    let first = bytes[lineStart]
                    if first == 0x74 || first == 0x22 || first == 0x27 { // 't', '"', '\''
                        let line = String(decoding: bytes[lineStart..<contentEnd], as: UTF8.self)
                        let trimmed = line.trimmingCharacters(in: .whitespaces)
                        if let colon = trimmed.firstIndex(of: ":") {
                            let key = unquoteYAMLScalar(String(trimmed[..<colon]))
                            if key == "tun" {
                                let rest = stripYAMLComment(String(trimmed[trimmed.index(after: colon)...]))
                                    .trimmingCharacters(in: .whitespaces)
                                if rest.isEmpty {
                                    inTun = true
                                    tunIndent = nil
                                    activeListKey = nil
                                } else if rest.hasPrefix("{") && rest.hasSuffix("}") {
                                    let inlineData = Data(rest.utf8)
                                    let parsed: TunnelNetworkTuning? = autoreleasepool {
                                        guard let obj = try? JSONSerialization.jsonObject(with: inlineData) as? [String: Any] else {
                                            return nil
                                        }
                                        return tuning(fromJSONObject: obj)
                                    }
                                    if let parsed {
                                        return parsed
                                    }
                                }
                            }
                        }
                    }
                }
                lineStart = nextLineStart
                continue
            }

            // Inside `tun:`: count leading spaces and skip empty/comment lines in bytes first.
            var indentEnd = lineStart
            while indentEnd < contentEnd && bytes[indentEnd] == 0x20 {
                indentEnd += 1
            }
            let indent = indentEnd - lineStart
            var firstNonSpace = indentEnd
            while firstNonSpace < contentEnd && (bytes[firstNonSpace] == 0x20 || bytes[firstNonSpace] == 0x09) {
                firstNonSpace += 1
            }
            if firstNonSpace == contentEnd || bytes[firstNonSpace] == 0x23 { // empty or '#'
                lineStart = nextLineStart
                continue
            }

            // Stop immediately as soon as the next top-level section begins.
            if indent == 0 {
                break
            }
            if tunIndent == nil {
                tunIndent = indent
            }
            let baseIndent = tunIndent ?? indent

            let trimmed = String(decoding: bytes[firstNonSpace..<contentEnd], as: UTF8.self)
                .trimmingCharacters(in: .whitespaces)

            if let listKey = activeListKey {
                if (trimmed == "-" || trimmed.hasPrefix("- ")) && indent >= activeListKeyIndent {
                    let itemRaw = trimmed.count > 1 ? String(trimmed.dropFirst(1)) : ""
                    let item = unquoteYAMLScalar(stripYAMLComment(itemRaw))
                    if !item.isEmpty {
                        if listKey == "dns-hijack" {
                            dnsHijack = (dnsHijack ?? []) + [item]
                        } else {
                            routeExcludes.append(item)
                        }
                    }
                    lineStart = nextLineStart
                    continue
                } else if indent <= activeListKeyIndent {
                    activeListKey = nil
                } else {
                    lineStart = nextLineStart
                    continue
                }
            }

            guard indent == baseIndent, let colon = trimmed.firstIndex(of: ":") else {
                lineStart = nextLineStart
                continue
            }
            let key = unquoteYAMLScalar(String(trimmed[..<colon]))
            let rawValue = stripYAMLComment(String(trimmed[trimmed.index(after: colon)...]))
                .trimmingCharacters(in: .whitespaces)
            switch key {
            case "mtu":
                let scalar = unquoteYAMLScalar(rawValue)
                if let parsed = Int(scalar) {
                    mtu = parsed
                }
            case "route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address":
                if rawValue.isEmpty {
                    activeListKey = key
                    activeListKeyIndent = indent
                } else if rawValue.hasPrefix("[") && rawValue.hasSuffix("]") {
                    routeExcludes.append(contentsOf: parseYAMLFlowList(rawValue))
                } else if rawValue != "null" && rawValue != "~" {
                    let scalar = unquoteYAMLScalar(rawValue)
                    if !scalar.isEmpty { routeExcludes.append(scalar) }
                }
            case "dns-hijack":
                if rawValue.isEmpty {
                    activeListKey = key
                    activeListKeyIndent = indent
                } else if rawValue.hasPrefix("[") && rawValue.hasSuffix("]") {
                    dnsHijack = parseYAMLFlowList(rawValue)
                } else if rawValue != "null" && rawValue != "~" {
                    let scalar = unquoteYAMLScalar(rawValue)
                    dnsHijack = scalar.isEmpty ? nil : [scalar]
                }
            default:
                break
            }
            lineStart = nextLineStart
        }
        return TunnelNetworkTuning(routeExcludeAddress: routeExcludes, mtu: mtu, dnsHijack: dnsHijack)
    }

    private static func stripYAMLComment(_ raw: String) -> String {
        var inSingle = false
        var inDouble = false
        var escaped = false
        var prevWasWhitespace = true
        var result = ""
        for ch in raw {
            if inDouble {
                result.append(ch)
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inDouble = false
                }
                prevWasWhitespace = false
                continue
            }
            if inSingle {
                result.append(ch)
                if ch == "'" {
                    inSingle = false
                }
                prevWasWhitespace = false
                continue
            }
            if ch == "#" && prevWasWhitespace {
                break
            }
            if ch == "\"" {
                inDouble = true
            } else if ch == "'" {
                inSingle = true
            }
            result.append(ch)
            prevWasWhitespace = (ch == " " || ch == "\t")
        }
        return result
    }

    private static func unquoteYAMLScalar(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2 else { return trimmed }
        if trimmed.hasPrefix("'") && trimmed.hasSuffix("'") {
            return String(trimmed.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
        }
        if trimmed.hasPrefix("\"") && trimmed.hasSuffix("\"") {
            let inner = String(trimmed.dropFirst().dropLast())
            var out = ""
            var escaped = false
            for ch in inner {
                if escaped {
                    switch ch {
                    case "n": out.append("\n")
                    case "t": out.append("\t")
                    case "\\": out.append("\\")
                    case "\"": out.append("\"")
                    default: out.append(ch)
                    }
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else {
                    out.append(ch)
                }
            }
            return out
        }
        return trimmed
    }

    private static func parseYAMLFlowList(_ raw: String) -> [String] {
        guard raw.hasPrefix("[") && raw.hasSuffix("]") else { return [] }
        let inner = String(raw.dropFirst().dropLast())
        var items: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var escaped = false
        for ch in inner {
            if inDouble {
                current.append(ch)
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inDouble = false
                }
                continue
            }
            if inSingle {
                current.append(ch)
                if ch == "'" {
                    inSingle = false
                }
                continue
            }
            if ch == "," {
                let value = unquoteYAMLScalar(current)
                if !value.isEmpty { items.append(value) }
                current = ""
            } else {
                if ch == "\"" { inDouble = true }
                else if ch == "'" { inSingle = true }
                current.append(ch)
            }
        }
        let tail = unquoteYAMLScalar(current)
        if !tail.isEmpty { items.append(tail) }
        return items
    }
}

enum ParsedExcludedRoute: Equatable {
    case ipv4(address: String, subnetMask: String, prefixLength: Int)
    case ipv6(address: String, prefixLength: Int)

    var canonicalCIDR: String {
        switch self {
        case .ipv4(let address, _, let prefixLength):
            return "\(address)/\(prefixLength)"
        case .ipv6(let address, let prefixLength):
            return "\(address)/\(prefixLength)"
        }
    }
}

struct TunnelTuningOverrides: Equatable {
    var routeExcludeAddress: [String]? = nil
    var hasMTU: Bool = false
    var mtu: Int? = nil
    var hasDnsHijack: Bool = false
    var dnsHijack: [String]? = nil

    var isEmpty: Bool {
        routeExcludeAddress == nil && !hasMTU && !hasDnsHijack
    }
}

struct TunnelNetworkTuning: Equatable {
    var routeExcludeAddress: [String]
    /// Custom MTU in `576...9000`; `nil` uses `ProviderSupport.mtu` (9000).
    var mtu: Int?
    /// `nil` keeps the default DNS hijack; `[]` disables DNS hijack; non-empty
    /// entries specify explicit hijack targets.
    var dnsHijack: [String]?

    init(routeExcludeAddress: [String] = [], mtu: Int? = nil, dnsHijack: [String]? = nil) {
        self.routeExcludeAddress = Self.normalizeRouteExcludes(routeExcludeAddress)
        self.mtu = Self.normalizeMTU(mtu)
        self.dnsHijack = dnsHijack.map(Self.normalizeDnsHijack)
    }

    var effectiveMTU: Int {
        Self.normalizeMTU(mtu) ?? ProviderSupport.mtu
    }

    static func normalizeMTU(_ raw: Int?) -> Int? {
        guard let value = raw, value != 0,
              (ProviderSupport.minMTU...ProviderSupport.maxMTU).contains(value) else {
            return nil
        }
        return value
    }

    static func normalizeRouteExcludes(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for entry in entries {
            guard let parsed = ProviderSupport.parseExcludedRoute(entry),
                  seen.insert(parsed.canonicalCIDR).inserted else {
                continue
            }
            out.append(parsed.canonicalCIDR)
        }
        return out
    }

    static func normalizeDnsHijack(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for raw in entries {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, seen.insert(trimmed).inserted else { continue }
            out.append(trimmed)
        }
        return out
    }
}

extension NETunnelProviderProtocol {
    var appGroupId: String? {
        providerConfiguration?[AppGroupLayout.groupKey] as? String
    }

    var requestedVersion: String? {
        providerConfiguration?[AppGroupLayout.versionKey] as? String
    }
}


/// Track network identity independently of cost/Low Data Mode changes.
private struct TunnelRoute: Equatable {
    let interfaces: Set<Int>
    let gateways: Set<Network.NWEndpoint>
    let ipv4: Bool
    let ipv6: Bool

    init(_ path: Network.NWPath) {
        interfaces = Set(path.availableInterfaces.filter { path.usesInterfaceType($0.type) }.map(\.index))
        gateways = Set(path.gateways)
        ipv4 = path.supportsIPv4
        ipv6 = path.supportsIPv6
    }
}

struct TunnelPathChanges<Route: Equatable> {
    enum Action { case none, cancel, schedule }
    private var applied: Route?
    private var pending: Route?
    private(set) var offline = false

    mutating func observe(_ route: Route?) -> Action {
        guard let route else {
            offline = true
            guard pending != nil else { return .none }
            pending = nil
            return .cancel
        }
        if !offline, applied == nil {
            applied = route
            return .none
        }
        if !offline, applied == route {
            guard pending != nil else { return .none }
            pending = nil
            return .cancel
        }
        guard pending != route else { return .none }
        pending = route
        return .schedule
    }

    mutating func cancelPending() { pending = nil }

    mutating func apply() {
        applied = pending
        pending = nil
        offline = false
    }
}

/// Start, stop and all delivered callbacks run on the provider's command queue.
final class TunnelPathMonitor {
    private let monitor = NWPathMonitor()
    private var changes = TunnelPathChanges<TunnelRoute>()
    private var pending: DispatchWorkItem?

    func start(on queue: DispatchQueue, offline: @escaping () -> Void = {}, recovery: @escaping () -> Void) {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            guard path.status != .requiresConnection else {
                self.pending?.cancel()
                self.pending = nil
                self.changes.cancelPending()
                return
            }
            let firstLoss = path.status == .unsatisfied && !self.changes.offline
            let action = self.changes.observe(path.status == .satisfied ? TunnelRoute(path) : nil)
            if firstLoss { offline() }
            switch action {
            case .none: return
            case .cancel:
                self.pending?.cancel()
                self.pending = nil
            case .schedule:
                self.pending?.cancel()
                let update = DispatchWorkItem { [weak self] in
                    guard let self else { return }
                    self.pending = nil
                    self.changes.apply()
                    recovery()
                }
                self.pending = update
                queue.asyncAfter(deadline: .now() + .milliseconds(500), execute: update)
            }
        }
        monitor.start(queue: queue)
    }

    func cancel() {
        pending?.cancel()
        pending = nil
        monitor.pathUpdateHandler = nil
        monitor.cancel()
    }
}
