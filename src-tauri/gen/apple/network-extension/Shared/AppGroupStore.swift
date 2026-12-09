import Darwin
import CryptoKit
import Foundation

/// Versioned resources shared by the host and both extensions.
///
///   <AppGroup>/
///     current.json                        active and previous resource versions
///     versions/<version>/manifest.json    see SharedManifest
///     versions/<version>/config.yaml      patched engine config (no secrets)
///     versions/<version>/<assets...>      geo (mmdb/mrs/dat) and any file the
///                                         config references by relative path
///     status/<engine>.json                last start/stop result per extension
///     .resource-leases/<version>           locked while an engine uses that version
///
/// The host copies a staging directory, writes manifest.json with the size and
/// SHA-256 of every file, validates everything and only then switches
/// current.json. An extension validates the active version before it starts
/// and never deletes the version it is running.
enum AppGroupLayout {
    static let currentFile = "current.json"
    static let manifestFile = "manifest.json"
    static let versionsDir = "versions"
    static let configFile = "config.yaml"
    static let shortcutsIndexFile = "shortcuts-index.json"

    /// NETunnelProviderProtocol.providerConfiguration keys.
    static let groupKey = "appGroup"
    static let versionKey = "configVersion"
    static let extensionKey = "extensionId"
}

/// Compact read-only snapshot written by the host for Apple Shortcuts
/// `AppEntity` / `EntityQuery` pickers so profiles, proxy groups, and nodes
/// can be enumerated without launching the WebView UI.
struct ShortcutsIndex: Codable, Equatable {
    struct ProfileEntry: Codable, Equatable {
        var id: String
        var name: String
        var active: Bool?
    }

    struct GroupEntry: Codable, Equatable {
        var name: String
        var kind: String?
        var current: String?
        var nodes: [String]
    }

    struct NodeRef: Equatable {
        var id: String
        var group: String
        var name: String
    }

    static let nodeIdSeparator = "\u{1f}"

    var mode: String?
    var activeProfileId: String?
    var profiles: [ProfileEntry]
    var groups: [GroupEntry]
    var updatedAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case mode
        case activeProfileId
        case profiles
        case groups
        case updatedAtMs
    }

    init(mode: String? = nil,
         activeProfileId: String? = nil,
         profiles: [ProfileEntry] = [],
         groups: [GroupEntry] = [],
         updatedAtMs: UInt64? = nil) {
        self.mode = mode
        self.activeProfileId = activeProfileId
        self.profiles = profiles
        self.groups = groups
        self.updatedAtMs = updatedAtMs
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        mode = try container.decodeIfPresent(String.self, forKey: .mode)
        activeProfileId = try container.decodeIfPresent(String.self, forKey: .activeProfileId)
        profiles = try container.decodeIfPresent([ProfileEntry].self, forKey: .profiles) ?? []
        groups = try container.decodeIfPresent([GroupEntry].self, forKey: .groups) ?? []
        updatedAtMs = try container.decodeIfPresent(UInt64.self, forKey: .updatedAtMs)
    }

    static func encodeNodeId(group: String, node: String) -> String {
        "\(group)\(nodeIdSeparator)\(node)"
    }

    static func decodeNodeId(_ id: String) -> (group: String, node: String)? {
        guard let range = id.range(of: nodeIdSeparator) else { return nil }
        let group = String(id[..<range.lowerBound])
        let node = String(id[range.upperBound...])
        guard !group.isEmpty, !node.isEmpty else { return nil }
        return (group, node)
    }

    func sanitized() -> ShortcutsIndex {
        var seenProfiles = Set<String>()
        let cleanProfiles = profiles.compactMap { entry -> ProfileEntry? in
            let id = entry.id.trimmingCharacters(in: .whitespacesAndNewlines)
            let name = entry.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !id.isEmpty, !name.isEmpty, seenProfiles.insert(id).inserted else { return nil }
            return ProfileEntry(id: id, name: name, active: entry.active)
        }

        var seenGroups = Set<String>()
        let cleanGroups = groups.compactMap { entry -> GroupEntry? in
            let name = entry.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, seenGroups.insert(name).inserted else { return nil }
            var seenNodes = Set<String>()
            let cleanNodes = entry.nodes.compactMap { raw -> String? in
                let node = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !node.isEmpty, seenNodes.insert(node).inserted else { return nil }
                return node
            }
            guard !cleanNodes.isEmpty else { return nil }
            return GroupEntry(name: name, kind: entry.kind, current: entry.current, nodes: cleanNodes)
        }

        return ShortcutsIndex(
            mode: mode,
            activeProfileId: activeProfileId,
            profiles: cleanProfiles,
            groups: cleanGroups,
            updatedAtMs: updatedAtMs
        )
    }

    func allNodeRefs() -> [NodeRef] {
        var result: [NodeRef] = []
        for group in groups {
            for node in group.nodes {
                result.append(NodeRef(
                    id: Self.encodeNodeId(group: group.name, node: node),
                    group: group.name,
                    name: node
                ))
            }
        }
        return result
    }

    func nodeRefs(forIdentifiers identifiers: [String]) -> [NodeRef] {
        let all = allNodeRefs()
        let byId = Dictionary(all.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var result: [NodeRef] = []
        var seen = Set<String>()
        for identifier in identifiers {
            if let exact = byId[identifier], seen.insert(exact.id).inserted {
                result.append(exact)
                continue
            }
            if let match = all.first(where: { $0.name == identifier }), seen.insert(match.id).inserted {
                result.append(match)
            }
        }
        return result
    }
}

struct SharedManifest: Codable {
    struct FileEntry: Codable, Equatable {
        let sha256: String
        let size: Int
    }

    struct Options: Codable, Equatable {
        var logLevel: String?
        var loopbackListen: String?
        var loopbackFraction: Double?
        /// Recorded geo asset names (informational).
        var geo: [String: String]?
    }

    var version: String
    /// Engines able to consume this resource set ("mihomo", "rust").
    var engines: [String]
    var appVersion: String?
    var createdAt: String?
    var files: [String: FileEntry]
    var options: Options?
}

struct ActiveVersionRecord: Codable {
    var active: String
    var previous: String? = nil
    /// The running resource version whose inbound settings were applied live.
    var preparedFrom: String? = nil
}

enum AppGroupError: Int, Error, CustomStringConvertible {
    case missingGroup = 1
    case missingVersion = 2
    case corruptManifest = 3
    case fileMismatch = 4
    case engineMismatch = 5
    case hostNotReady = 6

    var description: String {
        switch self {
        case .missingGroup: return "App Group container is not available (entitlement missing?)"
        case .missingVersion: return "No prepared resource version (current.json missing)"
        case .corruptManifest: return "manifest.json is missing or invalid"
        case .fileMismatch: return "A resource file failed size or SHA-256 validation"
        case .engineMismatch: return "The resource set was not prepared for this engine"
        case .hostNotReady: return "The host did not provide a configuration"
        }
    }

    var nsError: NSError {
        NSError(domain: BillowVPNError.domain, code: rawValue, userInfo: [NSLocalizedDescriptionKey: description])
    }
}

/// Kept by an engine from resource validation through native shutdown. The
/// OS closes the descriptor even if the extension exits without a status update.
final class AppGroupResourceLease {
    private let fd: Int32

    fileprivate init(fd: Int32) { self.fd = fd }

    deinit { close(fd) }
}

final class AppGroupStore {
    let groupId: String
    let rootURL: URL
    private let fm = FileManager.default

    convenience init?(groupId: String) {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId) else {
            return nil
        }
        self.init(rootURL: url, groupId: groupId)
    }

    /// Testable root: the packaging smoke (`tool/ios/verify-app-group.sh`)
    /// validates the manifest merge without a signed App Group entitlement.
    init(rootURL: URL, groupId: String) {
        self.groupId = groupId
        self.rootURL = rootURL
    }

    var currentURL: URL { rootURL.appendingPathComponent(AppGroupLayout.currentFile) }
    var versionsURL: URL { rootURL.appendingPathComponent(AppGroupLayout.versionsDir) }
    var shortcutsIndexURL: URL { rootURL.appendingPathComponent(AppGroupLayout.shortcutsIndexFile) }
    private var leasesURL: URL { rootURL.appendingPathComponent(".resource-leases", isDirectory: true) }
    private var retiredURL: URL { rootURL.appendingPathComponent(".retired-versions", isDirectory: true) }

    func versionURL(_ version: String) -> URL {
        versionsURL.appendingPathComponent(version, isDirectory: true)
    }

    func activeVersion() throws -> String {
        try activeRecord().active
    }

    private func activeRecord() throws -> ActiveVersionRecord {
        guard let data = try? Data(contentsOf: currentURL),
              let record = try? JSONDecoder().decode(ActiveVersionRecord.self, from: data),
              !record.active.isEmpty,
              fm.fileExists(atPath: versionURL(record.active).path)
        else {
            throw AppGroupError.missingVersion
        }
        return record
    }

    // The host and its extensions share the manifest and its files. Keep
    // validation, publication and pruning consistent across processes.
    private func withResourceLock<T>(_ mode: Int32, _ body: () throws -> T) throws -> T {
        let path = rootURL.appendingPathComponent(".resources.lock").path
        let fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        defer { close(fd) }
        while flock(fd, mode) != 0 {
            if errno != EINTR { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        }
        return try body()
    }

    func acquireResources(_ requestedVersion: String?, expectedEngine: String) throws
        -> (SharedManifest, URL, AppGroupResourceLease) {
        try withResourceLock(LOCK_SH) {
            let version = try requestedVersion ?? activeVersion()
            guard !version.isEmpty, !version.contains("/"), !version.contains("..") else {
                throw AppGroupError.corruptManifest
            }
            let dir = versionURL(version)
            let manifest = try validate(dir, version: version, engine: expectedEngine)
            try fm.createDirectory(at: leasesURL, withIntermediateDirectories: true)
            let fd = open(leaseURL(version).path, O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR)
            guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            let lease = AppGroupResourceLease(fd: fd)
            while flock(fd, LOCK_SH) != 0 {
                if errno != EINTR { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            }
            return (manifest, dir, lease)
        }
    }

    private func leaseURL(_ version: String) -> URL {
        leasesURL.appendingPathComponent(version)
    }

    /// Validates manifest.json and every listed file. Returns the manifest and
    /// the version directory.
    func validatedResources(_ version: String, expectedEngine: String) throws -> (SharedManifest, URL) {
        guard !version.isEmpty, !version.contains("/"), !version.contains("..") else {
            throw AppGroupError.corruptManifest
        }
        let dir = versionURL(version)
        return try withResourceLock(LOCK_SH) {
            (try validate(dir, version: version, engine: expectedEngine), dir)
        }
    }

    private func readManifest(_ dir: URL, version: String, engine: String) throws -> SharedManifest {
        let manifestURL = dir.appendingPathComponent(AppGroupLayout.manifestFile)
        guard let data = try? Data(contentsOf: manifestURL),
              let manifest = try? JSONDecoder().decode(SharedManifest.self, from: data)
        else {
            throw AppGroupError.corruptManifest
        }
        guard manifest.version == version else { throw AppGroupError.corruptManifest }
        guard manifest.engines.contains(engine) else { throw AppGroupError.engineMismatch }
        return manifest
    }

    private func validate(_ dir: URL, version: String, engine: String) throws -> SharedManifest {
        let manifest = try readManifest(dir, version: version, engine: engine)
        for (path, entry) in manifest.files {
            let fileURL = dir.appendingPathComponent(path)
            guard let attrs = try? fm.attributesOfItem(atPath: fileURL.path),
                  let size = attrs[.size] as? Int, size == entry.size,
                  let digest = try? FileDigest.sha256Hex(fileURL),
                  digest.caseInsensitiveCompare(entry.sha256) == .orderedSame
            else {
                throw AppGroupError.fileMismatch
            }
        }
        return manifest
    }

    /// Copies `stagedDir` over versions/<version>, merges the engine list with
    /// the existing manifest, writes and validates the manifest, then
    /// activates it. Everything is written before current.json changes, so a
    /// failure leaves the previous version active.
    ///
    /// The directory is merged instead of removed: the host prepares one
    /// version and both packet-tunnel extensions must validate the same
    /// `versions/<version>` tree. Preparing for the second engine therefore
    /// keeps the first engine in `manifest.engines` and keeps any file the
    /// other engine needs.
    @discardableResult
    func prepareVersion(version: String, stagedDir: URL, engines: [String], options: SharedManifest.Options?,
                        appVersion: String?, makeActive: Bool = true,
                        identifyByContents: Bool = false, reclaimSuperseded: Bool = false) throws -> SharedManifest {
        guard !version.isEmpty, !version.contains("/"), !version.contains("..") else {
            throw AppGroupError.corruptManifest
        }
        let stagedFiles = try listedFiles(stagedDir)
        guard stagedFiles[AppGroupLayout.configFile] != nil else {
            throw AppGroupError.corruptManifest
        }
        guard let first = engines.first else { throw AppGroupError.engineMismatch }
        let resourceVersion: String
        if identifyByContents {
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            let digest = try SHA256.hash(data: encoder.encode(stagedFiles))
            resourceVersion = "rust-" + digest.prefix(16).map { String(format: "%02x", $0) }.joined()
        } else {
            resourceVersion = version
        }
        let (manifest, retired) = try withResourceLock(LOCK_EX) {
            let manifest = try publish(version: resourceVersion, stagedDir: stagedDir, stagedFiles: stagedFiles,
                                       engines: engines, first: first, options: options, appVersion: appVersion,
                                       makeActive: makeActive)
            guard makeActive && reclaimSuperseded, let record = try? activeRecord() else { return (manifest, [URL]()) }
            let retired = retireUnusedVersions(active: record.active, keeping: record.previous.map { [$0] } ?? [])
            return (manifest, retired)
        }
        for dir in retired { try? fm.removeItem(at: dir) }
        return manifest
    }

    /// Publishes a prepared version after the host verified the live session.
    func activateVersion(_ version: String, expectedEngine: String, preparedFrom: String? = nil) throws {
        guard !version.isEmpty, !version.contains("/"), !version.contains("..") else {
            throw AppGroupError.corruptManifest
        }
        try withResourceLock(LOCK_EX) {
            _ = try readManifest(versionURL(version), version: version, engine: expectedEngine)
            try writeActiveVersion(version, preparedFrom: preparedFrom)
        }
    }

    /// A settings-only publication can be the recovery target while the live
    /// extension still holds its original resource tree.
    func recoveryVersion(from runningVersion: String, expectedEngine: String) throws -> String? {
        try withResourceLock(LOCK_SH) {
            let record = try activeRecord()
            guard record.active == runningVersion || record.preparedFrom == runningVersion else { return nil }
            _ = try readManifest(versionURL(record.active), version: record.active, engine: expectedEngine)
            return record.active
        }
    }

    private func writeActiveVersion(_ version: String, preparedFrom: String? = nil) throws {
        let current = try? activeRecord()
        if current?.active == version && current?.preparedFrom == preparedFrom { return }
        let previous = current?.active == version ? current?.previous : current?.active
        let record = ActiveVersionRecord(active: version, previous: previous, preparedFrom: preparedFrom)
        try JSONEncoder().encode(record).write(to: currentURL, options: .atomic)
    }

    private func publish(version: String, stagedDir: URL, stagedFiles: [String: SharedManifest.FileEntry],
                         engines: [String], first: String, options: SharedManifest.Options?,
                         appVersion: String?, makeActive: Bool) throws -> SharedManifest {
        let target = versionURL(version)
        try fm.createDirectory(at: versionsURL, withIntermediateDirectories: true)
        let previous = (try? Data(contentsOf: target.appendingPathComponent(AppGroupLayout.manifestFile)))
            .flatMap { try? JSONDecoder().decode(SharedManifest.self, from: $0) }
        let active = try? activeVersion()
        if let previous, previous.files == stagedFiles, previous.options == options,
           previous.appVersion == appVersion, engines.allSatisfy(previous.engines.contains),
           (try? validate(target, version: version, engine: first)) != nil {
            if makeActive && active != version { try writeActiveVersion(version) }
            return previous
        }

        // Use a sibling on the same filesystem for an atomic directory swap.
        // A left-over candidate from an interrupted prepare is eligible for prune.
        let candidate = versionsURL.appendingPathComponent(".prepare-" + UUID().uuidString)
        defer { try? fm.removeItem(at: candidate) }
        let replacing = fm.fileExists(atPath: target.path)
        if replacing {
            try fm.copyItem(at: target, to: candidate)
        } else {
            try fm.createDirectory(at: candidate, withIntermediateDirectories: false)
        }
        try mergeContents(of: stagedDir, into: candidate)
        var merged = engines
        var files = stagedFiles
        if let previous {
            for engine in previous.engines where !merged.contains(engine) {
                merged.append(engine)
            }
            if previous.engines.contains(where: { !engines.contains($0) }) {
                files.merge(previous.files) { staged, _ in staged }
            }
        }
        let manifest = SharedManifest(
            version: version,
            engines: merged,
            appVersion: appVersion,
            createdAt: ISO8601DateFormatter().string(from: Date()),
            files: files,
            options: options
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(manifest).write(to: candidate.appendingPathComponent(AppGroupLayout.manifestFile),
                                           options: .atomic)
        _ = try validate(candidate, version: version, engine: first)
        if replacing {
            guard renamex_np(candidate.path, target.path, UInt32(RENAME_SWAP)) == 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        } else {
            try fm.moveItem(at: candidate, to: target)
        }
        if makeActive && active != version { try writeActiveVersion(version) }
        return manifest
    }

    /// Copies every file from `source` into `destination`, replacing files but
    /// leaving destination-only files in place (they belong to the other
    /// engine's view of the same version).
    private func mergeContents(of source: URL, into destination: URL) throws {
        let keys: [URLResourceKey] = [.isDirectoryKey, .isRegularFileKey]
        guard let walker = fm.enumerator(at: source, includingPropertiesForKeys: keys) else {
            return
        }
        let base = source.standardizedFileURL.path
        for case let url as URL in walker {
            let values = try url.resourceValues(forKeys: Set(keys))
            let path = url.standardizedFileURL.path
            guard path.hasPrefix(base + "/") else { continue }
            let relative = String(path.dropFirst(base.count + 1))
            if relative == AppGroupLayout.manifestFile { continue }
            let target = destination.appendingPathComponent(relative)
            if values.isDirectory == true {
                try fm.createDirectory(at: target, withIntermediateDirectories: true)
                continue
            }
            guard values.isRegularFile == true else { continue }
            try fm.createDirectory(at: target.deletingLastPathComponent(),
                                   withIntermediateDirectories: true)
            if fm.fileExists(atPath: target.path) {
                try fm.removeItem(at: target)
            }
            try fm.copyItem(at: url, to: target)
        }
    }

    /// Keeps active, requested and in-use versions. Detach unused directories
    /// under the resource lock, then unlink their files without delaying starts.
    func prune(keeping: [String]) {
        let retired = try? withResourceLock(LOCK_EX) {
            retireUnusedVersions(active: try activeVersion(), keeping: keeping)
        }
        for dir in retired ?? [] { try? fm.removeItem(at: dir) }
    }

    /// Requires the exclusive resource lock, so a new engine cannot acquire
    /// a lease between the lock check and the rename.
    private func retireUnusedVersions(active: String, keeping: [String]) -> [URL] {
        var keep = Set(keeping + [active])
        // An older extension may still be running during an app update. New
        // status records identify themselves so a stale record cannot pin a
        // version after its process has released the OS lock.
        for engine in ["mihomo", "rust"] {
            if let status = readStatus(engine: engine), status.running, let version = status.version,
               status.hasResourceLease != true || !fm.fileExists(atPath: leaseURL(version).path) {
                keep.insert(version)
            }
        }
        guard let entries = try? fm.contentsOfDirectory(at: versionsURL, includingPropertiesForKeys: nil) else { return [] }
        do { try fm.createDirectory(at: retiredURL, withIntermediateDirectories: true) }
        catch { return [] }
        var retired = (try? fm.contentsOfDirectory(at: retiredURL, includingPropertiesForKeys: nil)) ?? []
        for entry in entries {
            let version = entry.lastPathComponent
            if keep.contains(version) || isVersionLeased(version) { continue }
            let removed = retiredURL.appendingPathComponent(UUID().uuidString, isDirectory: true)
            do {
                try fm.moveItem(at: entry, to: removed)
                retired.append(removed)
                try? fm.removeItem(at: leaseURL(version))
            } catch { continue }
        }
        return retired
    }

    private func isVersionLeased(_ version: String) -> Bool {
        let fd = open(leaseURL(version).path, O_RDWR | O_CLOEXEC)
        guard fd >= 0 else { return errno != ENOENT }
        defer { close(fd) }
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if errno != EINTR { return true }
        }
        return false
    }

    /// Status file written by an extension at start/stop.
    func readStatus(engine: String) -> ProviderStatus? {
        let url = rootURL.appendingPathComponent("status/\(engine).json")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return ProviderSupport.decodeStatus(data)
    }

    /// Read-only index consumed by iOS App Intents (`EntityQuery`).
    func readShortcutsIndex() -> ShortcutsIndex? {
        guard let data = try? Data(contentsOf: shortcutsIndexURL),
              let index = try? JSONDecoder().decode(ShortcutsIndex.self, from: data) else {
            return nil
        }
        return index.sanitized()
    }

    @discardableResult
    func writeShortcutsIndex(_ index: ShortcutsIndex) throws -> ShortcutsIndex {
        let clean = index.sanitized()
        try fm.createDirectory(at: rootURL, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try encoder.encode(clean).write(to: shortcutsIndexURL, options: .atomic)
        return clean
    }

    @discardableResult
    func writeShortcutsIndexJSON(_ data: Data) throws -> ShortcutsIndex {
        let decoded: ShortcutsIndex
        do {
            decoded = try JSONDecoder().decode(ShortcutsIndex.self, from: data)
        } catch {
            throw BillowVPNError.make(.configurationMissing, "Invalid shortcuts index payload", underlying: error)
        }
        return try writeShortcutsIndex(decoded)
    }

    private func listedFiles(_ stagedDir: URL) throws -> [String: SharedManifest.FileEntry] {
        var result: [String: SharedManifest.FileEntry] = [:]
        let base = stagedDir.standardizedFileURL.path
        guard let walker = fm.enumerator(at: stagedDir,
                                         includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]) else {
            return result
        }
        for case let url as URL in walker {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true else { continue }
            let path = url.standardizedFileURL.path
            guard path.hasPrefix(base + "/") else { continue }
            let relative = String(path.dropFirst(base.count + 1))
            if relative == AppGroupLayout.manifestFile { continue }
            result[relative] = SharedManifest.FileEntry(sha256: try FileDigest.sha256Hex(url),
                                                        size: values.fileSize ?? 0)
        }
        return result
    }
}

enum FileDigest {
    static func sha256Hex(_ url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        // Release Foundation's temporary buffers while hashing large GEO files.
        var readMore = true
        while readMore {
            readMore = try autoreleasepool {
                guard let chunk = try handle.read(upToCount: 256 * 1024), !chunk.isEmpty else { return false }
                hasher.update(data: chunk)
                return true
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
