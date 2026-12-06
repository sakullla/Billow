// Smoke for the shared App Group resource layout: one version must be
// prepared and validated for both extensions, and a later prepare for one
// engine must not revoke the other engine's manifest entry.
//
// Built and run by tool/ios/verify-app-group.sh with the real
// Shared/AppGroupStore.swift and Shared/ProviderSupport.swift sources.

import Foundation

func check(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else {
        FileHandle.standardError.write(Data("FAIL: \(message)\n".utf8))
        exit(1)
    }
}

@main
enum ManifestSmoke {
    static func main() throws {
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--hold-active" {
            let root = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
            let store = AppGroupStore(rootURL: root, groupId: "group.test")
            let (_, _, lease) = try store.acquireResources(nil, expectedEngine: "rust")
            withExtendedLifetime(lease) {
                FileHandle.standardOutput.write(Data([1]))
                _ = FileHandle.standardInput.readData(ofLength: 1)
            }
            return
        }
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("billow-app-group-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = AppGroupStore(rootURL: root, groupId: "group.test")

        func stage(_ name: String, files: [String: Data]) throws -> URL {
            let dir = root.appendingPathComponent(name, isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            for (path, data) in files {
                let url = dir.appendingPathComponent(path)
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                        withIntermediateDirectories: true)
                try data.write(to: url)
            }
            return dir
        }

        let config = "mixed-port: 17890\ntun:\n  enable: true\nrules:\n  - MATCH,DIRECT\n".data(using: .utf8)!
        let geo = Data(repeating: 7, count: 128)

        let first = try stage("stage-mihomo", files: ["config.yaml": config, "Country.mmdb": geo])
        let second = try stage("stage-rust", files: ["config.yaml": config, "rules/ads.mrs": Data("mrs".utf8)])

        let one = try store.prepareVersion(version: "v1", stagedDir: first, engines: ["mihomo"],
                                           options: nil, appVersion: "smoke")
        check(one.engines == ["mihomo"], "first prepare names mihomo")
        let two = try store.prepareVersion(version: "v1", stagedDir: second, engines: ["rust"],
                                           options: nil, appVersion: "smoke")
        check(two.engines.sorted() == ["mihomo", "rust"], "second prepare keeps both engines: \(two.engines)")

        // Each engine validates the same tree, and files from the first prepare stay.
        _ = try store.validatedResources("v1", expectedEngine: "mihomo")
        _ = try store.validatedResources("v1", expectedEngine: "rust")
        let versionDir = store.versionURL("v1")
        check(FileManager.default.fileExists(atPath: versionDir.appendingPathComponent("Country.mmdb").path),
              "first engine's asset survives the second prepare")
        let active = try store.activeVersion()
        check(active == "v1", "v1 is active")

        // A third prepare for mihomo must still keep rust in the manifest.
        let third = try store.prepareVersion(version: "v1", stagedDir: first, engines: ["mihomo"],
                                             options: nil, appVersion: "smoke")
        check(third.engines.sorted() == ["mihomo", "rust"], "repeat prepare keeps both engines")
        _ = try store.validatedResources("v1", expectedEngine: "rust")

        // A same-version upgrade that conflicts with an asset retained
        // for the other engine must leave the current resources usable.
        let conflicting = try stage("stage-conflicting", files: [
            "config.yaml": Data("mode: global".utf8),
            "rules": Data("replaces a directory".utf8),
        ])
        do {
            _ = try store.prepareVersion(version: "v1", stagedDir: conflicting, engines: ["mihomo"],
                                         options: nil, appVersion: "upgrade")
            check(false, "the conflicting upgrade must be rejected")
        } catch {}
        let (preserved, _) = try store.validatedResources("v1", expectedEngine: "rust")
        check(preserved.appVersion == "smoke", "failed upgrade keeps the validated manifest")
        let preservedConfig = try Data(contentsOf: versionDir.appendingPathComponent("config.yaml"))
        check(preservedConfig == config, "failed upgrade keeps the active config")

        let candidate = try store.prepareVersion(version: "profile", stagedDir: second, engines: ["rust"],
                                                 options: nil, appVersion: "smoke", makeActive: false,
                                                 identifyByContents: true)
        let updated = try stage("stage-updated-rules", files: ["config.yaml": config, "rules/ads.mrs": Data("new rules".utf8)])
        let next = try store.prepareVersion(version: "profile", stagedDir: updated, engines: ["rust"],
                                            options: nil, appVersion: "smoke", makeActive: false,
                                            identifyByContents: true)
        check(candidate.version != next.version, "changed assets get another resource version")
        check((try? store.activeVersion()) == "v1", "preparing a candidate leaves the current resources active")
        _ = try store.validatedResources(candidate.version, expectedEngine: "rust")
        try store.activateVersion(next.version, expectedEngine: "rust", preparedFrom: "v1")
        check((try? store.activeVersion()) == next.version, "confirmed candidate becomes active")
        check((try? store.recoveryVersion(from: "v1", expectedEngine: "rust")) == next.version,
              "an inbound-only update is available to recover the running session")
        check((try? store.recoveryVersion(from: candidate.version, expectedEngine: "rust")) == nil,
              "a different running profile cannot use that association")
        _ = try store.prepareVersion(version: "profile", stagedDir: updated, engines: ["rust"],
                                     options: nil, appVersion: "smoke", identifyByContents: true)
        check((try? store.recoveryVersion(from: "v1", expectedEngine: "rust")) == next.version,
              "preparing the same config again preserves its recovery relationship")
        try store.activateVersion(next.version, expectedEngine: "rust")
        check((try? store.recoveryVersion(from: "v1", expectedEngine: "rust")) == nil,
              "an ordinary confirmed start clears the older live relationship")
        try store.activateVersion("v1", expectedEngine: "rust")
        check((try? store.activeVersion()) == "v1", "previous resources can be restored")

        // A missing file is still a named validation failure.
        try Data("broken".utf8).write(to: versionDir.appendingPathComponent("Country.mmdb"))
        do {
            _ = try store.validatedResources("v1", expectedEngine: "mihomo")
            check(false, "corrupted file must fail validation")
        } catch let error as AppGroupError {
            if case .fileMismatch = error {
                // expected
            } else {
                check(false, "corruption is fileMismatch, got \(error)")
            }
        }

        // Rotate configs in a separate test App Group. A subprocess holds the
        // old version before publishing any status, just like a tunnel starting.
        let rotationRoot = root.appendingPathComponent("rotation", isDirectory: true)
        let statusDir = rotationRoot.appendingPathComponent("status", isDirectory: true)
        try FileManager.default.createDirectory(at: statusDir, withIntermediateDirectories: true)
        let rotation = AppGroupStore(rootURL: rotationRoot, groupId: "group.test")
        let legacy = try rotation.prepareVersion(version: "legacy", stagedDir: first, engines: ["mihomo"],
                                                 options: nil, appVersion: "smoke")
        func writeRunning(_ engine: String, _ version: String, leased: Bool = false) throws {
            var status: [String: Any] = ["extensionId": "group.test.\(engine)", "engine": engine,
                                         "running": true, "version": version]
            if leased { status["hasResourceLease"] = true }
            try JSONSerialization.data(withJSONObject: status).write(
                to: statusDir.appendingPathComponent("\(engine).json"))
        }
        // The legacy process can use a version that a newer process leased earlier.
        _ = try rotation.acquireResources(legacy.version, expectedEngine: "mihomo")
        try writeRunning("mihomo", legacy.version)
        func save(_ port: Int) throws -> SharedManifest {
            let files = try stage("rotation-stage-\(port)", files: [
                "config.yaml": Data("mixed-port: \(port)".utf8),
                "Country.mmdb": Data(repeating: 7, count: 128 * 1024),
            ])
            return try rotation.prepareVersion(version: "profile", stagedDir: files, engines: ["rust"],
                                               options: nil, appVersion: "smoke", identifyByContents: true,
                                               reclaimSuperseded: true)
        }
        func versions() throws -> Set<String> {
            Set(try FileManager.default.contentsOfDirectory(atPath: rotation.versionsURL.path))
        }
        let starting = try save(17890)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
        child.arguments = ["--hold-active", rotationRoot.path]
        let ready = Pipe()
        let hold = Pipe()
        child.standardOutput = ready
        child.standardInput = hold
        try child.run()
        defer {
            if child.isRunning {
                child.terminate()
                child.waitUntilExit()
            }
        }
        check(ready.fileHandleForReading.readData(ofLength: 1) == Data([1]), "child acquired the active resources")

        var previous = starting.version
        var current = starting.version
        for port in 17891...17910 {
            previous = current
            current = try save(port).version
        }
        let whileStarting = try versions()
        check(whileStarting == [current, previous, starting.version, legacy.version],
              "rotation retains only current, previous and in-use versions: \(whileStarting)")
        rotation.prune(keeping: [previous])
        check((try? versions()) == whileStarting, "manual cleanup cannot invalidate a starting tunnel")
        _ = try rotation.validatedResources(starting.version, expectedEngine: "rust")

        try writeRunning("rust", starting.version, leased: true)
        child.terminate()
        child.waitUntilExit()
        let afterExit = try save(17910)
        check(afterExit.version == current, "an unchanged config still reclaims retired versions")
        let retained = try versions()
        check(retained == [current, previous, legacy.version],
              "a stopped process's stale status must not retain its old Rust resources")
        try FileManager.default.removeItem(at: statusDir.appendingPathComponent("mihomo.json"))
        rotation.prune(keeping: [])
        check((try? versions()) == [afterExit.version], "idle cleanup retains the current version")
        for name in [".resource-leases", ".retired-versions"] {
            let dir = rotationRoot.appendingPathComponent(name)
            let contents = try FileManager.default.contentsOfDirectory(atPath: dir.path)
            check(contents.isEmpty, "cleanup leaves no unused files in \(name)")
        }

        print("ok: one version validates for mihomo and rust; later prepares preserve both")
        print("ok: 20 rotations retain 4 versions while leased, 3 after provider exit, and 1 after prune")
    }
}
