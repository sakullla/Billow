#!/usr/bin/env bash
# Executable proof of the Mihomo bridge contract:
#
#   tool/ios/verify-mihomo-archive.sh [device|simulator]
#
# 1. header check: src-tauri/gen/apple/network-extension/MihomoExtension/
#    include/billow_mihomo_bridge.h must declare exactly the C symbols that
#    src-tauri/gen/apple/mihomo-ios/bridge.go exports (GoMihomo*) plus the two
#    C shims (billow_mihomo_start, billow_mihomo_free).
# 2. link check: the archive built by build-mihomo-ios.mjs is linked into a
#    probe binary for the selected SDK, together with its header.
# 3. simulator: the probe runs on a booted iPhone simulator and asserts
#      - GoMihomoVersion returns v1.19.34,
#      - GoMihomoStartBatch(home=NULL, write, check, ctx, &err) is the five-argument
#        entry used by BillowMihomoEngine.swift and refuses an empty home,
#      - GoMihomoReadPacket returns -1 without an engine,
#      - the Swift write callback reaches Go through the port (GoMihomoWritePackets).
#    device: only links (needs signed hardware, see verify-device.md).
set -euo pipefail

cd "$(dirname "$0")/../.."
platform=${1:-simulator}
root=src-tauri/gen/apple
archive="$root/Externals/arm64/$platform/libmihomo_ios.a"
stub=tool/ios/mihomo-resolv-stub.c
bridge="$root/mihomo-ios/bridge.go"
header="$root/network-extension/MihomoExtension/include/billow_mihomo_bridge.h"
work=$(mktemp -d "${TMPDIR:-/tmp}/billow-verify-XXXXXX")
if [[ "${KEEP_PROBE:-0}" == "1" ]]; then
  echo "work dir: $work"
else
  trap 'rm -rf "$work"' EXIT
fi

# 1. Header vs bridge exports.
grep -oE '^//export (GoMihomo[A-Za-z]+)' "$bridge" | awk '{print $2}' | sort -u > "$work/exports.txt"
grep -oE '\b(GoMihomo[A-Za-z]+)\s*\(' "$header" | tr -d '(' | tr -d ' ' | sort -u > "$work/declared.txt"
if ! diff -u "$work/exports.txt" "$work/declared.txt" > "$work/header.diff"; then
  echo "header/bridge export mismatch:" >&2
  cat "$work/header.diff" >&2
  exit 1
fi
echo "header matches bridge exports: $(paste -sd' ' "$work/exports.txt")"

if [[ ! -f "$archive" ]]; then
  echo "missing $archive; run: node tool/ios/build-mihomo-ios.mjs --platform $platform" >&2
  exit 2
fi

if ! LC_ALL=C grep -aq 'GoMihomoStartBatch' "$archive"; then
  echo "archive lacks GoMihomoStartBatch; rebuild with node tool/ios/build-mihomo-ios.mjs --platform $platform" >&2
  exit 2
fi

cat > "$work/probe.swift" <<'SWIFT'
import Foundation

@_silgen_name("GoMihomoStartBatch") func GoMihomoStartBatch(_ home: UnsafeMutablePointer<CChar>?, _ writeCB: UInt, _ checkCB: UInt,
                                                 _ ctx: UnsafeMutableRawPointer?, _ errOut: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> Int32
@_silgen_name("GoMihomoVersion") func GoMihomoVersion(_ buf: UnsafeMutablePointer<CChar>, _ size: Int32) -> Int32
@_silgen_name("GoMihomoReadPacket") func GoMihomoReadPacket(_ record: UnsafeMutableRawPointer?, _ size: UInt32) -> Int32
@_silgen_name("GoMihomoWritePackets") func GoMihomoWritePackets(_ packet: UnsafeMutableRawPointer?, _ length: UInt32) -> Int32
@_silgen_name("GoMihomoNetworkChanged") func GoMihomoNetworkChanged() -> Int32
@_silgen_name("GoMihomoShutdown") func GoMihomoShutdown()
@_silgen_name("free") func cFree(_ p: UnsafeMutablePointer<CChar>)

typealias WriteCallback = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UnsafeRawPointer?>?, UnsafePointer<UInt32>?, UInt32) -> Int64
typealias CheckCallback = @convention(c) (UnsafeMutableRawPointer?) -> Int64

let replies = DispatchSemaphore(value: 0)
let writeCallback: WriteCallback = { _, packets, lengths, count in
    guard let packets, let lengths, (1...32).contains(count) else { return -1 }
    for index in 0..<Int(count) {
        guard let packet = packets[index], lengths[index] == 32 else { continue }
        let bytes = packet.assumingMemoryBound(to: UInt8.self)
        if bytes[9] == 17 && bytes[22] == 0xc3 && bytes[23] == 0x50 &&
           Data(bytes: bytes + 28, count: 4) == Data("ping".utf8) {
            replies.signal()
        }
    }
    return 0
}
let checkCallback: CheckCallback = { _ in 0 }
let ctx = UnsafeMutableRawPointer(bitPattern: 0x1000)

setbuf(stdout, nil)
func require(_ condition: Bool, _ message: String) {
    if !condition {
        FileHandle.standardError.write(Data(("FAIL: " + message + "\n").utf8))
        exit(1)
    }
}

var buffer = [CChar](repeating: 0, count: 32)
let versionLength = buffer.withUnsafeMutableBufferPointer { GoMihomoVersion($0.baseAddress!, Int32($0.count)) }
let version = String(cString: buffer)
print("version=\(version) length=\(versionLength)")

var error: UnsafeMutablePointer<CChar>?
// Five arguments, exactly as billow_mihomo_bridge.h declares them.
let start = GoMihomoStartBatch(nil, UInt(bitPattern: unsafeBitCast(writeCallback, to: UnsafeRawPointer.self)),
                          UInt(bitPattern: unsafeBitCast(checkCallback, to: UnsafeRawPointer.self)), ctx, &error)
let message = error.map { String(cString: $0) } ?? ""
if let error { cFree(error) }
print("start_rc=\(start) message=\(message)")

var packet = [UInt8](repeating: 0x45, count: 24)
let ingest = packet.withUnsafeMutableBytes { GoMihomoReadPacket($0.baseAddress, 24) }
print("ingest_without_engine=\(ingest)")

let written = packet.withUnsafeMutableBytes { GoMihomoWritePackets($0.baseAddress, 0) }
print("write_without_engine=\(written)")
let network = GoMihomoNetworkChanged()
print("network_without_engine=\(network)")
GoMihomoShutdown()

let ok = versionLength > 0 && version == "v1.19.34" && start != 0 && message.contains("home directory")
    && ingest == -1 && written == 0 && network == 1
if !ok { exit(1) }

// A real packet must pass through the Swift-facing port, the routed gVisor
// stack and a loopback UDP peer, then return to port 50000 on the device.
let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: home) }
try "mode: rule\nlog-level: debug\nrules: ['MATCH,DIRECT']\n".write(
    to: home.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)
error = nil
let live = home.path.withCString {
    GoMihomoStartBatch(UnsafeMutablePointer(mutating: $0), UInt(bitPattern: unsafeBitCast(writeCallback, to: UnsafeRawPointer.self)),
                  UInt(bitPattern: unsafeBitCast(checkCallback, to: UnsafeRawPointer.self)), ctx, &error)
}
guard live == 0 else {
    print("live start failed: \(error.map { String(cString: $0) } ?? "unknown")")
    exit(1)
}
defer { GoMihomoShutdown() }
let fd = socket(AF_INET, SOCK_DGRAM, 0)
precondition(fd >= 0)
defer { close(fd) }
var peer = sockaddr_in()
peer.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
peer.sin_family = sa_family_t(AF_INET)
// sing-tun returns non-unicast and loopback packets directly to the device.
// Bind only to an address owned by this test host so the packet traverses DIRECT.
func localIPv4() -> in_addr? {
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0 else { return nil }
    defer { freeifaddrs(list) }
    var entry = list
    while let node = entry {
        let item = node.pointee
        if let addr = item.ifa_addr, addr.pointee.sa_family == AF_INET,
           item.ifa_flags & UInt32(IFF_UP) != 0, item.ifa_flags & UInt32(IFF_LOOPBACK) == 0 {
            return addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
        }
        entry = item.ifa_next
    }
    return nil
}
guard let address = localIPv4() else { print("No local unicast IPv4 address for the DIRECT peer"); exit(1) }
peer.sin_addr = address
var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
precondition(withUnsafeMutablePointer(to: &peer) { ptr in
    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
        bind(fd, addr, addrLen) == 0 && getsockname(fd, addr, &addrLen) == 0
    }
})
let port = UInt16(bigEndian: peer.sin_port)
var ip: [UInt8] = [0x45,0,0,32,0,0,0x40,0,64,17,0,0,198,18,0,2]
ip.append(contentsOf: withUnsafeBytes(of: address.s_addr) { Array($0) })
var sum = stride(from: 0, to: 20, by: 2).reduce(0) { $0 + (Int(ip[$1]) << 8) + Int(ip[$1 + 1]) }
while sum > 65535 { sum = (sum & 65535) + (sum >> 16) }
let checksum = ~UInt16(sum)
ip[10] = UInt8(checksum >> 8); ip[11] = UInt8(truncatingIfNeeded: checksum)
ip += [0xc3, 0x50, UInt8(port >> 8), UInt8(truncatingIfNeeded: port), 0, 12, 0, 0]
ip += Array("ping".utf8)
for round in 0..<2 {
    if round == 1 { precondition(GoMihomoNetworkChanged() == 0) }
    let received = ip.withUnsafeBytes { GoMihomoReadIPPacket($0.baseAddress, UInt32($0.count)) }
    require(received == ip.count, "gVisor endpoint returned \(received) for round \(round)")
    var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    require(poll(&poller, 1, 5000) == 1, "echo peer did not receive the device datagram in round \(round)")
    var data = [UInt8](repeating: 0, count: 16)
    var remote = sockaddr_storage()
    var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
    let echoed = withUnsafeMutablePointer(to: &remote) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
            let n = recvfrom(fd, &data, data.count, 0, addr, &length)
            guard n == 4, Array(data.prefix(n)) == Array("ping".utf8) else { return false }
            return sendto(fd, data, n, 0, addr, length) == n
        }
    }
    require(echoed && replies.wait(timeout: .now() + 5) == .success, "missing device reply in round \(round)")
}
print("ok: device UDP echo before and after network handover")
print("RESULT ok")
SWIFT

if [[ "$platform" == device ]]; then
  sdk_name=iphoneos
  target=arm64-apple-ios15.0
else
  sdk_name=iphonesimulator
  target=arm64-apple-ios15.0-simulator
fi
sdk=$(xcrun --sdk "$sdk_name" --show-sdk-path)

xcrun --sdk "$sdk_name" clang -isysroot "$sdk" -target "$target" -DBILLOW_IOS_STUB_IMPLEMENTATION -c "$stub" -o "$work/resolv.o"
# Include the shipped header too: a signature change breaks the probe build.
xcrun swiftc -sdk "$sdk" -target "$target" -O -import-objc-header "$header" \
  "$work/probe.swift" "$archive" "$work/resolv.o" -o "$work/probe"
echo "linked $work/probe ($(file -b "$work/probe"))"

if [[ "$platform" == simulator ]]; then
  device=$(xcrun simctl list devices booted | grep -o 'iPhone[^(]*([0-9A-F-]\{36\})' | head -1 | sed 's/.*(\(.*\))/\1/')
  if [[ -z "$device" ]]; then
    device=$(xcrun simctl list devices available | grep -o 'iPhone[^(]*([0-9A-F-]\{36\})' | head -1 | sed 's/.*(\(.*\))/\1/')
    xcrun simctl boot "$device"
    xcrun simctl bootstatus "$device" -b >/dev/null
  fi
  cp "$work/probe" "$work/probe.bin"
  chmod +x "$work/probe.bin"
  xcrun simctl spawn "$device" "$work/probe.bin"
else
  echo "device probe linked; run it on signed hardware (tool/ios/verify-device.md)"
fi
