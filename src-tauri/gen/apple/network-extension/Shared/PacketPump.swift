import Foundation
import NetworkExtension

// Extension-only file: the host target also compiles network-extension/Shared
// (for AppGroupStore/ProviderSupport), but it neither reads packetFlow nor
// links an engine, so compiling this file there would surface an undefined
// engine symbol. Each extension target defines exactly one of the two guards.
#if BILLOW_ENGINE_MIHOMO || BILLOW_ENGINE_RUST

/// Reads IP packets from NEPacketTunnelFlow and hands each one to `ingest`.
///
/// Only one readPackets call is outstanding at a time. readPackets (SDK 27)
/// hands out [Data] copies; every packet is forwarded synchronously and then
/// released when the handler returns.
final class PacketPump {
    typealias Ingest = (NEPacketTunnelFlow, [Data]) -> Int32

    private let flow: NEPacketTunnelFlow
    private let ingest: (NEPacketTunnelFlow, [Data]) -> Int32
    private let onStop: (NSError?) -> Void
    private let lock = NSLock()
    private var running = false

    init(flow: NEPacketTunnelFlow, ingest: @escaping (NEPacketTunnelFlow, [Data]) -> Int32,
         onStop: @escaping (NSError?) -> Void) {
        self.flow = flow
        self.ingest = ingest
        self.onStop = onStop
    }

    func start() {
        lock.lock()
        guard !running else {
            lock.unlock()
            return
        }
        running = true
        lock.unlock()
        readNext()
    }

    func stop() {
        lock.lock()
        running = false
        lock.unlock()
    }

    private func readNext() {
        flow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.lock.lock()
            guard self.running else {
                self.lock.unlock()
                return
            }
            let result = packets.isEmpty ? 0 : self.ingest(self.flow, packets)
            if result < 0 { self.running = false }
            self.lock.unlock()

            if result < 0 {
                self.onStop(BillowVPNError.make(.engineStopped, "engine rejected the packet batch (\(result))"))
            } else {
                self.readNext()
            }
        }
    }
}

typealias PacketBatchWrite = @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<UnsafeRawPointer?>?, UnsafePointer<UInt32>?, UInt32
) -> Int64

let writePacketBatch: PacketBatchWrite = { ctx, packets, lengths, count in
    guard let ctx, let packets, let lengths else { return -1 }
    let provider = Unmanaged<NEPacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    return ProviderSupport.writePackets(to: provider.packetFlow, packets: packets, lengths: lengths, count: count)
}

extension ProviderSupport {
    /// Native callers lend up to 32 packets for this synchronous write. Drain
    /// Foundation temporaries here because tunnel worker threads are long-lived.
    static func writePackets(to flow: NEPacketTunnelFlow, packets: UnsafePointer<UnsafeRawPointer?>,
                             lengths: UnsafePointer<UInt32>, count: UInt32) -> Int64 {
        guard (1...32).contains(count) else { return -1 }
        return autoreleasepool {
            var data: [Data] = []
            var protocols: [NSNumber] = []
            data.reserveCapacity(Int(count))
            protocols.reserveCapacity(Int(count))
            for index in 0..<Int(count) {
                guard let bytes = packets[index], lengths[index] > 0 else { return -1 }
                let family: Int32
                switch bytes.load(as: UInt8.self) >> 4 {
                case 4: family = AF_INET
                case 6: family = AF_INET6
                default: return -1
                }
                data.append(Data(bytes: bytes, count: Int(lengths[index])))
                protocols.append(NSNumber(value: family))
            }
            return flow.writePackets(data, withProtocols: protocols) ? 0 : -1
        }
    }
}

#if BILLOW_ENGINE_MIHOMO
func mihomoIngest(_ flow: NEPacketTunnelFlow, _ packets: [Data]) -> Int32 {
    for packet in packets {
        guard packet.count >= 20, let size = UInt32(exactly: packet.count) else { continue }
        if packet.withUnsafeBytes({ GoMihomoReadIPPacket($0.baseAddress, size) }) < 0 { return -1 }
    }
    return 0
}
#endif

#endif // BILLOW_ENGINE_MIHOMO || BILLOW_ENGINE_RUST
