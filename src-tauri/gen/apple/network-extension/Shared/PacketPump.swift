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

extension ProviderSupport {
    /// The native engine lends the bytes only for the duration of its callback.
    static func writePacket(to flow: NEPacketTunnelFlow, bytes: UnsafeRawPointer, length: UInt32) -> Int64 {
        guard length > 0 else { return -1 }
        let family: Int32
        switch bytes.load(as: UInt8.self) >> 4 {
        case 4: family = AF_INET
        case 6: family = AF_INET6
        default: return -1
        }
        // Native worker threads can live for the entire tunnel. Drain each
        // packet's Foundation and NetworkExtension temporaries on return.
        return autoreleasepool {
            let packet = Data(bytes: bytes, count: Int(length))
            return flow.writePackets([packet], withProtocols: [NSNumber(value: family)]) ? 0 : -1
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
