import Foundation

// Compile the actual PacketPump egress helper with only the support namespace.
enum ProviderSupport {}

@main
enum PacketPumpSmoke {
    static func main() {
        let released = packet_smoke_run { flow, bytes, length in
            ProviderSupport.writePacket(to: flow, bytes: bytes, length: length)
        }
        guard released else {
            fputs("packet pump retained bridged packet data across writes\n", stderr)
            exit(1)
        }
        print("ok: packet data is released after each native egress callback")
    }
}
