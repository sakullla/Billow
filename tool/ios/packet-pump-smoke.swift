import Foundation

// Compile the actual PacketPump egress helper with only the support namespace.
enum ProviderSupport {}

@main
enum PacketPumpSmoke {
    static func main() {
        let released = packet_smoke_run { flow, packets, lengths, count in
            ProviderSupport.writePackets(to: flow, packets: packets, lengths: lengths, count: count)
        }
        guard released else {
            fputs("packet batch contents, write count, error propagation or lifetime check failed\n", stderr)
            exit(1)
        }
        print("ok: ordered IPv4/IPv6 bursts use one write and release all packet data")
    }
}
