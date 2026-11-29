import NetworkExtension

@main
enum VPNManagerSmoke {
    static func main() {
        typealias Engine = BillowVPNManager.Engine
        let tunnel = NETunnelProviderProtocol()
        precondition(Engine.matching(tunnel) == nil)
        precondition(Engine.matching(NEVPNProtocolIKEv2()) == nil)
        for engine in Engine.allCases {
            tunnel.providerBundleIdentifier = engine.bundleId
            precondition(Engine.matching(tunnel) == engine)
            tunnel.providerBundleIdentifier = engine.bundleId + ".foreign"
            precondition(Engine.matching(tunnel) == nil)
            tunnel.providerBundleIdentifier = "other." + engine.bundleId
            precondition(Engine.matching(tunnel) == nil)
        }
        print("ok: manager selects only the host's exact packet tunnel identifiers")
    }
}
