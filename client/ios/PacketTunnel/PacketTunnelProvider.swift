import NetworkExtension

/// Packet tunnel provider for a Lumenfold Network Extension target.
///
/// The app target cannot run this class. Add a Packet Tunnel Extension in
/// Xcode, move this file into that target, link an libXray xcframework, and
/// enable the Network Extensions capability. Steps are in docs/PLATFORMS.md.
class PacketTunnelProvider: NEPacketTunnelProvider {
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.7.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        settings.mtu = 1500
        setTunnelNetworkSettings(settings) { error in
            if let error {
                completionHandler(error)
                return
            }
            completionHandler(PacketTunnelError.coreNotLinked)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}

enum PacketTunnelError: LocalizedError {
    case coreNotLinked

    var errorDescription: String? {
        "libXray is not linked into the packet tunnel extension."
    }
}
