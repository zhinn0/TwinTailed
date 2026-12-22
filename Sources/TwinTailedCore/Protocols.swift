import Foundation

/// Single-responsibility Sendable protocols for deterministic unit testing without live root/network I/O.

public protocol NetworkStateProviding: Sendable {
    func snapshot() -> GlobalNetworkSnapshot
}

public protocol KernelRouteTableProviding: Sendable {
    func dumpIPv4Routes() throws -> [KernelRouteEntry]
    func addHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws
    func replaceHostInterfaceRoute(destination: IPv4Address, oldInterfaceIndex: UInt32, newInterfaceIndex: UInt32) throws
    func deleteHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws
    func getHostRoute(destination: IPv4Address) throws -> KernelRouteEntry?
}

public extension KernelRouteTableProviding {
    func replaceHostInterfaceRoute(destination: IPv4Address, oldInterfaceIndex: UInt32, newInterfaceIndex: UInt32) throws {
        try deleteHostInterfaceRoute(destination: destination, interfaceIndex: oldInterfaceIndex)
        try addHostInterfaceRoute(destination: destination, interfaceIndex: newInterfaceIndex)
    }
}

public protocol TailscaleClientProviding: Sendable {
    func fetchSnapshot() throws -> TailscaleSnapshot
}

public protocol DNSHealthProbing: Sendable {
    /// Probes loopback MagicDNS via an in-zone SOA query and verifies TwinTailed's synthetic MNAME.
    func isMagicDNSHealthy(port: UInt16, suffix: String) -> Bool
}

public enum RouteAction: Hashable, Sendable {
    case add(dnsIP: IPv4Address, ifName: String, ifIndex: UInt32, vpnLocalAddr: IPv4Address?)
    case replace(dnsIP: IPv4Address, oldIfIndex: UInt32, newIfName: String, newIfIndex: UInt32, vpnLocalAddr: IPv4Address?)
    case delete(dnsIP: IPv4Address, ifIndex: UInt32, ifName: String)
}

public struct RoutePlanResult: Hashable, Sendable {
    public let actions: [RouteAction]
    public let warnings: [String]
    public let tailscaleActive: Bool
    public let desiredPairs: [DesiredPinTarget]

    public init(
        actions: [RouteAction],
        warnings: [String],
        tailscaleActive: Bool,
        desiredPairs: [DesiredPinTarget]
    ) {
        self.actions = actions
        self.warnings = warnings
        self.tailscaleActive = tailscaleActive
        self.desiredPairs = desiredPairs
    }
}

public struct DesiredPinTarget: Hashable, Sendable {
    public let dnsIP: IPv4Address
    public let ifName: String
    public let ifIndex: UInt32
    public let vpnLocalAddr: IPv4Address?

    public init(dnsIP: IPv4Address, ifName: String, ifIndex: UInt32, vpnLocalAddr: IPv4Address?) {
        self.dnsIP = dnsIP
        self.ifName = ifName
        self.ifIndex = ifIndex
        self.vpnLocalAddr = vpnLocalAddr
    }
}
