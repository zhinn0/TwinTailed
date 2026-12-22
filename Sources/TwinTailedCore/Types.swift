import Darwin
import Foundation

// MARK: - IPv4 & CGNAT Helpers

/// Value-type IPv4 address stored in host byte order for fast CIDR math.
public struct IPv4Address: Hashable, Sendable, Codable, CustomStringConvertible, Comparable {
    public let rawValue: UInt32

    public init(_ rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public init?(string: String) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var addr = in_addr()
        let res = trimmed.withCString { cstr in
            inet_pton(AF_INET, cstr, &addr)
        }
        guard res == 1 else { return nil }
        // inet_pton fills network byte order; store in host byte order.
        self.rawValue = UInt32(bigEndian: addr.s_addr)
    }

    public var description: String {
        var addr = in_addr(s_addr: rawValue.bigEndian)
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return "0.0.0.0"
        }
        let end = buf.firstIndex(of: 0) ?? buf.count
        return String(decoding: buf[0..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// Network-order 4-byte wire representation.
    public var wireBytes: [UInt8] {
        [
            UInt8((rawValue >> 24) & 0xFF),
            UInt8((rawValue >> 16) & 0xFF),
            UInt8((rawValue >> 8) & 0xFF),
            UInt8(rawValue & 0xFF)
        ]
    }

    public static func < (lhs: IPv4Address, rhs: IPv4Address) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    /// RFC 6598 CGNAT range: 100.64.0.0/10 (100.64.0.0 .. 100.127.255.255).
    public var isCGNAT: Bool {
        (rawValue & 0xFFC0_0000) == 0x6440_0000
    }

    /// Tailscale Quad100 MagicDNS address: 100.100.100.100.
    public static let tailscaleQuad100 = IPv4Address(0x6464_6464)

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let str = try container.decode(String.self)
        guard let parsed = IPv4Address(string: str) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid IPv4: \(str)")
        }
        self = parsed
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}

/// Value-type IPv6 address stored as 16 network-order bytes.
public struct IPv6Address: Hashable, Sendable, Codable, CustomStringConvertible {
    public let bytes: [UInt8]

    public init?(string: String) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var addr = in6_addr()
        let res = trimmed.withCString { cstr in
            inet_pton(AF_INET6, cstr, &addr)
        }
        guard res == 1 else { return nil }
        self.bytes = withUnsafeBytes(of: &addr) { Array($0) }
    }

    public var description: String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dst in
            dst.copyBytes(from: bytes)
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            return "::"
        }
        let end = buf.firstIndex(of: 0) ?? buf.count
        return String(decoding: buf[0..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let str = try container.decode(String.self)
        guard let parsed = IPv6Address(string: str) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid IPv6: \(str)")
        }
        self = parsed
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}

// MARK: - Strict Security Validators

public enum InputValidators {
    /// Strict VPN interface allowlist: only utun*, ipsec*, ppp* (never en0/lo0/shell metacharacters).
    public static func isAllowedVPNInterface(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 16 else { return false }
        let prefixes = ["utun", "ipsec", "ppp"]
        guard let prefix = prefixes.first(where: { name.hasPrefix($0) }) else { return false }
        let suffix = name.dropFirst(prefix.count)
        guard !suffix.isEmpty, suffix.allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
        return true
    }

    /// Strict Tailnet MagicDNS suffix validation before touching /etc/resolver/<suffix>.
    /// Normalizes lowercase and strips at most one trailing dot, then enforces:
    /// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.ts\.net$` (no path traversal, no slashes, <=253 chars).
    public static func normalizeAndValidateTailnetSuffix(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasSuffix(".") {
            s.removeLast()
        }
        guard !s.isEmpty, s.count <= 253 else { return nil }
        guard !s.contains("/"), !s.contains("\\"), !s.contains(".."), !s.contains("\0") else {
            return nil
        }
        let suffix = ".ts.net"
        guard s.hasSuffix(suffix) else { return nil }
        let label = String(s.dropLast(suffix.count))
        guard !label.isEmpty, label.count <= 63 else { return nil }
        guard !label.contains(".") else { return nil }
        let chars = Array(label)
        guard let first = chars.first, let last = chars.last,
              isASCIIAlphaNum(first), isASCIIAlphaNum(last) else {
            return nil
        }
        guard chars.allSatisfy({ isASCIIAlphaNum($0) || $0 == "-" }) else { return nil }
        return s
    }

    /// Normalize a DNS FQDN (strip single trailing dot, lowercase, enforce ASCII label charset).
    public static func normalizeFQDN(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.count <= 253 else { return nil }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return nil }
            guard label.allSatisfy({ isASCIIAlphaNum($0) || $0 == "-" || $0 == "_" }) else {
                return nil
            }
        }
        return s
    }

    private static func isASCIIAlphaNum(_ c: Character) -> Bool {
        guard let scalar = c.unicodeScalars.first, c.unicodeScalars.count == 1 else { return false }
        return (scalar.value >= 0x30 && scalar.value <= 0x39)
            || (scalar.value >= 0x61 && scalar.value <= 0x7A)
    }
}

// MARK: - Network & Route Models

public struct NetworkInterfaceInfo: Hashable, Sendable {
    public let name: String
    public let index: UInt32
    public let isUp: Bool
    public let isRunning: Bool
    public let ipv4Addresses: [IPv4Address]

    public init(name: String, index: UInt32, isUp: Bool, isRunning: Bool, ipv4Addresses: [IPv4Address]) {
        self.name = name
        self.index = index
        self.isUp = isUp
        self.isRunning = isRunning
        self.ipv4Addresses = ipv4Addresses
    }
}

public struct ServiceNetworkState: Hashable, Sendable {
    public let serviceID: String
    public let interfaceName: String?
    public let ipv4Addresses: [IPv4Address]
    public let dnsServers: [IPv4Address]
    public let additionalRouteDestinations: [IPv4Address]

    public init(
        serviceID: String,
        interfaceName: String?,
        ipv4Addresses: [IPv4Address],
        dnsServers: [IPv4Address],
        additionalRouteDestinations: [IPv4Address] = []
    ) {
        self.serviceID = serviceID
        self.interfaceName = interfaceName
        self.ipv4Addresses = ipv4Addresses
        self.dnsServers = dnsServers
        self.additionalRouteDestinations = additionalRouteDestinations
    }
}

public struct GlobalNetworkSnapshot: Hashable, Sendable {
    public let primaryInterface: String?
    public let primaryServiceID: String?
    public let globalDNSServers: [IPv4Address]
    public let globalDNSInterfaceIndex: UInt32?
    public let services: [ServiceNetworkState]
    public let interfaces: [NetworkInterfaceInfo]
    public let consoleUser: String?

    public init(
        primaryInterface: String?,
        primaryServiceID: String?,
        globalDNSServers: [IPv4Address],
        globalDNSInterfaceIndex: UInt32?,
        services: [ServiceNetworkState],
        interfaces: [NetworkInterfaceInfo],
        consoleUser: String? = nil
    ) {
        self.primaryInterface = primaryInterface
        self.primaryServiceID = primaryServiceID
        self.globalDNSServers = globalDNSServers
        self.globalDNSInterfaceIndex = globalDNSInterfaceIndex
        self.services = services
        self.interfaces = interfaces
        self.consoleUser = consoleUser
    }

    public func interface(named name: String) -> NetworkInterfaceInfo? {
        interfaces.first { $0.name == name }
    }

    public func interface(index: UInt32) -> NetworkInterfaceInfo? {
        interfaces.first { $0.index == index }
    }
}

public struct KernelRouteEntry: Hashable, Sendable {
    public let destination: IPv4Address
    public let mask: IPv4Address? // nil when RTF_HOST (/32)
    public let interfaceIndex: UInt32
    public let interfaceName: String?
    public let flags: Int32

    public init(
        destination: IPv4Address,
        mask: IPv4Address?,
        interfaceIndex: UInt32,
        interfaceName: String?,
        flags: Int32
    ) {
        self.destination = destination
        self.mask = mask
        self.interfaceIndex = interfaceIndex
        self.interfaceName = interfaceName
        self.flags = flags
    }

    public var isHostRoute: Bool {
        (flags & RTF_HOST) != 0 || mask?.rawValue == 0xFFFF_FFFF
    }

    public var isScoped: Bool {
        (flags & RTF_IFSCOPE) != 0
    }

    public var isCGNATSupernet: Bool {
        destination.rawValue == 0x6440_0000 && mask?.rawValue == 0xFFC0_0000 && !isScoped
    }

    public var isDefaultRoute: Bool {
        destination.rawValue == 0 && (mask?.rawValue ?? 0) == 0 && !isScoped && !isHostRoute
    }
}

// MARK: - Tailscale Snapshot Models

public struct TailscaleNodeRecord: Hashable, Sendable {
    public let fqdn: String // normalized: lowercase, no trailing dot
    public let ipv4: [IPv4Address]
    public let ipv6: [IPv6Address]
    public let isSelf: Bool
    public let isOnline: Bool

    public init(fqdn: String, ipv4: [IPv4Address], ipv6: [IPv6Address], isSelf: Bool, isOnline: Bool) {
        self.fqdn = fqdn
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.isSelf = isSelf
        self.isOnline = isOnline
    }
}

public struct TailscaleSnapshot: Hashable, Sendable {
    public let backendState: String
    public let magicDNSEnabled: Bool
    public let magicDNSSuffix: String? // validated & normalized
    public let corpDNS: Bool? // from /localapi/v0/prefs
    public let selfNode: TailscaleNodeRecord?
    public let peers: [TailscaleNodeRecord]
    public let extraRecords: [TailscaleNodeRecord]
    public let capturedAt: Date

    public init(
        backendState: String,
        magicDNSEnabled: Bool,
        magicDNSSuffix: String?,
        corpDNS: Bool?,
        selfNode: TailscaleNodeRecord?,
        peers: [TailscaleNodeRecord],
        extraRecords: [TailscaleNodeRecord] = [],
        capturedAt: Date = Date()
    ) {
        self.backendState = backendState
        self.magicDNSEnabled = magicDNSEnabled
        self.magicDNSSuffix = magicDNSSuffix
        self.corpDNS = corpDNS
        self.selfNode = selfNode
        self.peers = peers
        self.extraRecords = extraRecords
        self.capturedAt = capturedAt
    }

    public var allNodes: [TailscaleNodeRecord] {
        var out: [TailscaleNodeRecord] = []
        if let s = selfNode { out.append(s) }
        out.append(contentsOf: peers)
        out.append(contentsOf: extraRecords)
        return out
    }

    public var allPeerIPv4s: Set<IPv4Address> {
        var out = Set<IPv4Address>()
        if let s = selfNode { out.formUnion(s.ipv4) }
        for p in peers { out.formUnion(p.ipv4) }
        return out
    }
}

// MARK: - Persistence & Configuration

public struct ManagedRouteRecord: Hashable, Sendable, Codable {
    public let dnsIP: IPv4Address
    public let ifName: String
    public let ifIndex: UInt32
    public let vpnLocalAddr: IPv4Address?
    public let generationID: String
    public let createdByTwinTailed: Bool
    public let addedAt: Date

    public init(
        dnsIP: IPv4Address,
        ifName: String,
        ifIndex: UInt32,
        vpnLocalAddr: IPv4Address?,
        generationID: String,
        createdByTwinTailed: Bool = true,
        addedAt: Date = Date()
    ) {
        self.dnsIP = dnsIP
        self.ifName = ifName
        self.ifIndex = ifIndex
        self.vpnLocalAddr = vpnLocalAddr
        self.generationID = generationID
        self.createdByTwinTailed = createdByTwinTailed
        self.addedAt = addedAt
    }
}

public struct DaemonState: Hashable, Sendable, Codable {
    public var daemonPID: Int32
    public var updatedAt: Date
    public var managedRoutes: [ManagedRouteRecord]
    public var managedResolverSuffix: String?
    public var magicDNSHealthy: Bool
    public var lastWarning: String?

    public init(
        daemonPID: Int32 = getpid(),
        updatedAt: Date = Date(),
        managedRoutes: [ManagedRouteRecord] = [],
        managedResolverSuffix: String? = nil,
        magicDNSHealthy: Bool = false,
        lastWarning: String? = nil
    ) {
        self.daemonPID = daemonPID
        self.updatedAt = updatedAt
        self.managedRoutes = managedRoutes
        self.managedResolverSuffix = managedResolverSuffix
        self.magicDNSHealthy = magicDNSHealthy
        self.lastWarning = lastWarning
    }
}

public struct DaemonConfig: Hashable, Sendable, Codable {
    public var magicDNSEnabled: Bool
    public var dnsPort: UInt16
    public var fallbackTailnetSuffix: String?
    public var allowPeerCollision: Bool
    public var keepResolverOnStop: Bool

    public init(
        magicDNSEnabled: Bool = true,
        dnsPort: UInt16 = 10535,
        fallbackTailnetSuffix: String? = nil,
        allowPeerCollision: Bool = false,
        keepResolverOnStop: Bool = false
    ) {
        self.magicDNSEnabled = magicDNSEnabled
        self.dnsPort = dnsPort
        self.fallbackTailnetSuffix = fallbackTailnetSuffix
        self.allowPeerCollision = allowPeerCollision
        self.keepResolverOnStop = keepResolverOnStop
    }
}

// MARK: - Constants

public enum TwinTailedConstants {
    public static let subsystem = "dev.twintailed"
    public static let routeDaemonLabel = "dev.twintailed.route"
    public static let dnsAgentLabel = "dev.twintailed.dns"
    public static let installedBinaryPath = "/Library/PrivilegedHelperTools/twintailed"
    public static let stateDirPath = "/var/db/twintailed"
    public static let stateFilePath = "/var/db/twintailed/state.json"
    public static let configFilePath = "/var/db/twintailed/config.json"
    public static let resolverDirPath = "/etc/resolver"
    public static let resolverMarker = "# managed-by: twintailed"
    public static let defaultDNSPort: UInt16 = 10535
    public static let syntheticSOAMName = "ns1.twintailed.internal."
    public static let syntheticSOARName = "hostmaster.twintailed.internal."
    public static let tailscaleTeamID = "W5364U7YZB"
}
