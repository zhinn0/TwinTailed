import Darwin
import Foundation
import Testing
@testable import TwinTailedCore

// MARK: - Mocks

final class MockNetworkProvider: NetworkStateProviding, @unchecked Sendable {
    var current: GlobalNetworkSnapshot
    init(_ snapshot: GlobalNetworkSnapshot) { self.current = snapshot }
    func snapshot() -> GlobalNetworkSnapshot { current }
}

final class MockRouteTable: KernelRouteTableProviding, @unchecked Sendable {
    var routes: [KernelRouteEntry]
    var added: [(IPv4Address, UInt32)] = []
    var deleted: [(IPv4Address, UInt32)] = []

    init(_ routes: [KernelRouteEntry] = []) { self.routes = routes }

    func dumpIPv4Routes() throws -> [KernelRouteEntry] { routes }

    func addHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
        added.append((destination, interfaceIndex))
        routes.append(KernelRouteEntry(
            destination: destination,
            mask: IPv4Address(0xFFFF_FFFF),
            interfaceIndex: interfaceIndex,
            interfaceName: "utun4",
            flags: RTF_UP | RTF_HOST | RTF_STATIC
        ))
    }

    func deleteHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
        deleted.append((destination, interfaceIndex))
        routes.removeAll { $0.destination == destination && $0.isHostRoute && $0.interfaceIndex == interfaceIndex }
    }

    func getHostRoute(destination: IPv4Address) throws -> KernelRouteEntry? {
        routes.first { $0.destination == destination && $0.isHostRoute && !$0.isScoped }
    }
}

final class MockTailscaleClient: TailscaleClientProviding, @unchecked Sendable {
    var result: Result<TailscaleSnapshot, Error>
    init(_ snapshot: TailscaleSnapshot) { self.result = .success(snapshot) }
    init(error: Error) { self.result = .failure(error) }
    func fetchSnapshot() throws -> TailscaleSnapshot { try result.get() }
}

final class MockHealthProber: DNSHealthProbing, @unchecked Sendable {
    var healthy: Bool
    init(_ healthy: Bool) { self.healthy = healthy }
    func isMagicDNSHealthy(port: UInt16, suffix: String) -> Bool { healthy }
}

// MARK: - Fixtures

enum Fixtures {
    static let sampleTailscaleJSON = """
    {
      "BackendState": "Running",
      "MagicDNSSuffix": "tail123456.ts.net",
      "CurrentTailnet": {
        "Name": "private@example.invalid",
        "MagicDNSEnabled": true,
        "MagicDNSSuffix": "tail123456.ts.net"
      },
      "Self": {
        "HostName": "Workstation",
        "DNSName": "workstation.tail123456.ts.net.",
        "TailscaleIPs": ["100.64.10.10", "fd7a:115c:a1e0::1010"],
        "Online": true
      },
      "Peer": {
        "nodekey:1": {
          "HostName": "NasBox",
          "DNSName": "nas-box.tail123456.ts.net.",
          "TailscaleIPs": ["100.64.20.20", "fd7a:115c:a1e0::2020"],
          "Online": true
        },
        "nodekey:2": {
          "HostName": "Phone",
          "DNSName": "phone-1.tail123456.ts.net.",
          "TailscaleIPs": ["100.64.30.30"],
          "Online": false
        }
      },
      "ExtraRecords": [
        {"Name": "router.tail123456.ts.net", "Type": "A", "Value": "100.64.20.20"}
      ]
    }
    """

    static func sampleSnapshot(now: Date = Date()) throws -> TailscaleSnapshot {
        try SystemTailscaleClient.parseSnapshot(
            statusJSON: Data(sampleTailscaleJSON.utf8),
            prefsJSON: Data("{\"CorpDNS\":false}".utf8),
            now: now
        )
    }

    static func sampleNordLynxNetwork(nordIfIndex: UInt32 = 23) -> GlobalNetworkSnapshot {
        GlobalNetworkSnapshot(
            primaryInterface: "utun4",
            primaryServiceID: "11111111-1111-4111-8111-111111111111",
            globalDNSServers: [IPv4Address(string: "100.64.0.2")!],
            globalDNSInterfaceIndex: nordIfIndex,
            services: [
                ServiceNetworkState(
                    serviceID: "11111111-1111-4111-8111-111111111111",
                    interfaceName: "utun4",
                    ipv4Addresses: [IPv4Address(string: "10.5.0.2")!],
                    dnsServers: [IPv4Address(string: "100.64.0.2")!]
                ),
                ServiceNetworkState(
                    serviceID: "22222222-2222-4222-8222-222222222222",
                    interfaceName: "en0",
                    ipv4Addresses: [IPv4Address(string: "192.0.2.10")!],
                    dnsServers: [IPv4Address(string: "192.0.2.1")!]
                ),
                // Under CorpDNS=false, macOS Tailscale advertises LAN DNS on its utun, NOT Quad100!
                ServiceNetworkState(
                    serviceID: "33333333-3333-4333-8333-333333333333",
                    interfaceName: "utun9",
                    ipv4Addresses: [IPv4Address(string: "100.64.10.10")!],
                    dnsServers: [IPv4Address(string: "192.0.2.1")!],
                    additionalRouteDestinations: [
                        IPv4Address(string: "100.64.0.0")!,
                        IPv4Address(string: "100.100.100.100")!
                    ]
                )
            ],
            interfaces: [
                NetworkInterfaceInfo(name: "en0", index: 14, isUp: true, isRunning: true, ipv4Addresses: [IPv4Address(string: "192.0.2.10")!]),
                NetworkInterfaceInfo(name: "utun4", index: nordIfIndex, isUp: true, isRunning: true, ipv4Addresses: [IPv4Address(string: "10.5.0.2")!]),
                NetworkInterfaceInfo(name: "utun9", index: 31, isUp: true, isRunning: true, ipv4Addresses: [IPv4Address(string: "100.64.10.10")!])
            ],
            consoleUser: "alice"
        )
    }

    static func sampleBaseKernelRoutes(nordIfIndex: UInt32 = 23) -> [KernelRouteEntry] {
        [
            KernelRouteEntry(destination: IPv4Address(0), mask: IPv4Address(0), interfaceIndex: nordIfIndex, interfaceName: "utun4", flags: RTF_UP | RTF_GATEWAY | RTF_STATIC),
            KernelRouteEntry(destination: IPv4Address(string: "100.64.0.0")!, mask: IPv4Address(string: "255.192.0.0")!, interfaceIndex: 31, interfaceName: "utun9", flags: RTF_UP | RTF_STATIC),
            KernelRouteEntry(destination: .tailscaleQuad100, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: 31, interfaceName: "utun9", flags: RTF_UP | RTF_HOST | RTF_IFSCOPE)
        ]
    }
}

// MARK: - 1. CGNAT & Validators Tests

@Test("CGNAT CIDR boundary checks")
func testCGNATBoundaries() {
    #expect(IPv4Address(string: "100.63.255.255")!.isCGNAT == false)
    #expect(IPv4Address(string: "100.64.0.0")!.isCGNAT == true)
    #expect(IPv4Address(string: "100.64.0.2")!.isCGNAT == true)
    #expect(IPv4Address(string: "100.100.100.100")!.isCGNAT == true)
    #expect(IPv4Address(string: "100.127.255.255")!.isCGNAT == true)
    #expect(IPv4Address(string: "100.128.0.0")!.isCGNAT == false)
    #expect(IPv4Address(string: "103.86.96.100")!.isCGNAT == false)
}

@Test("VPN interface allowlist rejects non-VPN and injection strings")
func testInterfaceAllowlist() {
    #expect(InputValidators.isAllowedVPNInterface("utun4") == true)
    #expect(InputValidators.isAllowedVPNInterface("ipsec0") == true)
    #expect(InputValidators.isAllowedVPNInterface("ppp12") == true)

    #expect(InputValidators.isAllowedVPNInterface("en0") == false)
    #expect(InputValidators.isAllowedVPNInterface("lo0") == false)
    #expect(InputValidators.isAllowedVPNInterface("utun") == false)
    #expect(InputValidators.isAllowedVPNInterface("utun4; rm -rf /") == false)
    #expect(InputValidators.isAllowedVPNInterface("../utun4") == false)
    #expect(InputValidators.isAllowedVPNInterface("") == false)
}

@Test("Tailnet suffix validator rejects path traversal and invalid labels")
func testTailnetSuffixValidator() {
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("tail123456.ts.net") == "tail123456.ts.net")
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("Tail123456.TS.NET.") == "tail123456.ts.net")

    #expect(InputValidators.normalizeAndValidateTailnetSuffix("../etc/passwd") == nil)
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("a/b.ts.net") == nil)
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("foo.bar.ts.net") == nil)
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("example.com") == nil)
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("-bad.ts.net") == nil)
    #expect(InputValidators.normalizeAndValidateTailnetSuffix("bad-.ts.net") == nil)
    #expect(InputValidators.normalizeAndValidateTailnetSuffix(".ts.net") == nil)
}

// MARK: - 2. RoutePlanner Tests (Realistic macOS Fixtures)

@Test("NordLynx + Tailscale fixture plans /32 host pin for 100.64.0.2 on utun4 (if_index 23)")
func testNordLynxPlanAddsPin() throws {
    let snap = try Fixtures.sampleSnapshot()
    let planner = RoutePlanner()
    let res = planner.plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 23),
        routes: Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23),
        tailscale: snap,
        managedRoutes: []
    )
    #expect(res.tailscaleActive == true)
    #expect(res.warnings.isEmpty)
    #expect(res.actions == [
        .add(
            dnsIP: IPv4Address(string: "100.64.0.2")!,
            ifName: "utun4",
            ifIndex: 23,
            vpnLocalAddr: IPv4Address(string: "10.5.0.2")!
        )
    ])
}

@Test("NordWhisper public DNS (103.86.96.100) cleans up old NordLynx pin and adds nothing")
func testNordWhisperNoOpAndCleanup() throws {
    let snap = try Fixtures.sampleSnapshot()
    let nordWhisperNet = GlobalNetworkSnapshot(
        primaryInterface: "utun4",
        primaryServiceID: "44444444-4444-4444-8444-444444444444",
        globalDNSServers: [IPv4Address(string: "103.86.96.100")!, IPv4Address(string: "103.86.99.100")!],
        globalDNSInterfaceIndex: 32,
        services: [
            ServiceNetworkState(
                serviceID: "44444444-4444-4444-8444-444444444444",
                interfaceName: "utun4",
                ipv4Addresses: [IPv4Address(string: "10.3.0.2")!],
                dnsServers: [IPv4Address(string: "103.86.96.100")!, IPv4Address(string: "103.86.99.100")!]
            )
        ],
        interfaces: [
            NetworkInterfaceInfo(name: "utun4", index: 32, isUp: true, isRunning: true, ipv4Addresses: [IPv4Address(string: "10.3.0.2")!]),
            NetworkInterfaceInfo(name: "utun9", index: 31, isUp: true, isRunning: true, ipv4Addresses: [IPv4Address(string: "100.64.10.10")!])
        ]
    )
    var routes = Fixtures.sampleBaseKernelRoutes(nordIfIndex: 32)
    routes.append(KernelRouteEntry(destination: IPv4Address(string: "100.64.0.2")!, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: 23, interfaceName: "utun4", flags: RTF_UP | RTF_HOST | RTF_STATIC))

    let managed = [ManagedRouteRecord(dnsIP: IPv4Address(string: "100.64.0.2")!, ifName: "utun4", ifIndex: 23, vpnLocalAddr: IPv4Address(string: "10.5.0.2")!, generationID: "g1")]
    let res = RoutePlanner().plan(network: nordWhisperNet, routes: routes, tailscale: snap, managedRoutes: managed)
    #expect(res.desiredPairs.isEmpty)
    #expect(res.actions == [.delete(dnsIP: IPv4Address(string: "100.64.0.2")!, ifIndex: 23, ifName: "utun4")])
}

@Test("Recycled utun4 with new if_index (23 -> 32) emits replace action")
func testIfIndexChangeTriggersReplace() throws {
    let snap = try Fixtures.sampleSnapshot()
    var routes = Fixtures.sampleBaseKernelRoutes(nordIfIndex: 32)
    routes.append(KernelRouteEntry(destination: IPv4Address(string: "100.64.0.2")!, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: 23, interfaceName: "utun4", flags: RTF_UP | RTF_HOST | RTF_STATIC))
    let managed = [ManagedRouteRecord(dnsIP: IPv4Address(string: "100.64.0.2")!, ifName: "utun4", ifIndex: 23, vpnLocalAddr: IPv4Address(string: "10.5.0.2")!, generationID: "g1")]

    let res = RoutePlanner().plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 32),
        routes: routes,
        tailscale: snap,
        managedRoutes: managed
    )
    #expect(res.actions == [
        .replace(dnsIP: IPv4Address(string: "100.64.0.2")!, oldIfIndex: 23, newIfName: "utun4", newIfIndex: 32, vpnLocalAddr: IPv4Address(string: "10.5.0.2")!)
    ])
}

@Test("Foreign unmanaged /32 route is never adopted or overwritten")
func testForeignHostRouteUntouched() throws {
    let snap = try Fixtures.sampleSnapshot()
    var routes = Fixtures.sampleBaseKernelRoutes(nordIfIndex: 32)
    // Foreign manual route pinned to if_index 23 while Nord is on 32.
    routes.append(KernelRouteEntry(destination: IPv4Address(string: "100.64.0.2")!, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: 23, interfaceName: "utun4", flags: RTF_UP | RTF_HOST | RTF_STATIC))

    let res = RoutePlanner().plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 32),
        routes: routes,
        tailscale: snap,
        managedRoutes: [] // NOT managed by TwinTailed
    )
    #expect(res.actions.isEmpty)
    #expect(res.warnings.contains { $0.contains("Foreign /32 route") })
}

@Test("Peer-IP collision guard refuses to hijack live Tailscale peer IP")
func testPeerIPCollisionRefused() throws {
    let collidingPeer = TailscaleNodeRecord(
        fqdn: "colliding.tail123456.ts.net",
        ipv4: [IPv4Address(string: "100.64.0.2")!],
        ipv6: [],
        isSelf: false,
        isOnline: true
    )
    let snap = TailscaleSnapshot(
        backendState: "Running",
        magicDNSEnabled: true,
        magicDNSSuffix: "tail123456.ts.net",
        corpDNS: false,
        selfNode: TailscaleNodeRecord(fqdn: "workstation.tail123456.ts.net", ipv4: [IPv4Address(string: "100.64.10.10")!], ipv6: [], isSelf: true, isOnline: true),
        peers: [collidingPeer]
    )

    let res = RoutePlanner().plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 23),
        routes: Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23),
        tailscale: snap,
        managedRoutes: [],
        allowPeerCollision: false
    )
    #expect(res.actions.isEmpty)
    #expect(res.warnings.contains { $0.contains("collides with live Tailscale peer IP") })
}

// MARK: - 3. Security, File Store & Resolver Manager Tests

@Test("Fail-closed path hierarchy rejects Homebrew, Cellar, /Users, and symlinks")
func testFailClosedInstallPaths() throws {
    #expect(throws: FileSecurityError.self) {
        try SecureFileOps.verifySafePathHierarchy("/opt/homebrew/bin/twintailed", requireRoot: true)
    }
    #expect(throws: FileSecurityError.self) {
        try SecureFileOps.verifySafePathHierarchy("/usr/local/Cellar/twintailed/1.0/bin/twintailed", requireRoot: true)
    }
    #expect(throws: FileSecurityError.self) {
        try SecureFileOps.verifySafePathHierarchy("/Users/alice/bin/twintailed", requireRoot: true)
    }
    #expect(throws: FileSecurityError.self) {
        try SecureFileOps.verifySafePathHierarchy("relative/path", requireRoot: true)
    }

    // Plant a symlink inside a temp directory and verify symlink refusal.
    let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("twintailed-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmp) }

    let realTarget = tmp.appendingPathComponent("real")
    try FileManager.default.createDirectory(at: realTarget, withIntermediateDirectories: true)
    let symlinkDir = tmp.appendingPathComponent("linkdir")
    try FileManager.default.createSymbolicLink(at: symlinkDir, withDestinationURL: realTarget)

    #expect(throws: FileSecurityError.self) {
        try SecureFileOps.verifySafePathHierarchy(symlinkDir.appendingPathComponent("state.json").path, requireRoot: false)
    }
}

@Test("ResolverManager protects unmanaged files, supports --force backup, and cleans up safely")
func testResolverManagerGuardAndLifecycle() throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent("twintailed-res-\(UUID().uuidString)")
    let resDir = base.appendingPathComponent("resolver").path
    let stageDir = base.appendingPathComponent("state").path
    try FileManager.default.createDirectory(atPath: resDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(atPath: stageDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let mgr = ResolverManager(resolverDir: resDir, stagingDir: stageDir, requireRoot: false)

    // Plant unmanaged file (like leftover /etc/resolver/tail123456.ts.net on macOS).
    let unmanagedPath = (resDir as NSString).appendingPathComponent("tail123456.ts.net")
    try "nameserver 100.100.100.100\n".write(toFile: unmanagedPath, atomically: true, encoding: .utf8)

    // Without --force: must refuse to overwrite AND must refuse to delete.
    #expect(throws: ResolverManagerError.self) {
        try mgr.ensureManagedResolver(suffix: "tail123456.ts.net", port: 10535, force: false)
    }
    let deletedUnmanaged = try mgr.removeManagedResolver(suffix: "tail123456.ts.net")
    #expect(deletedUnmanaged == false)
    #expect(FileManager.default.fileExists(atPath: unmanagedPath))

    // With --force: must back up unmanaged file into stagingDir and write managed file.
    try mgr.ensureManagedResolver(suffix: "tail123456.ts.net", port: 10535, force: true)
    let written = try String(contentsOfFile: unmanagedPath, encoding: .utf8)
    #expect(written.contains(TwinTailedConstants.resolverMarker))
    #expect(written.contains("port 10535"))
    #expect(written.contains("timeout 2"))
    #expect(!written.contains("search "))
    let stagingFiles = try FileManager.default.contentsOfDirectory(atPath: stageDir)
    #expect(stagingFiles.contains { $0.hasPrefix("backup-resolver-tail123456.ts.net-") })

    // Verify no .tmp files left in resolverDir.
    let resFiles = try FileManager.default.contentsOfDirectory(atPath: resDir)
    #expect(resFiles == ["tail123456.ts.net"])

    // Managed removal succeeds cleanly.
    let deletedManaged = try mgr.removeManagedResolver(suffix: "tail123456.ts.net")
    #expect(deletedManaged == true)
    #expect(!FileManager.default.fileExists(atPath: unmanagedPath))
}

// MARK: - 4. RFC 1035 + RFC 6891 (EDNS0) DNS Wire Tests

func makeQuery(
    txID: UInt16 = 0x1234,
    name: String,
    qtype: UInt16,
    qclass: UInt16 = 1,
    ednsVersion: UInt8? = nil,
    ednsUDPSize: UInt16 = 1232,
    extraEDNSOptionLen: Int = 0
) -> Data {
    let arCount: UInt16 = ednsVersion == nil ? 0 : 1
    var buf: [UInt8] = [
        UInt8(txID >> 8), UInt8(txID & 0xFF),
        0x01, 0x00, // RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00,
        0x00, 0x00,
        UInt8(arCount >> 8), UInt8(arCount & 0xFF)
    ]
    buf += DNSWire.encodeDomainName(name)
    buf += [UInt8(qtype >> 8), UInt8(qtype & 0xFF), UInt8(qclass >> 8), UInt8(qclass & 0xFF)]
    if let ver = ednsVersion {
        let rdataLen = extraEDNSOptionLen > 0 ? (4 + extraEDNSOptionLen) : 0
        buf += [
            0x00, // root
            0x00, 0x29, // OPT (41)
            UInt8(ednsUDPSize >> 8), UInt8(ednsUDPSize & 0xFF),
            0x00, ver, 0x00, 0x00,
            UInt8(rdataLen >> 8), UInt8(rdataLen & 0xFF)
        ]
        if extraEDNSOptionLen > 0 {
            // Unknown EDNS option code 65001
            buf += [0xFD, 0xE9, UInt8(extraEDNSOptionLen >> 8), UInt8(extraEDNSOptionLen & 0xFF)]
            buf += [UInt8](repeating: 0xAA, count: extraEDNSOptionLen)
        }
    }
    return Data(buf)
}

func rcodeOf(_ reply: Data) -> UInt16 {
    let b = Array(reply)
    let low = UInt16(b[3] & 0x0F)
    // Check OPT extended RCODE if ARCOUNT == 1
    let arCount = (UInt16(b[10]) << 8) | UInt16(b[11])
    if arCount == 1, b.count >= 11 {
        let ext = UInt16(b[b.count - 6])
        return low | (ext << 4)
    }
    return low
}

@Test("DNS wire handles Self, Peer, ExtraRecords, A/AAAA, HTTPS/SVCB NODATA, DDR REFUSED, NXDOMAIN, and EDNS0")
func testDNSWireComprehensive() throws {
    let snap = try Fixtures.sampleSnapshot()
    let zone = try #require(MagicDNSZone.from(snapshot: snap))

    // 1. Self A record with mixed case (0x20 preservation) + EDNS0 + unknown option.
    let qSelf = makeQuery(name: "WoRkStAtIoN.Tail123456.ts.net", qtype: 1, ednsVersion: 0, extraEDNSOptionLen: 12)
    let rSelf = try #require(DNSWire.respond(to: qSelf, zone: zone, isTCP: false))
    #expect(rcodeOf(rSelf.reply) == DNSRCode.noError.rawValue)
    #expect(rSelf.reply[7] == 1) // ANCOUNT = 1
    #expect(rSelf.reply[11] == 1) // ARCOUNT = 1 (EDNS0 OPT echoed)
    #expect((rSelf.reply[2] & 0x04) != 0) // AA = 1

    // 2. Peer AAAA record.
    let qV6 = makeQuery(name: "nas-box.tail123456.ts.net", qtype: 28, ednsVersion: 0)
    let rV6 = try #require(DNSWire.respond(to: qV6, zone: zone, isTCP: false))
    #expect(rcodeOf(rV6.reply) == DNSRCode.noError.rawValue)
    #expect(rV6.reply[7] == 1)

    // 3. ExtraRecords A record.
    let qExtra = makeQuery(name: "router.tail123456.ts.net", qtype: 1)
    let rExtra = try #require(DNSWire.respond(to: qExtra, zone: zone, isTCP: false))
    #expect(rcodeOf(rExtra.reply) == DNSRCode.noError.rawValue)
    #expect(rExtra.reply[7] == 1)

    // 4. HTTPS (65) and SVCB (64) on known peer -> NOERROR NODATA + synthetic SOA.
    let qHTTPS = makeQuery(name: "nas-box.tail123456.ts.net", qtype: 65, ednsVersion: 0)
    let rHTTPS = try #require(DNSWire.respond(to: qHTTPS, zone: zone, isTCP: false))
    #expect(rcodeOf(rHTTPS.reply) == DNSRCode.noError.rawValue)
    #expect(rHTTPS.reply[7] == 0) // ANCOUNT = 0
    #expect(rHTTPS.reply[9] == 1) // NSCOUNT = 1 (SOA)

    // 5. macOS DDR query (_dns.resolver.arpa SVCB 64) & external domain -> REFUSED.
    let qDDR = makeQuery(name: "_dns.resolver.arpa", qtype: 64)
    let rDDR = try #require(DNSWire.respond(to: qDDR, zone: zone, isTCP: false))
    #expect(rcodeOf(rDDR.reply) == DNSRCode.refused.rawValue)

    // 6. Unknown in-zone host -> NXDOMAIN + SOA + wasInZoneNXDomain=true.
    let qUnknown = makeQuery(name: "doesnotexist.tail123456.ts.net", qtype: 1, ednsVersion: 0)
    let rUnknown = try #require(DNSWire.respond(to: qUnknown, zone: zone, isTCP: false))
    #expect(rcodeOf(rUnknown.reply) == DNSRCode.nxDomain.rawValue)
    #expect(rUnknown.wasInZoneNXDomain == true)
    #expect(rUnknown.reply[9] == 1) // SOA in authority

    // 7. Zone apex SOA health probe verification.
    let probeQ = DNSWire.buildSOAProbeQuery(txID: 0xBEEF, suffix: "tail123456.ts.net")
    let probeR = try #require(DNSWire.respond(to: probeQ, zone: zone, isTCP: false))
    #expect(DNSWire.verifySOAProbeResponse(probeR.reply, expectedTxID: 0xBEEF) == true)
    #expect(DNSWire.verifySOAProbeResponse(probeR.reply, expectedTxID: 0x1111) == false)

    // 8. EDNS version != 0 -> BADVERS (16).
    let qBadVer = makeQuery(name: "nas-box.tail123456.ts.net", qtype: 1, ednsVersion: 1)
    let rBadVer = try #require(DNSWire.respond(to: qBadVer, zone: zone, isTCP: false))
    #expect(rcodeOf(rBadVer.reply) == DNSRCode.badVers.rawValue)

    // 9. Large (>512 B) UDP query with EDNS0 padding accepted cleanly.
    let qLarge = makeQuery(name: "nas-box.tail123456.ts.net", qtype: 1, ednsVersion: 0, extraEDNSOptionLen: 600)
    #expect(qLarge.count > 512)
    let rLarge = try #require(DNSWire.respond(to: qLarge, zone: zone, isTCP: false))
    #expect(rcodeOf(rLarge.reply) == DNSRCode.noError.rawValue)

    // 10. Stale zone beyond 300s -> SERVFAIL.
    let future = Date().addingTimeInterval(600)
    let rStale = try #require(DNSWire.respond(to: qV6, zone: zone, isTCP: false, now: future, staleThreshold: 300))
    #expect(rcodeOf(rStale.reply) == DNSRCode.servFail.rawValue)

    // 11. UDP TC=1 truncation when reply exceeds 512B without EDNS0 (synthetic host with many A records).
    let manyIPs = (1...35).map { IPv4Address(string: "100.65.0.\($0)")! }
    let bigZone = MagicDNSZone(suffix: "tail123456.ts.net", records: ["big.tail123456.ts.net": (manyIPs, [])])
    let qBig = makeQuery(name: "big.tail123456.ts.net", qtype: 1, ednsVersion: nil)
    let rBigUDP = try #require(DNSWire.respond(to: qBig, zone: bigZone, isTCP: false))
    #expect((rBigUDP.reply[2] & 0x02) != 0) // TC = 1
    let rBigTCP = try #require(DNSWire.respond(to: qBig, zone: bigZone, isTCP: true))
    #expect((rBigTCP.reply[2] & 0x02) == 0) // TC = 0 over TCP
    #expect(rBigTCP.reply[7] == 35)         // All 35 A records returned over TCP
}

@Test("DNS wire parser rejects compression loops, truncated packets, and QR=1 responses without crashing")
func testDNSWireFuzzSafety() throws {
    let snap = try Fixtures.sampleSnapshot()
    let zone = try #require(MagicDNSZone.from(snapshot: snap))

    // Self-referential compression pointer at offset 12 (0xC0 0x0C).
    let loopPkt = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
    let rLoop = try #require(DNSWire.respond(to: loopPkt, zone: zone, isTCP: false))
    #expect(rcodeOf(rLoop.reply) == DNSRCode.formErr.rawValue)

    // QR=1 packet must be dropped (nil).
    let qrResponse = Data([0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    #expect(DNSWire.respond(to: qrResponse, zone: zone, isTCP: false) == nil)

    // Truncated <12 bytes dropped.
    #expect(DNSWire.respond(to: Data([0x01, 0x02, 0x03]), zone: zone, isTCP: false) == nil)
}

@Test("Live loopback MagicDNSServer serves UDP, TCP (with partial framing), and SOA health probe")
func testMagicDNSServerLiveLoopback() throws {
    let snap = try Fixtures.sampleSnapshot()
    let port = UInt16.random(in: 24000...29000)
    let server = MagicDNSServer(port: port, tailscale: MockTailscaleClient(snap))
    try server.start()
    defer { server.stop() }

    // 1. SOA health probe over UDP.
    let prober = LoopbackDNSHealthProber()
    #expect(prober.isMagicDNSHealthy(port: port, suffix: "tail123456.ts.net") == true)

    // 2. TCP framed query (split write across 2 chunks to exercise partial-read loop).
    let query = makeQuery(txID: 0x4242, name: "nas-box.tail123456.ts.net", qtype: 1, ednsVersion: 0)
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    #expect(fd >= 0)
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)

    let connRes = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    try #require(connRes == 0)

    var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xFF)])
    framed.append(query)
    let firstHalf = framed.prefix(4)
    let secondHalf = framed.dropFirst(4)
    _ = firstHalf.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, firstHalf.count) }
    Thread.sleep(forTimeInterval: 0.02)
    _ = secondHalf.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, secondHalf.count) }

    var lenBuf = [UInt8](repeating: 0, count: 2)
    let rn = lenBuf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, 2) }
    try #require(rn == 2)
    let respLen = (Int(lenBuf[0]) << 8) | Int(lenBuf[1])
    try #require(respLen >= 12)
    var respBuf = [UInt8](repeating: 0, count: respLen)
    let bn = respBuf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, respLen) }
    try #require(bn == respLen)
    let respData = Data(respBuf)
    #expect(rcodeOf(respData) == DNSRCode.noError.rawValue)
    #expect(respData[7] == 1) // ANCOUNT = 1
}

// MARK: - 5. Coordinator Health-Gated Resolver & Logout Tests

@Test("Coordinator health-gates /etc/resolver, removes on 3x failure or logout, and supports MAS fallback suffix")
func testCoordinatorHealthGatingAndMASFallback() throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent("twintailed-coord-\(UUID().uuidString)")
    let resDir = base.appendingPathComponent("resolver").path
    let stateDir = base.appendingPathComponent("state").path
    try FileManager.default.createDirectory(atPath: resDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let netMock = MockNetworkProvider(Fixtures.sampleNordLynxNetwork(nordIfIndex: 23))
    let routeMock = MockRouteTable(Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23))
    // Simulate MAS mode: root daemon has no LocalAPI access, relies on fallbackTailnetSuffix in config.json!
    let tsMock = MockTailscaleClient(error: TailscaleAPIError.notFound)
    let healthMock = MockHealthProber(true)

    let cfg = DaemonConfig(magicDNSEnabled: true, dnsPort: 10535, fallbackTailnetSuffix: "tail123456.ts.net", allowPeerCollision: true)
    let coordinator = RouteDaemonCoordinator(
        networkProvider: netMock,
        routeTable: routeMock,
        tailscaleClient: tsMock,
        healthProber: healthMock,
        resolverManager: ResolverManager(resolverDir: resDir, stagingDir: stateDir, requireRoot: false),
        fileStore: DaemonFileStore(stateDir: stateDir, requireRoot: false),
        configOverride: cfg
    )

    // Pass 1: healthy + consoleUser present -> pins route AND writes /etc/resolver/tail123456.ts.net.
    _ = coordinator.reconcileOnce()
    let resPath = (resDir as NSString).appendingPathComponent("tail123456.ts.net")
    #expect(routeMock.added.count == 1)
    #expect(FileManager.default.fileExists(atPath: resPath))
    #expect(coordinator.currentState().magicDNSHealthy == true)

    // Pass 2: 3 consecutive health probe failures -> removes managed resolver while keeping /32 route pinned!
    healthMock.healthy = false
    _ = coordinator.reconcileOnce()
    #expect(FileManager.default.fileExists(atPath: resPath)) // 1/3
    _ = coordinator.reconcileOnce()
    #expect(FileManager.default.fileExists(atPath: resPath)) // 2/3
    _ = coordinator.reconcileOnce()
    #expect(!FileManager.default.fileExists(atPath: resPath)) // 3/3 -> removed!
    #expect(coordinator.currentState().managedRoutes.count == 1) // route stays pinned!

    // Pass 3: healthy again -> recreates resolver; then logout (consoleUser = nil) -> removes immediately!
    healthMock.healthy = true
    _ = coordinator.reconcileOnce()
    #expect(FileManager.default.fileExists(atPath: resPath))

    netMock.current = GlobalNetworkSnapshot(
        primaryInterface: netMock.current.primaryInterface,
        primaryServiceID: netMock.current.primaryServiceID,
        globalDNSServers: netMock.current.globalDNSServers,
        globalDNSInterfaceIndex: netMock.current.globalDNSInterfaceIndex,
        services: netMock.current.services,
        interfaces: netMock.current.interfaces,
        consoleUser: nil // logged out (loginwindow)
    )
    _ = coordinator.reconcileOnce()
    #expect(!FileManager.default.fileExists(atPath: resPath))
    #expect(coordinator.currentState().managedRoutes.count == 1) // route pinning still active at loginwindow!
}

// MARK: - 6. Hardening Regression Tests (Chunked Decoder, NET_RT_DUMP2, Cleanup Retention, Plists)

@Test("decodeChunkedBody handles valid chunks and rejects overflow, negative sizes, and premature EOF")
func testChunkedBodyDecoderSafety() throws {
    let valid = Data("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".utf8)
    let decoded = try SystemTailscaleClient.decodeChunkedBody(valid)
    #expect(String(data: decoded, encoding: .utf8) == "hello world")

    // Huge 64-bit hex length must throw without arithmetic overflow crash.
    #expect(throws: TailscaleAPIError.self) {
        _ = try SystemTailscaleClient.decodeChunkedBody(Data("7fffffffffffffff\r\nabc\r\n0\r\n\r\n".utf8))
    }
    // Negative chunk size rejected.
    #expect(throws: TailscaleAPIError.self) {
        _ = try SystemTailscaleClient.decodeChunkedBody(Data("-1\r\n0\r\n\r\n".utf8))
    }
    // Premature EOF without 0 terminator rejected.
    #expect(throws: TailscaleAPIError.self) {
        _ = try SystemTailscaleClient.decodeChunkedBody(Data("5\r\nhello\r\n".utf8))
    }
}

@Test("parseDump2Buffer parses truncated XNU RTA_NETMASK and filters dead/down routes")
func testPFRouteDump2Parser() {
    let table = SystemKernelRouteTable()
    let hdrSize = MemoryLayout<rt_msghdr2>.size
    let dstSize = SystemKernelRouteTable.roundupSockaddrLength(MemoryLayout<sockaddr_in>.size)
    // Truncated mask for 255.192.0.0: sa_len=6 -> roundup=8
    let maskSize = 8
    let msgLen = hdrSize + dstSize + maskSize

    func buildMsg(dst: IPv4Address, maskBytes: [UInt8], flags: Int32, ifIndex: UInt16) -> [UInt8] {
        var m = [UInt8](repeating: 0, count: msgLen)
        var hdr = rt_msghdr2()
        hdr.rtm_msglen = UInt16(msgLen)
        hdr.rtm_version = UInt8(RTM_VERSION)
        hdr.rtm_type = UInt8(RTM_GET)
        hdr.rtm_index = ifIndex
        hdr.rtm_flags = flags
        hdr.rtm_addrs = RTA_DST | RTA_NETMASK

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_addr = in_addr(s_addr: dst.rawValue.bigEndian)

        m.withUnsafeMutableBytes { buf in
            buf.storeBytes(of: hdr, toByteOffset: 0, as: rt_msghdr2.self)
            buf.storeBytes(of: sin, toByteOffset: hdrSize, as: sockaddr_in.self)
        }
        let maskOff = hdrSize + dstSize
        m[maskOff] = UInt8(4 + maskBytes.count)
        m[maskOff + 1] = UInt8(AF_INET)
        for (i, b) in maskBytes.enumerated() {
            m[maskOff + 4 + i] = b
        }
        return m
    }

    let liveCGNAT = buildMsg(dst: IPv4Address(string: "100.64.0.0")!, maskBytes: [255, 192], flags: RTF_UP | RTF_STATIC, ifIndex: 31)
    let deadRoute = buildMsg(dst: IPv4Address(string: "100.64.0.2")!, maskBytes: [255, 255, 255, 255], flags: RTF_UP | RTF_HOST | RTF_DEAD, ifIndex: 23)
    let combined = liveCGNAT + deadRoute

    let parsed = table.parseDump2Buffer(combined, count: combined.count)
    #expect(parsed.count == 1)
    #expect(parsed[0].isCGNATSupernet == true)
    #expect(parsed[0].interfaceIndex == 31)
}

@Test("cleanupAll retains route on delete failure and ignores keepResolverOnStop when uninstalling")
func testCleanupFailureRetentionAndUninstallForce() throws {
    final class FailingDeleteRouteTable: KernelRouteTableProviding, @unchecked Sendable {
        var routes: [KernelRouteEntry]
        init(_ routes: [KernelRouteEntry]) { self.routes = routes }
        func dumpIPv4Routes() throws -> [KernelRouteEntry] { routes }
        func addHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
            routes.append(KernelRouteEntry(destination: destination, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: interfaceIndex, interfaceName: "utun4", flags: RTF_UP | RTF_HOST | RTF_STATIC))
        }
        func deleteHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
            throw PFRouteError.kernelRejected(EPERM)
        }
        func getHostRoute(destination: IPv4Address) throws -> KernelRouteEntry? {
            routes.first { $0.destination == destination && $0.isHostRoute && !$0.isScoped }
        }
    }

    let base = FileManager.default.temporaryDirectory.appendingPathComponent("twintailed-clean-\(UUID().uuidString)")
    let resDir = base.appendingPathComponent("resolver").path
    let stateDir = base.appendingPathComponent("state").path
    try FileManager.default.createDirectory(atPath: resDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let cfg = DaemonConfig(magicDNSEnabled: true, dnsPort: 10535, fallbackTailnetSuffix: "tail123456.ts.net", keepResolverOnStop: true)
    let coordinator = RouteDaemonCoordinator(
        networkProvider: MockNetworkProvider(Fixtures.sampleNordLynxNetwork(nordIfIndex: 23)),
        routeTable: FailingDeleteRouteTable(Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23)),
        tailscaleClient: MockTailscaleClient(try Fixtures.sampleSnapshot()),
        healthProber: MockHealthProber(true),
        resolverManager: ResolverManager(resolverDir: resDir, stagingDir: stateDir, requireRoot: false),
        fileStore: DaemonFileStore(stateDir: stateDir, requireRoot: false),
        configOverride: cfg
    )

    _ = coordinator.reconcileOnce()
    let resPath = (resDir as NSString).appendingPathComponent("tail123456.ts.net")
    #expect(coordinator.currentState().managedRoutes.count == 1)
    #expect(FileManager.default.fileExists(atPath: resPath))

    // Normal stop respects keepResolverOnStop=true, and failed route delete retains record in state.json!
    coordinator.cleanupAll(removeResolver: true, ignoreKeepResolverConfig: false)
    #expect(coordinator.currentState().managedRoutes.count == 1)
    #expect(FileManager.default.fileExists(atPath: resPath))

    // Uninstall passes ignoreKeepResolverConfig=true -> removes managed resolver file!
    coordinator.cleanupAll(removeResolver: true, ignoreKeepResolverConfig: true)
    #expect(!FileManager.default.fileExists(atPath: resPath))
}

@Test("Installer renders valid launchd plists with ThrottleInterval and non-Running BackendState yields nil zone")
func testInstallerPlistsAndStoppedBackend() throws {
    let cfg = DaemonConfig(magicDNSEnabled: true, dnsPort: 10535)
    let dData = TwinTailedInstaller.renderRouteDaemonPlist(config: cfg)
    let dPlist = try #require(try PropertyListSerialization.propertyList(from: dData, format: nil) as? [String: Any])
    #expect(dPlist["Label"] as? String == TwinTailedConstants.routeDaemonLabel)
    #expect(dPlist["ThrottleInterval"] as? Int == 10)
    #expect((dPlist["ProgramArguments"] as? [String])?.first == TwinTailedConstants.installedBinaryPath)

    let aData = TwinTailedInstaller.renderDNSAgentPlist(config: cfg)
    let aPlist = try #require(try PropertyListSerialization.propertyList(from: aData, format: nil) as? [String: Any])
    #expect(aPlist["Label"] as? String == TwinTailedConstants.dnsAgentLabel)
    #expect(aPlist["LimitLoadToSessionType"] as? String == "Aqua")

    let stoppedSnap = TailscaleSnapshot(
        backendState: "Stopped",
        magicDNSEnabled: true,
        magicDNSSuffix: "tail123456.ts.net",
        corpDNS: false,
        selfNode: nil,
        peers: []
    )
    #expect(MagicDNSZone.from(snapshot: stoppedSnap) == nil)
}

// MARK: - 7. Dual-Review Hardening Regression Tests (Ownership, Corrupt State, MAS Fail-Closed, Streaming Chunks)

@Test("Post-add verification failure and post-dump failure never orphan a TwinTailed-created /32 pin")
func testPostAddAndPostDumpFailureNeverOrphans() throws {
    final class FlakyDumpRouteTable: KernelRouteTableProviding, @unchecked Sendable {
        var routes: [KernelRouteEntry]
        var dumpCallCount = 0
        var failSecondDump = false
        var failGetHostRoute = false
        init(_ routes: [KernelRouteEntry]) { self.routes = routes }
        func dumpIPv4Routes() throws -> [KernelRouteEntry] {
            dumpCallCount += 1
            if failSecondDump && dumpCallCount == 2 {
                throw PFRouteError.sysctlFailed(ENOMEM)
            }
            return routes
        }
        func addHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
            routes.append(KernelRouteEntry(destination: destination, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: interfaceIndex, interfaceName: "utun4", flags: RTF_UP | RTF_HOST | RTF_STATIC))
        }
        func deleteHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
            routes.removeAll { $0.destination == destination && $0.isHostRoute }
        }
        func getHostRoute(destination: IPv4Address) throws -> KernelRouteEntry? {
            if failGetHostRoute { throw PFRouteError.sysctlFailed(ENOMEM) }
            return routes.first { $0.destination == destination && $0.isHostRoute && !$0.isScoped }
        }
    }

    let base = FileManager.default.temporaryDirectory.appendingPathComponent("twintailed-orphan-\(UUID().uuidString)")
    let resDir = base.appendingPathComponent("resolver").path
    let stateDir = base.appendingPathComponent("state").path
    try FileManager.default.createDirectory(atPath: resDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let rt = FlakyDumpRouteTable(Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23))
    rt.failGetHostRoute = true
    rt.failSecondDump = true

    let coordinator = RouteDaemonCoordinator(
        networkProvider: MockNetworkProvider(Fixtures.sampleNordLynxNetwork(nordIfIndex: 23)),
        routeTable: rt,
        tailscaleClient: MockTailscaleClient(try Fixtures.sampleSnapshot()),
        healthProber: MockHealthProber(false),
        resolverManager: ResolverManager(resolverDir: resDir, stagingDir: stateDir, requireRoot: false),
        fileStore: DaemonFileStore(stateDir: stateDir, requireRoot: false),
        configOverride: DaemonConfig(magicDNSEnabled: false)
    )

    // Pass 1: RTM_ADD succeeds while getHostRoute AND post-pass dump both throw transiently.
    _ = coordinator.reconcileOnce()
    // Ownership MUST still be recorded so the pin is never treated as foreign or orphaned!
    #expect(coordinator.currentState().managedRoutes.count == 1)
    #expect(coordinator.currentState().managedRoutes[0].dnsIP == IPv4Address(string: "100.64.0.2")!)

    // Pass 2: cleanupAll removes the pin cleanly now that dumps succeed again.
    rt.failGetHostRoute = false
    rt.failSecondDump = false
    coordinator.cleanupAll(removeResolver: true, ignoreKeepResolverConfig: true)
    #expect(coordinator.currentState().managedRoutes.isEmpty)
    #expect(!rt.routes.contains { $0.destination == IPv4Address(string: "100.64.0.2")! })
}

@Test("Corrupt or oversized state.json refuses route mutations instead of dropping ownership")
func testCorruptStateRefusesMutations() throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent("twintailed-corrupt-\(UUID().uuidString)")
    let stateDir = base.appendingPathComponent("state").path
    let resDir = base.appendingPathComponent("resolver").path
    try FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(atPath: resDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: base) }

    // Write corrupt JSON to state.json.
    let statePath = (stateDir as NSString).appendingPathComponent("state.json")
    try Data("{corrupt json".utf8).write(to: URL(fileURLWithPath: statePath))

    let store = DaemonFileStore(stateDir: stateDir, requireRoot: false)
    #expect(throws: Error.self) {
        _ = try store.loadStateStrict()
    }

    // Verify oversized file throws fileTooLarge rather than silently truncating.
    let bigPath = (stateDir as NSString).appendingPathComponent("big.json")
    try Data(repeating: 0x41, count: 200).write(to: URL(fileURLWithPath: bigPath))
    #expect(throws: FileSecurityError.self) {
        _ = try SecureFileOps.readRegularFile(bigPath, maxBytes: 100)
    }

    let routeMock = MockRouteTable(Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23))
    let coordinator = RouteDaemonCoordinator(
        networkProvider: MockNetworkProvider(Fixtures.sampleNordLynxNetwork(nordIfIndex: 23)),
        routeTable: routeMock,
        tailscaleClient: MockTailscaleClient(try Fixtures.sampleSnapshot()),
        healthProber: MockHealthProber(false),
        resolverManager: ResolverManager(resolverDir: resDir, stagingDir: stateDir, requireRoot: false),
        fileStore: store,
        configOverride: DaemonConfig(magicDNSEnabled: false)
    )
    let res = coordinator.reconcileOnce()
    #expect(routeMock.added.isEmpty)
    #expect(res.notes.contains { $0.contains("state.json is corrupt") })

    // cleanupAll must preserve corrupt state.json untouched rather than overwriting with empty ownership!
    coordinator.cleanupAll(removeResolver: true, ignoreKeepResolverConfig: true)
    let afterCleanup = try Data(contentsOf: URL(fileURLWithPath: statePath))
    #expect(String(data: afterCleanup, encoding: .utf8) == "{corrupt json")
}

@Test("Unavailable Tailscale LocalAPI holds existing verified pins and refuses new pins unless allowPeerCollision is set")
func testUnavailableLocalAPIFailsClosedOnCGNATPin() {
    let planner = RoutePlanner()
    let failClosed = planner.plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 23),
        routes: Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23),
        tailscale: nil,
        managedRoutes: [],
        allowPeerCollision: false
    )
    #expect(failClosed.actions.isEmpty)
    #expect(failClosed.warnings.contains { $0.contains("Tailscale LocalAPI unavailable") })

    // Existing verified pin MUST NOT be deleted on a transient LocalAPI hiccup!
    var routesWithPin = Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23)
    routesWithPin.append(KernelRouteEntry(destination: IPv4Address(string: "100.64.0.2")!, mask: IPv4Address(0xFFFF_FFFF), interfaceIndex: 23, interfaceName: "utun4", flags: RTF_UP | RTF_HOST | RTF_STATIC))
    let existingManaged = [ManagedRouteRecord(dnsIP: IPv4Address(string: "100.64.0.2")!, ifName: "utun4", ifIndex: 23, vpnLocalAddr: IPv4Address(string: "10.5.0.2")!, generationID: "g1")]
    let held = planner.plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 23),
        routes: routesWithPin,
        tailscale: nil,
        managedRoutes: existingManaged,
        allowPeerCollision: false
    )
    #expect(held.actions.isEmpty)

    let optedIn = planner.plan(
        network: Fixtures.sampleNordLynxNetwork(nordIfIndex: 23),
        routes: Fixtures.sampleBaseKernelRoutes(nordIfIndex: 23),
        tailscale: nil,
        managedRoutes: [],
        allowPeerCollision: true
    )
    #expect(optedIn.actions.count == 1)
}

@Test("StreamingChunkDecoder decodes split chunked NDJSON frames and rejects malformed chunks")
func testStreamingChunkDecoder() throws {
    var dec = SystemTailscaleClient.StreamingChunkDecoder()
    let stream = Array("b\r\n{\"a\":1}\n{\"b\r\n5\r\n\":2}\n\r\n0\r\n\r\n".utf8)
    // Feed byte-by-byte to exercise every state transition across arbitrary split boundaries!
    var assembled = Data()
    for b in stream {
        assembled.append(try dec.feed([b][...]))
    }
    #expect(dec.isFinished == true)
    #expect(String(data: assembled, encoding: .utf8) == "{\"a\":1}\n{\"b\":2}\n")

    var bad = SystemTailscaleClient.StreamingChunkDecoder()
    #expect(throws: TailscaleAPIError.self) {
        _ = try bad.feed(Array("ffffffffffffffff\r\n".utf8)[...])
    }
}
