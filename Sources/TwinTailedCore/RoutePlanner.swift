import Foundation

/// Pure functional route discovery and idempotent diff engine.
/// Zero side effects — fully deterministic for unit tests.
public struct RoutePlanner: Sendable {
    public init() {}

    /// Identify Tailscale's active interface indices accurately.
    /// NEVER identifies Tailscale via service DNS (under CorpDNS=false, Tailscale advertises LAN DNS).
    public func detectTailscaleInterfaces(
        network: GlobalNetworkSnapshot,
        routes: [KernelRouteEntry],
        tailscale: TailscaleSnapshot?
    ) -> Set<UInt32> {
        var indices = Set<UInt32>()

        // 1. Kernel routes owning 100.64.0.0/10 or 100.100.100.100/32.
        for r in routes {
            if r.isCGNATSupernet {
                indices.insert(r.interfaceIndex)
            } else if r.destination == .tailscaleQuad100 && r.isHostRoute {
                indices.insert(r.interfaceIndex)
            }
        }

        // 2. Interfaces carrying Self.TailscaleIPs from LocalAPI snapshot.
        if let selfIPs = tailscale?.selfNode?.ipv4, !selfIPs.isEmpty {
            let selfSet = Set(selfIPs)
            for iface in network.interfaces {
                if !selfSet.isDisjoint(with: iface.ipv4Addresses) {
                    indices.insert(iface.index)
                }
            }
        }

        // 3. Service IPv4 additional routes declaring 100.64.0.0 or 100.100.100.100.
        for svc in network.services {
            if svc.additionalRouteDestinations.contains(.tailscaleQuad100)
                || svc.additionalRouteDestinations.contains(IPv4Address(0x6440_0000)) {
                if let name = svc.interfaceName, let info = network.interface(named: name) {
                    indices.insert(info.index)
                }
            }
        }

        return indices
    }

    /// Pure reconciliation diff from current network + kernel routes + Tailscale snapshot + persisted state.
    public func plan(
        network: GlobalNetworkSnapshot,
        routes: [KernelRouteEntry],
        tailscale: TailscaleSnapshot?,
        managedRoutes: [ManagedRouteRecord],
        allowPeerCollision: Bool = false
    ) -> RoutePlanResult {
        var warnings: [String] = []
        let tsIfIndices = detectTailscaleInterfaces(network: network, routes: routes, tailscale: tailscale)
        let hasCGNATRoute = routes.contains { $0.isCGNATSupernet && tsIfIndices.contains($0.interfaceIndex) }
        let tailscaleActive = !tsIfIndices.isEmpty && hasCGNATRoute

        // If Tailscale's 100.64.0.0/10 route is inactive, clean up all TwinTailed-managed /32 routes.
        guard tailscaleActive else {
            let cleanup = buildCleanupActions(managedRoutes: managedRoutes, routes: routes)
            return RoutePlanResult(actions: cleanup, warnings: warnings, tailscaleActive: false, desiredPairs: [])
        }

        // Combine Tailscale LocalAPI peer IPs with any live kernel /32 routes on Tailscale interfaces.
        var peerIPs = tailscale?.allPeerIPv4s ?? []
        for r in routes where r.isHostRoute && tsIfIndices.contains(r.interfaceIndex) && r.destination != .tailscaleQuad100 {
            peerIPs.insert(r.destination)
        }
        let tailscalePeersVerified = (tailscale != nil)
        var desiredByIP: [IPv4Address: DesiredPinTarget] = [:]
        var heldUnverifiedIPs = Set<IPv4Address>()

        // Primary discovery: runtime State:/Network/Service/*/DNS paired with .../IPv4.
        for svc in network.services {
            guard let ifName = svc.interfaceName,
                  InputValidators.isAllowedVPNInterface(ifName),
                  let iface = network.interface(named: ifName),
                  iface.isUp && iface.isRunning,
                  !tsIfIndices.contains(iface.index) else {
                continue
            }

            let localAddr = svc.ipv4Addresses.first ?? iface.ipv4Addresses.first
            for dnsIP in svc.dnsServers {
                guard dnsIP.isCGNAT, dnsIP != .tailscaleQuad100 else { continue }
                if !allowPeerCollision && peerIPs.contains(dnsIP) {
                    warnings.append("Refusing to pin \(dnsIP) to \(ifName): collides with live Tailscale peer IP")
                    continue
                }
                if !allowPeerCollision && !tailscalePeersVerified {
                    heldUnverifiedIPs.insert(dnsIP)
                    warnings.append("Tailscale LocalAPI unavailable; holding existing pins and refusing new pin for \(dnsIP) without full peer-IP verification (pass --allow-peer-collision on Mac App Store Tailscale)")
                    continue
                }
                if desiredByIP[dnsIP] == nil {
                    desiredByIP[dnsIP] = DesiredPinTarget(
                        dnsIP: dnsIP,
                        ifName: ifName,
                        ifIndex: iface.index,
                        vpnLocalAddr: localAddr
                    )
                }
            }
        }

        // Cross-check Global DNS (__IF_INDEX__) when not already matched by a service dict.
        for dnsIP in network.globalDNSServers {
            guard dnsIP.isCGNAT, dnsIP != .tailscaleQuad100, desiredByIP[dnsIP] == nil else { continue }
            if !allowPeerCollision && peerIPs.contains(dnsIP) {
                warnings.append("Refusing to pin global DNS \(dnsIP): collides with live Tailscale peer IP")
                continue
            }
            if !allowPeerCollision && !tailscalePeersVerified {
                heldUnverifiedIPs.insert(dnsIP)
                warnings.append("Tailscale LocalAPI unavailable; holding existing pins and refusing new pin for global DNS \(dnsIP) without full peer-IP verification (pass --allow-peer-collision on Mac App Store Tailscale)")
                continue
            }
            if let gIdx = network.globalDNSInterfaceIndex,
               let iface = network.interface(index: gIdx),
               InputValidators.isAllowedVPNInterface(iface.name),
               iface.isUp && iface.isRunning,
               !tsIfIndices.contains(iface.index) {
                desiredByIP[dnsIP] = DesiredPinTarget(
                    dnsIP: dnsIP,
                    ifName: iface.name,
                    ifIndex: iface.index,
                    vpnLocalAddr: iface.ipv4Addresses.first
                )
            } else if network.globalDNSInterfaceIndex == nil {
                // Conservative CLI-VPN fallback (e.g., wg-quick): only if there is a single unambiguous
                // non-Tailscale VPN interface owning the default route and a non-Tailscale local IP.
                let nonTSVPNs = network.interfaces.filter {
                    InputValidators.isAllowedVPNInterface($0.name)
                        && $0.isUp && $0.isRunning
                        && !tsIfIndices.contains($0.index)
                        && !$0.ipv4Addresses.isEmpty
                }
                let defaultIfaceIdx = routes.first(where: { $0.isDefaultRoute })?.interfaceIndex
                if nonTSVPNs.count == 1, let onlyVPN = nonTSVPNs.first, onlyVPN.index == defaultIfaceIdx {
                    desiredByIP[dnsIP] = DesiredPinTarget(
                        dnsIP: dnsIP,
                        ifName: onlyVPN.name,
                        ifIndex: onlyVPN.index,
                        vpnLocalAddr: onlyVPN.ipv4Addresses.first
                    )
                } else if nonTSVPNs.count > 1 {
                    warnings.append("Ambiguous unscoped CGNAT DNS \(dnsIP) with multiple non-Tailscale VPN tunnels; failing closed")
                }
            }
        }

        // Index exact non-scoped /32 host routes currently in the kernel table.
        let exactHostRoutes: [IPv4Address: KernelRouteEntry] = Dictionary(
            routes.filter { $0.isHostRoute && !$0.isScoped }.map { ($0.destination, $0) },
            uniquingKeysWith: { first, _ in first }
        )

        let managedByIP: [IPv4Address: ManagedRouteRecord] = Dictionary(
            managedRoutes.filter { $0.createdByTwinTailed }.map { ($0.dnsIP, $0) },
            uniquingKeysWith: { _, latest in latest }
        )

        var actions: [RouteAction] = []

        // 1. Delete stale managed routes no longer desired (using live ifIndex if it drifted).
        // Do NOT delete already-verified managed pins solely because Tailscale LocalAPI had a transient miss.
        for record in managedRoutes where record.createdByTwinTailed {
            if desiredByIP[record.dnsIP] == nil && !heldUnverifiedIPs.contains(record.dnsIP) {
                if let live = exactHostRoutes[record.dnsIP] {
                    actions.append(.delete(dnsIP: record.dnsIP, ifIndex: live.interfaceIndex, ifName: record.ifName))
                }
            }
        }

        // 2. Add or replace desired routes, strictly guarding foreign (unmanaged) /32 routes.
        for dnsIP in desiredByIP.keys.sorted() {
            guard let target = desiredByIP[dnsIP] else { continue }
            let managed = managedByIP[dnsIP]
            let live = exactHostRoutes[dnsIP]

            if let live = live {
                if live.interfaceIndex == target.ifIndex {
                    // Already pinned to exact expected if_index.
                    // Note: do NOT adopt a foreign route (managed == nil) — leave it untouched.
                    if managed == nil {
                        warnings.append("Pre-existing unmanaged /32 route for \(dnsIP) on if_index \(live.interfaceIndex); leaving untouched")
                    }
                    continue
                } else {
                    // Live /32 points to a DIFFERENT if_index.
                    if managed != nil {
                        actions.append(.replace(
                            dnsIP: dnsIP,
                            oldIfIndex: live.interfaceIndex,
                            newIfName: target.ifName,
                            newIfIndex: target.ifIndex,
                            vpnLocalAddr: target.vpnLocalAddr
                        ))
                    } else {
                        warnings.append("Foreign /32 route exists for \(dnsIP) on if_index \(live.interfaceIndex); refusing to overwrite")
                    }
                }
            } else {
                // No exact /32 route currently exists in kernel (even if route -n get would match /10 or default).
                actions.append(.add(
                    dnsIP: dnsIP,
                    ifName: target.ifName,
                    ifIndex: target.ifIndex,
                    vpnLocalAddr: target.vpnLocalAddr
                ))
            }
        }

        let sortedDesired = desiredByIP.values.sorted { $0.dnsIP < $1.dnsIP }
        return RoutePlanResult(
            actions: actions,
            warnings: warnings,
            tailscaleActive: true,
            desiredPairs: sortedDesired
        )
    }

    private func buildCleanupActions(
        managedRoutes: [ManagedRouteRecord],
        routes: [KernelRouteEntry]
    ) -> [RouteAction] {
        let exactHostRoutes: [IPv4Address: KernelRouteEntry] = Dictionary(
            routes.filter { $0.isHostRoute && !$0.isScoped }.map { ($0.destination, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        var actions: [RouteAction] = []
        for record in managedRoutes where record.createdByTwinTailed {
            if let live = exactHostRoutes[record.dnsIP] {
                actions.append(.delete(dnsIP: record.dnsIP, ifIndex: live.interfaceIndex, ifName: record.ifName))
            }
        }
        return actions
    }
}
