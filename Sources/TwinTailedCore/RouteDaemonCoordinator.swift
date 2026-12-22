import Darwin
import Foundation
import OSLog

/// Root-side reconciliation coordinator (zero network listeners, zero DNS parsing, zero non-SIP execs).
public final class RouteDaemonCoordinator: @unchecked Sendable {
    private let networkProvider: NetworkStateProviding
    private let routeTable: KernelRouteTableProviding
    private let tailscaleClient: TailscaleClientProviding
    private let healthProber: DNSHealthProbing
    private let resolverManager: ResolverManager
    private let fileStore: DaemonFileStore
    private let planner = RoutePlanner()
    private let logger = Logger(subsystem: TwinTailedConstants.subsystem, category: "route-daemon")

    private let lock = NSLock()
    private var state: DaemonState
    private var stateCorrupt: Bool = false
    private var config: DaemonConfig
    private var consecutiveHealthFailures = 0

    public static let maxConsecutiveHealthFailures = 3

    public init(
        networkProvider: NetworkStateProviding = SystemNetworkStateProvider(),
        routeTable: KernelRouteTableProviding = SystemKernelRouteTable(),
        tailscaleClient: TailscaleClientProviding = SystemTailscaleClient(allowMASCLIFallback: false),
        healthProber: DNSHealthProbing = LoopbackDNSHealthProber(),
        resolverManager: ResolverManager = ResolverManager(),
        fileStore: DaemonFileStore = DaemonFileStore(),
        configOverride: DaemonConfig? = nil
    ) {
        self.networkProvider = networkProvider
        self.routeTable = routeTable
        self.tailscaleClient = tailscaleClient
        self.healthProber = healthProber
        self.resolverManager = resolverManager
        self.fileStore = fileStore
        do {
            self.state = try fileStore.loadStateStrict() ?? DaemonState()
            self.stateCorrupt = false
        } catch {
            self.state = DaemonState()
            self.stateCorrupt = true
            self.logger.error("Refusing route mutations: failed loading state.json: \(error.localizedDescription, privacy: .public)")
        }
        self.config = configOverride ?? fileStore.loadConfig()
    }

    public func currentState() -> DaemonState {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    /// Runs a single reconciliation pass. In `dryRun == true`, logs/returns planned actions without mutating kernel or disk.
    @discardableResult
    public func reconcileOnce(dryRun: Bool = false, forceResolver: Bool = false) -> (plan: RoutePlanResult, notes: [String]) {
        lock.lock()
        defer { lock.unlock() }

        var notes: [String] = []
        if stateCorrupt {
            let msg = "state.json is corrupt or oversized; refusing route mutations to prevent orphaning managed /32 pins. Inspect or remove \(fileStore.stateFilePath) after verifying 'netstat -rn -f inet'."
            notes.append("ERROR: \(msg)")
            logger.error("\(msg, privacy: .public)")
            return (RoutePlanResult(actions: [], warnings: [msg], tailscaleActive: false, desiredPairs: []), notes)
        }
        let network = networkProvider.snapshot()
        let tsSnapshot = try? tailscaleClient.fetchSnapshot()

        var passWarning: String? = nil
        if tsSnapshot?.corpDNS == true {
            let warn = "Tailscale CorpDNS (--accept-dns=true) is enabled: Tailscale wildcard resolver (order 100400) overrides VPN DNS and /etc/resolver/. Run 'tailscale set --accept-dns=false'."
            notes.append("WARNING: \(warn)")
            logger.warning("\(warn, privacy: .public)")
            passWarning = warn
        }

        let liveRoutes: [KernelRouteEntry]
        do {
            liveRoutes = try routeTable.dumpIPv4Routes()
        } catch {
            let msg = "Failed dumping IPv4 routes: \(error.localizedDescription)"
            notes.append("ERROR: \(msg)")
            logger.error("\(msg, privacy: .public)")
            return (RoutePlanResult(actions: [], warnings: [msg], tailscaleActive: false, desiredPairs: []), notes)
        }

        let plan = planner.plan(
            network: network,
            routes: liveRoutes,
            tailscale: tsSnapshot,
            managedRoutes: state.managedRoutes,
            allowPeerCollision: config.allowPeerCollision
        )
        for w in plan.warnings {
            notes.append("WARNING: \(w)")
            logger.warning("\(w, privacy: .public)")
        }

        if dryRun {
            for action in plan.actions {
                notes.append("DRY-RUN: \(Self.describe(action))")
            }
            if let suffix = resolveActiveSuffix(tsSnapshot: tsSnapshot) {
                notes.append("DRY-RUN: MagicDNS suffix=\(suffix), consoleUser=\(network.consoleUser ?? "none"), enabled=\(config.magicDNSEnabled)")
            }
            return (plan, notes)
        }

        // Apply planned route actions with pre-apply if_index re-verification.
        var updatedManaged = state.managedRoutes
        for action in plan.actions {
            switch action {
            case .delete(let dnsIP, let ifIndex, let ifName):
                do {
                    try routeTable.deleteHostInterfaceRoute(destination: dnsIP, interfaceIndex: ifIndex)
                    updatedManaged.removeAll { $0.dnsIP == dnsIP }
                    notes.append("Deleted /32 route \(dnsIP) from \(ifName) (if_index \(ifIndex))")
                    logger.info("Deleted /32 route \(dnsIP.description, privacy: .public) from \(ifName, privacy: .public) (if_index \(ifIndex))")
                } catch {
                    notes.append("ERROR deleting \(dnsIP): \(error.localizedDescription)")
                    logger.error("Failed deleting \(dnsIP.description, privacy: .public): \(error.localizedDescription, privacy: .public)")
                }

            case .add(let dnsIP, let ifName, let ifIndex, let localAddr):
                guard verifyInterfaceBeforeApply(ifName: ifName, expectedIndex: ifIndex, expectedLocalAddr: localAddr) else {
                    notes.append("SKIPPED add \(dnsIP): interface \(ifName) changed before apply")
                    continue
                }
                do {
                    try routeTable.addHostInterfaceRoute(destination: dnsIP, interfaceIndex: ifIndex)
                    // Always record ownership once RTM_ADD succeeds so TwinTailed never orphans a pin it created.
                    let verified = try? routeTable.getHostRoute(destination: dnsIP)
                    let recordedIfIndex = verified?.interfaceIndex ?? ifIndex
                    updatedManaged.removeAll { $0.dnsIP == dnsIP }
                    updatedManaged.append(ManagedRouteRecord(
                        dnsIP: dnsIP,
                        ifName: ifName,
                        ifIndex: recordedIfIndex,
                        vpnLocalAddr: localAddr,
                        generationID: UUID().uuidString,
                        createdByTwinTailed: true
                    ))
                    if let verified, verified.interfaceIndex == ifIndex {
                        notes.append("Pinned \(dnsIP)/32 -> \(ifName) (if_index \(ifIndex))")
                        logger.info("Pinned \(dnsIP.description, privacy: .public)/32 -> \(ifName, privacy: .public) (if_index \(ifIndex))")
                    } else {
                        let warn = "post-add verification did not confirm \(dnsIP)/32 on if_index \(ifIndex); retained ownership record (if_index \(recordedIfIndex))"
                        notes.append("WARNING: \(warn)")
                        logger.warning("\(warn, privacy: .public)")
                    }
                } catch {
                    notes.append("ERROR adding \(dnsIP): \(error.localizedDescription)")
                    logger.error("Failed adding \(dnsIP.description, privacy: .public): \(error.localizedDescription, privacy: .public)")
                }

            case .replace(let dnsIP, let oldIfIndex, let newIfName, let newIfIndex, let localAddr):
                guard verifyInterfaceBeforeApply(ifName: newIfName, expectedIndex: newIfIndex, expectedLocalAddr: localAddr) else {
                    notes.append("SKIPPED replace \(dnsIP): interface \(newIfName) changed before apply")
                    continue
                }
                var deletedOld = false
                do {
                    // Prefer atomic in-place RTM_CHANGE (zero blackhole window); fall back to delete+add if unsupported.
                    do {
                        try routeTable.replaceHostInterfaceRoute(
                            destination: dnsIP,
                            oldInterfaceIndex: oldIfIndex,
                            newInterfaceIndex: newIfIndex
                        )
                    } catch {
                        try routeTable.deleteHostInterfaceRoute(destination: dnsIP, interfaceIndex: oldIfIndex)
                        deletedOld = true
                        try routeTable.addHostInterfaceRoute(destination: dnsIP, interfaceIndex: newIfIndex)
                    }
                    let verified = try? routeTable.getHostRoute(destination: dnsIP)
                    let recordedIfIndex = verified?.interfaceIndex ?? newIfIndex
                    updatedManaged.removeAll { $0.dnsIP == dnsIP }
                    updatedManaged.append(ManagedRouteRecord(
                        dnsIP: dnsIP,
                        ifName: newIfName,
                        ifIndex: recordedIfIndex,
                        vpnLocalAddr: localAddr,
                        generationID: UUID().uuidString,
                        createdByTwinTailed: true
                    ))
                    if let verified, verified.interfaceIndex == newIfIndex {
                        notes.append("Replaced \(dnsIP)/32 (if_index \(oldIfIndex) -> \(newIfName) if_index \(newIfIndex))")
                        logger.info("Replaced \(dnsIP.description, privacy: .public)/32 -> \(newIfName, privacy: .public) (if_index \(newIfIndex))")
                    } else {
                        let warn = "post-replace verification did not confirm \(dnsIP)/32 on if_index \(newIfIndex); retained ownership record (if_index \(recordedIfIndex))"
                        notes.append("WARNING: \(warn)")
                        logger.warning("\(warn, privacy: .public)")
                    }
                } catch {
                    if deletedOld {
                        // Old pin was deleted and add failed; drop stale old record so next pass emits .add immediately.
                        updatedManaged.removeAll { $0.dnsIP == dnsIP }
                    }
                    notes.append("ERROR replacing \(dnsIP): \(error.localizedDescription)")
                    logger.error("Failed replacing \(dnsIP.description, privacy: .public): \(error.localizedDescription, privacy: .public)")
                }
            }
        }

        // Prune managed records ONLY if a fresh post-pass dump succeeds and the route truly vanished.
        // Never fall back to pre-add `liveRoutes` (which would prune freshly added pins on transient sysctl error),
        // and never drop ownership if a live unscoped /32 for the destination still exists.
        if let postRoutes = try? routeTable.dumpIPv4Routes() {
            let postHostMap = Dictionary(
                postRoutes.filter { $0.isHostRoute && !$0.isScoped }.map { ($0.destination, $0.interfaceIndex) },
                uniquingKeysWith: { first, _ in first }
            )
            updatedManaged = updatedManaged.compactMap { rec -> ManagedRouteRecord? in
                guard let liveIdx = postHostMap[rec.dnsIP] else {
                    return nil // truly vanished from kernel (e.g., interface torn down)
                }
                if liveIdx != rec.ifIndex {
                    return ManagedRouteRecord(
                        dnsIP: rec.dnsIP,
                        ifName: rec.ifName,
                        ifIndex: liveIdx,
                        vpnLocalAddr: rec.vpnLocalAddr,
                        generationID: rec.generationID,
                        createdByTwinTailed: rec.createdByTwinTailed
                    )
                }
                return rec
            }
        }

        state.managedRoutes = updatedManaged
        state.daemonPID = getpid()
        state.updatedAt = Date()

        // Reconcile health-gated /etc/resolver/<tailnet>.ts.net.
        reconcileResolver(network: network, tsSnapshot: tsSnapshot, forceResolver: forceResolver, notes: &notes, passWarning: &passWarning)
        state.lastWarning = passWarning

        do {
            try fileStore.saveState(state)
        } catch {
            notes.append("ERROR saving state.json: \(error.localizedDescription)")
            logger.error("Failed saving state.json: \(error.localizedDescription, privacy: .public)")
        }

        return (plan, notes)
    }

    /// Cleanly removes all TwinTailed-created /32 routes and managed /etc/resolver files (shutdown/uninstall).
    /// Retains any route whose deletion failed so it is never orphaned as an unmanaged foreign route.
    public func cleanupAll(removeResolver: Bool = true, ignoreKeepResolverConfig: Bool = false) {
        lock.lock()
        defer { lock.unlock() }

        if stateCorrupt {
            // Preserve corrupt state.json untouched for forensic/operator inspection instead of overwriting it.
            logger.error("state.json is corrupt; preserving file untouched during cleanup (skipping route state rewrite)")
            if removeResolver && (ignoreKeepResolverConfig || !config.keepResolverOnStop) {
                _ = try? resolverManager.removeAllManagedResolvers()
            }
            return
        }

        let dumpResult = Result { try routeTable.dumpIPv4Routes() }
        switch dumpResult {
        case .success(let liveRoutes):
            let exactHost = Dictionary(
                liveRoutes.filter { $0.isHostRoute && !$0.isScoped }.map { ($0.destination, $0.interfaceIndex) },
                uniquingKeysWith: { first, _ in first }
            )
            var remaining: [ManagedRouteRecord] = []
            for rec in state.managedRoutes where rec.createdByTwinTailed {
                if let liveIdx = exactHost[rec.dnsIP] {
                    do {
                        try routeTable.deleteHostInterfaceRoute(destination: rec.dnsIP, interfaceIndex: liveIdx)
                    } catch {
                        // Keep record so next startup/uninstall retries deletion rather than orphaning it.
                        remaining.append(rec)
                        logger.error("Failed deleting \(rec.dnsIP.description, privacy: .public) during cleanup: \(error.localizedDescription, privacy: .public)")
                    }
                }
            }
            state.managedRoutes = remaining
        case .failure(let error):
            // Keep managedRoutes intact so routes are not orphaned when sysctl fails transiently.
            logger.error("Failed dumping routes during cleanup: \(error.localizedDescription, privacy: .public)")
        }

        if removeResolver && (ignoreKeepResolverConfig || !config.keepResolverOnStop) {
            do {
                _ = try resolverManager.removeAllManagedResolvers()
                state.managedResolverSuffix = nil
                state.magicDNSHealthy = false
            } catch {
                logger.error("Failed removing managed resolvers during cleanup: \(error.localizedDescription, privacy: .public)")
            }
        }
        state.updatedAt = Date()
        try? fileStore.saveState(state)
    }

    private func reconcileResolver(
        network: GlobalNetworkSnapshot,
        tsSnapshot: TailscaleSnapshot?,
        forceResolver: Bool,
        notes: inout [String],
        passWarning: inout String?
    ) {
        guard config.magicDNSEnabled else {
            removeResolverIfPresent(notes: &notes)
            state.magicDNSHealthy = false
            return
        }

        // Skip health probes and remove managed resolver when no console user is logged in (loginwindow).
        guard network.consoleUser != nil else {
            consecutiveHealthFailures = 0
            state.magicDNSHealthy = false
            removeResolverIfPresent(notes: &notes)
            return
        }

        guard let suffix = resolveActiveSuffix(tsSnapshot: tsSnapshot) else {
            consecutiveHealthFailures = 0
            state.magicDNSHealthy = false
            removeResolverIfPresent(notes: &notes)
            return
        }

        let healthy = healthProber.isMagicDNSHealthy(port: config.dnsPort, suffix: suffix)
        if healthy {
            consecutiveHealthFailures = 0
            state.magicDNSHealthy = true
            // If suffix changed, clean old managed file first.
            if let old = state.managedResolverSuffix, old != suffix {
                _ = try? resolverManager.removeManagedResolver(suffix: old)
            }
            do {
                try resolverManager.ensureManagedResolver(suffix: suffix, port: config.dnsPort, force: forceResolver)
                state.managedResolverSuffix = suffix
            } catch {
                let msg = "Resolver write failed for \(suffix): \(error.localizedDescription)"
                notes.append("WARNING: \(msg)")
                passWarning = msg
                logger.warning("\(msg, privacy: .public)")
            }
        } else {
            consecutiveHealthFailures += 1
            state.magicDNSHealthy = false
            if consecutiveHealthFailures >= Self.maxConsecutiveHealthFailures && !config.keepResolverOnStop {
                removeResolverIfPresent(notes: &notes)
                notes.append("MagicDNS loopback 127.0.0.1:\(config.dnsPort) unhealthy (\(consecutiveHealthFailures)x); removed managed /etc/resolver file to prevent lookup stalls")
            }
        }
    }

    private func removeResolverIfPresent(notes: inout [String]) {
        if let suffix = state.managedResolverSuffix {
            if (try? resolverManager.removeManagedResolver(suffix: suffix)) == true {
                notes.append("Removed managed /etc/resolver/\(suffix)")
            }
            state.managedResolverSuffix = nil
        }
    }

    private func resolveActiveSuffix(tsSnapshot: TailscaleSnapshot?) -> String? {
        if let snap = tsSnapshot {
            guard snap.backendState == "Running", snap.magicDNSEnabled else { return nil }
            if let s = snap.magicDNSSuffix { return s }
        }
        // MAS fallback: validated suffix persisted during `sudo twintailed install`.
        if let fb = config.fallbackTailnetSuffix {
            return InputValidators.normalizeAndValidateTailnetSuffix(fb)
        }
        return nil
    }

    /// Re-queries a fresh live network snapshot immediately before PF_ROUTE mutation so recycled
    /// utun interfaces (or replaced VPN tunnel addresses on the same index) cannot be mis-pinned.
    private func verifyInterfaceBeforeApply(
        ifName: String,
        expectedIndex: UInt32,
        expectedLocalAddr: IPv4Address?
    ) -> Bool {
        guard InputValidators.isAllowedVPNInterface(ifName) else { return false }
        let fresh = networkProvider.snapshot()
        guard let info = fresh.interface(named: ifName),
              info.index == expectedIndex,
              info.isUp && info.isRunning else {
            return false
        }
        if let expectedLocalAddr {
            guard info.ipv4Addresses.contains(expectedLocalAddr) else { return false }
        }
        return true
    }

    private static func describe(_ action: RouteAction) -> String {
        switch action {
        case .add(let ip, let name, let idx, _):
            return "ADD \(ip)/32 -> \(name) (if_index \(idx))"
        case .replace(let ip, let oldIdx, let newName, let newIdx, _):
            return "REPLACE \(ip)/32 (if_index \(oldIdx) -> \(newName) if_index \(newIdx))"
        case .delete(let ip, let idx, let name):
            return "DELETE \(ip)/32 from \(name) (if_index \(idx))"
        }
    }
}
