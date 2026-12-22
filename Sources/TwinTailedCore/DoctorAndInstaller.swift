import Darwin
import Foundation

// MARK: - Non-Root Doctor & Status

public struct DoctorReport: Sendable {
    public let lines: [String]
    public let hasWarnings: Bool
    public let hasErrors: Bool
}

public enum TwinTailedDoctor {
    public static func run(
        networkProvider: NetworkStateProviding = SystemNetworkStateProvider(),
        routeTable: KernelRouteTableProviding = SystemKernelRouteTable(),
        tailscaleClient: TailscaleClientProviding = SystemTailscaleClient(allowMASCLIFallback: true),
        resolverManager: ResolverManager = ResolverManager(),
        fileStore: DaemonFileStore = DaemonFileStore(),
        healthProber: DNSHealthProbing = LoopbackDNSHealthProber(),
        liveDNSProbe: Bool = true
    ) -> DoctorReport {
        var lines: [String] = []
        var hasWarnings = false
        var hasErrors = false

        let network = networkProvider.snapshot()
        let config = fileStore.loadConfig()
        let state = fileStore.loadState()
        let planner = RoutePlanner()

        lines.append("=== TwinTailed Doctor (read-only) ===")
        lines.append("Primary interface: \(network.primaryInterface ?? "none") | Console user: \(network.consoleUser ?? "none")")

        // 1. Tailscale LocalAPI check (never logs tokens or CurrentTailnet.Name email).
        let tsSnapshot: TailscaleSnapshot?
        do {
            let snap = try tailscaleClient.fetchSnapshot()
            tsSnapshot = snap
            lines.append("[OK] Tailscale LocalAPI: state=\(snap.backendState), MagicDNS=\(snap.magicDNSEnabled), suffix=\(snap.magicDNSSuffix ?? "none"), nodes=\(snap.allNodes.count)")
            if snap.corpDNS == true {
                hasErrors = true
                lines.append("[ERROR] Tailscale CorpDNS (--accept-dns=true) is ON: Tailscale's wildcard resolver (order 100400) hijacks VPN DNS and overrides /etc/resolver/.")
                lines.append("        Fix: tailscale set --accept-dns=false")
            } else if snap.corpDNS == false {
                lines.append("[OK] Tailscale CorpDNS is OFF (--accept-dns=false)")
            } else {
                lines.append("[INFO] Tailscale CorpDNS pref unavailable (MAS CLI fallback)")
            }
        } catch {
            tsSnapshot = nil
            hasWarnings = true
            lines.append("[WARN] Tailscale LocalAPI unavailable: \(error.localizedDescription)")
        }

        // 2. Kernel routes & CGNAT DNS check.
        let routes = (try? routeTable.dumpIPv4Routes()) ?? []
        let plan = planner.plan(
            network: network,
            routes: routes,
            tailscale: tsSnapshot,
            managedRoutes: state.managedRoutes,
            allowPeerCollision: config.allowPeerCollision
        )

        lines.append("Tailscale 100.64.0.0/10 active: \(plan.tailscaleActive)")
        for w in plan.warnings {
            hasWarnings = true
            lines.append("[WARN] \(w)")
        }

        if plan.desiredPairs.isEmpty {
            lines.append("[OK] No conflicting CGNAT VPN DNS servers detected (e.g., NordWhisper/OpenVPN public DNS or VPN disconnected).")
        } else {
            for target in plan.desiredPairs {
                let exact = routes.first { $0.destination == target.dnsIP && $0.isHostRoute && !$0.isScoped }
                if let exact, exact.interfaceIndex == target.ifIndex {
                    lines.append("[OK] VPN CGNAT DNS \(target.dnsIP) pinned to \(target.ifName) (if_index \(target.ifIndex))")
                } else {
                    hasErrors = true
                    lines.append("[ERROR] VPN CGNAT DNS \(target.dnsIP) (owned by \(target.ifName), if_index \(target.ifIndex)) is hijacked by Tailscale 100.64.0.0/10!")
                }
                if liveDNSProbe {
                    // Always test VPN DNS with a real UDP DNS query (Nord 100.64.0.2 drops ICMP ping).
                    let probe = LoopbackDNSHealthProber.probeUDPServer(target.dnsIP)
                    if probe.ok {
                        lines.append("[OK] Live DNS query to \(target.dnsIP):53 answered in \(probe.latencyMs ?? 0) ms")
                    } else {
                        hasErrors = true
                        lines.append("[ERROR] Live DNS query to \(target.dnsIP):53 timed out (check route pin, VPN kill switch/firewall, or outbound application firewall rules)")
                    }
                }
            }
        }

        // 3. /etc/resolver inspection.
        let resolvers = resolverManager.inspectResolverFiles()
        let tsResolvers = resolvers.filter { $0.name.hasSuffix(".ts.net") }
        if tsResolvers.isEmpty {
            lines.append("[INFO] No .ts.net files in /etc/resolver/")
        } else {
            for r in tsResolvers {
                let label = r.isManaged ? "managed" : "UNMANAGED"
                lines.append("[\(r.isManaged ? "OK" : "WARN")] /etc/resolver/\(r.name) (\(label))")
                if !r.isManaged {
                    hasWarnings = true
                    if r.content.contains("100.100.100.100") {
                        lines.append("        Note: Points at 100.100.100.100 (dropped by NordVPN port-53 filter). Remove or run `sudo twintailed install --force`.")
                    }
                }
            }
        }

        // 4. Loopback MagicDNS health probe (only when MagicDNS is enabled and Tailscale is Running).
        let probeSuffix: String? = {
            if let snap = tsSnapshot {
                guard snap.backendState == "Running", snap.magicDNSEnabled else { return nil }
                return snap.magicDNSSuffix
            }
            return config.magicDNSEnabled ? config.fallbackTailnetSuffix : nil
        }()
        if let suffix = probeSuffix {
            let ok = healthProber.isMagicDNSHealthy(port: config.dnsPort, suffix: suffix)
            if ok {
                lines.append("[OK] TwinTailed loopback MagicDNS healthy on 127.0.0.1:\(config.dnsPort) for \(suffix)")
            } else {
                hasWarnings = true
                lines.append("[WARN] TwinTailed loopback MagicDNS not answering on 127.0.0.1:\(config.dnsPort) for \(suffix)")
            }
        }

        if hasErrors || hasWarnings {
            lines.append("Tip: After changing /etc/resolver/, if stale negative cache lingers, run: sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder")
        }

        return DoctorReport(lines: lines, hasWarnings: hasWarnings, hasErrors: hasErrors)
    }

    public static func statusText(
        fileStore: DaemonFileStore = DaemonFileStore(),
        healthProber: DNSHealthProbing = LoopbackDNSHealthProber()
    ) -> String {
        let state = fileStore.loadState()
        let config = fileStore.loadConfig()
        var lines: [String] = []
        lines.append("=== TwinTailed Status ===")
        lines.append("State file: \(fileStore.stateFilePath)")
        lines.append("Daemon PID: \(state.daemonPID) | Updated: \(ISO8601DateFormatter().string(from: state.updatedAt))")
        lines.append("MagicDNS enabled: \(config.magicDNSEnabled) | Port: 127.0.0.1:\(config.dnsPort)")
        lines.append("Managed resolver: \(state.managedResolverSuffix ?? "none")")
        if let suffix = state.managedResolverSuffix ?? config.fallbackTailnetSuffix {
            let liveHealthy = healthProber.isMagicDNSHealthy(port: config.dnsPort, suffix: suffix)
            lines.append("MagicDNS probe (\(suffix)): \(liveHealthy ? "HEALTHY" : "UNREACHABLE")")
        }
        if state.managedRoutes.isEmpty {
            lines.append("Managed /32 routes: none")
        } else {
            lines.append("Managed /32 routes (\(state.managedRoutes.count)):")
            for r in state.managedRoutes {
                lines.append("  - \(r.dnsIP)/32 -> \(r.ifName) (if_index \(r.ifIndex), local=\(r.vpnLocalAddr?.description ?? "n/a"))")
            }
        }
        if let warn = state.lastWarning {
            lines.append("Last warning: \(warn)")
        }
        return lines.joined(separator: "\n")
    }
}

// MARK: - Fail-Closed Split-Privilege Installer / Uninstaller

public enum InstallerError: Error, LocalizedError, Sendable {
    case requiresRoot
    case invalidSourceBinary(String)
    case launchctlFailed(String, Int32)

    public var errorDescription: String? {
        switch self {
        case .requiresRoot:
            return "This command must be run with sudo (root)."
        case .invalidSourceBinary(let msg):
            return "Invalid source binary: \(msg)"
        case .launchctlFailed(let cmd, let code):
            return "launchctl \(cmd) failed with exit status \(code)"
        }
    }
}

public enum TwinTailedInstaller {
    public static let routePlistPath = "/Library/LaunchDaemons/\(TwinTailedConstants.routeDaemonLabel).plist"
    public static let dnsPlistPath = "/Library/LaunchAgents/\(TwinTailedConstants.dnsAgentLabel).plist"

    public static func renderRouteDaemonPlist(binaryPath: String = TwinTailedConstants.installedBinaryPath, config: DaemonConfig) -> Data {
        var args = [binaryPath, "route-daemon", "--dns-port", String(config.dnsPort)]
        if !config.magicDNSEnabled { args.append("--no-magicdns") }
        if config.allowPeerCollision { args.append("--allow-peer-collision") }

        let dict: [String: Any] = [
            "Label": TwinTailedConstants.routeDaemonLabel,
            "ProgramArguments": args,
            "RunAtLoad": true,
            "KeepAlive": ["SuccessfulExit": false],
            "ThrottleInterval": 10,
            "ProcessType": "Background"
        ]
        return (try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)) ?? Data()
    }

    public static func renderDNSAgentPlist(binaryPath: String = TwinTailedConstants.installedBinaryPath, config: DaemonConfig) -> Data {
        let dict: [String: Any] = [
            "Label": TwinTailedConstants.dnsAgentLabel,
            "ProgramArguments": [binaryPath, "dns-agent", "--dns-port", String(config.dnsPort)],
            "RunAtLoad": true,
            "LimitLoadToSessionType": "Aqua",
            "KeepAlive": ["SuccessfulExit": false],
            "ThrottleInterval": 10,
            "ProcessType": "Background"
        ]
        return (try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)) ?? Data()
    }

    /// Resolves the target GUI user UID cleanly under `sudo` (via SUDO_UID, else ConsoleUser).
    public static func resolveTargetGUIUID(env: [String: String] = ProcessInfo.processInfo.environment) -> uid_t? {
        if let sudoUIDStr = env["SUDO_UID"], let uid = uid_t(sudoUIDStr), uid > 0 {
            return uid
        }
        return SystemNetworkStateProvider.readConsoleUserUID()
    }

    /// Resolves the actual running Mach-O binary via `_NSGetExecutablePath` + `realpath()`
    /// (immune to PATH / CWD `./twintailed` hijacking of `CommandLine.arguments[0]`).
    public static func resolveCurrentExecutablePath() throws -> String {
        var size: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &size)
        guard size > 0 else {
            throw InstallerError.invalidSourceBinary("_NSGetExecutablePath returned 0")
        }
        var rawBuf = [CChar](repeating: 0, count: Int(size))
        guard _NSGetExecutablePath(&rawBuf, &size) == 0 else {
            throw InstallerError.invalidSourceBinary("_NSGetExecutablePath failed")
        }
        var resolvedBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard realpath(rawBuf, &resolvedBuf) != nil else {
            throw InstallerError.invalidSourceBinary("realpath failed: errno \(errno)")
        }
        let end = resolvedBuf.firstIndex(of: 0) ?? resolvedBuf.count
        return String(decoding: resolvedBuf[0..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func readVerifiedMachOBinary(at path: String) throws -> Data {
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            throw InstallerError.invalidSourceBinary("open(\(path)) failed: errno \(errno)")
        }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 4096 else {
            throw InstallerError.invalidSourceBinary("\(path) is not a valid regular binary")
        }

        var data = Data(capacity: Int(st.st_size))
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 {
                if errno == EINTR { continue }
                throw InstallerError.invalidSourceBinary("read(\(path)) errno \(errno)")
            }
            if n == 0 { break }
            data.append(contentsOf: buf[0..<n])
        }

        guard data.count >= 4096 else {
            throw InstallerError.invalidSourceBinary("\(path) truncated during read")
        }

        // Verify Mach-O 64-bit or Universal FAT magic bytes.
        let magic = (UInt32(data[0]) << 24) | (UInt32(data[1]) << 16) | (UInt32(data[2]) << 8) | UInt32(data[3])
        let validMagics: Set<UInt32> = [0xCFFAEDFE, 0xFEEDFACF, 0xCAFEBABE, 0xBEBAFECA]
        guard validMagics.contains(magic) else {
            throw InstallerError.invalidSourceBinary("\(path) is not a Mach-O executable")
        }
        return data
    }

    public static func install(
        sourceBinaryPath: String? = nil,
        config: DaemonConfig,
        forceResolver: Bool = false
    ) throws -> [String] {
        guard geteuid() == 0 else { throw InstallerError.requiresRoot }
        var log: [String] = []

        // 1. Resolve actual executing Mach-O via _NSGetExecutablePath + realpath + O_NOFOLLOW.
        let resolvedSource = try sourceBinaryPath ?? resolveCurrentExecutablePath()
        let binData = try readVerifiedMachOBinary(at: resolvedSource)

        // 2. Fail-closed verification of root-owned install prefix (/Library/PrivilegedHelperTools).
        let installDir = (TwinTailedConstants.installedBinaryPath as NSString).deletingLastPathComponent
        try SecureFileOps.ensureDirectory(installDir, mode: 0o755, requireRoot: true)
        try SecureFileOps.verifySafePathHierarchy(TwinTailedConstants.installedBinaryPath, requireRoot: true)
        try SecureFileOps.ensureDirectory(TwinTailedConstants.stateDirPath, mode: 0o755, requireRoot: true)

        // 3. Boot out any existing jobs FIRST and wait until fully unloaded (prevents cleanupAll race!).
        try bootoutAndWait(domainTarget: "system/\(TwinTailedConstants.routeDaemonLabel)")
        if let targetUID = resolveTargetGUIUID() {
            try bootoutAndWait(domainTarget: "gui/\(targetUID)/\(TwinTailedConstants.dnsAgentLabel)")
        }

        // 4. Atomically install binary into root-owned 0755 path (NEVER point LaunchDaemon at Homebrew/user paths).
        try SecureFileOps.atomicWrite(
            data: binData,
            to: TwinTailedConstants.installedBinaryPath,
            stagingDir: TwinTailedConstants.stateDirPath,
            mode: 0o755,
            requireRoot: true
        )
        log.append("Installed binary -> \(TwinTailedConstants.installedBinaryPath) (0755 root:wheel)")

        // 5. Persist config.json (including validated MAS fallback suffix if provided/detected).
        var effectiveConfig = config
        if effectiveConfig.fallbackTailnetSuffix == nil {
            if let snap = try? SystemTailscaleClient(allowMASCLIFallback: false).fetchSnapshot() {
                effectiveConfig.fallbackTailnetSuffix = snap.magicDNSSuffix
            }
        }
        let store = DaemonFileStore(requireRoot: true)
        try store.saveConfig(effectiveConfig)
        log.append("Saved config -> \(store.configFilePath)")

        // 6. Handle pre-existing unmanaged /etc/resolver/<suffix> if --force was explicitly passed.
        if effectiveConfig.magicDNSEnabled, forceResolver, let suffix = effectiveConfig.fallbackTailnetSuffix {
            let rm = ResolverManager(requireRoot: true)
            try rm.ensureManagedResolver(suffix: suffix, port: effectiveConfig.dnsPort, force: true)
            log.append("Backed up and adopted /etc/resolver/\(suffix)")
        }

        // 7. Write LaunchDaemon plist & bootstrap into system domain.
        let daemonPlist = renderRouteDaemonPlist(config: effectiveConfig)
        try SecureFileOps.atomicWrite(
            data: daemonPlist,
            to: routePlistPath,
            stagingDir: TwinTailedConstants.stateDirPath,
            mode: 0o644,
            requireRoot: true
        )
        let dStatus = runLaunchctl(["bootstrap", "system", routePlistPath])
        guard dStatus == 0 else { throw InstallerError.launchctlFailed("bootstrap system", dStatus) }
        log.append("Bootstrapped LaunchDaemon: \(TwinTailedConstants.routeDaemonLabel)")

        // 8. Install or cleanly remove LaunchAgent depending on --no-magicdns.
        if effectiveConfig.magicDNSEnabled {
            let agentPlist = renderDNSAgentPlist(config: effectiveConfig)
            try SecureFileOps.atomicWrite(
                data: agentPlist,
                to: dnsPlistPath,
                stagingDir: TwinTailedConstants.stateDirPath,
                mode: 0o644,
                requireRoot: true
            )
            if let targetUID = resolveTargetGUIUID() {
                let aStatus = runLaunchctl(["bootstrap", "gui/\(targetUID)", dnsPlistPath])
                if aStatus == 0 {
                    log.append("Bootstrapped LaunchAgent: \(TwinTailedConstants.dnsAgentLabel) (gui/\(targetUID))")
                } else {
                    log.append("Note: LaunchAgent plist installed; GUI bootstrap returned \(aStatus) (will load at next GUI login)")
                }
            } else {
                log.append("Installed LaunchAgent plist (headless session; will load on next Aqua login)")
            }
        } else {
            try? SecureFileOps.unlinkRegularFile(dnsPlistPath, requireRoot: true)
            log.append("MagicDNS disabled; removed LaunchAgent plist if present")
        }

        return log
    }

    public static func uninstall() throws -> [String] {
        guard geteuid() == 0 else { throw InstallerError.requiresRoot }
        var log: [String] = []

        // 1. Boot out launchd jobs and wait until fully exited so cleanupAll never races with unlink.
        try bootoutAndWait(domainTarget: "system/\(TwinTailedConstants.routeDaemonLabel)")
        if let targetUID = resolveTargetGUIUID() {
            try bootoutAndWait(domainTarget: "gui/\(targetUID)/\(TwinTailedConstants.dnsAgentLabel)")
        }
        log.append("Unloaded launchd jobs")

        // 2. Clean up ONLY TwinTailed-managed /32 routes and ONLY # managed-by: twintailed resolver files.
        let coordinator = RouteDaemonCoordinator()
        coordinator.cleanupAll(removeResolver: true, ignoreKeepResolverConfig: true)
        log.append("Removed TwinTailed-managed /32 routes and managed /etc/resolver files (Tailscale 100.64/10 untouched)")

        // 3. Remove plists, binary, and state directory cleanly.
        for path in [routePlistPath, dnsPlistPath, TwinTailedConstants.installedBinaryPath,
                     TwinTailedConstants.stateFilePath, TwinTailedConstants.configFilePath] {
            try? SecureFileOps.unlinkRegularFile(path, requireRoot: true)
        }
        let rmdirRes = rmdir(SecureFileOps.canonicalizeSystemRoot(TwinTailedConstants.stateDirPath))
        if rmdirRes == 0 || errno == ENOENT {
            log.append("Removed plists, binary, and /var/db/twintailed")
        } else {
            log.append("Removed plists and binary (kept /var/db/twintailed because backup files remain)")
        }

        return log
    }

    /// Boots out a launchd service and polls `launchctl print` (up to 5s) until fully unloaded.
    /// Fails closed if the old job is still loaded after 5s so two daemons never overlap.
    private static func bootoutAndWait(domainTarget: String) throws {
        _ = runLaunchctl(["bootout", domainTarget])
        let deadline = Date().addingTimeInterval(5.0)
        while Date() < deadline {
            if runLaunchctl(["print", domainTarget]) != 0 {
                return
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        throw InstallerError.launchctlFailed("bootout \(domainTarget) did not unload within 5s", ETIMEDOUT)
    }

    private static func runLaunchctl(_ args: [String]) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            return -1
        }
    }
}
