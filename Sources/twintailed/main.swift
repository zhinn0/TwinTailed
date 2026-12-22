import Darwin
import Foundation
import OSLog
import TwinTailedCore

@main
struct TwinTailedCLI {
    static func main() {
        // Prevent SIGPIPE crashes on local TCP / LocalAPI stream disconnects.
        signal(SIGPIPE, SIG_IGN)

        let args = Array(CommandLine.arguments.dropFirst())
        guard let cmd = args.first else {
            printUsage()
            exit(0)
        }

        let rest = Array(args.dropFirst())
        switch cmd {
        case "-h", "--help", "help":
            printUsage()
            exit(0)
        case "doctor":
            let liveProbe = !rest.contains("--no-live-dns")
            let report = TwinTailedDoctor.run(liveDNSProbe: liveProbe)
            for line in report.lines { print(line) }
            exit(report.hasErrors ? 1 : 0)
        case "status":
            print(TwinTailedDoctor.statusText())
            exit(0)
        case "route-daemon":
            runRouteDaemon(args: rest)
        case "dns-agent":
            runDNSAgent(args: rest)
        case "install":
            runInstall(args: rest)
        case "uninstall":
            runUninstall()
        default:
            fputs("Unknown command: \(cmd)\n", stderr)
            printUsage()
            exit(2)
        }
    }

    /// Returns `nil` when `--dns-port` is absent; exits with code 2 on invalid port (<1024 or non-numeric).
    static func parseExplicitPort(_ args: [String]) -> UInt16? {
        guard let idx = args.firstIndex(of: "--dns-port") else { return nil }
        guard idx + 1 < args.count, let p = UInt16(args[idx + 1]), p >= 1024 else {
            fputs("Invalid --dns-port value (must be an unprivileged port 1024..65535)\n", stderr)
            exit(2)
        }
        return p
    }

    static func parseValue(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }

    static func runRouteDaemon(args: [String]) {
        let dryRun = args.contains("--dry-run")
        let once = args.contains("--once")
        let noMagicDNS = args.contains("--no-magicdns")
        let allowPeerCollision = args.contains("--allow-peer-collision")
        let forceResolver = args.contains("--force")
        let explicitPort = parseExplicitPort(args)

        if !dryRun && geteuid() != 0 {
            fputs("route-daemon requires root (run with sudo, or pass --dry-run).\n", stderr)
            exit(1)
        }

        var cfg = DaemonFileStore(requireRoot: !dryRun).loadConfig()
        if let port = explicitPort { cfg.dnsPort = port }
        if noMagicDNS { cfg.magicDNSEnabled = false }
        if allowPeerCollision { cfg.allowPeerCollision = true }

        let coordinator = RouteDaemonCoordinator(
            fileStore: DaemonFileStore(requireRoot: !dryRun),
            configOverride: cfg
        )

        if once || dryRun {
            let (_, notes) = coordinator.reconcileOnce(dryRun: dryRun, forceResolver: forceResolver)
            for n in notes { print(n) }
            exit(0)
        }

        final class Debouncer: @unchecked Sendable {
            private let queue: DispatchQueue
            private var pending: DispatchWorkItem?
            private var firstPendingAt: Date?
            private let action: @Sendable () -> Void

            init(queue: DispatchQueue, action: @escaping @Sendable () -> Void) {
                self.queue = queue
                self.action = action
            }

            func schedule() {
                queue.async { [self] in
                    let now = Date()
                    // Cap max wait at 1.5s under continuous event churn so reconciliation is never starved.
                    if let first = self.firstPendingAt, now.timeIntervalSince(first) >= 1.5 {
                        self.pending?.cancel()
                        self.pending = nil
                        self.firstPendingAt = nil
                        self.action()
                        return
                    }
                    if self.firstPendingAt == nil { self.firstPendingAt = now }
                    self.pending?.cancel()
                    let work = DispatchWorkItem { [self] in
                        self.pending = nil
                        self.firstPendingAt = nil
                        self.action()
                    }
                    self.pending = work
                    self.queue.asyncAfter(deadline: .now() + .milliseconds(250), execute: work)
                }
            }
        }

        let logger = Logger(subsystem: TwinTailedConstants.subsystem, category: "route-daemon")
        let queue = DispatchQueue(label: "dev.twintailed.route.reconcile")
        let debouncer = Debouncer(queue: queue) {
            _ = coordinator.reconcileOnce(dryRun: false, forceResolver: false)
        }
        let scheduleReconcile: @Sendable () -> Void = {
            debouncer.schedule()
        }

        // Initial reconcile immediately.
        queue.sync {
            _ = coordinator.reconcileOnce(dryRun: false, forceResolver: forceResolver)
        }

        let scWatcher = SystemEventWatcher()
        scWatcher.start(on: queue, onChange: scheduleReconcile)

        let pfMonitor = PFRouteMonitor()
        do {
            try pfMonitor.start(on: queue, onEvent: scheduleReconcile)
        } catch {
            logger.warning("PFRouteMonitor unavailable (relying on SCDynamicStore + timer): \(error.localizedDescription, privacy: .public)")
        }

        // Gentle 10s health/reconcile backup timer.
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(10), repeating: .seconds(10), leeway: .seconds(1))
        timer.setEventHandler {
            _ = coordinator.reconcileOnce(dryRun: false, forceResolver: false)
        }
        timer.resume()

        // Clean shutdown on SIGTERM / SIGINT.
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
        let shutdown: () -> Void = {
            timer.cancel()
            scWatcher.stop()
            pfMonitor.stop()
            coordinator.cleanupAll(removeResolver: true)
            exit(0)
        }
        termSrc.setEventHandler(handler: shutdown)
        intSrc.setEventHandler(handler: shutdown)
        termSrc.resume()
        intSrc.resume()

        // Explicitly extend lifetimes across dispatchMain() so release ARC never drops signal sources/watchers.
        withExtendedLifetime((termSrc, intSrc, timer, scWatcher, pfMonitor, debouncer, coordinator)) {
            dispatchMain()
        }
    }

    static func runDNSAgent(args: [String]) {
        let cfg = DaemonFileStore(requireRoot: false).loadConfig()
        let port = parseExplicitPort(args) ?? cfg.dnsPort
        let server = MagicDNSServer(
            port: port,
            tailscale: SystemTailscaleClient(allowMASCLIFallback: true)
        )
        do {
            try server.start()
        } catch {
            fputs("dns-agent failed to start: \(error.localizedDescription)\n", stderr)
            exit(1)
        }

        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let q = DispatchQueue(label: "dev.twintailed.dns.signal")
        let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: q)
        let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: q)
        let shutdown: () -> Void = {
            server.stop()
            exit(0)
        }
        termSrc.setEventHandler(handler: shutdown)
        intSrc.setEventHandler(handler: shutdown)
        termSrc.resume()
        intSrc.resume()

        withExtendedLifetime((termSrc, intSrc, server)) {
            dispatchMain()
        }
    }

    static func runInstall(args: [String]) {
        let port = parseExplicitPort(args) ?? TwinTailedConstants.defaultDNSPort
        let noMagicDNS = args.contains("--no-magicdns")
        let force = args.contains("--force")
        let allowCollision = args.contains("--allow-peer-collision")
        var suffix: String? = nil
        if let rawSuffix = parseValue("--tailnet-suffix", in: args) {
            guard let valid = InputValidators.normalizeAndValidateTailnetSuffix(rawSuffix) else {
                fputs("Invalid --tailnet-suffix: \(rawSuffix)\n", stderr)
                exit(2)
            }
            suffix = valid
        }

        let cfg = DaemonConfig(
            magicDNSEnabled: !noMagicDNS,
            dnsPort: port,
            fallbackTailnetSuffix: suffix,
            allowPeerCollision: allowCollision,
            keepResolverOnStop: false
        )

        do {
            // Resolves actual Mach-O executable via _NSGetExecutablePath + realpath (never CommandLine.arguments[0]).
            let lines = try TwinTailedInstaller.install(sourceBinaryPath: nil, config: cfg, forceResolver: force)
            for l in lines { print(l) }
            // Brief settle wait so bootstrapped jobs finish initial reconcile before doctor runs.
            Thread.sleep(forTimeInterval: 1.0)
            print("")
            let report = TwinTailedDoctor.run(liveDNSProbe: true)
            for l in report.lines { print(l) }
        } catch {
            fputs("Install failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    static func runUninstall() {
        do {
            let lines = try TwinTailedInstaller.uninstall()
            for l in lines { print(l) }
        } catch {
            fputs("Uninstall failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    static func printUsage() {
        print("""
        TwinTailed (twintailed) — macOS VPN + Tailscale DNS Coexistence Daemon

        USAGE:
          twintailed doctor [--no-live-dns]
          twintailed status
          twintailed route-daemon [--dry-run] [--once] [--no-magicdns] [--dns-port 10535] [--allow-peer-collision] [--force]
          twintailed dns-agent [--dns-port 10535]
          sudo twintailed install [--no-magicdns] [--dns-port 10535] [--tailnet-suffix <name>.ts.net] [--force]
          sudo twintailed uninstall
        """)
    }
}
