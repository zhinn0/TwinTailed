import Darwin
import Foundation
import OSLog

public enum MagicDNSServerError: Error, LocalizedError, Sendable {
    case bindFailed(String, UInt16, Int32)

    public var errorDescription: String? {
        switch self {
        case .bindFailed(let proto, let port, let err):
            return "Failed to bind \(proto) 127.0.0.1:\(port): errno \(err) (\(String(cString: strerror(err))))"
        }
    }
}

/// Unprivileged loopback-only (127.0.0.1) authoritative MagicDNS UDP + TCP server.
/// Uses non-blocking DispatchSourceRead sockets (zero thread/fd leaks on stop), SO_NOSIGPIPE,
/// bounded concurrent workers (no UDP head-of-line blocking), and coalesced in-flight refresh.
public final class MagicDNSServer: @unchecked Sendable {
    public let port: UInt16
    public let staleThreshold: TimeInterval
    private let tailscale: TailscaleClientProviding
    private let logger = Logger(subsystem: TwinTailedConstants.subsystem, category: "dns-agent")

    private let ioQueue = DispatchQueue(label: "dev.twintailed.dns.io")
    private let ioQueueKey = DispatchSpecificKey<UInt8>()
    private let workerQueue = DispatchQueue(label: "dev.twintailed.dns.workers", attributes: .concurrent)

    private let stateLock = NSLock()
    private var currentZone: MagicDNSZone?
    private var lastRefreshAttempt: Date = .distantPast
    private var inFlightRefresh = false
    private var refreshWaiters: [DispatchSemaphore] = []
    private var running = false
    private var starting = false
    private var activeTCPConnections = 0
    private var activeUDPQueries = 0

    private var udpSource: DispatchSourceRead?
    private var tcpSource: DispatchSourceRead?
    private var cancelGroup: DispatchGroup?
    private var backupTimer: DispatchSourceTimer?
    private let stopSem = DispatchSemaphore(value: 0)

    public static let maxConcurrentTCPConnections = 64
    public static let maxConcurrentUDPQueries = 128
    public static let maxQueriesPerTCPConnection = 64

    public init(
        port: UInt16 = TwinTailedConstants.defaultDNSPort,
        tailscale: TailscaleClientProviding = SystemTailscaleClient(allowMASCLIFallback: true),
        staleThreshold: TimeInterval = 300
    ) {
        self.port = port
        self.tailscale = tailscale
        self.staleThreshold = staleThreshold
        self.ioQueue.setSpecific(key: ioQueueKey, value: 1)
    }

    deinit {
        stop()
    }

    public func currentZoneSnapshot() -> MagicDNSZone? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentZone
    }

    /// Coalesced peer refresh: overlapping callers share one in-flight LocalAPI request.
    public func refreshZoneNow() {
        stateLock.lock()
        if inFlightRefresh {
            let sem = DispatchSemaphore(value: 0)
            refreshWaiters.append(sem)
            stateLock.unlock()
            _ = sem.wait(timeout: .now() + .seconds(3))
            return
        }
        inFlightRefresh = true
        lastRefreshAttempt = Date()
        stateLock.unlock()

        let result: Result<TailscaleSnapshot, Error> = Result { try tailscale.fetchSnapshot() }

        stateLock.lock()
        switch result {
        case .success(let snap):
            self.currentZone = MagicDNSZone.from(snapshot: snap)
        case .failure(let error):
            logger.warning("Tailscale peer refresh failed: \(error.localizedDescription, privacy: .public)")
        }
        self.lastRefreshAttempt = Date()
        self.inFlightRefresh = false
        let waiters = self.refreshWaiters
        self.refreshWaiters = []
        stateLock.unlock()

        for sem in waiters { sem.signal() }
    }

    /// Starts non-blocking UDP and TCP listeners strictly on 127.0.0.1:<port>.
    /// Idempotent if already running or starting; fails closed if port is busy.
    public func start() throws {
        stateLock.lock()
        if running || starting {
            stateLock.unlock()
            return
        }
        starting = true
        stateLock.unlock()

        var committed = false
        defer {
            if !committed {
                stateLock.lock()
                starting = false
                stateLock.unlock()
            }
        }

        refreshZoneNow()

        let ufd = try openLoopbackSocket(type: SOCK_DGRAM, protoLabel: "UDP")
        let tfd: Int32
        do {
            tfd = try openLoopbackSocket(type: SOCK_STREAM, protoLabel: "TCP")
            if Darwin.listen(tfd, 32) != 0 {
                let err = errno
                Darwin.close(tfd)
                throw MagicDNSServerError.bindFailed("TCP listen", port, err)
            }
        } catch {
            Darwin.close(ufd)
            throw error
        }

        let group = DispatchGroup()
        group.enter()
        group.enter()

        let uSrc = DispatchSource.makeReadSource(fileDescriptor: ufd, queue: ioQueue)
        uSrc.setEventHandler { [weak self] in
            self?.drainUDP(fd: ufd)
        }
        uSrc.setCancelHandler {
            Darwin.close(ufd)
            group.leave()
        }

        let tSrc = DispatchSource.makeReadSource(fileDescriptor: tfd, queue: ioQueue)
        tSrc.setEventHandler { [weak self] in
            self?.acceptTCP(fd: tfd)
        }
        tSrc.setCancelHandler {
            Darwin.close(tfd)
            group.leave()
        }

        // Concurrent 60s backup refresh timer (runs even while watch-ipn-bus stays open and quiet).
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + .seconds(60), repeating: .seconds(60), leeway: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self, self.isRunning() else { return }
            self.refreshZoneNow()
        }

        stateLock.lock()
        self.udpSource = uSrc
        self.tcpSource = tSrc
        self.cancelGroup = group
        self.backupTimer = timer
        self.running = true
        self.starting = false
        committed = true
        stateLock.unlock()

        uSrc.resume()
        tSrc.resume()
        timer.resume()

        // Event-driven Tailscale watch-ipn-bus loop (runs concurrently with the 60s backup timer).
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.runRefreshLoop()
        }

        logger.info("MagicDNS loopback server listening on 127.0.0.1:\(self.port, privacy: .public)")
    }

    public func stop() {
        stateLock.lock()
        let wasRunning = running
        running = false
        let u = udpSource
        let t = tcpSource
        let group = cancelGroup
        let timer = backupTimer
        udpSource = nil
        tcpSource = nil
        cancelGroup = nil
        backupTimer = nil
        stateLock.unlock()

        timer?.cancel()
        u?.cancel()
        t?.cancel()
        if let group, DispatchQueue.getSpecific(key: ioQueueKey) == nil {
            // Wait for cancel handlers to close ufd/tfd before returning (prevents fd-reuse race).
            _ = group.wait(timeout: .now() + .seconds(1))
        }
        if wasRunning {
            stopSem.signal()
            logger.info("MagicDNS loopback server stopped")
        }
    }

    private func isRunning() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    private func openLoopbackSocket(type: Int32, protoLabel: String) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, type, 0)
        guard fd >= 0 else {
            throw MagicDNSServerError.bindFailed(protoLabel, port, errno)
        }

        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian) // strictly 127.0.0.1

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res != 0 {
            let err = errno
            Darwin.close(fd)
            throw MagicDNSServerError.bindFailed(protoLabel, port, err)
        }
        return fd
    }

    private func handleQuery(_ data: Data, isTCP: Bool) -> Data? {
        let now = Date()
        let zone = currentZoneSnapshot()
        guard let first = DNSWire.respond(to: data, zone: zone, isTCP: isTCP, now: now, staleThreshold: staleThreshold) else {
            return nil
        }

        // Coalesced bounded on-demand refresh on in-zone NXDOMAIN miss.
        if first.wasInZoneNXDomain && shouldTriggerOnDemandRefresh(now: now) {
            let sem = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.refreshZoneNow()
                sem.signal()
            }
            _ = sem.wait(timeout: .now() + .milliseconds(250))
            let updatedZone = currentZoneSnapshot()
            if let second = DNSWire.respond(to: data, zone: updatedZone, isTCP: isTCP, now: Date(), staleThreshold: staleThreshold) {
                return second.reply
            }
        }

        return first.reply
    }

    private func shouldTriggerOnDemandRefresh(now: Date) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if !inFlightRefresh && now.timeIntervalSince(lastRefreshAttempt) >= 2.0 {
            return true
        }
        return false
    }

    private func drainUDP(fd: Int32) {
        var buf = [UInt8](repeating: 0, count: 4096)
        while isRunning() {
            var clientAddr = sockaddr_storage()
            var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = buf.withUnsafeMutableBytes { raw in
                withUnsafeMutablePointer(to: &clientAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &addrLen)
                    }
                }
            }
            if n < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { break }
                if errno == EINTR { continue }
                break
            }
            if n == 0 { continue }

            let query = Data(buf[0..<n])
            let capturedAddr = clientAddr
            let capturedLen = addrLen

            stateLock.lock()
            let canHandle = activeUDPQueries < Self.maxConcurrentUDPQueries
            if canHandle { activeUDPQueries += 1 }
            stateLock.unlock()
            guard canHandle else { continue }

            // Offload query handling with bounded concurrency so NXDOMAIN refreshes never
            // head-of-line block UDP serving and local UDP floods cannot grow queues unboundedly.
            workerQueue.async { [weak self] in
                defer {
                    if let self {
                        self.stateLock.lock()
                        self.activeUDPQueries = max(0, self.activeUDPQueries - 1)
                        self.stateLock.unlock()
                    }
                }
                guard let self, self.isRunning() else { return }
                guard let reply = self.handleQuery(query, isTCP: false) else { return }
                self.ioQueue.async { [weak self] in
                    guard let self, self.isRunning() else { return }
                    var dest = capturedAddr
                    _ = reply.withUnsafeBytes { raw in
                        withUnsafePointer(to: &dest) { ptr in
                            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                Darwin.sendto(fd, raw.baseAddress, reply.count, 0, sa, capturedLen)
                            }
                        }
                    }
                }
            }
        }
    }

    private func acceptTCP(fd: Int32) {
        while isRunning() {
            var clientAddr = sockaddr_storage()
            var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let cfd = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.accept(fd, sa, &addrLen)
                }
            }
            if cfd < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { break }
                if errno == EINTR { continue }
                break
            }

            // Ensure accepted client socket is blocking (with 2s timeout) + SO_NOSIGPIPE.
            let cflags = fcntl(cfd, F_GETFL, 0)
            _ = fcntl(cfd, F_SETFL, cflags & ~O_NONBLOCK)
            var one: Int32 = 1
            setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

            stateLock.lock()
            let canAccept = activeTCPConnections < Self.maxConcurrentTCPConnections
            if canAccept { activeTCPConnections += 1 }
            stateLock.unlock()

            if !canAccept {
                Darwin.close(cfd)
                continue
            }

            workerQueue.async { [weak self] in
                defer {
                    Darwin.close(cfd)
                    if let self {
                        self.stateLock.lock()
                        self.activeTCPConnections = max(0, self.activeTCPConnections - 1)
                        self.stateLock.unlock()
                    }
                }
                self?.serveTCPClient(fd: cfd)
            }
        }
    }

    /// RFC 1035 §4.2.2 & RFC 7766 TCP framing: 2-byte big-endian length prefix, full partial-read loops,
    /// reject len == 0 or len > 4096, 2s socket timeout, supports pipelined queries until EOF/idle.
    private func serveTCPClient(fd: Int32) {
        var tv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        for _ in 0..<Self.maxQueriesPerTCPConnection {
            guard isRunning() else { return }
            guard let lenBytes = readExact(fd: fd, count: 2) else { return }
            let msgLen = (Int(lenBytes[0]) << 8) | Int(lenBytes[1])
            guard msgLen > 0, msgLen <= DNSWire.maxTCPMessageSize else { return }
            guard let payload = readExact(fd: fd, count: msgLen) else { return }

            guard let reply = handleQuery(payload, isTCP: true),
                  reply.count <= DNSWire.maxTCPMessageSize else { return }

            var framed = Data(capacity: 2 + reply.count)
            framed.append(UInt8((reply.count >> 8) & 0xFF))
            framed.append(UInt8(reply.count & 0xFF))
            framed.append(reply)
            guard writeExact(fd: fd, data: framed) else { return }
        }
    }

    private func readExact(fd: Int32, count: Int) -> Data? {
        var buf = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buf.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress!.advanced(by: offset), count - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { return nil }
            offset += n
        }
        return Data(buf)
    }

    private func writeExact(fd: Int32, data: Data) -> Bool {
        var offset = 0
        let total = data.count
        while offset < total {
            let n = data.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress!.advanced(by: offset), total - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            if n == 0 { return false }
            offset += n
        }
        return true
    }

    private func runRefreshLoop() {
        let sysClient = tailscale as? SystemTailscaleClient
        while isRunning() {
            if let sysClient {
                do {
                    try sysClient.watchIPNBus(
                        shouldStop: { [weak self] in !(self?.isRunning() ?? false) },
                        onChange: { [weak self] in self?.refreshZoneNow() }
                    )
                } catch {
                    // Fallback to 60s wait if watch-ipn-bus is unavailable.
                }
            }
            if !isRunning() { break }
            _ = stopSem.wait(timeout: .now() + .seconds(60))
            if isRunning() {
                refreshZoneNow()
            }
        }
    }
}

/// Production loopback SOA health prober using connected UDP socket (enforces 127.0.0.1:port source
/// filtering and immediate <1ms ECONNREFUSED when dns-agent is stopped).
public struct LoopbackDNSHealthProber: DNSHealthProbing, Sendable {
    public init() {}

    public func isMagicDNSHealthy(port: UInt16, suffix: String) -> Bool {
        let txID = UInt16.random(in: 1...UInt16.max)
        let query = DNSWire.buildSOAProbeQuery(txID: txID, suffix: suffix)

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)

        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return false }

        let sent = query.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, query.count, 0)
        }
        guard sent == query.count else { return false }

        var buf = [UInt8](repeating: 0, count: 1500)
        let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
        guard n > 0 else { return false }
        return DNSWire.verifySOAProbeResponse(Data(buf[0..<n]), expectedTxID: txID)
    }

    /// Sends a single live UDP DNS A-record query to `serverIP:53` (used by `doctor` instead of ICMP ping).
    public static func probeUDPServer(_ serverIP: IPv4Address, domain: String = "example.com", timeoutSec: Int = 2) -> (ok: Bool, latencyMs: Int?) {
        let txID = UInt16.random(in: 1...UInt16.max)
        var msg: [UInt8] = [
            UInt8(txID >> 8), UInt8(txID & 0xFF),
            0x01, 0x00, // RD=1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ]
        msg += DNSWire.encodeDomainName(domain)
        msg += [0x00, 0x01, 0x00, 0x01] // A IN

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return (false, nil) }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: timeoutSec, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        addr.sin_addr = in_addr(s_addr: serverIP.rawValue.bigEndian)

        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return (false, nil) }

        let start = Date()
        let sent = msg.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, msg.count, 0)
        }
        guard sent == msg.count else { return (false, nil) }

        var buf = [UInt8](repeating: 0, count: 1500)
        let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
        guard n >= 12 else { return (false, nil) }
        let rxID = (UInt16(buf[0]) << 8) | UInt16(buf[1])
        let rcode = buf[3] & 0x0F
        let elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return (rxID == txID && rcode == 0, elapsedMs)
    }
}
