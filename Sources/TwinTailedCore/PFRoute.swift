import Darwin
import Foundation

public enum PFRouteError: Error, LocalizedError, Sendable {
    case sysctlFailed(Int32)
    case socketFailed(Int32)
    case writeFailed(Int32)
    case shortWrite(Int, Int)
    case readFailed(Int32)
    case kernelRejected(Int32)
    case interfaceIndexOutOfRange(UInt32)

    public var errorDescription: String? {
        switch self {
        case .sysctlFailed(let e): return "sysctl(NET_RT_DUMP2) failed: errno \(e) (\(String(cString: strerror(e))))"
        case .socketFailed(let e): return "PF_ROUTE socket failed: errno \(e) (\(String(cString: strerror(e))))"
        case .writeFailed(let e): return "PF_ROUTE write failed: errno \(e) (\(String(cString: strerror(e))))"
        case .shortWrite(let w, let expected): return "PF_ROUTE short write: \(w)/\(expected) bytes"
        case .readFailed(let e): return "PF_ROUTE read failed: errno \(e) (\(String(cString: strerror(e))))"
        case .kernelRejected(let e): return "PF_ROUTE kernel rejected mutation: errno \(e) (\(String(cString: strerror(e))))"
        case .interfaceIndexOutOfRange(let idx): return "Interface index out of UInt16 range: \(idx)"
        }
    }
}

/// Production macOS XNU PF_ROUTE + sysctl(NET_RT_DUMP2) kernel route table client.
public final class SystemKernelRouteTable: KernelRouteTableProviding, @unchecked Sendable {
    private let seqLock = NSLock()
    private var nextSeq: Int32 = 1

    public init() {}

    private func allocateSeq() -> Int32 {
        seqLock.lock()
        defer { seqLock.unlock() }
        let s = nextSeq
        nextSeq = nextSeq == Int32.max ? 1 : nextSeq + 1
        return s
    }

    /// Rounds sockaddr length to XNU 4-byte PF_ROUTE alignment (SA_SIZE).
    static func roundupSockaddrLength(_ rawLen: Int) -> Int {
        rawLen > 0 ? ((rawLen + 3) & ~3) : 4
    }

    public func dumpIPv4Routes() throws -> [KernelRouteEntry] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP2, 0]

        for attempt in 0..<3 {
            var needed: Int = 0
            if sysctl(&mib, UInt32(mib.count), nil, &needed, nil, 0) != 0 {
                throw PFRouteError.sysctlFailed(errno)
            }
            guard needed > 0 else { return [] }

            let extraHeadroom = 4096 * (attempt + 1)
            var buf = [UInt8](repeating: 0, count: needed + extraHeadroom)
            var actualSize = buf.count
            if sysctl(&mib, UInt32(mib.count), &buf, &actualSize, nil, 0) == 0 {
                return parseDump2Buffer(buf, count: actualSize)
            }
            let err = errno
            if err == ENOMEM && attempt < 2 {
                continue
            }
            throw PFRouteError.sysctlFailed(err)
        }
        return []
    }

    func parseDump2Buffer(_ buf: [UInt8], count: Int) -> [KernelRouteEntry] {
        var entries: [KernelRouteEntry] = []
        let hdrSize = MemoryLayout<rt_msghdr2>.size
        var offset = 0

        while offset + hdrSize <= count {
            let hdr: rt_msghdr2 = buf.withUnsafeBytes { raw in
                raw.loadUnaligned(fromByteOffset: offset, as: rt_msghdr2.self)
            }
            let msgLen = Int(hdr.rtm_msglen)
            guard msgLen >= hdrSize, offset + msgLen <= count else { break }

            // Filter out dead/condemned/down routes so they cannot shadow live entries.
            let isLive = (hdr.rtm_flags & RTF_UP) != 0
                && (hdr.rtm_flags & (RTF_DEAD | RTF_CONDEMNED)) == 0

            if isLive, let entry = parseRouteMessage(
                buf: buf,
                addrsOffset: offset + hdrSize,
                endOffset: offset + msgLen,
                addrsMask: hdr.rtm_addrs,
                ifIndex: UInt32(hdr.rtm_index),
                flags: hdr.rtm_flags
            ) {
                entries.append(entry)
            }

            offset += msgLen
        }
        return entries
    }

    private func parseRouteMessage(
        buf: [UInt8],
        addrsOffset: Int,
        endOffset: Int,
        addrsMask: Int32,
        ifIndex: UInt32,
        flags: Int32
    ) -> KernelRouteEntry? {
        var dst: IPv4Address?
        var mask: IPv4Address?
        var cursor = addrsOffset

        for bit in 0..<8 {
            let flag = Int32(1 << bit)
            guard (addrsMask & flag) != 0 else { continue }
            guard cursor + 2 <= endOffset else { break }

            let saLen = Int(buf[cursor])
            let saFamily = Int32(buf[cursor + 1])
            let step = Self.roundupSockaddrLength(saLen)

            if flag == RTA_DST {
                dst = extractIPv4(buf: buf, offset: cursor, saLen: saLen, saFamily: saFamily, endOffset: endOffset)
            } else if flag == RTA_NETMASK {
                mask = extractMaskIPv4(buf: buf, offset: cursor, saLen: saLen, endOffset: endOffset)
            }

            cursor += step
        }

        guard let destination = dst else { return nil }
        return KernelRouteEntry(
            destination: destination,
            mask: mask,
            interfaceIndex: ifIndex,
            interfaceName: Self.interfaceName(for: ifIndex),
            flags: flags
        )
    }

    private func extractIPv4(
        buf: [UInt8],
        offset: Int,
        saLen: Int,
        saFamily: Int32,
        endOffset: Int
    ) -> IPv4Address? {
        guard saFamily == AF_INET, saLen >= 8, offset + 8 <= endOffset else { return nil }
        let b0 = UInt32(buf[offset + 4]) << 24
        let b1 = UInt32(buf[offset + 5]) << 16
        let b2 = UInt32(buf[offset + 6]) << 8
        let b3 = UInt32(buf[offset + 7])
        return IPv4Address(b0 | b1 | b2 | b3)
    }

    /// XNU truncates trailing zero bytes in RTA_NETMASK sockaddrs (e.g., sa_len == 0 for 0.0.0.0,
    /// sa_len == 6 for 255.192.0.0). Zero-pad up to byte 8 safely.
    private func extractMaskIPv4(buf: [UInt8], offset: Int, saLen: Int, endOffset: Int) -> IPv4Address {
        guard saLen > 4 else { return IPv4Address(0) }
        var bytes: [UInt8] = [0, 0, 0, 0]
        let available = min(saLen - 4, 4)
        for i in 0..<available {
            let idx = offset + 4 + i
            if idx < endOffset {
                bytes[i] = buf[idx]
            }
        }
        let val = (UInt32(bytes[0]) << 24)
            | (UInt32(bytes[1]) << 16)
            | (UInt32(bytes[2]) << 8)
            | UInt32(bytes[3])
        return IPv4Address(val)
    }

    public func addHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
        try sendHostInterfaceRouteMutation(type: UInt8(RTM_ADD), destination: destination, interfaceIndex: interfaceIndex)
    }

    public func replaceHostInterfaceRoute(destination: IPv4Address, oldInterfaceIndex: UInt32, newInterfaceIndex: UInt32) throws {
        try sendHostInterfaceRouteMutation(type: UInt8(RTM_CHANGE), destination: destination, interfaceIndex: newInterfaceIndex)
    }

    public func deleteHostInterfaceRoute(destination: IPv4Address, interfaceIndex: UInt32) throws {
        try sendHostInterfaceRouteMutation(type: UInt8(RTM_DELETE), destination: destination, interfaceIndex: interfaceIndex)
    }

    public func getHostRoute(destination: IPv4Address) throws -> KernelRouteEntry? {
        let all = try dumpIPv4Routes()
        return all.first { $0.destination == destination && $0.isHostRoute && !$0.isScoped }
    }

    /// Looks up the live kernel AF_LINK `sockaddr_dl` for `interfaceIndex` via `getifaddrs`,
    /// matching Apple `route(8) -interface` wire encoding.
    private static func lookupLinkAddressBytes(interfaceIndex: UInt32) -> [UInt8]? {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let head = ifap else { return nil }
        defer { freeifaddrs(head) }

        var cur: UnsafeMutablePointer<ifaddrs>? = head
        while let node = cur {
            defer { cur = node.pointee.ifa_next }
            guard let sa = node.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_LINK) else { continue }
            let rawLen = Int(sa.pointee.sa_len)
            guard rawLen >= MemoryLayout<sockaddr_dl>.size else { continue }
            let dl = UnsafeRawPointer(sa).loadUnaligned(as: sockaddr_dl.self)
            if UInt32(dl.sdl_index) == interfaceIndex {
                let rawBuf = UnsafeBufferPointer(
                    start: UnsafeRawPointer(sa).assumingMemoryBound(to: UInt8.self),
                    count: rawLen
                )
                return Array(rawBuf)
            }
        }
        return nil
    }

    /// Encodes an XNU PF_ROUTE host-route mutation per route(4):
    /// - RTM_ADD: RTA_DST = sockaddr_in(destination), RTA_GATEWAY = live AF_LINK sockaddr_dl (matching route(8)),
    ///   flags = RTF_UP | RTF_HOST | RTF_STATIC (deliberately WITHOUT RTF_GATEWAY).
    /// - RTM_DELETE: RTA_DST only (RTF_HOST) — avoids spurious errors when the interface has already torn down.
    private func sendHostInterfaceRouteMutation(
        type: UInt8,
        destination: IPv4Address,
        interfaceIndex: UInt32
    ) throws {
        let isDelete = (type == UInt8(RTM_DELETE))
        if !isDelete {
            guard interfaceIndex > 0, interfaceIndex <= UInt32(UInt16.max) else {
                throw PFRouteError.interfaceIndexOutOfRange(interfaceIndex)
            }
        }

        let fd = Darwin.socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)
        guard fd >= 0 else { throw PFRouteError.socketFailed(errno) }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let hdrSize = MemoryLayout<rt_msghdr>.size
        let dstSize = Self.roundupSockaddrLength(MemoryLayout<sockaddr_in>.size)
        let liveDLBytes: [UInt8]? = isDelete ? nil : Self.lookupLinkAddressBytes(interfaceIndex: interfaceIndex)
        let dlRawSize = liveDLBytes?.count ?? MemoryLayout<sockaddr_dl>.size
        let dlSize = isDelete ? 0 : Self.roundupSockaddrLength(dlRawSize)
        let totalLen = hdrSize + dstSize + dlSize

        let pid = getpid()
        let seq = allocateSeq()

        var msg = [UInt8](repeating: 0, count: totalLen)

        var hdr = rt_msghdr()
        hdr.rtm_msglen = UInt16(totalLen)
        hdr.rtm_version = UInt8(RTM_VERSION)
        hdr.rtm_type = type
        hdr.rtm_index = isDelete ? 0 : UInt16(interfaceIndex)
        hdr.rtm_flags = isDelete ? RTF_HOST : (RTF_UP | RTF_HOST | RTF_STATIC)
        hdr.rtm_addrs = isDelete ? RTA_DST : (RTA_DST | RTA_GATEWAY)
        hdr.rtm_pid = pid
        hdr.rtm_seq = seq

        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dst.sin_family = sa_family_t(AF_INET)
        dst.sin_addr = in_addr(s_addr: destination.rawValue.bigEndian)

        msg.withUnsafeMutableBytes { buf in
            buf.storeBytes(of: hdr, toByteOffset: 0, as: rt_msghdr.self)
            buf.storeBytes(of: dst, toByteOffset: hdrSize, as: sockaddr_in.self)
            if !isDelete {
                if let liveDLBytes {
                    for i in 0..<liveDLBytes.count {
                        buf[hdrSize + dstSize + i] = liveDLBytes[i]
                    }
                } else {
                    var dl = sockaddr_dl()
                    dl.sdl_len = UInt8(MemoryLayout<sockaddr_dl>.size)
                    dl.sdl_family = UInt8(AF_LINK)
                    dl.sdl_index = UInt16(interfaceIndex)
                    buf.storeBytes(of: dl, toByteOffset: hdrSize + dstSize, as: sockaddr_dl.self)
                }
            }
        }

        let written = msg.withUnsafeBytes { raw in
            Darwin.write(fd, raw.baseAddress, totalLen)
        }
        if written < 0 {
            let err = errno
            if isDelete && err == ESRCH { return }
            throw PFRouteError.writeFailed(err)
        }
        if written != totalLen {
            throw PFRouteError.shortWrite(written, totalLen)
        }

        // Drain replies until deadline (2s) waiting for our exact (pid, seq, type) ack.
        let deadline = Date().addingTimeInterval(2.0)
        var reply = [UInt8](repeating: 0, count: 2048)
        while Date() < deadline {
            let n = reply.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if n < 0 {
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK { continue }
                throw PFRouteError.readFailed(err)
            }
            guard n >= hdrSize else { continue }
            let rhdr: rt_msghdr = reply.withUnsafeBytes {
                $0.loadUnaligned(fromByteOffset: 0, as: rt_msghdr.self)
            }
            if rhdr.rtm_pid == pid && rhdr.rtm_seq == seq && rhdr.rtm_type == type {
                if rhdr.rtm_errno != 0 {
                    if isDelete && rhdr.rtm_errno == ESRCH { return }
                    throw PFRouteError.kernelRejected(rhdr.rtm_errno)
                }
                return
            }
        }
        throw PFRouteError.readFailed(ETIMEDOUT)
    }

    public static func interfaceName(for index: UInt32) -> String? {
        guard index > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &buf) != nil else { return nil }
        let end = buf.firstIndex(of: 0) ?? buf.count
        return String(decoding: buf[0..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

/// Non-blocking read-only PF_ROUTE socket monitor (`AF_UNSPEC` so XNU delivers RTM_IFINFO too).
/// Ignores self-generated route mutations (`rtm_pid == getpid()`) and synchronizes cancel-handler
/// close before returning from `stop()` so restarted sockets never suffer fd-reuse races.
public final class PFRouteMonitor: @unchecked Sendable {
    private let lock = NSLock()
    private var source: DispatchSourceRead?
    private var cancelSem: DispatchSemaphore?
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var attachedQueue: DispatchQueue?

    public init() {}

    public func start(on queue: DispatchQueue, onEvent: @escaping @Sendable () -> Void) throws {
        stop()

        queue.setSpecific(key: queueKey, value: 1)

        // AF_UNSPEC is required on XNU so rt_ifmsg() RTM_IFINFO broadcasts are not dropped.
        let sock = Darwin.socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)
        guard sock >= 0 else { throw PFRouteError.socketFailed(errno) }

        let flags = fcntl(sock, F_GETFL, 0)
        _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)

        let src = DispatchSource.makeReadSource(fileDescriptor: sock, queue: queue)
        let sem = DispatchSemaphore(value: 0)
        let myPID = getpid()
        let hdrSize = MemoryLayout<rt_msghdr>.size
        let watchedTypes: Set<UInt8> = [
            UInt8(RTM_ADD), UInt8(RTM_DELETE), UInt8(RTM_CHANGE),
            UInt8(RTM_IFINFO), UInt8(RTM_NEWADDR), UInt8(RTM_DELADDR)
        ]

        // Capture `sock` by value (zero data race with stop()).
        src.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 16384)
            var relevant = false
            while true {
                let n = buf.withUnsafeMutableBytes { raw in
                    Darwin.read(sock, raw.baseAddress, raw.count)
                }
                if n <= 0 { break }
                if n >= 4 {
                    let msgType = buf[3]
                    if watchedTypes.contains(msgType) {
                        // Skip our own RTM_ADD/RTM_DELETE/RTM_CHANGE echoes.
                        if (msgType == UInt8(RTM_ADD) || msgType == UInt8(RTM_DELETE) || msgType == UInt8(RTM_CHANGE)),
                           n >= hdrSize {
                            let hdr: rt_msghdr = buf.withUnsafeBytes {
                                $0.loadUnaligned(fromByteOffset: 0, as: rt_msghdr.self)
                            }
                            if hdr.rtm_pid == myPID { continue }
                        }
                        relevant = true
                    }
                }
            }
            if relevant {
                onEvent()
            }
        }
        src.setCancelHandler {
            Darwin.close(sock)
            sem.signal()
        }

        lock.lock()
        self.source = src
        self.cancelSem = sem
        self.attachedQueue = queue
        lock.unlock()
        src.resume()
    }

    public func stop() {
        lock.lock()
        let src = source
        let sem = cancelSem
        let onAttachedQueue = (attachedQueue != nil && DispatchQueue.getSpecific(key: queueKey) != nil)
        source = nil
        cancelSem = nil
        attachedQueue = nil
        lock.unlock()

        guard let src else { return }
        src.cancel()
        if let sem, !onAttachedQueue {
            _ = sem.wait(timeout: .now() + .seconds(1))
        }
    }

    deinit {
        stop()
    }
}
