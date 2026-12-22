import Darwin
import Foundation
import Security

public enum TailscaleAPIError: Error, LocalizedError, Sendable {
    case notFound
    case invalidPort(String)
    case insecureFile(String)
    case connectionFailed(String)
    case httpError(Int)
    case decodeFailed(String)
    case codeSignatureInvalid(String)

    public var errorDescription: String? {
        switch self {
        case .notFound: return "No Tailscale LocalAPI endpoint or verified CLI found"
        case .invalidPort(let p): return "Invalid Tailscale LocalAPI port: \(p)"
        case .insecureFile(let msg): return "Refused insecure Tailscale file: \(msg)"
        case .connectionFailed(let msg): return "Tailscale LocalAPI connection failed: \(msg)"
        case .httpError(let code): return "Tailscale LocalAPI returned HTTP \(code)"
        case .decodeFailed(let msg): return "Failed to decode Tailscale LocalAPI response: \(msg)"
        case .codeSignatureInvalid(let msg): return "Tailscale binary signature verification failed: \(msg)"
        }
    }
}

/// Direct HTTP-over-loopback/Unix-socket Tailscale LocalAPI client (zero URLSession proxy leakage,
/// zero PATH execution, SO_NOSIGPIPE hardened, never logs tokens).
public final class SystemTailscaleClient: TailscaleClientProviding, @unchecked Sendable {
    public let allowMASCLIFallback: Bool

    public init(allowMASCLIFallback: Bool = false) {
        self.allowMASCLIFallback = allowMASCLIFallback
    }

    public func fetchSnapshot() throws -> TailscaleSnapshot {
        // 1. Standalone macOS app (io.tailscale.ipn.macsys): fail closed on .insecureFile / .invalidPort!
        do {
            let endpoint = try discoverStandaloneEndpoint()
            let statusData = try httpGetLoopback(port: endpoint.port, token: endpoint.token, path: "/localapi/v0/status")
            let prefsData = try? httpGetLoopback(port: endpoint.port, token: endpoint.token, path: "/localapi/v0/prefs")
            return try Self.parseSnapshot(statusJSON: statusData, prefsJSON: prefsData)
        } catch TailscaleAPIError.notFound {
            // Fall through to Homebrew / MAS adapters only when Standalone is absent.
        }

        // 2. Homebrew tailscaled: /var/run/tailscaled.socket.
        let sockPath = "/var/run/tailscaled.socket"
        if isRootOwnedSocket(sockPath) {
            let statusData = try httpGetUnixSocket(path: sockPath, httpPath: "/localapi/v0/status")
            let prefsData = try? httpGetUnixSocket(path: sockPath, httpPath: "/localapi/v0/prefs")
            return try Self.parseSnapshot(statusJSON: statusData, prefsJSON: prefsData)
        }

        // 3. Mac App Store (io.tailscale.ipn.mac) user-context fallback (ONLY when explicitly enabled).
        if allowMASCLIFallback {
            let cliPath = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
            try verifyTailscaleBinarySignature(path: cliPath)
            let statusData = try runVerifiedCLI(path: cliPath, args: ["status", "--json"], timeoutSec: 5.0)
            return try Self.parseSnapshot(statusJSON: statusData, prefsJSON: nil)
        }

        throw TailscaleAPIError.notFound
    }

    /// Tailscale ipn.NotifyWatchOpt bitmask: NotifyInitialStatus (1<<14) | NotifyPeerChanges (1<<12).
    public static let watchBusMask = (1 << 14) | (1 << 12) // 20480

    /// Incremental, overflow-safe HTTP/1.1 chunked transfer decoder for streaming endpoints (e.g., watch-ipn-bus).
    public struct StreamingChunkDecoder: Sendable {
        private enum State {
            case readingSizeLine
            case readingPayload(remaining: Int)
            case readingTrailerCRLF(remaining: Int)
            case finished
        }

        private var state: State = .readingSizeLine
        private var lineBuf = Data()
        public private(set) var isFinished: Bool = false

        public init() {}

        public mutating func feed(_ bytes: ArraySlice<UInt8>) throws -> Data {
            var out = Data()
            var idx = bytes.startIndex
            let end = bytes.endIndex

            while idx < end && !isFinished {
                switch state {
                case .readingSizeLine:
                    let b = bytes[idx]
                    idx += 1
                    lineBuf.append(b)
                    if lineBuf.count > 1024 {
                        throw TailscaleAPIError.decodeFailed("streaming chunk size line exceeded 1024 bytes")
                    }
                    if lineBuf.count >= 2 && lineBuf[lineBuf.count - 2] == 0x0D && lineBuf[lineBuf.count - 1] == 0x0A {
                        let rawLine = lineBuf.dropLast(2)
                        lineBuf.removeAll(keepingCapacity: true)
                        let sizeStr = String(data: rawLine, encoding: .ascii)?
                            .split(separator: ";").first?
                            .trimmingCharacters(in: .whitespaces) ?? ""
                        guard !sizeStr.isEmpty,
                              sizeStr.count <= 16,
                              sizeStr.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                              let chunkLenU64 = UInt64(sizeStr, radix: 16),
                              chunkLenU64 <= UInt64(8 * 1024 * 1024) else {
                            throw TailscaleAPIError.decodeFailed("invalid streaming chunk size: \(sizeStr)")
                        }
                        if chunkLenU64 == 0 {
                            state = .finished
                            isFinished = true
                        } else {
                            state = .readingPayload(remaining: Int(chunkLenU64))
                        }
                    }

                case .readingPayload(let remaining):
                    let take = min(remaining, end - idx)
                    out.append(contentsOf: bytes[idx..<(idx + take)])
                    idx += take
                    let left = remaining - take
                    state = left == 0 ? .readingTrailerCRLF(remaining: 2) : .readingPayload(remaining: left)

                case .readingTrailerCRLF(let remaining):
                    let b = bytes[idx]
                    idx += 1
                    let expected: UInt8 = (remaining == 2) ? 0x0D : 0x0A
                    guard b == expected else {
                        throw TailscaleAPIError.decodeFailed("missing CRLF after streaming chunk payload")
                    }
                    state = (remaining == 1) ? .readingSizeLine : .readingTrailerCRLF(remaining: 1)

                case .finished:
                    isFinished = true
                }
            }
            return out
        }
    }

    /// Streams /localapi/v0/watch-ipn-bus (Standalone/Homebrew) with NotifyInitialStatus|NotifyPeerChanges,
    /// properly decoding HTTP chunked transfer framing and coalescing bursts without dropping trailing events.
    public func watchIPNBus(shouldStop: @escaping @Sendable () -> Bool, onChange: @escaping @Sendable () -> Void) throws {
        let fd: Int32
        let authHeader: String?

        do {
            let endpoint = try discoverStandaloneEndpoint()
            fd = try connectLoopback(port: endpoint.port, timeoutSec: 5)
            let rawAuth = ":\(endpoint.token)"
            authHeader = "Basic \(Data(rawAuth.utf8).base64EncodedString())"
        } catch TailscaleAPIError.notFound {
            if isRootOwnedSocket("/var/run/tailscaled.socket") {
                fd = try connectUnixSocket(path: "/var/run/tailscaled.socket", timeoutSec: 5)
                authHeader = nil
            } else {
                throw TailscaleAPIError.notFound
            }
        }
        defer { Darwin.close(fd) }

        var req = "GET /localapi/v0/watch-ipn-bus?mask=\(Self.watchBusMask) HTTP/1.1\r\nHost: local-tailscaled.sock\r\n"
        if let authHeader {
            req += "Authorization: \(authHeader)\r\n"
        }
        req += "\r\n"
        try sendAll(fd: fd, data: Data(req.utf8))

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buf = [UInt8](repeating: 0, count: 4096)
        var headerParsed = false
        var isChunked = false
        var chunkDecoder = StreamingChunkDecoder()
        var headerAccum = Data()
        let maxHeaderBytes = 16 * 1024
        var lastEmit = Date.distantPast
        var pendingEmit = false

        func flushPendingIfReady(sawNewline: Bool) {
            if sawNewline { pendingEmit = true }
            guard pendingEmit else { return }
            let now = Date()
            if now.timeIntervalSince(lastEmit) >= 0.5 {
                pendingEmit = false
                lastEmit = now
                onChange()
            }
        }

        while !shouldStop() {
            let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    // Deliver any coalesced trailing-edge event once the 500ms window elapses.
                    flushPendingIfReady(sawNewline: false)
                    continue
                }
                throw TailscaleAPIError.connectionFailed("watch-ipn-bus read errno \(err)")
            }
            if n == 0 {
                if pendingEmit { onChange() }
                break
            }

            if !headerParsed {
                headerAccum.append(contentsOf: buf[0..<n])
                if headerAccum.count > maxHeaderBytes {
                    throw TailscaleAPIError.decodeFailed("watch-ipn-bus HTTP header exceeded 16 KiB")
                }
                if let range = headerAccum.range(of: Data("\r\n\r\n".utf8)) {
                    let headerStr = String(data: headerAccum[..<range.lowerBound], encoding: .utf8) ?? ""
                    guard headerStr.hasPrefix("HTTP/1.1 200") || headerStr.hasPrefix("HTTP/1.0 200") else {
                        throw TailscaleAPIError.httpError(Self.extractStatusCode(headerStr) ?? 500)
                    }
                    isChunked = Self.hasChunkedTransferEncoding(headerStr)
                    headerParsed = true
                    let tailBytes = Array(headerAccum[range.upperBound...])
                    headerAccum.removeAll(keepingCapacity: false)
                    if !tailBytes.isEmpty {
                        let decoded = isChunked ? try chunkDecoder.feed(tailBytes[...]) : Data(tailBytes)
                        flushPendingIfReady(sawNewline: decoded.contains(0x0A))
                        if isChunked && chunkDecoder.isFinished { break }
                    }
                }
            } else {
                let decoded = isChunked ? try chunkDecoder.feed(buf[0..<n]) : Data(buf[0..<n])
                flushPendingIfReady(sawNewline: decoded.contains(0x0A))
                if isChunked && chunkDecoder.isFinished {
                    if pendingEmit { onChange() }
                    break
                }
            }
        }
    }

    // MARK: - Standalone Discovery

    struct StandaloneEndpoint {
        let port: UInt16
        let token: String
    }

    private func discoverStandaloneEndpoint() throws -> StandaloneEndpoint {
        let ipnPortPath = "/Library/Tailscale/ipnport"
        var st = stat()
        guard lstat(ipnPortPath, &st) == 0 else {
            throw TailscaleAPIError.notFound
        }
        guard st.st_uid == 0 else {
            throw TailscaleAPIError.insecureFile("ipnport not owned by root")
        }
        guard (st.st_mode & S_IFMT) == S_IFLNK else {
            throw TailscaleAPIError.insecureFile("ipnport is not a symlink")
        }

        var linkBuf = [CChar](repeating: 0, count: 64)
        let len = readlink(ipnPortPath, &linkBuf, linkBuf.count - 1)
        guard len > 0 else {
            throw TailscaleAPIError.notFound
        }
        let portStr = String(decoding: linkBuf[0..<len].map { UInt8(bitPattern: $0) }, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard portStr.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = UInt16(portStr),
              port >= 1024 else {
            throw TailscaleAPIError.invalidPort(portStr)
        }

        // Prefer read-only token (Tailscale PR #23087, 1.106+); ONLY on ENOENT fall back to sameuserproof-<port>.
        let roPath = "/Library/Tailscale/sameuserproof-ro-\(port)"
        let rwPath = "/Library/Tailscale/sameuserproof-\(port)"
        let token: String
        do {
            token = try readRootOwnedTokenFile(roPath)
        } catch TailscaleAPIError.notFound {
            token = try readRootOwnedTokenFile(rwPath)
        }

        return StandaloneEndpoint(port: port, token: token)
    }

    private func readRootOwnedTokenFile(_ path: String) throws -> String {
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW)
        if fd < 0 {
            if errno == ENOENT { throw TailscaleAPIError.notFound }
            throw TailscaleAPIError.insecureFile("open(\(path)) failed with errno \(errno)")
        }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else {
            throw TailscaleAPIError.insecureFile("fstat failed on \(path)")
        }
        guard st.st_uid == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw TailscaleAPIError.insecureFile("\(path) is not a root-owned regular file")
        }
        guard st.st_size > 0, st.st_size <= 4096 else {
            throw TailscaleAPIError.insecureFile("unexpected token file size for \(path)")
        }

        var buf = [UInt8](repeating: 0, count: Int(st.st_size))
        let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
        guard n > 0 else {
            throw TailscaleAPIError.insecureFile("failed reading token file")
        }
        guard let str = String(bytes: buf[0..<n], encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !str.isEmpty else {
            throw TailscaleAPIError.insecureFile("empty or non-UTF8 token")
        }
        return str
    }

    private func isRootOwnedSocket(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return st.st_uid == 0 && (st.st_mode & S_IFMT) == S_IFSOCK
    }

    // MARK: - Minimal POSIX HTTP Client (No System Proxy Hijack, SO_NOSIGPIPE Hardened)

    private func httpGetLoopback(port: UInt16, token: String, path: String) throws -> Data {
        let fd = try connectLoopback(port: port, timeoutSec: 3)
        defer { Darwin.close(fd) }
        let auth = Data(":\(token)".utf8).base64EncodedString()
        let req = "GET \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Basic \(auth)\r\nConnection: close\r\n\r\n"
        try sendAll(fd: fd, data: Data(req.utf8))
        return try readHTTPResponseBody(fd: fd)
    }

    private func httpGetUnixSocket(path: String, httpPath: String) throws -> Data {
        let fd = try connectUnixSocket(path: path, timeoutSec: 3)
        defer { Darwin.close(fd) }
        let req = "GET \(httpPath) HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
        try sendAll(fd: fd, data: Data(req.utf8))
        return try readHTTPResponseBody(fd: fd)
    }

    private func configureStreamSocket(_ fd: Int32, timeoutSec: Int) {
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: timeoutSec, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    private func connectLoopback(port: UInt16, timeoutSec: Int) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TailscaleAPIError.connectionFailed("socket errno \(errno)") }
        configureStreamSocket(fd, timeoutSec: timeoutSec)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res != 0 {
            let err = errno
            Darwin.close(fd)
            throw TailscaleAPIError.connectionFailed("connect 127.0.0.1:\(port) errno \(err)")
        }
        return fd
    }

    private func connectUnixSocket(path: String, timeoutSec: Int) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TailscaleAPIError.connectionFailed("unix socket errno \(errno)") }
        configureStreamSocket(fd, timeoutSec: timeoutSec)

        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else {
            Darwin.close(fd)
            throw TailscaleAPIError.connectionFailed("unix socket path too long")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            for i in 0..<pathBytes.count {
                dst[i] = pathBytes[i]
            }
            dst[pathBytes.count] = 0
        }

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if res != 0 {
            let err = errno
            Darwin.close(fd)
            throw TailscaleAPIError.connectionFailed("connect \(path) errno \(err)")
        }
        return fd
    }

    private func sendAll(fd: Int32, data: Data) throws {
        var sent = 0
        let total = data.count
        while sent < total {
            let n = data.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress!.advanced(by: sent), total - sent)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw TailscaleAPIError.connectionFailed("write errno \(errno)")
            }
            if n == 0 {
                throw TailscaleAPIError.connectionFailed("write returned 0")
            }
            sent += n
        }
    }

    private func readHTTPResponseBody(fd: Int32) throws -> Data {
        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        let maxBytes = 8 * 1024 * 1024 // 8 MiB safety ceiling
        while true {
            let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 {
                if errno == EINTR { continue }
                throw TailscaleAPIError.connectionFailed("read errno \(errno)")
            }
            if n == 0 { break }
            if raw.count + n > maxBytes {
                throw TailscaleAPIError.decodeFailed("HTTP response exceeded 8 MiB limit")
            }
            raw.append(contentsOf: buf[0..<n])
        }

        guard let split = raw.range(of: Data("\r\n\r\n".utf8)) else {
            throw TailscaleAPIError.decodeFailed("missing HTTP header terminator")
        }
        let headerStr = String(data: raw[..<split.lowerBound], encoding: .utf8) ?? ""
        let statusCode = Self.extractStatusCode(headerStr) ?? 0
        guard statusCode == 200 else {
            throw TailscaleAPIError.httpError(statusCode)
        }

        let body = Data(raw[split.upperBound...])
        if Self.hasChunkedTransferEncoding(headerStr) {
            return try Self.decodeChunkedBody(body)
        }
        return body
    }

    static func hasChunkedTransferEncoding(_ headerStr: String) -> Bool {
        for line in headerStr.split(separator: "\r\n").dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            if name == "transfer-encoding" {
                let vals = line[line.index(after: colon)...]
                    .lowercased()
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                if vals.contains("chunked") { return true }
            }
        }
        return false
    }

    static func extractStatusCode(_ headerStr: String) -> Int? {
        guard let firstLine = headerStr.split(separator: "\r\n").first else { return nil }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        return Int(parts[1])
    }

    /// Overflow-safe, strict RFC 9112 chunked transfer decoder (requires terminating 0-chunk).
    public static func decodeChunkedBody(_ data: Data) throws -> Data {
        var out = Data()
        var idx = data.startIndex
        let crlf = Data("\r\n".utf8)
        var sawTerminator = false

        while idx < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: idx..<data.endIndex) else {
                throw TailscaleAPIError.decodeFailed("missing CRLF in chunk size line")
            }
            let sizeLine = String(data: data[idx..<lineEnd.lowerBound], encoding: .ascii)?
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard !sizeLine.isEmpty,
                  sizeLine.count <= 16,
                  sizeLine.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                  let chunkLenU64 = UInt64(sizeLine, radix: 16) else {
                throw TailscaleAPIError.decodeFailed("invalid chunk size: \(sizeLine)")
            }

            idx = lineEnd.upperBound
            if chunkLenU64 == 0 {
                sawTerminator = true
                break
            }

            let remaining = UInt64(data.endIndex - idx)
            // Require chunk bytes + trailing CRLF (2 bytes) without arithmetic overflow.
            guard chunkLenU64 <= remaining, (remaining - chunkLenU64) >= 2 else {
                throw TailscaleAPIError.decodeFailed("truncated chunked body")
            }
            let chunkLen = Int(chunkLenU64)
            out.append(data[idx..<(idx + chunkLen)])
            idx += chunkLen
            guard data[idx] == 0x0D && data[idx + 1] == 0x0A else {
                throw TailscaleAPIError.decodeFailed("missing CRLF after chunk payload")
            }
            idx += 2
        }

        guard sawTerminator else {
            throw TailscaleAPIError.decodeFailed("premature EOF before terminating 0 chunk")
        }
        return out
    }

    // MARK: - Verified MAS CLI Fallback (With 5s Timeout)

    private func verifyTailscaleBinarySignature(path: String) throws {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == 0 else {
            throw TailscaleAPIError.codeSignatureInvalid("binary missing or not root-owned regular file")
        }

        let url = URL(fileURLWithPath: path) as CFURL
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url, [], &staticCode) == errSecSuccess, let code = staticCode else {
            throw TailscaleAPIError.codeSignatureInvalid("SecStaticCodeCreateWithPath failed")
        }

        let reqStr = "anchor apple generic and certificate leaf[subject.OU] = \"\(TwinTailedConstants.tailscaleTeamID)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(reqStr as CFString, [], &requirement) == errSecSuccess, let req = requirement else {
            throw TailscaleAPIError.codeSignatureInvalid("SecRequirementCreateWithString failed")
        }

        let status = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), req)
        guard status == errSecSuccess else {
            throw TailscaleAPIError.codeSignatureInvalid("OSStatus \(status)")
        }
    }

    private func runVerifiedCLI(path: String, args: [String], timeoutSec: TimeInterval) throws -> Data {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice

        try proc.run()

        let sem = DispatchSemaphore(value: 0)
        final class DataBox: @unchecked Sendable { var data = Data() }
        let box = DataBox()
        DispatchQueue.global(qos: .userInitiated).async {
            box.data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            sem.signal()
        }

        if sem.wait(timeout: .now() + timeoutSec) == .timedOut {
            proc.terminate()
            throw TailscaleAPIError.connectionFailed("Tailscale CLI timed out after \(timeoutSec)s")
        }
        guard proc.terminationStatus == 0 else {
            throw TailscaleAPIError.connectionFailed("Tailscale CLI exited \(proc.terminationStatus)")
        }
        return box.data
    }

    // MARK: - JSON Parsing (Pure & Unit-Testable)

    public static func parseSnapshot(statusJSON: Data, prefsJSON: Data?, now: Date = Date()) throws -> TailscaleSnapshot {
        guard let root = try JSONSerialization.jsonObject(with: statusJSON) as? [String: Any] else {
            throw TailscaleAPIError.decodeFailed("status JSON root is not an object")
        }

        let backendState = (root["BackendState"] as? String) ?? "Unknown"
        let currentTailnet = root["CurrentTailnet"] as? [String: Any]
        let magicDNSEnabled = (currentTailnet?["MagicDNSEnabled"] as? Bool) ?? false

        let suffixCandidates = [
            root["MagicDNSSuffix"] as? String,
            currentTailnet?["MagicDNSSuffix"] as? String
        ]
        let validatedSuffix = suffixCandidates
            .compactMap { $0.flatMap(InputValidators.normalizeAndValidateTailnetSuffix) }
            .first

        let selfNode = (root["Self"] as? [String: Any]).flatMap { parseNode($0, isSelf: true) }

        var peers: [TailscaleNodeRecord] = []
        if let peerMap = root["Peer"] as? [String: [String: Any]] {
            for peerObj in peerMap.values {
                if let rec = parseNode(peerObj, isSelf: false) {
                    peers.append(rec)
                }
            }
            peers.sort { $0.fqdn < $1.fqdn }
        }

        var extraRecords: [TailscaleNodeRecord] = []
        if let extras = root["ExtraRecords"] as? [[String: Any]] {
            var groupedV4: [String: [IPv4Address]] = [:]
            var groupedV6: [String: [IPv6Address]] = [:]
            for item in extras {
                guard let rawName = item["Name"] as? String,
                      let fqdn = InputValidators.normalizeFQDN(rawName),
                      let val = item["Value"] as? String else { continue }
                let typ = (item["Type"] as? String)?.uppercased() ?? ""
                if typ == "A" || (typ.isEmpty && IPv4Address(string: val) != nil),
                   let ip4 = IPv4Address(string: val) {
                    groupedV4[fqdn, default: []].append(ip4)
                } else if typ == "AAAA" || (typ.isEmpty && IPv6Address(string: val) != nil),
                          let ip6 = IPv6Address(string: val) {
                    groupedV6[fqdn, default: []].append(ip6)
                }
            }
            let allExtraNames = Set(groupedV4.keys).union(groupedV6.keys).sorted()
            for fqdn in allExtraNames {
                extraRecords.append(TailscaleNodeRecord(
                    fqdn: fqdn,
                    ipv4: groupedV4[fqdn] ?? [],
                    ipv6: groupedV6[fqdn] ?? [],
                    isSelf: false,
                    isOnline: true
                ))
            }
        }

        var corpDNS: Bool? = nil
        if let prefsJSON,
           let prefs = try? JSONSerialization.jsonObject(with: prefsJSON) as? [String: Any] {
            corpDNS = prefs["CorpDNS"] as? Bool
        }

        return TailscaleSnapshot(
            backendState: backendState,
            magicDNSEnabled: magicDNSEnabled,
            magicDNSSuffix: validatedSuffix,
            corpDNS: corpDNS,
            selfNode: selfNode,
            peers: peers,
            extraRecords: extraRecords,
            capturedAt: now
        )
    }

    private static func parseNode(_ dict: [String: Any], isSelf: Bool) -> TailscaleNodeRecord? {
        guard let rawDNS = dict["DNSName"] as? String,
              let fqdn = InputValidators.normalizeFQDN(rawDNS),
              let rawIPs = dict["TailscaleIPs"] as? [String],
              !rawIPs.isEmpty else {
            return nil
        }

        var v4: [IPv4Address] = []
        var v6: [IPv6Address] = []
        for s in rawIPs {
            if let ip4 = IPv4Address(string: s) {
                v4.append(ip4)
            } else if let ip6 = IPv6Address(string: s) {
                v6.append(ip6)
            }
        }
        guard !v4.isEmpty || !v6.isEmpty else { return nil }
        let online = (dict["Online"] as? Bool) ?? isSelf
        return TailscaleNodeRecord(fqdn: fqdn, ipv4: v4, ipv6: v6, isSelf: isSelf, isOnline: online)
    }
}
