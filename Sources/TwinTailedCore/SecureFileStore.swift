import Darwin
import Foundation

public enum FileSecurityError: Error, LocalizedError, Sendable {
    case relativePath(String)
    case forbiddenPrefix(String)
    case symlinkDetected(String)
    case insecureOwnership(String, uid_t)
    case insecurePermissions(String, UInt16)
    case notADirectory(String)
    case notARegularFile(String)
    case fileTooLarge(String, Int)
    case ioFailed(String, Int32)

    public var errorDescription: String? {
        switch self {
        case .relativePath(let p): return "Refused non-absolute path: \(p)"
        case .forbiddenPrefix(let p): return "Refused forbidden user-writable install prefix: \(p)"
        case .symlinkDetected(let p): return "Refused symlink at security-sensitive path: \(p)"
        case .insecureOwnership(let p, let uid): return "Refused non-root owner (uid=\(uid)) at \(p)"
        case .insecurePermissions(let p, let mode): return "Refused group/world-writable permissions (0\(String(mode, radix: 8))) at \(p)"
        case .notADirectory(let p): return "Expected directory at \(p)"
        case .notARegularFile(let p): return "Expected regular file at \(p)"
        case .fileTooLarge(let p, let maxBytes): return "Refused oversized file (> \(maxBytes) bytes) at \(p)"
        case .ioFailed(let op, let err): return "\(op) failed: errno \(err) (\(String(cString: strerror(err))))"
        }
    }
}

/// Fail-closed root hierarchy checks and TOCTOU-safe atomic file operations (O_NOFOLLOW / O_EXCL / renameat).
public enum SecureFileOps {
    /// Canonicalizes Apple's SIP-sealed /etc -> /private/etc and /var -> /private/var symlinks
    /// without resolving untrusted user symlinks.
    public static func canonicalizeSystemRoot(_ path: String) -> String {
        if path == "/etc" || path.hasPrefix("/etc/") {
            return "/private" + path
        }
        if path == "/var" || path.hasPrefix("/var/") {
            return "/private" + path
        }
        return path
    }

    /// Rejects user-writable prefixes (/opt/homebrew, Cellar, /Users, ~) and verifies via `lstat`
    /// that every existing component from `/` down to `path` is not a symlink, is root-owned
    /// (when `requireRoot == true`), and is not group/world writable.
    public static func verifySafePathHierarchy(_ rawPath: String, requireRoot: Bool = true) throws {
        guard rawPath.hasPrefix("/") else {
            throw FileSecurityError.relativePath(rawPath)
        }
        guard !rawPath.contains("\0") else {
            throw FileSecurityError.forbiddenPrefix(rawPath)
        }
        let path = canonicalizeSystemRoot(rawPath)

        let forbiddenPrefixes = [
            "/opt/homebrew",
            "/Users",
            "/private/tmp",
            "/tmp"
        ]
        if requireRoot {
            for bad in forbiddenPrefixes where path == bad || path.hasPrefix(bad + "/") {
                throw FileSecurityError.forbiddenPrefix(path)
            }
            if path.contains("/Cellar/") {
                throw FileSecurityError.forbiddenPrefix(path)
            }
        }

        let components = path.split(separator: "/").map(String.init)
        guard !components.contains(".."), !components.contains(".") else {
            throw FileSecurityError.forbiddenPrefix(path)
        }

        var current = ""
        for comp in components {
            current += "/" + comp
            var st = stat()
            if lstat(current, &st) != 0 {
                if errno == ENOENT {
                    break
                }
                throw FileSecurityError.ioFailed("lstat(\(current))", errno)
            }

            let ftype = st.st_mode & S_IFMT
            if ftype == S_IFLNK {
                throw FileSecurityError.symlinkDetected(current)
            }
            if requireRoot && st.st_uid != 0 {
                throw FileSecurityError.insecureOwnership(current, st.st_uid)
            }
            let perms = st.st_mode & 0o777
            if requireRoot && (perms & 0o022) != 0 {
                throw FileSecurityError.insecurePermissions(current, perms)
            }
        }
    }

    /// Creates `dirPath` if missing and verifies via fd-anchored `O_DIRECTORY | O_NOFOLLOW` + `fstat`
    /// that it is a real directory with safe ownership/permissions (zero path-based chmod TOCTOU).
    public static func ensureDirectory(_ rawDirPath: String, mode: mode_t = 0o755, requireRoot: Bool = true) throws {
        let dirPath = canonicalizeSystemRoot(rawDirPath)
        try verifySafePathHierarchy(dirPath, requireRoot: requireRoot)

        var created = false
        if mkdir(dirPath, mode) == 0 {
            created = true
        } else if errno != EEXIST {
            throw FileSecurityError.ioFailed("mkdir(\(dirPath))", errno)
        }

        let dirFD = Darwin.open(dirPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if dirFD < 0 {
            if errno == ELOOP { throw FileSecurityError.symlinkDetected(dirPath) }
            if errno == ENOTDIR { throw FileSecurityError.notADirectory(dirPath) }
            throw FileSecurityError.ioFailed("open(\(dirPath))", errno)
        }
        defer { Darwin.close(dirFD) }

        var st = stat()
        guard fstat(dirFD, &st) == 0 else {
            throw FileSecurityError.ioFailed("fstat(\(dirPath))", errno)
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw FileSecurityError.notADirectory(dirPath)
        }
        if requireRoot {
            guard st.st_uid == 0 else {
                throw FileSecurityError.insecureOwnership(dirPath, st.st_uid)
            }
            if created {
                if fchown(dirFD, 0, 0) != 0 {
                    throw FileSecurityError.ioFailed("fchown(\(dirPath))", errno)
                }
                if fchmod(dirFD, mode) != 0 {
                    throw FileSecurityError.ioFailed("fchmod(\(dirPath))", errno)
                }
            } else if (st.st_mode & 0o022) != 0 {
                throw FileSecurityError.insecurePermissions(dirPath, st.st_mode & 0o777)
            }
        } else if created {
            if fchmod(dirFD, mode) != 0 {
                throw FileSecurityError.ioFailed("fchmod(\(dirPath))", errno)
            }
        }
    }

    /// Atomically writes `data` to `destPath` via fd-anchored `openat`/`renameat` (O_EXCL|O_NOFOLLOW).
    public static func atomicWrite(
        data: Data,
        to rawDestPath: String,
        stagingDir rawStagingDir: String,
        mode: mode_t = 0o644,
        requireRoot: Bool = true
    ) throws {
        let destPath = canonicalizeSystemRoot(rawDestPath)
        let stagingDir = canonicalizeSystemRoot(rawStagingDir)
        let destParent = (destPath as NSString).deletingLastPathComponent
        let destName = (destPath as NSString).lastPathComponent

        try verifySafePathHierarchy(destPath, requireRoot: requireRoot)
        try ensureDirectory(stagingDir, mode: 0o755, requireRoot: requireRoot)

        let stageFD = Darwin.open(stagingDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard stageFD >= 0 else {
            throw FileSecurityError.ioFailed("open(\(stagingDir))", errno)
        }
        defer { Darwin.close(stageFD) }

        let destParentFD = Darwin.open(destParent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard destParentFD >= 0 else {
            throw FileSecurityError.ioFailed("open(\(destParent))", errno)
        }
        defer { Darwin.close(destParentFD) }

        // Verify destination if present is a regular file (never overwrite a symlink).
        var destStat = stat()
        if fstatat(destParentFD, destName, &destStat, AT_SYMLINK_NOFOLLOW) == 0 {
            let ftype = destStat.st_mode & S_IFMT
            if ftype == S_IFLNK { throw FileSecurityError.symlinkDetected(destPath) }
            if ftype != S_IFREG { throw FileSecurityError.notARegularFile(destPath) }
        }

        let tmpName = ".twintailed-\(getpid())-\(UUID().uuidString).tmp"
        let fd = openat(stageFD, tmpName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw FileSecurityError.ioFailed("openat(\(tmpName))", errno)
        }

        var closed = false
        var renamed = false
        defer {
            if !closed { Darwin.close(fd) }
            if !renamed { _ = unlinkat(stageFD, tmpName, 0) }
        }

        var written = 0
        while written < data.count {
            let n = data.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress!.advanced(by: written), data.count - written)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw FileSecurityError.ioFailed("write(\(tmpName))", errno)
            }
            if n == 0 {
                throw FileSecurityError.ioFailed("write(\(tmpName)) returned 0", EIO)
            }
            written += n
        }

        if fchmod(fd, mode) != 0 {
            throw FileSecurityError.ioFailed("fchmod(\(tmpName))", errno)
        }
        if requireRoot {
            _ = fchown(fd, 0, 0)
        }
        _ = fsync(fd)
        Darwin.close(fd)
        closed = true

        if renameat(stageFD, tmpName, destParentFD, destName) != 0 {
            throw FileSecurityError.ioFailed("renameat(\(tmpName) -> \(destPath))", errno)
        }
        renamed = true
    }

    /// Reads a regular file safely via fd-anchored parent directory (`O_DIRECTORY|O_NOFOLLOW`) +
    /// `openat(O_NOFOLLOW)`, failing closed if the file exceeds `maxBytes` (never silently truncating).
    public static func readRegularFile(_ rawPath: String, maxBytes: Int = 1024 * 1024) throws -> Data? {
        let path = canonicalizeSystemRoot(rawPath)
        let parent = (path as NSString).deletingLastPathComponent
        let name = (path as NSString).lastPathComponent

        let parentFD = Darwin.open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if parentFD < 0 {
            if errno == ENOENT { return nil }
            if errno == ELOOP { throw FileSecurityError.symlinkDetected(parent) }
            if errno == ENOTDIR { throw FileSecurityError.notADirectory(parent) }
            throw FileSecurityError.ioFailed("open(\(parent))", errno)
        }
        defer { Darwin.close(parentFD) }

        let fd = openat(parentFD, name, O_RDONLY | O_NOFOLLOW)
        if fd < 0 {
            if errno == ENOENT { return nil }
            if errno == ELOOP { throw FileSecurityError.symlinkDetected(path) }
            throw FileSecurityError.ioFailed("openat(\(path))", errno)
        }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else {
            throw FileSecurityError.ioFailed("fstat(\(path))", errno)
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw FileSecurityError.notARegularFile(path)
        }
        if st.st_size > Int64(maxBytes) {
            throw FileSecurityError.fileTooLarge(path, maxBytes)
        }

        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 {
                if errno == EINTR { continue }
                throw FileSecurityError.ioFailed("read(\(path))", errno)
            }
            if n == 0 { break }
            if out.count + n > maxBytes {
                throw FileSecurityError.fileTooLarge(path, maxBytes)
            }
            out.append(contentsOf: buf[0..<n])
        }
        return out
    }

    /// Unlinks a regular file safely via parent-dir fd + `fstatat(AT_SYMLINK_NOFOLLOW)` + `unlinkat`.
    public static func unlinkRegularFile(_ rawPath: String, requireRoot: Bool = true) throws {
        let path = canonicalizeSystemRoot(rawPath)
        try verifySafePathHierarchy(path, requireRoot: requireRoot)

        let parent = (path as NSString).deletingLastPathComponent
        let name = (path as NSString).lastPathComponent
        let parentFD = Darwin.open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if parentFD < 0 {
            if errno == ENOENT { return }
            throw FileSecurityError.ioFailed("open(\(parent))", errno)
        }
        defer { Darwin.close(parentFD) }

        var st = stat()
        if fstatat(parentFD, name, &st, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return }
            throw FileSecurityError.ioFailed("fstatat(\(path))", errno)
        }
        let ftype = st.st_mode & S_IFMT
        if ftype == S_IFLNK { throw FileSecurityError.symlinkDetected(path) }
        if ftype != S_IFREG { throw FileSecurityError.notARegularFile(path) }

        if unlinkat(parentFD, name, 0) != 0 && errno != ENOENT {
            throw FileSecurityError.ioFailed("unlinkat(\(path))", errno)
        }
    }
}

/// Persists TwinTailed daemon state and configuration in /var/db/twintailed/ (0644 root:wheel
/// so unprivileged `twintailed status` can read state without root).
public final class DaemonFileStore: Sendable {
    public let stateDir: String
    public let stateFilePath: String
    public let configFilePath: String
    public let requireRoot: Bool

    public init(
        stateDir: String = TwinTailedConstants.stateDirPath,
        requireRoot: Bool = true
    ) {
        self.stateDir = stateDir
        self.stateFilePath = (stateDir as NSString).appendingPathComponent("state.json")
        self.configFilePath = (stateDir as NSString).appendingPathComponent("config.json")
        self.requireRoot = requireRoot
    }

    /// Strictly loads state.json: returns `nil` ONLY when the file does not exist; throws on I/O,
    /// oversized file, or JSON corruption so the route daemon never silently forgets route ownership.
    public func loadStateStrict() throws -> DaemonState? {
        guard let data = try SecureFileOps.readRegularFile(stateFilePath) else {
            return nil
        }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return try dec.decode(DaemonState.self, from: data)
    }

    public func loadState() -> DaemonState {
        (try? loadStateStrict()) ?? DaemonState()
    }

    public func saveState(_ state: DaemonState) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        let data = try enc.encode(state)
        try SecureFileOps.atomicWrite(
            data: data,
            to: stateFilePath,
            stagingDir: stateDir,
            mode: 0o644,
            requireRoot: requireRoot
        )
    }

    public func loadConfig() -> DaemonConfig {
        guard let data = try? SecureFileOps.readRegularFile(configFilePath) else {
            return DaemonConfig()
        }
        return (try? JSONDecoder().decode(DaemonConfig.self, from: data)) ?? DaemonConfig()
    }

    public func saveConfig(_ config: DaemonConfig) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try enc.encode(config)
        try SecureFileOps.atomicWrite(
            data: data,
            to: configFilePath,
            stagingDir: stateDir,
            mode: 0o644,
            requireRoot: requireRoot
        )
    }
}
