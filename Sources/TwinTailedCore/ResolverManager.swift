import Darwin
import Foundation

public enum ResolverManagerError: Error, LocalizedError, Sendable {
    case invalidSuffix(String)
    case unmanagedFileExists(String)

    public var errorDescription: String? {
        switch self {
        case .invalidSuffix(let s):
            return "Refused invalid Tailnet suffix for /etc/resolver: '\(s)'"
        case .unmanagedFileExists(let path):
            return "Refused to overwrite unmanaged resolver file at \(path) (missing '\(TwinTailedConstants.resolverMarker)'). Remove it manually or re-run with --force."
        }
    }
}

public struct ResolverFileInfo: Hashable, Sendable {
    public let name: String
    public let path: String
    public let isManaged: Bool
    public let content: String
}

/// Manages /etc/resolver/<tailnet>.ts.net safely:
/// - Validates tailnet suffix strictly before path construction (no traversal)
/// - Stages temp files in stateDir (never leaves .tmp inside /etc/resolver for configd to parse)
/// - Refuses to overwrite or delete unmanaged files without explicit --force (+ backup)
public final class ResolverManager: Sendable {
    public let resolverDir: String
    public let stagingDir: String
    public let requireRoot: Bool

    public init(
        resolverDir: String = TwinTailedConstants.resolverDirPath,
        stagingDir: String = TwinTailedConstants.stateDirPath,
        requireRoot: Bool = true
    ) {
        self.resolverDir = resolverDir
        self.stagingDir = stagingDir
        self.requireRoot = requireRoot
    }

    public static func renderContent(suffix: String, port: UInt16) -> String {
        """
        \(TwinTailedConstants.resolverMarker)
        domain \(suffix)
        nameserver 127.0.0.1
        port \(port)
        timeout 2
        """ + "\n"
    }

    public func resolverPath(for rawSuffix: String) throws -> (suffix: String, path: String) {
        guard let suffix = InputValidators.normalizeAndValidateTailnetSuffix(rawSuffix) else {
            throw ResolverManagerError.invalidSuffix(rawSuffix)
        }
        let path = (resolverDir as NSString).appendingPathComponent(suffix)
        return (suffix, path)
    }

    /// Writes or updates `/etc/resolver/<suffix>` atomically.
    /// If an unmanaged file exists and `force == false`, throws `.unmanagedFileExists`.
    /// If `force == true`, backs up the unmanaged file to `stagingDir` before replacing.
    public func ensureManagedResolver(suffix rawSuffix: String, port: UInt16, force: Bool = false) throws {
        let (suffix, path) = try resolverPath(for: rawSuffix)
        try SecureFileOps.ensureDirectory(resolverDir, mode: 0o755, requireRoot: requireRoot)

        let desired = Self.renderContent(suffix: suffix, port: port)
        if let existingData = try SecureFileOps.readRegularFile(path) {
            let existingText = String(data: existingData, encoding: .utf8) ?? ""
            if existingText == desired {
                return // Already exact match; avoid unnecessary configd churn.
            }
            if !Self.hasManagedMarker(existingText) {
                guard force else {
                    throw ResolverManagerError.unmanagedFileExists(path)
                }
                let ts = Int(Date().timeIntervalSince1970)
                let backupPath = (stagingDir as NSString).appendingPathComponent("backup-resolver-\(suffix)-\(ts)")
                try SecureFileOps.atomicWrite(
                    data: existingData,
                    to: backupPath,
                    stagingDir: stagingDir,
                    mode: 0o600,
                    requireRoot: requireRoot
                )
            }
        }

        try SecureFileOps.atomicWrite(
            data: Data(desired.utf8),
            to: path,
            stagingDir: stagingDir,
            mode: 0o644,
            requireRoot: requireRoot
        )
    }

    /// Removes `/etc/resolver/<suffix>` ONLY if it carries TwinTailed's managed marker.
    @discardableResult
    public func removeManagedResolver(suffix rawSuffix: String) throws -> Bool {
        let (_, path) = try resolverPath(for: rawSuffix)
        guard let existingData = try SecureFileOps.readRegularFile(path) else {
            return false
        }
        let existingText = String(data: existingData, encoding: .utf8) ?? ""
        guard Self.hasManagedMarker(existingText) else {
            return false // Never delete an unmanaged user file.
        }
        try SecureFileOps.unlinkRegularFile(path, requireRoot: requireRoot)
        return true
    }

    /// Removes all TwinTailed-managed files in `/etc/resolver/` (used during uninstall).
    @discardableResult
    public func removeAllManagedResolvers() throws -> [String] {
        var removed: [String] = []
        for entry in inspectResolverFiles() where entry.isManaged {
            try SecureFileOps.unlinkRegularFile(entry.path, requireRoot: requireRoot)
            removed.append(entry.name)
        }
        return removed
    }

    /// Inspects regular files inside `/etc/resolver/` (non-root readable).
    public func inspectResolverFiles() -> [ResolverFileInfo] {
        let canonicalDir = SecureFileOps.canonicalizeSystemRoot(resolverDir)
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: canonicalDir) else {
            return []
        }
        var results: [ResolverFileInfo] = []
        for name in entries.sorted() where !name.hasPrefix(".") {
            let full = (canonicalDir as NSString).appendingPathComponent(name)
            guard let data = try? SecureFileOps.readRegularFile(full),
                  let text = String(data: data, encoding: .utf8) else { continue }
            results.append(ResolverFileInfo(
                name: name,
                path: full,
                isManaged: Self.hasManagedMarker(text),
                content: text
            ))
        }
        return results
    }

    public static func hasManagedMarker(_ content: String) -> Bool {
        content.split(separator: "\n", maxSplits: 3, omittingEmptySubsequences: false)
            .first?
            .trimmingCharacters(in: .whitespacesAndNewlines) == TwinTailedConstants.resolverMarker
    }
}
