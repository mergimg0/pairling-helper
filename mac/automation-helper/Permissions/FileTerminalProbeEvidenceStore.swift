import Darwin
import Foundation

final class FileTerminalProbeEvidenceStore: @unchecked Sendable, TerminalProbeEvidenceStoring {
    private struct FileFingerprint: Equatable {
        let inode: UInt64
        let size: off_t
        let mtimeSec: Int
        let mtimeNsec: Int
    }

    private let root: URL
    private let fileManager: FileManager
    private let fileURL: URL
    private let lock = NSLock()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private var cachedFingerprint: FileFingerprint?
    private var cachedEvidence: TerminalProbeEvidence?

    init(root: URL, fileManager: FileManager = .default) {
        self.root = root.standardizedFileURL
        self.fileManager = fileManager
        fileURL = root.appendingPathComponent("last-terminal-probe.json", isDirectory: false)
    }

    func latest() -> TerminalProbeEvidence? {
        guard isSecureRoot(), let fingerprint = secureRegularFileFingerprint(fileURL) else {
            lock.lock()
            cachedFingerprint = nil
            cachedEvidence = nil
            lock.unlock()
            return nil
        }
        lock.lock()
        if cachedFingerprint == fingerprint, let cached = cachedEvidence {
            lock.unlock()
            return cached
        }
        lock.unlock()

        guard let data = try? Data(contentsOf: fileURL) else {
            return nil
        }
        lock.lock()
        let decoded = try? decoder.decode(TerminalProbeEvidence.self, from: data)
        if let decoded {
            cachedFingerprint = fingerprint
            cachedEvidence = decoded
        } else {
            cachedFingerprint = nil
            cachedEvidence = nil
        }
        lock.unlock()
        return decoded
    }

    func save(_ evidence: TerminalProbeEvidence) throws {
        guard isSecureRoot() else {
            throw AutomationValidationError(code: .helperUnavailable)
        }
        lock.lock()
        let data: Data
        do {
            data = try encoder.encode(evidence)
        } catch {
            lock.unlock()
            throw error
        }
        lock.unlock()

        let temporaryURL = root.appendingPathComponent(".last-terminal-probe-\(UUID().uuidString)")
        do {
            try data.write(to: temporaryURL, options: .withoutOverwriting)
            guard chmod(temporaryURL.path, 0o600) == 0 else {
                throw AutomationValidationError(code: .internalError)
            }
            if fileManager.fileExists(atPath: fileURL.path) {
                _ = try fileManager.replaceItemAt(fileURL, withItemAt: temporaryURL)
            } else {
                try fileManager.moveItem(at: temporaryURL, to: fileURL)
            }
            guard let fingerprint = secureRegularFileFingerprint(fileURL) else {
                throw AutomationValidationError(code: .internalError)
            }
            lock.lock()
            cachedFingerprint = fingerprint
            cachedEvidence = evidence
            lock.unlock()
        } catch {
            try? fileManager.removeItem(at: temporaryURL)
            throw error
        }
    }

    private func isSecureRoot() -> Bool {
        var status = stat()
        guard lstat(root.path, &status) == 0,
              (status.st_mode & S_IFMT) == S_IFDIR,
              status.st_uid == getuid(),
              (status.st_mode & 0o077) == 0
        else {
            return false
        }
        return true
    }

    private func secureRegularFileFingerprint(_ url: URL) -> FileFingerprint? {
        var status = stat()
        guard lstat(url.path, &status) == 0,
              (status.st_mode & S_IFMT) == S_IFREG,
              status.st_uid == getuid(),
              (status.st_mode & 0o077) == 0
        else {
            return nil
        }
        return FileFingerprint(
            inode: status.st_ino,
            size: status.st_size,
            mtimeSec: status.st_mtimespec.tv_sec,
            mtimeNsec: status.st_mtimespec.tv_nsec
        )
    }
}
