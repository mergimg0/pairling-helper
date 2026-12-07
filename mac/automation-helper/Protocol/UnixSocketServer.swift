import Darwin
import Foundation
import Security

struct AutomationPeerIdentityVerifier: @unchecked Sendable {
    static let requirementText = """
    identifier "dev.pairling.python" and anchor apple generic and \
    certificate leaf[subject.OU] = "965AVD34A3" and \
    certificate leaf[field.1.2.840.113635.100.6.1.13] exists
    """

    private let requirement: SecRequirement?

    init() {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(
            Self.requirementText as CFString,
            SecCSFlags(),
            &requirement
        ) == errSecSuccess else {
            self.requirement = nil
            return
        }
        self.requirement = requirement
    }

    func accepts(connection: Int32) -> Bool {
        guard let requirement else { return false }
        var token = audit_token_t()
        var tokenLength = socklen_t(MemoryLayout<audit_token_t>.size)
        let tokenStatus = withUnsafeMutablePointer(to: &token) { pointer in
            getsockopt(connection, SOL_LOCAL, LOCAL_PEERTOKEN, pointer, &tokenLength)
        }
        guard tokenStatus == 0,
              tokenLength == MemoryLayout<audit_token_t>.size else {
            return false
        }

        let tokenData = withUnsafeBytes(of: token) { Data($0) }
        let attributes = [kSecGuestAttributeAudit: tokenData] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(
            nil,
            attributes,
            SecCSFlags(),
            &code
        ) == errSecSuccess,
              let code else {
            return false
        }
        return SecCodeCheckValidity(code, SecCSFlags(), requirement) == errSecSuccess
    }
}

private enum UnixSocketServerError: Error {
    case invalidRoot
    case invalidSocketPath
    case socketCreationFailed
    case socketBindFailed
    case socketListenFailed
}

enum AutomationRequestLane: Equatable, Sendable {
    case fastStatus
    case screenList
    case screenManage
    case terminalTTY(String)
    case terminalSerial

    /// Fast byte-level lane classifier that avoids a second full JSON parse on the socket thread.
    /// Unknown or escaped payloads safely fall back to `.terminalSerial`.
    static func classify(_ data: Data) -> AutomationRequestLane {
        guard let operation = extractUnescapedStringField("operation", from: data) else {
            return .terminalSerial
        }
        switch operation {
        case "status":
            return .fastStatus
        case "listScreenSources":
            return .screenList
        case "manageScreenSession":
            return .screenManage
        case "readTerminalTab", "inspectTerminalTab", "sendTerminalText",
             "typeTerminalSegments", "sendSpecialKey":
            if let tty = extractUnescapedStringField("tty", from: data), !tty.isEmpty {
                return .terminalTTY(tty)
            }
            return .terminalSerial
        default:
            return .terminalSerial
        }
    }

    private static func extractUnescapedStringField(_ field: String, from data: Data) -> String? {
        let needle = Array("\"\(field)\"".utf8)
        let count = data.count
        guard count > needle.count + 4 else { return nil }
        return data.withUnsafeBytes { rawBuf -> String? in
            guard let bytes = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
            var index = 0
            let limit = count - needle.count
            while index <= limit {
                if bytes[index] == 0x22 { // '"'
                    var matched = true
                    for offset in 0..<needle.count where bytes[index + offset] != needle[offset] {
                        matched = false
                        break
                    }
                    if matched {
                        var cursor = index + needle.count
                        while cursor < count, isJSONWhitespace(bytes[cursor]) {
                            cursor += 1
                        }
                        if cursor < count, bytes[cursor] == 0x3A { // ':'
                            cursor += 1
                            while cursor < count, isJSONWhitespace(bytes[cursor]) {
                                cursor += 1
                            }
                            if cursor < count, bytes[cursor] == 0x22 { // '"'
                                let valueStart = cursor + 1
                                var valueEnd = valueStart
                                while valueEnd < count {
                                    let b = bytes[valueEnd]
                                    if b == 0x5C { // '\\' escaped string; fall back conservatively
                                        return nil
                                    }
                                    if b == 0x22 {
                                        let slice = UnsafeBufferPointer(
                                            start: bytes.advanced(by: valueStart),
                                            count: valueEnd - valueStart
                                        )
                                        return String(bytes: slice, encoding: .utf8)
                                    }
                                    valueEnd += 1
                                }
                                return nil
                            }
                        }
                    }
                    // Skip over the rest of this quoted string to avoid matching inside string values.
                    index += 1
                    while index < count {
                        let b = bytes[index]
                        if b == 0x5C {
                            index += 2
                            continue
                        }
                        if b == 0x22 {
                            break
                        }
                        index += 1
                    }
                }
                index += 1
            }
            return nil
        }
    }

    private static func isJSONWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }
}

final class UnixSocketServer: @unchecked Sendable {
    typealias RequestHandler = (Data, uid_t) -> AutomationResponse
    typealias PeerIdentityVerifier = (Int32) -> Bool
    typealias LaneClassifier = (Data) -> AutomationRequestLane

    private let root: URL
    private let socketURL: URL
    private let ownerUID: uid_t
    private let handler: RequestHandler
    private let peerIdentityVerifier: PeerIdentityVerifier
    private let laneClassifier: LaneClassifier
    private let acceptQueue = DispatchQueue(label: "dev.pairling.automation.accept")
    private let ioQueue = DispatchQueue(
        label: "dev.pairling.automation.io",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let statusQueue = DispatchQueue(
        label: "dev.pairling.automation.status",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let screenListQueue = DispatchQueue(
        label: "dev.pairling.automation.screen-list",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let screenManageQueue = DispatchQueue(
        label: "dev.pairling.automation.screen-manage",
        qos: .userInitiated
    )
    private let requestQueue = DispatchQueue(label: "dev.pairling.automation.request", qos: .userInitiated)
    private let ttyQueuesLock = NSLock()
    private var ttyQueues: [String: DispatchQueue] = [:]
    private let stateLock = NSLock()
    private var listener: Int32 = -1
    private var acceptSource: DispatchSourceRead?

    init(
        root: URL,
        ownerUID: uid_t = getuid(),
        peerIdentityVerifier: PeerIdentityVerifier? = nil,
        laneClassifier: @escaping LaneClassifier = AutomationRequestLane.classify,
        handler: @escaping RequestHandler
    ) {
        self.root = root.standardizedFileURL
        socketURL = root.appendingPathComponent("automation.sock", isDirectory: false)
        self.ownerUID = ownerUID
        self.peerIdentityVerifier = peerIdentityVerifier
            ?? AutomationPeerIdentityVerifier().accepts
        self.laneClassifier = laneClassifier
        self.handler = handler
    }

    func start() throws {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard listener == -1 else { return }

        try prepareRoot()
        try removeExistingSocketIfOwned()

        let previousMask = umask(0o077)
        defer { _ = umask(previousMask) }

        let fileDescriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fileDescriptor >= 0 else {
            throw UnixSocketServerError.socketCreationFailed
        }

        do {
            try configureListener(fileDescriptor: fileDescriptor)
            try bind(fileDescriptor: fileDescriptor)
            guard listen(fileDescriptor, SOMAXCONN) == 0 else {
                throw UnixSocketServerError.socketListenFailed
            }
            guard chmod(socketURL.path, 0o600) == 0, try isOwnedSocket(at: socketURL) else {
                throw UnixSocketServerError.invalidSocketPath
            }
        } catch {
            _ = close(fileDescriptor)
            try? removeExistingSocketIfOwned()
            throw error
        }

        listener = fileDescriptor
        let source = DispatchSource.makeReadSource(fileDescriptor: fileDescriptor, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPendingConnections()
        }
        source.setCancelHandler {
            _ = close(fileDescriptor)
        }
        acceptSource = source
        source.resume()
    }

    func stop() {
        stateLock.lock()
        let source = acceptSource
        acceptSource = nil
        let fileDescriptor = listener
        listener = -1
        stateLock.unlock()

        if let source {
            source.cancel()
        } else if fileDescriptor >= 0 {
            _ = close(fileDescriptor)
        }
        try? removeExistingSocketIfOwned()
    }

    deinit {
        stop()
    }

    private func prepareRoot() throws {
        if let metadata = try lstat(at: root) {
            guard (metadata.st_mode & S_IFMT) == S_IFDIR,
                  metadata.st_uid == ownerUID
            else {
                throw UnixSocketServerError.invalidRoot
            }
        } else {
            try FileManager.default.createDirectory(
                at: root,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
        }
        guard chmod(root.path, 0o700) == 0, try isOwnedDirectory(at: root) else {
            throw UnixSocketServerError.invalidRoot
        }
    }

    private func configureListener(fileDescriptor: Int32) throws {
        var noSignalPipe: Int32 = 1
        guard setsockopt(
            fileDescriptor,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSignalPipe,
            socklen_t(MemoryLayout<Int32>.size)
        ) == 0 else {
            throw UnixSocketServerError.socketCreationFailed
        }

        let flags = fcntl(fileDescriptor, F_GETFL, 0)
        guard flags >= 0, fcntl(fileDescriptor, F_SETFL, flags | O_NONBLOCK) == 0 else {
            throw UnixSocketServerError.socketCreationFailed
        }
    }

    private func configureClientConnection(_ connection: Int32) {
        // Accepted sockets on macOS can inherit O_NONBLOCK from the listening descriptor.
        let flags = fcntl(connection, F_GETFL, 0)
        if flags >= 0 && (flags & O_NONBLOCK) != 0 {
            _ = fcntl(connection, F_SETFL, flags & ~O_NONBLOCK)
        }
        var noSignalPipe: Int32 = 1
        _ = setsockopt(
            connection,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSignalPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        _ = withUnsafePointer(to: &timeout) {
            setsockopt(
                connection,
                SOL_SOCKET,
                SO_RCVTIMEO,
                $0,
                socklen_t(MemoryLayout<timeval>.size)
            )
        }
    }

    private func bind(fileDescriptor: Int32) throws {
        let pathBytes = Array(socketURL.path.utf8)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        guard pathBytes.count + 1 <= MemoryLayout.size(ofValue: address.sun_path) else {
            throw UnixSocketServerError.invalidSocketPath
        }

        withUnsafeMutableBytes(of: &address.sun_path) { destination in
            destination.initializeMemory(as: CChar.self, repeating: 0)
            pathBytes.withUnsafeBufferPointer { source in
                destination.baseAddress?.copyMemory(
                    from: source.baseAddress!,
                    byteCount: source.count
                )
            }
        }

        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fileDescriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else {
            throw UnixSocketServerError.socketBindFailed
        }
    }

    private func acceptPendingConnections() {
        while true {
            stateLock.lock()
            let fileDescriptor = listener
            stateLock.unlock()
            guard fileDescriptor >= 0 else { return }

            let connection = accept(fileDescriptor, nil, nil)
            if connection < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK { return }
                return
            }

            configureClientConnection(connection)

            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(connection, &peerUID, &peerGID) == 0 else {
                _ = close(connection)
                continue
            }
            let connectedPeerUID = peerUID

            ioQueue.async { [weak self] in
                self?.handle(connection: connection, peerUID: connectedPeerUID)
            }
        }
    }

    private func handle(connection: Int32, peerUID: uid_t) {
        defer { _ = close(connection) }
        guard peerUID == ownerUID,
              peerIdentityVerifier(connection) else { return }
        var readBuffer = [UInt8](repeating: 0, count: 4096)
        var requestBuffer = Data()
        requestBuffer.reserveCapacity(4096)
        let responseEncoder = JSONEncoder()

        while let request = readOneRequest(from: connection, scratch: &readBuffer, accumulator: &requestBuffer) {
            let response = dispatchOnLane(for: request) {
                handler(request, peerUID)
            }
            guard var encoded = try? responseEncoder.encode(response) else { return }
            encoded.append(0x0A)
            if !write(encoded, to: connection) { return }
        }
    }

    private func dispatchOnLane(
        for request: Data,
        _ work: () -> AutomationResponse
    ) -> AutomationResponse {
        switch laneClassifier(request) {
        case .fastStatus:
            return statusQueue.sync(execute: work)
        case .screenList:
            return screenListQueue.sync(execute: work)
        case .screenManage:
            return screenManageQueue.sync(execute: work)
        case .terminalTTY(let tty):
            return queue(forTTY: tty).sync(execute: work)
        case .terminalSerial:
            return requestQueue.sync(execute: work)
        }
    }

    private func queue(forTTY tty: String) -> DispatchQueue {
        ttyQueuesLock.lock()
        defer { ttyQueuesLock.unlock() }
        if let existing = ttyQueues[tty] {
            return existing
        }
        if ttyQueues.count >= 64 {
            ttyQueues.removeAll()
        }
        let created = DispatchQueue(label: "dev.pairling.automation.tty.\(tty)", qos: .userInitiated)
        ttyQueues[tty] = created
        return created
    }

    private func readOneRequest(
        from connection: Int32,
        scratch buffer: inout [UInt8],
        accumulator request: inout Data
    ) -> Data? {
        let previousSize = request.count
        if previousSize > 64 * 1024 {
            request = Data()
            request.reserveCapacity(4096)
        } else {
            request.removeAll(keepingCapacity: true)
        }

        while request.count <= PairlingAutomationConstants.maximumRequestBytes {
            let received = buffer.withUnsafeMutableBytes { bytes in
                recv(connection, bytes.baseAddress, bytes.count, 0)
            }
            if received == 0 { return nil }
            if received < 0 {
                if errno == EINTR { continue }
                return nil
            }

            let previousCount = request.count
            request.append(contentsOf: buffer.prefix(received))
            guard request.count <= PairlingAutomationConstants.maximumRequestBytes else { return nil }
            let searchStart = request.index(request.startIndex, offsetBy: previousCount)
            guard let lineEnd = request[searchStart..<request.endIndex].firstIndex(of: 0x0A) else {
                continue
            }
            guard lineEnd == request.index(before: request.endIndex) else { return nil }
            return Data(request[..<lineEnd])
        }
        return nil
    }

    @discardableResult
    private func write(_ data: Data, to connection: Int32) -> Bool {
        var offset = 0
        while offset < data.count {
            let written = data.withUnsafeBytes { bytes in
                send(
                    connection,
                    bytes.baseAddress!.advanced(by: offset),
                    data.count - offset,
                    0
                )
            }
            if written < 0 {
                if errno == EINTR { continue }
                return false
            }
            if written == 0 { return false }
            offset += written
        }
        return true
    }

    private func removeExistingSocketIfOwned() throws {
        guard let metadata = try lstat(at: socketURL) else { return }
        guard (metadata.st_mode & S_IFMT) == S_IFSOCK,
              metadata.st_uid == ownerUID
        else {
            throw UnixSocketServerError.invalidSocketPath
        }
        guard unlink(socketURL.path) == 0 else {
            throw UnixSocketServerError.invalidSocketPath
        }
    }

    private func isOwnedSocket(at url: URL) throws -> Bool {
        guard let metadata = try lstat(at: url) else { return false }
        return (metadata.st_mode & S_IFMT) == S_IFSOCK
            && metadata.st_uid == ownerUID
            && (metadata.st_mode & 0o777) == 0o600
    }

    private func isOwnedDirectory(at url: URL) throws -> Bool {
        guard let metadata = try lstat(at: url) else { return false }
        return (metadata.st_mode & S_IFMT) == S_IFDIR
            && metadata.st_uid == ownerUID
            && (metadata.st_mode & 0o777) == 0o700
    }

    private func lstat(at url: URL) throws -> stat? {
        var metadata = stat()
        let result = url.path.withCString { Darwin.lstat($0, &metadata) }
        if result == 0 {
            return metadata
        }
        if errno == ENOENT {
            return nil
        }
        throw UnixSocketServerError.invalidSocketPath
    }
}
