import Darwin
import Foundation
import Security

struct ScreenMediaPeerIdentityVerifier: @unchecked Sendable {
    static let requirementText = """
    (identifier "dev.pairling.connectd" or identifier "dev.pairling.python") and \
    anchor apple generic and \
    certificate leaf[subject.OU] = "965AVD34A3" and \
    certificate leaf[field.1.2.840.113635.100.6.1.13] exists
    """

    private let requirement: SecRequirement?

    init() {
        var req: SecRequirement?
        guard SecRequirementCreateWithString(
            Self.requirementText as CFString,
            SecCSFlags(),
            &req
        ) == errSecSuccess else {
            self.requirement = nil
            return
        }
        self.requirement = req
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

/// Eliminate TCP/socket head-of-line queue buildup by maintaining a 1-frame
/// latest-only video send slot (`queueDepth = 1` before socket write) with
/// bounded write deadlines.
final class LatestOnlyMediaConnection: @unchecked Sendable {
    private struct PendingVideoSlot {
        var data: Data
        let isPreFramed: Bool
        let isKeyframe: Bool
        let recyclable: Bool
    }

    private struct FramedSocketReader {
        private static let initialCapacity = 8 * 1024
        private static let shrinkThreshold = 64 * 1024

        private var storage: [UInt8]
        private var readOffset = 0
        private var writeOffset = 0

        init() {
            storage = [UInt8](repeating: 0, count: Self.initialCapacity)
        }

        mutating func nextMessage(from fd: Int32, maxBytes: Int) -> Data? {
            while true {
                let available = writeOffset - readOffset
                if available >= 4 {
                    let length = (Int(storage[readOffset]) << 24)
                        | (Int(storage[readOffset + 1]) << 16)
                        | (Int(storage[readOffset + 2]) << 8)
                        | Int(storage[readOffset + 3])
                    guard length > 0, length <= maxBytes else { return nil }
                    let frameBytes = 4 + length
                    if available >= frameBytes {
                        let start = readOffset + 4
                        let end = start + length
                        let payload = Data(storage[start..<end])
                        readOffset = end
                        if readOffset == writeOffset {
                            readOffset = 0
                            writeOffset = 0
                            if storage.count > Self.shrinkThreshold {
                                storage = [UInt8](repeating: 0, count: Self.initialCapacity)
                            }
                        }
                        return payload
                    }
                    ensureFreeSpace(forTotalBufferedBytes: frameBytes)
                } else {
                    ensureFreeSpace(forTotalBufferedBytes: max(4, Self.initialCapacity / 2))
                }

                let writableCount = storage.count - writeOffset
                let received = storage.withUnsafeMutableBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.recv(fd, base.advanced(by: writeOffset), writableCount, 0)
                }
                if received == 0 { return nil }
                if received < 0 {
                    if errno == EINTR { continue }
                    return nil
                }
                writeOffset += received
            }
        }

        private mutating func ensureFreeSpace(forTotalBufferedBytes needed: Int) {
            let available = writeOffset - readOffset
            if readOffset > 0 && (storage.count - writeOffset) < (needed - available) {
                if available > 0 {
                    storage.withUnsafeMutableBytes { rawBuf in
                        guard let base = rawBuf.baseAddress else { return }
                        memmove(base, base.advanced(by: readOffset), available)
                    }
                }
                readOffset = 0
                writeOffset = available
            }
            if storage.count < needed {
                let nextSize = max(needed, storage.count * 2)
                storage.reserveCapacity(nextSize)
                storage.append(contentsOf: repeatElement(0, count: nextSize - storage.count))
            }
        }
    }

    static let maxFrameBytes = 16 * 1024 * 1024
    static let mediaSendBufferBytes: Int32 = 2 * 1024 * 1024

    private let fd: Int32
    private let writeQueue = DispatchQueue(label: "dev.pairling.automation.media-write", qos: .userInteractive)
    private let readQueue = DispatchQueue(label: "dev.pairling.automation.media-read", qos: .userInteractive)
    private let lock = NSLock()

    private var closed = false
    private var drainScheduled = false
    private var pendingControlMessages: [Data] = []
    private var latestCursorFrame: Data?
    private var latestVideoFrame: PendingVideoSlot?

    var onInboundFrame: (@Sendable (Data) -> Void)?
    var onVideoFrameDropped: (@Sendable () -> Void)?
    var onDisconnected: (@Sendable () -> Void)?

    /// Determines slot replacement policy when a new video frame arrives while one is still queued.
    /// Protects queued IDR keyframes from being overwritten by smaller P-frames, and avoids firing
    /// redundant keyframe recovery signals when the incoming frame itself is a fresh IDR keyframe.
    static func resolveVideoSlotReplacement(
        existingIsKeyframe: Bool,
        incomingIsKeyframe: Bool
    ) -> (keepExisting: Bool, triggerRecovery: Bool) {
        if existingIsKeyframe && !incomingIsKeyframe {
            return (keepExisting: true, triggerRecovery: true)
        }
        if incomingIsKeyframe {
            return (keepExisting: false, triggerRecovery: false)
        }
        return (keepExisting: false, triggerRecovery: true)
    }

    init(fileDescriptor: Int32) {
        self.fd = fileDescriptor
        Self.configureSocketTimeouts(fd: fileDescriptor)
    }

    deinit {
        close()
    }

    func startReading() {
        readQueue.async { [weak self] in
            self?.readLoop()
        }
    }

    func enqueueStatusOrControl(_ payload: Data) {
        guard !payload.isEmpty, payload.count <= Self.maxFrameBytes else { return }
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        if pendingControlMessages.count >= 32 {
            pendingControlMessages.removeFirst()
        }
        pendingControlMessages.append(payload)
        let shouldSchedule = !drainScheduled
        if shouldSchedule { drainScheduled = true }
        lock.unlock()

        if shouldSchedule {
            scheduleDrain()
        }
    }

    func enqueueCursorFrame(_ payload: Data) {
        guard !payload.isEmpty, payload.count <= 256 * 1024 else { return }
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        latestCursorFrame = payload
        let shouldSchedule = !drainScheduled
        if shouldSchedule { drainScheduled = true }
        lock.unlock()

        if shouldSchedule {
            scheduleDrain()
        }
    }

    func enqueueVideoFrame(_ payload: Data) {
        guard !payload.isEmpty, payload.count <= Self.maxFrameBytes else { return }
        enqueueVideoSlot(
            data: payload,
            isPreFramed: false,
            isKeyframe: ScreenVideoFrameHeader.isKeyframe(inPayload: payload),
            recyclable: false
        )
    }

    func enqueuePreFramedVideoFrame(_ framed: Data, isKeyframe: Bool, recyclable: Bool) {
        guard framed.count > 4, framed.count <= 4 + Self.maxFrameBytes else {
            if recyclable {
                var mutable = framed
                VideoFrameBufferPool.shared.recycle(&mutable)
            }
            return
        }
        enqueueVideoSlot(
            data: framed,
            isPreFramed: true,
            isKeyframe: isKeyframe,
            recyclable: recyclable
        )
    }

    private func enqueueVideoSlot(
        data: Data,
        isPreFramed: Bool,
        isKeyframe: Bool,
        recyclable: Bool
    ) {
        var triggerRecovery = false
        var toRecycle: Data?

        lock.lock()
        guard !closed else {
            lock.unlock()
            if recyclable {
                var mutable = data
                VideoFrameBufferPool.shared.recycle(&mutable)
            }
            return
        }
        if let existing = latestVideoFrame {
            let decision = Self.resolveVideoSlotReplacement(
                existingIsKeyframe: existing.isKeyframe,
                incomingIsKeyframe: isKeyframe
            )
            triggerRecovery = decision.triggerRecovery
            if decision.keepExisting {
                if recyclable {
                    toRecycle = data
                }
            } else {
                if existing.recyclable {
                    toRecycle = existing.data
                }
                latestVideoFrame = PendingVideoSlot(
                    data: data,
                    isPreFramed: isPreFramed,
                    isKeyframe: isKeyframe,
                    recyclable: recyclable
                )
            }
        } else {
            latestVideoFrame = PendingVideoSlot(
                data: data,
                isPreFramed: isPreFramed,
                isKeyframe: isKeyframe,
                recyclable: recyclable
            )
        }
        let shouldSchedule = !drainScheduled
        if shouldSchedule { drainScheduled = true }
        lock.unlock()

        if var recycled = toRecycle {
            VideoFrameBufferPool.shared.recycle(&recycled)
        }
        if triggerRecovery {
            onVideoFrameDropped?()
        }
        if shouldSchedule {
            scheduleDrain()
        }
    }

    func close() {
        var shouldNotify = false
        var toRecycle: Data?
        lock.lock()
        if !closed {
            closed = true
            pendingControlMessages.removeAll()
            latestCursorFrame = nil
            if let pendingVideo = latestVideoFrame, pendingVideo.recyclable {
                toRecycle = pendingVideo.data
            }
            latestVideoFrame = nil
            shouldNotify = true
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            _ = Darwin.close(fd)
        }
        lock.unlock()

        if var recycled = toRecycle {
            VideoFrameBufferPool.shared.recycle(&recycled)
        }
        if shouldNotify {
            onDisconnected?()
        }
    }

    private func scheduleDrain() {
        writeQueue.async { [weak self] in
            self?.drainLoop()
        }
    }

    private func drainLoop() {
        while true {
            let nextControlOrCursor: Data?
            var nextVideo: PendingVideoSlot?
            lock.lock()
            if closed {
                drainScheduled = false
                lock.unlock()
                return
            }
            if !pendingControlMessages.isEmpty {
                nextControlOrCursor = pendingControlMessages.removeFirst()
            } else if let cursor = latestCursorFrame {
                latestCursorFrame = nil
                nextControlOrCursor = cursor
            } else if let video = latestVideoFrame {
                latestVideoFrame = nil
                nextControlOrCursor = nil
                nextVideo = video
            } else {
                drainScheduled = false
                lock.unlock()
                return
            }
            lock.unlock()

            if let frame = nextControlOrCursor {
                if !writeFramed(frame) {
                    close()
                    return
                }
            } else if var video = nextVideo {
                let ok: Bool
                if video.isPreFramed {
                    ok = writePreFramed(video.data)
                } else {
                    ok = writeFramed(video.data)
                }
                if video.recyclable {
                    VideoFrameBufferPool.shared.recycle(&video.data)
                }
                if !ok {
                    close()
                    return
                }
            }
        }
    }

    private func readLoop() {
        var reader = FramedSocketReader()
        while true {
            guard let payload = reader.nextMessage(from: fd, maxBytes: 512 * 1024) else {
                close()
                return
            }
            onInboundFrame?(payload)
        }
    }

    private func writePreFramed(_ framed: Data) -> Bool {
        framed.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return true }
            return Self.writeAllRaw(base: base, count: rawBuf.count, to: fd)
        }
    }

    func configureAsControlChannel() {
        var sndBuf: Int32 = 64 * 1024
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndBuf, socklen_t(MemoryLayout<Int32>.size))
    }

    private func writeFramed(_ payload: Data) -> Bool {
        var lenBE = UInt32(payload.count).bigEndian
        return payload.withUnsafeBytes { rawBuf -> Bool in
            guard let payloadBase = rawBuf.baseAddress else { return true }
            let payloadCount = rawBuf.count
            return withUnsafeMutableBytes(of: &lenBE) { hdrBuf -> Bool in
                guard let hdrBase = hdrBuf.baseAddress else { return false }
                var iov = (
                    iovec(iov_base: hdrBase, iov_len: 4),
                    iovec(iov_base: UnsafeMutableRawPointer(mutating: payloadBase), iov_len: payloadCount)
                )
                let totalExpected = 4 + payloadCount
                while true {
                    let written = withUnsafePointer(to: &iov) { ptr in
                        ptr.withMemoryRebound(to: iovec.self, capacity: 2) {
                            Darwin.writev(fd, $0, 2)
                        }
                    }
                    if written == totalExpected {
                        return true
                    }
                    if written < 0 {
                        if errno == EINTR { continue }
                        return false
                    }
                    if written == 0 { return false }
                    // Rare partial write fallback: send remaining header + payload bytes.
                    if written < 4 {
                        guard Self.writeAllRaw(base: UnsafeRawPointer(hdrBase).advanced(by: written), count: 4 - written, to: fd) else {
                            return false
                        }
                        return Self.writeAllRaw(base: payloadBase, count: payloadCount, to: fd)
                    } else {
                        let bodySent = written - 4
                        return Self.writeAllRaw(
                            base: payloadBase.advanced(by: bodySent),
                            count: payloadCount - bodySent,
                            to: fd
                        )
                    }
                }
            }
        }
    }

    static func readFramedMessage(from fd: Int32, maxBytes: Int) -> Data? {
        var lenBE: UInt32 = 0
        let headerOK = withUnsafeMutableBytes(of: &lenBE) { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            return readExactRaw(into: base, count: 4, from: fd)
        }
        guard headerOK else { return nil }
        let length = Int(UInt32(bigEndian: lenBE))
        guard length > 0, length <= maxBytes else { return nil }
        var body = Data(count: length)
        let ok = body.withUnsafeMutableBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            return readExactRaw(into: base, count: length, from: fd)
        }
        return ok ? body : nil
    }

    private static func configureSocketTimeouts(fd: Int32) {
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var sndTimeout = timeval(tv_sec: 2, tv_usec: 500_000)
        _ = withUnsafePointer(to: &sndTimeout) {
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }
        var sndBuf: Int32 = Self.mediaSendBufferBytes
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndBuf, socklen_t(MemoryLayout<Int32>.size))
    }

    private static func readExact(into buffer: inout [UInt8], count: Int, from fd: Int32) -> Bool {
        buffer.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return false }
            return readExactRaw(into: base, count: count, from: fd)
        }
    }

    private static func readExactRaw(into base: UnsafeMutableRawPointer, count: Int, from fd: Int32) -> Bool {
        var offset = 0
        while offset < count {
            let received = Darwin.recv(fd, base.advanced(by: offset), count - offset, 0)
            if received == 0 { return false }
            if received < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += received
        }
        return true
    }

    private static func writeAll(bytes: [UInt8], to fd: Int32) -> Bool {
        bytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            return writeAllRaw(base: base, count: rawBuf.count, to: fd)
        }
    }

    private static func writeAllRaw(base: UnsafeRawPointer, count: Int, to fd: Int32) -> Bool {
        var offset = 0
        while offset < count {
            let sent = Darwin.send(fd, base.advanced(by: offset), count - offset, 0)
            if sent == 0 { return false }
            if sent < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += sent
        }
        return true
    }
}

final class ScreenMediaSocketServer: @unchecked Sendable {
    typealias ConnectionHandler = @Sendable (LatestOnlyMediaConnection, ScreenStreamHandshake) -> Void
    typealias PeerIdentityVerifier = @Sendable (Int32) -> Bool

    static let socketFilename = "screen-media.sock"

    private let root: URL
    let socketURL: URL
    private let ownerUID: uid_t
    private let peerIdentityVerifier: PeerIdentityVerifier
    private let onAuthenticatedConnection: ConnectionHandler
    private let acceptQueue = DispatchQueue(label: "dev.pairling.automation.media-accept")
    private let handshakeQueue = DispatchQueue(
        label: "dev.pairling.automation.media-handshake",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let stateLock = NSLock()
    private var listener: Int32 = -1
    private var acceptSource: DispatchSourceRead?

    init(
        root: URL,
        ownerUID: uid_t = getuid(),
        peerIdentityVerifier: PeerIdentityVerifier? = nil,
        onAuthenticatedConnection: @escaping ConnectionHandler
    ) {
        self.root = root.standardizedFileURL
        self.socketURL = self.root.appendingPathComponent(Self.socketFilename, isDirectory: false)
        self.ownerUID = ownerUID
        self.peerIdentityVerifier = peerIdentityVerifier ?? ScreenMediaPeerIdentityVerifier().accepts
        self.onAuthenticatedConnection = onAuthenticatedConnection
    }

    deinit {
        stop()
    }

    func start() throws {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard listener == -1 else { return }

        try prepareRoot()
        try removeExistingSocketIfOwned()

        let previousMask = umask(0o077)
        defer { _ = umask(previousMask) }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AutomationValidationError(code: .helperUnavailable)
        }

        do {
            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            let flags = fcntl(fd, F_GETFL, 0)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
                throw AutomationValidationError(code: .helperUnavailable)
            }
            try bindSocket(fd: fd)
            guard listen(fd, SOMAXCONN) == 0 else {
                throw AutomationValidationError(code: .helperUnavailable)
            }
            guard chmod(socketURL.path, 0o600) == 0 else {
                throw AutomationValidationError(code: .helperUnavailable)
            }
        } catch {
            _ = Darwin.close(fd)
            try? removeExistingSocketIfOwned()
            throw error
        }

        listener = fd
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPendingConnections()
        }
        source.setCancelHandler {
            _ = Darwin.close(fd)
        }
        acceptSource = source
        source.resume()
    }

    func stop() {
        stateLock.lock()
        let source = acceptSource
        acceptSource = nil
        let fd = listener
        listener = -1
        stateLock.unlock()

        if let source {
            source.cancel()
        } else if fd >= 0 {
            _ = Darwin.close(fd)
        }
        try? removeExistingSocketIfOwned()
    }

    private func acceptPendingConnections() {
        while true {
            stateLock.lock()
            let fd = listener
            stateLock.unlock()
            guard fd >= 0 else { return }

            let conn = accept(fd, nil, nil)
            if conn < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK { return }
                return
            }

            // Accepted sockets on macOS can inherit O_NONBLOCK from the listener.
            let connFlags = fcntl(conn, F_GETFL, 0)
            if connFlags >= 0 && (connFlags & O_NONBLOCK) != 0 {
                _ = fcntl(conn, F_SETFL, connFlags & ~O_NONBLOCK)
            }

            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(conn, &peerUID, &peerGID) == 0,
                  peerUID == ownerUID else {
                _ = Darwin.close(conn)
                continue
            }

            handshakeQueue.async { [weak self] in
                self?.performHandshake(connectionFD: conn)
            }
        }
    }

    private func performHandshake(connectionFD: Int32) {
        guard peerIdentityVerifier(connectionFD) else {
            _ = Darwin.close(connectionFD)
            return
        }

        var rcvTimeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = withUnsafePointer(to: &rcvTimeout) {
            setsockopt(connectionFD, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }

        guard let frame = LatestOnlyMediaConnection.readFramedMessage(from: connectionFD, maxBytes: 16 * 1024),
              frame.first == ScreenStreamMessageTag.handshake.rawValue,
              let handshake = try? ScreenStreamJSONCodec.decode(
                ScreenStreamHandshake.self,
                from: frame.dropFirst()
              ) else {
            _ = Darwin.close(connectionFD)
            return
        }

        // Clear initial short read timeout so idle viewer connections stay open across static screens.
        var zeroTimeout = timeval(tv_sec: 0, tv_usec: 0)
        _ = withUnsafePointer(to: &zeroTimeout) {
            setsockopt(connectionFD, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }

        let mediaConn = LatestOnlyMediaConnection(fileDescriptor: connectionFD)
        onAuthenticatedConnection(mediaConn, handshake)
    }

    private func prepareRoot() throws {
        if !FileManager.default.fileExists(atPath: root.path) {
            try FileManager.default.createDirectory(
                at: root,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
        }
        _ = chmod(root.path, 0o700)
    }

    private func bindSocket(fd: Int32) throws {
        let pathBytes = Array(socketURL.path.utf8)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        guard pathBytes.count + 1 <= MemoryLayout.size(ofValue: address.sun_path) else {
            throw AutomationValidationError(code: .helperUnavailable)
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
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else {
            throw AutomationValidationError(code: .helperUnavailable)
        }
    }

    private func removeExistingSocketIfOwned() throws {
        var metadata = stat()
        let res = socketURL.path.withCString { Darwin.lstat($0, &metadata) }
        if res != 0 {
            if errno == ENOENT { return }
            throw AutomationValidationError(code: .helperUnavailable)
        }
        guard (metadata.st_mode & S_IFMT) == S_IFSOCK,
              metadata.st_uid == ownerUID else {
            throw AutomationValidationError(code: .helperUnavailable)
        }
        _ = unlink(socketURL.path)
    }
}
