import CoreGraphics
import CryptoKit
import Foundation
import Security

protocol ScreenStreamSessionManaging: AnyObject, Sendable {
    func listSources() -> ScreenSourcesCatalog
    func startSession(request: ScreenSessionManageArguments) throws -> ScreenSessionStartReceipt
    func upgradeControl(sessionID: String, deviceID: String, installID: String, promptPermissions: Bool) throws -> ScreenSessionControlReceipt
    func downgradeToViewOnly(sessionID: String, deviceID: String, installID: String) throws -> ScreenSessionControlReceipt
    func stopSession(sessionID: String?, deviceID: String?)
    func requestScreenPermissions(openSettings: Bool) -> ScreenSourcesCatalog
    func attachMediaConnection(_ connection: LatestOnlyMediaConnection, handshake: ScreenStreamHandshake)
    func shutdown()
}

struct ScreenSessionStartReceipt: Codable, Equatable, Sendable {
    var sessionID: String
    var ticket: String
    var inputTicket: String?
    var expiresAtEpochMs: Int64
    var mediaSocketPath: String
    var controlMode: String

    enum CodingKeys: String, CodingKey {
        case sessionID = "session_id"
        case ticket
        case inputTicket = "input_ticket"
        case expiresAtEpochMs = "expires_at_ms"
        case mediaSocketPath = "media_socket_path"
        case controlMode = "control_mode"
    }
}

struct ScreenSessionControlReceipt: Codable, Equatable, Sendable {
    var sessionID: String
    var controlMode: String
    var accessibilityState: String
    var postEventState: String

    enum CodingKeys: String, CodingKey {
        case sessionID = "session_id"
        case controlMode = "control_mode"
        case accessibilityState = "accessibility_state"
        case postEventState = "post_event_state"
    }
}

private final class ActiveScreenStreamSession: @unchecked Sendable {
    let sessionID: String
    let deviceID: String
    let installID: String
    let clientLabel: String
    let target: ScreenCaptureTargetSelection
    let preferredBundleID: String?
    let initialViewportWidthPx: Int?
    let initialViewportHeightPx: Int?
    let codec: ScreenVideoCodecKind
    let qualityPreset: String
    let highSharpness444: Bool
    var routeMode: String
    let ticketHash: Data
    let inputTicketHash: Data
    let ticketExpiresAt: Date

    var ticketConsumed = false
    var inputTicketConsumed = false
    var controlGranted = false
    var mediaConnection: LatestOnlyMediaConnection?
    var controlConnection: LatestOnlyMediaConnection?
    var captureCoordinator: ScreenCaptureCoordinator?
    var latestStatusMessage: ScreenStreamStatusMessage?
    var orphanCleanupWorkItem: DispatchWorkItem?
    let inputInjector: InteractiveInputInjector

    init(
        sessionID: String,
        deviceID: String,
        installID: String,
        clientLabel: String,
        target: ScreenCaptureTargetSelection,
        preferredBundleID: String?,
        initialViewportWidthPx: Int?,
        initialViewportHeightPx: Int?,
        codec: ScreenVideoCodecKind,
        qualityPreset: String,
        highSharpness444: Bool,
        routeMode: String,
        ticketHash: Data,
        inputTicketHash: Data,
        ticketExpiresAt: Date,
        inputInjector: InteractiveInputInjector
    ) {
        self.sessionID = sessionID
        self.deviceID = deviceID
        self.installID = installID
        self.clientLabel = clientLabel
        self.target = target
        self.preferredBundleID = preferredBundleID
        self.initialViewportWidthPx = initialViewportWidthPx
        self.initialViewportHeightPx = initialViewportHeightPx
        self.codec = codec
        self.qualityPreset = qualityPreset
        self.highSharpness444 = highSharpness444
        self.routeMode = routeMode
        self.ticketHash = ticketHash
        self.inputTicketHash = inputTicketHash
        self.ticketExpiresAt = ticketExpiresAt
        self.inputInjector = inputInjector
    }
}

/// Owns the single active screen-streaming session on the Mac:
/// - Mints short-lived, single-use, SHA-256 hashed tickets bound to `(deviceID, installID)`
/// - Starts sessions strictly in `view_only` (`screen.view`) mode
/// - Enforces separate `screen.control` capability upgrade & Mac Accessibility/PostEvent checks
/// - Coordinates `MacSessionLockMonitor` (cached lock state + `IOPMAssertion` display wake)
/// - Coordinates `MacStreamingIndicatorHUD` (floating pill + menu bar Stop override)
final class ScreenStreamSessionManager: ScreenStreamSessionManaging, @unchecked Sendable {
    static let ticketTTLSeconds: TimeInterval = 30.0

    private let lock = NSLock()
    private let mediaSocketPath: String
    private let lockMonitor: any MacSessionLockObserving
    private let indicatorHUD: any MacStreamingIndicatorPresenting
    private let sourceEnumerator: @Sendable (Bool) async -> ScreenSourcesCatalog
    private let startCaptureEnabled: Bool
    private let now: @Sendable () -> Date

    private var activeSession: ActiveScreenStreamSession?

    init(
        root: URL,
        lockMonitor: any MacSessionLockObserving = MacSessionLockMonitor(),
        indicatorHUD: any MacStreamingIndicatorPresenting = MacStreamingIndicatorHUD(),
        startCaptureEnabled: Bool = true,
        now: @escaping @Sendable () -> Date = Date.init,
        sourceEnumerator: @escaping @Sendable (Bool) async -> ScreenSourcesCatalog = { locked in
            await ScreenCaptureCoordinator.enumerateSources(macLocked: locked)
        }
    ) {
        self.mediaSocketPath = root.standardizedFileURL
            .appendingPathComponent(ScreenMediaSocketServer.socketFilename, isDirectory: false)
            .path
        self.lockMonitor = lockMonitor
        self.indicatorHUD = indicatorHUD
        self.startCaptureEnabled = startCaptureEnabled
        self.now = now
        self.sourceEnumerator = sourceEnumerator

        self.lockMonitor.setLockStateChangeHandler { [weak self] isLocked in
            if isLocked {
                self?.handleMacLocked()
            }
        }
    }

    deinit {
        shutdown()
    }

    func listSources() -> ScreenSourcesCatalog {
        let locked = lockMonitor.isSessionLockedOrOffConsole
        let semaphore = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var resolved: ScreenSourcesCatalog?
        Task.detached(priority: .userInitiated) { [sourceEnumerator] in
            resolved = await sourceEnumerator(locked)
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 4.0)
        return resolved ?? ScreenSourcesCatalog(
            screenRecordingState: CGPreflightScreenCaptureAccess() ? "granted" : "not_granted",
            accessibilityState: "unknown_error",
            postEventState: "unknown_error",
            macLocked: locked,
            displays: [],
            windows: []
        )
    }

    func requestScreenPermissions(openSettings: Bool) -> ScreenSourcesCatalog {
        if !CGPreflightScreenCaptureAccess() {
            _ = CGRequestScreenCaptureAccess()
        }
        let perms = InteractiveInputInjector.hasMacControlPermissions(prompt: openSettings)
        _ = perms
        return listSources()
    }

    func startSession(request: ScreenSessionManageArguments) throws -> ScreenSessionStartReceipt {
        guard !lockMonitor.isSessionLockedOrOffConsole else {
            throw AutomationValidationError(code: .macLocked)
        }
        if startCaptureEnabled, !CGPreflightScreenCaptureAccess() {
            _ = CGRequestScreenCaptureAccess()
            throw AutomationValidationError(code: .macPermissionsNeeded)
        }

        let targetKind = (request.targetKind ?? "display").lowercased()
        let rawTargetID = request.targetID
        let targetSelection: ScreenCaptureTargetSelection
        switch targetKind {
        case "window":
            let winID = UInt32(max(0, rawTargetID ?? 0))
            guard winID > 0 else {
                throw AutomationValidationError(code: .invalidRequest)
            }
            targetSelection = .window(winID)
        case "display":
            // Preserve 0 when preferredBundleID is passed so start() can auto-select that app's window;
            // otherwise resolve 0 / nil to CGMainDisplayID().
            if let preferred = request.preferredBundleID, !preferred.isEmpty, (rawTargetID == nil || rawTargetID == 0) {
                targetSelection = .display(0)
            } else {
                let dispID = UInt32(max(0, rawTargetID ?? Int(CGMainDisplayID())))
                targetSelection = .display(dispID == 0 ? CGMainDisplayID() : dispID)
            }
        default:
            throw AutomationValidationError(code: .invalidRequest)
        }

        let codec: ScreenVideoCodecKind = (request.codec?.lowercased() == "h264") ? .h264 : .hevc
        let preset = request.qualityPreset ?? "auto"
        let use444 = request.highSharpness444 ?? false
        let routeMode = (request.routeHint?.lowercased() == "derp") ? "derp" : "direct"
        let clientLabel = (request.clientLabel ?? "Paired iPhone").trimmingCharacters(in: .whitespacesAndNewlines)

        let rawTicket = Self.mintRandomTicket()
        let ticketDigest = Self.sha256Data(Data(rawTicket.utf8))
        let rawInputTicket = Self.mintRandomTicket()
        let inputTicketDigest = Self.sha256Data(Data(rawInputTicket.utf8))
        let sessionID = UUID().uuidString.lowercased()
        let expiresAt = now().addingTimeInterval(Self.ticketTTLSeconds)

        let injector = InteractiveInputInjector(postEventEnabled: startCaptureEnabled)
        // Strictly view-only (`screen.view`) on start!
        injector.setControlAuthorized(false)

        let session = ActiveScreenStreamSession(
            sessionID: sessionID,
            deviceID: request.deviceID,
            installID: request.installID,
            clientLabel: clientLabel.isEmpty ? "Paired iPhone" : clientLabel,
            target: targetSelection,
            preferredBundleID: request.preferredBundleID,
            initialViewportWidthPx: request.viewportWidthPx,
            initialViewportHeightPx: request.viewportHeightPx,
            codec: codec,
            qualityPreset: preset,
            highSharpness444: use444,
            routeMode: routeMode,
            ticketHash: ticketDigest,
            inputTicketHash: inputTicketDigest,
            ticketExpiresAt: expiresAt,
            inputInjector: injector
        )

        var previous: ActiveScreenStreamSession?
        lock.lock()
        previous = activeSession
        activeSession = session
        lock.unlock()

        if let previous {
            teardownSession(previous, finalState: "superseded", finalMessage: "Another screen session started.")
        }
        lockMonitor.setActiveSessionMonitoring(true)

        if startCaptureEnabled {
            prewarmCapturePipeline(for: session)
        }

        return ScreenSessionStartReceipt(
            sessionID: sessionID,
            ticket: rawTicket,
            inputTicket: rawInputTicket,
            expiresAtEpochMs: Int64(expiresAt.timeIntervalSince1970 * 1000.0),
            mediaSocketPath: mediaSocketPath,
            controlMode: "view_only"
        )
    }

    func upgradeControl(
        sessionID: String,
        deviceID: String,
        installID: String,
        promptPermissions: Bool
    ) throws -> ScreenSessionControlReceipt {
        guard !lockMonitor.isSessionLockedOrOffConsole else {
            throw AutomationValidationError(code: .macLocked)
        }

        let perms: (ready: Bool, accessibilityGranted: Bool, postEventGranted: Bool)
        if startCaptureEnabled {
            perms = InteractiveInputInjector.hasMacControlPermissions(prompt: promptPermissions)
        } else {
            perms = (true, true, true)
        }
        guard perms.ready else {
            throw AutomationValidationError(code: .macPermissionsNeeded)
        }

        lock.lock()
        guard let session = activeSession,
              session.sessionID == sessionID,
              session.deviceID == deviceID,
              session.installID == installID else {
            lock.unlock()
            throw AutomationValidationError(code: .operationUnavailable)
        }
        session.controlGranted = true
        let label = session.clientLabel
        let coordinator = session.captureCoordinator
        let injector = session.inputInjector
        lock.unlock()

        injector.setControlAuthorized(true)
        indicatorHUD.update(clientName: label, isControlling: true)
        coordinator?.setControlMode(true)

        return ScreenSessionControlReceipt(
            sessionID: sessionID,
            controlMode: "controlling",
            accessibilityState: perms.accessibilityGranted ? "granted" : "not_granted",
            postEventState: perms.postEventGranted ? "granted" : "not_granted"
        )
    }

    func downgradeToViewOnly(
        sessionID: String,
        deviceID: String,
        installID: String
    ) throws -> ScreenSessionControlReceipt {
        lock.lock()
        guard let session = activeSession,
              session.sessionID == sessionID,
              session.deviceID == deviceID,
              session.installID == installID else {
            lock.unlock()
            throw AutomationValidationError(code: .operationUnavailable)
        }
        session.controlGranted = false
        let label = session.clientLabel
        let coordinator = session.captureCoordinator
        let injector = session.inputInjector
        lock.unlock()

        injector.setControlAuthorized(false)
        indicatorHUD.update(clientName: label, isControlling: false)
        coordinator?.setControlMode(false)

        let perms = InteractiveInputInjector.hasMacControlPermissions(prompt: false)
        return ScreenSessionControlReceipt(
            sessionID: sessionID,
            controlMode: "view_only",
            accessibilityState: perms.accessibilityGranted ? "granted" : "not_granted",
            postEventState: perms.postEventGranted ? "granted" : "not_granted"
        )
    }

    func stopSession(sessionID: String?, deviceID: String?) {
        var matched: ActiveScreenStreamSession?
        lock.lock()
        if let current = activeSession {
            let idMatches = (sessionID == nil || sessionID?.isEmpty == true || current.sessionID == sessionID)
            let deviceMatches = (deviceID == nil || deviceID?.isEmpty == true || current.deviceID == deviceID)
            if idMatches && deviceMatches {
                matched = current
                activeSession = nil
            }
        }
        lock.unlock()

        if let matched {
            teardownSession(matched, finalState: "stopped", finalMessage: nil)
        }
    }

    private func prewarmCapturePipeline(for session: ActiveScreenStreamSession) {
        let sessionID = session.sessionID
        let callbacks = makeCoordinatorCallbacks(for: session)
        let coordinator = ScreenCaptureCoordinator(
            target: session.target,
            preferredAppBundleID: session.preferredBundleID,
            preferredCodec: session.codec,
            qualityPreset: session.qualityPreset,
            highSharpness444: session.highSharpness444,
            routeMode: session.routeMode,
            initialViewportWidthPx: session.initialViewportWidthPx,
            initialViewportHeightPx: session.initialViewportHeightPx,
            callbacks: callbacks
        )
        session.inputInjector.onInjectedPointerMoved = { [weak coordinator] point in
            coordinator?.notifyPointerActivity(globalPoint: point)
        }

        let orphanCleanup = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let shouldExpire = (self.activeSession?.sessionID == sessionID) && (self.activeSession?.mediaConnection == nil)
            self.lock.unlock()
            if shouldExpire {
                self.stopSession(sessionID: sessionID, deviceID: nil)
            }
        }

        lock.lock()
        session.captureCoordinator = coordinator
        session.orphanCleanupWorkItem = orphanCleanup
        lock.unlock()

        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 15.0, execute: orphanCleanup)

        Task.detached(priority: .userInitiated) { [weak self, weak coordinator] in
            guard let coordinator else { return }
            do {
                try await coordinator.start()
            } catch {
                self?.handleCaptureStartFailed(sessionID: sessionID, error: error)
            }
        }
    }

    private func makeCoordinatorCallbacks(for session: ActiveScreenStreamSession) -> ScreenCaptureCoordinator.Callbacks {
        let sessionID = session.sessionID
        return ScreenCaptureCoordinator.Callbacks(
            onVideoFrame: { [weak self] wireData in
                guard let self else { return }
                self.lock.lock()
                let mediaConn = (self.activeSession?.sessionID == sessionID) ? self.activeSession?.mediaConnection : nil
                self.lock.unlock()
                mediaConn?.enqueueVideoFrame(wireData)
            },
            onPreFramedVideoFrame: { [weak self] framedData, isKeyframe, recyclable in
                guard let self else {
                    if recyclable {
                        var mutable = framedData
                        VideoFrameBufferPool.shared.recycle(&mutable)
                    }
                    return
                }
                self.lock.lock()
                let mediaConn = (self.activeSession?.sessionID == sessionID) ? self.activeSession?.mediaConnection : nil
                self.lock.unlock()
                if let mediaConn {
                    mediaConn.enqueuePreFramedVideoFrame(framedData, isKeyframe: isKeyframe, recyclable: recyclable)
                } else if recyclable {
                    var mutable = framedData
                    VideoFrameBufferPool.shared.recycle(&mutable)
                }
            },
            onCursorFrame: { [weak self] cursorData in
                guard let self else { return }
                self.lock.lock()
                let outConn = (self.activeSession?.sessionID == sessionID)
                    ? (self.activeSession?.controlConnection ?? self.activeSession?.mediaConnection)
                    : nil
                self.lock.unlock()
                outConn?.enqueueCursorFrame(cursorData)
            },
            onStatusChanged: { [weak self] statusMsg in
                guard let self else { return }
                let encoded = statusMsg.encodeFrame()
                self.lock.lock()
                if self.activeSession?.sessionID == sessionID {
                    self.activeSession?.latestStatusMessage = statusMsg
                }
                let outConn = (self.activeSession?.sessionID == sessionID)
                    ? (self.activeSession?.controlConnection ?? self.activeSession?.mediaConnection)
                    : nil
                self.lock.unlock()
                outConn?.enqueueStatusOrControl(encoded)
            },
            onGeometryUpdated: { [weak session] targetContext in
                session?.inputInjector.updateShareTarget(targetContext)
            },
            onPhysicalMacMouseMove: { [weak session] in
                session?.inputInjector.recordPhysicalMacMouseMove()
            },
            isLocalOverrideActive: { [weak session] in
                session?.inputInjector.isLocalOverrideActive ?? false
            }
        )
    }

    func attachMediaConnection(_ connection: LatestOnlyMediaConnection, handshake: ScreenStreamHandshake) {
        let candidateDigest = Self.sha256Data(Data(handshake.ticket.utf8))
        let currentNow = now()
        let isControlChannel = (handshake.channel?.lowercased() == "control")

        lock.lock()
        guard let session = activeSession,
              currentNow <= session.ticketExpiresAt,
              !lockMonitor.isSessionLockedOrOffConsole else {
            lock.unlock()
            connection.close()
            return
        }

        if isControlChannel {
            guard !session.inputTicketConsumed,
                  Self.constantTimeEquals(session.inputTicketHash, candidateDigest) else {
                lock.unlock()
                connection.close()
                return
            }
            session.inputTicketConsumed = true
            session.controlConnection = connection
            let sessionID = session.sessionID
            let latestStatus = session.latestStatusMessage
            lock.unlock()

            connection.configureAsControlChannel()
            if let latestStatus {
                connection.enqueueStatusOrControl(latestStatus.encodeFrame())
            }
            connection.onInboundFrame = { [weak self] data in
                self?.handleInboundClientFrame(data, sessionID: sessionID)
            }
            connection.onDisconnected = { [weak self] in
                guard let self else { return }
                self.lock.lock()
                if self.activeSession?.sessionID == sessionID,
                   self.activeSession?.controlConnection === connection {
                    self.activeSession?.controlConnection = nil
                }
                self.lock.unlock()
            }
            connection.startReading()
            return
        }

        guard !session.ticketConsumed,
              Self.constantTimeEquals(session.ticketHash, candidateDigest) else {
            lock.unlock()
            connection.close()
            return
        }
        session.ticketConsumed = true
        session.orphanCleanupWorkItem?.cancel()
        session.orphanCleanupWorkItem = nil
        if let hint = handshake.routeHint, !hint.isEmpty {
            session.routeMode = (hint.lowercased() == "derp") ? "derp" : "direct"
        }
        session.mediaConnection = connection
        let sessionID = session.sessionID
        let clientLabel = session.clientLabel
        let controlling = session.controlGranted
        let routeMode = session.routeMode
        let existingCoordinator = session.captureCoordinator
        let cachedStatus = session.latestStatusMessage
        lock.unlock()

        lockMonitor.acquireDisplayWakeAssertion(reason: "Pairling Live Screen (\(clientLabel))")
        indicatorHUD.show(clientName: clientLabel, isControlling: controlling) { [weak self] in
            self?.handleMacUserStopped(sessionID: sessionID)
        }

        let initialStatus = cachedStatus ?? ScreenStreamStatusMessage(
            state: startCaptureEnabled ? "starting" : "streaming",
            controlMode: controlling ? "controlling" : "view_only",
            localPointerOverride: false,
            noticeCode: nil,
            noticeMessage: nil,
            frameRevision: 1,
            targetFPS: routeMode == "derp" ? 15 : 60,
            targetBitrateBps: routeMode == "derp" ? 1_500_000 : 6_000_000,
            encodedWidth: 1920,
            encodedHeight: 1080,
            routeMode: routeMode,
            clipboardText: nil
        )
        connection.enqueueStatusOrControl(initialStatus.encodeFrame())

        connection.onDisconnected = { [weak self] in
            self?.handleMediaDisconnected(sessionID: sessionID)
        }

        guard startCaptureEnabled else {
            connection.onInboundFrame = { [weak self] data in
                self?.handleInboundClientFrame(data, sessionID: sessionID)
            }
            connection.startReading()
            return
        }

        let coordinator: ScreenCaptureCoordinator
        let needsStart: Bool
        if let existingCoordinator {
            coordinator = existingCoordinator
            needsStart = false
            coordinator.setRouteMode(routeMode)
        } else {
            let fresh = ScreenCaptureCoordinator(
                target: session.target,
                preferredAppBundleID: session.preferredBundleID,
                preferredCodec: session.codec,
                qualityPreset: session.qualityPreset,
                highSharpness444: session.highSharpness444,
                routeMode: routeMode,
                initialViewportWidthPx: session.initialViewportWidthPx,
                initialViewportHeightPx: session.initialViewportHeightPx,
                callbacks: makeCoordinatorCallbacks(for: session)
            )
            session.inputInjector.onInjectedPointerMoved = { [weak fresh] point in
                fresh?.notifyPointerActivity(globalPoint: point)
            }
            lock.lock()
            session.captureCoordinator = fresh
            lock.unlock()
            coordinator = fresh
            needsStart = true
        }

        connection.onVideoFrameDropped = { [weak coordinator] in
            coordinator?.handleVideoFrameDropped()
        }
        connection.onInboundFrame = { [weak self] data in
            self?.handleInboundClientFrame(data, sessionID: sessionID)
        }
        connection.startReading()

        if needsStart {
            Task.detached(priority: .userInitiated) { [weak self, weak coordinator] in
                guard let coordinator else { return }
                do {
                    try await coordinator.start()
                } catch {
                    self?.handleCaptureStartFailed(sessionID: sessionID, error: error)
                }
            }
        } else {
            // Instant < 0.1 ms first-frame flush if pre-warmed encoder already produced an IDR keyframe!
            coordinator.replayCachedKeyframeOrRequestNew()
        }
    }

    func shutdown() {
        var existing: ActiveScreenStreamSession?
        lock.lock()
        existing = activeSession
        activeSession = nil
        lock.unlock()
        if let existing {
            teardownSession(existing, finalState: "stopped", finalMessage: nil)
        }
        indicatorHUD.hide()
        lockMonitor.releaseDisplayWakeAssertion()
        lock.lock()
        let hasAnotherActiveSession = (activeSession != nil)
        lock.unlock()
        if !hasAnotherActiveSession {
            lockMonitor.setActiveSessionMonitoring(false)
        }
        lockMonitor.stop()
    }

    // MARK: - Inbound Client Frames & Lifecycle

    private func handleInboundClientFrame(_ data: Data, sessionID: String) {
        guard let firstByte = data.first,
              let tag = ScreenStreamMessageTag(rawValue: firstByte) else {
            return
        }

        lock.lock()
        guard let session = activeSession, session.sessionID == sessionID else {
            lock.unlock()
            return
        }
        let coordinator = session.captureCoordinator
        let injector = session.inputInjector
        let connection = session.controlConnection ?? session.mediaConnection
        lock.unlock()

        switch tag {
        case .heartbeat:
            injector.recordHeartbeat()

        case .clientControl:
            guard let msg = try? ScreenStreamJSONCodec.decode(
                ScreenClientControlMessage.self,
                from: data.dropFirst()
            ) else {
                return
            }
            if msg.type == "stop" {
                stopSession(sessionID: sessionID, deviceID: nil)
                return
            }
            if msg.type == "heartbeat" {
                injector.recordHeartbeat()
                return
            }
            coordinator?.applyClientControl(msg)

        case .pointerInput:
            guard let pointer = ScreenPointerInputEvent.decode(from: data) else { return }
            if let notice = injector.handlePointerInput(pointer) {
                emitNotice(notice, coordinator: coordinator, connection: connection, session: session)
            }

        case .keyInput:
            guard let keyMsg = try? ScreenStreamJSONCodec.decode(
                ScreenKeyInputMessage.self,
                from: data.dropFirst()
            ) else {
                return
            }
            if let notice = injector.handleKeyInput(keyMsg) {
                emitNotice(notice, coordinator: coordinator, connection: connection, session: session)
            }

        case .binaryKeyInput:
            guard let keyMsg = ScreenKeyInputMessage.decodeBinary(from: data) else { return }
            if let notice = injector.handleKeyInput(keyMsg) {
                emitNotice(notice, coordinator: coordinator, connection: connection, session: session)
            }

        case .clipboardAction:
            guard let clipMsg = try? ScreenStreamJSONCodec.decode(
                ScreenClipboardActionMessage.self,
                from: data.dropFirst()
            ) else {
                return
            }
            if let notice = injector.handleClipboardAction(clipMsg) {
                emitNotice(notice, coordinator: coordinator, connection: connection, session: session)
            }

        default:
            break
        }
    }

    private func emitNotice(
        _ notice: InteractiveInputNotice,
        coordinator: ScreenCaptureCoordinator?,
        connection: LatestOnlyMediaConnection?,
        session: ActiveScreenStreamSession
    ) {
        var clipboardText: String?
        if case let .clipboardCopied(text) = notice {
            clipboardText = text
        }
        if let coordinator {
            coordinator.emitNoticeStatus(
                code: notice.code,
                message: notice.message,
                clipboardText: clipboardText
            )
        } else if let connection {
            let status = ScreenStreamStatusMessage(
                state: "streaming",
                controlMode: session.controlGranted ? "controlling" : "view_only",
                localPointerOverride: session.inputInjector.isLocalOverrideActive,
                noticeCode: notice.code,
                noticeMessage: notice.message,
                frameRevision: 1,
                targetFPS: 30,
                targetBitrateBps: 4_000_000,
                encodedWidth: 1920,
                encodedHeight: 1080,
                routeMode: session.routeMode,
                clipboardText: clipboardText
            )
            connection.enqueueStatusOrControl(status.encodeFrame())
        }
    }

    private func handleMacLocked() {
        var current: ActiveScreenStreamSession?
        lock.lock()
        current = activeSession
        activeSession = nil
        lock.unlock()
        if let current {
            teardownSession(
                current,
                finalState: "mac_locked",
                finalMessage: "Mac screen is locked. Unlock your Mac to resume screen viewing."
            )
        }
    }

    private func handleMacUserStopped(sessionID: String) {
        var current: ActiveScreenStreamSession?
        lock.lock()
        if activeSession?.sessionID == sessionID {
            current = activeSession
            activeSession = nil
        }
        lock.unlock()
        if let current {
            teardownSession(
                current,
                finalState: "stopped_by_mac_user",
                finalMessage: "Screen sharing was stopped from the Mac."
            )
        }
    }

    private func handleMediaDisconnected(sessionID: String) {
        var current: ActiveScreenStreamSession?
        lock.lock()
        if activeSession?.sessionID == sessionID {
            current = activeSession
            activeSession = nil
        }
        lock.unlock()
        if let current {
            teardownSession(current, finalState: nil, finalMessage: nil)
        }
    }

    private func handleCaptureStartFailed(sessionID: String, error: any Error) {
        var current: ActiveScreenStreamSession?
        lock.lock()
        if activeSession?.sessionID == sessionID {
            current = activeSession
            activeSession = nil
        }
        lock.unlock()
        if let current {
            teardownSession(
                current,
                finalState: "tcc_revoked",
                finalMessage: "Screen Recording permission is required on your Mac (\(error.localizedDescription))."
            )
        }
    }

    private func teardownSession(
        _ session: ActiveScreenStreamSession,
        finalState: String?,
        finalMessage: String?
    ) {
        session.orphanCleanupWorkItem?.cancel()
        session.orphanCleanupWorkItem = nil
        session.inputInjector.stop()
        session.captureCoordinator?.stop()
        indicatorHUD.hide()
        lockMonitor.releaseDisplayWakeAssertion()
        lock.lock()
        let hasAnotherActiveSession = (activeSession != nil)
        lock.unlock()
        if !hasAnotherActiveSession {
            lockMonitor.setActiveSessionMonitoring(false)
        }

        let controlConn = session.controlConnection
        session.controlConnection = nil
        let mediaConn = session.mediaConnection
        session.mediaConnection = nil

        if let finalState {
            let status = ScreenStreamStatusMessage(
                state: finalState,
                controlMode: "view_only",
                localPointerOverride: false,
                noticeCode: finalState,
                noticeMessage: finalMessage,
                frameRevision: 0,
                targetFPS: 0,
                targetBitrateBps: 0,
                encodedWidth: 0,
                encodedHeight: 0,
                routeMode: session.routeMode,
                clipboardText: nil
            )
            let statusFrame = status.encodeFrame()
            (controlConn ?? mediaConn)?.enqueueStatusOrControl(statusFrame)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(60)) {
                controlConn?.close()
                mediaConn?.close()
            }
        } else {
            controlConn?.close()
            mediaConn?.close()
        }
    }

    private static func mintRandomTicket() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let b64 = Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "scr_" + b64
    }

    private static func sha256Data(_ input: Data) -> Data {
        Data(SHA256.hash(data: input))
    }

    private static func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for index in 0..<lhs.count {
            diff |= lhs[lhs.startIndex + index] ^ rhs[rhs.startIndex + index]
        }
        return diff == 0
    }
}
