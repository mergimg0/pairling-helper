import Foundation

final class AutomationRequestHandler: @unchecked Sendable {
    private static let defaultTerminalControlCacheTTL: TimeInterval = 60.0

    private let validator: RequestValidator
    private let identity: HelperIdentity
    private let permissions: any TerminalPermissionServicing
    private let terminal: any TerminalControlling
    private let probeEvidence: any TerminalProbeEvidenceStoring
    private let screenSessions: (any ScreenStreamSessionManaging)?
    private let now: () -> Date
    private let terminalControlCacheTTL: TimeInterval
    private let controlCacheLock = NSLock()
    private var lastVerifiedTerminalControlAt: Date?

    init(
        validator: RequestValidator,
        identity: HelperIdentity,
        permissions: any TerminalPermissionServicing = MacPermissionService(),
        terminal: any TerminalControlling = AppleTerminalAdapter(),
        probeEvidence: any TerminalProbeEvidenceStoring,
        screenSessions: (any ScreenStreamSessionManaging)? = nil,
        now: @escaping () -> Date = Date.init,
        terminalControlCacheTTL: TimeInterval = AutomationRequestHandler.defaultTerminalControlCacheTTL
    ) {
        self.validator = validator
        self.identity = identity
        self.permissions = permissions
        self.terminal = terminal
        self.probeEvidence = probeEvidence
        self.screenSessions = screenSessions
        self.now = now
        self.terminalControlCacheTTL = terminalControlCacheTTL
    }

    func handle(data: Data, peerUID: uid_t) -> AutomationResponse {
        do {
            let request = try validator.validate(data, peerUID: peerUID)
            return handle(request)
        } catch let error as AutomationValidationError {
            return .failure(
                requestID: AutomationRequest.requestID(in: data),
                helper: identity,
                code: error.code
            )
        } catch {
            return .failure(
                requestID: AutomationRequest.requestID(in: data),
                helper: identity,
                code: .internalError
            )
        }
    }

    private func handle(_ request: AutomationRequest) -> AutomationResponse {
        switch request.operation {
        case .status:
            let readiness = permissions.currentReadiness()
            if !readiness.terminalControlReady {
                invalidateTerminalControlCache()
            }
            return .success(
                requestID: request.requestID,
                helper: identity,
                result: capabilityResult(currentReadiness: readiness)
            )
        case .requestPermissions:
            return requestPermissions(request)
        case .probeTerminal:
            return probeTerminal(request)
        case .readTerminalTab:
            guard case let .terminalTTY(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return readTerminalTab(request, tty: arguments.tty)
        case .inspectTerminalTab:
            guard case let .terminalTTY(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return inspectTerminalTab(request, tty: arguments.tty)
        case .sendTerminalText:
            guard case let .terminalText(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return sendTerminalText(
                request,
                tty: arguments.tty,
                text: arguments.text,
                bracketedPaste: arguments.bracketedPaste
            )
        case .typeTerminalSegments:
            guard case let .terminalSegments(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return typeTerminalSegments(
                request,
                tty: arguments.tty,
                segments: arguments.segments
            )
        case .sendSpecialKey:
            guard case let .specialKey(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return sendSpecialKey(request, tty: arguments.tty, key: arguments.key)
        case .startPairlingSession:
            guard case let .startSession(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return startPairlingSession(
                request,
                command: arguments.command,
                ownershipMarker: arguments.ownershipMarker
            )
        case .closePairlingSession:
            guard case let .closeSession(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return closePairlingSession(
                request,
                tty: arguments.tty,
                ownershipMarker: arguments.ownershipMarker
            )
        case .listScreenSources:
            return listScreenSources(request)
        case .manageScreenSession:
            guard case let .screenManage(arguments) = request.arguments else {
                return invalidRequest(request)
            }
            return manageScreenSession(request, arguments: arguments)
        }
    }

    private func requestPermissions(_ request: AutomationRequest) -> AutomationResponse {
        guard case let .permissionRequest(arguments) = request.arguments else {
            return invalidRequest(request)
        }
        let readiness = permissions.requestPermissions(
            openAccessibilitySettings: arguments.openAccessibilitySettings
        )
        guard readiness.terminalControlReady else {
            return permissionsNeeded(request, readiness: readiness)
        }
        return probeTerminal(request, readiness: readiness)
    }

    private func probeTerminal(
        _ request: AutomationRequest,
        readiness: TerminalPermissionReadiness? = nil
    ) -> AutomationResponse {
        let currentReadiness = readiness ?? permissions.currentReadiness()
        guard currentReadiness.terminalControlReady else {
            return permissionsNeeded(request, readiness: currentReadiness)
        }
        do {
            try terminal.probe()
        } catch {
            return recordProbeFailure(request, readiness: currentReadiness)
        }
        return recordProbeSuccess(request, readiness: currentReadiness)
    }

    private func readTerminalTab(_ request: AutomationRequest, tty: String) -> AutomationResponse {
        let readiness = permissions.currentReadiness()
        guard readiness.automation.state == .granted else {
            return permissionsNeeded(request, readiness: readiness)
        }
        do {
            let snapshot = try terminal.readTab(tty: tty)
            return .success(
                requestID: request.requestID,
                helper: identity,
                result: [
                    "history": .string(snapshot.history),
                    "rows": .number(Double(snapshot.rows)),
                    "columns": .number(Double(snapshot.columns)),
                    "truncated": .bool(snapshot.truncated),
                ]
            )
        } catch let error {
            return terminalFailure(request, error: error, mutationOutcome: .failedBeforeMutation)
        }
    }

    private func inspectTerminalTab(_ request: AutomationRequest, tty: String) -> AutomationResponse {
        let readiness = permissions.currentReadiness()
        guard readiness.automation.state == .granted else {
            return permissionsNeeded(request, readiness: readiness)
        }
        do {
            let inspection = try terminal.inspectTab(tty: tty)
            return .success(
                requestID: request.requestID,
                helper: identity,
                result: [
                    "tty": .string(inspection.tty),
                    "ownership_marker": .string(inspection.ownershipMarker),
                ]
            )
        } catch let error {
            return terminalFailure(request, error: error, mutationOutcome: .failedBeforeMutation)
        }
    }

    private func sendTerminalText(
        _ request: AutomationRequest,
        tty: String,
        text: String,
        bracketedPaste: Bool
    ) -> AutomationResponse {
        if let readinessFailure = ensureTerminalControl(request) {
            return readinessFailure
        }
        do {
            try terminal.sendText(
                tty: tty,
                text: text,
                bracketedPaste: bracketedPaste
            )
            recordVerifiedTerminalControl(at: now())
            return .success(
                requestID: request.requestID,
                helper: identity,
                mutationOutcome: .confirmed
            )
        } catch let error {
            return terminalFailure(request, error: error, mutationOutcome: .outcomeUnknown)
        }
    }

    private func typeTerminalSegments(
        _ request: AutomationRequest,
        tty: String,
        segments: [TerminalInputSegment]
    ) -> AutomationResponse {
        if let readinessFailure = ensureTerminalControl(request) {
            return readinessFailure
        }
        do {
            try terminal.typeSegments(tty: tty, segments: segments)
            recordVerifiedTerminalControl(at: now())
            return .success(
                requestID: request.requestID,
                helper: identity,
                result: ["completed_segments": .number(Double(segments.count))],
                mutationOutcome: .confirmed
            )
        } catch let failure as TerminalSegmentsFailure {
            invalidateTerminalControlCache()
            // Posting had begun, so some of the input may be in the tab.
            return .failure(
                requestID: request.requestID,
                helper: identity,
                code: .operationUnavailable,
                mutationOutcome: .outcomeUnknown,
                result: ["completed_segments": .number(Double(failure.completedSegments))]
            )
        } catch let error {
            return terminalFailure(
                request,
                error: error,
                mutationOutcome: .outcomeUnknown,
                result: ["completed_segments": .number(0)]
            )
        }
    }

    private func sendSpecialKey(_ request: AutomationRequest, tty: String, key: String) -> AutomationResponse {
        if let readinessFailure = ensureTerminalControl(request) {
            return readinessFailure
        }
        do {
            try terminal.sendSpecialKey(tty: tty, key: key)
            recordVerifiedTerminalControl(at: now())
            return .success(
                requestID: request.requestID,
                helper: identity,
                mutationOutcome: .confirmed
            )
        } catch let error {
            return terminalFailure(request, error: error, mutationOutcome: .outcomeUnknown)
        }
    }

    private func startPairlingSession(
        _ request: AutomationRequest,
        command: String,
        ownershipMarker: String
    ) -> AutomationResponse {
        if let readinessFailure = ensureTerminalControl(request) {
            return readinessFailure
        }
        do {
            let tty = try terminal.startPairlingSession(
                command: command,
                ownershipMarker: ownershipMarker
            )
            recordVerifiedTerminalControl(at: now())
            return .success(
                requestID: request.requestID,
                helper: identity,
                result: ["tty": .string(tty)],
                mutationOutcome: .confirmed
            )
        } catch let error {
            return terminalFailure(request, error: error, mutationOutcome: .outcomeUnknown)
        }
    }

    private func closePairlingSession(
        _ request: AutomationRequest,
        tty: String,
        ownershipMarker: String
    ) -> AutomationResponse {
        if let readinessFailure = ensureTerminalControl(request) {
            return readinessFailure
        }
        do {
            try terminal.closeOwnedSession(tty: tty, ownershipMarker: ownershipMarker)
            recordVerifiedTerminalControl(at: now())
            return .success(
                requestID: request.requestID,
                helper: identity,
                mutationOutcome: .confirmed
            )
        } catch let error {
            return terminalFailure(request, error: error, mutationOutcome: .outcomeUnknown)
        }
    }

    private func ensureTerminalControl(_ request: AutomationRequest) -> AutomationResponse? {
        if hasFreshTerminalControlVerification(at: now()) {
            return nil
        }
        let readiness = permissions.currentReadiness()
        guard readiness.terminalControlReady else {
            invalidateTerminalControlCache()
            return permissionsNeeded(request, readiness: readiness)
        }
        do {
            try terminal.probe()
        } catch {
            invalidateTerminalControlCache()
            return recordProbeFailure(request, readiness: readiness, mutationOutcome: .failedBeforeMutation)
        }
        return probePersistenceFailureOrNil(request, readiness: readiness)
    }

    private func hasFreshTerminalControlVerification(at timestamp: Date) -> Bool {
        guard terminalControlCacheTTL > 0 else { return false }
        controlCacheLock.lock()
        let verifiedAt = lastVerifiedTerminalControlAt
        controlCacheLock.unlock()
        guard let verifiedAt else { return false }
        let elapsed = timestamp.timeIntervalSince(verifiedAt)
        return elapsed >= 0 && elapsed < terminalControlCacheTTL
    }

    private func recordVerifiedTerminalControl(at timestamp: Date) {
        controlCacheLock.lock()
        lastVerifiedTerminalControlAt = timestamp
        controlCacheLock.unlock()
    }

    private func invalidateTerminalControlCache() {
        controlCacheLock.lock()
        lastVerifiedTerminalControlAt = nil
        controlCacheLock.unlock()
    }

    private func recordProbeSuccess(
        _ request: AutomationRequest,
        readiness: TerminalPermissionReadiness
    ) -> AutomationResponse {
        let evidence = TerminalProbeEvidence(
            state: .granted,
            checkedAt: now(),
            helperVersion: identity.version
        )
        do {
            try probeEvidence.save(evidence)
        } catch {
            invalidateTerminalControlCache()
            return .failure(
                requestID: request.requestID,
                helper: identity,
                code: .helperUnavailable,
                result: capabilityResult(currentReadiness: readiness, probe: evidence)
            )
        }
        recordVerifiedTerminalControl(at: evidence.checkedAt)
        return .success(
            requestID: request.requestID,
            helper: identity,
            result: capabilityResult(currentReadiness: readiness, probe: evidence)
        )
    }

    private func recordProbeFailure(
        _ request: AutomationRequest,
        readiness: TerminalPermissionReadiness,
        mutationOutcome: MutationOutcome? = nil
    ) -> AutomationResponse {
        invalidateTerminalControlCache()
        let evidence = TerminalProbeEvidence(
            state: .probeFailed,
            checkedAt: now(),
            helperVersion: identity.version
        )
        try? probeEvidence.save(evidence)
        return .failure(
            requestID: request.requestID,
            helper: identity,
            code: .terminalProbeFailed,
            mutationOutcome: mutationOutcome,
            result: capabilityResult(currentReadiness: readiness, probe: evidence)
        )
    }

    private func probePersistenceFailureOrNil(
        _ request: AutomationRequest,
        readiness: TerminalPermissionReadiness
    ) -> AutomationResponse? {
        let evidence = TerminalProbeEvidence(
            state: .granted,
            checkedAt: now(),
            helperVersion: identity.version
        )
        do {
            try probeEvidence.save(evidence)
            recordVerifiedTerminalControl(at: evidence.checkedAt)
            return nil
        } catch {
            invalidateTerminalControlCache()
            return .failure(
                requestID: request.requestID,
                helper: identity,
                code: .helperUnavailable,
                mutationOutcome: .failedBeforeMutation,
                result: capabilityResult(currentReadiness: readiness, probe: evidence)
            )
        }
    }

    private func permissionsNeeded(
        _ request: AutomationRequest,
        readiness: TerminalPermissionReadiness
    ) -> AutomationResponse {
        invalidateTerminalControlCache()
        return .failure(
            requestID: request.requestID,
            helper: identity,
            code: .macPermissionsNeeded,
            mutationOutcome: request.operation.isMutation ? .failedBeforeMutation : nil,
            result: capabilityResult(currentReadiness: readiness)
        )
    }

    private func terminalFailure(
        _ request: AutomationRequest,
        error: Error,
        mutationOutcome: MutationOutcome?,
        result: [String: JSONValue]? = nil
    ) -> AutomationResponse {
        let typedError = error as? AppleTerminalAdapterError
        if typedError != .unsupportedSpecialKey {
            invalidateTerminalControlCache()
        }
        let code: AutomationErrorCode
        let resolvedOutcome: MutationOutcome?
        switch typedError {
        case .terminalTabNotFound:
            code = .terminalTabNotFound
            resolvedOutcome = .failedBeforeMutation
        case .terminalTabAmbiguous:
            code = .terminalTabAmbiguous
            resolvedOutcome = .failedBeforeMutation
        case .ownershipMismatch:
            code = .ownershipMismatch
            resolvedOutcome = .failedBeforeMutation
        case .unsupportedSpecialKey:
            code = .unsupportedSpecialKey
            resolvedOutcome = .failedBeforeMutation
        default:
            code = .operationUnavailable
            resolvedOutcome = mutationOutcome
        }
        return .failure(
            requestID: request.requestID,
            helper: identity,
            code: code,
            mutationOutcome: resolvedOutcome,
            result: result
        )
    }

    private func capabilityResult(
        currentReadiness: TerminalPermissionReadiness,
        probe: TerminalProbeEvidence? = nil
    ) -> [String: JSONValue] {
        let capability = TerminalControlCapability(
            helper: identity,
            accessibility: currentReadiness.accessibility,
            automation: currentReadiness.automation,
            probe: probe ?? probeEvidence.latest(),
            checkedAt: now()
        )
        return ["terminal_capability": capability.jsonValue()]
    }

    private func invalidRequest(_ request: AutomationRequest) -> AutomationResponse {
        .failure(requestID: request.requestID, helper: identity, code: .invalidRequest)
    }

    private func listScreenSources(_ request: AutomationRequest) -> AutomationResponse {
        guard let screenSessions else {
            return .failure(requestID: request.requestID, helper: identity, code: .helperUnavailable)
        }
        let catalog = screenSessions.listSources()
        return .success(
            requestID: request.requestID,
            helper: identity,
            result: ["screen_sources": catalog.jsonValue()]
        )
    }

    private func manageScreenSession(
        _ request: AutomationRequest,
        arguments: ScreenSessionManageArguments
    ) -> AutomationResponse {
        guard let screenSessions else {
            return .failure(requestID: request.requestID, helper: identity, code: .helperUnavailable)
        }
        do {
            switch arguments.action {
            case "start":
                let receipt = try screenSessions.startSession(request: arguments)
                return .success(
                    requestID: request.requestID,
                    helper: identity,
                    result: ["screen_session": receipt.jsonValue()],
                    mutationOutcome: .confirmed
                )
            case "upgrade_control":
                guard let sessionID = arguments.sessionID, !sessionID.isEmpty else {
                    return invalidRequest(request)
                }
                let receipt = try screenSessions.upgradeControl(
                    sessionID: sessionID,
                    deviceID: arguments.deviceID,
                    installID: arguments.installID,
                    promptPermissions: arguments.promptPermissions ?? false
                )
                return .success(
                    requestID: request.requestID,
                    helper: identity,
                    result: ["screen_control": receipt.jsonValue()],
                    mutationOutcome: .confirmed
                )
            case "downgrade_view":
                guard let sessionID = arguments.sessionID, !sessionID.isEmpty else {
                    return invalidRequest(request)
                }
                let receipt = try screenSessions.downgradeToViewOnly(
                    sessionID: sessionID,
                    deviceID: arguments.deviceID,
                    installID: arguments.installID
                )
                return .success(
                    requestID: request.requestID,
                    helper: identity,
                    result: ["screen_control": receipt.jsonValue()],
                    mutationOutcome: .confirmed
                )
            case "stop":
                screenSessions.stopSession(
                    sessionID: arguments.sessionID,
                    deviceID: arguments.deviceID
                )
                return .success(
                    requestID: request.requestID,
                    helper: identity,
                    result: ["stopped": .bool(true)],
                    mutationOutcome: .confirmed
                )
            case "request_permissions":
                let catalog = screenSessions.requestScreenPermissions(
                    openSettings: arguments.promptPermissions ?? true
                )
                return .success(
                    requestID: request.requestID,
                    helper: identity,
                    result: ["screen_sources": catalog.jsonValue()],
                    mutationOutcome: .confirmed
                )
            default:
                return invalidRequest(request)
            }
        } catch let error as AutomationValidationError {
            return .failure(
                requestID: request.requestID,
                helper: identity,
                code: error.code,
                mutationOutcome: .failedBeforeMutation
            )
        } catch {
            return .failure(
                requestID: request.requestID,
                helper: identity,
                code: .operationUnavailable,
                mutationOutcome: .failedBeforeMutation
            )
        }
    }
}

private extension ShareableDisplayDescriptor {
    func jsonValue() -> JSONValue {
        .object([
            "display_id": .number(Double(displayID)),
            "title": .string(title),
            "width_pt": .number(Double(widthPt)),
            "height_pt": .number(Double(heightPt)),
            "backing_scale": .number(backingScale),
            "is_main": .bool(isMain),
        ])
    }
}

private extension ShareableWindowDescriptor {
    func jsonValue() -> JSONValue {
        .object([
            "window_id": .number(Double(windowID)),
            "title": .string(title),
            "app_name": .string(appName),
            "bundle_id": .string(bundleID),
            "width_pt": .number(Double(widthPt)),
            "height_pt": .number(Double(heightPt)),
            "owner_pid": .number(Double(ownerPID)),
            "is_on_screen": .bool(isOnScreen),
        ])
    }
}

private extension ScreenSourcesCatalog {
    func jsonValue() -> JSONValue {
        .object([
            "screen_recording_state": .string(screenRecordingState),
            "accessibility_state": .string(accessibilityState),
            "post_event_state": .string(postEventState),
            "mac_locked": .bool(macLocked),
            "displays": .array(displays.map { $0.jsonValue() }),
            "windows": .array(windows.map { $0.jsonValue() }),
        ])
    }
}

private extension ScreenSessionStartReceipt {
    func jsonValue() -> JSONValue {
        var dict: [String: JSONValue] = [
            "session_id": .string(sessionID),
            "ticket": .string(ticket),
            "expires_at_ms": .number(Double(expiresAtEpochMs)),
            "media_socket_path": .string(mediaSocketPath),
            "control_mode": .string(controlMode),
        ]
        if let inputTicket {
            dict["input_ticket"] = .string(inputTicket)
        }
        return .object(dict)
    }
}

private extension ScreenSessionControlReceipt {
    func jsonValue() -> JSONValue {
        .object([
            "session_id": .string(sessionID),
            "control_mode": .string(controlMode),
            "accessibility_state": .string(accessibilityState),
            "post_event_state": .string(postEventState),
        ])
    }
}

private extension AutomationOperation {
    var isMutation: Bool {
        switch self {
        case .sendTerminalText, .typeTerminalSegments, .sendSpecialKey,
             .startPairlingSession, .closePairlingSession, .manageScreenSession:
            true
        case .status, .requestPermissions, .probeTerminal, .readTerminalTab,
             .inspectTerminalTab, .listScreenSources:
            false
        }
    }
}
