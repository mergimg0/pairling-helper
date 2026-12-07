import Darwin
import Foundation
import XCTest
@testable import PairlingAutomation

private struct HandlerCapabilityStore: SetupCapabilityStore {
    let result: SetupCapabilityValidation

    func consume(_: String, now _: Date) -> SetupCapabilityValidation {
        result
    }
}

private final class HandlerPermissionService: TerminalPermissionServicing {
    let readiness: TerminalPermissionReadiness
    private(set) var statusCalls = 0
    private(set) var requestCalls = 0

    init(readiness: TerminalPermissionReadiness) {
        self.readiness = readiness
    }

    func currentReadiness() -> TerminalPermissionReadiness {
        statusCalls += 1
        return readiness
    }

    func requestPermissions(openAccessibilitySettings _: Bool) -> TerminalPermissionReadiness {
        requestCalls += 1
        return readiness
    }
}

private final class HandlerTerminal: TerminalControlling {
    var probeError: Error?
    var readError: Error?
    var typeError: Error?
    private(set) var probeCalls = 0
    private(set) var sentTexts: [(tty: String, text: String, bracketedPaste: Bool)] = []
    private(set) var typedSegments: [(tty: String, segments: [TerminalInputSegment])] = []
    func probe() throws {
        probeCalls += 1
        if let probeError {
            throw probeError
        }
    }

    func readTab(tty _: String) throws -> TerminalTabSnapshot {
        if let readError {
            throw readError
        }
        return TerminalTabSnapshot(history: "history", rows: 24, columns: 80, truncated: false)
    }

    func inspectTab(tty: String) throws -> TerminalTabInspection {
        TerminalTabInspection(tty: tty, ownershipMarker: "pairling:test")
    }

    func sendText(tty: String, text: String, bracketedPaste: Bool) throws {
        sentTexts.append((tty, text, bracketedPaste))
    }

    func typeSegments(tty: String, segments: [TerminalInputSegment]) throws {
        if let typeError {
            throw typeError
        }
        typedSegments.append((tty, segments))
    }

    func sendSpecialKey(tty _: String, key _: String) throws {}

    func sendEscape(tty _: String) throws {}

    func startPairlingSession(command _: String, ownershipMarker _: String) throws -> String {
        "/dev/ttys9"
    }

    func closeOwnedSession(tty _: String, ownershipMarker _: String) throws {}
}

private final class HandlerProbeEvidenceStore: TerminalProbeEvidenceStoring {
    private(set) var evidence: TerminalProbeEvidence?
    var saveError: Error?

    func latest() -> TerminalProbeEvidence? {
        evidence
    }

    func save(_ evidence: TerminalProbeEvidence) throws {
        if let saveError {
            throw saveError
        }
        self.evidence = evidence
    }
}

final class AutomationRequestHandlerTests: XCTestCase {
    private let ownerUID = getuid()
    private let localSecret = Data(repeating: 7, count: 32)
    private let timestamp = Date(timeIntervalSince1970: 1_754_083_200)

    func testStatusUsesNonPromptingReadinessAndReportsBlockingCapability() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness())
        let terminal = HandlerTerminal()
        let probeStore = HandlerProbeEvidenceStore()
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: probeStore
        )

        let response = handler.handle(data: try request(operation: .status, arguments: .none), peerUID: ownerUID)

        XCTAssertTrue(response.ok)
        XCTAssertEqual(permissions.statusCalls, 1)
        XCTAssertEqual(permissions.requestCalls, 0)
        XCTAssertEqual(terminal.probeCalls, 0)
        XCTAssertEqual(capabilityValue(response, key: "terminal_control_ready"), .bool(false))
        guard case let .object(probe)? = capabilityValue(response, key: "terminal_probe") else {
            return XCTFail("Expected terminal probe capability.")
        }
        XCTAssertEqual(probe["state"], .string(PermissionState.probeFailed.rawValue))
    }

    func testTerminalMutationFailsClosedWithoutPermissions() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness())
        let terminal = HandlerTerminal()
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: HandlerProbeEvidenceStore()
        )
        let request = try request(
            operation: .sendTerminalText,
            arguments: .terminalText(TerminalTextArguments(
                tty: "/dev/ttys8",
                text: "echo ignored",
                bracketedPaste: true
            ))
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertFalse(response.ok)
        XCTAssertEqual(response.error?.code, .macPermissionsNeeded)
        XCTAssertEqual(response.mutationOutcome, .failedBeforeMutation)
        XCTAssertEqual(terminal.probeCalls, 0)
        XCTAssertTrue(terminal.sentTexts.isEmpty)
    }

    func testMissingTerminalTabReturnsTypedFailureBeforeMutation() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        terminal.readError = AppleTerminalAdapterError.terminalTabNotFound
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: HandlerProbeEvidenceStore()
        )
        let request = try request(
            operation: .readTerminalTab,
            arguments: .terminalTTY(TerminalTTYArguments(tty: "/dev/ttys8"))
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertFalse(response.ok)
        XCTAssertEqual(response.error?.code, .terminalTabNotFound)
        XCTAssertEqual(response.mutationOutcome, .failedBeforeMutation)
    }

    func testTerminalMutationProbesAndThenReportsConfirmedOutcome() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        let probeStore = HandlerProbeEvidenceStore()
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: probeStore
        )
        let request = try request(
            operation: .sendTerminalText,
            arguments: .terminalText(TerminalTextArguments(
                tty: "/dev/ttys8",
                text: "echo ready",
                bracketedPaste: true
            ))
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertTrue(response.ok)
        XCTAssertEqual(response.mutationOutcome, .confirmed)
        XCTAssertEqual(terminal.probeCalls, 1)
        XCTAssertEqual(terminal.sentTexts.count, 1)
        XCTAssertEqual(terminal.sentTexts.first?.bracketedPaste, true)
        XCTAssertEqual(probeStore.evidence?.state, .granted)
    }

    func testTypeTerminalSegmentsProbesOnceAndConfirmsEverySegment() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: HandlerProbeEvidenceStore()
        )
        let segments: [TerminalInputSegment] = [.key("down"), .text("hello\r")]
        let request = try request(
            operation: .typeTerminalSegments,
            arguments: .terminalSegments(TerminalSegmentsArguments(
                tty: "/dev/ttys8",
                segments: segments
            ))
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertTrue(response.ok)
        XCTAssertEqual(response.mutationOutcome, .confirmed)
        XCTAssertEqual(response.result?["completed_segments"], .number(2))
        XCTAssertEqual(terminal.probeCalls, 1)
        XCTAssertEqual(terminal.typedSegments.count, 1)
        XCTAssertEqual(terminal.typedSegments.first?.tty, "/dev/ttys8")
        XCTAssertEqual(terminal.typedSegments.first?.segments, segments)
        XCTAssertTrue(terminal.sentTexts.isEmpty)
    }

    func testAmbiguousTypeTerminalTargetFailsBeforeMutation() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        terminal.typeError = AppleTerminalAdapterError.terminalTabAmbiguous
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: HandlerProbeEvidenceStore()
        )
        let request = try request(
            operation: .typeTerminalSegments,
            arguments: .terminalSegments(TerminalSegmentsArguments(
                tty: "/dev/ttys8",
                segments: [.text("hello")]
            ))
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertFalse(response.ok)
        XCTAssertEqual(response.error?.code, .terminalTabAmbiguous)
        XCTAssertEqual(response.mutationOutcome, .failedBeforeMutation)
        XCTAssertEqual(response.result?["completed_segments"], .number(0))
    }

    func testTypeTerminalSegmentsReportsAPartialFailureAsUnknownWithItsCount() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        terminal.typeError = TerminalSegmentsFailure(completedSegments: 2)
        let handler = makeHandler(
            capabilities: .missing,
            permissions: permissions,
            terminal: terminal,
            probeStore: HandlerProbeEvidenceStore()
        )
        let request = try request(
            operation: .typeTerminalSegments,
            arguments: .terminalSegments(TerminalSegmentsArguments(
                tty: "/dev/ttys8",
                segments: [.key("down"), .key("down"), .key("down"), .text("\r")]
            ))
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertFalse(response.ok)
        XCTAssertEqual(response.error?.code, .operationUnavailable)
        XCTAssertEqual(response.mutationOutcome, .outcomeUnknown)
        XCTAssertEqual(response.result?["completed_segments"], .number(2))
    }

    func testInvalidTypeTerminalSegmentsAreRefusedBeforeTerminalIsTouched() throws {
        let oversizedText = String(
            repeating: "a",
            count: PairlingAutomationConstants.maximumTextBytes
        )
        let refused: [(AutomationErrorCode, String, [TerminalInputSegment])] = [
            (.invalidTTY, "/dev/pts/4", [.text("hello")]),
            (.unsupportedSpecialKey, "/dev/ttys8", [.text("hello"), .key("return")]),
            (.textTooLarge, "/dev/ttys8", [.text(oversizedText), .key("down"), .text("a")]),
            (.invalidRequest, "/dev/ttys8", []),
            (.invalidRequest, "/dev/ttys8", [.key("down"), .text("")]),
        ]
        for (code, tty, segments) in refused {
            let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
            let terminal = HandlerTerminal()
            let handler = makeHandler(
                capabilities: .missing,
                permissions: permissions,
                terminal: terminal,
                probeStore: HandlerProbeEvidenceStore()
            )
            let request = try request(
                operation: .typeTerminalSegments,
                arguments: .terminalSegments(TerminalSegmentsArguments(
                    tty: tty,
                    segments: segments
                ))
            )

            let response = handler.handle(data: request, peerUID: ownerUID)

            XCTAssertFalse(response.ok)
            XCTAssertEqual(response.error?.code, code)
            XCTAssertEqual(permissions.statusCalls, 0)
            XCTAssertEqual(terminal.probeCalls, 0)
            XCTAssertTrue(terminal.typedSegments.isEmpty)
        }
    }

    func testPermissionRequestRequiresCapabilityAndReturnsProbeFailure() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        terminal.probeError = POSIXError(.EACCES)
        let handler = makeHandler(
            capabilities: .valid,
            permissions: permissions,
            terminal: terminal,
            probeStore: HandlerProbeEvidenceStore()
        )
        let request = try request(
            operation: .requestPermissions,
            arguments: .permissionRequest(PermissionRequestArguments(openAccessibilitySettings: false)),
            setupCapability: "fresh-capability"
        )

        let response = handler.handle(data: request, peerUID: ownerUID)

        XCTAssertFalse(response.ok)
        XCTAssertEqual(response.error?.code, .terminalProbeFailed)
        XCTAssertEqual(permissions.requestCalls, 1)
        XCTAssertEqual(terminal.probeCalls, 1)
    }

    func testActiveTerminalMutationsRefreshControlCacheWithoutReprobing() throws {
        let permissions = HandlerPermissionService(readiness: makeReadiness(granted: true))
        let terminal = HandlerTerminal()
        let probeStore = HandlerProbeEvidenceStore()
        var currentTime = timestamp
        let handler = AutomationRequestHandler(
            validator: RequestValidator(
                localSecret: localSecret,
                ownerUID: ownerUID,
                capabilityStore: HandlerCapabilityStore(result: .missing),
                now: { currentTime }
            ),
            identity: HelperIdentity(
                bundleID: PairlingAutomationConstants.expectedBundleID,
                version: "test",
                executablePath: "/test/PairlingAutomation"
            ),
            permissions: permissions,
            terminal: terminal,
            probeEvidence: probeStore,
            now: { currentTime },
            terminalControlCacheTTL: 10.0
        )

        let payload = try request(
            operation: .sendSpecialKey,
            arguments: .specialKey(SpecialKeyArguments(tty: "/dev/ttys8", key: "enter"))
        )
        XCTAssertTrue(handler.handle(data: payload, peerUID: ownerUID).ok)
        XCTAssertEqual(terminal.probeCalls, 1)

        // Advance 7s twice (14s > 10s TTL from start, but each step < 10s since last verified mutation).
        currentTime = currentTime.addingTimeInterval(7.0)
        XCTAssertTrue(handler.handle(data: payload, peerUID: ownerUID).ok)
        currentTime = currentTime.addingTimeInterval(7.0)
        XCTAssertTrue(handler.handle(data: payload, peerUID: ownerUID).ok)
        XCTAssertEqual(terminal.probeCalls, 1)

        // Going idle past TTL triggers a fresh probe.
        currentTime = currentTime.addingTimeInterval(11.0)
        XCTAssertTrue(handler.handle(data: payload, peerUID: ownerUID).ok)
        XCTAssertEqual(terminal.probeCalls, 2)
    }

    func testScreenCatalogDirectJSONValueMatchesExpectedSchema() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("pairling-handler-screen-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let sessionManager = ScreenStreamSessionManager(
            root: tempRoot,
            lockMonitor: MacSessionLockMonitor(startMonitoring: false, evaluateSnapshot: { false }),
            startCaptureEnabled: false,
            sourceEnumerator: { _ in
                ScreenSourcesCatalog(
                    screenRecordingState: "granted",
                    accessibilityState: "granted",
                    postEventState: "not_granted",
                    macLocked: false,
                    displays: [
                        ShareableDisplayDescriptor(
                            displayID: 7,
                            title: "Studio Display",
                            widthPt: 2560,
                            heightPt: 1440,
                            backingScale: 2.0,
                            isMain: true
                        ),
                    ],
                    windows: []
                )
            }
        )
        let handler = AutomationRequestHandler(
            validator: RequestValidator(
                localSecret: localSecret,
                ownerUID: ownerUID,
                capabilityStore: HandlerCapabilityStore(result: .missing),
                now: { self.timestamp }
            ),
            identity: HelperIdentity(
                bundleID: PairlingAutomationConstants.expectedBundleID,
                version: "test",
                executablePath: "/test/PairlingAutomation"
            ),
            permissions: HandlerPermissionService(readiness: makeReadiness(granted: true)),
            terminal: HandlerTerminal(),
            probeEvidence: HandlerProbeEvidenceStore(),
            screenSessions: sessionManager,
            now: { self.timestamp }
        )

        let resp = handler.handle(data: try request(operation: .listScreenSources, arguments: .none), peerUID: ownerUID)
        XCTAssertTrue(resp.ok)
        guard case let .object(sources)? = resp.result?["screen_sources"],
              case let .array(displays)? = sources["displays"],
              case let .object(firstDisplay)? = displays.first else {
            return XCTFail("Expected structured screen_sources payload.")
        }
        XCTAssertEqual(sources["screen_recording_state"], .string("granted"))
        XCTAssertEqual(sources["post_event_state"], .string("not_granted"))
        XCTAssertEqual(firstDisplay["display_id"], .number(7))
        XCTAssertEqual(firstDisplay["title"], .string("Studio Display"))
        XCTAssertEqual(firstDisplay["is_main"], .bool(true))
    }

    private func makeHandler(
        capabilities: SetupCapabilityValidation,
        permissions: any TerminalPermissionServicing,
        terminal: any TerminalControlling,
        probeStore: any TerminalProbeEvidenceStoring
    ) -> AutomationRequestHandler {
        AutomationRequestHandler(
            validator: RequestValidator(
                localSecret: localSecret,
                ownerUID: ownerUID,
                capabilityStore: HandlerCapabilityStore(result: capabilities),
                now: { self.timestamp }
            ),
            identity: HelperIdentity(
                bundleID: PairlingAutomationConstants.expectedBundleID,
                version: "test",
                executablePath: "/test/PairlingAutomation"
            ),
            permissions: permissions,
            terminal: terminal,
            probeEvidence: probeStore,
            now: { self.timestamp }
        )
    }

    private func makeReadiness(granted: Bool = false) -> TerminalPermissionReadiness {
        let state: PermissionState = granted ? .granted : .notGranted
        return TerminalPermissionReadiness(
            accessibility: MacPermissionCheck(state: state, osStatus: granted ? 0 : nil),
            automation: MacPermissionCheck(state: state, osStatus: granted ? 0 : -1743)
        )
    }

    private func request(
        operation: AutomationOperation,
        arguments: AutomationArguments,
        setupCapability: String? = nil
    ) throws -> Data {
        try JSONEncoder().encode(
            AutomationRequest(
                schemaVersion: PairlingAutomationConstants.schemaVersion,
                requestID: UUID(),
                operation: operation,
                arguments: arguments,
                timeoutMilliseconds: PairlingAutomationConstants.minimumTimeoutMilliseconds,
                authentication: localSecret.base64EncodedString(),
                setupCapability: setupCapability
            )
        )
    }

    private func capabilityValue(_ response: AutomationResponse, key: String) -> JSONValue? {
        guard case let .object(capability)? = response.result?["terminal_capability"] else {
            return nil
        }
        return capability[key]
    }
}
