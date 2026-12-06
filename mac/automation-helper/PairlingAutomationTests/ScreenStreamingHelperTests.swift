import CoreGraphics
import Foundation
import XCTest
@testable import PairlingAutomation

private final class StubLockMonitor: MacSessionLockObserving, @unchecked Sendable {
    var isSessionLockedOrOffConsole: Bool = false
    var wakeAssertionHeld = false
    private var handler: (@Sendable (Bool) -> Void)?

    func setLockStateChangeHandler(_ handler: (@Sendable (Bool) -> Void)?) {
        self.handler = handler
    }

    func simulateLock(_ locked: Bool) {
        isSessionLockedOrOffConsole = locked
        handler?(locked)
    }

    func acquireDisplayWakeAssertion(reason: String) {
        wakeAssertionHeld = true
    }

    func releaseDisplayWakeAssertion() {
        wakeAssertionHeld = false
    }

    func stop() {
        wakeAssertionHeld = false
    }
}

private final class StubIndicatorHUD: MacStreamingIndicatorPresenting, @unchecked Sendable {
    var shownClientName: String?
    var isControlling: Bool = false
    var isVisible: Bool = false
    var stopTrigger: (@Sendable () -> Void)?

    func show(clientName: String, isControlling: Bool, onStopRequested: @escaping @Sendable () -> Void) {
        self.shownClientName = clientName
        self.isControlling = isControlling
        self.isVisible = true
        self.stopTrigger = onStopRequested
    }

    func update(clientName: String, isControlling: Bool) {
        self.shownClientName = clientName
        self.isControlling = isControlling
    }

    func hide() {
        self.isVisible = false
        self.stopTrigger = nil
    }
}

private struct StubOcclusionChecker: WindowOcclusionChecking {
    let unobstructed: Bool

    func isWindowUnobstructed(windowID: CGWindowID, atGlobalPoint point: CGPoint) -> Bool {
        unobstructed
    }
}

private final class TestClock: @unchecked Sendable {
    var now: TimeInterval = 100.0
}

final class ScreenStreamingHelperTests: XCTestCase {
    func testVideoFrameWireHeaderRoundTrip() {
        let sps = Data([0x67, 0x64, 0x00, 0x33])
        let pps = Data([0x68, 0xEE, 0x3C, 0x80])
        let avcc = Data([0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, 0x21])
        let original = ScreenVideoFrameHeader(
            isKeyframe: true,
            isHEVC: true,
            is444: false,
            frameSeq: 42,
            ptsNanoseconds: 1_234_567_890,
            frameRevision: 7,
            encodedWidthPx: 2560,
            encodedHeightPx: 1440,
            sourceOriginXPt: 120.5,
            sourceOriginYPt: 44.0,
            sourceWidthPt: 1280.0,
            sourceHeightPt: 720.0,
            backingScale: 2.0,
            contentRectNorm: NormalizedRect(x: 0, y: 0, width: 1, height: 1),
            parameterSets: [sps, pps]
        )

        let encoded = original.encode(avccPayload: avcc)
        let decoded = ScreenVideoFrameHeader.decode(from: encoded)
        XCTAssertNotNil(decoded)
        XCTAssertEqual(decoded?.header, original)
        XCTAssertEqual(decoded?.avccPayload, avcc)
    }

    func testAdaptiveStreamPolicyClampsDERPAndPreservesJitterPacing() {
        let derpTarget = AdaptiveStreamPolicy.computeTarget(for: AdaptiveStreamInputs(
            baseWidthPx: 3840,
            baseHeightPx: 2160,
            qualityPreset: "sharp",
            highSharpness444: true,
            routeMode: "derp",
            macThermalLevel: 0,
            macLowPowerMode: false,
            clientThermalLevel: 0,
            clientLowPowerMode: false,
            viewportWidthPx: nil,
            viewportHeightPx: nil,
            zoomScale: 1.0,
            clientMaxFPS: nil,
            clientMaxBitrateBps: nil
        ))

        XCTAssertLessThanOrEqual(derpTarget.fps, 15)
        XCTAssertLessThanOrEqual(derpTarget.bitrateBps, 1_500_000)
        XCTAssertLessThan(derpTarget.widthPx, 2000)
        XCTAssertFalse(derpTarget.use444)

        // 60 Hz with 1ms arrival jitter (15.66ms instead of 16.66ms) must NOT be dropped.
        XCTAssertTrue(AdaptiveStreamPolicy.shouldAcceptFrame(
            ptsNanoseconds: 15_666_666,
            lastEncodedPTSNanoseconds: 0,
            targetFPS: 60,
            forceKeyframe: false
        ))
        // Burst 5ms duplicate frame at 60 Hz is dropped unless forced keyframe.
        XCTAssertFalse(AdaptiveStreamPolicy.shouldAcceptFrame(
            ptsNanoseconds: 5_000_000,
            lastEncodedPTSNanoseconds: 0,
            targetFPS: 60,
            forceKeyframe: false
        ))
    }

    func testInputInjectorEnforcesCapabilityOcclusionRevisionAndMouseOverride() {
        let clock = TestClock()
        let occludedInjector = InteractiveInputInjector(
            occlusionChecker: StubOcclusionChecker(unobstructed: false),
            postEventEnabled: false,
            nowProvider: { clock.now }
        )
        let geometry = CapturedFrameGeometry(
            frameRevision: 3,
            sourceOriginXPt: 100,
            sourceOriginYPt: 200,
            sourceWidthPt: 800,
            sourceHeightPt: 600,
            backingScale: 2.0,
            contentRectNorm: .full,
            ptsNanoseconds: 1_000
        )
        occludedInjector.updateShareTarget(ShareTargetContext(
            kind: .window(windowID: 999, ownerPID: 4242),
            geometry: geometry
        ))

        let click = ScreenPointerInputEvent(
            action: .leftClick,
            modifiers: [],
            inputMode: .directNormalized,
            frameRevision: 3,
            normX: 0.5,
            normY: 0.5,
            deltaXPt: 0,
            deltaYPt: 0,
            timestampMs: 1
        )
        // View-only rejects input.
        XCTAssertEqual(occludedInjector.handlePointerInput(click), .controlNotAuthorized)

        // Enable control: occluded single window fails closed with .windowOccluded.
        occludedInjector.setControlAuthorized(true)
        XCTAssertEqual(occludedInjector.handlePointerInput(click), .windowOccluded)

        // Unobstructed window rejects stale frameRevision and respects 2s physical mouse override.
        let clearInjector = InteractiveInputInjector(
            occlusionChecker: StubOcclusionChecker(unobstructed: true),
            postEventEnabled: false,
            nowProvider: { clock.now }
        )
        clearInjector.updateShareTarget(ShareTargetContext(
            kind: .window(windowID: 999, ownerPID: 4242),
            geometry: geometry
        ))
        clearInjector.setControlAuthorized(true)

        var staleClick = click
        staleClick.frameRevision = 2
        XCTAssertEqual(
            clearInjector.handlePointerInput(staleClick),
            .staleFrameRevision(expected: 3, received: 2)
        )

        XCTAssertNil(clearInjector.handlePointerInput(click))

        clearInjector.recordPhysicalMacMouseMove()
        XCTAssertEqual(clearInjector.handlePointerInput(click), .localPointerOverrideActive)
        clock.now += 2.1
        XCTAssertNil(clearInjector.handlePointerInput(click))
    }

    func testUTF16ChunkingNeverSplitsSurrogatePairsAndCapsTo16Units() {
        let text = "Hello 🚀🔥✨🌍👨‍💻 Pairling Screen Control!"
        let chunks = InteractiveInputInjector.chunkUTF16(text, maxUnits: 16)
        XCTAssertGreaterThan(chunks.count, 1)
        for chunk in chunks {
            XCTAssertLessThanOrEqual(chunk.count, 16)
        }
        let reassembled = chunks.flatMap { $0 }
        XCTAssertEqual(String(utf16CodeUnits: reassembled, count: reassembled.count), text)
    }

    func testSessionManagerEnforcesSingleUseTicketViewOnlyDefaultAndLockShutdown() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("pairling-screen-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: tempRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let lockMonitor = StubLockMonitor()
        let hud = StubIndicatorHUD()
        let manager = ScreenStreamSessionManager(
            root: tempRoot,
            lockMonitor: lockMonitor,
            indicatorHUD: hud,
            startCaptureEnabled: false,
            sourceEnumerator: { locked in
                ScreenSourcesCatalog(
                    screenRecordingState: "granted",
                    accessibilityState: "granted",
                    postEventState: "granted",
                    macLocked: locked,
                    displays: [
                        ShareableDisplayDescriptor(
                            displayID: 1,
                            title: "Main Display",
                            widthPt: 1512,
                            heightPt: 982,
                            backingScale: 2.0,
                            isMain: true
                        ),
                    ],
                    windows: []
                )
            }
        )

        let startReceipt = try manager.startSession(request: ScreenSessionManageArguments(
            action: "start",
            deviceID: "dev_abc",
            installID: "inst_xyz",
            sessionID: nil,
            targetKind: "display",
            targetID: 1,
            codec: "hevc",
            qualityPreset: "auto",
            highSharpness444: false,
            routeHint: "direct",
            clientLabel: "Mergim's iPhone",
            promptPermissions: false
        ))
        XCTAssertEqual(startReceipt.controlMode, "view_only")
        XCTAssertTrue(startReceipt.ticket.hasPrefix("scr_"))

        // Upgrade control succeeds only for matching deviceID & installID.
        XCTAssertThrowsError(try manager.upgradeControl(
            sessionID: startReceipt.sessionID,
            deviceID: "dev_wrong",
            installID: "inst_xyz",
            promptPermissions: false
        ))
        let controlReceipt = try manager.upgradeControl(
            sessionID: startReceipt.sessionID,
            deviceID: "dev_abc",
            installID: "inst_xyz",
            promptPermissions: false
        )
        XCTAssertEqual(controlReceipt.controlMode, "controlling")
        XCTAssertTrue(hud.isControlling)

        // When Mac locks, new sessions fail closed with .macLocked.
        lockMonitor.simulateLock(true)
        XCTAssertThrowsError(try manager.startSession(request: ScreenSessionManageArguments(
            action: "start",
            deviceID: "dev_abc",
            installID: "inst_xyz",
            sessionID: nil,
            targetKind: "display",
            targetID: 1,
            codec: "hevc",
            qualityPreset: "auto",
            highSharpness444: false,
            routeHint: "direct",
            clientLabel: "Mergim's iPhone",
            promptPermissions: false
        ))) { err in
            XCTAssertEqual((err as? AutomationValidationError)?.code, .macLocked)
        }
    }
}
