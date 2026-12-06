import CoreGraphics
import CoreMedia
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

    func testRetinaContentRectNeverCropsFullDisplayOrDownscaledSurface() {
        // 1. 16" MacBook Pro Retina (2056x1329 pt, scaleFactor = 2.0, contentScale = 1.0, 4112x2658 px)
        let nativeRetina = ScreenCaptureCoordinator.computeNormalizedContentRect(
            contentRectPt: CGRect(x: 0, y: 0, width: 2056, height: 1329),
            bufWidthPx: 4112,
            bufHeightPx: 2658,
            scaleFactor: 2.0,
            contentScale: 1.0
        )
        XCTAssertEqual(nativeRetina.normRect, .full)
        XCTAssertEqual(Double(nativeRetina.unscaledSizePt?.width ?? 0), 2056.0, accuracy: 0.5)
        XCTAssertEqual(Double(nativeRetina.unscaledSizePt?.height ?? 0), 1329.0, accuracy: 0.5)

        // 2. Downscaled 0.5x Retina surface (2056x1328 px, scaleFactor = 2.0, contentScale = 0.4996,
        //    surface contentRect = 1027.2x664.0 pt) — must map to full buffer, never 0.25x0.25!
        let halfScaledRetina = ScreenCaptureCoordinator.computeNormalizedContentRect(
            contentRectPt: CGRect(x: 0.39, y: 0, width: 1027.22, height: 664.0),
            bufWidthPx: 2056,
            bufHeightPx: 1328,
            scaleFactor: 2.0,
            contentScale: 0.49962
        )
        XCTAssertEqual(halfScaledRetina.normRect, .full)
        XCTAssertEqual(Double(halfScaledRetina.unscaledSizePt?.width ?? 0), 2056.0, accuracy: 1.0)
        XCTAssertEqual(Double(halfScaledRetina.unscaledSizePt?.height ?? 0), 1329.0, accuracy: 1.0)

        // 3. Pillarboxed 600x900 pt window inside 1600x1200 px surface (scaleFactor = 2.0, contentScale = 0.6667)
        let pillarboxedWindow = ScreenCaptureCoordinator.computeNormalizedContentRect(
            contentRectPt: CGRect(x: 200, y: 0, width: 400, height: 600),
            bufWidthPx: 1600,
            bufHeightPx: 1200,
            scaleFactor: 2.0,
            contentScale: 2.0 / 3.0
        )
        XCTAssertEqual(pillarboxedWindow.normRect.x, 0.25, accuracy: 0.002)
        XCTAssertEqual(pillarboxedWindow.normRect.y, 0.0, accuracy: 0.002)
        XCTAssertEqual(pillarboxedWindow.normRect.width, 0.50, accuracy: 0.002)
        XCTAssertEqual(pillarboxedWindow.normRect.height, 1.0, accuracy: 0.002)

        // 4. Virtual HiDPI display reporting scaleFactor = 1.0 on a 2x 3840x2160 buffer
        let virtualHiDPI = ScreenCaptureCoordinator.computeNormalizedContentRect(
            contentRectPt: CGRect(x: 0, y: 0, width: 1920, height: 1080),
            bufWidthPx: 3840,
            bufHeightPx: 2160,
            scaleFactor: 1.0,
            contentScale: 1.0
        )
        XCTAssertEqual(virtualHiDPI.normRect, .full)
    }

    func testTrackpadInputMapsAcrossEntirePrimaryAndSecondaryMacDisplays() {
        let clock = TestClock()
        let injector = InteractiveInputInjector(
            occlusionChecker: StubOcclusionChecker(unobstructed: true),
            postEventEnabled: false,
            nowProvider: { clock.now }
        )
        injector.setControlAuthorized(true)

        // Primary 2056x1329 display
        injector.updateShareTarget(ShareTargetContext(
            kind: .display(1),
            geometry: CapturedFrameGeometry(
                frameRevision: 1,
                sourceOriginXPt: 0,
                sourceOriginYPt: 0,
                sourceWidthPt: 2056,
                sourceHeightPt: 1329,
                backingScale: 2.0,
                contentRectNorm: .full,
                ptsNanoseconds: 1_000
            )
        ))

        let bottomRightMove = ScreenPointerInputEvent(
            action: .move,
            modifiers: [],
            inputMode: .trackpadDelta,
            frameRevision: 1,
            normX: 1.0,
            normY: 1.0,
            deltaXPt: 4.0,
            deltaYPt: 4.0,
            timestampMs: 10
        )
        XCTAssertNil(injector.handlePointerInput(bottomRightMove))
        XCTAssertEqual(Double(injector.currentVirtualCursorPoint.x), 2055.99, accuracy: 0.2)
        XCTAssertEqual(Double(injector.currentVirtualCursorPoint.y), 1328.99, accuracy: 0.2)

        // Secondary external display at negative origin (-2560, -120, 2560x1440)
        injector.updateShareTarget(ShareTargetContext(
            kind: .display(2),
            geometry: CapturedFrameGeometry(
                frameRevision: 2,
                sourceOriginXPt: -2560,
                sourceOriginYPt: -120,
                sourceWidthPt: 2560,
                sourceHeightPt: 1440,
                backingScale: 2.0,
                contentRectNorm: .full,
                ptsNanoseconds: 2_000
            )
        ))
        let midMove = ScreenPointerInputEvent(
            action: .leftClick,
            modifiers: [],
            inputMode: .trackpadDelta,
            frameRevision: 2,
            normX: 0.25,
            normY: 0.75,
            deltaXPt: 0,
            deltaYPt: 0,
            timestampMs: 20
        )
        XCTAssertNil(injector.handlePointerInput(midMove))
        XCTAssertEqual(Double(injector.currentVirtualCursorPoint.x), -1920.0, accuracy: 0.5)
        XCTAssertEqual(Double(injector.currentVirtualCursorPoint.y), 960.0, accuracy: 0.5)
    }

    func testZoomedROISingleAllocationBlockBufferEncodingAndDualTickets() throws {
        let vps = Data([0x40, 0x01, 0x0C])
        let sps = Data([0x42, 0x01, 0x01, 0x60])
        let pps = Data([0x44, 0x01, 0xC1])
        let avcc = Data([0x00, 0x00, 0x00, 0x05, 0x26, 0x01, 0xAF, 0x11, 0x22])
        let roi = NormalizedRect(x: 0.25, y: 0.20, width: 0.45, height: 0.50)

        let header = ScreenVideoFrameHeader(
            isKeyframe: true,
            isHEVC: true,
            is444: false,
            frameSeq: 77,
            ptsNanoseconds: 500_000_000,
            frameRevision: 4,
            encodedWidthPx: 1360,
            encodedHeightPx: 982,
            sourceOriginXPt: 0,
            sourceOriginYPt: 0,
            sourceWidthPt: 1512,
            sourceHeightPt: 982,
            backingScale: 2.0,
            contentRectNorm: .full,
            sourceROINorm: roi,
            parameterSets: [vps, sps, pps]
        )

        var blockBuffer: CMBlockBuffer?
        let allocStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: avcc.count,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: avcc.count,
            flags: kCMBlockBufferAssureMemoryNowFlag,
            blockBufferOut: &blockBuffer
        )
        XCTAssertEqual(allocStatus, kCMBlockBufferNoErr)
        let block = try XCTUnwrap(blockBuffer)
        _ = avcc.withUnsafeBytes { ptr in
            CMBlockBufferReplaceDataBytes(
                with: ptr.baseAddress!,
                blockBuffer: block,
                offsetIntoDestination: 0,
                dataLength: avcc.count
            )
        }

        let directEncoded = try XCTUnwrap(header.encodeDirectly(from: block, payloadLength: avcc.count))
        let legacyEncoded = header.encode(avccPayload: avcc)
        XCTAssertEqual(directEncoded, legacyEncoded)

        let decoded = try XCTUnwrap(ScreenVideoFrameHeader.decode(from: directEncoded))
        XCTAssertEqual(decoded.header.sourceROINorm, roi)
        XCTAssertEqual(decoded.avccPayload, avcc)

        // Zoomed ROI policy preserves 1.0x native Retina pixels inside the ROI without downscaling.
        let roiTarget = AdaptiveStreamPolicy.computeTarget(for: AdaptiveStreamInputs(
            baseWidthPx: 3024,
            baseHeightPx: 1964,
            qualityPreset: "auto",
            highSharpness444: false,
            routeMode: "direct",
            macThermalLevel: 0,
            macLowPowerMode: false,
            clientThermalLevel: 0,
            clientLowPowerMode: false,
            viewportWidthPx: 1206,
            viewportHeightPx: 2622,
            zoomScale: 3.0,
            sourceROINorm: NormalizedRect(x: 0.3, y: 0.3, width: 0.4, height: 0.4),
            clientMaxFPS: nil,
            clientMaxBitrateBps: nil
        ))
        // (3024 * 0.4).rounded() = 1210; (1964 * 0.4).rounded() = 786 (both already even)
        XCTAssertEqual(roiTarget.widthPx, 1210)
        XCTAssertEqual(roiTarget.heightPx, 786)

        // Dual-channel tickets: media ticket and inputTicket are both minted and distinct.
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("pairling-dual-ticket-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: tempRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let manager = ScreenStreamSessionManager(
            root: tempRoot,
            lockMonitor: StubLockMonitor(),
            indicatorHUD: StubIndicatorHUD(),
            startCaptureEnabled: false,
            sourceEnumerator: { _ in
                ScreenSourcesCatalog(
                    screenRecordingState: "granted",
                    accessibilityState: "granted",
                    postEventState: "granted",
                    macLocked: false,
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
        let receipt = try manager.startSession(request: ScreenSessionManageArguments(
            action: "start",
            deviceID: "dev_1",
            installID: "inst_1",
            sessionID: nil,
            targetKind: "display",
            targetID: 0,
            codec: "hevc",
            qualityPreset: "auto",
            highSharpness444: false,
            routeHint: "direct",
            clientLabel: "iPhone",
            promptPermissions: false,
            viewportWidthPx: 1206,
            viewportHeightPx: 2622,
            preferredBundleID: nil
        ))
        XCTAssertTrue(receipt.ticket.hasPrefix("scr_"))
        XCTAssertEqual(receipt.inputTicket?.hasPrefix("scr_"), true)
        XCTAssertNotEqual(receipt.ticket, receipt.inputTicket)
    }
}
