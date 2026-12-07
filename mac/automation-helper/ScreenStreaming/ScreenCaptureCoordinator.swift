import AppKit
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import ScreenCaptureKit

struct ShareableDisplayDescriptor: Codable, Equatable, Sendable {
    var displayID: UInt32
    var title: String
    var widthPt: Int
    var heightPt: Int
    var backingScale: Double
    var isMain: Bool

    enum CodingKeys: String, CodingKey {
        case displayID = "display_id"
        case title
        case widthPt = "width_pt"
        case heightPt = "height_pt"
        case backingScale = "backing_scale"
        case isMain = "is_main"
    }
}

struct ShareableWindowDescriptor: Codable, Equatable, Sendable {
    var windowID: UInt32
    var title: String
    var appName: String
    var bundleID: String
    var widthPt: Int
    var heightPt: Int
    var ownerPID: Int32
    var isOnScreen: Bool

    enum CodingKeys: String, CodingKey {
        case windowID = "window_id"
        case title
        case appName = "app_name"
        case bundleID = "bundle_id"
        case widthPt = "width_pt"
        case heightPt = "height_pt"
        case ownerPID = "owner_pid"
        case isOnScreen = "is_on_screen"
    }
}

struct ScreenSourcesCatalog: Codable, Equatable, Sendable {
    var screenRecordingState: String
    var accessibilityState: String
    var postEventState: String
    var macLocked: Bool
    var displays: [ShareableDisplayDescriptor]
    var windows: [ShareableWindowDescriptor]

    enum CodingKeys: String, CodingKey {
        case screenRecordingState = "screen_recording_state"
        case accessibilityState = "accessibility_state"
        case postEventState = "post_event_state"
        case macLocked = "mac_locked"
        case displays
        case windows
    }
}

enum ScreenCaptureTargetSelection: Equatable, Sendable {
    case display(UInt32)
    case window(UInt32)
}

/// Zero-copy `ScreenCaptureKit` capture coordinator with:
/// - `showsCursor = false` + 60 Hz out-of-band cursor position/shape streaming
/// - Physical Mac mouse movement detection (`eventSourceUserData` check)
/// - Every-frame `SCStreamFrameInfo` attachment inspection (`dirtyRects`, `contentRect`, `contentScale`, `scaleFactor`)
/// - Graceful `SCFrameStatus` pause/resume (`idle`, `blank`, `suspended`) + immediate `didStopWithError` TCC revocation signal
/// - Thermal / Low Power Mode / viewport / DERP adaptive reconfiguration without resetting `SCStream` on bitrate-only steps
/// Tracks applied versus in-flight `SCStreamConfiguration` transitions so in-flight
/// sample buffers are stamped with the `sourceRect` ROI actually active in `SCStream`
/// rather than a newly requested ROI whose async `updateConfiguration` has not finished.
struct ScreenCaptureConfigTracker: Equatable, Sendable {
    struct Snapshot: Equatable, Sendable {
        var widthPx: Int = 0
        var heightPx: Int = 0
        var fps: Int = 0
        var use444: Bool = false
        var sourceROINorm: NormalizedRect = .full
    }

    private(set) var applied = Snapshot()
    private(set) var pending = Snapshot()
    private(set) var latestIssuedGeneration: UInt64 = 0
    private(set) var latestCommittedGeneration: UInt64 = 0

    mutating func reset(to snapshot: Snapshot) {
        applied = snapshot
        pending = snapshot
        latestIssuedGeneration = 0
        latestCommittedGeneration = 0
    }

    /// Returns a monotonic generation token when `next` differs from `pending`.
    mutating func beginUpdate(to next: Snapshot) -> UInt64? {
        guard next != pending else { return nil }
        pending = next
        latestIssuedGeneration &+= 1
        return latestIssuedGeneration
    }

    /// Commits a completed async `SCStream.updateConfiguration` call, ignoring stale
    /// out-of-order completions and rolling back `pending` if the latest request failed.
    @discardableResult
    mutating func completeUpdate(
        generation: UInt64,
        snapshot: Snapshot,
        succeeded: Bool
    ) -> Bool {
        if succeeded {
            guard generation > latestCommittedGeneration else { return false }
            latestCommittedGeneration = generation
            applied = snapshot
            return true
        }
        if generation == latestIssuedGeneration {
            pending = applied
        }
        return false
    }
}

final class ScreenCaptureCoordinator: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    struct Callbacks: Sendable {
        var onVideoFrame: @Sendable (Data) -> Void
        var onPreFramedVideoFrame: (@Sendable (Data, Bool, Bool) -> Void)? = nil
        var onCursorFrame: @Sendable (Data) -> Void
        var onStatusChanged: @Sendable (ScreenStreamStatusMessage) -> Void
        var onGeometryUpdated: @Sendable (ShareTargetContext) -> Void
        var onPhysicalMacMouseMove: @Sendable () -> Void
        var isLocalOverrideActive: @Sendable () -> Bool
    }

    private static let shareableContentCacheTTLSeconds: TimeInterval = 3.0
    private static let contentCacheLock = NSLock()
    nonisolated(unsafe) private static var cachedShareableContent: (uptime: TimeInterval, content: SCShareableContent)?

    private let captureQueue = DispatchQueue(label: "dev.pairling.automation.sc-capture", qos: .userInteractive)
    private let cursorQueue = DispatchQueue(label: "dev.pairling.automation.cursor", qos: .userInteractive)
    private let windowQueryQueue = DispatchQueue(label: "dev.pairling.automation.window-bounds", qos: .utility)
    private let stateLock = NSLock()

    private let target: ScreenCaptureTargetSelection
    private let preferredAppBundleID: String?
    private let encoder: HardwareScreenEncoder
    private let callbacks: Callbacks

    private var scStream: SCStream?
    private var cursorTimer: DispatchSourceTimer?
    private var globalMouseMonitor: Any?
    private var thermalObserver: NSObjectProtocol?
    private var powerObserver: NSObjectProtocol?

    private var isStopped = false
    private var isClientPaused = false
    private var currentStreamState = "starting"
    private var controlMode = "view_only"
    private var frameRevision: UInt64 = 1

    private var resolvedTargetContext: ShareTargetContext?
    private var baseWidthPx: Int = 1920
    private var baseHeightPx: Int = 1080
    private var captureConfigTracker = ScreenCaptureConfigTracker()
    private var lastDeliveredBufferWidthPx: Int = 0
    private var lastDeliveredBufferHeightPx: Int = 0
    private var lastEventCursorSampleUptime: TimeInterval = 0

    private var adaptiveInputs: AdaptiveStreamInputs
    private var currentAdaptiveTarget: AdaptiveStreamTarget
    private var congestionController = StreamCongestionController()
    private var lastCongestionRecoveryCheckUptime: TimeInterval = 0
    private var lastWindowBoundsQueryUptime: TimeInterval = 0
    private var windowBoundsQueryInFlight = false
    private var cachedWindowOriginPt: CGPoint = .zero
    private var cachedWindowSizePt: CGSize?

    private var lastSentCursorNormX: Float = -1
    private var lastSentCursorNormY: Float = -1
    private var lastSentCursorKind: ScreenCursorKind = .arrow
    private var lastSentCursorVisible = true
    private var lastSentLocalOverride = false

    init(
        target: ScreenCaptureTargetSelection,
        preferredAppBundleID: String? = nil,
        preferredCodec: ScreenVideoCodecKind,
        qualityPreset: String,
        highSharpness444: Bool,
        routeMode: String,
        initialViewportWidthPx: Int? = nil,
        initialViewportHeightPx: Int? = nil,
        callbacks: Callbacks
    ) {
        self.target = target
        self.preferredAppBundleID = preferredAppBundleID?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.callbacks = callbacks
        let cleanVW = (initialViewportWidthPx ?? 0) > 0 ? initialViewportWidthPx : nil
        let cleanVH = (initialViewportHeightPx ?? 0) > 0 ? initialViewportHeightPx : nil
        let initialInputs = AdaptiveStreamInputs(
            baseWidthPx: 1920,
            baseHeightPx: 1080,
            qualityPreset: qualityPreset,
            highSharpness444: highSharpness444,
            routeMode: routeMode,
            macThermalLevel: Self.currentMacThermalLevel(),
            macLowPowerMode: ProcessInfo.processInfo.isLowPowerModeEnabled,
            clientThermalLevel: 0,
            clientLowPowerMode: false,
            viewportWidthPx: cleanVW,
            viewportHeightPx: cleanVH,
            zoomScale: 1.0,
            sourceROINorm: .full,
            clientMaxFPS: nil,
            clientMaxBitrateBps: nil
        )
        self.adaptiveInputs = initialInputs
        self.currentAdaptiveTarget = AdaptiveStreamPolicy.computeTarget(for: initialInputs)
        if let onPreFramed = callbacks.onPreFramedVideoFrame {
            self.encoder = HardwareScreenEncoder(preferredCodec: preferredCodec) { framed, isKeyframe, recyclable in
                onPreFramed(framed, isKeyframe, recyclable)
            }
        } else {
            self.encoder = HardwareScreenEncoder(preferredCodec: preferredCodec) { wireFrame in
                callbacks.onVideoFrame(wireFrame)
            }
        }
        super.init()
    }

    deinit {
        stop()
    }

    // MARK: - Source Enumeration

    static func enumerateSources(macLocked: Bool) async -> ScreenSourcesCatalog {
        let screenGranted = CGPreflightScreenCaptureAccess()
        let controlPerms = InteractiveInputInjector.hasMacControlPermissions(prompt: false)
        let axState = controlPerms.accessibilityGranted ? "granted" : "not_granted"
        let postState = controlPerms.postEventGranted ? "granted" : "not_granted"

        guard screenGranted, !macLocked else {
            return ScreenSourcesCatalog(
                screenRecordingState: screenGranted ? "granted" : "not_granted",
                accessibilityState: axState,
                postEventState: postState,
                macLocked: macLocked,
                displays: [],
                windows: []
            )
        }

        do {
            let content = try await Self.fetchShareableContentCached()
            let mainDisplayID = CGMainDisplayID()
            var displays: [ShareableDisplayDescriptor] = []
            for display in content.displays {
                let scale = Self.backingScale(for: display.displayID)
                let isMain = (display.displayID == mainDisplayID)
                let title = Self.displayTitle(for: display.displayID, isMain: isMain, index: displays.count + 1)
                displays.append(ShareableDisplayDescriptor(
                    displayID: display.displayID,
                    title: title,
                    widthPt: display.width,
                    heightPt: display.height,
                    backingScale: scale,
                    isMain: isMain
                ))
            }

            let ownPID = getpid()
            var windows: [ShareableWindowDescriptor] = []
            for window in content.windows {
                guard window.isOnScreen,
                      window.windowLayer == 0,
                      window.frame.width >= 120,
                      window.frame.height >= 90 else {
                    continue
                }
                let pid = window.owningApplication?.processID ?? 0
                if pid == ownPID { continue }
                let appName = window.owningApplication?.applicationName ?? "App"
                let bundleID = window.owningApplication?.bundleIdentifier ?? ""
                let rawTitle = (window.title ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let displayTitle = rawTitle.isEmpty ? appName : "\(appName) — \(rawTitle)"
                windows.append(ShareableWindowDescriptor(
                    windowID: window.windowID,
                    title: displayTitle,
                    appName: appName,
                    bundleID: bundleID,
                    widthPt: Int(window.frame.width.rounded()),
                    heightPt: Int(window.frame.height.rounded()),
                    ownerPID: pid,
                    isOnScreen: window.isOnScreen
                ))
            }

            return ScreenSourcesCatalog(
                screenRecordingState: "granted",
                accessibilityState: axState,
                postEventState: postState,
                macLocked: false,
                displays: displays,
                windows: windows
            )
        } catch {
            return ScreenSourcesCatalog(
                screenRecordingState: "not_granted",
                accessibilityState: axState,
                postEventState: postState,
                macLocked: macLocked,
                displays: [],
                windows: []
            )
        }
    }

    private static func readShareableContentCache(now: TimeInterval) -> SCShareableContent? {
        contentCacheLock.lock()
        defer { contentCacheLock.unlock() }
        if let entry = cachedShareableContent, (now - entry.uptime) <= shareableContentCacheTTLSeconds {
            return entry.content
        }
        return nil
    }

    private static func storeShareableContentCache(_ content: SCShareableContent) {
        contentCacheLock.lock()
        cachedShareableContent = (ProcessInfo.processInfo.systemUptime, content)
        contentCacheLock.unlock()
    }

    private static func fetchShareableContentCached(
        onScreenWindowsOnly: Bool = true,
        forceFresh: Bool = false
    ) async throws -> SCShareableContent {
        if onScreenWindowsOnly, !forceFresh,
           let cached = readShareableContentCache(now: ProcessInfo.processInfo.systemUptime) {
            return cached
        }
        let fetched = try await SCShareableContent.excludingDesktopWindows(
            true,
            onScreenWindowsOnly: onScreenWindowsOnly
        )
        if onScreenWindowsOnly {
            storeShareableContentCache(fetched)
        }
        return fetched
    }

    // MARK: - Start / Reconfigure / Stop

    func start() async throws {
        guard CGPreflightScreenCaptureAccess() else {
            _ = CGRequestScreenCaptureAccess()
            throw AutomationValidationError(code: .macPermissionsNeeded)
        }

        let content = try await Self.fetchShareableContentCached()

        let effectiveTarget: ScreenCaptureTargetSelection
        if let preferredAppBundleID, !preferredAppBundleID.isEmpty,
           case .display(0) = target,
           let matchedWindow = content.windows.first(where: {
               $0.isOnScreen &&
               $0.windowLayer == 0 &&
               $0.frame.width >= 120 &&
               $0.frame.height >= 90 &&
               $0.owningApplication?.bundleIdentifier == preferredAppBundleID
           }) {
            effectiveTarget = .window(matchedWindow.windowID)
        } else {
            effectiveTarget = target
        }

        let filter: SCContentFilter
        let initialGeometry: CapturedFrameGeometry
        let targetKind: ShareTargetContext.Kind

        switch effectiveTarget {
        case .display(let requestedID):
            let chosen = content.displays.first(where: { $0.displayID == requestedID })
                ?? content.displays.first(where: { $0.displayID == CGMainDisplayID() })
                ?? content.displays.first
            guard let display = chosen else {
                throw AutomationValidationError(code: .operationUnavailable)
            }
            let bounds = CGDisplayBounds(display.displayID)
            filter = SCContentFilter(display: display, excludingWindows: [])
            let filterScale = Float(filter.pointPixelScale)
            let scale = filterScale >= 1.0 ? filterScale : Float(Self.backingScale(for: display.displayID))
            initialGeometry = CapturedFrameGeometry(
                frameRevision: 1,
                sourceOriginXPt: Float(bounds.origin.x),
                sourceOriginYPt: Float(bounds.origin.y),
                sourceWidthPt: Float(bounds.width),
                sourceHeightPt: Float(bounds.height),
                backingScale: scale,
                contentRectNorm: .full,
                ptsNanoseconds: 0
            )
            targetKind = .display(display.displayID)
            baseWidthPx = max(320, Int((bounds.width * CGFloat(scale)).rounded()) & ~1)
            baseHeightPx = max(240, Int((bounds.height * CGFloat(scale)).rounded()) & ~1)

        case .window(let windowID):
            let matchedWindow: SCWindow?
            if let visible = content.windows.first(where: { $0.windowID == windowID }) {
                matchedWindow = visible
            } else {
                let allContent = try await Self.fetchShareableContentCached(onScreenWindowsOnly: false, forceFresh: true)
                matchedWindow = allContent.windows.first(where: { $0.windowID == windowID })
            }
            guard let window = matchedWindow else {
                throw AutomationValidationError(code: .operationUnavailable)
            }
            let frame = window.frame
            let ownerPID = window.owningApplication?.processID ?? 0
            filter = SCContentFilter(desktopIndependentWindow: window)
            let filterScale = Float(filter.pointPixelScale)
            let scale = filterScale >= 1.0 ? filterScale : Float(NSScreen.main?.backingScaleFactor ?? 2.0)
            cachedWindowOriginPt = frame.origin
            cachedWindowSizePt = frame.size
            initialGeometry = CapturedFrameGeometry(
                frameRevision: 1,
                sourceOriginXPt: Float(frame.origin.x),
                sourceOriginYPt: Float(frame.origin.y),
                sourceWidthPt: Float(frame.width),
                sourceHeightPt: Float(frame.height),
                backingScale: scale,
                contentRectNorm: .full,
                ptsNanoseconds: 0
            )
            targetKind = .window(windowID: window.windowID, ownerPID: ownerPID)
            baseWidthPx = max(320, Int((frame.width * CGFloat(scale)).rounded()) & ~1)
            baseHeightPx = max(240, Int((frame.height * CGFloat(scale)).rounded()) & ~1)
        }

        let targetSpec = prepareInitialCaptureState(
            targetKind: targetKind,
            initialGeometry: initialGeometry,
            baseWidthPx: baseWidthPx,
            baseHeightPx: baseHeightPx
        )

        encoder.configureOrUpdate(target: targetSpec)

        let config = Self.makeStreamConfiguration(
            for: targetSpec,
            targetKind: targetKind,
            sourceWidthPt: initialGeometry.sourceWidthPt,
            sourceHeightPt: initialGeometry.sourceHeightPt,
            roiNorm: .full
        )
        let stream = SCStream(filter: filter, configuration: config, delegate: self)
        try stream.addStreamOutput(self, type: .screen, sampleHandlerQueue: captureQueue)
        try await stream.startCapture()

        guard commitStartedStream(stream) else {
            try? await stream.stopCapture()
            return
        }

        installEnvironmentAndMouseObservers()
        startCursorSampler()
        emitStatusMessage()
    }

    private func prepareInitialCaptureState(
        targetKind: ShareTargetContext.Kind,
        initialGeometry: CapturedFrameGeometry,
        baseWidthPx: Int,
        baseHeightPx: Int
    ) -> AdaptiveStreamTarget {
        stateLock.lock()
        adaptiveInputs.baseWidthPx = baseWidthPx
        adaptiveInputs.baseHeightPx = baseHeightPx
        let targetSpec = AdaptiveStreamPolicy.computeTarget(for: adaptiveInputs)
        currentAdaptiveTarget = targetSpec
        let context = ShareTargetContext(kind: targetKind, geometry: initialGeometry)
        resolvedTargetContext = context
        captureConfigTracker.reset(to: ScreenCaptureConfigTracker.Snapshot(
            widthPx: targetSpec.widthPx,
            heightPx: targetSpec.heightPx,
            fps: targetSpec.fps,
            use444: targetSpec.use444,
            sourceROINorm: .full
        ))
        stateLock.unlock()
        callbacks.onGeometryUpdated(context)
        return targetSpec
    }

    private func commitStartedStream(_ stream: SCStream) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if isStopped {
            return false
        }
        scStream = stream
        currentStreamState = "streaming"
        return true
    }

    func requestKeyframe() {
        encoder.requestKeyframe()
    }

    func handleVideoFrameDropped(now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        stateLock.lock()
        let congestionChanged = congestionController.recordDrop(now: now)
        stateLock.unlock()
        if congestionChanged {
            recomputeAndApplyAdaptiveTarget()
        }
        encoder.requestRecoveryKeyframe(now: now)
    }

    func replayCachedKeyframeOrRequestNew() {
        encoder.replayCachedKeyframeOrRequestNew()
    }

    func notifyPointerActivity(globalPoint: CGPoint? = nil) {
        let now = ProcessInfo.processInfo.systemUptime
        stateLock.lock()
        guard !isStopped, !isClientPaused, currentStreamState == "streaming" else {
            stateLock.unlock()
            return
        }
        guard (now - lastEventCursorSampleUptime) >= (1.0 / 60.0) else {
            stateLock.unlock()
            return
        }
        lastEventCursorSampleUptime = now
        stateLock.unlock()
        cursorQueue.async { [weak self] in
            self?.sampleAndEmitCursor(knownGlobalPoint: globalPoint)
        }
    }

    func setControlMode(_ controlling: Bool) {
        stateLock.lock()
        controlMode = controlling ? "controlling" : "view_only"
        stateLock.unlock()
        emitStatusMessage()
    }

    func applyClientControl(_ control: ScreenClientControlMessage) {
        switch control.type {
        case "pli":
            encoder.requestKeyframe(throttledCooldown: 0.50)
        case "pause":
            stateLock.lock()
            isClientPaused = true
            stateLock.unlock()
        case "resume":
            stateLock.lock()
            isClientPaused = false
            stateLock.unlock()
            encoder.requestKeyframe()
        case "viewport", "quality", "device_state", "roi":
            stateLock.lock()
            if let vw = control.viewportWidthPx, vw > 0 { adaptiveInputs.viewportWidthPx = vw }
            if let vh = control.viewportHeightPx, vh > 0 { adaptiveInputs.viewportHeightPx = vh }
            if let z = control.zoomScale, z > 0 {
                adaptiveInputs.zoomScale = z
                if z < 1.75 {
                    adaptiveInputs.sourceROINorm = .full
                }
            }
            if let rx = control.roiX, let ry = control.roiY,
               let rw = control.roiWidth, let rh = control.roiHeight {
                if case .display = resolvedTargetContext?.kind,
                   adaptiveInputs.zoomScale >= 1.75,
                   rw > 0.05, rh > 0.05, (rw < 0.96 || rh < 0.96) {
                    let clampedX = Float(max(0.0, min(0.95, rx)))
                    let clampedY = Float(max(0.0, min(0.95, ry)))
                    let clampedW = Float(max(0.05, min(1.0 - Double(clampedX), rw)))
                    let clampedH = Float(max(0.05, min(1.0 - Double(clampedY), rh)))
                    adaptiveInputs.sourceROINorm = NormalizedRect(
                        x: clampedX,
                        y: clampedY,
                        width: clampedW,
                        height: clampedH
                    )
                } else {
                    adaptiveInputs.sourceROINorm = .full
                }
            }
            if let preset = control.preset, !preset.isEmpty { adaptiveInputs.qualityPreset = preset }
            if let fps = control.maxFPS, fps > 0 { adaptiveInputs.clientMaxFPS = fps }
            if let bps = control.maxBitrateBps, bps > 0 { adaptiveInputs.clientMaxBitrateBps = bps }
            if let use444 = control.highSharpness444 { adaptiveInputs.highSharpness444 = use444 }
            if let th = control.thermalState { adaptiveInputs.clientThermalLevel = max(0, min(3, th)) }
            if let lpm = control.lowPowerMode { adaptiveInputs.clientLowPowerMode = lpm }
            if let route = control.routeHint, !route.isEmpty { adaptiveInputs.routeMode = route }
            stateLock.unlock()
            recomputeAndApplyAdaptiveTarget()
        default:
            break
        }
    }

    func setRouteMode(_ routeMode: String) {
        stateLock.lock()
        guard adaptiveInputs.routeMode != routeMode else {
            stateLock.unlock()
            return
        }
        adaptiveInputs.routeMode = routeMode
        stateLock.unlock()
        recomputeAndApplyAdaptiveTarget()
    }

    func emitNoticeStatus(code: String, message: String, clipboardText: String? = nil) {
        emitStatusMessage(noticeCode: code, noticeMessage: message, clipboardText: clipboardText)
    }

    func stop() {
        stateLock.lock()
        if isStopped {
            stateLock.unlock()
            return
        }
        isStopped = true
        let activeStream = scStream
        scStream = nil
        let activeCursorTimer = cursorTimer
        cursorTimer = nil
        let mouseMonitor = globalMouseMonitor
        globalMouseMonitor = nil
        let thermObs = thermalObserver
        thermalObserver = nil
        let pwrObs = powerObserver
        powerObserver = nil
        stateLock.unlock()

        activeCursorTimer?.cancel()
        if let mouseMonitor {
            DispatchQueue.main.async {
                NSEvent.removeMonitor(mouseMonitor)
            }
        }
        if let thermObs {
            NotificationCenter.default.removeObserver(thermObs)
        }
        if let pwrObs {
            NotificationCenter.default.removeObserver(pwrObs)
        }
        if let activeStream {
            try? activeStream.removeStreamOutput(self, type: .screen)
            activeStream.stopCapture { _ in }
        }
        encoder.stop()
    }

    // MARK: - SCStreamOutput & SCStreamDelegate

    func stream(
        _ stream: SCStream,
        didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
        of outputType: SCStreamOutputType
    ) {
        guard outputType == .screen else { return }

        stateLock.lock()
        let stopped = isStopped
        let paused = isClientPaused
        stateLock.unlock()
        if stopped || paused { return }

        guard let attachments = CMSampleBufferGetSampleAttachmentsArray(
            sampleBuffer,
            createIfNecessary: false
        ) as? [[SCStreamFrameInfo: Any]],
              let info = attachments.first,
              let rawStatus = info[.status] as? Int,
              let status = SCFrameStatus(rawValue: rawStatus) else {
            return
        }

        switch status {
        case .idle, .started:
            return
        case .blank:
            transitionStreamStateIfNeeded("paused_blank")
            return
        case .suspended:
            transitionStreamStateIfNeeded("paused_suspended")
            return
        case .stopped:
            transitionStreamStateIfNeeded("window_closed")
            return
        case .complete:
            if transitionStreamStateIfNeeded("streaming") {
                encoder.requestKeyframe()
            }
        @unknown default:
            return
        }

        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else {
            return
        }

        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        guard pts.isNumeric else { return }
        let ptsNs = CMTimeConvertScale(pts, timescale: 1_000_000_000, method: .default).value

        let geometryResult = extractAndUpdateGeometry(info: info, pixelBuffer: pixelBuffer, ptsNanoseconds: ptsNs)
        if !geometryResult.geometryChanged,
           !geometryResult.bufferSizeChanged,
           let dirtyRects = info[.dirtyRects] as? [NSDictionary],
           dirtyRects.isEmpty {
            return
        }

        encoder.submitCapturedFrame(pixelBuffer: pixelBuffer, geometry: geometryResult.geometry)
        checkCongestionRecoveryIfDue()
    }

    private func checkCongestionRecoveryIfDue() {
        let now = ProcessInfo.processInfo.systemUptime
        stateLock.lock()
        guard (now - lastCongestionRecoveryCheckUptime) >= 1.0 else {
            stateLock.unlock()
            return
        }
        lastCongestionRecoveryCheckUptime = now
        let recovered = congestionController.recordHealthyTick(now: now)
        stateLock.unlock()
        if recovered {
            recomputeAndApplyAdaptiveTarget()
        }
    }

    func stream(_ stream: SCStream, didStopWithError error: any Error) {
        stateLock.lock()
        let alreadyStopped = isStopped
        if !alreadyStopped {
            currentStreamState = "tcc_revoked"
        }
        stateLock.unlock()
        if !alreadyStopped {
            emitStatusMessage(
                noticeCode: "tcc_revoked",
                noticeMessage: "Screen capture stopped on the Mac (\(error.localizedDescription))."
            )
            stop()
        }
    }

    // MARK: - Private Helpers

    static func computeNormalizedContentRect(
        contentRectPt: CGRect?,
        bufWidthPx: Float,
        bufHeightPx: Float,
        scaleFactor: Float,
        contentScale: Float?
    ) -> (normRect: NormalizedRect, unscaledSizePt: CGSize?) {
        let safeBufW = max(1.0, bufWidthPx)
        let safeBufH = max(1.0, bufHeightPx)
        guard let contentRect = contentRectPt,
              contentRect.width > 0,
              contentRect.height > 0 else {
            return (.full, nil)
        }

        // SCStreamFrameInfo.contentRect is the size and location of content in points in
        // surface coordinates, while SCStreamFrameInfo.scaleFactor is the display pixel-to-point
        // ratio (e.g. 2.0 on Retina Macs). Converting surface points to surface pixels must
        // multiply by scaleFactor rather than contentScale.
        let pointToPixel = max(1.0, scaleFactor)
        var pxX = Float(contentRect.origin.x) * pointToPixel
        var pxY = Float(contentRect.origin.y) * pointToPixel
        var pxW = Float(contentRect.width) * pointToPixel
        var pxH = Float(contentRect.height) * pointToPixel
        var appliedContentScaleFallback = false

        if let cs = contentScale, cs > 0.01, cs < 0.99,
           (pxW > safeBufW * 1.02 || pxH > safeBufH * 1.02) {
            pxX *= cs
            pxY *= cs
            pxW *= cs
            pxH *= cs
            appliedContentScaleFallback = true
        }

        var xNorm = pxX / safeBufW
        var yNorm = pxY / safeBufH
        var wNorm = pxW / safeBufW
        var hNorm = pxH / safeBufH

        // With scalesToFit = true and preservesAspectRatio = true, active content always fills
        // 100% of at least one buffer dimension. Normalize if a virtual HiDPI display reports
        // scaleFactor = 1.0 on a 2x pixel buffer so frames never crop to the top-left quadrant.
        let dominantFill = max(wNorm, hNorm)
        if dominantFill > 0.05 && dominantFill < 0.96 {
            let inv = 1.0 / dominantFill
            xNorm *= inv
            yNorm *= inv
            wNorm *= inv
            hNorm *= inv
        }

        let clampedX = max(0.0, min(0.99, xNorm))
        let clampedY = max(0.0, min(0.99, yNorm))
        let clampedW = max(0.01, min(1.0 - clampedX, wNorm))
        let clampedH = max(0.01, min(1.0 - clampedY, hNorm))

        let resolvedNorm: NormalizedRect
        if clampedX <= 0.003 && clampedY <= 0.003 && clampedW >= 0.994 && clampedH >= 0.994 {
            resolvedNorm = .full
        } else {
            resolvedNorm = NormalizedRect(
                x: clampedX,
                y: clampedY,
                width: clampedW,
                height: clampedH
            )
        }

        let cs = max(0.05, contentScale ?? 1.0)
        let unscaledW = appliedContentScaleFallback ? contentRect.width : (contentRect.width / CGFloat(cs))
        let unscaledH = appliedContentScaleFallback ? contentRect.height : (contentRect.height / CGFloat(cs))
        return (resolvedNorm, CGSize(width: unscaledW, height: unscaledH))
    }

    private func extractAndUpdateGeometry(
        info: [SCStreamFrameInfo: Any],
        pixelBuffer: CVPixelBuffer,
        ptsNanoseconds: Int64
    ) -> (geometry: CapturedFrameGeometry, geometryChanged: Bool, bufferSizeChanged: Bool) {
        let rawBufW = max(1, CVPixelBufferGetWidth(pixelBuffer))
        let rawBufH = max(1, CVPixelBufferGetHeight(pixelBuffer))
        let bufW = Float(rawBufW)
        let bufH = Float(rawBufH)
        let scaleFactor = (info[.scaleFactor] as? NSNumber)?.floatValue
        let contentScale = (info[.contentScale] as? NSNumber)?.floatValue

        var parsedContentRectPt: CGRect?
        if let rectDict = info[.contentRect] as? NSDictionary {
            var rect = CGRect.zero
            if CGRectMakeWithDictionaryRepresentation(rectDict, &rect), rect.width > 0, rect.height > 0 {
                parsedContentRectPt = rect
            }
        }

        stateLock.lock()
        let bufferSizeChanged = (rawBufW != lastDeliveredBufferWidthPx) || (rawBufH != lastDeliveredBufferHeightPx)
        lastDeliveredBufferWidthPx = rawBufW
        lastDeliveredBufferHeightPx = rawBufH

        guard var currentCtx = resolvedTargetContext else {
            stateLock.unlock()
            return (
                CapturedFrameGeometry(
                    frameRevision: 1,
                    sourceOriginXPt: 0,
                    sourceOriginYPt: 0,
                    sourceWidthPt: bufW,
                    sourceHeightPt: bufH,
                    backingScale: scaleFactor ?? 2.0,
                    contentRectNorm: .full,
                    ptsNanoseconds: ptsNanoseconds
                ),
                false,
                bufferSizeChanged
            )
        }

        var g = currentCtx.geometry
        let nextScale = scaleFactor ?? g.backingScale
        var nextOriginX = g.sourceOriginXPt
        var nextOriginY = g.sourceOriginYPt
        var nextWidthPt = g.sourceWidthPt
        var nextHeightPt = g.sourceHeightPt

        let computed = Self.computeNormalizedContentRect(
            contentRectPt: parsedContentRectPt,
            bufWidthPx: bufW,
            bufHeightPx: bufH,
            scaleFactor: nextScale,
            contentScale: contentScale
        )
        let normRect = computed.normRect
        if case .window = currentCtx.kind, let unscaled = computed.unscaledSizePt {
            nextWidthPt = Float(unscaled.width)
            nextHeightPt = Float(unscaled.height)
        }

        var windowIDToRefresh: CGWindowID?
        if case let .window(windowID, _) = currentCtx.kind {
            nextOriginX = Float(cachedWindowOriginPt.x)
            nextOriginY = Float(cachedWindowOriginPt.y)
            if let cachedSize = cachedWindowSizePt, computed.unscaledSizePt == nil {
                nextWidthPt = Float(cachedSize.width)
                nextHeightPt = Float(cachedSize.height)
            }
            let nowUptime = ProcessInfo.processInfo.systemUptime
            let sizeChanged = abs(nextWidthPt - g.sourceWidthPt) > 0.5 || abs(nextHeightPt - g.sourceHeightPt) > 0.5
            if !windowBoundsQueryInFlight && (sizeChanged || (nowUptime - lastWindowBoundsQueryUptime) >= 0.25) {
                lastWindowBoundsQueryUptime = nowUptime
                windowBoundsQueryInFlight = true
                windowIDToRefresh = windowID
            }
        }

        let changed = abs(nextOriginX - g.sourceOriginXPt) > 0.5
            || abs(nextOriginY - g.sourceOriginYPt) > 0.5
            || abs(nextWidthPt - g.sourceWidthPt) > 0.5
            || abs(nextHeightPt - g.sourceHeightPt) > 0.5
            || abs(nextScale - g.backingScale) > 0.05

        if changed {
            frameRevision &+= 1
            let newBaseW = max(320, Int((nextWidthPt * nextScale).rounded()) & ~1)
            let newBaseH = max(240, Int((nextHeightPt * nextScale).rounded()) & ~1)
            adaptiveInputs.baseWidthPx = newBaseW
            adaptiveInputs.baseHeightPx = newBaseH
        }

        let activeROI = captureConfigTracker.applied.sourceROINorm
        let frameMatchesROI: Bool
        if activeROI != .full, case .display = currentCtx.kind {
            if let unscaled = computed.unscaledSizePt {
                frameMatchesROI = Float(unscaled.width) <= nextWidthPt * max(0.94, activeROI.width * 1.15)
            } else {
                frameMatchesROI = abs(rawBufW - currentAdaptiveTarget.widthPx) <= 16
            }
        } else {
            frameMatchesROI = false
        }

        g.frameRevision = frameRevision
        g.sourceOriginXPt = nextOriginX
        g.sourceOriginYPt = nextOriginY
        g.sourceWidthPt = nextWidthPt
        g.sourceHeightPt = nextHeightPt
        g.backingScale = nextScale
        g.contentRectNorm = normRect
        g.sourceROINorm = frameMatchesROI ? activeROI : .full
        g.ptsNanoseconds = ptsNanoseconds
        currentCtx.geometry = g
        resolvedTargetContext = currentCtx
        stateLock.unlock()

        if let windowIDToRefresh {
            scheduleAsyncWindowBoundsRefresh(windowID: windowIDToRefresh)
        }
        if changed {
            callbacks.onGeometryUpdated(currentCtx)
            recomputeAndApplyAdaptiveTarget()
        }
        return (g, changed, bufferSizeChanged)
    }

    private func scheduleAsyncWindowBoundsRefresh(windowID: CGWindowID) {
        windowQueryQueue.async { [weak self] in
            let bounds = Self.queryWindowBounds(windowID: windowID)
            guard let self else { return }
            var updatedContext: ShareTargetContext?
            self.stateLock.lock()
            self.windowBoundsQueryInFlight = false
            if !self.isStopped,
               let bounds,
               var ctx = self.resolvedTargetContext,
               case .window(let activeWindowID, _) = ctx.kind,
               activeWindowID == windowID {
                self.cachedWindowOriginPt = bounds.origin
                self.cachedWindowSizePt = bounds.size
                let bx = Float(bounds.origin.x)
                let by = Float(bounds.origin.y)
                let bw = Float(bounds.width)
                let bh = Float(bounds.height)
                var g = ctx.geometry
                let movedOrResized = abs(bx - g.sourceOriginXPt) > 0.5
                    || abs(by - g.sourceOriginYPt) > 0.5
                    || abs(bw - g.sourceWidthPt) > 0.5
                    || abs(bh - g.sourceHeightPt) > 0.5
                if movedOrResized {
                    self.frameRevision &+= 1
                    g.frameRevision = self.frameRevision
                    g.sourceOriginXPt = bx
                    g.sourceOriginYPt = by
                    g.sourceWidthPt = bw
                    g.sourceHeightPt = bh
                    ctx.geometry = g
                    self.resolvedTargetContext = ctx
                    self.adaptiveInputs.baseWidthPx = max(320, Int((bw * g.backingScale).rounded()) & ~1)
                    self.adaptiveInputs.baseHeightPx = max(240, Int((bh * g.backingScale).rounded()) & ~1)
                    updatedContext = ctx
                }
            }
            self.stateLock.unlock()

            if let updatedContext {
                self.callbacks.onGeometryUpdated(updatedContext)
                self.recomputeAndApplyAdaptiveTarget()
            }
        }
    }

    @discardableResult
    private func transitionStreamStateIfNeeded(_ nextState: String) -> Bool {
        stateLock.lock()
        let changed = (currentStreamState != nextState)
        currentStreamState = nextState
        stateLock.unlock()
        if changed {
            emitStatusMessage()
        }
        return changed
    }

    private func recomputeAndApplyAdaptiveTarget() {
        stateLock.lock()
        let baseTarget = AdaptiveStreamPolicy.computeTarget(for: adaptiveInputs)
        let nextTarget = congestionController.apply(to: baseTarget)
        let prevTarget = currentAdaptiveTarget
        currentAdaptiveTarget = nextTarget
        let nextROI = adaptiveInputs.sourceROINorm
        let targetKind = resolvedTargetContext?.kind ?? .display(CGMainDisplayID())
        let srcW = resolvedTargetContext?.geometry.sourceWidthPt ?? 1920
        let srcH = resolvedTargetContext?.geometry.sourceHeightPt ?? 1080
        let stream = scStream
        let desiredSnapshot = ScreenCaptureConfigTracker.Snapshot(
            widthPx: nextTarget.widthPx,
            heightPx: nextTarget.heightPx,
            fps: nextTarget.fps,
            use444: nextTarget.use444,
            sourceROINorm: nextROI
        )
        let updateGeneration: UInt64? = stream != nil
            ? captureConfigTracker.beginUpdate(to: desiredSnapshot)
            : nil
        stateLock.unlock()

        // Always update VTCompressionSession live via VTSessionSetProperty (never torn down on bitrate-only steps!).
        if nextTarget != prevTarget {
            encoder.configureOrUpdate(target: nextTarget)
            emitStatusMessage()
        }

        // Only update SCStreamConfiguration when capture dimensions, ROI, FPS ceiling, or pixel format changed.
        if let generation = updateGeneration, let stream {
            let newConfig = Self.makeStreamConfiguration(
                for: nextTarget,
                targetKind: targetKind,
                sourceWidthPt: srcW,
                sourceHeightPt: srcH,
                roiNorm: nextROI
            )
            stream.updateConfiguration(newConfig) { [weak self] err in
                guard let self else { return }
                self.stateLock.lock()
                let committed = self.captureConfigTracker.completeUpdate(
                    generation: generation,
                    snapshot: desiredSnapshot,
                    succeeded: err == nil
                )
                self.stateLock.unlock()
                if committed {
                    // Mark the next newly captured frame as an IDR keyframe instead of
                    // re-encoding the retained previous pixel buffer from the old ROI.
                    self.encoder.markNextCapturedFrameAsKeyframe()
                }
            }
        }
    }

    private func emitStatusMessage(
        noticeCode: String? = nil,
        noticeMessage: String? = nil,
        clipboardText: String? = nil
    ) {
        stateLock.lock()
        let msg = ScreenStreamStatusMessage(
            state: currentStreamState,
            controlMode: controlMode,
            localPointerOverride: callbacks.isLocalOverrideActive(),
            noticeCode: noticeCode,
            noticeMessage: noticeMessage,
            frameRevision: frameRevision,
            targetFPS: currentAdaptiveTarget.fps,
            targetBitrateBps: currentAdaptiveTarget.bitrateBps,
            encodedWidth: currentAdaptiveTarget.widthPx,
            encodedHeight: currentAdaptiveTarget.heightPx,
            routeMode: adaptiveInputs.routeMode,
            clipboardText: clipboardText
        )
        stateLock.unlock()
        callbacks.onStatusChanged(msg)
    }

    private func installEnvironmentAndMouseObservers() {
        let thermObs = NotificationCenter.default.addObserver(
            forName: ProcessInfo.thermalStateDidChangeNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.stateLock.lock()
            self.adaptiveInputs.macThermalLevel = Self.currentMacThermalLevel()
            self.stateLock.unlock()
            self.recomputeAndApplyAdaptiveTarget()
        }

        let pwrObs = NotificationCenter.default.addObserver(
            forName: Notification.Name.NSProcessInfoPowerStateDidChange,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.stateLock.lock()
            self.adaptiveInputs.macLowPowerMode = ProcessInfo.processInfo.isLowPowerModeEnabled
            self.stateLock.unlock()
            self.recomputeAndApplyAdaptiveTarget()
        }

        stateLock.lock()
        thermalObserver = thermObs
        powerObserver = pwrObs
        stateLock.unlock()

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let monitor = NSEvent.addGlobalMonitorForEvents(
                matching: [.mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged]
            ) { [weak self] event in
                guard let self else { return }
                let cgEvent = event.cgEvent
                let userData = cgEvent?.getIntegerValueField(.eventSourceUserData) ?? 0
                if userData == InteractiveInputInjector.pairlingEventUserData {
                    // Remote pointer moves already trigger `notifyPointerActivity(globalPoint:)` directly.
                    return
                }
                self.callbacks.onPhysicalMacMouseMove()
                self.notifyPointerActivity(globalPoint: cgEvent?.location)
            }
            self.stateLock.lock()
            if self.isStopped {
                self.stateLock.unlock()
                if let monitor { NSEvent.removeMonitor(monitor) }
            } else {
                self.globalMouseMonitor = monitor
                self.stateLock.unlock()
            }
        }
    }

    private func startCursorSampler() {
        // Event-driven updates handle active pointer movement at 60 Hz; this 500 ms (2 Hz)
        // fallback only checks for quiet external cursor visibility changes without waking
        // WindowServer 60 times/sec during idle sessions.
        let timer = DispatchSource.makeTimerSource(queue: cursorQueue)
        timer.schedule(deadline: .now() + .milliseconds(40), repeating: .milliseconds(500), leeway: .milliseconds(50))
        timer.setEventHandler { [weak self] in
            self?.sampleAndEmitCursor()
        }
        stateLock.lock()
        cursorTimer = timer
        stateLock.unlock()
        timer.resume()
    }

    private func sampleAndEmitCursor(knownGlobalPoint: CGPoint? = nil) {
        stateLock.lock()
        if isStopped || isClientPaused || currentStreamState != "streaming" {
            stateLock.unlock()
            return
        }
        guard let ctx = resolvedTargetContext else {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        guard let globalPt = knownGlobalPoint ?? CGEvent(source: nil)?.location else { return }
        let g = ctx.geometry
        let w = max(1.0, g.sourceWidthPt)
        let h = max(1.0, g.sourceHeightPt)
        let relX = (Float(globalPt.x) - g.sourceOriginXPt) / w
        let relY = (Float(globalPt.y) - g.sourceOriginYPt) / h
        let inside = (relX >= 0.0 && relX <= 1.0 && relY >= 0.0 && relY <= 1.0)
        let clampedX = max(0.0, min(1.0, relX))
        let clampedY = max(0.0, min(1.0, relY))
        let localOverride = callbacks.isLocalOverrideActive()
        let kind: ScreenCursorKind = .arrow

        let moved = abs(clampedX - lastSentCursorNormX) > 0.0004 || abs(clampedY - lastSentCursorNormY) > 0.0004
        let metaChanged = (inside != lastSentCursorVisible)
            || (kind != lastSentCursorKind)
            || (localOverride != lastSentLocalOverride)

        guard moved || metaChanged else { return }
        lastSentCursorNormX = clampedX
        lastSentCursorNormY = clampedY
        lastSentCursorVisible = inside
        lastSentCursorKind = kind
        lastSentLocalOverride = localOverride

        let update = ScreenCursorUpdate(
            visible: inside,
            localOverrideActive: localOverride,
            kind: kind,
            normX: clampedX,
            normY: clampedY,
            hotspotX: 0,
            hotspotY: 0,
            pixelWidth: 0,
            pixelHeight: 0,
            rgbaPixels: nil
        )
        callbacks.onCursorFrame(update.encode())
    }

    private static func makeStreamConfiguration(
        for target: AdaptiveStreamTarget,
        targetKind: ShareTargetContext.Kind,
        sourceWidthPt: Float,
        sourceHeightPt: Float,
        roiNorm: NormalizedRect
    ) -> SCStreamConfiguration {
        let config = SCStreamConfiguration()
        config.width = target.widthPx
        config.height = target.heightPx
        config.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(1, target.fps)))
        if target.use444 {
            config.pixelFormat = kCVPixelFormatType_32BGRA
        } else {
            config.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            config.colorMatrix = CGDisplayStream.yCbCrMatrix_ITU_R_709_2
        }
        if case .display = targetKind,
           roiNorm != .full,
           sourceWidthPt > 16,
           sourceHeightPt > 16 {
            let rx = CGFloat(roiNorm.x * sourceWidthPt).rounded(.down)
            let ry = CGFloat(roiNorm.y * sourceHeightPt).rounded(.down)
            let rw = max(64, min(CGFloat(sourceWidthPt) - rx, CGFloat(roiNorm.width * sourceWidthPt).rounded()))
            let rh = max(64, min(CGFloat(sourceHeightPt) - ry, CGFloat(roiNorm.height * sourceHeightPt).rounded()))
            config.sourceRect = CGRect(x: rx, y: ry, width: rw, height: rh)
        }
        config.queueDepth = 3
        config.showsCursor = false
        config.capturesAudio = false
        config.scalesToFit = true
        config.preservesAspectRatio = true
        config.ignoreShadowsSingleWindow = true
        config.colorSpaceName = CGColorSpace.itur_709
        return config
    }

    private static func queryWindowBounds(windowID: CGWindowID) -> CGRect? {
        guard let list = CGWindowListCopyWindowInfo([.optionIncludingWindow], windowID) as? [[String: Any]],
              let entry = list.first,
              let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary else {
            return nil
        }
        var rect = CGRect.zero
        guard CGRectMakeWithDictionaryRepresentation(boundsDict, &rect) else { return nil }
        return rect
    }

    private static func backingScale(for displayID: CGDirectDisplayID) -> Double {
        if let mode = CGDisplayCopyDisplayMode(displayID), mode.width > 0, mode.pixelWidth > 0 {
            let ratio = Double(mode.pixelWidth) / Double(mode.width)
            if ratio >= 1.0 {
                return ratio
            }
        }
        for screen in NSScreen.screens {
            if let num = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber,
               num.uint32Value == displayID {
                return Double(screen.backingScaleFactor)
            }
        }
        return Double(NSScreen.main?.backingScaleFactor ?? 2.0)
    }

    private static func displayTitle(for displayID: CGDirectDisplayID, isMain: Bool, index: Int) -> String {
        for screen in NSScreen.screens {
            if let num = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber,
               num.uint32Value == displayID {
                let localized = screen.localizedName.trimmingCharacters(in: .whitespacesAndNewlines)
                if !localized.isEmpty {
                    return isMain ? "\(localized) (Main)" : localized
                }
            }
        }
        return isMain ? "Main Display" : "Display \(index)"
    }

    private static func currentMacThermalLevel() -> Int {
        switch ProcessInfo.processInfo.thermalState {
        case .nominal: 0
        case .fair: 1
        case .serious: 2
        case .critical: 3
        @unknown default: 0
        }
    }
}
