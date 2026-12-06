import CoreMedia
import CoreVideo
import Foundation
import IOSurface
import VideoToolbox

enum ScreenVideoCodecKind: String, Codable, Equatable, Sendable {
    case hevc
    case h264

    var cmCodecType: CMVideoCodecType {
        switch self {
        case .hevc:
            kCMVideoCodecType_HEVC
        case .h264:
            kCMVideoCodecType_H264
        }
    }
}

struct CapturedFrameGeometry: Equatable, Sendable {
    var frameRevision: UInt64
    var sourceOriginXPt: Float
    var sourceOriginYPt: Float
    var sourceWidthPt: Float
    var sourceHeightPt: Float
    var backingScale: Float
    var contentRectNorm: NormalizedRect
    var sourceROINorm: NormalizedRect = .full
    var ptsNanoseconds: Int64
}

struct AdaptiveStreamInputs: Equatable, Sendable {
    var baseWidthPx: Int
    var baseHeightPx: Int
    var qualityPreset: String // "auto" | "sharp" | "balanced" | "low_bandwidth"
    var highSharpness444: Bool
    var routeMode: String // "direct" | "derp"
    var macThermalLevel: Int // 0 = nominal, 1 = fair, 2 = serious, 3 = critical
    var macLowPowerMode: Bool
    var clientThermalLevel: Int
    var clientLowPowerMode: Bool
    var viewportWidthPx: Int?
    var viewportHeightPx: Int?
    var zoomScale: Double
    var sourceROINorm: NormalizedRect = .full
    var clientMaxFPS: Int?
    var clientMaxBitrateBps: Int?
}

struct AdaptiveStreamTarget: Equatable, Sendable {
    var widthPx: Int
    var heightPx: Int
    var fps: Int
    var bitrateBps: Int
    var use444: Bool
}

enum AdaptiveStreamPolicy {
    static let supportedStepsFPS = [60, 30, 15, 5, 1]

    static func computeTarget(for input: AdaptiveStreamInputs) -> AdaptiveStreamTarget {
        let safeBaseW = max(320, input.baseWidthPx & ~1)
        let safeBaseH = max(240, input.baseHeightPx & ~1)
        let isDERP = input.routeMode.lowercased() == "derp"
        let worstThermal = max(input.macThermalLevel, input.clientThermalLevel)
        let lowPower = input.macLowPowerMode || input.clientLowPowerMode

        var desiredFPS: Int
        var scaleFactor: Double
        var bitsPerPixelPerFrame: Double

        switch input.qualityPreset.lowercased() {
        case "sharp":
            desiredFPS = 60
            scaleFactor = 1.0
            bitsPerPixelPerFrame = 0.11
        case "low_bandwidth":
            desiredFPS = 15
            scaleFactor = 0.6
            bitsPerPixelPerFrame = 0.065
        case "balanced":
            desiredFPS = 30
            scaleFactor = 0.85
            bitsPerPixelPerFrame = 0.085
        default: // "auto"
            desiredFPS = 60
            scaleFactor = 1.0
            bitsPerPixelPerFrame = 0.095
        }

        let roi = input.sourceROINorm
        let hasActiveROI = (roi != .full && roi.width > 0.05 && roi.height > 0.05)
        let effectiveBaseW = hasActiveROI
            ? max(320, Int((Double(safeBaseW) * Double(roi.width)).rounded()) & ~1)
            : safeBaseW
        let effectiveBaseH = hasActiveROI
            ? max(240, Int((Double(safeBaseH) * Double(roi.height)).rounded()) & ~1)
            : safeBaseH

        if hasActiveROI {
            // When capturing a zoomed sub-rectangle via SCStreamConfiguration.sourceRect,
            // keep full 1.0x Retina pixel density of that sub-region unless capped by DERP/thermals.
            scaleFactor = max(scaleFactor, 1.0)
            bitsPerPixelPerFrame = max(bitsPerPixelPerFrame, 0.115)
        } else if let vw = input.viewportWidthPx, let vh = input.viewportHeightPx, vw > 0, vh > 0 {
            let zoom = max(1.0, min(6.0, input.zoomScale))
            let effectiveW = Double(vw) * zoom
            let effectiveH = Double(vh) * zoom
            let viewportRatio = min(
                1.0,
                min(effectiveW / Double(effectiveBaseW), effectiveH / Double(effectiveBaseH))
            )
            // Keep at least 0.5x of source unless severely constrained so code remains sharp.
            scaleFactor = min(scaleFactor, max(0.5, viewportRatio))
        }

        if lowPower {
            desiredFPS = min(desiredFPS, 30)
            scaleFactor = min(scaleFactor, 0.85)
        }
        if worstThermal == 1 {
            desiredFPS = min(desiredFPS, 30)
        } else if worstThermal == 2 {
            desiredFPS = min(desiredFPS, 15)
            scaleFactor = min(scaleFactor, 0.70)
        } else if worstThermal >= 3 {
            desiredFPS = min(desiredFPS, 5)
            scaleFactor = min(scaleFactor, 0.50)
        }

        if isDERP {
            desiredFPS = min(desiredFPS, 15)
            // Never crush 4K/Retina text into 1.5 Mbps: cap pixel count cleanly around 720p-900p.
            let maxDERPPixels = 1600.0 * 1000.0
            let currentPixels = Double(effectiveBaseW) * scaleFactor * Double(effectiveBaseH) * scaleFactor
            if currentPixels > maxDERPPixels {
                let derpScale = sqrt(maxDERPPixels / Double(effectiveBaseW * effectiveBaseH))
                scaleFactor = min(scaleFactor, derpScale)
            }
        }

        if let clientMaxFPS = input.clientMaxFPS, clientMaxFPS > 0 {
            desiredFPS = min(desiredFPS, clientMaxFPS)
        }
        let snappedFPS = snapFPS(desiredFPS)

        let scaledW = max(320, Int((Double(effectiveBaseW) * scaleFactor).rounded()) & ~1)
        let scaledH = max(240, Int((Double(effectiveBaseH) * scaleFactor).rounded()) & ~1)

        // Sublinear FPS scaling so 15 fps still gets crisp per-frame text budget.
        let fpsMultiplier = max(8.0, min(36.0, Double(snappedFPS) * 0.65 + 8.0))
        var bitrate = Int(Double(scaledW * scaledH) * bitsPerPixelPerFrame * fpsMultiplier)
        bitrate = max(450_000, min(20_000_000, bitrate))

        if isDERP {
            bitrate = min(bitrate, 1_500_000)
        }
        if let clientCap = input.clientMaxBitrateBps, clientCap > 0 {
            bitrate = min(bitrate, max(300_000, clientCap))
        }

        let allow444 = input.highSharpness444 && !isDERP && worstThermal < 2 && !lowPower
        return AdaptiveStreamTarget(
            widthPx: scaledW,
            heightPx: scaledH,
            fps: snappedFPS,
            bitrateBps: bitrate,
            use444: allow444
        )
    }

    static func snapFPS(_ raw: Int) -> Int {
        if raw >= 50 { return 60 }
        if raw >= 24 { return 30 }
        if raw >= 10 { return 15 }
        if raw >= 3 { return 5 }
        return 1
    }

    /// Allows 13% arrival jitter around `1/fps` so 59.94/60 Hz display jitter never
    /// drops alternating frames down to 30 fps.
    static func shouldAcceptFrame(
        ptsNanoseconds: Int64,
        lastEncodedPTSNanoseconds: Int64?,
        targetFPS: Int,
        forceKeyframe: Bool
    ) -> Bool {
        if forceKeyframe { return true }
        guard let lastPTS = lastEncodedPTSNanoseconds else { return true }
        if ptsNanoseconds <= lastPTS { return false }
        let safeFPS = max(1, targetFPS)
        let nominalIntervalNs = 1_000_000_000.0 / Double(safeFPS)
        let minimumIntervalNs = Int64(nominalIntervalNs * 0.87)
        return (ptsNanoseconds - lastPTS) >= minimumIntervalNs
    }
}

private final class PendingEncodeTicket: @unchecked Sendable {
    let geometry: CapturedFrameGeometry
    let is444: Bool

    init(geometry: CapturedFrameGeometry, is444: Bool) {
        self.geometry = geometry
        self.is444 = is444
    }
}

/// Hardware-accelerated `VTCompressionSession` encoder for live desktop & code streaming.
///
/// Fixes all legacy flaws:
/// - `RequireHardwareAcceleratedVideoEncoder` + `EnableLowLatencyRateControl` + `MaxFrameDelayCount = 0`
/// - Both `AverageBitRate` and `DataRateLimits` so IDR keyframes never burst 5-10x bitrate
/// - Explicit BT.709 VUI color tags + frame `duration` for accurate VFR rate control
/// - Long 45s GOP + retained `lastCapturedPixelBuffer` (`IOSurface`) for instant PLI/IDR refresh
/// - Live `VTSessionSetProperty` bitrate/FPS updates without tearing down `VTCompressionSession`
final class HardwareScreenEncoder: @unchecked Sendable {
    typealias EncodedFrameHandler = @Sendable (Data) -> Void

    private let queue = DispatchQueue(label: "dev.pairling.automation.vt-encoder", qos: .userInteractive)
    private let outputLock = NSLock()
    private let onEncodedFrame: EncodedFrameHandler

    private var session: VTCompressionSession?
    private var settlingTimer: DispatchSourceTimer?
    private(set) var codec: ScreenVideoCodecKind
    private(set) var widthPx: Int = 0
    private(set) var heightPx: Int = 0
    private(set) var targetFPS: Int = 30
    private(set) var targetBitrateBps: Int = 4_000_000
    private(set) var active444: Bool = false

    private var nextFrameSeq: UInt64 = 1
    private var forceNextKeyframe = true
    private var lastEncodedPTSNs: Int64?
    private var latestEncodedKeyframePacket: Data?

    // Retained latest IOSurface-backed pixel buffer for on-demand PLI/IDR re-encode on static screens.
    // Never wiped during live bitrate/FPS updates.
    private var lastCapturedPixelBuffer: CVPixelBuffer?
    private var lastCapturedGeometry: CapturedFrameGeometry?

    init(
        preferredCodec: ScreenVideoCodecKind = .hevc,
        onEncodedFrame: @escaping EncodedFrameHandler
    ) {
        self.codec = preferredCodec
        self.onEncodedFrame = onEncodedFrame
    }

    deinit {
        invalidateSessionOnCurrentContext()
    }

    func configureOrUpdate(target: AdaptiveStreamTarget) {
        queue.sync {
            let needsSessionCreate = (session == nil)
                || (widthPx != target.widthPx)
                || (heightPx != target.heightPx)
                || (active444 != target.use444)

            targetFPS = max(1, target.fps)
            targetBitrateBps = max(300_000, target.bitrateBps)

            if needsSessionCreate {
                outputLock.lock()
                latestEncodedKeyframePacket = nil
                outputLock.unlock()
                recreateSessionLocked(
                    width: target.widthPx,
                    height: target.heightPx,
                    fps: targetFPS,
                    bitrateBps: targetBitrateBps,
                    prefer444: target.use444
                )
            } else if let session {
                applyLiveRateProperties(session: session, fps: targetFPS, bitrateBps: targetBitrateBps)
            }
        }
    }

    /// Replays a pre-warmed IDR keyframe immediately (< 0.1 ms) if one was already encoded while
    /// the client WebSocket was dialing, otherwise forces an immediate IDR on the next/retained frame.
    func replayCachedKeyframeOrRequestNew() {
        outputLock.lock()
        let cached = latestEncodedKeyframePacket
        outputLock.unlock()
        if let cached {
            onEncodedFrame(cached)
        } else {
            requestKeyframe()
        }
    }

    func requestKeyframe() {
        queue.async { [weak self] in
            guard let self else { return }
            self.forceNextKeyframe = true
            // Immediately re-emit from retained IOSurface if screen is currently static.
            if let buffer = self.lastCapturedPixelBuffer, var geom = self.lastCapturedGeometry {
                let bumpNs = max(geom.ptsNanoseconds + 1_000_000, (self.lastEncodedPTSNs ?? 0) + 1_000_000)
                geom.ptsNanoseconds = bumpNs
                self.encodePixelBufferLocked(buffer, geometry: geom, forceIDR: true)
            }
        }
    }

    func submitCapturedFrame(pixelBuffer: CVPixelBuffer, geometry: CapturedFrameGeometry) {
        // CVPixelBuffer is backed by an IOSurface; retain reference safely across the encoder queue.
        nonisolated(unsafe) let retainedBuffer = pixelBuffer
        queue.async { [weak self] in
            guard let self else { return }
            self.lastCapturedPixelBuffer = retainedBuffer
            self.lastCapturedGeometry = geometry

            let forceIDR = self.forceNextKeyframe
            guard AdaptiveStreamPolicy.shouldAcceptFrame(
                ptsNanoseconds: geometry.ptsNanoseconds,
                lastEncodedPTSNanoseconds: self.lastEncodedPTSNs,
                targetFPS: self.targetFPS,
                forceKeyframe: forceIDR
            ) else {
                return
            }

            self.encodePixelBufferLocked(retainedBuffer, geometry: geometry, forceIDR: forceIDR)
            self.scheduleSettlingRefinementFrameLocked()
        }
    }

    func stop() {
        queue.sync {
            settlingTimer?.cancel()
            settlingTimer = nil
            lastCapturedPixelBuffer = nil
            lastCapturedGeometry = nil
            lastEncodedPTSNs = nil
            outputLock.lock()
            latestEncodedKeyframePacket = nil
            outputLock.unlock()
            invalidateSessionOnCurrentContext()
        }
    }

    /// Schedules a single high-detail settling frame 130 ms after screen motion stops so
    /// resting terminal & code glyphs snap to clean sharpness while using 0 bps afterward.
    private func scheduleSettlingRefinementFrameLocked() {
        settlingTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(130), leeway: .milliseconds(15))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.settlingTimer?.cancel()
            self.settlingTimer = nil
            guard let vtSession = self.session,
                  let buffer = self.lastCapturedPixelBuffer,
                  var geom = self.lastCapturedGeometry else {
                return
            }
            let boostedBitrate = min(28_000_000, Int(Double(self.targetBitrateBps) * 2.6))
            self.applyLiveRateProperties(
                session: vtSession,
                fps: self.targetFPS,
                bitrateBps: boostedBitrate,
                peakMultiplier: 2.4
            )
            VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_Quality, value: 0.92 as CFNumber)
            let bumpNs = max(geom.ptsNanoseconds + 2_000_000, (self.lastEncodedPTSNs ?? 0) + 2_000_000)
            geom.ptsNanoseconds = bumpNs
            self.encodePixelBufferLocked(buffer, geometry: geom, forceIDR: false)
            self.applyLiveRateProperties(session: vtSession, fps: self.targetFPS, bitrateBps: self.targetBitrateBps)
        }
        settlingTimer = timer
        timer.resume()
    }

    private func recreateSessionLocked(
        width: Int,
        height: Int,
        fps: Int,
        bitrateBps: Int,
        prefer444: Bool
    ) {
        invalidateSessionOnCurrentContext()

        let safeW = Int32(max(320, width & ~1))
        let safeH = Int32(max(240, height & ~1))

        if prefer444, codec == .hevc,
           let created444 = createVTSession(
            width: safeW,
            height: safeH,
            codec: .hevc,
            fps: fps,
            bitrateBps: bitrateBps,
            use444: true
           ) {
            session = created444
            widthPx = Int(safeW)
            heightPx = Int(safeH)
            active444 = true
            forceNextKeyframe = true
            return
        }

        if let createdPreferred = createVTSession(
            width: safeW,
            height: safeH,
            codec: codec,
            fps: fps,
            bitrateBps: bitrateBps,
            use444: false
        ) {
            session = createdPreferred
            widthPx = Int(safeW)
            heightPx = Int(safeH)
            active444 = false
            forceNextKeyframe = true
            return
        }

        // Fallback to H.264 hardware if HEVC hardware creation failed.
        if codec != .h264,
           let fallbackH264 = createVTSession(
            width: safeW,
            height: safeH,
            codec: .h264,
            fps: fps,
            bitrateBps: bitrateBps,
            use444: false
           ) {
            codec = .h264
            session = fallbackH264
            widthPx = Int(safeW)
            heightPx = Int(safeH)
            active444 = false
            forceNextKeyframe = true
        }
    }

    private func createVTSession(
        width: Int32,
        height: Int32,
        codec: ScreenVideoCodecKind,
        fps: Int,
        bitrateBps: Int,
        use444: Bool
    ) -> VTCompressionSession? {
        let encoderSpec: [CFString: Any] = [
            kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: kCFBooleanTrue!,
            kVTVideoEncoderSpecification_EnableLowLatencyRateControl: kCFBooleanTrue!,
        ]
        let pixelFormat: OSType = use444
            ? kCVPixelFormatType_32BGRA
            : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        let sourceAttrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: pixelFormat,
            kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary,
            kCVPixelBufferMetalCompatibilityKey: kCFBooleanTrue!,
        ]

        var created: VTCompressionSession?
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let status = VTCompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            width: width,
            height: height,
            codecType: codec.cmCodecType,
            encoderSpecification: encoderSpec as CFDictionary,
            imageBufferAttributes: sourceAttrs as CFDictionary,
            compressedDataAllocator: nil,
            outputCallback: Self.compressionOutputCallback,
            refcon: selfPtr,
            compressionSessionOut: &created
        )
        guard status == noErr, let vtSession = created else {
            return nil
        }

        VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_MaxFrameDelayCount, value: 0 as CFNumber)

        let profile: CFString
        switch codec {
        case .hevc:
            if use444 {
                profile = "HEVC_Main444_AutoLevel" as CFString
            } else {
                profile = kVTProfileLevel_HEVC_Main_AutoLevel
            }
        case .h264:
            profile = kVTProfileLevel_H264_High_AutoLevel
        }
        let profileStatus = VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_ProfileLevel, value: profile)
        if profileStatus != noErr, codec == .h264 {
            VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_ProfileLevel, value: kVTProfileLevel_H264_Main_AutoLevel)
        } else if profileStatus != noErr, use444 {
            VTCompressionSessionInvalidate(vtSession)
            return nil
        }

        // Stamp BT.709 VUI color metadata for exact color fidelity on iPhone CAMetalLayer.
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_ColorPrimaries,
            value: kCMFormatDescriptionColorPrimaries_ITU_R_709_2
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_TransferFunction,
            value: kCMFormatDescriptionTransferFunction_ITU_R_709_2
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_YCbCrMatrix,
            value: kCMFormatDescriptionYCbCrMatrix_ITU_R_709_2
        )

        // Long GOP (45s) + on-demand PLI keyframes so static code screens never burst every 2s.
        let gopFrames = max(fps * 45, 45)
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameInterval,
            value: gopFrames as CFNumber
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
            value: 45.0 as CFNumber
        )

        applyLiveRateProperties(session: vtSession, fps: fps, bitrateBps: bitrateBps)

        guard VTCompressionSessionPrepareToEncodeFrames(vtSession) == noErr else {
            VTCompressionSessionInvalidate(vtSession)
            return nil
        }
        return vtSession
    }

    private func applyLiveRateProperties(
        session: VTCompressionSession,
        fps: Int,
        bitrateBps: Int,
        peakMultiplier: Double = 1.65
    ) {
        let clampedFPS = max(1, min(120, fps))
        let clampedBitrate = max(300_000, bitrateBps)
        VTSessionSetProperty(
            session,
            key: kVTCompressionPropertyKey_ExpectedFrameRate,
            value: clampedFPS as CFNumber
        )
        VTSessionSetProperty(
            session,
            key: kVTCompressionPropertyKey_AverageBitRate,
            value: clampedBitrate as CFNumber
        )
        // DataRateLimits = [bytesPerWindow, windowSeconds] caps IDR burst spikes.
        let peakBytesPerSecond = Int((Double(clampedBitrate) / 8.0 * peakMultiplier).rounded())
        let rateLimits: [CFNumber] = [peakBytesPerSecond as CFNumber, 1.0 as CFNumber]
        VTSessionSetProperty(
            session,
            key: kVTCompressionPropertyKey_DataRateLimits,
            value: rateLimits as CFArray
        )
    }

    private func encodePixelBufferLocked(
        _ pixelBuffer: CVPixelBuffer,
        geometry: CapturedFrameGeometry,
        forceIDR: Bool
    ) {
        guard let session else { return }
        guard CVPixelBufferGetIOSurface(pixelBuffer) != nil else { return }

        let pts = CMTime(value: geometry.ptsNanoseconds, timescale: 1_000_000_000)
        let duration = CMTime(value: 1, timescale: CMTimeScale(max(1, targetFPS)))
        var frameProps: CFDictionary?
        if forceIDR {
            frameProps = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue!] as CFDictionary
        }

        let ticket = PendingEncodeTicket(geometry: geometry, is444: active444)
        let ticketPtr = Unmanaged.passRetained(ticket).toOpaque()
        var infoFlags = VTEncodeInfoFlags()
        let status = VTCompressionSessionEncodeFrame(
            session,
            imageBuffer: pixelBuffer,
            presentationTimeStamp: pts,
            duration: duration,
            frameProperties: frameProps,
            sourceFrameRefcon: ticketPtr,
            infoFlagsOut: &infoFlags
        )
        if status == noErr {
            lastEncodedPTSNs = geometry.ptsNanoseconds
            if forceIDR {
                forceNextKeyframe = false
            }
        } else {
            // If VTCompressionSessionEncodeFrame failed synchronously without invoking callback,
            // Note: VideoToolbox invokes the output callback even on many errors, ONLY release if callback wasn't called.
            // Actually Apple docs specify outputCallback is always invoked if VTCompressionSessionEncodeFrame is called,
            // EXCEPT when session itself is invalid. Handle invalid session cleanly by requesting a fresh keyframe next frame.
            forceNextKeyframe = true
        }
    }

    private func invalidateSessionOnCurrentContext() {
        if let existing = session {
            VTCompressionSessionCompleteFrames(existing, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(existing)
            session = nil
        }
    }

    private static let compressionOutputCallback: VTCompressionOutputCallback = {
        outputCallbackRefCon,
        sourceFrameRefCon,
        status,
        infoFlags,
        sampleBuffer in
        let ticket: PendingEncodeTicket? = sourceFrameRefCon.map {
            Unmanaged<PendingEncodeTicket>.fromOpaque($0).takeRetainedValue()
        }
        guard let outputCallbackRefCon,
              let ticket,
              status == noErr,
              !infoFlags.contains(.frameDropped),
              let sampleBuffer,
              CMSampleBufferDataIsReady(sampleBuffer) else {
            return
        }
        let encoder = Unmanaged<HardwareScreenEncoder>.fromOpaque(outputCallbackRefCon).takeUnretainedValue()
        encoder.handleEncodedSampleBuffer(sampleBuffer, ticket: ticket)
    }

    private func handleEncodedSampleBuffer(_ sampleBuffer: CMSampleBuffer, ticket: PendingEncodeTicket) {
        guard let formatDesc = CMSampleBufferGetFormatDescription(sampleBuffer),
              let blockBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else {
            return
        }
        let totalLength = CMBlockBufferGetDataLength(blockBuffer)
        guard totalLength > 0 else { return }

        let isKeyframe = Self.sampleBufferIsKeyframe(sampleBuffer)
        let codecSubType = CMFormatDescriptionGetMediaSubType(formatDesc)
        let isHEVC = (codecSubType == kCMVideoCodecType_HEVC)
        let dimensions = CMVideoFormatDescriptionGetDimensions(formatDesc)

        var paramSets: [Data] = []
        if isKeyframe {
            paramSets = Self.extractParameterSets(from: formatDesc, isHEVC: isHEVC)
        }

        outputLock.lock()
        let seq = nextFrameSeq
        nextFrameSeq &+= 1
        outputLock.unlock()

        let header = ScreenVideoFrameHeader(
            isKeyframe: isKeyframe,
            isHEVC: isHEVC,
            is444: ticket.is444,
            frameSeq: seq,
            ptsNanoseconds: ticket.geometry.ptsNanoseconds,
            frameRevision: ticket.geometry.frameRevision,
            encodedWidthPx: UInt32(max(0, dimensions.width)),
            encodedHeightPx: UInt32(max(0, dimensions.height)),
            sourceOriginXPt: ticket.geometry.sourceOriginXPt,
            sourceOriginYPt: ticket.geometry.sourceOriginYPt,
            sourceWidthPt: ticket.geometry.sourceWidthPt,
            sourceHeightPt: ticket.geometry.sourceHeightPt,
            backingScale: ticket.geometry.backingScale,
            contentRectNorm: ticket.geometry.contentRectNorm,
            sourceROINorm: ticket.geometry.sourceROINorm,
            parameterSets: paramSets
        )
        guard let wireFrame = header.encodeDirectly(from: blockBuffer, payloadLength: totalLength) else {
            return
        }
        if isKeyframe {
            outputLock.lock()
            latestEncodedKeyframePacket = wireFrame
            outputLock.unlock()
        }
        onEncodedFrame(wireFrame)
    }

    private static func sampleBufferIsKeyframe(_ sampleBuffer: CMSampleBuffer) -> Bool {
        guard let attachments = CMSampleBufferGetSampleAttachmentsArray(
            sampleBuffer,
            createIfNecessary: false
        ) as? [[CFString: Any]],
              let first = attachments.first else {
            return true
        }
        if let notSync = first[kCMSampleAttachmentKey_NotSync] as? Bool {
            return !notSync
        }
        return true
    }

    private static func extractParameterSets(
        from formatDescription: CMFormatDescription,
        isHEVC: Bool
    ) -> [Data] {
        var count = 0
        let countStatus: OSStatus
        if isHEVC {
            countStatus = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                formatDescription,
                parameterSetIndex: 0,
                parameterSetPointerOut: nil,
                parameterSetSizeOut: nil,
                parameterSetCountOut: &count,
                nalUnitHeaderLengthOut: nil
            )
        } else {
            countStatus = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                formatDescription,
                parameterSetIndex: 0,
                parameterSetPointerOut: nil,
                parameterSetSizeOut: nil,
                parameterSetCountOut: &count,
                nalUnitHeaderLengthOut: nil
            )
        }
        guard countStatus == noErr, count > 0 else { return [] }

        var sets: [Data] = []
        sets.reserveCapacity(count)
        for idx in 0..<count {
            var ptr: UnsafePointer<UInt8>?
            var size = 0
            let status: OSStatus
            if isHEVC {
                status = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                    formatDescription,
                    parameterSetIndex: idx,
                    parameterSetPointerOut: &ptr,
                    parameterSetSizeOut: &size,
                    parameterSetCountOut: nil,
                    nalUnitHeaderLengthOut: nil
                )
            } else {
                status = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    formatDescription,
                    parameterSetIndex: idx,
                    parameterSetPointerOut: &ptr,
                    parameterSetSizeOut: &size,
                    parameterSetCountOut: nil,
                    nalUnitHeaderLengthOut: nil
                )
            }
            if status == noErr, let ptr, size > 0 {
                sets.append(Data(bytes: ptr, count: size))
            }
        }
        return sets
    }
}
