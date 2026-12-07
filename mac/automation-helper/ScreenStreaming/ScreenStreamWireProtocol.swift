import CoreGraphics
import CoreMedia
import Foundation

enum ScreenStreamMessageTag: UInt8, Sendable {
    case handshake = 0x00
    case videoFrame = 0x01
    case cursorUpdate = 0x02
    case streamStatus = 0x03

    case clientControl = 0x10
    case pointerInput = 0x11
    case keyInput = 0x12
    case clipboardAction = 0x13
    case heartbeat = 0x14
    case binaryKeyInput = 0x15
}

/// Lock-guarded shared JSON codecs to avoid per-packet `JSONEncoder`/`JSONDecoder` allocations.
enum ScreenStreamJSONCodec {
    private static let encodeLock = NSLock()
    private static let decodeLock = NSLock()
    nonisolated(unsafe) private static let encoder = JSONEncoder()
    nonisolated(unsafe) private static let decoder = JSONDecoder()

    static func encode<T: Encodable>(_ value: T) throws -> Data {
        encodeLock.lock()
        defer { encodeLock.unlock() }
        return try encoder.encode(value)
    }

    static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        decodeLock.lock()
        defer { decodeLock.unlock() }
        return try decoder.decode(type, from: data)
    }
}

/// Small pool of reusable `Data` buffers for non-keyframe encoded video frames so steady-state
/// streaming avoids repeated multi-hundred-KB heap allocations.
final class VideoFrameBufferPool: @unchecked Sendable {
    static let shared = VideoFrameBufferPool()

    private let lock = NSLock()
    private let maxCount: Int
    private let minRetainedBytes: Int
    private let maxRetainedBytes: Int
    private var freeBuffers: [Data] = []

    init(
        maxCount: Int = 3,
        minRetainedBytes: Int = 4 * 1024,
        maxRetainedBytes: Int = 2 * 1024 * 1024
    ) {
        self.maxCount = max(1, maxCount)
        self.minRetainedBytes = max(0, minRetainedBytes)
        self.maxRetainedBytes = max(minRetainedBytes, maxRetainedBytes)
        self.freeBuffers.reserveCapacity(self.maxCount)
    }

    func checkout(minimumCapacity: Int) -> Data {
        lock.lock()
        var chosenIndex: Int?
        for index in freeBuffers.indices {
            if freeBuffers[index].count >= minimumCapacity {
                chosenIndex = index
                break
            }
        }
        var buffer: Data
        if let idx = chosenIndex {
            buffer = freeBuffers.remove(at: idx)
        } else if !freeBuffers.isEmpty {
            buffer = freeBuffers.removeLast()
        } else {
            lock.unlock()
            return Data(capacity: minimumCapacity)
        }
        lock.unlock()
        buffer.removeAll(keepingCapacity: true)
        if minimumCapacity > 0 {
            buffer.reserveCapacity(minimumCapacity)
        }
        return buffer
    }

    func recycle(_ buffer: inout Data) {
        let currentCount = buffer.count
        var candidate = Data()
        swap(&candidate, &buffer)
        guard currentCount >= minRetainedBytes, currentCount <= maxRetainedBytes else {
            return
        }
        lock.lock()
        if freeBuffers.count < maxCount {
            freeBuffers.append(candidate)
        }
        lock.unlock()
    }

    var countForTesting: Int {
        lock.lock()
        defer { lock.unlock() }
        return freeBuffers.count
    }
}

struct ScreenStreamHandshake: Codable, Equatable, Sendable {
    var ticket: String
    var peerNodeID: String?
    var peerProvenance: String?
    var routeHint: String?
    var channel: String?

    enum CodingKeys: String, CodingKey {
        case ticket
        case peerNodeID = "peer_node_id"
        case peerProvenance = "peer_provenance"
        case routeHint = "route_hint"
        case channel
    }
}

struct NormalizedRect: Codable, Equatable, Sendable {
    var x: Float
    var y: Float
    var width: Float
    var height: Float

    static let full = NormalizedRect(x: 0, y: 0, width: 1, height: 1)
}

struct ScreenVideoFrameHeader: Equatable, Sendable {
    static let fixedByteCount = 71

    var isKeyframe: Bool
    var isHEVC: Bool
    var is444: Bool
    var frameSeq: UInt64
    var ptsNanoseconds: Int64
    var frameRevision: UInt64
    var encodedWidthPx: UInt32
    var encodedHeightPx: UInt32
    var sourceOriginXPt: Float
    var sourceOriginYPt: Float
    var sourceWidthPt: Float
    var sourceHeightPt: Float
    var backingScale: Float
    var contentRectNorm: NormalizedRect
    var sourceROINorm: NormalizedRect = .full
    var parameterSets: [Data]

    private func writeHeaderPrefix(into out: inout Data) {
        let paramCount = min(parameterSets.count, 8)
        let hasROI = (sourceROINorm != .full)
        out.append(ScreenStreamMessageTag.videoFrame.rawValue)
        var flags: UInt8 = 0x08 // hasContentRect
        if isKeyframe { flags |= 0x01 }
        if isHEVC { flags |= 0x02 }
        if is444 { flags |= 0x04 }
        if hasROI { flags |= 0x10 }
        out.append(flags)
        out.appendUInt64BE(frameSeq)
        out.appendUInt64BE(UInt64(bitPattern: ptsNanoseconds))
        out.appendUInt64BE(frameRevision)
        out.appendUInt32BE(encodedWidthPx)
        out.appendUInt32BE(encodedHeightPx)
        out.appendFloat32BE(sourceOriginXPt)
        out.appendFloat32BE(sourceOriginYPt)
        out.appendFloat32BE(sourceWidthPt)
        out.appendFloat32BE(sourceHeightPt)
        out.appendFloat32BE(backingScale)
        out.appendFloat32BE(contentRectNorm.x)
        out.appendFloat32BE(contentRectNorm.y)
        out.appendFloat32BE(contentRectNorm.width)
        out.appendFloat32BE(contentRectNorm.height)
        if hasROI {
            out.appendFloat32BE(sourceROINorm.x)
            out.appendFloat32BE(sourceROINorm.y)
            out.appendFloat32BE(sourceROINorm.width)
            out.appendFloat32BE(sourceROINorm.height)
        }
        out.append(UInt8(paramCount))
        for index in 0..<paramCount {
            let ps = parameterSets[index]
            let clampedLen = min(ps.count, Int(UInt16.max))
            out.appendUInt16BE(UInt16(clampedLen))
            out.append(ps.prefix(clampedLen))
        }
    }

    private var serializedHeaderByteCount: Int {
        let paramCount = min(parameterSets.count, 8)
        var paramBytesTotal = 0
        for index in 0..<paramCount {
            paramBytesTotal += 2 + min(parameterSets[index].count, Int(UInt16.max))
        }
        let roiExtra = (sourceROINorm != .full) ? 16 : 0
        return Self.fixedByteCount + roiExtra + paramBytesTotal
    }

    func encode(avccPayload: Data) -> Data {
        var out = Data(capacity: serializedHeaderByteCount + avccPayload.count)
        writeHeaderPrefix(into: &out)
        out.append(avccPayload)
        return out
    }

    /// Single-allocation encoder path: writes wire header + copies `CMBlockBuffer` bytes directly
    /// into one contiguous `Data` buffer, eliminating an extra full-frame `memcpy` on every frame.
    func encodeDirectly(from blockBuffer: CMBlockBuffer, payloadLength: Int) -> Data? {
        guard payloadLength > 0 else { return nil }
        let headerLen = serializedHeaderByteCount
        var out = Data(capacity: headerLen + payloadLength)
        writeHeaderPrefix(into: &out)
        out.count = headerLen + payloadLength
        let status = out.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let base = rawBuffer.baseAddress else { return -1 }
            return CMBlockBufferCopyDataBytes(
                blockBuffer,
                atOffset: 0,
                dataLength: payloadLength,
                destination: base.advanced(by: headerLen)
            )
        }
        return status == kCMBlockBufferNoErr ? out : nil
    }

    /// Writes `[4-byte big-endian payload length][wire header][AVCC payload]` directly into a
    /// contiguous (optionally pooled) `Data` buffer so the socket writer can transmit the entire
    /// frame in a single `send()` call with zero intermediate copies.
    func encodeLengthPrefixedDirectly(
        from blockBuffer: CMBlockBuffer,
        payloadLength: Int,
        pool: VideoFrameBufferPool? = nil
    ) -> Data? {
        guard payloadLength > 0 else { return nil }
        let headerLen = serializedHeaderByteCount
        let wirePayloadLen = headerLen + payloadLength
        guard wirePayloadLen <= Int(UInt32.max) else { return nil }
        let totalLen = 4 + wirePayloadLen
        var out = pool?.checkout(minimumCapacity: totalLen) ?? Data(capacity: totalLen)
        out.appendUInt32BE(UInt32(wirePayloadLen))
        writeHeaderPrefix(into: &out)
        out.count = totalLen
        let status = out.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let base = rawBuffer.baseAddress else { return -1 }
            return CMBlockBufferCopyDataBytes(
                blockBuffer,
                atOffset: 0,
                dataLength: payloadLength,
                destination: base.advanced(by: 4 + headerLen)
            )
        }
        if status == kCMBlockBufferNoErr {
            return out
        }
        if let pool {
            pool.recycle(&out)
        }
        return nil
    }

    static func isKeyframe(inPayload payload: Data) -> Bool {
        guard payload.count >= 2 else { return false }
        let start = payload.startIndex
        return payload[start] == ScreenStreamMessageTag.videoFrame.rawValue
            && (payload[start + 1] & 0x01) != 0
    }

    static func isKeyframe(inLengthPrefixedFrame framed: Data) -> Bool {
        guard framed.count >= 6 else { return false }
        let start = framed.startIndex
        return framed[start + 4] == ScreenStreamMessageTag.videoFrame.rawValue
            && (framed[start + 5] & 0x01) != 0
    }

    static func decode(from data: Data) -> (header: ScreenVideoFrameHeader, avccPayload: Data)? {
        guard data.count >= fixedByteCount else { return nil }
        let s = data.startIndex
        guard data[s] == ScreenStreamMessageTag.videoFrame.rawValue else { return nil }
        let flags = data[s + 1]
        let isKeyframe = (flags & 0x01) != 0
        let isHEVC = (flags & 0x02) != 0
        let is444 = (flags & 0x04) != 0
        let hasROI = (flags & 0x10) != 0
        let frameSeq = data.readUInt64BE(at: s + 2)
        let ptsNs = Int64(bitPattern: data.readUInt64BE(at: s + 10))
        let frameRevision = data.readUInt64BE(at: s + 18)
        let widthPx = data.readUInt32BE(at: s + 26)
        let heightPx = data.readUInt32BE(at: s + 30)
        let originX = data.readFloat32BE(at: s + 34)
        let originY = data.readFloat32BE(at: s + 38)
        let widthPt = data.readFloat32BE(at: s + 42)
        let heightPt = data.readFloat32BE(at: s + 46)
        let scale = data.readFloat32BE(at: s + 50)
        let rect = NormalizedRect(
            x: data.readFloat32BE(at: s + 54),
            y: data.readFloat32BE(at: s + 58),
            width: data.readFloat32BE(at: s + 62),
            height: data.readFloat32BE(at: s + 66)
        )
        var cursor = s + 70
        var roiRect = NormalizedRect.full
        if hasROI {
            guard cursor + 17 <= data.endIndex else { return nil }
            roiRect = NormalizedRect(
                x: data.readFloat32BE(at: cursor),
                y: data.readFloat32BE(at: cursor + 4),
                width: data.readFloat32BE(at: cursor + 8),
                height: data.readFloat32BE(at: cursor + 12)
            )
            cursor += 16
        }
        guard cursor < data.endIndex else { return nil }
        let paramCount = Int(data[cursor])
        cursor += 1
        var sets: [Data] = []
        sets.reserveCapacity(paramCount)
        for _ in 0..<paramCount {
            guard cursor + 2 <= data.endIndex else { return nil }
            let length = Int(data.readUInt16BE(at: cursor))
            cursor += 2
            guard cursor + length <= data.endIndex else { return nil }
            sets.append(data.subdata(in: cursor..<(cursor + length)))
            cursor += length
        }
        let payload = cursor < data.endIndex ? data.subdata(in: cursor..<data.endIndex) : Data()
        let header = ScreenVideoFrameHeader(
            isKeyframe: isKeyframe,
            isHEVC: isHEVC,
            is444: is444,
            frameSeq: frameSeq,
            ptsNanoseconds: ptsNs,
            frameRevision: frameRevision,
            encodedWidthPx: widthPx,
            encodedHeightPx: heightPx,
            sourceOriginXPt: originX,
            sourceOriginYPt: originY,
            sourceWidthPt: widthPt,
            sourceHeightPt: heightPt,
            backingScale: scale,
            contentRectNorm: rect,
            sourceROINorm: roiRect,
            parameterSets: sets
        )
        return (header, payload)
    }
}

enum ScreenCursorKind: UInt8, Codable, Sendable {
    case arrow = 0
    case iBeam = 1
    case pointingHand = 2
    case crosshair = 3
    case openHand = 4
    case closedHand = 5
    case resizeLeftRight = 6
    case resizeUpDown = 7
}

struct ScreenCursorUpdate: Equatable, Sendable {
    static let fixedByteCount = 23

    var visible: Bool
    var localOverrideActive: Bool
    var kind: ScreenCursorKind
    var normX: Float
    var normY: Float
    var hotspotX: Float
    var hotspotY: Float
    var pixelWidth: UInt16
    var pixelHeight: UInt16
    var rgbaPixels: Data?

    func encode() -> Data {
        let hasImage = rgbaPixels != nil && !(rgbaPixels?.isEmpty ?? true)
        let extra = hasImage ? (rgbaPixels?.count ?? 0) : 0
        var out = Data(capacity: Self.fixedByteCount + extra)
        out.append(ScreenStreamMessageTag.cursorUpdate.rawValue)
        var flags: UInt8 = 0
        if visible { flags |= 0x01 }
        if hasImage { flags |= 0x02 }
        if localOverrideActive { flags |= 0x04 }
        out.append(flags)
        out.append(kind.rawValue)
        out.appendFloat32BE(normX)
        out.appendFloat32BE(normY)
        out.appendFloat32BE(hotspotX)
        out.appendFloat32BE(hotspotY)
        out.appendUInt16BE(hasImage ? pixelWidth : 0)
        out.appendUInt16BE(hasImage ? pixelHeight : 0)
        if hasImage, let rgbaPixels {
            out.append(rgbaPixels)
        }
        return out
    }
}

struct ScreenStreamStatusMessage: Codable, Equatable, Sendable {
    var state: String
    var controlMode: String
    var localPointerOverride: Bool
    var noticeCode: String?
    var noticeMessage: String?
    var frameRevision: UInt64
    var targetFPS: Int
    var targetBitrateBps: Int
    var encodedWidth: Int
    var encodedHeight: Int
    var routeMode: String
    var clipboardText: String?
    var binaryInputSupported: Bool? = true

    enum CodingKeys: String, CodingKey {
        case state
        case controlMode = "control_mode"
        case localPointerOverride = "local_pointer_override"
        case noticeCode = "notice_code"
        case noticeMessage = "notice_message"
        case frameRevision = "frame_revision"
        case targetFPS = "target_fps"
        case targetBitrateBps = "target_bitrate_bps"
        case encodedWidth = "encoded_width"
        case encodedHeight = "encoded_height"
        case routeMode = "route_mode"
        case clipboardText = "clipboard_text"
        case binaryInputSupported = "binary_input_supported"
    }

    func encodeFrame() -> Data {
        var out = Data([ScreenStreamMessageTag.streamStatus.rawValue])
        if let encoded = try? ScreenStreamJSONCodec.encode(self) {
            out.append(encoded)
        } else {
            out.append(Data("{}".utf8))
        }
        return out
    }
}

struct ScreenClientControlMessage: Codable, Equatable, Sendable {
    var type: String
    var viewportWidthPx: Int?
    var viewportHeightPx: Int?
    var zoomScale: Double?
    var preset: String?
    var maxFPS: Int?
    var maxBitrateBps: Int?
    var highSharpness444: Bool?
    var thermalState: Int?
    var lowPowerMode: Bool?
    var routeHint: String?
    var roiX: Double?
    var roiY: Double?
    var roiWidth: Double?
    var roiHeight: Double?

    enum CodingKeys: String, CodingKey {
        case type
        case viewportWidthPx = "viewport_width_px"
        case viewportHeightPx = "viewport_height_px"
        case zoomScale = "zoom_scale"
        case preset
        case maxFPS = "max_fps"
        case maxBitrateBps = "max_bitrate_bps"
        case highSharpness444 = "high_sharpness_444"
        case thermalState = "thermal_state"
        case lowPowerMode = "low_power_mode"
        case routeHint = "route_hint"
        case roiX = "roi_x"
        case roiY = "roi_y"
        case roiWidth = "roi_width"
        case roiHeight = "roi_height"
    }
}

enum ScreenPointerAction: UInt8, Sendable {
    case move = 0
    case leftDown = 1
    case leftUp = 2
    case leftClick = 3
    case rightClick = 4
    case middleClick = 5
    case doubleClick = 6
    case tripleClick = 7
    case dragMove = 8
    case scroll = 9
}

enum ScreenPointerInputMode: UInt8, Sendable {
    case directNormalized = 0
    case trackpadDelta = 1
}

struct ScreenModifierMask: OptionSet, Equatable, Sendable {
    let rawValue: UInt8

    static let command = ScreenModifierMask(rawValue: 1 << 0)
    static let control = ScreenModifierMask(rawValue: 1 << 1)
    static let option = ScreenModifierMask(rawValue: 1 << 2)
    static let shift = ScreenModifierMask(rawValue: 1 << 3)

    var cgEventFlags: CGEventFlags {
        var flags: CGEventFlags = []
        if contains(.command) { flags.insert(.maskCommand) }
        if contains(.control) { flags.insert(.maskControl) }
        if contains(.option) { flags.insert(.maskAlternate) }
        if contains(.shift) { flags.insert(.maskShift) }
        return flags
    }

    static func from(names: [String]) -> ScreenModifierMask {
        var result: ScreenModifierMask = []
        for raw in names {
            switch raw.lowercased() {
            case "cmd", "command", "meta":
                result.insert(.command)
            case "ctrl", "control":
                result.insert(.control)
            case "opt", "option", "alt":
                result.insert(.option)
            case "shift":
                result.insert(.shift)
            default:
                break
            }
        }
        return result
    }
}

struct ScreenPointerInputEvent: Equatable, Sendable {
    static let byteCount = 36

    var action: ScreenPointerAction
    var modifiers: ScreenModifierMask
    var inputMode: ScreenPointerInputMode
    var frameRevision: UInt64
    var normX: Float
    var normY: Float
    var deltaXPt: Float
    var deltaYPt: Float
    var timestampMs: UInt64

    static func decode(from data: Data) -> ScreenPointerInputEvent? {
        guard data.count >= byteCount else { return nil }
        let s = data.startIndex
        guard data[s] == ScreenStreamMessageTag.pointerInput.rawValue,
              let action = ScreenPointerAction(rawValue: data[s + 1]),
              let mode = ScreenPointerInputMode(rawValue: data[s + 3]) else {
            return nil
        }
        let modifiers = ScreenModifierMask(rawValue: data[s + 2])
        let rev = data.readUInt64BE(at: s + 4)
        let nx = data.readFloat32BE(at: s + 12)
        let ny = data.readFloat32BE(at: s + 16)
        let dx = data.readFloat32BE(at: s + 20)
        let dy = data.readFloat32BE(at: s + 24)
        let ts = data.readUInt64BE(at: s + 28)
        guard nx.isFinite, ny.isFinite, dx.isFinite, dy.isFinite else { return nil }
        return ScreenPointerInputEvent(
            action: action,
            modifiers: modifiers,
            inputMode: mode,
            frameRevision: rev,
            normX: nx,
            normY: ny,
            deltaXPt: dx,
            deltaYPt: dy,
            timestampMs: ts
        )
    }

    func encode() -> Data {
        var out = Data(capacity: Self.byteCount)
        out.append(ScreenStreamMessageTag.pointerInput.rawValue)
        out.append(action.rawValue)
        out.append(modifiers.rawValue)
        out.append(inputMode.rawValue)
        out.appendUInt64BE(frameRevision)
        out.appendFloat32BE(normX)
        out.appendFloat32BE(normY)
        out.appendFloat32BE(deltaXPt)
        out.appendFloat32BE(deltaYPt)
        out.appendUInt64BE(timestampMs)
        return out
    }
}

enum ScreenBinaryKeyKind: UInt8, Sendable {
    case releaseAll = 0
    case modifiersSet = 1
    case keyPress = 2
    case keyDown = 3
    case keyUp = 4
    case unicodeText = 5

    var wireKind: String {
        switch self {
        case .releaseAll: "release_all"
        case .modifiersSet: "modifiers_set"
        case .keyPress: "key_press"
        case .keyDown: "key_down"
        case .keyUp: "key_up"
        case .unicodeText: "unicode_text"
        }
    }

    init?(wireKind: String) {
        switch wireKind {
        case "release_all": self = .releaseAll
        case "modifiers_set": self = .modifiersSet
        case "key_press": self = .keyPress
        case "key_down": self = .keyDown
        case "key_up": self = .keyUp
        case "unicode_text": self = .unicodeText
        default: return nil
        }
    }
}

struct ScreenKeyInputMessage: Codable, Equatable, Sendable {
    var kind: String
    var key: String?
    var keyCode: UInt16?
    var modifiers: [String]?
    var text: String?
    var binaryModifierMask: ScreenModifierMask?

    enum CodingKeys: String, CodingKey {
        case kind
        case key
        case keyCode = "key_code"
        case modifiers
        case text
    }

    init(
        kind: String,
        key: String? = nil,
        keyCode: UInt16? = nil,
        modifiers: [String]? = nil,
        text: String? = nil,
        binaryModifierMask: ScreenModifierMask? = nil
    ) {
        self.kind = kind
        self.key = key
        self.keyCode = keyCode
        self.modifiers = modifiers
        self.text = text
        self.binaryModifierMask = binaryModifierMask
    }

    var resolvedModifiers: ScreenModifierMask {
        if let binaryModifierMask {
            return binaryModifierMask
        }
        return ScreenModifierMask.from(names: modifiers ?? [])
    }

    /// Compact binary layout for tag `0x15` (`binaryKeyInput`):
    /// - `releaseAll` (0): `[0x15, 0x00]`
    /// - `modifiersSet` (1): `[0x15, 0x01, modMask]`
    /// - `keyPress`/`keyDown`/`keyUp` (2..4): `[0x15, kind, modMask, keyCodeHi, keyCodeLo, utf8Key...]`
    ///   where `0xFFFF` means resolve from `utf8Key`.
    /// - `unicodeText` (5): `[0x15, 0x05, utf8Text...]`
    static func decodeBinary(from data: Data) -> ScreenKeyInputMessage? {
        guard data.count >= 2 else { return nil }
        let s = data.startIndex
        guard data[s] == ScreenStreamMessageTag.binaryKeyInput.rawValue,
              let binKind = ScreenBinaryKeyKind(rawValue: data[s + 1]) else {
            return nil
        }
        switch binKind {
        case .releaseAll:
            return ScreenKeyInputMessage(kind: binKind.wireKind)
        case .modifiersSet:
            guard data.count >= 3 else { return nil }
            return ScreenKeyInputMessage(
                kind: binKind.wireKind,
                binaryModifierMask: ScreenModifierMask(rawValue: data[s + 2] & 0x0F)
            )
        case .keyPress, .keyDown, .keyUp:
            guard data.count >= 5 else { return nil }
            let mask = ScreenModifierMask(rawValue: data[s + 2] & 0x0F)
            let rawCode = data.readUInt16BE(at: s + 3)
            let explicitCode: UInt16? = (rawCode == UInt16.max) ? nil : rawCode
            let keyString: String?
            if data.count > 5 {
                guard let decoded = String(bytes: data[(s + 5)..<data.endIndex], encoding: .utf8),
                      !decoded.isEmpty else {
                    return nil
                }
                keyString = decoded
            } else {
                keyString = nil
            }
            return ScreenKeyInputMessage(
                kind: binKind.wireKind,
                key: keyString,
                keyCode: explicitCode,
                binaryModifierMask: mask
            )
        case .unicodeText:
            guard data.count > 2,
                  let text = String(bytes: data[(s + 2)..<data.endIndex], encoding: .utf8),
                  !text.isEmpty else {
                return nil
            }
            return ScreenKeyInputMessage(kind: binKind.wireKind, text: text)
        }
    }

    func encodeBinary() -> Data? {
        guard let binKind = ScreenBinaryKeyKind(wireKind: kind) else { return nil }
        let mask = resolvedModifiers.rawValue & 0x0F
        switch binKind {
        case .releaseAll:
            return Data([ScreenStreamMessageTag.binaryKeyInput.rawValue, binKind.rawValue])
        case .modifiersSet:
            return Data([ScreenStreamMessageTag.binaryKeyInput.rawValue, binKind.rawValue, mask])
        case .keyPress, .keyDown, .keyUp:
            let keyBytes = key.map { Array($0.utf8) } ?? []
            var out = Data(capacity: 5 + keyBytes.count)
            out.append(ScreenStreamMessageTag.binaryKeyInput.rawValue)
            out.append(binKind.rawValue)
            out.append(mask)
            out.appendUInt16BE(keyCode ?? UInt16.max)
            if !keyBytes.isEmpty {
                out.append(contentsOf: keyBytes)
            }
            return out
        case .unicodeText:
            guard let text, !text.isEmpty else { return nil }
            let utf8 = text.utf8
            var out = Data(capacity: 2 + utf8.count)
            out.append(ScreenStreamMessageTag.binaryKeyInput.rawValue)
            out.append(binKind.rawValue)
            out.append(contentsOf: utf8)
            return out
        }
    }
}

struct ScreenClipboardActionMessage: Codable, Equatable, Sendable {
    var action: String
    var text: String?
}

extension Data {
    mutating func appendUInt16BE(_ value: UInt16) {
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func appendUInt32BE(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func appendUInt64BE(_ value: UInt64) {
        append(UInt8((value >> 56) & 0xFF))
        append(UInt8((value >> 48) & 0xFF))
        append(UInt8((value >> 40) & 0xFF))
        append(UInt8((value >> 32) & 0xFF))
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func appendFloat32BE(_ value: Float) {
        appendUInt32BE(value.bitPattern)
    }

    func readUInt16BE(at index: Int) -> UInt16 {
        (UInt16(self[index]) << 8) | UInt16(self[index + 1])
    }

    func readUInt32BE(at index: Int) -> UInt32 {
        (UInt32(self[index]) << 24)
            | (UInt32(self[index + 1]) << 16)
            | (UInt32(self[index + 2]) << 8)
            | UInt32(self[index + 3])
    }

    func readUInt64BE(at index: Int) -> UInt64 {
        (UInt64(self[index]) << 56)
            | (UInt64(self[index + 1]) << 48)
            | (UInt64(self[index + 2]) << 40)
            | (UInt64(self[index + 3]) << 32)
            | (UInt64(self[index + 4]) << 24)
            | (UInt64(self[index + 5]) << 16)
            | (UInt64(self[index + 6]) << 8)
            | UInt64(self[index + 7])
    }

    func readFloat32BE(at index: Int) -> Float {
        Float(bitPattern: readUInt32BE(at: index))
    }
}
