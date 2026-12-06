import AppKit
@preconcurrency import ApplicationServices
import CoreGraphics
import Foundation

enum InteractiveInputNotice: Equatable, Sendable {
    case controlNotAuthorized
    case macPermissionsNeeded
    case localPointerOverrideActive
    case staleFrameRevision(expected: UInt64, received: UInt64)
    case windowOccluded
    case rateLimited
    case clipboardConcealedSkipped
    case clipboardCopied(String)

    var code: String {
        switch self {
        case .controlNotAuthorized:
            "control_not_authorized"
        case .macPermissionsNeeded:
            "mac_screen_control_permissions_needed"
        case .localPointerOverrideActive:
            "local_pointer_override"
        case .staleFrameRevision:
            "stale_frame_revision"
        case .windowOccluded:
            "window_occluded"
        case .rateLimited:
            "rate_limited"
        case .clipboardConcealedSkipped:
            "clipboard_concealed_skipped"
        case .clipboardCopied:
            "clipboard_pulled"
        }
    }

    var message: String {
        switch self {
        case .controlNotAuthorized:
            "Interactive control is off. Enable Control Mode on your iPhone first."
        case .macPermissionsNeeded:
            "Grant Accessibility and PostEvent access on your Mac to allow remote input."
        case .localPointerOverrideActive:
            "Local Mac trackpad or mouse is active. Remote pointer is paused briefly."
        case .staleFrameRevision:
            "Window moved or resized before that tap arrived. Input was dropped for safety."
        case .windowOccluded:
            "Another window is covering the shared window at that point. Input was blocked."
        case .rateLimited:
            "Remote input rate limit reached."
        case .clipboardConcealedSkipped:
            "Concealed or transient clipboard item was skipped for security."
        case .clipboardCopied:
            "Mac clipboard copied."
        }
    }
}

struct ShareTargetContext: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case display(CGDirectDisplayID)
        case window(windowID: CGWindowID, ownerPID: pid_t)
    }

    var kind: Kind
    var geometry: CapturedFrameGeometry
}

protocol WindowOcclusionChecking: Sendable {
    func isWindowUnobstructed(windowID: CGWindowID, atGlobalPoint point: CGPoint) -> Bool
}

final class SystemWindowOcclusionChecker: WindowOcclusionChecking, @unchecked Sendable {
    private static let cacheTTLSeconds: TimeInterval = 0.10

    private struct WindowZEntry {
        let windowID: CGWindowID
        let bounds: CGRect
    }

    private let lock = NSLock()
    private var cachedEntries: [WindowZEntry]?
    private var cachedAtUptime: TimeInterval = 0
    nonisolated(unsafe) private var workspaceObserver: NSObjectProtocol?

    init() {
        workspaceObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.invalidateCache()
        }
    }

    deinit {
        if let workspaceObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(workspaceObserver)
        }
    }

    func invalidateCache() {
        lock.lock()
        cachedEntries = nil
        cachedAtUptime = 0
        lock.unlock()
    }

    func isWindowUnobstructed(windowID: CGWindowID, atGlobalPoint point: CGPoint) -> Bool {
        guard let entries = snapshotEntries() else {
            return false
        }
        for entry in entries {
            guard entry.bounds.contains(point) else { continue }
            return entry.windowID == windowID
        }
        return false
    }

    private func snapshotEntries() -> [WindowZEntry]? {
        let now = ProcessInfo.processInfo.systemUptime
        lock.lock()
        if let existing = cachedEntries, (now - cachedAtUptime) <= Self.cacheTTLSeconds {
            lock.unlock()
            return existing
        }
        lock.unlock()

        guard let rawList = CGWindowListCopyWindowInfo(
            [.optionOnScreenOnly, .excludeDesktopElements],
            kCGNullWindowID
        ) as? [[String: Any]] else {
            return nil
        }

        let ownPID = getpid()
        var parsed: [WindowZEntry] = []
        parsed.reserveCapacity(rawList.count)
        for entry in rawList {
            guard let entryID = (entry[kCGWindowNumber as String] as? NSNumber)?.uint32Value else {
                continue
            }
            let layer = (entry[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
            let alpha = (entry[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
            let ownerPID = (entry[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value ?? 0
            if alpha <= 0.01 { continue }
            if ownerPID == ownPID { continue }
            if layer < 0 || layer > 25 { continue }

            var bounds = CGRect.zero
            if let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
               CGRectMakeWithDictionaryRepresentation(boundsDict, &bounds) {
                parsed.append(WindowZEntry(windowID: entryID, bounds: bounds))
            }
        }

        lock.lock()
        cachedEntries = parsed
        cachedAtUptime = now
        lock.unlock()
        return parsed
    }
}

struct SlidingWindowRateLimiter {
    let maxEventsPerSecond: Int
    private var timestamps: [TimeInterval] = []

    init(maxEventsPerSecond: Int) {
        self.maxEventsPerSecond = max(1, maxEventsPerSecond)
    }

    mutating func allow(now: TimeInterval) -> Bool {
        let cutoff = now - 1.0
        if let firstValid = timestamps.firstIndex(where: { $0 >= cutoff }) {
            if firstValid > 0 {
                timestamps.removeFirst(firstValid)
            }
        } else {
            timestamps.removeAll(keepingCapacity: true)
        }
        guard timestamps.count < maxEventsPerSecond else {
            return false
        }
        timestamps.append(now)
        return true
    }
}

/// Safe `CGEvent` input injector with:
/// - Explicit `screen.control` capability gate
/// - 2.0-second local physical mouse/trackpad priority override
/// - Single-window occlusion guard (`CGWindowListCopyWindowInfo`) + stale `frameRevision` drop
/// - 350ms stuck-modifier & mouse-button auto-release watchdog
/// - `<= 16` UTF-16 code-unit chunking for Unicode/IME text
/// - Concealed/transient pasteboard filtering for opt-in clipboard Push/Pull
final class InteractiveInputInjector: @unchecked Sendable {
    static let pairlingEventUserData: Int64 = 0x5041_4952_4C49_4E47 // "PAIRLING"
    static let localMouseOverrideSeconds: TimeInterval = 2.0
    static let modifierWatchdogTimeoutSeconds: TimeInterval = 0.350
    static let maxUTF16ChunkLength = 16

    private static let concealedPasteboardTypes: Set<NSPasteboard.PasteboardType> = [
        NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"),
        NSPasteboard.PasteboardType("org.nspasteboard.TransientType"),
        NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"),
        NSPasteboard.PasteboardType("com.agilebits.onepassword"),
    ]

    private let lock = NSLock()
    private let watchdogQueue = DispatchQueue(label: "dev.pairling.automation.input-watchdog", qos: .userInteractive)
    private let occlusionChecker: any WindowOcclusionChecking
    private let nowProvider: @Sendable () -> TimeInterval
    private let postEventEnabled: Bool
    private let eventSource: CGEventSource?

    private var controlAuthorized = false
    private var shareTarget: ShareTargetContext?
    private var localOverrideUntil: TimeInterval = 0
    private var virtualCursorGlobalPt: CGPoint = .zero
    private var hasVirtualCursor = false
    private var leftMouseHeld = false
    private var heldModifiers: ScreenModifierMask = []
    private var heldKeyCodes: Set<CGKeyCode> = []
    private var lastClientInputAt: TimeInterval = 0
    private var watchdogTimer: DispatchSourceTimer?

    private var moveLimiter = SlidingWindowRateLimiter(maxEventsPerSecond: 120)
    private var clickLimiter = SlidingWindowRateLimiter(maxEventsPerSecond: 30)
    private var keyLimiter = SlidingWindowRateLimiter(maxEventsPerSecond: 60)
    var onInjectedPointerMoved: (@Sendable () -> Void)?

    init(
        occlusionChecker: any WindowOcclusionChecking = SystemWindowOcclusionChecker(),
        postEventEnabled: Bool = true,
        nowProvider: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    ) {
        self.occlusionChecker = occlusionChecker
        self.postEventEnabled = postEventEnabled
        self.nowProvider = nowProvider
        self.eventSource = CGEventSource(stateID: .privateState)
        startWatchdog()
    }

    deinit {
        stop()
    }

    static func hasMacControlPermissions(prompt: Bool = false) -> (
        ready: Bool,
        accessibilityGranted: Bool,
        postEventGranted: Bool
    ) {
        let options = [
            kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: prompt,
        ] as CFDictionary
        let ax = AXIsProcessTrustedWithOptions(options)
        let post: Bool
        if prompt {
            post = CGRequestPostEventAccess()
        } else {
            post = CGPreflightPostEventAccess()
        }
        return (ax && post, ax, post)
    }

    var isControlAuthorized: Bool {
        lock.lock()
        let value = controlAuthorized
        lock.unlock()
        return value
    }

    var currentVirtualCursorPoint: CGPoint {
        lock.lock()
        let pt = virtualCursorGlobalPt
        lock.unlock()
        return pt
    }

    var isLocalOverrideActive: Bool {
        let now = nowProvider()
        lock.lock()
        let active = now < localOverrideUntil
        lock.unlock()
        return active
    }

    func setControlAuthorized(_ authorized: Bool) {
        lock.lock()
        let wasAuthorized = controlAuthorized
        controlAuthorized = authorized
        if wasAuthorized && !authorized {
            releaseAllHeldInputsLocked()
        }
        lock.unlock()
    }

    func updateShareTarget(_ target: ShareTargetContext) {
        lock.lock()
        shareTarget = target
        if !hasVirtualCursor {
            virtualCursorGlobalPt = CGPoint(
                x: CGFloat(target.geometry.sourceOriginXPt + target.geometry.sourceWidthPt * 0.5),
                y: CGFloat(target.geometry.sourceOriginYPt + target.geometry.sourceHeightPt * 0.5)
            )
            hasVirtualCursor = true
        }
        lock.unlock()
    }

    func recordPhysicalMacMouseMove() {
        let now = nowProvider()
        lock.lock()
        localOverrideUntil = now + Self.localMouseOverrideSeconds
        if leftMouseHeld {
            postMouseButtonUpLocked(at: virtualCursorGlobalPt)
            leftMouseHeld = false
        }
        lock.unlock()
    }

    func recordHeartbeat() {
        let now = nowProvider()
        lock.lock()
        lastClientInputAt = now
        lock.unlock()
    }

    func releaseAllHeldInputs() {
        lock.lock()
        releaseAllHeldInputsLocked()
        lock.unlock()
    }

    func stop() {
        lock.lock()
        let timer = watchdogTimer
        watchdogTimer = nil
        controlAuthorized = false
        releaseAllHeldInputsLocked()
        lock.unlock()
        timer?.cancel()
    }

    // MARK: - Pointer Injection

    func handlePointerInput(_ input: ScreenPointerInputEvent) -> InteractiveInputNotice? {
        let now = nowProvider()
        lock.lock()
        defer { lock.unlock() }

        guard controlAuthorized else {
            return .controlNotAuthorized
        }
        if postEventEnabled {
            let perms = Self.hasMacControlPermissions(prompt: false)
            guard perms.ready else {
                return .macPermissionsNeeded
            }
        }
        if now < localOverrideUntil {
            return .localPointerOverrideActive
        }
        guard let target = shareTarget else {
            return nil
        }

        // Drop pointer actions carrying a stale frameRevision during window move/resize.
        if case .window = target.kind,
           input.frameRevision != 0,
           input.frameRevision != target.geometry.frameRevision {
            return .staleFrameRevision(
                expected: target.geometry.frameRevision,
                received: input.frameRevision
            )
        }

        let isMoveOrScroll = (input.action == .move || input.action == .dragMove || input.action == .scroll)
        if isMoveOrScroll {
            guard moveLimiter.allow(now: now) else { return .rateLimited }
        } else {
            guard clickLimiter.allow(now: now) else { return .rateLimited }
        }
        lastClientInputAt = now

        let globalPoint = resolveGlobalPointLocked(for: input, target: target)
        virtualCursorGlobalPt = globalPoint
        hasVirtualCursor = true

        // Single-window occlusion guard before any click / button-down / scroll on a shared window.
        if case let .window(windowID, ownerPID) = target.kind,
           input.action != .move,
           input.action != .leftUp {
            if !occlusionChecker.isWindowUnobstructed(windowID: windowID, atGlobalPoint: globalPoint) {
                // Attempt to activate the owning app if non-click? No — fail closed rather than clicking a covering window!
                _ = ownerPID
                return .windowOccluded
            }
        }

        let effectiveModifiers = heldModifiers.union(input.modifiers)
        guard postEventEnabled else {
            if input.action == .leftDown { leftMouseHeld = true }
            if input.action == .leftUp { leftMouseHeld = false }
            return nil
        }

        switch input.action {
        case .move:
            postMouseEvent(
                type: leftMouseHeld ? .leftMouseDragged : .mouseMoved,
                button: .left,
                at: globalPoint,
                clickState: 0,
                flags: effectiveModifiers.cgEventFlags
            )
        case .dragMove:
            if !leftMouseHeld {
                leftMouseHeld = true
                postMouseEvent(
                    type: .leftMouseDown,
                    button: .left,
                    at: globalPoint,
                    clickState: 1,
                    flags: effectiveModifiers.cgEventFlags
                )
            }
            postMouseEvent(
                type: .leftMouseDragged,
                button: .left,
                at: globalPoint,
                clickState: 1,
                flags: effectiveModifiers.cgEventFlags
            )
        case .leftDown:
            leftMouseHeld = true
            postMouseEvent(
                type: .leftMouseDown,
                button: .left,
                at: globalPoint,
                clickState: 1,
                flags: effectiveModifiers.cgEventFlags
            )
        case .leftUp:
            leftMouseHeld = false
            postMouseEvent(
                type: .leftMouseUp,
                button: .left,
                at: globalPoint,
                clickState: 1,
                flags: effectiveModifiers.cgEventFlags
            )
        case .leftClick:
            postClickSequence(
                down: .leftMouseDown,
                up: .leftMouseUp,
                button: .left,
                at: globalPoint,
                clicks: 1,
                flags: effectiveModifiers.cgEventFlags
            )
        case .doubleClick:
            postClickSequence(
                down: .leftMouseDown,
                up: .leftMouseUp,
                button: .left,
                at: globalPoint,
                clicks: 2,
                flags: effectiveModifiers.cgEventFlags
            )
        case .tripleClick:
            postClickSequence(
                down: .leftMouseDown,
                up: .leftMouseUp,
                button: .left,
                at: globalPoint,
                clicks: 3,
                flags: effectiveModifiers.cgEventFlags
            )
        case .rightClick:
            postClickSequence(
                down: .rightMouseDown,
                up: .rightMouseUp,
                button: .right,
                at: globalPoint,
                clicks: 1,
                flags: effectiveModifiers.cgEventFlags
            )
        case .middleClick:
            postClickSequence(
                down: .otherMouseDown,
                up: .otherMouseUp,
                button: .center,
                at: globalPoint,
                clicks: 1,
                flags: effectiveModifiers.cgEventFlags
            )
        case .scroll:
            postScrollEvent(
                deltaXPt: input.deltaXPt,
                deltaYPt: input.deltaYPt,
                at: globalPoint,
                flags: effectiveModifiers.cgEventFlags
            )
        }
        onInjectedPointerMoved?()
        return nil
    }

    // MARK: - Keyboard & Unicode Text Injection

    func handleKeyInput(_ message: ScreenKeyInputMessage) -> InteractiveInputNotice? {
        let now = nowProvider()
        lock.lock()
        defer { lock.unlock() }

        guard controlAuthorized else {
            return .controlNotAuthorized
        }
        if postEventEnabled {
            let perms = Self.hasMacControlPermissions(prompt: false)
            guard perms.ready else {
                return .macPermissionsNeeded
            }
        }
        guard keyLimiter.allow(now: now) else {
            return .rateLimited
        }
        lastClientInputAt = now

        switch message.kind {
        case "release_all":
            releaseAllHeldInputsLocked()
            return nil

        case "modifiers_set":
            let nextMask = ScreenModifierMask.from(names: message.modifiers ?? [])
            updateHeldModifiersLocked(to: nextMask)
            return nil

        case "unicode_text":
            guard let text = message.text, !text.isEmpty else { return nil }
            let chunks = Self.chunkUTF16(text, maxUnits: Self.maxUTF16ChunkLength)
            if postEventEnabled {
                for chunk in chunks {
                    postUnicodeChunkLocked(chunk)
                }
            }
            return nil

        case "key_down", "key_up", "key_press":
            guard let resolved = Self.resolveKeyCode(key: message.key, explicitCode: message.keyCode) else {
                return nil
            }
            let explicitMods = ScreenModifierMask.from(names: message.modifiers ?? [])
            let combinedMods = heldModifiers.union(explicitMods).union(resolved.impliedModifiers)
            if message.kind == "key_down" {
                heldKeyCodes.insert(resolved.keyCode)
                if postEventEnabled {
                    postKeyEventLocked(keyCode: resolved.keyCode, keyDown: true, flags: combinedMods.cgEventFlags)
                }
            } else if message.kind == "key_up" {
                heldKeyCodes.remove(resolved.keyCode)
                if postEventEnabled {
                    postKeyEventLocked(keyCode: resolved.keyCode, keyDown: false, flags: combinedMods.cgEventFlags)
                }
            } else {
                if postEventEnabled {
                    postKeyEventLocked(keyCode: resolved.keyCode, keyDown: true, flags: combinedMods.cgEventFlags)
                    postKeyEventLocked(keyCode: resolved.keyCode, keyDown: false, flags: combinedMods.cgEventFlags)
                }
            }
            return nil

        default:
            return nil
        }
    }

    // MARK: - Opt-in Clipboard Push / Pull

    func handleClipboardAction(_ action: ScreenClipboardActionMessage) -> InteractiveInputNotice? {
        lock.lock()
        let authorized = controlAuthorized
        lock.unlock()
        guard authorized else {
            return .controlNotAuthorized
        }

        switch action.action.lowercased() {
        case "push":
            guard let text = action.text, text.utf8.count <= 256 * 1024 else { return nil }
            let pasteboard = NSPasteboard.general
            pasteboard.clearContents()
            pasteboard.setString(text, forType: .string)
            return nil

        case "pull":
            let pasteboard = NSPasteboard.general
            if let items = pasteboard.pasteboardItems {
                for item in items {
                    let itemTypes = Set(item.types)
                    if !itemTypes.isDisjoint(with: Self.concealedPasteboardTypes) {
                        return .clipboardConcealedSkipped
                    }
                }
            }
            let text = pasteboard.string(forType: .string) ?? ""
            let capped = String(text.prefix(128 * 1024))
            return .clipboardCopied(capped)

        default:
            return nil
        }
    }

    // MARK: - Coordinate Mapping & Helpers

    static func mapNormalizedToGlobalPoint(
        normX: Float,
        normY: Float,
        geometry: CapturedFrameGeometry
    ) -> CGPoint {
        let clampedX = max(0.0, min(1.0, normX))
        let clampedY = max(0.0, min(1.0, normY))
        let width = max(1.0, geometry.sourceWidthPt)
        let height = max(1.0, geometry.sourceHeightPt)
        let gx = min(geometry.sourceOriginXPt + width - 0.01, geometry.sourceOriginXPt + clampedX * width)
        let gy = min(geometry.sourceOriginYPt + height - 0.01, geometry.sourceOriginYPt + clampedY * height)
        return CGPoint(x: CGFloat(gx), y: CGFloat(gy))
    }

    static func chunkUTF16(_ string: String, maxUnits: Int = maxUTF16ChunkLength) -> [[UniChar]] {
        let limit = max(1, maxUnits)
        var chunks: [[UniChar]] = []
        var current: [UniChar] = []
        current.reserveCapacity(limit)

        // Chunk on extended grapheme / scalar boundaries so surrogate pairs are never split across events.
        for scalar in string.unicodeScalars {
            let units = Array(String(scalar).utf16)
            if !current.isEmpty, current.count + units.count > limit {
                chunks.append(current)
                current = []
                current.reserveCapacity(limit)
            }
            current.append(contentsOf: units)
        }
        if !current.isEmpty {
            chunks.append(current)
        }
        return chunks
    }

    private func resolveGlobalPointLocked(
        for input: ScreenPointerInputEvent,
        target: ShareTargetContext
    ) -> CGPoint {
        let g = target.geometry
        let minX = CGFloat(g.sourceOriginXPt)
        let minY = CGFloat(g.sourceOriginYPt)
        let maxX = CGFloat(g.sourceOriginXPt + max(1.0, g.sourceWidthPt) - 1.0)
        let maxY = CGFloat(g.sourceOriginYPt + max(1.0, g.sourceHeightPt) - 1.0)

        switch input.inputMode {
        case .directNormalized:
            return Self.mapNormalizedToGlobalPoint(
                normX: input.normX,
                normY: input.normY,
                geometry: g
            )
        case .trackpadDelta:
            if input.normX.isFinite, input.normY.isFinite,
               input.normX >= 0.0, input.normX <= 1.0,
               input.normY >= 0.0, input.normY <= 1.0 {
                return Self.mapNormalizedToGlobalPoint(
                    normX: input.normX,
                    normY: input.normY,
                    geometry: g
                )
            }
            let nextX = min(max(virtualCursorGlobalPt.x + CGFloat(input.deltaXPt), minX), maxX)
            let nextY = min(max(virtualCursorGlobalPt.y + CGFloat(input.deltaYPt), minY), maxY)
            return CGPoint(x: nextX, y: nextY)
        }
    }

    private func startWatchdog() {
        let timer = DispatchSource.makeTimerSource(queue: watchdogQueue)
        timer.schedule(deadline: .now() + 0.1, repeating: 0.1, leeway: .milliseconds(25))
        timer.setEventHandler { [weak self] in
            self?.checkHeldInputWatchdog()
        }
        lock.lock()
        watchdogTimer = timer
        lock.unlock()
        timer.resume()
    }

    private func checkHeldInputWatchdog() {
        let now = nowProvider()
        lock.lock()
        defer { lock.unlock() }
        guard leftMouseHeld || !heldModifiers.isEmpty || !heldKeyCodes.isEmpty else {
            return
        }
        if (now - lastClientInputAt) >= Self.modifierWatchdogTimeoutSeconds {
            releaseAllHeldInputsLocked()
        }
    }

    private func releaseAllHeldInputsLocked() {
        if postEventEnabled {
            for code in heldKeyCodes {
                postKeyEventLocked(keyCode: code, keyDown: false, flags: [])
            }
            if !heldModifiers.isEmpty {
                updateHeldModifiersLocked(to: [])
            }
            if leftMouseHeld {
                postMouseButtonUpLocked(at: virtualCursorGlobalPt)
            }
        }
        heldKeyCodes.removeAll()
        heldModifiers = []
        leftMouseHeld = false
    }

    private func updateHeldModifiersLocked(to next: ScreenModifierMask) {
        let pairs: [(ScreenModifierMask, CGKeyCode)] = [
            (.command, 55),
            (.shift, 56),
            (.option, 58),
            (.control, 59),
        ]
        let previous = heldModifiers
        heldModifiers = next
        guard postEventEnabled else { return }
        for (flag, keyCode) in pairs {
            let wasDown = previous.contains(flag)
            let isDown = next.contains(flag)
            if wasDown != isDown {
                postKeyEventLocked(keyCode: keyCode, keyDown: isDown, flags: next.cgEventFlags)
            }
        }
    }

    private func postMouseButtonUpLocked(at point: CGPoint) {
        postMouseEvent(type: .leftMouseUp, button: .left, at: point, clickState: 1, flags: [])
    }

    private func postClickSequence(
        down: CGEventType,
        up: CGEventType,
        button: CGMouseButton,
        at point: CGPoint,
        clicks: Int64,
        flags: CGEventFlags
    ) {
        for clickIndex in 1...max(1, clicks) {
            postMouseEvent(type: down, button: button, at: point, clickState: clickIndex, flags: flags)
            postMouseEvent(type: up, button: button, at: point, clickState: clickIndex, flags: flags)
        }
    }

    private func postMouseEvent(
        type: CGEventType,
        button: CGMouseButton,
        at point: CGPoint,
        clickState: Int64,
        flags: CGEventFlags
    ) {
        guard let event = CGEvent(
            mouseEventSource: eventSource,
            mouseType: type,
            mouseCursorPosition: point,
            mouseButton: button
        ) else { return }
        event.flags = flags
        if clickState > 0 {
            event.setIntegerValueField(.mouseEventClickState, value: clickState)
        }
        event.setIntegerValueField(.eventSourceUserData, value: Self.pairlingEventUserData)
        event.post(tap: .cghidEventTap)
    }

    private func postScrollEvent(
        deltaXPt: Float,
        deltaYPt: Float,
        at point: CGPoint,
        flags: CGEventFlags
    ) {
        postMouseEvent(type: .mouseMoved, button: .left, at: point, clickState: 0, flags: flags)
        guard let scroll = CGEvent(
            scrollWheelEvent2Source: eventSource,
            units: .pixel,
            wheelCount: 2,
            wheel1: Int32(deltaYPt.rounded()),
            wheel2: Int32(deltaXPt.rounded()),
            wheel3: 0
        ) else { return }
        scroll.flags = flags
        scroll.setIntegerValueField(.eventSourceUserData, value: Self.pairlingEventUserData)
        scroll.post(tap: .cghidEventTap)
    }

    private func postKeyEventLocked(keyCode: CGKeyCode, keyDown: Bool, flags: CGEventFlags) {
        guard let event = CGEvent(
            keyboardEventSource: eventSource,
            virtualKey: keyCode,
            keyDown: keyDown
        ) else { return }
        event.flags = flags
        event.setIntegerValueField(.eventSourceUserData, value: Self.pairlingEventUserData)
        event.post(tap: .cghidEventTap)
    }

    private func postUnicodeChunkLocked(_ units: [UniChar]) {
        guard !units.isEmpty else { return }
        for keyDown in [true, false] {
            guard let event = CGEvent(keyboardEventSource: eventSource, virtualKey: 0, keyDown: keyDown) else {
                continue
            }
            units.withUnsafeBufferPointer { buffer in
                guard let base = buffer.baseAddress else { return }
                event.keyboardSetUnicodeString(stringLength: buffer.count, unicodeString: base)
            }
            event.setIntegerValueField(.eventSourceUserData, value: Self.pairlingEventUserData)
            event.post(tap: .cghidEventTap)
        }
    }

    private static func resolveKeyCode(
        key: String?,
        explicitCode: UInt16?
    ) -> (keyCode: CGKeyCode, impliedModifiers: ScreenModifierMask)? {
        if let explicitCode {
            return (CGKeyCode(explicitCode), [])
        }
        guard let key, !key.isEmpty else { return nil }
        switch key.lowercased() {
        case "return", "enter": return (36, [])
        case "tab": return (48, [])
        case "space": return (49, [])
        case "backspace", "delete": return (51, [])
        case "forward_delete": return (117, [])
        case "escape", "esc": return (53, [])
        case "left", "arrow_left": return (123, [])
        case "right", "arrow_right": return (124, [])
        case "down", "arrow_down": return (125, [])
        case "up", "arrow_up": return (126, [])
        case "home": return (115, [])
        case "end": return (119, [])
        case "page_up": return (116, [])
        case "page_down": return (121, [])
        case "f1": return (122, [])
        case "f2": return (120, [])
        case "f3": return (99, [])
        case "f4": return (118, [])
        case "f5": return (96, [])
        case "f6": return (97, [])
        case "f7": return (98, [])
        case "f8": return (100, [])
        case "f9": return (101, [])
        case "f10": return (109, [])
        case "f11": return (103, [])
        case "f12": return (111, [])
        default:
            break
        }
        if key.count == 1, let char = key.first {
            return usANSIKeyCode(for: char)
        }
        return nil
    }

    private static func usANSIKeyCode(for character: Character) -> (CGKeyCode, ScreenModifierMask)? {
        let lowerMap: [Character: CGKeyCode] = [
            "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7,
            "c": 8, "v": 9, "b": 11, "q": 12, "w": 13, "e": 14, "r": 15,
            "y": 16, "t": 17, "1": 18, "2": 19, "3": 20, "4": 21, "6": 22,
            "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28, "0": 29,
            "]": 30, "o": 31, "u": 32, "[": 33, "i": 34, "p": 35, "l": 37,
            "j": 38, "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44,
            "n": 45, "m": 46, ".": 47, "`": 50, " ": 49,
        ]
        if let code = lowerMap[character] {
            return (code, [])
        }
        let lower = Character(character.lowercased())
        if character.isUppercase, let code = lowerMap[lower] {
            return (code, [.shift])
        }
        let shiftedSymbols: [Character: CGKeyCode] = [
            "!": 18, "@": 19, "#": 20, "$": 21, "%": 23, "^": 22, "&": 26,
            "*": 28, "(": 25, ")": 29, "_": 27, "+": 24, "{": 33, "}": 30,
            "|": 42, ":": 41, "\"": 39, "<": 43, ">": 47, "?": 44, "~": 50,
        ]
        if let code = shiftedSymbols[character] {
            return (code, [.shift])
        }
        return nil
    }
}
