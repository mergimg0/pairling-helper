import AppKit
import CoreGraphics
import Foundation
import IOKit.pwr_mgt
import Security

protocol MacSessionLockObserving: AnyObject, Sendable {
    var isSessionLockedOrOffConsole: Bool { get }
    func setLockStateChangeHandler(_ handler: (@Sendable (Bool) -> Void)?)
    func acquireDisplayWakeAssertion(reason: String)
    func releaseDisplayWakeAssertion()
    func stop()
}

/// Cached macOS console & screen-lock observer.
///
/// Evaluates `SessionGetInfo`, `CGSessionCopyCurrentDictionary` (`kCGSessionOnConsoleKey`,
/// `kCGSessionLoginDoneKey`, and `CGSSessionScreenIsLocked`), workspace session notifications,
/// and distributed screen-lock notifications on a 1.5s background timer so capture callbacks
/// never issue per-frame window-server IPC.
final class MacSessionLockMonitor: MacSessionLockObserving, @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "dev.pairling.automation.session-lock", qos: .utility)
    private let evaluateSnapshot: @Sendable () -> Bool
    private var timer: DispatchSourceTimer?
    private var workspaceObservers: [NSObjectProtocol] = []
    private var distributedObservers: [NSObjectProtocol] = []
    private var cachedLockedState: Bool
    private var onChange: (@Sendable (Bool) -> Void)?
    private var assertionID: IOPMAssertionID = IOPMAssertionID(kIOPMNullAssertionID)
    private var assertionHeld = false

    init(
        pollInterval: TimeInterval = 1.5,
        startMonitoring: Bool = true,
        evaluateSnapshot: @escaping @Sendable () -> Bool = MacSessionLockMonitor.systemSessionIsLockedOrInactive
    ) {
        self.evaluateSnapshot = evaluateSnapshot
        self.cachedLockedState = evaluateSnapshot()
        if startMonitoring {
            start(pollInterval: pollInterval)
        }
    }

    deinit {
        stop()
    }

    var isSessionLockedOrOffConsole: Bool {
        lock.lock()
        let state = cachedLockedState
        lock.unlock()
        return state
    }

    func setLockStateChangeHandler(_ handler: (@Sendable (Bool) -> Void)?) {
        lock.lock()
        onChange = handler
        lock.unlock()
    }

    func refreshNow() -> Bool {
        let next = evaluateSnapshot()
        applyLockedState(next)
        return next
    }

    func acquireDisplayWakeAssertion(reason: String) {
        lock.lock()
        defer { lock.unlock() }
        guard !assertionHeld, !cachedLockedState else { return }
        var newID = IOPMAssertionID(kIOPMNullAssertionID)
        let result = IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleDisplaySleep as CFString,
            IOPMAssertionLevel(kIOPMAssertionLevelOn),
            reason as CFString,
            &newID
        )
        if result == kIOReturnSuccess {
            assertionID = newID
            assertionHeld = true
        }
    }

    func releaseDisplayWakeAssertion() {
        lock.lock()
        defer { lock.unlock() }
        releaseAssertionLocked()
    }

    func stop() {
        lock.lock()
        let activeTimer = timer
        timer = nil
        let ws = workspaceObservers
        workspaceObservers.removeAll()
        let dist = distributedObservers
        distributedObservers.removeAll()
        releaseAssertionLocked()
        lock.unlock()

        activeTimer?.cancel()
        let wsCenter = NSWorkspace.shared.notificationCenter
        for token in ws {
            wsCenter.removeObserver(token)
        }
        let distCenter = DistributedNotificationCenter.default()
        for token in dist {
            distCenter.removeObserver(token)
        }
    }

    private func start(pollInterval: TimeInterval) {
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(
            deadline: .now() + pollInterval,
            repeating: max(0.5, pollInterval),
            leeway: .milliseconds(150)
        )
        source.setEventHandler { [weak self] in
            guard let self else { return }
            let locked = self.evaluateSnapshot()
            self.applyLockedState(locked)
        }
        lock.lock()
        timer = source
        lock.unlock()
        source.resume()

        let wsCenter = NSWorkspace.shared.notificationCenter
        let resignObs = wsCenter.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.applyLockedState(true)
        }
        let activeObs = wsCenter.addObserver(
            forName: NSWorkspace.sessionDidBecomeActiveNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.queue.async {
                self.applyLockedState(self.evaluateSnapshot())
            }
        }
        let sleepObs = wsCenter.addObserver(
            forName: NSWorkspace.screensDidSleepNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.queue.async {
                self.applyLockedState(self.evaluateSnapshot())
            }
        }

        let distCenter = DistributedNotificationCenter.default()
        let lockObs = distCenter.addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.applyLockedState(true)
        }
        let unlockObs = distCenter.addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"),
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.queue.async {
                self.applyLockedState(self.evaluateSnapshot())
            }
        }

        lock.lock()
        workspaceObservers = [resignObs, activeObs, sleepObs]
        distributedObservers = [lockObs, unlockObs]
        lock.unlock()
    }

    private func applyLockedState(_ nextLocked: Bool) {
        var callback: (@Sendable (Bool) -> Void)?
        lock.lock()
        let changed = (cachedLockedState != nextLocked)
        cachedLockedState = nextLocked
        if nextLocked {
            releaseAssertionLocked()
        }
        if changed {
            callback = onChange
        }
        lock.unlock()
        callback?(nextLocked)
    }

    private func releaseAssertionLocked() {
        guard assertionHeld else { return }
        IOPMAssertionRelease(assertionID)
        assertionID = IOPMAssertionID(kIOPMNullAssertionID)
        assertionHeld = false
    }

    static func systemSessionIsLockedOrInactive() -> Bool {
        var sessionID = SecuritySessionId(0)
        var attributes = SessionAttributeBits()
        let secStatus = SessionGetInfo(callerSecuritySession, &sessionID, &attributes)
        if secStatus == errSessionSuccess {
            if !attributes.contains(.sessionHasGraphicAccess) {
                return true
            }
        }

        guard let rawDict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
            return false
        }
        if let onConsole = rawDict[kCGSessionOnConsoleKey as String] as? Bool, !onConsole {
            return true
        }
        if let loginDone = rawDict[kCGSessionLoginDoneKey as String] as? Bool, !loginDone {
            return true
        }
        if let screenLocked = rawDict["CGSSessionScreenIsLocked"] as? Bool, screenLocked {
            return true
        }
        return false
    }
}
