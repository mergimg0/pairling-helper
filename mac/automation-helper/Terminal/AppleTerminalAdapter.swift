import AppKit
import ApplicationServices
import Foundation

enum AppleTerminalAdapterError: Error, Equatable {
    case terminalTabNotFound
    case terminalTabAmbiguous
    case ownershipMismatch
    case malformedResponse
    case terminalProcessUnavailable
    case keyboardEventUnavailable
    case unsupportedSpecialKey
    case terminalOperationFailed
}

/// Typed input stopped part-way: this many whole segments were posted first.
struct TerminalSegmentsFailure: Error, Equatable {
    let completedSegments: Int
}

enum TerminalSpecialKey: String, CaseIterable, Sendable {
    case enter
    case escape
    case up
    case down
    case left
    case right
    case tab
    case controlC = "ctrl_c"
    case backspace

    var virtualKey: CGKeyCode {
        switch self {
        case .enter:
            36
        case .escape:
            53
        case .up:
            126
        case .down:
            125
        case .left:
            123
        case .right:
            124
        case .tab:
            48
        case .controlC:
            8
        case .backspace:
            51
        }
    }

    var modifierFlags: CGEventFlags {
        self == .controlC ? .maskControl : []
    }
}

struct TerminalTabSnapshot: Equatable, Sendable {
    let history: String
    let rows: Int
    let columns: Int
    let truncated: Bool
}

struct TerminalTabInspection: Equatable, Sendable {
    let tty: String
    let ownershipMarker: String
}

protocol TerminalProcessFinding {
    func terminalProcessIdentifier() -> pid_t?
}

protocol TerminalKeyPosting {
    func post(_ key: TerminalSpecialKey, to processIdentifier: pid_t) throws
}

protocol TerminalTextPosting {
    func post(_ text: String, to processIdentifier: pid_t) throws
}

protocol FrontmostApplicationChecking {
    func isTerminalFrontmost(processIdentifier: pid_t) -> Bool
}

struct SystemFrontmostApplicationChecker: FrontmostApplicationChecking {
    func isTerminalFrontmost(processIdentifier: pid_t) -> Bool {
        guard let frontmost = NSWorkspace.shared.frontmostApplication else {
            return false
        }
        return frontmost.bundleIdentifier == PairlingAutomationConstants.appleTerminalBundleID
            && frontmost.processIdentifier == processIdentifier
    }
}

struct SystemTerminalProcessFinder: TerminalProcessFinding {
    func terminalProcessIdentifier() -> pid_t? {
        NSRunningApplication
            .runningApplications(withBundleIdentifier: PairlingAutomationConstants.appleTerminalBundleID)
            .first?
            .processIdentifier
    }
}

struct SystemTerminalKeyPoster: TerminalKeyPosting {
    func post(_ key: TerminalSpecialKey, to processIdentifier: pid_t) throws {
        guard let source = CGEventSource(stateID: .hidSystemState),
              let keyDown = CGEvent(
                  keyboardEventSource: source,
                  virtualKey: key.virtualKey,
                  keyDown: true
              ),
              let keyUp = CGEvent(
                  keyboardEventSource: source,
                  virtualKey: key.virtualKey,
                  keyDown: false
              )
        else {
            throw AppleTerminalAdapterError.keyboardEventUnavailable
        }

        keyDown.flags = key.modifierFlags
        keyUp.flags = key.modifierFlags
        keyDown.postToPid(processIdentifier)
        keyUp.postToPid(processIdentifier)
    }
}

struct SystemTerminalTextPoster: TerminalTextPosting {
    func post(_ text: String, to processIdentifier: pid_t) throws {
        guard !text.isEmpty,
              let source = CGEventSource(stateID: .hidSystemState),
              let keyDown = CGEvent(
                  keyboardEventSource: source,
                  virtualKey: 0,
                  keyDown: true
              ),
              let keyUp = CGEvent(
                  keyboardEventSource: source,
                  virtualKey: 0,
                  keyDown: false
              ) else {
            throw AppleTerminalAdapterError.keyboardEventUnavailable
        }
        let units = Array(text.utf16)
        units.withUnsafeBufferPointer { buffer in
            keyDown.keyboardSetUnicodeString(
                stringLength: buffer.count,
                unicodeString: buffer.baseAddress
            )
            keyUp.keyboardSetUnicodeString(
                stringLength: buffer.count,
                unicodeString: buffer.baseAddress
            )
        }
        keyDown.postToPid(processIdentifier)
        keyUp.postToPid(processIdentifier)
    }
}

protocol TerminalControlling {
    func probe() throws
    func readTab(tty: String) throws -> TerminalTabSnapshot
    func inspectTab(tty: String) throws -> TerminalTabInspection
    func sendText(tty: String, text: String, bracketedPaste: Bool) throws
    func typeSegments(tty: String, segments: [TerminalInputSegment]) throws
    func sendSpecialKey(tty: String, key: String) throws
    func sendEscape(tty: String) throws
    func startPairlingSession(command: String, ownershipMarker: String) throws -> String
    func closeOwnedSession(tty: String, ownershipMarker: String) throws
}

final class AppleTerminalAdapter: TerminalControlling {
    private struct SelectedTabSelection: Equatable {
        let tty: String
        let windowID: String
        let tabIndex: Int
        let processIdentifier: pid_t
        let selectedAt: Date
    }

    private let scriptExecutor: any TerminalScriptExecuting
    private let processFinder: any TerminalProcessFinding
    private let keyPoster: any TerminalKeyPosting
    private let textPoster: any TerminalTextPosting
    private let frontmostChecker: any FrontmostApplicationChecking
    private let now: () -> Date
    private let tabSelectionCacheTTL: TimeInterval
    private let selectionLock = NSLock()
    private var lastSelectedTab: SelectedTabSelection?

    init(
        scriptExecutor: any TerminalScriptExecuting = SystemTerminalScriptExecutor(),
        processFinder: any TerminalProcessFinding = SystemTerminalProcessFinder(),
        keyPoster: any TerminalKeyPosting = SystemTerminalKeyPoster(),
        textPoster: any TerminalTextPosting = SystemTerminalTextPoster(),
        frontmostChecker: any FrontmostApplicationChecking = SystemFrontmostApplicationChecker(),
        now: @escaping () -> Date = Date.init,
        tabSelectionCacheTTL: TimeInterval = 2.0
    ) {
        self.scriptExecutor = scriptExecutor
        self.processFinder = processFinder
        self.keyPoster = keyPoster
        self.textPoster = textPoster
        self.frontmostChecker = frontmostChecker
        self.now = now
        self.tabSelectionCacheTTL = tabSelectionCacheTTL
    }

    func probe() throws {
        guard try run(TerminalScriptTemplate.probeTerminal).stringValue?.isEmpty == false else {
            throw AppleTerminalAdapterError.malformedResponse
        }
    }

    func readTab(tty: String) throws -> TerminalTabSnapshot {
        let result = try run(TerminalScriptTemplate.readTerminalTab, arguments: [tty])
        guard let values = result.listValue,
              values.first == "ok",
              values.count == 5,
              let rows = Int(values[1]),
              let columns = Int(values[2])
        else {
            throw responseError(for: result)
        }
        let bounded = boundedHistory(values[3])
        return TerminalTabSnapshot(
            history: bounded.value,
            rows: rows,
            columns: columns,
            truncated: values[4] == "true" || bounded.wasTruncated
        )
    }

    func inspectTab(tty: String) throws -> TerminalTabInspection {
        let result = try run(TerminalScriptTemplate.inspectTerminalTab, arguments: [tty])
        guard let values = result.listValue,
              values.count == 3,
              values[0] == "ok"
        else {
            throw responseError(for: result)
        }
        return TerminalTabInspection(tty: values[1], ownershipMarker: values[2])
    }

    func sendText(tty: String, text: String, bracketedPaste: Bool) throws {
        let payload = Self.terminalPayload(for: text, bracketedPaste: bracketedPaste)
        let result = try run(
            TerminalScriptTemplate.sendTerminalText,
            arguments: [tty, payload]
        )
        try requireOK(result)
    }

    /// Finds and raises the tab once, then posts every segment in order.
    /// Throws `TerminalSegmentsFailure` once posting has begun.
    func typeSegments(tty: String, segments: [TerminalInputSegment]) throws {
        // Every segment is checked before the tab is touched.
        let posts = try segments.map(Self.posts(for:))
        let processIdentifier: pid_t
        if let cachedPID = reusableFrontmostSelectionPID(for: tty) {
            processIdentifier = cachedPID
        } else {
            let selection: TerminalScriptResult
            do {
                selection = try run(
                    TerminalScriptTemplate.selectTerminalTabForInput,
                    arguments: [tty]
                )
            } catch {
                invalidateSelectedTabCache()
                throw error
            }
            guard let selected = selection.listValue,
                  (selected.count == 2 || selected.count == 4),
                  selected[0] == "ok",
                  selected[1] == tty else {
                invalidateSelectedTabCache()
                throw responseError(for: selection)
            }
            guard let pid = processFinder.terminalProcessIdentifier() else {
                invalidateSelectedTabCache()
                throw AppleTerminalAdapterError.terminalProcessUnavailable
            }
            let windowID = selected.count == 4 ? selected[2] : ""
            let tabIndex = selected.count == 4 ? (Int(selected[3]) ?? 0) : 0
            recordSelectedTab(
                tty: tty,
                windowID: windowID,
                tabIndex: tabIndex,
                processIdentifier: pid
            )
            processIdentifier = pid
        }

        for (completedSegments, segmentPosts) in posts.enumerated() {
            do {
                for post in segmentPosts {
                    switch post {
                    case .text(let text):
                        try textPoster.post(text, to: processIdentifier)
                    case .key(let key):
                        try keyPoster.post(key, to: processIdentifier)
                    }
                }
            } catch {
                invalidateSelectedTabCache()
                throw TerminalSegmentsFailure(completedSegments: completedSegments)
            }
        }
    }

    private func reusableFrontmostSelectionPID(for tty: String) -> pid_t? {
        guard tabSelectionCacheTTL > 0 else { return nil }
        let cached: SelectedTabSelection?
        selectionLock.lock()
        cached = lastSelectedTab
        selectionLock.unlock()
        guard let cached, cached.tty == tty else {
            return nil
        }
        let elapsed = now().timeIntervalSince(cached.selectedAt)
        guard elapsed >= 0, elapsed <= tabSelectionCacheTTL else {
            return nil
        }
        guard let currentPID = processFinder.terminalProcessIdentifier(),
              currentPID == cached.processIdentifier,
              frontmostChecker.isTerminalFrontmost(processIdentifier: currentPID)
        else {
            return nil
        }
        return currentPID
    }

    private func recordSelectedTab(
        tty: String,
        windowID: String,
        tabIndex: Int,
        processIdentifier: pid_t
    ) {
        selectionLock.lock()
        lastSelectedTab = SelectedTabSelection(
            tty: tty,
            windowID: windowID,
            tabIndex: tabIndex,
            processIdentifier: processIdentifier,
            selectedAt: now()
        )
        selectionLock.unlock()
    }

    private func invalidateSelectedTabCache() {
        selectionLock.lock()
        lastSelectedTab = nil
        selectionLock.unlock()
    }

    private enum TerminalPost {
        case text(String)
        case key(TerminalSpecialKey)
    }

    private static func posts(for segment: TerminalInputSegment) throws -> [TerminalPost] {
        switch segment {
        case .key(let name):
            guard let key = TerminalSpecialKey(rawValue: name) else {
                throw AppleTerminalAdapterError.unsupportedSpecialKey
            }
            return [.key(key)]
        case .text(let text):
            var posts: [TerminalPost] = []
            var literal = ""
            func flushLiteral() {
                guard !literal.isEmpty else { return }
                posts.append(.text(literal))
                literal = ""
            }
            for character in text {
                switch character {
                case "\r", "\n":
                    flushLiteral()
                    posts.append(.key(.enter))
                case "\t":
                    flushLiteral()
                    posts.append(.key(.tab))
                case "\u{7F}":
                    flushLiteral()
                    posts.append(.key(.backspace))
                default:
                    if character.unicodeScalars.contains(where: {
                        $0.value < 0x20 || $0.value == 0x7F
                    }) {
                        throw AppleTerminalAdapterError.unsupportedSpecialKey
                    }
                    literal.append(character)
                }
            }
            flushLiteral()
            return posts
        }
    }

    func sendSpecialKey(tty: String, key: String) throws {
        guard let specialKey = TerminalSpecialKey(rawValue: key) else {
            throw AppleTerminalAdapterError.unsupportedSpecialKey
        }
        invalidateSelectedTabCache()
        let selection = try run(
            TerminalScriptTemplate.selectTerminalTab,
            arguments: [tty]
        )
        try requireOK(selection)
        guard let processIdentifier = processFinder.terminalProcessIdentifier() else {
            throw AppleTerminalAdapterError.terminalProcessUnavailable
        }
        try keyPoster.post(specialKey, to: processIdentifier)
    }

    func sendEscape(tty: String) throws {
        try sendSpecialKey(tty: tty, key: TerminalSpecialKey.escape.rawValue)
    }

    func startPairlingSession(command: String, ownershipMarker: String) throws -> String {
        invalidateSelectedTabCache()
        let result = try run(
            TerminalScriptTemplate.startPairlingSession,
            arguments: [command, ownershipMarker]
        )
        guard let values = result.listValue,
              values.count == 2,
              values[0] == "ok",
              !values[1].isEmpty
        else {
            throw responseError(for: result)
        }
        return values[1]
    }

    func closeOwnedSession(tty: String, ownershipMarker: String) throws {
        invalidateSelectedTabCache()
        let result = try run(
            TerminalScriptTemplate.closePairlingSession,
            arguments: [tty, ownershipMarker]
        )
        if result.stringValue == "ownership_mismatch" {
            throw AppleTerminalAdapterError.ownershipMismatch
        }
        try requireOK(result)
    }

    static func terminalPayload(for text: String, bracketedPaste: Bool) -> String {
        guard bracketedPaste else {
            return text
        }
        return "\u{1B}[200~\(text)\u{1B}[201~"
    }

    private func run(
        _ template: TerminalScriptTemplate,
        arguments: [String] = []
    ) throws -> TerminalScriptResult {
        do {
            return try scriptExecutor.execute(template, arguments: arguments)
        } catch let error as AppleTerminalAdapterError {
            throw error
        } catch {
            throw AppleTerminalAdapterError.terminalOperationFailed
        }
    }

    private func requireOK(_ result: TerminalScriptResult) throws {
        guard result.stringValue == "ok" else {
            throw responseError(for: result)
        }
    }

    private func responseError(for result: TerminalScriptResult?) -> AppleTerminalAdapterError {
        if result?.stringValue == "no_window" || result?.listValue?.first == "no_window" {
            return .terminalTabNotFound
        }
        if result?.stringValue == "ambiguous_window"
            || result?.listValue?.first == "ambiguous_window" {
            return .terminalTabAmbiguous
        }
        return .malformedResponse
    }

    private func boundedHistory(_ history: String) -> (value: String, wasTruncated: Bool) {
        guard history.utf8.count > PairlingAutomationConstants.maximumTabContentBytes else {
            return (history, false)
        }
        let bytes = Array(history.utf8.suffix(PairlingAutomationConstants.maximumTabContentBytes))
        return (String(decoding: bytes, as: UTF8.self), true)
    }
}
