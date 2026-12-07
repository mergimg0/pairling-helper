import Carbon
import Foundation

struct TerminalScriptTemplate: Sendable {
    let handler: String
    let source: String

    static let probeTerminal = TerminalScriptTemplate(
        handler: "probeTerminal",
        source: """
        on probeTerminal()
            tell application id "com.apple.Terminal"
                return version as text
            end tell
        end probeTerminal
        """
    )

    // A tab whose shell has exited ("[Process completed]") keeps its tty, and
    // macOS gives that tty to the next tab that opens. So a tab is a session's
    // only while a process runs in it. Measured on macOS 26.4: the finished
    // tab reports no processes, the live one four.
    // All scanning templates fetch `tty of every tab of every window` in a single
    // bulk Apple Event instead of issuing per-tab IPC queries.
    static let readTerminalTab = TerminalScriptTemplate(
        handler: "readTerminalTab",
        source: """
        on readTerminalTab(targetTTY)
            tell application id "com.apple.Terminal"
                if (count of windows) is 0 then return {"no_window"}
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set t to tab ti of window wi
                            if (count of (processes of t)) is greater than 0 then
                                set terminalHistory to (history of t as text)
                                set wasTruncated to false
                                if (length of terminalHistory) > 65536 then
                                    set terminalHistory to text -65536 thru -1 of terminalHistory
                                    set wasTruncated to true
                                end if
                                return {"ok", (number of rows of t as text), (number of columns of t as text), terminalHistory, (wasTruncated as text)}
                            end if
                        end if
                    end repeat
                end repeat
            end tell
            return {"no_window"}
        end readTerminalTab
        """
    )

    static let readCachedTerminalTab = TerminalScriptTemplate(
        handler: "readCachedTerminalTab",
        source: """
        on readCachedTerminalTab(targetTTY, windowIDText, tabIndexText)
            tell application id "com.apple.Terminal"
                try
                    set w to window id (windowIDText as integer)
                    set t to tab (tabIndexText as integer) of w
                    if (tty of t as text) is targetTTY and (count of (processes of t)) is greater than 0 then
                        set terminalHistory to (history of t as text)
                        set wasTruncated to false
                        if (length of terminalHistory) > 65536 then
                            set terminalHistory to text -65536 thru -1 of terminalHistory
                            set wasTruncated to true
                        end if
                        return {"ok", (number of rows of t as text), (number of columns of t as text), terminalHistory, (wasTruncated as text)}
                    end if
                end try
            end tell
            return {"miss"}
        end readCachedTerminalTab
        """
    )

    static let inspectTerminalTab = TerminalScriptTemplate(
        handler: "inspectTerminalTab",
        source: """
        on inspectTerminalTab(targetTTY)
            tell application id "com.apple.Terminal"
                if (count of windows) is 0 then return {"no_window"}
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set t to tab ti of window wi
                            if (count of (processes of t)) is greater than 0 then
                                return {"ok", (tty of t as text), (custom title of t as text)}
                            end if
                        end if
                    end repeat
                end repeat
            end tell
            return {"no_window"}
        end inspectTerminalTab
        """
    )

    static let sendTerminalText = TerminalScriptTemplate(
        handler: "sendTerminalText",
        source: """
        on sendTerminalText(targetTTY, payload)
            tell application id "com.apple.Terminal"
                if (count of windows) is 0 then return {"no_window"}
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set w to window wi
                            set t to tab ti of w
                            if (count of (processes of t)) is greater than 0 then
                                do script payload in t
                                return {"ok", (id of w as text), (ti as text)}
                            end if
                        end if
                    end repeat
                end repeat
            end tell
            return {"no_window"}
        end sendTerminalText
        """
    )

    static let submitTerminalText = TerminalScriptTemplate(
        handler: "submitTerminalText",
        source: """
        on submitTerminalText(targetTTY, windowIDText, tabIndexText)
            tell application id "com.apple.Terminal"
                if windowIDText is not "" and tabIndexText is not "" and tabIndexText is not "0" then
                    try
                        set w to window id (windowIDText as integer)
                        set t to tab (tabIndexText as integer) of w
                        if (tty of t as text) is targetTTY and (count of (processes of t)) is greater than 0 then
                            do script "" in t
                            return "ok"
                        end if
                    end try
                end if
                if (count of windows) is 0 then return "no_window"
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set t to tab ti of window wi
                            if (count of (processes of t)) is greater than 0 then
                                do script "" in t
                                return "ok"
                            end if
                        end if
                    end repeat
                end repeat
            end tell
            return "no_window"
        end submitTerminalText
        """
    )

    static let selectCachedTerminalTab = TerminalScriptTemplate(
        handler: "selectCachedTerminalTab",
        source: """
        on selectCachedTerminalTab(targetTTY, windowIDText, tabIndexText)
            tell application id "com.apple.Terminal"
                try
                    set w to window id (windowIDText as integer)
                    set t to tab (tabIndexText as integer) of w
                    if (tty of t as text) is targetTTY and (count of (processes of t)) is greater than 0 then
                        activate
                        set index of w to 1
                        set selected tab of w to t
                        return "ok"
                    end if
                end try
            end tell
            return "miss"
        end selectCachedTerminalTab
        """
    )

    static let selectTerminalTab = TerminalScriptTemplate(
        handler: "selectTerminalTab",
        source: """
        on selectTerminalTab(targetTTY)
            tell application id "com.apple.Terminal"
                if (count of windows) is 0 then return "no_window"
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set w to window wi
                            set t to tab ti of w
                            if (count of (processes of t)) is greater than 0 then
                                activate
                                set index of w to 1
                                set selected tab of w to t
                                return "ok"
                            end if
                        end if
                    end repeat
                end repeat
            end tell
            return "no_window"
        end selectTerminalTab
        """
    )

    static let selectTerminalTabForInput = TerminalScriptTemplate(
        handler: "selectTerminalTabForInput",
        source: """
        on selectTerminalTabForInput(targetTTY)
            tell application id "com.apple.Terminal"
                if (count of windows) is 0 then return {"no_window"}
                set matchCount to 0
                set targetWindow to missing value
                set targetTab to missing value
                set targetWindowID to ""
                set targetTabIndex to 0
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set w to window wi
                            set t to tab ti of w
                            if (count of (processes of t)) is greater than 0 then
                                set matchCount to matchCount + 1
                                if matchCount is greater than 1 then return {"ambiguous_window"}
                                set targetWindow to w
                                set targetTab to t
                                set targetWindowID to (id of w as text)
                                set targetTabIndex to ti
                            end if
                        end if
                    end repeat
                end repeat
                if matchCount is 0 then return {"no_window"}
                activate
                set index of targetWindow to 1
                set selected tab of targetWindow to targetTab
                return {"ok", (tty of targetTab as text), targetWindowID, (targetTabIndex as text)}
            end tell
        end selectTerminalTabForInput
        """
    )

    static let startPairlingSession = TerminalScriptTemplate(
        handler: "startPairlingSession",
        source: """
        on startPairlingSession(commandText, ownershipMarker)
            tell application id "com.apple.Terminal"
                activate
                set newTab to do script commandText
                set custom title of newTab to ownershipMarker
                set tabTTY to ""
                repeat 6 times
                    try
                        set tabTTY to (tty of newTab as text)
                    end try
                    if tabTTY starts with "/dev/ttys" then exit repeat
                    delay 0.05
                end repeat
                return {"ok", tabTTY}
            end tell
        end startPairlingSession
        """
    )

    static let closePairlingSession = TerminalScriptTemplate(
        handler: "closePairlingSession",
        source: """
        on closePairlingSession(targetTTY, ownershipMarker)
            tell application id "com.apple.Terminal"
                if (count of windows) is 0 then return "no_window"
                set allTTYs to tty of every tab of every window
                repeat with wi from 1 to count of allTTYs
                    set winTTYs to item wi of allTTYs
                    repeat with ti from 1 to count of winTTYs
                        if (item ti of winTTYs as text) is targetTTY then
                            set t to tab ti of window wi
                            if (custom title of t as text) is not ownershipMarker then
                                return "ownership_mismatch"
                            end if
                            close t
                            return "ok"
                        end if
                    end repeat
                end repeat
            end tell
            return "no_window"
        end closePairlingSession
        """
    )
}

enum TerminalScriptResult: Equatable, Sendable {
    case string(String)
    case list([String])

    var stringValue: String? {
        guard case let .string(value) = self else { return nil }
        return value
    }

    var listValue: [String]? {
        guard case let .list(value) = self else { return nil }
        return value
    }
}

protocol TerminalScriptExecuting {
    func execute(
        _ template: TerminalScriptTemplate,
        arguments: [String]
    ) throws -> TerminalScriptResult
}

final class SystemTerminalScriptExecutor: TerminalScriptExecuting {
    private static let maxCachedScripts = 24
    private let lock = NSLock()
    private var compiledScripts: [String: NSAppleScript] = [:]
    private var cacheOrder: [String] = []

    func execute(
        _ template: TerminalScriptTemplate,
        arguments: [String]
    ) throws -> TerminalScriptResult {
        lock.lock()
        defer { lock.unlock() }

        let script: NSAppleScript
        if let cached = compiledScripts[template.source] {
            script = cached
        } else {
            guard let created = NSAppleScript(source: template.source) else {
                throw AutomationValidationError(code: .internalError)
            }
            var compileError: NSDictionary?
            guard created.compileAndReturnError(&compileError) else {
                throw AutomationValidationError(code: .internalError)
            }
            if compiledScripts.count >= Self.maxCachedScripts, let oldest = cacheOrder.first {
                cacheOrder.removeFirst()
                compiledScripts.removeValue(forKey: oldest)
            }
            compiledScripts[template.source] = created
            cacheOrder.append(template.source)
            script = created
        }

        let event = makeSubroutineEvent(handler: template.handler, arguments: arguments)

        var error: NSDictionary?
        let result = script.executeAppleEvent(event, error: &error)
        guard error == nil else {
            throw AutomationValidationError(code: .operationUnavailable)
        }
        return parse(result)
    }

    private func makeSubroutineEvent(
        handler: String,
        arguments: [String]
    ) -> NSAppleEventDescriptor {
        let parameters = NSAppleEventDescriptor.list()
        for (index, argument) in arguments.enumerated() {
            parameters.insert(NSAppleEventDescriptor(string: argument), at: index + 1)
        }

        let event = NSAppleEventDescriptor(
            eventClass: AEEventClass(kASAppleScriptSuite),
            eventID: AEEventID(kASSubroutineEvent),
            targetDescriptor: NSAppleEventDescriptor.null(),
            returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID)
        )
        event.setParam(
            NSAppleEventDescriptor(string: handler),
            forKeyword: AEKeyword(keyASSubroutineName)
        )
        event.setParam(parameters, forKeyword: AEKeyword(keyDirectObject))
        return event
    }

    private func parse(_ descriptor: NSAppleEventDescriptor) -> TerminalScriptResult {
        guard descriptor.numberOfItems > 0 else {
            return .string(descriptor.stringValue ?? "")
        }

        var values: [String] = []
        values.reserveCapacity(descriptor.numberOfItems)
        for index in 1...descriptor.numberOfItems {
            values.append(descriptor.atIndex(index)?.stringValue ?? "")
        }
        return .list(values)
    }
}
