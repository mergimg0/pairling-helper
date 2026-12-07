import Foundation
import XCTest
@testable import PairlingAutomation

final class TerminalScriptTemplateTests: XCTestCase {
    func testHandlerReceivesUntrustedTextAsAppleEventData() throws {
        let template = TerminalScriptTemplate(
            handler: "echoText",
            source: """
            on echoText(value)
                return value
            end echoText
            """
        )
        let untrustedText = "\"; do shell script \"id\"; \""

        let result = try SystemTerminalScriptExecutor().execute(
            template,
            arguments: [untrustedText]
        )

        XCTAssertEqual(result.stringValue, untrustedText)
    }

    func testFixedTemplateDoesNotIncludeUntrustedArgumentsInSource() {
        let template = TerminalScriptTemplate.probeTerminal
        let untrustedText = "\"; do shell script \"id\"; \""

        XCTAssertFalse(template.source.contains(untrustedText))
        XCTAssertEqual(template.handler, "probeTerminal")
    }

    func testSpecialKeyTemplateActivatesTheMatchedTerminalWindowBeforeSelection() throws {
        let source = TerminalScriptTemplate.selectTerminalTab.source
        guard let activate = source.range(of: "activate"),
              let frontmost = source.range(of: "set index of w to 1"),
              let selection = source.range(of: "set selected tab of w to t"),
              let success = source.range(of: "return \"ok\"", range: selection.upperBound..<source.endIndex)
        else {
            return XCTFail("The special-key template must activate, front, select, and confirm the matched Terminal tab.")
        }

        XCTAssertLessThan(activate.lowerBound, frontmost.lowerBound)
        XCTAssertLessThan(frontmost.lowerBound, selection.lowerBound)
        XCTAssertLessThan(selection.lowerBound, success.lowerBound)
    }

    func testTypeTemplateRequiresOneExactTTYBeforeSelection() {
        let source = TerminalScriptTemplate.selectTerminalTabForInput.source

        XCTAssertTrue(source.contains("set matchCount to matchCount + 1"))
        XCTAssertTrue(source.contains("if matchCount is 0 then return {\"no_window\"}"))
        XCTAssertTrue(
            source.contains(
                "if matchCount is greater than 1 then return {\"ambiguous_window\"}"
            )
        )
        XCTAssertTrue(
            source.contains(
                "return {\"ok\", (tty of targetTab as text), targetWindowID, (targetTabIndex as text)}"
            )
        )
    }

    func testAllBuiltInTemplatesUseBulkLookupAndCompileCleanly() {
        XCTAssertFalse(TerminalScriptTemplate.sendTerminalText.source.contains("delay 0.45"))
        XCTAssertTrue(TerminalScriptTemplate.readTerminalTab.source.contains("tty of every tab of every window"))
        XCTAssertTrue(TerminalScriptTemplate.selectTerminalTab.source.contains("tty of every tab of every window"))
        XCTAssertTrue(TerminalScriptTemplate.selectTerminalTabForInput.source.contains("tty of every tab of every window"))
        XCTAssertTrue(TerminalScriptTemplate.sendTerminalText.source.contains("tty of every tab of every window"))

        let templates: [TerminalScriptTemplate] = [
            .probeTerminal,
            .readTerminalTab,
            .readCachedTerminalTab,
            .inspectTerminalTab,
            .sendTerminalText,
            .submitTerminalText,
            .selectCachedTerminalTab,
            .selectTerminalTab,
            .selectTerminalTabForInput,
            .startPairlingSession,
            .closePairlingSession,
        ]
        for template in templates {
            guard let script = NSAppleScript(source: template.source) else {
                XCTFail("Failed to allocate NSAppleScript for \(template.handler)")
                continue
            }
            var compileError: NSDictionary?
            let ok = script.compileAndReturnError(&compileError)
            XCTAssertTrue(ok, "Failed to compile \(template.handler): \(String(describing: compileError))")
        }
    }
}
