import AppKit
import Foundation

protocol MacStreamingIndicatorPresenting: AnyObject, Sendable {
    func show(clientName: String, isControlling: Bool, onStopRequested: @escaping @Sendable () -> Void)
    func update(clientName: String, isControlling: Bool)
    func hide()
}

/// Persistent non-activating floating Printed Terminal `NSPanel` pill shown on the Mac
/// whenever a paired iPhone is viewing or controlling the screen.
/// Publishes live state to `~/Library/Application Support/Pairling/screen-stream/status.json`
/// and suppresses a duplicate menu bar icon whenever `Pairling.app` is running.
final class MacStreamingIndicatorHUD: NSObject, MacStreamingIndicatorPresenting, @unchecked Sendable {
    private var panel: NSPanel?
    private var statusItem: NSStatusItem?
    private var dotView: NSView?
    private var titleField: NSTextField?
    private var modeField: NSTextField?
    private var onStop: (@Sendable () -> Void)?
    private var startedAt: TimeInterval?

    private static let pairlingAppBundleID = "dev.pairling.safety"

    var windowNumbersToExcludeFromCapture: [CGWindowID] {
        if Thread.isMainThread {
            return MainActor.assumeIsolated {
                currentPanelWindowIDsOnMain()
            }
        }
        return DispatchQueue.main.sync {
            MainActor.assumeIsolated {
                currentPanelWindowIDsOnMain()
            }
        }
    }

    func show(
        clientName: String,
        isControlling: Bool,
        onStopRequested: @escaping @Sendable () -> Void
    ) {
        DispatchQueue.main.async { [weak self] in
            self?.presentOnMain(
                clientName: clientName,
                isControlling: isControlling,
                onStopRequested: onStopRequested
            )
        }
    }

    func update(clientName: String, isControlling: Bool) {
        DispatchQueue.main.async { [weak self] in
            self?.refreshLabelsOnMain(clientName: clientName, isControlling: isControlling)
        }
    }

    func hide() {
        DispatchQueue.main.async { [weak self] in
            self?.teardownOnMain()
        }
    }

    @MainActor
    private func currentPanelWindowIDsOnMain() -> [CGWindowID] {
        guard let panel, panel.windowNumber > 0 else { return [] }
        return [CGWindowID(panel.windowNumber)]
    }

    @MainActor
    private func presentOnMain(
        clientName: String,
        isControlling: Bool,
        onStopRequested: @escaping @Sendable () -> Void
    ) {
        onStop = onStopRequested
        if startedAt == nil {
            startedAt = Date().timeIntervalSince1970
        }

        if panel == nil {
            let created = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 356, height: 42),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            created.isFloatingPanel = true
            created.level = .statusBar
            created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
            created.hidesOnDeactivate = false
            created.isOpaque = false
            created.backgroundColor = .clear
            created.hasShadow = true
            created.sharingType = .none // Never captured in ScreenCaptureKit streams!

            let plate = NSView(frame: created.contentView?.bounds ?? .zero)
            plate.autoresizingMask = [.width, .height]
            plate.wantsLayer = true
            plate.layer?.backgroundColor = NSColor(srgbRed: 11/255, green: 11/255, blue: 8/255, alpha: 0.96).cgColor
            plate.layer?.cornerRadius = 21
            plate.layer?.borderWidth = 1
            plate.layer?.borderColor = NSColor(srgbRed: 42/255, green: 42/255, blue: 32/255, alpha: 1.0).cgColor
            plate.layer?.masksToBounds = true

            let dot = NSView(frame: NSRect(x: 0, y: 0, width: 9, height: 9))
            dot.wantsLayer = true
            dot.layer?.cornerRadius = 4.5

            let title = NSTextField(labelWithString: "")
            title.font = .systemFont(ofSize: 12.5, weight: .semibold)
            title.textColor = NSColor(srgbRed: 237/255, green: 235/255, blue: 222/255, alpha: 1.0)
            title.lineBreakMode = .byTruncatingTail

            let mode = NSTextField(labelWithString: "")
            mode.font = .monospacedSystemFont(ofSize: 10.5, weight: .bold)
            mode.textColor = NSColor(srgbRed: 149/255, green: 146/255, blue: 136/255, alpha: 1.0)

            let stopButton = NSButton(title: "Stop", target: self, action: #selector(handleStopClicked))
            stopButton.bezelStyle = .rounded
            stopButton.controlSize = .small
            stopButton.contentTintColor = NSColor(srgbRed: 223/255, green: 119/255, blue: 119/255, alpha: 1.0)

            let stack = NSStackView(views: [dot, title, mode, stopButton])
            stack.orientation = .horizontal
            stack.alignment = .centerY
            stack.spacing = 9
            stack.edgeInsets = NSEdgeInsets(top: 7, left: 15, bottom: 7, right: 12)
            stack.translatesAutoresizingMaskIntoConstraints = false

            dot.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                dot.widthAnchor.constraint(equalToConstant: 9),
                dot.heightAnchor.constraint(equalToConstant: 9),
            ])

            plate.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.leadingAnchor.constraint(equalTo: plate.leadingAnchor),
                stack.trailingAnchor.constraint(equalTo: plate.trailingAnchor),
                stack.topAnchor.constraint(equalTo: plate.topAnchor),
                stack.bottomAnchor.constraint(equalTo: plate.bottomAnchor),
            ])

            created.contentView = plate
            self.panel = created
            self.dotView = dot
            self.titleField = title
            self.modeField = mode
        }

        // Suppress a duplicate menu bar icon when the unified Pairling.app menu bar extra is running.
        let pairlingAppRunning = !NSRunningApplication.runningApplications(
            withBundleIdentifier: Self.pairlingAppBundleID
        ).isEmpty
        if !pairlingAppRunning && statusItem == nil {
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            let menu = NSMenu()
            let stopItem = NSMenuItem(
                title: "Stop Screen Session",
                action: #selector(handleStopClicked),
                keyEquivalent: ""
            )
            stopItem.target = self
            menu.addItem(stopItem)
            item.menu = menu
            self.statusItem = item
        } else if pairlingAppRunning, let existing = statusItem {
            NSStatusBar.system.removeStatusItem(existing)
            self.statusItem = nil
        }

        refreshLabelsOnMain(clientName: clientName, isControlling: isControlling)
        positionPanelOnMain()
        panel?.orderFrontRegardless()
    }

    @MainActor
    private func refreshLabelsOnMain(clientName: String, isControlling: Bool) {
        let safeName = clientName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "Paired iPhone"
            : clientName
        let modeText = isControlling ? "CONTROLLING" : "VIEWING"
        titleField?.stringValue = safeName
        modeField?.stringValue = modeText
        let dotColor = isControlling
            ? NSColor(srgbRed: 240/255, green: 163/255, blue: 58/255, alpha: 1.0)
            : NSColor(srgbRed: 168/255, green: 213/255, blue: 26/255, alpha: 1.0)
        dotView?.layer?.backgroundColor = dotColor.cgColor

        if let button = statusItem?.button {
            let symbolName = isControlling ? "hand.tap.fill" : "rectangle.on.rectangle"
            button.image = NSImage(
                systemSymbolName: symbolName,
                accessibilityDescription: "Pairling Screen \(modeText)"
            )
            button.title = isControlling ? " Controlling" : " Viewing"
        }
        panel?.contentView?.layoutSubtreeIfNeeded()
        if let fitting = panel?.contentView?.fittingSize {
            let width = max(260, min(480, fitting.width))
            panel?.setContentSize(NSSize(width: width, height: 42))
            positionPanelOnMain()
        }
        publishScreenStatusFile(active: true, clientName: safeName, isControlling: isControlling)
    }

    @MainActor
    private func positionPanelOnMain() {
        guard let panel, let screen = NSScreen.main ?? NSScreen.screens.first else { return }
        let visible = screen.visibleFrame
        let x = visible.maxX - panel.frame.width - 16
        let y = visible.maxY - panel.frame.height - 10
        panel.setFrameOrigin(NSPoint(x: x, y: y))
    }

    @MainActor
    private func teardownOnMain() {
        onStop = nil
        startedAt = nil
        panel?.orderOut(nil)
        panel = nil
        if let statusItem {
            NSStatusBar.system.removeStatusItem(statusItem)
            self.statusItem = nil
        }
        publishScreenStatusFile(active: false, clientName: nil, isControlling: false)
    }

    @MainActor
    @objc
    private func handleStopClicked() {
        let callback = onStop
        teardownOnMain()
        callback?()
    }

    private func publishScreenStatusFile(active: Bool, clientName: String?, isControlling: Bool) {
        let now = Date().timeIntervalSince1970
        let started = startedAt
        let pid = Int(ProcessInfo.processInfo.processIdentifier)
        DispatchQueue.global(qos: .utility).async {
            let dir = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/Pairling/screen-stream", isDirectory: true)
            let url = dir.appendingPathComponent("status.json")
            var payload: [String: Any] = [
                "active": active,
                "is_controlling": active ? isControlling : false,
                "pid": pid,
                "updated_at": now,
            ]
            if let clientName, active {
                payload["client_name"] = clientName
            }
            if let started, active {
                payload["started_at"] = started
            }
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                try data.write(to: url, options: .atomic)
            } catch {
                // Non-fatal local status hint.
            }
        }
    }
}
