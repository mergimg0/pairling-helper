import AppKit
import Foundation

protocol MacStreamingIndicatorPresenting: AnyObject, Sendable {
    func show(clientName: String, isControlling: Bool, onStopRequested: @escaping @Sendable () -> Void)
    func update(clientName: String, isControlling: Bool)
    func hide()
}

/// Persistent non-activating floating `NSPanel` pill + menu-bar `NSStatusItem`
/// shown on the Mac whenever a paired iPhone is viewing or controlling the screen.
/// Includes a 1-click Stop override that immediately terminates the stream.
final class MacStreamingIndicatorHUD: NSObject, MacStreamingIndicatorPresenting, @unchecked Sendable {
    private var panel: NSPanel?
    private var statusItem: NSStatusItem?
    private var dotView: NSView?
    private var titleField: NSTextField?
    private var modeField: NSTextField?
    private var onStop: (@Sendable () -> Void)?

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

        if panel == nil {
            let created = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 340, height: 40),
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

            let visualEffect = NSVisualEffectView(frame: created.contentView?.bounds ?? .zero)
            visualEffect.autoresizingMask = [.width, .height]
            visualEffect.material = .hudWindow
            visualEffect.blendingMode = .behindWindow
            visualEffect.state = .active
            visualEffect.wantsLayer = true
            visualEffect.layer?.cornerRadius = 20
            visualEffect.layer?.masksToBounds = true

            let dot = NSView(frame: NSRect(x: 14, y: 15, width: 10, height: 10))
            dot.wantsLayer = true
            dot.layer?.cornerRadius = 5

            let title = NSTextField(labelWithString: "")
            title.font = .systemFont(ofSize: 12.5, weight: .semibold)
            title.textColor = .labelColor
            title.lineBreakMode = .byTruncatingTail

            let mode = NSTextField(labelWithString: "")
            mode.font = .monospacedSystemFont(ofSize: 11, weight: .medium)
            mode.textColor = .secondaryLabelColor

            let stopButton = NSButton(title: "Stop", target: self, action: #selector(handleStopClicked))
            stopButton.bezelStyle = .rounded
            stopButton.controlSize = .small
            stopButton.contentTintColor = .systemRed

            let stack = NSStackView(views: [dot, title, mode, stopButton])
            stack.orientation = .horizontal
            stack.alignment = .centerY
            stack.spacing = 8
            stack.edgeInsets = NSEdgeInsets(top: 6, left: 14, bottom: 6, right: 12)
            stack.translatesAutoresizingMaskIntoConstraints = false

            dot.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                dot.widthAnchor.constraint(equalToConstant: 9),
                dot.heightAnchor.constraint(equalToConstant: 9),
            ])

            visualEffect.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor),
                stack.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor),
                stack.topAnchor.constraint(equalTo: visualEffect.topAnchor),
                stack.bottomAnchor.constraint(equalTo: visualEffect.bottomAnchor),
            ])

            created.contentView = visualEffect
            self.panel = created
            self.dotView = dot
            self.titleField = title
            self.modeField = mode
        }

        if statusItem == nil {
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
        let modeText = isControlling ? "Controlling" : "Viewing"
        titleField?.stringValue = safeName
        modeField?.stringValue = modeText
        dotView?.layer?.backgroundColor = (isControlling ? NSColor.systemOrange : NSColor.systemGreen).cgColor

        if let button = statusItem?.button {
            let symbolName = isControlling ? "hand.tap.fill" : "rectangle.on.rectangle"
            button.image = NSImage(
                systemSymbolName: symbolName,
                accessibilityDescription: "Pairling Screen \(modeText)"
            )
            button.title = " \(modeText)"
        }
        panel?.contentView?.layoutSubtreeIfNeeded()
        if let fitting = panel?.contentView?.fittingSize {
            let width = max(250, min(460, fitting.width))
            panel?.setContentSize(NSSize(width: width, height: 38))
            positionPanelOnMain()
        }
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
        panel?.orderOut(nil)
        panel = nil
        if let statusItem {
            NSStatusBar.system.removeStatusItem(statusItem)
            self.statusItem = nil
        }
    }

    @MainActor
    @objc
    private func handleStopClicked() {
        let callback = onStop
        teardownOnMain()
        callback?()
    }
}
