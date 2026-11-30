import AppKit
import Carbon.HIToolbox
import Foundation

private struct FixtureState: Encodable {
    let pid: Int32
    let windowNumber: Int
    let windowFrame: [Double]
    let normalClicks: Int
    let disabledClicks: Int
    let noFirstMouseClicks: Int
    let textValue: String
    let secureFieldRect: [Double]
    let secureSentinelRGB: [Int]
    let secureInputEnabled: Bool
    let axStallArmed: Bool
    let axStallHits: Int
    let isActive: Bool
    let lastCommand: String
}

private final class NoFirstMouseButtonView: NSView {
    var onClick: (() -> Void)?

    override var acceptsFirstResponder: Bool { true }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool {
        false
    }

    override func mouseDown(with event: NSEvent) {
        onClick?()
    }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.systemBlue.setFill()
        bounds.fill()
        let attrs: [NSAttributedString.Key: Any] = [
            .foregroundColor: NSColor.white,
            .font: NSFont.systemFont(ofSize: 13, weight: .medium),
        ]
        let label = "Background Drop Target" as NSString
        label.draw(at: NSPoint(x: 12, y: 10), withAttributes: attrs)
    }

    override func isAccessibilityElement() -> Bool { true }
    override func accessibilityRole() -> NSAccessibility.Role? { .button }
    override func accessibilityLabel() -> String? { "Background Drop Target" }
    override func accessibilityTitle() -> String? { "Background Drop Target" }
    override func accessibilityIdentifier() -> String { "no-first-mouse-button" }
    override func isAccessibilityEnabled() -> Bool { true }
}

private final class StallableAccessibilityView: NSView {
    var stallEnabled = false
    var stallSeconds: TimeInterval = 3.5
    var onStallHit: (() -> Void)?

    override func draw(_ dirtyRect: NSRect) {
        NSColor.systemOrange.setFill()
        bounds.fill()
        let attrs: [NSAttributedString.Key: Any] = [
            .foregroundColor: NSColor.black,
            .font: NSFont.systemFont(ofSize: 12, weight: .medium),
        ]
        ("AX Stall Probe" as NSString).draw(at: NSPoint(x: 10, y: 8), withAttributes: attrs)
    }

    override func isAccessibilityElement() -> Bool { true }
    override func accessibilityRole() -> NSAccessibility.Role? { .button }
    override func accessibilityIdentifier() -> String { "ax-stall-target" }

    override func accessibilityTitle() -> String? {
        if stallEnabled {
            onStallHit?()
            Thread.sleep(forTimeInterval: stallSeconds)
        }
        return "AX Stall Target"
    }

    override func accessibilityLabel() -> String? {
        accessibilityTitle()
    }
}

private final class MagentaBackdropView: NSView {
    override func draw(_ dirtyRect: NSRect) {
        NSColor(srgbRed: 1.0, green: 0.0, blue: 1.0, alpha: 1.0).setFill()
        bounds.fill()
    }
}

@MainActor
private final class FixtureController: NSObject, NSApplicationDelegate, NSTextFieldDelegate {
    let stateURL: URL
    let controlURL: URL?
    let activateOnLaunch: Bool

    let window: NSWindow
    let normalButton = NSButton(title: "Normal Action", target: nil, action: nil)
    let disabledButton = NSButton(title: "Disabled Action", target: nil, action: nil)
    let editableField = NSTextField(string: "initial")
    let secureField = NSSecureTextField()
    let secureBackdrop = MagentaBackdropView()
    let noFirstMouseView = NoFirstMouseButtonView()
    let stallView = StallableAccessibilityView()

    var normalClicks = 0
    var disabledClicks = 0
    var noFirstMouseClicks = 0
    var secureInputEnabled = false
    var axStallHits = 0
    var lastCommand = ""
    var lastCommandSeq = ""
    var pollTimer: Timer?

    init(stateURL: URL, controlURL: URL?, activateOnLaunch: Bool) {
        self.stateURL = stateURL
        self.controlURL = controlURL
        self.activateOnLaunch = activateOnLaunch
        self.window = NSWindow(
            contentRect: NSRect(x: 140, y: 140, width: 460, height: 320),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        window.title = "MyComputerUse Adversarial Fixture"
        window.isReleasedWhenClosed = false
        guard let contentView = window.contentView else {
            fatalError("Fixture window missing contentView")
        }

        normalButton.target = self
        normalButton.action = #selector(onNormalClick)
        normalButton.frame = NSRect(x: 24, y: 260, width: 190, height: 34)
        normalButton.setAccessibilityIdentifier("normal-button")

        disabledButton.target = self
        disabledButton.action = #selector(onDisabledClick)
        disabledButton.frame = NSRect(x: 236, y: 260, width: 200, height: 34)
        disabledButton.setAccessibilityIdentifier("disabled-button")
        disabledButton.isEnabled = false

        editableField.frame = NSRect(x: 24, y: 206, width: 412, height: 30)
        editableField.setAccessibilityIdentifier("editable-field")
        editableField.placeholderString = "Editable input"
        editableField.delegate = self

        let secureFrame = NSRect(x: 24, y: 152, width: 412, height: 32)
        secureBackdrop.frame = secureFrame
        secureField.frame = secureFrame
        secureField.setAccessibilityIdentifier("secure-field")
        secureField.stringValue = "SENTINEL_SECRET_9f3a2c"
        secureField.drawsBackground = true
        secureField.backgroundColor = NSColor(srgbRed: 1.0, green: 0.0, blue: 1.0, alpha: 1.0)
        secureField.isBordered = true

        noFirstMouseView.frame = NSRect(x: 24, y: 92, width: 412, height: 38)
        noFirstMouseView.onClick = { [weak self] in
            self?.noFirstMouseClicks += 1
            self?.publishState()
        }

        stallView.frame = NSRect(x: 24, y: 32, width: 412, height: 36)
        stallView.onStallHit = { [weak self] in
            self?.axStallHits += 1
            self?.publishState()
        }

        contentView.addSubview(normalButton)
        contentView.addSubview(disabledButton)
        contentView.addSubview(editableField)
        contentView.addSubview(secureBackdrop)
        contentView.addSubview(secureField)
        contentView.addSubview(noFirstMouseView)
        contentView.addSubview(stallView)

        if activateOnLaunch {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        } else {
            window.orderFrontRegardless()
        }

        publishState()

        if controlURL != nil {
            pollTimer = Timer.scheduledTimer(withTimeInterval: 0.025, repeats: true) {
                [weak self] _ in
                MainActor.assumeIsolated {
                    self?.pollControlFile()
                }
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if secureInputEnabled {
            _ = DisableSecureEventInput()
            secureInputEnabled = false
        }
    }

    @objc private func onNormalClick() {
        normalClicks += 1
        publishState()
    }

    @objc private func onDisabledClick() {
        disabledClicks += 1
        publishState()
    }

    func controlTextDidChange(_ obj: Notification) {
        publishState()
    }

    private func pollControlFile() {
        guard let controlURL,
            let raw = try? String(contentsOf: controlURL, encoding: .utf8)
        else {
            return
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != lastCommandSeq else {
            return
        }
        lastCommandSeq = trimmed
        let command = trimmed.split(separator: "|", maxSplits: 1).last.map(String.init) ?? trimmed
        lastCommand = command

        switch command {
        case "secure_input:on":
            if !secureInputEnabled {
                let status = EnableSecureEventInput()
                secureInputEnabled = (status == noErr) && IsSecureEventInputEnabled()
            }
        case "secure_input:off":
            if secureInputEnabled {
                _ = DisableSecureEventInput()
                secureInputEnabled = IsSecureEventInputEnabled()
            }
        case "stall_ax:on":
            stallView.stallEnabled = true
        case "stall_ax:off":
            stallView.stallEnabled = false
        case "disable_control:off":
            disabledButton.isEnabled = true
        case "disable_control:on":
            disabledButton.isEnabled = false
        case "activate":
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        case "quit":
            publishState()
            NSApp.terminate(nil)
            return
        default:
            break
        }
        publishState()
    }

    private func publishState() {
        let frame = window.frame
        let secureRect = secureField.frame
        let state = FixtureState(
            pid: ProcessInfo.processInfo.processIdentifier,
            windowNumber: window.windowNumber,
            windowFrame: [frame.origin.x, frame.origin.y, frame.size.width, frame.size.height],
            normalClicks: normalClicks,
            disabledClicks: disabledClicks,
            noFirstMouseClicks: noFirstMouseClicks,
            textValue: editableField.stringValue,
            secureFieldRect: [
                secureRect.origin.x, secureRect.origin.y, secureRect.size.width,
                secureRect.size.height,
            ],
            secureSentinelRGB: [255, 0, 255],
            secureInputEnabled: IsSecureEventInputEnabled(),
            axStallArmed: stallView.stallEnabled,
            axStallHits: axStallHits,
            isActive: NSApp.isActive,
            lastCommand: lastCommand
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(state) {
            try? data.write(to: stateURL, options: .atomic)
        }
    }
}

private func parseArgs() -> (stateURL: URL, controlURL: URL?, activateOnLaunch: Bool) {
    let args = Array(CommandLine.arguments.dropFirst())
    var statePath = NSTemporaryDirectory() + "mcu-fixture-state.json"
    var controlPath: String?
    var activate = false
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--state":
            precondition(i + 1 < args.count, "--state requires a path")
            statePath = args[i + 1]
            i += 2
        case "--control":
            precondition(i + 1 < args.count, "--control requires a path")
            controlPath = args[i + 1]
            i += 2
        case "--activate":
            activate = true
            i += 1
        default:
            i += 1
        }
    }
    return (
        URL(fileURLWithPath: statePath),
        controlPath.map(URL.init(fileURLWithPath:)),
        activate
    )
}

@MainActor
private func runFixture() {
    let parsed = parseArgs()
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let controller = FixtureController(
        stateURL: parsed.stateURL,
        controlURL: parsed.controlURL,
        activateOnLaunch: parsed.activateOnLaunch
    )
    app.delegate = controller
    app.run()
}

MainActor.assumeIsolated {
    runFixture()
}
