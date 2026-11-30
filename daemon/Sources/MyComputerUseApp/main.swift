import AppKit
import Carbon.HIToolbox
import CuaCore
import Foundation
import ServiceManagement

@MainActor
@safe
private final class GlobalKillSwitchHotKey {
    private var hotKeyRef: EventHotKeyRef?
    private var handlerRef: EventHandlerRef?
    private var onTrigger: (@Sendable () -> Void)?

    func register(onTrigger: @escaping @Sendable () -> Void) {
        self.onTrigger = onTrigger
        var eventSpec = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )
        let selfPtr = unsafe Unmanaged.passUnretained(self).toOpaque()
        let callback: EventHandlerUPP = { _, _, userData in
            guard let ptr = unsafe userData else { return noErr }
            let instance = unsafe Unmanaged<GlobalKillSwitchHotKey>.fromOpaque(ptr)
                .takeUnretainedValue()
            MainActor.assumeIsolated {
                instance.onTrigger?()
            }
            return noErr
        }
        _ = unsafe InstallEventHandler(
            GetApplicationEventTarget(),
            callback,
            1,
            &eventSpec,
            selfPtr,
            &handlerRef
        )
        let hotKeyID = EventHotKeyID(signature: OSType(0x4D43_554B), id: 1)
        let mods = UInt32(cmdKey | optionKey | controlKey)
        _ = unsafe RegisterEventHotKey(
            UInt32(kVK_Escape),
            mods,
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
    }

    func unregister() {
        if let ref = unsafe hotKeyRef {
            unsafe UnregisterEventHotKey(ref)
            unsafe self.hotKeyRef = nil
        }
        if let ref = unsafe handlerRef {
            unsafe RemoveEventHandler(ref)
            unsafe self.handlerRef = nil
        }
    }
}

@MainActor
private final class DaemonAppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var runtime: DaemonRuntime?
    private var statusItem: NSStatusItem?
    private let killHotKey = GlobalKillSwitchHotKey()
    private var screenLockObserver: NSObjectProtocol?
    private let policyPath: String
    private let socketDir: String
    private let autoInitPolicy: Bool

    init(policyPath: String, socketDir: String, autoInitPolicy: Bool) {
        self.policyPath = policyPath
        self.socketDir = socketDir
        self.autoInitPolicy = autoInitPolicy
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            if autoInitPolicy {
                _ = try DaemonPolicy.ensureDefaultPolicyFile(at: policyPath)
            }
            let policy = try DaemonPolicy.loadVerified(from: policyPath)
            let config = DaemonConfig(socketDir: socketDir, policy: policy)
            let daemon = DaemonRuntime(config: config)
            try daemon.start()
            self.runtime = daemon

            killHotKey.register { [weak self, weak daemon] in
                daemon?.engageKillSwitch(reason: "hardware_hotkey_ctrl_opt_cmd_esc")
                Task { @MainActor in self?.refreshStatusIcon() }
            }

            screenLockObserver = DistributedNotificationCenter.default().addObserver(
                forName: Notification.Name("com.apple.screenIsLocked"),
                object: nil,
                queue: .main
            ) { [weak self, weak daemon] _ in
                daemon?.engageKillSwitch(reason: "screen_locked")
                Task { @MainActor in self?.refreshStatusIcon() }
            }

            setupStatusMenu()
        } catch {
            FileHandle.standardError.write(Data("MyComputerUse failed to start: \(error)\n".utf8))
            NSApp.terminate(nil)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        killHotKey.unregister()
        if let screenLockObserver {
            DistributedNotificationCenter.default().removeObserver(screenLockObserver)
        }
        runtime?.stop()
    }

    private func setupStatusMenu() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        self.statusItem = item
        refreshStatusIcon()
    }

    private func refreshStatusIcon() {
        guard let button = statusItem?.button else { return }
        let snap = runtime?.statusSnapshot()
        let symbolName: String
        if snap?.killed == true {
            symbolName = "shield.slash"
        } else if snap?.tccAccessibility != true || snap?.tccScreenRecording != true {
            symbolName = "exclamationmark.shield"
        } else {
            symbolName = "shield.lefthalf.filled"
        }
        if let img = NSImage(
            systemSymbolName: symbolName, accessibilityDescription: "MyComputerUse")
        {
            img.isTemplate = true
            button.image = img
            button.title = ""
        } else {
            button.title = "CUA"
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        refreshStatusIcon()
        guard let snap = runtime?.statusSnapshot() else { return }

        let stateLabel: String
        if snap.killed {
            stateLabel = "MyComputerUse — Kill Switch Engaged"
        } else if !snap.tccAccessibility || !snap.tccScreenRecording {
            stateLabel = "MyComputerUse — Permissions Needed"
        } else if snap.allowedAppsCount == 0 {
            stateLabel = "MyComputerUse — Ready (0 Apps Allowed)"
        } else {
            stateLabel = "MyComputerUse — Ready (\(snap.allowedAppsCount) Allowed)"
        }
        menu.addItem(disabledItem(stateLabel))
        menu.addItem(
            disabledItem(
                "Active Sessions: \(snap.activeSessions) • Secure Input: \(snap.secureInput ? "On" : "Off")"
            ))
        menu.addItem(.separator())

        if snap.tccAccessibility {
            menu.addItem(disabledItem("✓ Accessibility Granted"))
        } else {
            menu.addItem(
                actionItem(
                    "Grant Accessibility Permission…", action: #selector(onOpenAccessibility)))
        }
        if snap.tccScreenRecording {
            menu.addItem(disabledItem("✓ Screen Recording Granted"))
        } else {
            menu.addItem(
                actionItem(
                    "Grant Screen Recording Permission…", action: #selector(onOpenScreenRecording)))
        }
        menu.addItem(.separator())

        menu.addItem(actionItem("Edit policy.toml…", action: #selector(onOpenPolicy)))
        menu.addItem(actionItem("Reload Policy", action: #selector(onReloadPolicy)))
        if bundledCliURL() != nil {
            menu.addItem(
                actionItem("Install CLI (~/.local/bin/cua)", action: #selector(onInstallCli)))
        }
        menu.addItem(.separator())

        menu.addItem(
            actionItem("Kill Active Sessions (⌃⌥⌘⎋)", action: #selector(onKill)))
        if snap.killed {
            menu.addItem(actionItem("Resume Automation", action: #selector(onResume)))
        }
        menu.addItem(.separator())

        let loginItem = actionItem("Launch at Login", action: #selector(onToggleLaunchAtLogin))
        loginItem.state = (SMAppService.mainApp.status == .enabled) ? .on : .off
        menu.addItem(loginItem)
        menu.addItem(
            NSMenuItem(
                title: "Quit MyComputerUse", action: #selector(onQuit), keyEquivalent: "q"))
    }

    private func disabledItem(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    private func actionItem(_ title: String, action: Selector) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        return item
    }

    private func bundledCliURL() -> URL? {
        let url = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/cua")
        return FileManager.default.isExecutableFile(atPath: url.path) ? url : nil
    }

    @objc private func onOpenAccessibility() {
        if let url = URL(
            string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func onOpenScreenRecording() {
        if let url = URL(
            string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")
        {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func onOpenPolicy() {
        _ = try? DaemonPolicy.ensureDefaultPolicyFile(at: policyPath)
        NSWorkspace.shared.open(URL(fileURLWithPath: policyPath))
    }

    @objc private func onReloadPolicy() {
        do {
            _ = try runtime?.reloadPolicy(from: policyPath)
            refreshStatusIcon()
        } catch {
            showAlert(title: "Policy Reload Failed", message: "\(error)")
        }
    }

    @objc private func onInstallCli() {
        guard let cliURL = bundledCliURL() else { return }
        let binDir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/bin", isDirectory: true)
        let dest = binDir.appendingPathComponent("cua")
        do {
            try FileManager.default.createDirectory(
                at: binDir, withIntermediateDirectories: true)
            if FileManager.default.fileExists(atPath: dest.path) {
                try FileManager.default.removeItem(at: dest)
            }
            try FileManager.default.createSymbolicLink(at: dest, withDestinationURL: cliURL)
            showAlert(
                title: "CLI Installed",
                message: "Linked ~/.local/bin/cua → \(cliURL.path)\nEnsure ~/.local/bin is in PATH."
            )
        } catch {
            showAlert(title: "CLI Install Failed", message: "\(error)")
        }
    }

    @objc private func onToggleLaunchAtLogin() {
        do {
            if SMAppService.mainApp.status == .enabled {
                try SMAppService.mainApp.unregister()
            } else {
                try SMAppService.mainApp.register()
            }
        } catch {
            showAlert(title: "Launch at Login", message: "\(error)")
        }
    }

    @objc private func onKill() {
        runtime?.engageKillSwitch(reason: "menubar_click")
        refreshStatusIcon()
    }

    @objc private func onResume() {
        runtime?.resetKillSwitch()
        refreshStatusIcon()
    }

    @objc private func onQuit() {
        NSApp.terminate(nil)
    }

    private func showAlert(title: String, message: String) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .informational
        alert.runModal()
    }
}

@MainActor
private func launchDaemonApp() {
    let args = Array(CommandLine.arguments.dropFirst())
    var policyPath = DaemonPolicy.defaultPolicyPath()
    var socketDir = DaemonConfig.defaultSocketDir()
    var customPolicy = false
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--policy":
            precondition(i + 1 < args.count, "--policy requires a path")
            policyPath = args[i + 1]
            customPolicy = true
            i += 2
        case "--socket-dir":
            precondition(i + 1 < args.count, "--socket-dir requires a path")
            socketDir = args[i + 1]
            i += 2
        default:
            i += 1
        }
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = DaemonAppDelegate(
        policyPath: policyPath,
        socketDir: socketDir,
        autoInitPolicy: !customPolicy
    )
    app.delegate = delegate
    app.run()
}

MainActor.assumeIsolated {
    launchDaemonApp()
}
