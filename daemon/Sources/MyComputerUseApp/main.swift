import AppKit
import ApplicationServices
import Carbon.HIToolbox
import CoreGraphics
import CuaCore
import Foundation
import ServiceManagement
import UniformTypeIdentifiers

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
            if autoInitPolicy {
                showAlert(title: "MyComputerUse Failed to Start", message: "\(error)")
            }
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

        let harnesses = HarnessConnector.discover()
        let connectedCount = harnesses.filter(\.connected).count

        let stateLabel: String
        if snap.killed {
            stateLabel = "MyComputerUse — Kill Switch Engaged"
        } else if !snap.tccAccessibility || !snap.tccScreenRecording {
            stateLabel = "MyComputerUse — Step 1: Grant Permissions"
        } else if snap.allowedAppsCount == 0 {
            stateLabel = "MyComputerUse — Step 2: Allow an App"
        } else if connectedCount == 0 {
            stateLabel = "MyComputerUse — Step 3: Connect an AI Agent"
        } else {
            stateLabel =
                "MyComputerUse — Ready (\(snap.allowedAppsCount) Allowed • \(connectedCount) Connected)"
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

        let allowedMenuItem = NSMenuItem(
            title: "Allowed Apps (\(snap.allowedAppsCount))",
            action: nil,
            keyEquivalent: ""
        )
        allowedMenuItem.submenu = buildAllowedAppsMenu()
        menu.addItem(allowedMenuItem)

        let connectTitle =
            connectedCount > 0
            ? "Connect AI Agent (\(connectedCount) Connected)"
            : "Connect AI Agent…"
        let connectMenuItem = NSMenuItem(title: connectTitle, action: nil, keyEquivalent: "")
        connectMenuItem.submenu = buildConnectHarnessMenu(harnesses: harnesses)
        menu.addItem(connectMenuItem)
        menu.addItem(.separator())

        menu.addItem(actionItem("Edit policy.toml…", action: #selector(onOpenPolicy)))
        menu.addItem(actionItem("Reload Policy", action: #selector(onReloadPolicy)))
        if bundledCliURL() != nil {
            let cliLink = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".local/bin/cua").path
            let cliTitle =
                FileManager.default.isExecutableFile(atPath: cliLink)
                ? "Reinstall CLI (~/.local/bin/cua)"
                : "Install CLI (~/.local/bin/cua)"
            menu.addItem(actionItem(cliTitle, action: #selector(onInstallCli)))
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

    private func ensureCuaCommandPath() -> String {
        let fm = FileManager.default
        let binDir = fm.homeDirectoryForCurrentUser.appendingPathComponent(
            ".local/bin", isDirectory: true)
        let cliLink = binDir.appendingPathComponent("cua")
        if fm.isExecutableFile(atPath: cliLink.path) {
            return cliLink.path
        }
        if let bundled = bundledCliURL() {
            do {
                try fm.createDirectory(at: binDir, withIntermediateDirectories: true)
                if fm.fileExists(atPath: cliLink.path) {
                    try fm.removeItem(at: cliLink)
                }
                try fm.createSymbolicLink(at: cliLink, withDestinationURL: bundled)
                return cliLink.path
            } catch {
                return bundled.path
            }
        }
        return "/Applications/MyComputerUse.app/Contents/Helpers/cua"
    }

    private func buildConnectHarnessMenu(harnesses: [HarnessTarget]) -> NSMenu {
        let submenu = NSMenu()
        let detected = harnesses.filter(\.detected)
        let pending = detected.filter { !$0.connected }

        if !pending.isEmpty {
            submenu.addItem(
                actionItem(
                    "Connect All Detected (\(pending.count))",
                    action: #selector(onConnectAllHarnesses)
                ))
            submenu.addItem(.separator())
        }

        if detected.isEmpty {
            submenu.addItem(disabledItem("No installed AI harnesses detected"))
        } else {
            submenu.addItem(disabledItem("Detected AI Harnesses (click to toggle)"))
            for target in detected {
                let item = actionItem(target.name, action: #selector(onToggleHarness(_:)))
                item.state = target.connected ? .on : .off
                item.toolTip = target.configPath
                item.representedObject = target.id
                submenu.addItem(item)
            }
        }

        submenu.addItem(.separator())
        submenu.addItem(
            actionItem("Copy Generic MCP Config", action: #selector(onCopyGenericMcp)))
        return submenu
    }

    @objc private func onConnectAllHarnesses() {
        let cuaCmd = ensureCuaCommandPath()
        let targets = HarnessConnector.discover().filter { $0.detected && !$0.connected }
        guard !targets.isEmpty else { return }

        var connectedNames: [String] = []
        var failures: [String] = []
        for target in targets {
            do {
                try HarnessConnector.connect(target: target, cuaCommand: cuaCmd)
                connectedNames.append(target.name)
            } catch let err as HarnessError {
                failures.append("\(target.name): \(err.message)")
            } catch {
                failures.append("\(target.name): \(error)")
            }
        }
        refreshStatusIcon()

        if failures.isEmpty {
            showAlert(
                title: "Connected to \(connectedNames.count) AI Harness(es)",
                message:
                    "Configured:\n• \(connectedNames.joined(separator: "\n• "))\n\nStart a new thread or restart your AI client to use MyComputerUse."
            )
        } else {
            let summary =
                connectedNames.isEmpty
                ? ""
                : "Connected: \(connectedNames.joined(separator: ", "))\n\n"
            showAlert(
                title: "Some Connections Failed",
                message: summary + failures.joined(separator: "\n")
            )
        }
    }

    @objc private func onToggleHarness(_ sender: NSMenuItem) {
        guard let targetID = sender.representedObject as? String,
            let target = HarnessConnector.discover().first(where: { $0.id == targetID })
        else { return }

        do {
            if target.connected {
                try HarnessConnector.disconnect(target: target)
                refreshStatusIcon()
            } else {
                let cuaCmd = ensureCuaCommandPath()
                try HarnessConnector.connect(target: target, cuaCommand: cuaCmd)
                refreshStatusIcon()
                showAlert(
                    title: "Connected to \(target.name)",
                    message:
                        "Updated \(target.configPath).\n\nStart a new thread or restart \(target.name) to load the MyComputerUse MCP tools."
                )
            }
        } catch let err as HarnessError {
            showAlert(title: "Connection Failed", message: err.message)
        } catch {
            showAlert(title: "Connection Failed", message: "\(error)")
        }
    }

    @objc private func onCopyGenericMcp() {
        let cuaCmd = ensureCuaCommandPath()
        let snippet = HarnessConnector.genericMCPSnippet(cuaCommand: cuaCmd)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(snippet, forType: .string)
        showAlert(
            title: "Copied MCP Config",
            message: "Paste into any MCP-compatible client's config file:\n\n\(snippet)"
        )
    }

    private func menuIcon(from image: NSImage?) -> NSImage? {
        guard let copy = image?.copy() as? NSImage else { return nil }
        copy.size = NSSize(width: 16, height: 16)
        return copy
    }

    private func appDisplayInfo(for bundleID: String) -> (name: String, icon: NSImage?) {
        if let running = NSWorkspace.shared.runningApplications.first(where: {
            $0.bundleIdentifier?.lowercased() == bundleID
        }) {
            let name = running.localizedName ?? bundleID
            return (name, menuIcon(from: running.icon))
        }
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) {
            let name = FileManager.default.displayName(atPath: url.path)
            let icon = NSWorkspace.shared.icon(forFile: url.path)
            return (name, menuIcon(from: icon))
        }
        return (bundleID, nil)
    }

    private func buildAllowedAppsMenu() -> NSMenu {
        let submenu = NSMenu()
        submenu.addItem(actionItem("Add App…", action: #selector(onAddApp)))

        let allowed = runtime?.allowedBundleIDs() ?? []
        if !allowed.isEmpty {
            submenu.addItem(.separator())
            submenu.addItem(disabledItem("Allowed (click to remove)"))
            let entries = allowed.map { bid -> (bundleID: String, name: String, icon: NSImage?) in
                let info = appDisplayInfo(for: bid)
                return (bid, info.name, info.icon)
            }.sorted {
                $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
            }
            for entry in entries {
                let item = actionItem(entry.name, action: #selector(onRemoveAllowedApp(_:)))
                item.state = .on
                item.image = entry.icon
                item.toolTip = entry.bundleID
                item.representedObject = entry.bundleID
                submenu.addItem(item)
            }
        }

        let allowedSet = Set(allowed)
        var seenRunning: Set<String> = []
        let runningApps = NSWorkspace.shared.runningApplications
            .compactMap { app -> (bundleID: String, name: String, icon: NSImage?)? in
                guard !app.isTerminated,
                    app.activationPolicy == .regular,
                    let bid = app.bundleIdentifier?.lowercased(),
                    !bid.isEmpty,
                    !allowedSet.contains(bid),
                    seenRunning.insert(bid).inserted
                else { return nil }
                let execName = app.executableURL?.deletingPathExtension().lastPathComponent
                guard
                    !HardDenyList.isHardDenied(
                        bundleID: bid,
                        executableName: execName ?? app.localizedName,
                        pid: app.processIdentifier
                    )
                else { return nil }
                return (bid, app.localizedName ?? bid, menuIcon(from: app.icon))
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        if !runningApps.isEmpty {
            submenu.addItem(.separator())
            submenu.addItem(disabledItem("Running Apps (click to allow)"))
            for entry in runningApps {
                let item = actionItem(entry.name, action: #selector(onAllowRunningApp(_:)))
                item.image = entry.icon
                item.toolTip = entry.bundleID
                item.representedObject = entry.bundleID
                submenu.addItem(item)
            }
        }

        return submenu
    }

    @objc private func onAddApp() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.title = "Select Applications to Allow"
        panel.message = "Choose one or more apps that AI agents may automate via MyComputerUse."
        panel.prompt = "Allow"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.allowedContentTypes = [.applicationBundle]
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false

        guard panel.runModal() == .OK else { return }

        var failures: [String] = []
        for url in panel.urls {
            let displayName = FileManager.default.displayName(atPath: url.path)
            guard let bundle = Bundle(url: url),
                let bundleID = bundle.bundleIdentifier,
                !bundleID.isEmpty
            else {
                failures.append("\(displayName): missing bundle identifier")
                continue
            }
            let execName =
                bundle.executableURL?.deletingPathExtension().lastPathComponent ?? displayName
            do {
                _ = try runtime?.addAllowedApp(
                    bundleID: bundleID,
                    executableName: execName,
                    policyPath: policyPath
                )
            } catch let err as SecurityError {
                failures.append("\(displayName): \(err.message)")
            } catch {
                failures.append("\(displayName): \(error)")
            }
        }
        refreshStatusIcon()
        if !failures.isEmpty {
            showAlert(
                title: "Some Apps Could Not Be Added",
                message: failures.joined(separator: "\n")
            )
        }
    }

    @objc private func onAllowRunningApp(_ sender: NSMenuItem) {
        guard let bundleID = sender.representedObject as? String else { return }
        do {
            _ = try runtime?.addAllowedApp(
                bundleID: bundleID,
                executableName: sender.title,
                policyPath: policyPath
            )
            refreshStatusIcon()
        } catch let err as SecurityError {
            showAlert(title: "App Blocked", message: err.message)
        } catch {
            showAlert(title: "Failed to Allow App", message: "\(error)")
        }
    }

    @objc private func onRemoveAllowedApp(_ sender: NSMenuItem) {
        guard let bundleID = sender.representedObject as? String else { return }
        do {
            _ = try runtime?.removeAllowedApp(bundleID: bundleID, policyPath: policyPath)
            refreshStatusIcon()
        } catch {
            showAlert(title: "Failed to Remove App", message: "\(error)")
        }
    }

    @objc private func onOpenAccessibility() {
        _ = AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": true] as CFDictionary)
        if let url = URL(
            string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func onOpenScreenRecording() {
        _ = CGRequestScreenCaptureAccess()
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
