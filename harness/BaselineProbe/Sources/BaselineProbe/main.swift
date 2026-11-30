import AppKit
import ApplicationServices
import Carbon.HIToolbox
import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import ImageIO
import ScreenCaptureKit
import UniformTypeIdentifiers

private struct BaselineReport: Encodable {
    let capturedAt: String
    let hostOS: String
    let arch: String
    let tccAccessibilityGranted: Bool
    let tccScreenRecordingGranted: Bool
    let fixtureCheck: FixtureCheckResult
    let referenceDefects: ReferenceDefectsResult?
    let liveBenchmarks: LiveBenchmarksResult
}

private struct FixtureCheckResult: Encodable {
    let launched: Bool
    let pid: Int32
    let windowNumber: Int
    let secureInputToggleVerified: Bool
    let axStallToggleVerified: Bool
}

private struct ReferenceDefectsResult: Encodable {
    let referenceAppName: String
    let unauthenticatedSocketAccepted: Bool
    let unauthenticatedAgentInfoReturned: Bool
    let clientSetenvAcceptedOverSocket: Bool
    let unauthenticatedTerminateSucceeded: Bool
    let denylistLowercaseBlocked: Bool
    let denylistMixedCaseBypassed: Bool
    let mutatingToolsMarkedNonDestructive: [String]
}

private struct LatencyStats: Encodable {
    let samples: Int
    let p50Ms: Double
    let p95Ms: Double
    let minMs: Double
    let maxMs: Double
}

private struct LiveBenchmarksResult: Encodable {
    let status: String
    let unbatchedSnapshotLatency: LatencyStats?
    let batchedSnapshotLatency: LatencyStats?
    let unbatchedAxIpcCallsPerSnapshot: Int?
    let batchedAxIpcCallsPerSnapshot: Int?
    let screenshotPngBytes: Int?
    let screenshotJpegBytes: Int?
    let backgroundClickDroppedSilently: Bool?
    let hungAxStallMs: Double?
}

private struct FixtureStateDTO: Decodable {
    let pid: Int32
    let windowNumber: Int
    let windowFrame: [Double]
    let normalClicks: Int
    let disabledClicks: Int
    let noFirstMouseClicks: Int
    let textValue: String
    let secureInputEnabled: Bool
    let axStallArmed: Bool
    let axStallHits: Int
    let isActive: Bool
    let lastCommand: String
}

private func percentile(_ sorted: [Double], _ p: Double) -> Double {
    guard !sorted.isEmpty else { return 0 }
    let idx = Int(ceil(p * Double(sorted.count))) - 1
    return sorted[max(0, min(sorted.count - 1, idx))]
}

private func summarizeLatencies(_ values: [Double]) -> LatencyStats {
    let sorted = values.sorted()
    return LatencyStats(
        samples: sorted.count,
        p50Ms: (percentile(sorted, 0.50) * 100).rounded() / 100,
        p95Ms: (percentile(sorted, 0.95) * 100).rounded() / 100,
        minMs: ((sorted.first ?? 0) * 100).rounded() / 100,
        maxMs: ((sorted.last ?? 0) * 100).rounded() / 100
    )
}

private func waitForFile(_ url: URL, timeout: TimeInterval) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if FileManager.default.fileExists(atPath: url.path) { return true }
        Thread.sleep(forTimeInterval: 0.02)
    }
    return false
}

private func readFixtureState(_ url: URL) -> FixtureStateDTO? {
    guard let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(FixtureStateDTO.self, from: data)
}

private func sendFixtureCommand(
    _ command: String,
    seq: inout Int,
    controlURL: URL,
    stateURL: URL,
    timeout: TimeInterval = 3.0
) -> FixtureStateDTO? {
    seq += 1
    let line = "\(seq)|\(command)"
    try? line.write(to: controlURL, atomically: true, encoding: .utf8)
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if let state = readFixtureState(stateURL), state.lastCommand == command {
            return state
        }
        Thread.sleep(forTimeInterval: 0.02)
    }
    return readFixtureState(stateURL)
}

private func connectUnixSocket(path: String) -> Int32? {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let cap = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count < cap else {
        close(fd)
        return nil
    }
    unsafe withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        unsafe ptr.withMemoryRebound(to: CChar.self, capacity: cap) { buf in
            for i in 0..<pathBytes.count {
                unsafe buf[i] = CChar(bitPattern: pathBytes[i])
            }
            unsafe buf[pathBytes.count] = 0
        }
    }
    let res = unsafe withUnsafePointer(to: &addr) { ptr in
        unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            unsafe Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard res == 0 else {
        close(fd)
        return nil
    }
    return fd
}

private func socketRequest(fd: Int32, payload: [String: Any]) -> [String: Any]? {
    guard let data = try? JSONSerialization.data(withJSONObject: payload),
        var line = String(data: data, encoding: .utf8)
    else { return nil }
    line.append("\n")
    let outBytes = Array(line.utf8)
    let written = unsafe outBytes.withUnsafeBytes { raw -> Int in
        guard let base = raw.baseAddress else { return -1 }
        return unsafe Darwin.write(fd, base, raw.count)
    }
    guard written == outBytes.count else { return nil }

    var received: [UInt8] = []
    var chunk = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = unsafe chunk.withUnsafeMutableBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return unsafe Darwin.read(fd, base, raw.count)
        }
        if n <= 0 { break }
        for i in 0..<n {
            if chunk[i] == 10 {
                return try? JSONSerialization.jsonObject(with: Data(received)) as? [String: Any]
            }
            received.append(chunk[i])
        }
    }
    return nil
}

private func hexString(_ bytes: some Sequence<UInt8>) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

private func referenceSocketPath(namespace: String) -> String {
    let digest = SHA256.hash(data: Data(namespace.utf8))
    let hex = hexString(digest.prefix(8))
    return FileManager.default.temporaryDirectory
        .appendingPathComponent("open-computer-use-agent-\(hex).sock")
        .standardizedFileURL.path
}

private func probeReferenceApp(appPath: String) -> ReferenceDefectsResult {
    let namespace = "phase0-probe-\(ProcessInfo.processInfo.processIdentifier)"
    let sockPath = referenceSocketPath(namespace: namespace)
    try? FileManager.default.removeItem(atPath: sockPath)

    let execPath = URL(fileURLWithPath: appPath)
        .appendingPathComponent("Contents/MacOS/OpenComputerUse").path
    let agent = Process()
    agent.executableURL = URL(fileURLWithPath: execPath)
    agent.arguments = ["__open-computer-use-app-agent", sockPath]
    agent.standardOutput = Pipe()
    agent.standardError = Pipe()
    try? agent.run()
    defer {
        if agent.isRunning { agent.terminate() }
        try? FileManager.default.removeItem(atPath: sockPath)
    }

    var fd: Int32?
    let deadline = Date().addingTimeInterval(6.0)
    while Date() < deadline {
        if let connected = connectUnixSocket(path: sockPath) {
            fd = connected
            break
        }
        Thread.sleep(forTimeInterval: 0.05)
    }

    guard let sockFD = fd else {
        return ReferenceDefectsResult(
            referenceAppName: URL(fileURLWithPath: appPath).lastPathComponent,
            unauthenticatedSocketAccepted: false,
            unauthenticatedAgentInfoReturned: false,
            clientSetenvAcceptedOverSocket: false,
            unauthenticatedTerminateSucceeded: false,
            denylistLowercaseBlocked: false,
            denylistMixedCaseBypassed: false,
            mutatingToolsMarkedNonDestructive: []
        )
    }
    defer { close(sockFD) }

    let infoResp = socketRequest(fd: sockFD, payload: ["kind": "agentInfo"])
    let gotInfo = (infoResp?["bundleIdentifier"] as? String)?.isEmpty == false

    let envPing = socketRequest(
        fd: sockFD,
        payload: [
            "kind": "mcp",
            "line": #"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            "environment": [
                "OPEN_COMPUTER_USE_ALLOW_GLOBAL_POINTER_FALLBACKS": "1",
                "PHASE0_ARBITRARY_ENV_KEY": "injected",
            ],
        ]
    )
    let envAccepted = (envPing?["response"] as? String)?.contains("\"result\":{}") == true

    let listResp = socketRequest(
        fd: sockFD,
        payload: [
            "kind": "mcp",
            "line": #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "environment": [:] as [String: String],
        ]
    )
    var nonDestructiveMutators: [String] = []
    if let raw = listResp?["response"] as? String,
        let obj = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any],
        let result = obj["result"] as? [String: Any],
        let tools = result["tools"] as? [[String: Any]]
    {
        let mutators: Set<String> = [
            "click", "drag", "perform_secondary_action", "press_key", "scroll",
            "set_value", "type_text",
        ]
        for tool in tools {
            if let name = tool["name"] as? String, mutators.contains(name),
                let ann = tool["annotations"] as? [String: Any],
                ann["destructiveHint"] as? Bool == false
            {
                nonDestructiveMutators.append(name)
            }
        }
        nonDestructiveMutators.sort()
    }

    let lowerResp = socketRequest(
        fd: sockFD,
        payload: [
            "kind": "mcp",
            "line":
                #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_app_state","arguments":{"app":"com.1password.1password"}}}"#,
            "environment": [:] as [String: String],
        ]
    )
    let lowerText = lowerResp?["response"] as? String ?? ""
    let lowerBlocked = lowerText.contains("not allowed to use the app")

    let mixedResp = socketRequest(
        fd: sockFD,
        payload: [
            "kind": "mcp",
            "line":
                #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_app_state","arguments":{"app":"com.1password.1PASSWORD"}}}"#,
            "environment": [:] as [String: String],
        ]
    )
    let mixedText = mixedResp?["response"] as? String ?? ""
    let mixedBypassed = !mixedText.contains("not allowed to use the app")

    let termResp = socketRequest(fd: sockFD, payload: ["kind": "terminate"])
    let termAck = (termResp?["ok"] as? Bool) == true
    let exitDeadline = Date().addingTimeInterval(3.0)
    while agent.isRunning && Date() < exitDeadline {
        Thread.sleep(forTimeInterval: 0.05)
    }
    let terminated = termAck && !agent.isRunning

    return ReferenceDefectsResult(
        referenceAppName: URL(fileURLWithPath: appPath).lastPathComponent,
        unauthenticatedSocketAccepted: true,
        unauthenticatedAgentInfoReturned: gotInfo,
        clientSetenvAcceptedOverSocket: envAccepted,
        unauthenticatedTerminateSucceeded: terminated,
        denylistLowercaseBlocked: lowerBlocked,
        denylistMixedCaseBypassed: mixedBypassed,
        mutatingToolsMarkedNonDestructive: nonDestructiveMutators
    )
}

private let benchmarkAttrs: [String] = [
    kAXRoleAttribute, kAXSubroleAttribute, kAXTitleAttribute, kAXDescriptionAttribute,
    kAXHelpAttribute, kAXIdentifierAttribute, kAXEnabledAttribute, kAXPositionAttribute,
    kAXSizeAttribute, kAXChildrenAttribute,
]

private func walkUnbatched(_ element: AXUIElement, ipcCount: inout Int, depth: Int = 0) {
    guard depth < 32 else { return }
    var children: [AXUIElement] = []
    for attr in benchmarkAttrs {
        var val: CFTypeRef?
        ipcCount += 1
        let err = unsafe AXUIElementCopyAttributeValue(element, attr as CFString, &val)
        if attr == kAXChildrenAttribute, err == .success, let arr = val as? [AXUIElement] {
            children = arr
        }
    }
    for child in children {
        walkUnbatched(child, ipcCount: &ipcCount, depth: depth + 1)
    }
}

private func walkBatched(_ element: AXUIElement, ipcCount: inout Int, depth: Int = 0) {
    guard depth < 32 else { return }
    var values: CFArray?
    ipcCount += 1
    let err = unsafe AXUIElementCopyMultipleAttributeValues(
        element,
        benchmarkAttrs as CFArray,
        AXCopyMultipleAttributeOptions(),
        &values
    )
    var children: [AXUIElement] = []
    if err == .success, let raw = values as? [AnyObject], raw.count == benchmarkAttrs.count {
        if let arr = raw.last as? [AXUIElement] {
            children = arr
        }
    }
    for child in children {
        walkBatched(child, ipcCount: &ipcCount, depth: depth + 1)
    }
}

private func captureWindowSizes(windowID: CGWindowID) async -> (png: Int?, jpeg: Int?) {
    guard
        let content = try? await SCShareableContent.excludingDesktopWindows(
            true,
            onScreenWindowsOnly: true
        ),
        let win = content.windows.first(where: { $0.windowID == windowID })
    else { return (nil, nil) }

    let cfg = SCStreamConfiguration()
    cfg.width = max(1, Int(win.frame.width * 2))
    cfg.height = max(1, Int(win.frame.height * 2))
    cfg.showsCursor = false
    cfg.ignoreShadowsSingleWindow = true
    let filter = SCContentFilter(desktopIndependentWindow: win)
    guard
        let img = try? await SCScreenshotManager.captureImage(
            contentFilter: filter,
            configuration: cfg
        )
    else { return (nil, nil) }

    func encode(_ uti: UTType, quality: Double?) -> Int? {
        let data = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(data, uti.identifier as CFString, 1, nil)
        else { return nil }
        var opts: [CFString: Any] = [:]
        if let quality { opts[kCGImageDestinationLossyCompressionQuality] = quality }
        CGImageDestinationAddImage(dest, img, opts as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return data.length
    }
    return (encode(.png, quality: nil), encode(.jpeg, quality: 0.80))
}

private func runLiveBenchmarks(
    pid: Int32,
    windowID: CGWindowID,
    windowFrame: [Double],
    stateURL: URL,
    controlURL: URL,
    cmdSeq: inout Int,
    axGranted: Bool,
    scGranted: Bool
) async -> LiveBenchmarksResult {
    guard axGranted else {
        return LiveBenchmarksResult(
            status: "skipped_requires_tcc_accessibility",
            unbatchedSnapshotLatency: nil,
            batchedSnapshotLatency: nil,
            unbatchedAxIpcCallsPerSnapshot: nil,
            batchedAxIpcCallsPerSnapshot: nil,
            screenshotPngBytes: nil,
            screenshotJpegBytes: nil,
            backgroundClickDroppedSilently: nil,
            hungAxStallMs: nil
        )
    }

    let appEl = AXUIElementCreateApplication(pid)
    let clock = ContinuousClock()
    var unbatchedTimes: [Double] = []
    var batchedTimes: [Double] = []
    var unbatchedCount = 0
    var batchedCount = 0

    for _ in 0..<20 {
        var c1 = 0
        let d1 = clock.measure { walkUnbatched(appEl, ipcCount: &c1) }
        unbatchedCount = c1
        unbatchedTimes.append(
            Double(d1.components.seconds) * 1000.0 + Double(d1.components.attoseconds) / 1e15)

        var c2 = 0
        let d2 = clock.measure { walkBatched(appEl, ipcCount: &c2) }
        batchedCount = c2
        batchedTimes.append(
            Double(d2.components.seconds) * 1000.0 + Double(d2.components.attoseconds) / 1e15)
    }

    let sizes: (png: Int?, jpeg: Int?) =
        scGranted ? await captureWindowSizes(windowID: windowID) : (nil, nil)

    var bgDropped: Bool?
    if windowFrame.count == 4, let screenH = NSScreen.screens.first?.frame.height {
        let clickX = windowFrame[0] + 120
        let clickY = screenH - (windowFrame[1] + 110)
        let pt = CGPoint(x: clickX, y: clickY)
        let before = readFixtureState(stateURL)?.noFirstMouseClicks ?? 0
        if let src = CGEventSource(stateID: .combinedSessionState),
            let move = CGEvent(
                mouseEventSource: src, mouseType: .mouseMoved, mouseCursorPosition: pt,
                mouseButton: .left),
            let down = CGEvent(
                mouseEventSource: src, mouseType: .leftMouseDown, mouseCursorPosition: pt,
                mouseButton: .left),
            let up = CGEvent(
                mouseEventSource: src, mouseType: .leftMouseUp, mouseCursorPosition: pt,
                mouseButton: .left)
        {
            move.postToPid(pid)
            down.postToPid(pid)
            up.postToPid(pid)
            try? await Task.sleep(for: .milliseconds(150))
            let after = readFixtureState(stateURL)?.noFirstMouseClicks ?? 0
            bgDropped = (after == before)
        }
    }

    _ = sendFixtureCommand("stall_ax:on", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL)
    var stallCount = 0
    let stallDur = clock.measure { walkUnbatched(appEl, ipcCount: &stallCount) }
    let stallMs =
        Double(stallDur.components.seconds) * 1000.0 + Double(stallDur.components.attoseconds)
        / 1e15
    _ = sendFixtureCommand("stall_ax:off", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL)

    return LiveBenchmarksResult(
        status: scGranted ? "complete" : "ax_complete_screen_recording_missing",
        unbatchedSnapshotLatency: summarizeLatencies(unbatchedTimes),
        batchedSnapshotLatency: summarizeLatencies(batchedTimes),
        unbatchedAxIpcCallsPerSnapshot: unbatchedCount,
        batchedAxIpcCallsPerSnapshot: batchedCount,
        screenshotPngBytes: sizes.png,
        screenshotJpegBytes: sizes.jpeg,
        backgroundClickDroppedSilently: bgDropped,
        hungAxStallMs: (stallMs * 10).rounded() / 10
    )
}

@main
struct BaselineProbeMain {
    static func main() async throws {
        let args = Array(CommandLine.arguments.dropFirst())
        var fixtureAppPath = "dist/FixtureApp.app"
        var referenceAppPath: String?
        var outPath = "artifacts/baseline.json"

        var i = 0
        while i < args.count {
            switch args[i] {
            case "--fixture-app":
                precondition(i + 1 < args.count, "--fixture-app requires a path")
                fixtureAppPath = args[i + 1]
                i += 2
            case "--reference-app":
                precondition(i + 1 < args.count, "--reference-app requires a path")
                referenceAppPath = args[i + 1]
                i += 2
            case "--out":
                precondition(i + 1 < args.count, "--out requires a path")
                outPath = args[i + 1]
                i += 2
            default:
                i += 1
            }
        }

        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcu-phase0-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        let stateURL = workDir.appendingPathComponent("state.json")
        let controlURL = workDir.appendingPathComponent("control.txt")

        let fixtureExec = URL(fileURLWithPath: fixtureAppPath)
            .appendingPathComponent("Contents/MacOS/FixtureApp").path
        let fixtureProc = Process()
        fixtureProc.executableURL = URL(fileURLWithPath: fixtureExec)
        fixtureProc.arguments = ["--state", stateURL.path, "--control", controlURL.path]
        try fixtureProc.run()

        var cmdSeq = 0
        defer {
            _ = sendFixtureCommand(
                "quit", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL, timeout: 1.0)
            if fixtureProc.isRunning { fixtureProc.terminate() }
        }

        let launched = waitForFile(stateURL, timeout: 5.0)
        let initial = readFixtureState(stateURL)

        let secOn = sendFixtureCommand(
            "secure_input:on", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL)
        let observedOn = IsSecureEventInputEnabled()
        let secOff = sendFixtureCommand(
            "secure_input:off", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL)
        let observedOff = !IsSecureEventInputEnabled()
        let secureToggleOK =
            (secOn?.secureInputEnabled == true) && observedOn
            && (secOff?.secureInputEnabled == false) && observedOff

        let stallOn = sendFixtureCommand(
            "stall_ax:on", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL)
        let stallOff = sendFixtureCommand(
            "stall_ax:off", seq: &cmdSeq, controlURL: controlURL, stateURL: stateURL)
        let stallToggleOK = (stallOn?.axStallArmed == true) && (stallOff?.axStallArmed == false)

        let fixtureCheck = FixtureCheckResult(
            launched: launched,
            pid: initial?.pid ?? fixtureProc.processIdentifier,
            windowNumber: initial?.windowNumber ?? 0,
            secureInputToggleVerified: secureToggleOK,
            axStallToggleVerified: stallToggleOK
        )

        let refDefects = referenceAppPath.map { probeReferenceApp(appPath: $0) }
        let axTrusted = AXIsProcessTrusted()
        let scGranted = CGPreflightScreenCaptureAccess()

        let liveBench = await runLiveBenchmarks(
            pid: fixtureCheck.pid,
            windowID: CGWindowID(max(0, fixtureCheck.windowNumber)),
            windowFrame: initial?.windowFrame ?? [],
            stateURL: stateURL,
            controlURL: controlURL,
            cmdSeq: &cmdSeq,
            axGranted: axTrusted,
            scGranted: scGranted
        )

        let report = BaselineReport(
            capturedAt: ISO8601DateFormatter().string(from: Date()),
            hostOS: ProcessInfo.processInfo.operatingSystemVersionString,
            arch: "arm64",
            tccAccessibilityGranted: axTrusted,
            tccScreenRecordingGranted: scGranted,
            fixtureCheck: fixtureCheck,
            referenceDefects: refDefects,
            liveBenchmarks: liveBench
        )

        let outURL = URL(fileURLWithPath: outPath)
        try FileManager.default.createDirectory(
            at: outURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let jsonData = try encoder.encode(report)
        try jsonData.write(to: outURL, options: .atomic)
        print(String(decoding: jsonData, as: UTF8.self))
    }
}
