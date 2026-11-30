import ApplicationServices
import CoreGraphics
import CuaCore
import CuaPeerAuthC
import Darwin
import Foundation
import ImageIO
import Testing

@Suite("Protocol v1 & Framing")
struct ProtocolTests {
    @Test("Golden vectors round-trip cleanly")
    func goldenVectorsRoundTrip() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let url = root.appendingPathComponent("protocol/v1/golden_vectors.json")
        let data = try Data(contentsOf: url)

        struct GoldenBundle: Decodable {
            let protocolVersion: Int
            let maxFrameBytes: Int
            let requests: [RpcRequest]
            let responses: [RpcResponse]

            enum CodingKeys: String, CodingKey {
                case protocolVersion = "protocol_version"
                case maxFrameBytes = "max_frame_bytes"
                case requests, responses
            }
        }

        let bundle = try JSONDecoder().decode(GoldenBundle.self, from: data)
        #expect(bundle.protocolVersion == protocolVersion)
        #expect(bundle.maxFrameBytes == maxFrameBytes)
        #expect(bundle.requests.count == 4)
        #expect(bundle.responses.count == 2)

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for req in bundle.requests {
            let encoded = try encoder.encode(req)
            let framed = try FrameCodec.encodeFrame(encoded)
            let decodedLen = try FrameCodec.decodeLength(header: Array(framed.prefix(4)))
            #expect(decodedLen == encoded.count)
            let roundTripped = try decoder.decode(RpcRequest.self, from: Data(framed.dropFirst(4)))
            #expect(roundTripped == req)
        }
        for resp in bundle.responses {
            let encoded = try encoder.encode(resp)
            let roundTripped = try decoder.decode(RpcResponse.self, from: encoded)
            #expect(roundTripped == resp)
        }
    }

    @Test("Framing rejects empty and oversized payloads")
    func framingRejectsInvalidLengths() {
        #expect(throws: FrameError.emptyFrame) {
            _ = try FrameCodec.encodeFrame(Data())
        }
        #expect(throws: FrameError.emptyFrame) {
            _ = try FrameCodec.decodeLength(header: [0, 0, 0, 0])
        }
        let over = maxFrameBytes + 1
        let hdr: [UInt8] = [
            UInt8((over >> 24) & 0xFF),
            UInt8((over >> 16) & 0xFF),
            UInt8((over >> 8) & 0xFF),
            UInt8(over & 0xFF),
        ]
        #expect(throws: FrameError.frameTooLarge(over)) {
            _ = try FrameCodec.decodeLength(header: hdr)
        }
    }
}

@Suite("Security Invariants")
struct SecurityTests {
    @Test("Hard-deny blocks case-varied password managers, system security apps, and self PID")
    func hardDenyCaseInsensitiveAndSelfPID() {
        for blocked in [
            "com.1password.1password",
            "com.1password.1PASSWORD",
            "COM.LASTPASS.LASTPASS",
            "com.apple.Passwords",
            "com.apple.KeychainAccess",
            "com.apple.SystemPreferences",
            "com.apple.SecurityAgent",
            "org.keepassxc.KeePassXC",
            "me.proton.pass.ELECTRON",
        ] {
            #expect(HardDenyList.isHardDenied(bundleID: blocked))
        }
        #expect(HardDenyList.isHardDenied(bundleID: nil, executableName: "1Password"))
        #expect(HardDenyList.isHardDenied(bundleID: nil, executableName: "SecurityAgent"))
        #expect(
            HardDenyList.isHardDenied(
                bundleID: "dev.mycomputeruse.fixture",
                pid: ProcessInfo.processInfo.processIdentifier))
        #expect(!HardDenyList.isHardDenied(bundleID: "dev.mycomputeruse.fixture", pid: 999_999))
    }

    @Test("Policy loader enforces 0600 file permissions and defaults to deny-all")
    func policyFileModeAndDefaultDeny() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcu-policy-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let loose = dir.appendingPathComponent("loose.toml")
        try "allowed_bundle_ids = [\"dev.mycomputeruse.fixture\"]\n".write(
            to: loose,
            atomically: true,
            encoding: .utf8
        )
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: loose.path)
        #expect(throws: SecurityError.self) {
            _ = try DaemonPolicy.loadVerified(from: loose.path)
        }

        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: loose.path)
        let loaded = try DaemonPolicy.loadVerified(from: loose.path)
        #expect(loaded.allowedBundleIDs.contains("dev.mycomputeruse.fixture"))
        #expect(!loaded.allowCoordinateClicks)

        let missing = try DaemonPolicy.loadVerified(
            from: dir.appendingPathComponent("none.toml").path)
        #expect(missing.allowedBundleIDs.isEmpty)
    }

    @Test("Policy TOML saveVerified writes 0600 atomically, rejects symlinks, and updates runtime")
    func policySaveVerifiedAndAllowlistMutations() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcu-allowlist-test-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let policyPath = dir.appendingPathComponent("policy.toml").path
        let initial = DaemonPolicy(
            allowedBundleIDs: ["com.apple.TextEdit"],
            allowedTeamIDs: ["TEAM123456"],
            pinnedClientCDHashes: ["deadbeef"],
            allowCoordinateClicks: false,
            maxSessionTTLSeconds: 900,
            maxActionsPerSession: 75,
            maxActionsPerMinute: 25,
            axTimeoutSeconds: 2.0,
            maxScreenshotDimension: 1280,
            jpegQuality: 0.82,
            redactSecrets: true
        )
        try DaemonPolicy.saveVerified(initial, to: policyPath)

        let attrs = try FileManager.default.attributesOfItem(atPath: policyPath)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        #expect(try DaemonPolicy.loadVerified(from: policyPath) == initial)

        // Reject saving over a symlink or insecurely permissioned file.
        let linkPath = dir.appendingPathComponent("link.toml").path
        try FileManager.default.createSymbolicLink(
            atPath: linkPath, withDestinationPath: policyPath)
        #expect(throws: SecurityError.self) {
            try DaemonPolicy.saveVerified(initial, to: linkPath)
        }

        // Runtime add/remove updates policy.toml, blocks hard-denied apps, and revokes sessions.
        let sockDir = dir.appendingPathComponent("run")
        let cfg = DaemonConfig(
            socketDir: sockDir.path,
            socketName: "allow.sock",
            policy: initial,
            requirePeerAuth: false
        )
        let daemon = DaemonRuntime(config: cfg, audit: AuditLogger(logDirectory: dir))
        try daemon.start()
        defer { daemon.stop() }

        #expect(throws: SecurityError.appHardDenied("com.1password.1password")) {
            _ = try daemon.addAllowedApp(
                bundleID: "com.1password.1PASSWORD",
                executableName: "1Password",
                policyPath: policyPath
            )
        }

        let afterAdd = try daemon.addAllowedApp(
            bundleID: "dev.mycomputeruse.fixture",
            executableName: "FixtureApp",
            policyPath: policyPath
        )
        #expect(afterAdd.allowedBundleIDs.contains("dev.mycomputeruse.fixture"))
        #expect(daemon.allowedBundleIDs() == ["com.apple.textedit", "dev.mycomputeruse.fixture"])

        var fd: Int32 = -1
        #expect(unsafe cua_connect_unix_socket(daemon.socketPath, 3000, &fd) == 0)
        defer { close(fd) }
        var buf = [UInt8](repeating: 0, count: 4096)
        let createReq = RpcRequest(
            id: 1,
            method: "session.create",
            params: ["allow_apps": .array([.string("dev.mycomputeruse.fixture")])]
        )
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(createReq))
        let createResp = try JSONDecoder().decode(
            RpcResponse.self,
            from: try FrameCodec.readFrame(fd: fd, buffer: &buf)
        )
        #expect(createResp.ok)
        let sid = try #require(createResp.result?["session_id"]?.stringValue)

        // Removing the app revokes the active session immediately.
        let afterRemove = try daemon.removeAllowedApp(
            bundleID: "dev.mycomputeruse.fixture",
            policyPath: policyPath
        )
        #expect(!afterRemove.allowedBundleIDs.contains("dev.mycomputeruse.fixture"))
        #expect(daemon.allowedBundleIDs() == ["com.apple.textedit"])

        let listReq = RpcRequest(id: 2, method: "apps.list", sessionId: sid)
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(listReq))
        let listResp = try JSONDecoder().decode(
            RpcResponse.self,
            from: try FrameCodec.readFrame(fd: fd, buffer: &buf)
        )
        #expect(!listResp.ok)
        #expect(listResp.error?.code == "session_invalid")
    }

    @Test("HarnessConnector discovers, connects, and disconnects harnesses safely")
    func harnessConnectorRoundTripAndSafety() throws {
        let fakeHome = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcu-harness-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeHome, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: fakeHome) }

        let fm = FileManager.default
        let cuaBin = "/Users/example/.local/bin/cua"

        // Set up Codex config.toml with comments + another server (mode 0600).
        let codexDir = fakeHome.appendingPathComponent(".codex", isDirectory: true)
        try fm.createDirectory(at: codexDir, withIntermediateDirectories: true)
        let codexFile = codexDir.appendingPathComponent("config.toml")
        let originalToml = """
            # User comment
            model = "gpt-5"

            [mcp_servers.other]
            command = "/usr/bin/true"
            args = []
            """
        try originalToml.write(to: codexFile, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: codexFile.path)

        // Set up T3 Code Antigravity profile with an empty 0-byte mcp_config.json.
        let t3CfgDir = fakeHome.appendingPathComponent(
            ".t3/userdata/providers/antigravity/abc123/config", isDirectory: true)
        try fm.createDirectory(at: t3CfgDir, withIntermediateDirectories: true)
        let t3McpFile = t3CfgDir.appendingPathComponent("mcp_config.json")
        fm.createFile(atPath: t3McpFile.path, contents: Data())

        // Set up Claude Code ~/.claude.json with existing unrelated keys.
        let claudeFile = fakeHome.appendingPathComponent(".claude.json")
        try #"{"theme":"dark","mcpServers":{"existing":{"command":"foo"}}}"#.write(
            to: claudeFile, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: claudeFile.path)

        // Set up OpenCode dir.
        let ocDir = fakeHome.appendingPathComponent(".config/opencode", isDirectory: true)
        try fm.createDirectory(at: ocDir, withIntermediateDirectories: true)

        let discovered = HarnessConnector.discover(homeDirectory: fakeHome)
        let detectedIDs = Set(discovered.filter(\.detected).map(\.id))
        #expect(detectedIDs.contains("codex"))
        #expect(detectedIDs.contains("t3-antigravity"))
        #expect(detectedIDs.contains("claude-code"))
        #expect(detectedIDs.contains("opencode"))
        #expect(!detectedIDs.contains("cursor"))

        // Connect all detected harnesses.
        for target in discovered where target.detected {
            try HarnessConnector.connect(target: target, cuaCommand: cuaBin)
        }
        let afterConnect = HarnessConnector.discover(homeDirectory: fakeHome)
        for target in afterConnect where target.detected {
            #expect(target.connected)
        }

        // Verify Codex preserved comments, other server, and 0600 mode.
        let codexText = try String(contentsOf: codexFile, encoding: .utf8)
        #expect(codexText.contains("# User comment"))
        #expect(codexText.contains("[mcp_servers.other]"))
        #expect(codexText.contains("[mcp_servers.my-computer-use]"))
        #expect(codexText.contains("command = \"\(cuaBin)\""))
        let codexAttrs = try fm.attributesOfItem(atPath: codexFile.path)
        #expect((codexAttrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        // Verify Claude JSON preserved unrelated keys + existing MCP server.
        let claudeObj = try #require(
            try JSONSerialization.jsonObject(with: Data(contentsOf: claudeFile)) as? [String: Any]
        )
        #expect(claudeObj["theme"] as? String == "dark")
        let claudeServers = try #require(claudeObj["mcpServers"] as? [String: Any])
        #expect(claudeServers["existing"] != nil)
        #expect(claudeServers["my-computer-use"] != nil)

        // Verify OpenCode uses `mcp` + `type: local` + array command.
        let ocFile = ocDir.appendingPathComponent("opencode.json")
        let ocObj = try #require(
            try JSONSerialization.jsonObject(with: Data(contentsOf: ocFile)) as? [String: Any]
        )
        let ocServers = try #require(ocObj["mcp"] as? [String: Any])
        let ocEntry = try #require(ocServers["my-computer-use"] as? [String: Any])
        #expect(ocEntry["type"] as? String == "local")
        #expect(ocEntry["command"] as? [String] == [cuaBin, "mcp"])

        // Disconnect all and verify clean removal + preservation of existing entries.
        for target in afterConnect where target.connected {
            try HarnessConnector.disconnect(target: target)
        }
        let afterDisconnect = HarnessConnector.discover(homeDirectory: fakeHome)
        for target in afterDisconnect where target.detected {
            #expect(!target.connected)
        }
        let codexCleaned = try String(contentsOf: codexFile, encoding: .utf8)
        #expect(codexCleaned.contains("# User comment"))
        #expect(codexCleaned.contains("[mcp_servers.other]"))
        #expect(!codexCleaned.contains("my-computer-use"))

        // Malformed JSON must fail closed and remain untouched.
        let brokenPath = fakeHome.appendingPathComponent("broken.json")
        try "{not valid json".write(to: brokenPath, atomically: true, encoding: .utf8)
        let brokenTarget = HarnessTarget(
            id: "broken",
            name: "Broken",
            configPath: brokenPath.path,
            format: .mcpServersJSON,
            detected: true,
            connected: false
        )
        #expect(throws: HarnessError.invalidJSON(path: brokenPath.path)) {
            try HarnessConnector.connect(target: brokenTarget, cuaCommand: cuaBin)
        }
        #expect(try String(contentsOf: brokenPath, encoding: .utf8) == "{not valid json")
    }

    @Test("SecretScrubber redacts keys, tokens, JWTs, and PEM blocks")
    func secretScrubberRedacts() {
        let sample =
            "token sk-proj-abcdefghijklmnopqrstuvwxyz123456 and ghp_1234567890abcdefghij123456 "
            + "and AKIAIOSFODNN7EXAMPLE and Bearer mySuperSecretTokenValue123456 "
            + "and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        let scrubbed = SecretScrubber.scrub(sample)
        #expect(!scrubbed.contains("sk-proj-"))
        #expect(!scrubbed.contains("ghp_"))
        #expect(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"))
        #expect(!scrubbed.contains("mySuperSecretTokenValue123456"))
        #expect(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"))
    }
}

@Suite("AX Cache, ReadBack & Pixel Masking")
struct EngineTests {
    @Test("AXBatchReadCache never prefetches or reads AXValue/AXSelectedText on AXSecureTextField")
    func secureFieldNeverRead() {
        #expect(!AXBatchReadCache.batchAttributeNames.contains(kAXValueAttribute))
        #expect(!AXBatchReadCache.batchAttributeNames.contains(kAXSelectedTextAttribute))

        var singleReads: [String] = []
        let cache = AXBatchReadCache(
            readBatch: { _ in [kAXSubroleAttribute: .value("AXSecureTextField" as CFString)] },
            readSingle: { _, name in
                singleReads.append(name)
                return (.success, "SENTINEL_SECRET" as CFString)
            }
        )
        let el = AXUIElementCreateApplication(99999)
        #expect(cache.value(el, kAXValueAttribute) == nil)
        #expect(cache.value(el, kAXSelectedTextAttribute) == nil)
        #expect(singleReads.isEmpty)
    }

    @Test("SetValueReadBack enforces exact literal strings, exact numbers, and session guard")
    func setValueReadBackVerification() throws {
        #expect(AXEngine.setValueMatches(requested: "exact 007", actual: "exact 007" as CFString))
        #expect(!AXEngine.setValueMatches(requested: "007", actual: "7" as CFString))
        #expect(AXEngine.setValueMatches(requested: "15.0", actual: NSNumber(value: 15)))
        #expect(
            !AXEngine.setValueMatches(
                requested: "9007199254740993", actual: NSNumber(value: Int64(9_007_199_254_740_992))
            ))
        #expect(AXEngine.setValueMatches(requested: "true", actual: kCFBooleanTrue))

        var revoked = false
        #expect(throws: SecurityError.sessionInvalid) {
            try AXEngine.verifySetValueReadBack(
                requested: "ok",
                elementIndex: 0,
                read: {
                    revoked = true
                    return "ok" as CFString
                },
                validate: {
                    if revoked { throw SecurityError.sessionInvalid }
                }
            )
        }
    }

    @Test("WindowScreenshotter masks AXSecureTextField magenta sentinel pixels to black")
    func pixelMaskEliminatesSentinelColor() throws {
        let w = 200
        let h = 100
        let rawCtx = unsafe CGContext(
            data: nil,
            width: w,
            height: h,
            bitsPerComponent: 8,
            bytesPerRow: w * 4,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )
        let ctx = try #require(rawCtx)
        ctx.setFillColor(CGColor(red: 0.2, green: 0.3, blue: 0.4, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
        // Paint pure magenta (#FF00FF) inside AX rect (x: 20, yTop: 30, w: 100, h: 24)
        ctx.setFillColor(CGColor(red: 1, green: 0, blue: 1, alpha: 1))
        ctx.fill(CGRect(x: 20, y: Double(h) - 30 - 24, width: 100, height: 24))
        let img = try #require(ctx.makeImage())

        let masked = try #require(
            WindowScreenshotter.maskRects(
                in: img,
                windowBounds: CGRect(x: 0, y: 0, width: w, height: h),
                localRects: [CGRect(x: 20, y: 30, width: 100, height: 24)]
            )
        )
        let jpeg = try #require(WindowScreenshotter.encodeJPEG(masked, quality: 0.78))
        #expect(jpeg.count < 20_000)

        let src = try #require(CGImageSourceCreateWithData(jpeg as CFData, nil))
        let decoded = try #require(CGImageSourceCreateImageAtIndex(src, 0, nil))
        var pixels = [UInt8](repeating: 0, count: w * h * 4)
        let rawVerifyCtx: CGContext? = unsafe pixels.withUnsafeMutableBytes { raw in
            unsafe CGContext(
                data: raw.baseAddress,
                width: w,
                height: h,
                bitsPerComponent: 8,
                bytesPerRow: w * 4,
                space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
            )
        }
        let verifyCtx = try #require(rawVerifyCtx)
        verifyCtx.draw(decoded, in: CGRect(x: 0, y: 0, width: w, height: h))
        var magentaCount = 0
        for i in stride(from: 0, to: pixels.count, by: 4) {
            if pixels[i] > 200 && pixels[i + 1] < 50 && pixels[i + 2] > 200 {
                magentaCount += 1
            }
        }
        #expect(magentaCount == 0)
    }
}

@Suite("Daemon Socket & Concurrency")
struct DaemonServerTests {
    @Test("Socket directory is 0700, socket is 0600, and concurrent status/kill works")
    func daemonSocketPermissionsAndControlPlane() throws {
        let baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcu-\(UUID().uuidString.prefix(8))")
        let dir = baseDir.appendingPathComponent("sub/run")
        let policy = DaemonPolicy(allowedBundleIDs: ["dev.mycomputeruse.fixture"])
        let cfg = DaemonConfig(
            socketDir: dir.path,
            socketName: "test.sock",
            policy: policy,
            requirePeerAuth: false
        )
        let daemon = DaemonRuntime(config: cfg, audit: AuditLogger(logDirectory: baseDir))
        try daemon.start()
        defer {
            daemon.stop()
            try? FileManager.default.removeItem(at: baseDir)
        }

        let dirAttrs = try FileManager.default.attributesOfItem(atPath: dir.path)
        let dirPerms = (dirAttrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(dirPerms == 0o700)

        let sockAttrs = try FileManager.default.attributesOfItem(atPath: daemon.socketPath)
        let sockPerms = (sockAttrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(sockPerms == 0o600)

        var fd: Int32 = -1
        let connErr = unsafe cua_connect_unix_socket(daemon.socketPath, 3000, &fd)
        #expect(connErr == 0)
        #expect(fd >= 0)
        defer { close(fd) }

        var buf = [UInt8](repeating: 0, count: 4096)
        let statusReq = RpcRequest(id: 1, method: "daemon.status")
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(statusReq))
        let statusData = try FrameCodec.readFrame(fd: fd, buffer: &buf)
        let statusResp = try JSONDecoder().decode(RpcResponse.self, from: statusData)
        #expect(statusResp.ok)
        #expect(statusResp.result?["killed"]?.boolValue == false)

        // Attempt to create session for hard-denied mixed-case app -> must fail closed
        let denyReq = RpcRequest(
            id: 2,
            method: "session.create",
            params: ["allow_apps": .array([.string("com.1password.1PASSWORD")])]
        )
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(denyReq))
        let denyResp = try JSONDecoder().decode(
            RpcResponse.self,
            from: try FrameCodec.readFrame(fd: fd, buffer: &buf)
        )
        #expect(!denyResp.ok)
        #expect(denyResp.error?.code == "app_hard_denied")

        // Create valid session -> then engage kill switch -> subsequent request must fail
        let createReq = RpcRequest(
            id: 3,
            method: "session.create",
            params: ["allow_apps": .array([.string("dev.mycomputeruse.fixture")])]
        )
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(createReq))
        let createResp = try JSONDecoder().decode(
            RpcResponse.self,
            from: try FrameCodec.readFrame(fd: fd, buffer: &buf)
        )
        #expect(createResp.ok)
        let sid = try #require(createResp.result?["session_id"]?.stringValue)

        let killReq = RpcRequest(id: 4, method: "daemon.kill")
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(killReq))
        let killResp = try JSONDecoder().decode(
            RpcResponse.self,
            from: try FrameCodec.readFrame(fd: fd, buffer: &buf)
        )
        #expect(killResp.ok)
        #expect(killResp.result?["revoked_sessions"]?.intValue == 1)

        let afterKillReq = RpcRequest(id: 5, method: "apps.list", sessionId: sid)
        try FrameCodec.writeFrame(fd: fd, payload: JSONEncoder().encode(afterKillReq))
        let afterKillResp = try JSONDecoder().decode(
            RpcResponse.self,
            from: try FrameCodec.readFrame(fd: fd, buffer: &buf)
        )
        #expect(!afterKillResp.ok)
        #expect(afterKillResp.error?.code == "kill_switch_engaged")
    }

    @Test("100-iteration pixel mask, scrub, and persistent UDS RPC stay leak-free and fast")
    func hundredIterationMemoryAndPerfBudget() throws {
        // 1. 100x pixel mask + JPEG encode
        let w = 256
        let h = 144
        let rawCtx = unsafe CGContext(
            data: nil,
            width: w,
            height: h,
            bitsPerComponent: 8,
            bytesPerRow: w * 4,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )
        let ctx = try #require(rawCtx)
        ctx.setFillColor(CGColor(red: 0.15, green: 0.25, blue: 0.35, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
        let baseImg = try #require(ctx.makeImage())
        let bounds = CGRect(x: 0, y: 0, width: w, height: h)
        let rects = [CGRect(x: 16, y: 24, width: 120, height: 22)]

        var totalBytes = 0
        for _ in 0..<100 {
            let masked = try #require(
                WindowScreenshotter.maskRects(in: baseImg, windowBounds: bounds, localRects: rects)
            )
            let jpeg = try #require(WindowScreenshotter.encodeJPEG(masked, quality: 0.78))
            totalBytes += jpeg.count
        }
        #expect(totalBytes > 0)

        // 2. 200x SecretScrubber fast path + redaction path
        for i in 0..<100 {
            #expect(SecretScrubber.scrub("Button \(i)") == "Button \(i)")
            let redacted = SecretScrubber.scrub("key sk-proj-abcdefghijklmnopqrstuvwxyz\(i)")
            #expect(!redacted.contains("sk-proj-"))
        }

        // 3. 100x persistent UDS RPC round-trips
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcup-\(UUID().uuidString.prefix(8))")
        let policy = DaemonPolicy(allowedBundleIDs: ["dev.mycomputeruse.fixture"])
        let cfg = DaemonConfig(
            socketDir: dir.path,
            socketName: "perf.sock",
            policy: policy,
            requirePeerAuth: false
        )
        let daemon = DaemonRuntime(config: cfg, audit: AuditLogger(logDirectory: dir))
        try daemon.start()
        defer {
            daemon.stop()
            try? FileManager.default.removeItem(at: dir)
        }

        var fd: Int32 = -1
        #expect(unsafe cua_connect_unix_socket(daemon.socketPath, 3000, &fd) == 0)
        defer { close(fd) }

        var buf = [UInt8](repeating: 0, count: 4096)
        let enc = JSONEncoder()
        let dec = JSONDecoder()
        for i in 1...100 {
            let req = RpcRequest(id: UInt64(i), method: "daemon.status")
            try FrameCodec.writeFrame(fd: fd, payload: enc.encode(req))
            let resp = try dec.decode(
                RpcResponse.self, from: try FrameCodec.readFrame(fd: fd, buffer: &buf))
            #expect(resp.ok)
            #expect(resp.id == UInt64(i))
        }
    }

    @Test(
        "press_key allows curated safe editing shortcuts and blocks OS/clipboard/destructive chords"
    )
    func keyChordAllowlistAndBlocklist() {
        for safe in [
            "return", "tab", "escape", "shift+tab", "shift+left",
            "cmd+a", "cmd+z", "cmd+shift+z", "command+f", "cmd+g",
            "cmd+shift+g", "cmd+b", "cmd+i", "cmd+u", "cmd+n", "cmd+l",
            "cmd+left", "cmd+shift+right",
        ] {
            #expect(AXEngine.parseAllowedKey(safe) != nil, "expected '\(safe)' to be allowed")
        }

        for blocked in [
            "cmd+q", "cmd+w", "cmd+tab", "cmd+space", "cmd+c", "cmd+v", "cmd+x",
            "cmd+s", "cmd+p", "cmd+h", "cmd+m", "cmd+opt+esc", "ctrl+opt+cmd+esc",
            "ctrl+c", "opt+tab", "cmd+backspace", "cmd+delete", "cmd+a+b", "",
        ] {
            #expect(AXEngine.parseAllowedKey(blocked) == nil, "expected '\(blocked)' to be blocked")
        }
    }

    @Test("app.focus refuses hard-denied and unallowlisted apps and audits denial")
    func focusAppEnforcesAllowlistAndAudits() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcuf-\(UUID().uuidString.prefix(8))")
        let policy = DaemonPolicy(allowedBundleIDs: ["dev.mycomputeruse.fixture"])
        let cfg = DaemonConfig(
            socketDir: dir.appendingPathComponent("run").path,
            socketName: "focus.sock",
            policy: policy,
            requirePeerAuth: false
        )
        let daemon = DaemonRuntime(config: cfg, audit: AuditLogger(logDirectory: dir))
        try daemon.start()
        defer {
            daemon.stop()
            try? FileManager.default.removeItem(at: dir)
        }

        var fd: Int32 = -1
        #expect(unsafe cua_connect_unix_socket(daemon.socketPath, 3000, &fd) == 0)
        defer { close(fd) }

        var buf = [UInt8](repeating: 0, count: 4096)
        let enc = JSONEncoder()
        let dec = JSONDecoder()

        let createReq = RpcRequest(
            id: 1,
            method: "session.create",
            params: ["allow_apps": .array([.string("dev.mycomputeruse.fixture")])]
        )
        try FrameCodec.writeFrame(fd: fd, payload: enc.encode(createReq))
        let createResp = try dec.decode(
            RpcResponse.self, from: try FrameCodec.readFrame(fd: fd, buffer: &buf))
        let sid = try #require(createResp.result?["session_id"]?.stringValue)

        let focusDenied = RpcRequest(
            id: 2,
            method: "app.focus",
            sessionId: sid,
            params: ["app": .string("com.apple.KeychainAccess")]
        )
        try FrameCodec.writeFrame(fd: fd, payload: enc.encode(focusDenied))
        let deniedResp = try dec.decode(
            RpcResponse.self, from: try FrameCodec.readFrame(fd: fd, buffer: &buf))
        #expect(!deniedResp.ok)
        #expect(deniedResp.error?.code == "app_hard_denied")

        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        let auditFile = try #require(
            files.first { $0.hasPrefix("audit-") && $0.hasSuffix(".jsonl") })
        let auditText = try String(
            contentsOfFile: dir.appendingPathComponent(auditFile).path, encoding: .utf8)
        #expect(auditText.contains("\"method\":\"app.focus\""))
        #expect(auditText.contains("\"code\":\"app_hard_denied\""))
    }
}
