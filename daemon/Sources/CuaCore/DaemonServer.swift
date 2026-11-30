import AppKit
import ApplicationServices
import CoreGraphics
import CuaPeerAuthC
import Darwin
import Foundation

public struct DaemonConfig: Sendable {
    public let socketDir: String
    public let socketName: String
    public let policy: DaemonPolicy
    public let version: String
    #if DEBUG
        public let requirePeerAuth: Bool
    #endif

    #if DEBUG
        public init(
            socketDir: String = DaemonConfig.defaultSocketDir(),
            socketName: String = "daemon.sock",
            policy: DaemonPolicy,
            version: String = "0.1.0",
            requirePeerAuth: Bool = true
        ) {
            self.socketDir = socketDir
            self.socketName = socketName
            self.policy = policy
            self.version = version
            self.requirePeerAuth = requirePeerAuth
        }
    #else
        public init(
            socketDir: String = DaemonConfig.defaultSocketDir(),
            socketName: String = "daemon.sock",
            policy: DaemonPolicy,
            version: String = "0.1.0"
        ) {
            self.socketDir = socketDir
            self.socketName = socketName
            self.policy = policy
            self.version = version
        }
    #endif

    public static func defaultSocketDir() -> String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/MyComputerUse/run")
            .path
    }
}

private final class SessionState {
    let id: String
    let peer: PeerIdentity
    let allowedApps: Set<String>
    let expiresAt: Date
    let maxActions: Int
    var actionCount: Int = 0
    var recentActionTimestamps: [Date] = []
    // Bounded ring buffer of at most 4 snapshots per session to keep RSS flat.
    var snapshotsByApp: [String: CapturedSnapshot] = [:]
    var snapshotOrder: [String] = []
    var lastNodeHashesByApp: [String: Set<UInt64>] = [:]

    init(
        id: String,
        peer: PeerIdentity,
        allowedApps: Set<String>,
        expiresAt: Date,
        maxActions: Int
    ) {
        self.id = id
        self.peer = peer
        self.allowedApps = allowedApps
        self.expiresAt = expiresAt
        self.maxActions = maxActions
    }

    func storeSnapshot(_ snapshot: CapturedSnapshot) {
        let key = snapshot.target.bundleID
        if snapshotsByApp[key] == nil {
            snapshotOrder.append(key)
            if snapshotOrder.count > 4 {
                let evicted = snapshotOrder.removeFirst()
                snapshotsByApp.removeValue(forKey: evicted)
                lastNodeHashesByApp.removeValue(forKey: evicted)
            }
        }
        snapshotsByApp[key] = snapshot
        lastNodeHashesByApp[key] = Set(snapshot.elements.map(\.nodeHash))
    }
}

public final class DaemonRuntime: @unchecked Sendable {
    public let config: DaemonConfig
    private let audit: AuditLogger
    private let screenshotter = WindowScreenshotter()
    private let stateLock = NSLock()
    private let axSemaphore = DispatchSemaphore(value: 2)
    private let clientSemaphore = DispatchSemaphore(value: 8)
    private let acceptQueue = DispatchQueue(
        label: "dev.mycomputeruse.accept", qos: .userInteractive)
    private let controlQueue = DispatchQueue(
        label: "dev.mycomputeruse.control",
        qos: .userInteractive,
        attributes: .concurrent
    )
    private let axQueue = DispatchQueue(
        label: "dev.mycomputeruse.ax",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private var listenFD: Int32 = -1
    private var boundSocketPath: String = ""
    private var running = false
    private var killed = false
    private let startedAt = ContinuousClock.now
    private var sessions: [String: SessionState] = [:]
    private var activePolicy: DaemonPolicy
    private var allowedTeamIDs: Set<String>

    public init(config: DaemonConfig, audit: AuditLogger = AuditLogger()) {
        self.config = config
        self.audit = audit
        self.activePolicy = config.policy
        var teams = config.policy.allowedTeamIDs
        if teams.isEmpty, let selfTeam = PeerAuthenticator.currentProcessTeamID() {
            teams.insert(selfTeam)
        }
        self.allowedTeamIDs = teams
    }

    public struct MenuStatusSnapshot: Sendable {
        public let killed: Bool
        public let activeSessions: Int
        public let allowedAppsCount: Int
        public let tccAccessibility: Bool
        public let tccScreenRecording: Bool
        public let secureInput: Bool
    }

    public func statusSnapshot() -> MenuStatusSnapshot {
        stateLock.lock()
        let isKilled = killed
        let sessionCount = sessions.count
        let allowedCount = activePolicy.allowedBundleIDs.count
        stateLock.unlock()
        return MenuStatusSnapshot(
            killed: isKilled,
            activeSessions: sessionCount,
            allowedAppsCount: allowedCount,
            tccAccessibility: AXIsProcessTrusted(),
            tccScreenRecording: CGPreflightScreenCaptureAccess(),
            secureInput: cua_is_secure_event_input_enabled()
        )
    }

    public func allowedBundleIDs() -> [String] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activePolicy.allowedBundleIDs.sorted()
    }

    // Human-only reload invoked exclusively from the Menu Bar UI (never exposed over RPC).
    @discardableResult
    public func reloadPolicy(from path: String) throws -> DaemonPolicy {
        let fresh = try DaemonPolicy.loadVerified(from: path)
        var teams = fresh.allowedTeamIDs
        if teams.isEmpty, let selfTeam = PeerAuthenticator.currentProcessTeamID() {
            teams.insert(selfTeam)
        }
        stateLock.lock()
        activePolicy = fresh
        allowedTeamIDs = teams
        // Revoke active sessions whose allowed apps are no longer permitted by the reloaded policy.
        sessions = sessions.filter { _, session in
            session.allowedApps.isSubset(of: fresh.allowedBundleIDs)
        }
        stateLock.unlock()
        audit.record([
            "event": .string("policy_reloaded"),
            "allowed_apps_count": .int(Int64(fresh.allowedBundleIDs.count)),
        ])
        return fresh
    }

    // Human-only allowlist mutations invoked exclusively from the Menu Bar UI (never exposed over RPC).
    @discardableResult
    public func addAllowedApp(
        bundleID: String,
        executableName: String? = nil,
        policyPath: String
    ) throws -> DaemonPolicy {
        let norm = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !norm.isEmpty,
            !norm.contains("\""),
            !norm.contains(","),
            !norm.contains("\n"),
            !norm.contains("\r")
        else {
            throw SecurityError.targetVerificationFailed("invalid bundle identifier")
        }
        if HardDenyList.isHardDenied(bundleID: norm, executableName: executableName) {
            throw SecurityError.appHardDenied(norm)
        }
        var updated = try DaemonPolicy.loadVerified(from: policyPath)
        updated.allowedBundleIDs.insert(norm)
        try DaemonPolicy.saveVerified(updated, to: policyPath)
        return try reloadPolicy(from: policyPath)
    }

    @discardableResult
    public func removeAllowedApp(bundleID: String, policyPath: String) throws -> DaemonPolicy {
        let norm = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var updated = try DaemonPolicy.loadVerified(from: policyPath)
        updated.allowedBundleIDs.remove(norm)
        try DaemonPolicy.saveVerified(updated, to: policyPath)
        return try reloadPolicy(from: policyPath)
    }

    private func currentPolicy() -> DaemonPolicy {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activePolicy
    }

    private func currentAuthConfig() -> (teams: Set<String>, cdHashes: Set<String>) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (allowedTeamIDs, activePolicy.pinnedClientCDHashes)
    }

    public var socketPath: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return boundSocketPath
    }

    public func start() throws {
        let parentDir = URL(fileURLWithPath: config.socketDir).deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: parentDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var fd: Int32 = -1
        var pathBuf = [CChar](repeating: 0, count: 256)
        let err = unsafe pathBuf.withUnsafeMutableBufferPointer { buf -> Int32 in
            unsafe cua_bind_unix_socket(
                config.socketDir,
                config.socketName,
                16,
                &fd,
                buf.baseAddress,
                buf.count
            )
        }
        guard err == 0, fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        let pathStr = unsafe pathBuf.withUnsafeBufferPointer { buf -> String in
            guard let base = buf.baseAddress else { return "" }
            return unsafe String(cString: base)
        }
        stateLock.lock()
        listenFD = fd
        boundSocketPath = pathStr
        running = true
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop()
        }
    }

    public func stop() {
        stateLock.lock()
        let fd = listenFD
        let path = boundSocketPath
        running = false
        listenFD = -1
        sessions.removeAll()
        stateLock.unlock()

        if fd >= 0 {
            close(fd)
        }
        if !path.isEmpty {
            try? FileManager.default.removeItem(atPath: path)
        }
    }

    @discardableResult
    public func engageKillSwitch(reason: String) -> Int {
        stateLock.lock()
        killed = true
        let revoked = sessions.count
        sessions.removeAll()
        stateLock.unlock()
        audit.record([
            "event": .string("kill_switch"),
            "reason": .string(reason),
            "revoked_sessions": .int(Int64(revoked)),
        ])
        return revoked
    }

    public func resetKillSwitch() {
        stateLock.lock()
        killed = false
        stateLock.unlock()
    }

    private func acceptLoop() {
        while true {
            stateLock.lock()
            let fd = listenFD
            let active = running
            stateLock.unlock()
            guard active, fd >= 0 else { return }

            var clientFD: Int32 = -1
            let err = unsafe cua_accept_client(fd, 5000, &clientFD)
            if err != 0 || clientFD < 0 {
                if err == EBADF || err == EINVAL { return }
                continue
            }

            if clientSemaphore.wait(timeout: .now() + 0.05) != .success {
                close(clientFD)
                continue
            }

            let acceptedFD = clientFD
            controlQueue.async { [weak self] in
                defer {
                    close(acceptedFD)
                    self?.clientSemaphore.signal()
                }
                self?.serveClient(fd: acceptedFD)
            }
        }
    }

    private func authenticatePeer(fd: Int32) -> PeerIdentity? {
        #if DEBUG
            if !config.requirePeerAuth {
                return PeerIdentity(
                    pid: ProcessInfo.processInfo.processIdentifier,
                    euid: getuid(),
                    signingIdentifier: "debug-test-peer",
                    teamIdentifier: nil,
                    cdHashHex: "",
                    codeSigningFlags: 0
                )
            }
        #endif
        do {
            let auth = currentAuthConfig()
            return try PeerAuthenticator.verifyPeer(
                socketFD: fd,
                allowedTeamIDs: auth.teams,
                pinnedCDHashes: auth.cdHashes
            )
        } catch let err as SecurityError {
            audit.record([
                "event": .string("peer_rejected"),
                "code": .string(err.code),
                "message": .string(err.message),
            ])
            return nil
        } catch {
            audit.record([
                "event": .string("peer_rejected"),
                "code": .string("peer_error"),
                "message": .string(String(describing: error)),
            ])
            return nil
        }
    }

    private func serveClient(fd: Int32) {
        guard let peer = authenticatePeer(fd: fd) else { return }

        var readBuffer = [UInt8](repeating: 0, count: 16 * 1024)
        let decoder = JSONDecoder()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]

        while true {
            let keepGoing = autoreleasepool { () -> Bool in
                let frame: Data
                do {
                    frame = try FrameCodec.readFrame(fd: fd, buffer: &readBuffer)
                } catch {
                    return false
                }

                let req: RpcRequest
                do {
                    req = try decoder.decode(RpcRequest.self, from: frame)
                } catch {
                    let errResp = RpcResponse.failure(
                        id: 0, code: "invalid_json", message: "Malformed request")
                    if let out = try? encoder.encode(errResp) {
                        try? FrameCodec.writeFrame(fd: fd, payload: out)
                    }
                    return false
                }

                let resp = dispatch(request: req, peer: peer)
                if let out = try? encoder.encode(resp) {
                    do {
                        try FrameCodec.writeFrame(fd: fd, payload: out)
                    } catch {
                        return false
                    }
                }
                return true
            }
            if !keepGoing { return }
        }
    }

    private func dispatch(request: RpcRequest, peer: PeerIdentity) -> RpcResponse {
        guard request.v == protocolVersion else {
            return .failure(
                id: request.id, code: "unsupported_version",
                message: "Expected protocol v\(protocolVersion)")
        }

        // Fast-lane control plane: never touches axQueue or axSemaphore.
        switch request.method {
        case "daemon.status":
            return handleStatus(id: request.id)
        case "daemon.kill":
            let revoked = engageKillSwitch(reason: "rpc_by_\(peer.signingIdentifier)")
            return .success(
                id: request.id,
                result: [
                    "killed": .bool(true),
                    "revoked_sessions": .int(Int64(revoked)),
                ])
        case "session.create":
            return handleSessionCreate(request: request, peer: peer)
        case "session.revoke":
            return handleSessionRevoke(request: request)
        default:
            break
        }

        // Data/automation plane runs on bounded AX worker pool with hard timeout.
        let axTimeout = currentPolicy().axTimeoutSeconds
        guard axSemaphore.wait(timeout: .now() + axTimeout) == .success else {
            return .failure(
                id: request.id, code: "daemon_busy", message: "AX worker pool saturated")
        }
        defer { axSemaphore.signal() }

        let box = LockedBox<RpcResponse>()
        let done = DispatchSemaphore(value: 0)
        axQueue.async {
            box.set(self.handleAutomation(request: request, peer: peer))
            done.signal()
        }

        let waitBudget = max(axTimeout + 0.4, 2.0)
        if done.wait(timeout: .now() + waitBudget) != .success {
            return .failure(
                id: request.id,
                code: "ax_timeout",
                message: "Operation timed out after \(waitBudget)s"
            )
        }
        return box.get()
            ?? .failure(id: request.id, code: "internal_error", message: "Missing worker response")
    }

    private func handleStatus(id: UInt64) -> RpcResponse {
        stateLock.lock()
        let isKilled = killed
        let count = sessions.count
        let allowedCount = activePolicy.allowedBundleIDs.count
        stateLock.unlock()
        let elapsed = startedAt.duration(to: ContinuousClock.now)
        let uptimeMs =
            Int64(elapsed.components.seconds) * 1000 + elapsed.components.attoseconds
            / 1_000_000_000_000_000
        return .success(
            id: id,
            result: [
                "version": .string(config.version),
                "pid": .int(Int64(ProcessInfo.processInfo.processIdentifier)),
                "tcc_accessibility": .bool(AXIsProcessTrusted()),
                "tcc_screen_recording": .bool(CGPreflightScreenCaptureAccess()),
                "secure_input_active": .bool(cua_is_secure_event_input_enabled()),
                "killed": .bool(isKilled),
                "active_sessions": .int(Int64(count)),
                "allowed_apps_count": .int(Int64(allowedCount)),
                "uptime_ms": .int(uptimeMs),
            ])
    }

    private func handleSessionCreate(request: RpcRequest, peer: PeerIdentity) -> RpcResponse {
        stateLock.lock()
        let isKilled = killed
        let policy = activePolicy
        stateLock.unlock()
        if isKilled {
            return .failure(
                id: request.id, code: SecurityError.killSwitchEngaged.code,
                message: SecurityError.killSwitchEngaged.message)
        }

        let params = request.params ?? [:]
        let requestedApps = (params["allow_apps"]?.arrayValue ?? []).compactMap(\.stringValue)
        guard !requestedApps.isEmpty else {
            return .failure(
                id: request.id, code: "invalid_params",
                message: "allow_apps must be a non-empty array")
        }

        var granted: Set<String> = []
        for raw in requestedApps {
            let bid = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if HardDenyList.isHardDenied(bundleID: bid, executableName: bid) {
                return .failure(
                    id: request.id, code: "app_hard_denied", message: "App '\(bid)' is hard-denied")
            }
            guard policy.allowedBundleIDs.contains(bid) else {
                return .failure(
                    id: request.id, code: "app_not_allowlisted",
                    message: "App '\(bid)' is not in policy.toml")
            }
            granted.insert(bid)
        }

        let ttl = min(params["ttl_seconds"]?.intValue ?? 600, policy.maxSessionTTLSeconds)
        let maxActions = min(
            params["max_actions"]?.intValue ?? 100, policy.maxActionsPerSession)
        var randomBytes = [UInt8](repeating: 0, count: 16)
        _ = unsafe randomBytes.withUnsafeMutableBytes { buf in
            unsafe SecRandomCopyBytes(kSecRandomDefault, buf.count, buf.baseAddress!)
        }
        let sessionID = "ses_" + hexEncode(randomBytes)
        let expiresAt = Date().addingTimeInterval(TimeInterval(max(10, ttl)))
        let session = SessionState(
            id: sessionID,
            peer: peer,
            allowedApps: granted,
            expiresAt: expiresAt,
            maxActions: max(1, maxActions)
        )

        stateLock.lock()
        if sessions.count >= 8,
            let oldest = sessions.values.min(by: { $0.expiresAt < $1.expiresAt })
        {
            sessions.removeValue(forKey: oldest.id)
        }
        sessions[sessionID] = session
        stateLock.unlock()

        audit.record([
            "event": .string("session_create"),
            "session_id": .string(sessionID),
            "peer_pid": .int(Int64(peer.pid)),
            "peer_signing_id": .string(peer.signingIdentifier),
            "allowed_apps": .array(granted.sorted().map(JsonValue.string)),
        ])

        return .success(
            id: request.id,
            result: [
                "session_id": .string(sessionID),
                "allowed_apps": .array(granted.sorted().map(JsonValue.string)),
                "expires_at_ms": .int(Int64(expiresAt.timeIntervalSince1970 * 1000)),
                "max_actions": .int(Int64(session.maxActions)),
            ])
    }

    private func handleSessionRevoke(request: RpcRequest) -> RpcResponse {
        guard let sid = request.sessionId else {
            return .failure(id: request.id, code: "session_invalid", message: "session_id required")
        }
        stateLock.lock()
        let removed = sessions.removeValue(forKey: sid) != nil
        stateLock.unlock()
        return .success(id: request.id, result: ["revoked": .bool(removed)])
    }

    private func validateSession(
        sessionID: String?,
        peer: PeerIdentity,
        isMutation: Bool
    ) throws -> SessionState {
        stateLock.lock()
        defer { stateLock.unlock() }
        if killed { throw SecurityError.killSwitchEngaged }
        guard let sessionID, let session = sessions[sessionID] else {
            throw SecurityError.sessionInvalid
        }
        if Date() >= session.expiresAt {
            sessions.removeValue(forKey: sessionID)
            throw SecurityError.sessionInvalid
        }
        if session.peer.signingIdentifier != peer.signingIdentifier
            || session.peer.cdHashHex != peer.cdHashHex
        {
            throw SecurityError.sessionInvalid
        }
        if isMutation {
            if session.actionCount >= session.maxActions {
                throw SecurityError.rateLimitExceeded
            }
            let cutoff = Date().addingTimeInterval(-60)
            session.recentActionTimestamps.removeAll { $0 < cutoff }
            if session.recentActionTimestamps.count >= activePolicy.maxActionsPerMinute {
                throw SecurityError.rateLimitExceeded
            }
            session.actionCount += 1
            session.recentActionTimestamps.append(Date())
        }
        return session
    }

    private func handleAutomation(request: RpcRequest, peer: PeerIdentity) -> RpcResponse {
        let isMutation = request.method.hasPrefix("input.") || request.method == "app.focus"
        let params = request.params ?? [:]
        do {
            let session = try validateSession(
                sessionID: request.sessionId,
                peer: peer,
                isMutation: isMutation
            )

            switch request.method {
            case "apps.list":
                let apps: [JsonValue] = NSWorkspace.shared.runningApplications
                    .filter { !$0.isTerminated }
                    .compactMap { app -> JsonValue? in
                        guard let bid = app.bundleIdentifier?.lowercased(),
                            !HardDenyList.isHardDenied(bundleID: bid, pid: app.processIdentifier),
                            session.allowedApps.contains(bid)
                        else { return nil }
                        return .object([
                            "name": .string(app.localizedName ?? bid),
                            "bundle_id": .string(bid),
                            "pid": .int(Int64(app.processIdentifier)),
                            "frontmost": .bool(app.isActive),
                        ])
                    }
                return .success(id: request.id, result: ["apps": .array(apps)])

            case "app.focus":
                let query = params["app"]?.stringValue ?? ""
                let target = try TargetProcessVerifier.resolveAndVerify(
                    query: query,
                    policy: currentPolicy(),
                    sessionAllowedApps: session.allowedApps
                )
                let outcome = try AXEngine.focusApp(
                    target: target,
                    validateGuard: { try self.assertLiveGuards(sessionID: session.id) }
                )
                audit.record([
                    "event": .string("focus_app"),
                    "session_id": .string(session.id),
                    "peer_pid": .int(Int64(peer.pid)),
                    "bundle_id": .string(target.bundleID),
                    "activated": .bool(outcome.activated),
                    "raised_window": .bool(outcome.raisedWindow),
                ])
                return .success(
                    id: request.id,
                    result: [
                        "app": .string(target.name),
                        "bundle_id": .string(target.bundleID),
                        "pid": .int(Int64(target.pid)),
                        "activated": .bool(outcome.activated),
                        "raised_window": .bool(outcome.raisedWindow),
                        "detail": .string(outcome.detail),
                    ])

            case "windows.list":
                let query = params["app"]?.stringValue ?? ""
                let target = try TargetProcessVerifier.resolveAndVerify(
                    query: query,
                    policy: currentPolicy(),
                    sessionAllowedApps: session.allowedApps
                )
                let windows = AXEngine.listWindows(for: target.pid).map(\.jsonValue)
                return .success(id: request.id, result: ["windows": .array(windows)])

            case "snapshot.capture":
                return try handleSnapshot(
                    request: request, params: params, session: session, peer: peer)

            case "input.click":
                return try handleClick(
                    request: request, params: params, session: session, peer: peer)

            case "input.set_value":
                return try handleSetValue(
                    request: request, params: params, session: session, peer: peer)

            case "input.type_text":
                let query = params["app"]?.stringValue ?? ""
                let target = try TargetProcessVerifier.resolveAndVerify(
                    query: query,
                    policy: currentPolicy(),
                    sessionAllowedApps: session.allowedApps
                )
                guard let text = params["text"]?.stringValue else {
                    return .failure(
                        id: request.id, code: "invalid_params", message: "text is required")
                }
                let outcome = try AXEngine.performTypeText(
                    target: target,
                    text: text,
                    validateGuard: { try self.assertLiveGuards(sessionID: session.id) }
                )
                audit.record([
                    "event": .string("type_text"),
                    "session_id": .string(session.id),
                    "peer_pid": .int(Int64(peer.pid)),
                    "bundle_id": .string(target.bundleID),
                    "char_count": .int(Int64(text.count)),
                    "delivery_status": .string(outcome.deliveryStatus),
                ])
                return .success(
                    id: request.id,
                    result: [
                        "delivery_status": .string(outcome.deliveryStatus),
                        "detail": .string(outcome.detail),
                    ])

            case "input.press_key":
                let query = params["app"]?.stringValue ?? ""
                let target = try TargetProcessVerifier.resolveAndVerify(
                    query: query,
                    policy: currentPolicy(),
                    sessionAllowedApps: session.allowedApps
                )
                guard let key = params["key"]?.stringValue else {
                    return .failure(
                        id: request.id, code: "invalid_params", message: "key is required")
                }
                let outcome = try AXEngine.performPressKey(
                    target: target,
                    key: key,
                    validateGuard: { try self.assertLiveGuards(sessionID: session.id) }
                )
                audit.record([
                    "event": .string("press_key"),
                    "session_id": .string(session.id),
                    "peer_pid": .int(Int64(peer.pid)),
                    "bundle_id": .string(target.bundleID),
                    "key": .string(
                        key.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()),
                    "delivery_status": .string(outcome.deliveryStatus),
                ])
                return .success(
                    id: request.id,
                    result: [
                        "delivery_status": .string(outcome.deliveryStatus),
                        "detail": .string(outcome.detail),
                    ])

            case "input.scroll":
                let query = params["app"]?.stringValue ?? ""
                let target = try TargetProcessVerifier.resolveAndVerify(
                    query: query,
                    policy: currentPolicy(),
                    sessionAllowedApps: session.allowedApps
                )
                guard let elementIndex = params["element_index"]?.intValue,
                    let direction = params["direction"]?.stringValue
                else {
                    return .failure(
                        id: request.id, code: "invalid_params",
                        message: "element_index and direction are required")
                }
                stateLock.lock()
                let snapshot = session.snapshotsByApp[target.bundleID]
                stateLock.unlock()
                guard let snapshot else {
                    return .failure(
                        id: request.id, code: "no_snapshot",
                        message: "Capture a snapshot for \(target.bundleID) first")
                }
                let explicitFP = params["fingerprint"]?.objectValue.flatMap(
                    ElementFingerprint.from(json:))
                let pages = params["pages"]?.doubleValue ?? 1.0
                let outcome = try AXEngine.performScroll(
                    snapshot: snapshot,
                    elementIndex: elementIndex,
                    explicitFingerprint: explicitFP,
                    direction: direction,
                    pages: pages,
                    validateGuard: { try self.assertLiveGuards(sessionID: session.id) }
                )
                audit.record([
                    "event": .string("scroll"),
                    "session_id": .string(session.id),
                    "peer_pid": .int(Int64(peer.pid)),
                    "bundle_id": .string(target.bundleID),
                    "element_index": .int(Int64(elementIndex)),
                    "direction": .string(direction.lowercased()),
                    "pages": .double(pages),
                    "delivery_status": .string(outcome.deliveryStatus),
                ])
                return .success(
                    id: request.id,
                    result: [
                        "delivery_status": .string(outcome.deliveryStatus),
                        "detail": .string(outcome.detail),
                    ])

            case "wait.for":
                return try handleWaitFor(request: request, params: params, session: session)

            default:
                return .failure(
                    id: request.id, code: "unsupported_method",
                    message: "Unknown method \(request.method)")
            }
        } catch let err as SecurityError {
            audit.record([
                "event": .string("denied"),
                "method": .string(request.method),
                "code": .string(err.code),
                "peer_pid": .int(Int64(peer.pid)),
            ])
            return .failure(id: request.id, code: err.code, message: err.message)
        } catch let err as AXEngineError {
            return .failure(id: request.id, code: err.code, message: err.message)
        } catch {
            return .failure(
                id: request.id, code: "internal_error", message: String(describing: error))
        }
    }

    private func handleSnapshot(
        request: RpcRequest,
        params: [String: JsonValue],
        session: SessionState,
        peer: PeerIdentity
    ) throws -> RpcResponse {
        let query = params["app"]?.stringValue ?? ""
        let policy = currentPolicy()
        let target = try TargetProcessVerifier.resolveAndVerify(
            query: query,
            policy: policy,
            sessionAllowedApps: session.allowedApps
        )
        let requestedWin = params["window_id"]?.intValue.map { CGWindowID($0) }
        let treeMode = params["tree_mode"]?.stringValue ?? "interactive"
        let screenshotMode = params["screenshot"]?.stringValue ?? "none"
        let maxNodes = min(max(1, params["max_nodes"]?.intValue ?? 512), 1200)
        let maxDepth = min(max(1, params["max_depth"]?.intValue ?? 32), 64)
        let maxDim = min(
            max(256, params["max_dimension"]?.intValue ?? policy.maxScreenshotDimension),
            2048)

        stateLock.lock()
        let prevHashes = session.lastNodeHashesByApp[target.bundleID]
        stateLock.unlock()

        let snapshot = try AXEngine.captureSnapshot(
            target: target,
            requestedWindowId: requestedWin,
            treeMode: treeMode,
            maxNodes: maxNodes,
            maxDepth: maxDepth,
            policy: policy,
            previousHashes: prevHashes
        )

        var screenshot: EncodedScreenshot?
        if screenshotMode == "inline" || screenshotMode == "file" {
            screenshot = try runAsyncSync {
                try await self.screenshotter.capture(
                    windowID: snapshot.windowId,
                    expectedPID: target.pid,
                    windowBounds: snapshot.windowBounds,
                    secureFieldRects: snapshot.secureFieldRects,
                    maxDimension: maxDim,
                    jpegQuality: policy.jpegQuality
                )
            }
        }

        stateLock.lock()
        session.storeSnapshot(snapshot)
        stateLock.unlock()

        var out: [String: JsonValue] = [
            "snapshot_id": .string(snapshot.snapshotId),
            "app": .string(target.name),
            "bundle_id": .string(target.bundleID),
            "pid": .int(Int64(target.pid)),
            "window_id": .int(Int64(snapshot.windowId)),
            "window_title": .string(snapshot.windowTitle),
            "window_on_screen": .bool(snapshot.windowOnScreen),
            "window_bounds": .array([
                .double(snapshot.windowBounds.origin.x),
                .double(snapshot.windowBounds.origin.y),
                .double(snapshot.windowBounds.size.width),
                .double(snapshot.windowBounds.size.height),
            ]),
            "tree_hash": .string(String(snapshot.treeHash, radix: 16)),
            "changed_only": .bool(treeMode == "diff"),
            "elements": .array(snapshot.elements.map(\.summary.jsonValue)),
            "ax_ipc_calls": .int(Int64(snapshot.axIpcCalls)),
            "capture_ms": .double(snapshot.captureMs),
        ]

        if let screenshot {
            out["screenshot_mime"] = .string(screenshot.mimeType)
            out["screenshot_bytes"] = .int(Int64(screenshot.data.count))
            out["screenshot_size"] = .array([
                .int(Int64(screenshot.width)), .int(Int64(screenshot.height)),
            ])
            if screenshotMode == "inline" {
                out["screenshot_base64"] = .string(screenshot.data.base64EncodedString())
            } else if screenshotMode == "file" {
                let fileURL = URL(fileURLWithPath: config.socketDir)
                    .appendingPathComponent("\(snapshot.snapshotId).jpg")
                FileManager.default.createFile(
                    atPath: fileURL.path,
                    contents: screenshot.data,
                    attributes: [.posixPermissions: 0o600]
                )
                out["screenshot_path"] = .string(fileURL.path)
            }
        }

        audit.record([
            "event": .string("snapshot"),
            "session_id": .string(session.id),
            "peer_pid": .int(Int64(peer.pid)),
            "bundle_id": .string(target.bundleID),
            "window_id": .int(Int64(snapshot.windowId)),
            "elements": .int(Int64(snapshot.elements.count)),
            "ax_ipc_calls": .int(Int64(snapshot.axIpcCalls)),
        ])

        return .success(id: request.id, result: out)
    }

    private func handleClick(
        request: RpcRequest,
        params: [String: JsonValue],
        session: SessionState,
        peer: PeerIdentity
    ) throws -> RpcResponse {
        let query = params["app"]?.stringValue ?? ""
        let target = try TargetProcessVerifier.resolveAndVerify(
            query: query,
            policy: currentPolicy(),
            sessionAllowedApps: session.allowedApps
        )
        guard let elementIndex = params["element_index"]?.intValue else {
            return .failure(
                id: request.id, code: "invalid_params",
                message: "element_index is required (coordinate clicks disabled)")
        }
        stateLock.lock()
        let snapshot = session.snapshotsByApp[target.bundleID]
        stateLock.unlock()
        guard let snapshot else {
            return .failure(
                id: request.id, code: "no_snapshot",
                message: "Capture a snapshot for \(target.bundleID) first")
        }
        let explicitFP = params["fingerprint"]?.objectValue.flatMap(ElementFingerprint.from(json:))
        let clickCount = params["click_count"]?.intValue ?? 1
        let button = params["button"]?.stringValue ?? "left"

        let outcome = try AXEngine.performClick(
            snapshot: snapshot,
            elementIndex: elementIndex,
            explicitFingerprint: explicitFP,
            clickCount: clickCount,
            button: button,
            validateGuard: { try self.assertLiveGuards(sessionID: session.id) }
        )

        audit.record([
            "event": .string("click"),
            "session_id": .string(session.id),
            "peer_pid": .int(Int64(peer.pid)),
            "bundle_id": .string(target.bundleID),
            "element_index": .int(Int64(elementIndex)),
            "delivery_status": .string(outcome.deliveryStatus),
        ])

        return .success(
            id: request.id,
            result: [
                "delivery_status": .string(outcome.deliveryStatus),
                "detail": .string(outcome.detail),
            ])
    }

    private func handleSetValue(
        request: RpcRequest,
        params: [String: JsonValue],
        session: SessionState,
        peer: PeerIdentity
    ) throws -> RpcResponse {
        let query = params["app"]?.stringValue ?? ""
        let target = try TargetProcessVerifier.resolveAndVerify(
            query: query,
            policy: currentPolicy(),
            sessionAllowedApps: session.allowedApps
        )
        guard let elementIndex = params["element_index"]?.intValue,
            let value = params["value"]?.stringValue
        else {
            return .failure(
                id: request.id, code: "invalid_params",
                message: "element_index and value are required")
        }
        stateLock.lock()
        let snapshot = session.snapshotsByApp[target.bundleID]
        stateLock.unlock()
        guard let snapshot else {
            return .failure(
                id: request.id, code: "no_snapshot",
                message: "Capture a snapshot for \(target.bundleID) first")
        }
        let explicitFP = params["fingerprint"]?.objectValue.flatMap(ElementFingerprint.from(json:))

        let outcome = try AXEngine.performSetValue(
            snapshot: snapshot,
            elementIndex: elementIndex,
            explicitFingerprint: explicitFP,
            value: value,
            validateGuard: { try self.assertLiveGuards(sessionID: session.id) }
        )

        audit.record([
            "event": .string("set_value"),
            "session_id": .string(session.id),
            "peer_pid": .int(Int64(peer.pid)),
            "bundle_id": .string(target.bundleID),
            "element_index": .int(Int64(elementIndex)),
            "delivery_status": .string(outcome.deliveryStatus),
        ])

        return .success(
            id: request.id,
            result: [
                "delivery_status": .string(outcome.deliveryStatus),
                "detail": .string(outcome.detail),
            ])
    }

    private func handleWaitFor(
        request: RpcRequest,
        params: [String: JsonValue],
        session: SessionState
    ) throws -> RpcResponse {
        let query = params["app"]?.stringValue ?? ""
        let target = try TargetProcessVerifier.resolveAndVerify(
            query: query,
            policy: currentPolicy(),
            sessionAllowedApps: session.allowedApps
        )
        let role = params["role"]?.stringValue
        let identifier = params["identifier"]?.stringValue
        let titleContains = params["title_contains"]?.stringValue?.lowercased()
        let timeoutMs = min(max(50, params["timeout_ms"]?.intValue ?? 3000), 10_000)

        let clock = ContinuousClock()
        let start = clock.now
        let deadline = start.advanced(by: .milliseconds(timeoutMs))
        while clock.now < deadline {
            try assertLiveGuards(sessionID: session.id)
            let snap = try AXEngine.captureSnapshot(
                target: target,
                requestedWindowId: nil,
                treeMode: "interactive",
                maxNodes: 256,
                maxDepth: 32,
                policy: currentPolicy()
            )
            if let hit = snap.elements.first(where: { el in
                if let role, el.summary.role != role { return false }
                if let identifier, el.summary.identifier != identifier { return false }
                if let titleContains,
                    !(el.summary.title?.lowercased().contains(titleContains) ?? false)
                {
                    return false
                }
                return true
            }) {
                stateLock.lock()
                session.storeSnapshot(snap)
                stateLock.unlock()
                let elapsed = start.duration(to: clock.now)
                let ms =
                    Double(elapsed.components.seconds) * 1000.0 + Double(
                        elapsed.components.attoseconds) / 1e15
                return .success(
                    id: request.id,
                    result: [
                        "matched": .bool(true),
                        "elapsed_ms": .double((ms * 100).rounded() / 100),
                        "element": hit.summary.jsonValue,
                    ])
            }
            Thread.sleep(forTimeInterval: 0.08)
        }
        return .success(
            id: request.id,
            result: [
                "matched": .bool(false),
                "elapsed_ms": .double(Double(timeoutMs)),
            ])
    }

    private func assertLiveGuards(sessionID: String) throws {
        if cua_is_secure_event_input_enabled() {
            throw SecurityError.secureInputActive
        }
        stateLock.lock()
        defer { stateLock.unlock() }
        if killed { throw SecurityError.killSwitchEngaged }
        guard let session = sessions[sessionID], Date() < session.expiresAt else {
            throw SecurityError.sessionInvalid
        }
    }
}

private final class LockedBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }

    func get() -> T? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private final class AsyncBox<T: Sendable>: @unchecked Sendable {
    var result: Result<T, Error>?
}

private func runAsyncSync<T: Sendable>(_ op: @escaping @Sendable () async throws -> T) throws -> T {
    let sem = DispatchSemaphore(value: 0)
    let box = AsyncBox<T>()
    Task.detached {
        do {
            box.result = .success(try await op())
        } catch {
            box.result = .failure(error)
        }
        sem.signal()
    }
    sem.wait()
    guard let res = box.result else {
        throw AXEngineError.actionFailed("Async capture returned no result")
    }
    return try res.get()
}
