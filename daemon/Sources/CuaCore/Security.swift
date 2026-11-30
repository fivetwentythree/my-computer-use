import AppKit
import CuaPeerAuthC
import Darwin
import Foundation
import LightweightCodeRequirements
import Security

public struct DaemonPolicy: Equatable, Sendable {
    public var allowedBundleIDs: Set<String>
    public var allowedTeamIDs: Set<String>
    public var pinnedClientCDHashes: Set<String>
    public var allowCoordinateClicks: Bool
    public var maxSessionTTLSeconds: Int
    public var maxActionsPerSession: Int
    public var maxActionsPerMinute: Int
    public var axTimeoutSeconds: Double
    public var maxScreenshotDimension: Int
    public var jpegQuality: Double
    public var redactSecrets: Bool

    public static let strictDefault = DaemonPolicy(
        allowedBundleIDs: [],
        allowedTeamIDs: [],
        pinnedClientCDHashes: [],
        allowCoordinateClicks: false,
        maxSessionTTLSeconds: 1800,
        maxActionsPerSession: 200,
        maxActionsPerMinute: 60,
        axTimeoutSeconds: 1.5,
        maxScreenshotDimension: 1024,
        jpegQuality: 0.78,
        redactSecrets: true
    )

    public init(
        allowedBundleIDs: Set<String> = [],
        allowedTeamIDs: Set<String> = [],
        pinnedClientCDHashes: Set<String> = [],
        allowCoordinateClicks: Bool = false,
        maxSessionTTLSeconds: Int = 1800,
        maxActionsPerSession: Int = 200,
        maxActionsPerMinute: Int = 60,
        axTimeoutSeconds: Double = 1.5,
        maxScreenshotDimension: Int = 1024,
        jpegQuality: Double = 0.78,
        redactSecrets: Bool = true
    ) {
        self.allowedBundleIDs = Set(allowedBundleIDs.map { $0.lowercased() })
        self.allowedTeamIDs = allowedTeamIDs
        self.pinnedClientCDHashes = Set(pinnedClientCDHashes.map { $0.lowercased() })
        self.allowCoordinateClicks = allowCoordinateClicks
        self.maxSessionTTLSeconds = max(10, maxSessionTTLSeconds)
        self.maxActionsPerSession = max(1, maxActionsPerSession)
        self.maxActionsPerMinute = max(1, maxActionsPerMinute)
        self.axTimeoutSeconds = min(max(0.2, axTimeoutSeconds), 5.0)
        self.maxScreenshotDimension = min(max(256, maxScreenshotDimension), 2048)
        self.jpegQuality = min(max(0.3, jpegQuality), 0.95)
        self.redactSecrets = redactSecrets
    }

    public static func defaultPolicyPath() -> String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/my-cua/policy.toml")
            .path
    }

    public static let defaultTemplate = """
        # MyComputerUse policy (owner-only 0600; default-deny).
        # Add bundle IDs you explicitly trust an AI agent to automate, e.g.:
        # allowed_bundle_ids = ["dev.mycomputeruse.fixture", "com.apple.TextEdit"]
        allowed_bundle_ids = []
        allowed_team_ids = []
        pinned_client_cdhashes = []
        allow_coordinate_clicks = false
        max_session_ttl_seconds = 1800
        max_actions_per_session = 200
        max_actions_per_minute = 60
        ax_timeout_seconds = 1.5
        max_screenshot_dimension = 1024
        jpeg_quality = 0.78
        redact_secrets = true
        """

    @discardableResult
    public static func ensureDefaultPolicyFile(at path: String) throws -> Bool {
        if FileManager.default.fileExists(atPath: path) {
            return false
        }
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: parent,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let fd = unsafe open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if fd < 0 {
            if errno == EEXIST { return false }
            throw SecurityError.policyFileInsecure(path: path, errnoValue: errno)
        }
        defer { close(fd) }
        let bytes = Array((defaultTemplate + "\n").utf8)
        let written = unsafe bytes.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return unsafe write(fd, base, raw.count)
        }
        guard written == bytes.count else {
            throw SecurityError.policyFileInsecure(path: path, errnoValue: errno)
        }
        return true
    }

    public func renderTOML() -> String {
        let lines: [String] = [
            "# MyComputerUse policy (owner-only 0600; default-deny).",
            "# Manage via MyComputerUse menu bar (\"Allowed Apps\") or edit manually + \"Reload Policy\".",
            "allowed_bundle_ids = \(Self.formatStringArray(allowedBundleIDs))",
            "allowed_team_ids = \(Self.formatStringArray(allowedTeamIDs))",
            "pinned_client_cdhashes = \(Self.formatStringArray(pinnedClientCDHashes))",
            "allow_coordinate_clicks = \(allowCoordinateClicks ? "true" : "false")",
            "max_session_ttl_seconds = \(maxSessionTTLSeconds)",
            "max_actions_per_session = \(maxActionsPerSession)",
            "max_actions_per_minute = \(maxActionsPerMinute)",
            "ax_timeout_seconds = \(axTimeoutSeconds)",
            "max_screenshot_dimension = \(maxScreenshotDimension)",
            "jpeg_quality = \(jpegQuality)",
            "redact_secrets = \(redactSecrets ? "true" : "false")",
        ]
        return lines.joined(separator: "\n") + "\n"
    }

    public static func saveVerified(_ policy: DaemonPolicy, to path: String) throws {
        let check = unsafe cua_verify_policy_file_mode(path, getuid())
        if check != 0 && check != ENOENT {
            throw SecurityError.policyFileInsecure(path: path, errnoValue: check)
        }
        let targetURL = URL(fileURLWithPath: path)
        let parent = targetURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: parent,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let tmpPath = parent.appendingPathComponent(".policy.tmp.\(UUID().uuidString)").path
        let fd = unsafe open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if fd < 0 {
            throw SecurityError.policyFileInsecure(path: tmpPath, errnoValue: errno)
        }

        let bytes = Array(policy.renderTOML().utf8)
        let writeErr: Int32 = unsafe bytes.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return EIO }
            return unsafe cua_write_all(fd, base, raw.count)
        }
        if writeErr != 0 {
            close(fd)
            _ = unsafe unlink(tmpPath)
            throw SecurityError.policyFileInsecure(path: tmpPath, errnoValue: writeErr)
        }
        if fchmod(fd, 0o600) != 0 || fsync(fd) != 0 {
            let err = errno
            close(fd)
            _ = unsafe unlink(tmpPath)
            throw SecurityError.policyFileInsecure(path: tmpPath, errnoValue: err)
        }
        close(fd)

        if unsafe rename(tmpPath, path) != 0 {
            let err = errno
            _ = unsafe unlink(tmpPath)
            throw SecurityError.policyFileInsecure(path: path, errnoValue: err)
        }
        let verifyAfter = unsafe cua_verify_policy_file_mode(path, getuid())
        guard verifyAfter == 0 else {
            throw SecurityError.policyFileInsecure(path: path, errnoValue: verifyAfter)
        }
    }

    private static func formatStringArray(_ values: Set<String>) -> String {
        let items = values.sorted().compactMap { raw -> String? in
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                !trimmed.contains("\""),
                !trimmed.contains(","),
                !trimmed.contains("\n"),
                !trimmed.contains("\r")
            else { return nil }
            return "\"\(trimmed)\""
        }
        return "[\(items.joined(separator: ", "))]"
    }

    public static func loadVerified(from path: String) throws -> DaemonPolicy {
        guard FileManager.default.fileExists(atPath: path) else {
            return .strictDefault
        }
        let check = unsafe cua_verify_policy_file_mode(path, getuid())
        guard check == 0 else {
            throw SecurityError.policyFileInsecure(path: path, errnoValue: check)
        }
        let text = try String(contentsOfFile: path, encoding: .utf8)
        return parse(toml: text)
    }

    public static func parse(toml: String) -> DaemonPolicy {
        var p = DaemonPolicy.strictDefault
        for rawLine in toml.split(whereSeparator: \.isNewline) {
            let line =
                rawLine.split(separator: "#", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !line.isEmpty, let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            let val = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            switch key {
            case "allowed_bundle_ids":
                p.allowedBundleIDs = Set(parseStringArray(val).map { $0.lowercased() })
            case "allowed_team_ids":
                p.allowedTeamIDs = Set(parseStringArray(val))
            case "pinned_client_cdhashes":
                p.pinnedClientCDHashes = Set(parseStringArray(val).map { $0.lowercased() })
            case "allow_coordinate_clicks":
                p.allowCoordinateClicks = (val == "true")
            case "max_session_ttl_seconds":
                if let n = Int(val), n >= 10 { p.maxSessionTTLSeconds = n }
            case "max_actions_per_session":
                if let n = Int(val), n >= 1 { p.maxActionsPerSession = n }
            case "max_actions_per_minute":
                if let n = Int(val), n >= 1 { p.maxActionsPerMinute = n }
            case "ax_timeout_seconds":
                if let d = Double(val), d.isFinite { p.axTimeoutSeconds = min(max(0.2, d), 5.0) }
            case "max_screenshot_dimension":
                if let n = Int(val) { p.maxScreenshotDimension = min(max(256, n), 2048) }
            case "jpeg_quality":
                if let d = Double(val), d.isFinite { p.jpegQuality = min(max(0.3, d), 0.95) }
            case "redact_secrets":
                p.redactSecrets = (val != "false")
            default:
                break
            }
        }
        return p
    }

    private static func parseStringArray(_ raw: String) -> [String] {
        guard raw.hasPrefix("["), raw.hasSuffix("]") else { return [] }
        let inner = raw.dropFirst().dropLast()
        var items: [String] = []
        for part in inner.split(separator: ",") {
            let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("\""), trimmed.hasSuffix("\""), trimmed.count >= 2 {
                items.append(String(trimmed.dropFirst().dropLast()))
            }
        }
        return items
    }
}

public enum SecurityError: Error, Equatable, Sendable {
    case policyFileInsecure(path: String, errnoValue: Int32)
    case peerTokenUnavailable(Int32)
    case peerUidMismatch(expected: UInt32, actual: UInt32)
    case peerUnsignedOrInvalid(OSStatus)
    case peerMissingHardenedRuntime
    case peerHasInjectionEntitlement(String)
    case peerUntrustedTeam(String?)
    case peerUntrustedCDHash(String)
    case peerLightweightRequirementFailed
    case appHardDenied(String)
    case appNotAllowlisted(String)
    case secureInputActive
    case killSwitchEngaged
    case sessionInvalid
    case rateLimitExceeded
    case targetVerificationFailed(String)

    public var code: String {
        switch self {
        case .policyFileInsecure: return "policy_insecure"
        case .peerTokenUnavailable, .peerUidMismatch, .peerUnsignedOrInvalid,
            .peerMissingHardenedRuntime, .peerHasInjectionEntitlement,
            .peerUntrustedTeam, .peerUntrustedCDHash, .peerLightweightRequirementFailed:
            return "peer_rejected"
        case .appHardDenied: return "app_hard_denied"
        case .appNotAllowlisted: return "app_not_allowlisted"
        case .secureInputActive: return "secure_input_active"
        case .killSwitchEngaged: return "kill_switch_engaged"
        case .sessionInvalid: return "session_invalid"
        case .rateLimitExceeded: return "rate_limit_exceeded"
        case .targetVerificationFailed: return "target_verification_failed"
        }
    }

    public var message: String {
        switch self {
        case .policyFileInsecure(let path, let err):
            return "Policy file \(path) must be regular, owned by user, mode 0600 (errno \(err))"
        case .peerTokenUnavailable(let err):
            return "Failed to extract peer audit token (errno \(err))"
        case .peerUidMismatch(let expected, let actual):
            return "Peer UID \(actual) does not match daemon UID \(expected)"
        case .peerUnsignedOrInvalid(let status):
            return "Peer code signature invalid or missing (OSStatus \(status))"
        case .peerMissingHardenedRuntime:
            return "Peer lacks Hardened Runtime (CS_RUNTIME)"
        case .peerHasInjectionEntitlement(let ent):
            return "Peer carries disallowed injection entitlement: \(ent)"
        case .peerUntrustedTeam(let team):
            return "Peer Team ID '\(team ?? "none")' is not trusted"
        case .peerUntrustedCDHash(let hash):
            return "Peer CDHash '\(hash)' is not pinned"
        case .peerLightweightRequirementFailed:
            return "Peer failed LightweightCodeRequirements dynamic validation"
        case .appHardDenied(let target):
            return "Target '\(target)' is permanently blocked by immutable hard-deny policy"
        case .appNotAllowlisted(let target):
            return "Target '\(target)' is not in the active session or policy allowlist"
        case .secureInputActive:
            return "Refused: macOS Secure Event Input is active"
        case .killSwitchEngaged:
            return "Refused: hardware kill switch is engaged"
        case .sessionInvalid:
            return "Session is missing, expired, or revoked"
        case .rateLimitExceeded:
            return "Session action budget or rate limit exceeded"
        case .targetVerificationFailed(let reason):
            return "Target verification failed: \(reason)"
        }
    }
}

public enum HardDenyList {
    private static let exactBundleIDs: Set<String> = [
        "com.apple.passwords",
        "com.apple.keychainaccess",
        "com.apple.systempreferences",
        "com.apple.securityagent",
        "com.apple.localauthentication.uiagent",
        "com.apple.coreauthentication.ui",
        "com.apple.installer",
        "com.1password.1password",
        "com.1password.safari",
        "com.bitwarden.desktop",
        "com.dashlane.dashlanephonefinal",
        "com.lastpass.lastpass",
        "com.nordsec.nordpass",
        "me.proton.pass.electron",
        "me.proton.pass.catalyst",
        "org.keepassxc.keepassxc",
        "in.sinew.enpass-desktop",
    ]

    private static let bundlePrefixes: [String] = [
        "com.1password.",
        "com.agilebits.",
        "com.bitwarden.",
        "com.dashlane.",
        "com.lastpass.",
        "org.keepassxc.",
        "me.proton.pass.",
        "in.sinew.enpass",
    ]

    private static let executableNames: Set<String> = [
        "1password", "bitwarden", "keepassxc", "dashlane", "lastpass",
        "nordpass", "proton pass", "enpass", "passwords", "keychain access",
        "system settings", "securityagent",
    ]

    public static func isHardDenied(
        bundleID: String?,
        executableName: String? = nil,
        pid: pid_t? = nil,
        selfPID: pid_t = ProcessInfo.processInfo.processIdentifier,
        selfBundleID: String? = Bundle.main.bundleIdentifier
    ) -> Bool {
        if let pid, pid == selfPID { return true }
        if let bundleID {
            let norm = bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if let selfBundleID, norm == selfBundleID.lowercased() { return true }
            if exactBundleIDs.contains(norm) { return true }
            if bundlePrefixes.contains(where: { norm.hasPrefix($0) }) { return true }
        }
        if let executableName {
            let normExec = executableName.trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            if executableNames.contains(normExec) { return true }
        }
        return false
    }
}

public struct PeerIdentity: Equatable, Sendable {
    public let pid: Int32
    public let euid: UInt32
    public let signingIdentifier: String
    public let teamIdentifier: String?
    public let cdHashHex: String
    public let codeSigningFlags: UInt32
}

public enum PeerAuthenticator {
    private static let csRuntimeFlag: UInt32 = 0x0001_0000
    private static let dangerousEntitlements: [String] = [
        "com.apple.security.get-task-allow",
        "get-task-allow",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.allow-unsigned-executable-memory",
    ]

    public static func currentProcessTeamID() -> String? {
        var selfCode: SecCode?
        guard unsafe SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard unsafe SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess,
            let staticCode
        else { return nil }
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard unsafe SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess,
            let dict = info as? [String: Any]
        else { return nil }
        return dict[kSecCodeInfoTeamIdentifier as String] as? String
    }

    public static func verifyPeer(
        socketFD: Int32,
        allowedTeamIDs: Set<String>,
        pinnedCDHashes: Set<String>
    ) throws -> PeerIdentity {
        var rawToken = cua_peer_token_t()
        let copyErr = unsafe cua_copy_peer_audit_token(socketFD, &rawToken)
        guard copyErr == 0, rawToken.pid > 0 else {
            throw SecurityError.peerTokenUnavailable(copyErr)
        }
        let expectedUID = getuid()
        guard rawToken.euid == expectedUID else {
            throw SecurityError.peerUidMismatch(expected: expectedUID, actual: rawToken.euid)
        }

        let tokenData = unsafe withUnsafeBytes(of: rawToken.audit_token) { unsafe Data($0) }
        var guest: SecCode?
        let attrs = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
        let guestStatus = unsafe SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest)
        guard guestStatus == errSecSuccess, let guest else {
            throw SecurityError.peerUnsignedOrInvalid(guestStatus)
        }

        let validityStatus = SecCodeCheckValidity(guest, [], nil)
        guard validityStatus == errSecSuccess else {
            throw SecurityError.peerUnsignedOrInvalid(validityStatus)
        }

        var staticCode: SecStaticCode?
        let staticStatus = unsafe SecCodeCopyStaticCode(guest, [], &staticCode)
        guard staticStatus == errSecSuccess, let staticCode else {
            throw SecurityError.peerUnsignedOrInvalid(staticStatus)
        }

        var infoCF: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        let infoStatus = unsafe SecCodeCopySigningInformation(staticCode, infoFlags, &infoCF)
        guard infoStatus == errSecSuccess,
            let info = infoCF as? [String: Any],
            let signingID = info[kSecCodeInfoIdentifier as String] as? String,
            let cdHash = info[kSecCodeInfoUnique as String] as? Data
        else {
            throw SecurityError.peerUnsignedOrInvalid(infoStatus)
        }

        let csFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        guard (csFlags & csRuntimeFlag) != 0 else {
            throw SecurityError.peerMissingHardenedRuntime
        }

        let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        for key in dangerousEntitlements {
            if (entitlements[key] as? NSNumber)?.boolValue == true {
                throw SecurityError.peerHasInjectionEntitlement(key)
            }
        }

        let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
        if !allowedTeamIDs.isEmpty {
            guard let teamID, allowedTeamIDs.contains(teamID) else {
                throw SecurityError.peerUntrustedTeam(teamID)
            }
        }

        let cdHashHex = hexEncode(cdHash)
        if !pinnedCDHashes.isEmpty {
            guard pinnedCDHashes.contains(cdHashHex) else {
                throw SecurityError.peerUntrustedCDHash(cdHashHex)
            }
        }

        if #available(macOS 14.4, *) {
            guard let task = SecTaskCreateWithAuditToken(nil, rawToken.audit_token) else {
                throw SecurityError.peerLightweightRequirementFailed
            }
            let requirement = try ProcessCodeRequirement.allOf {
                CodeDirectoryHash(cdHash)
                SigningIdentifier(signingID)
                ProcessCodeSigningFlags.isSuperset(of: [.isDynamicallyValid, .isSigned])
            }
            let valid = try SecTaskValidateForRequirement(task: task, requirement: requirement)
            guard valid else {
                throw SecurityError.peerLightweightRequirementFailed
            }
        }

        let recheck = SecCodeCheckValidity(guest, [], nil)
        guard recheck == errSecSuccess else {
            throw SecurityError.peerUnsignedOrInvalid(recheck)
        }

        return PeerIdentity(
            pid: rawToken.pid,
            euid: rawToken.euid,
            signingIdentifier: signingID,
            teamIdentifier: teamID,
            cdHashHex: cdHashHex,
            codeSigningFlags: csFlags
        )
    }
}

public struct VerifiedTargetApp: Sendable {
    public let pid: pid_t
    public let bundleID: String
    public let name: String
    public let signingIdentifier: String?
    public let cdHashHex: String?
}

public enum TargetProcessVerifier {
    public static func resolveAndVerify(
        query: String,
        policy: DaemonPolicy,
        sessionAllowedApps: Set<String>
    ) throws -> VerifiedTargetApp {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw SecurityError.targetVerificationFailed("empty app identifier")
        }
        if HardDenyList.isHardDenied(bundleID: trimmed, executableName: trimmed) {
            throw SecurityError.appHardDenied(trimmed)
        }

        let running = NSWorkspace.shared.runningApplications.filter { !$0.isTerminated }
        let matched = running.first { app in
            if let bid = app.bundleIdentifier, bid.caseInsensitiveCompare(trimmed) == .orderedSame {
                return true
            }
            if let name = app.localizedName, name.caseInsensitiveCompare(trimmed) == .orderedSame {
                return true
            }
            return false
        }
        guard let app = matched else {
            throw SecurityError.targetVerificationFailed("running app not found: \(trimmed)")
        }

        let pid = app.processIdentifier
        let bundleID = (app.bundleIdentifier ?? "").lowercased()
        let execName = app.executableURL?.deletingPathExtension().lastPathComponent
        if HardDenyList.isHardDenied(
            bundleID: bundleID,
            executableName: execName ?? app.localizedName,
            pid: pid
        ) {
            throw SecurityError.appHardDenied(bundleID.isEmpty ? trimmed : bundleID)
        }

        guard !bundleID.isEmpty,
            policy.allowedBundleIDs.contains(bundleID),
            sessionAllowedApps.contains(bundleID)
        else {
            throw SecurityError.appNotAllowlisted(bundleID.isEmpty ? trimmed : bundleID)
        }

        var guest: SecCode?
        let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        var signingID: String?
        var cdHashHex: String?
        if unsafe SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess,
            let guest
        {
            var staticCode: SecStaticCode?
            if unsafe SecCodeCopyStaticCode(guest, [], &staticCode) == errSecSuccess,
                let staticCode
            {
                var infoCF: CFDictionary?
                let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
                if unsafe SecCodeCopySigningInformation(staticCode, flags, &infoCF)
                    == errSecSuccess,
                    let info = infoCF as? [String: Any]
                {
                    signingID = info[kSecCodeInfoIdentifier as String] as? String
                    if let hash = info[kSecCodeInfoUnique as String] as? Data {
                        cdHashHex = hexEncode(hash)
                    }
                }
            }
        }

        return VerifiedTargetApp(
            pid: pid,
            bundleID: bundleID,
            name: app.localizedName ?? bundleID,
            signingIdentifier: signingID,
            cdHashHex: cdHashHex
        )
    }

    public static func verifyWindowOwnership(windowID: CGWindowID, expectedPID: pid_t) -> Bool {
        guard
            let list = CGWindowListCopyWindowInfo([.optionIncludingWindow], windowID)
                as? [[String: Any]]
        else { return false }
        return list.contains { info in
            guard let num = info[kCGWindowNumber as String] as? NSNumber,
                num.uint32Value == windowID,
                let owner = info[kCGWindowOwnerPID as String] as? NSNumber,
                owner.int32Value == expectedPID
            else { return false }
            return true
        }
    }
}

public enum SecretScrubber {
    private static let entries: [(trigger: String, regex: NSRegularExpression)] = {
        let raw: [(String, String)] = [
            (
                "PRIVATE KEY",
                #"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----"#
            ),
            ("sk-", #"\bsk-[A-Za-z0-9_-]{20,}\b"#),
            ("gh", #"\bgh[pousr]_[A-Za-z0-9]{20,}\b"#),
            ("AKIA", #"\bAKIA[0-9A-Z]{16}\b"#),
            ("Bearer", #"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b"#),
            ("eyJ", #"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"#),
        ]
        return raw.compactMap { trigger, pattern in
            (try? NSRegularExpression(pattern: pattern)).map { (trigger, $0) }
        }
    }()

    public static func scrub(_ input: String) -> String {
        // Every secret pattern is at least 20 ASCII bytes; skip short UI labels with zero allocations.
        guard input.utf8.count >= 20 else { return input }
        var out = input
        for entry in entries where out.contains(entry.trigger) {
            let range = NSRange(out.startIndex..<out.endIndex, in: out)
            out = entry.regex.stringByReplacingMatches(
                in: out, range: range, withTemplate: "[REDACTED]")
        }
        return out
    }
}

public final class AuditLogger: @unchecked Sendable {
    private let lock = NSLock()
    private let filePath: String
    private var fd: Int32 = -1
    private let isoFormatter = ISO8601DateFormatter()
    private let encoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return enc
    }()

    public init(logDirectory: URL? = nil) {
        let dir =
            logDirectory
            ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/MyComputerUse", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        let name = "audit-\(formatter.string(from: Date())).jsonl"
        self.filePath = dir.appendingPathComponent(name).path
    }

    deinit {
        if fd >= 0 { close(fd) }
    }

    public func record(_ fields: [String: JsonValue]) {
        lock.lock()
        defer { lock.unlock() }
        var entry = fields
        entry["ts"] = .string(isoFormatter.string(from: Date()))
        guard var data = try? encoder.encode(entry) else { return }
        data.append(0x0A)
        if fd < 0 {
            fd = unsafe open(filePath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0o600)
        }
        guard fd >= 0 else { return }
        _ = unsafe data.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return 0 }
            return unsafe write(fd, base, raw.count)
        }
    }
}
