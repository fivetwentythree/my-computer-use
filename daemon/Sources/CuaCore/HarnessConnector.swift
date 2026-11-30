import CuaPeerAuthC
import Darwin
import Foundation

public enum HarnessFormat: String, Sendable, Equatable {
    case mcpServersJSON
    case openCodeJSON
    case codexTOML
}

public struct HarnessTarget: Sendable, Equatable {
    public let id: String
    public let name: String
    public let configPath: String
    public let format: HarnessFormat
    public let detected: Bool
    public let connected: Bool

    public init(
        id: String,
        name: String,
        configPath: String,
        format: HarnessFormat,
        detected: Bool,
        connected: Bool
    ) {
        self.id = id
        self.name = name
        self.configPath = configPath
        self.format = format
        self.detected = detected
        self.connected = connected
    }
}

public enum HarnessError: Error, Equatable, Sendable {
    case invalidJSON(path: String)
    case symlinkNotAllowed(path: String)
    case ioError(path: String, errnoValue: Int32)

    public var message: String {
        switch self {
        case .invalidJSON(let path):
            return "Existing config \(path) is not valid JSON (left untouched)."
        case .symlinkNotAllowed(let path):
            return "Refused to overwrite symlink at \(path)."
        case .ioError(let path, let err):
            return "Failed to update \(path) (errno \(err))."
        }
    }
}

public enum HarnessConnector {
    public static let serverKey = "my-computer-use"

    public static func discover(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> [HarnessTarget] {
        let fm = FileManager.default
        var targets: [HarnessTarget] = []

        func appendTarget(
            id: String,
            name: String,
            configURL: URL,
            detectURLs: [URL],
            format: HarnessFormat
        ) {
            let detected = detectURLs.contains { fm.fileExists(atPath: $0.path) }
            let connected = isConnected(configPath: configURL.path, format: format)
            targets.append(
                HarnessTarget(
                    id: id,
                    name: name,
                    configPath: configURL.path,
                    format: format,
                    detected: detected || connected,
                    connected: connected
                )
            )
        }

        // 1. Codex (CLI & T3 Code Codex threads)
        let codexDir = homeDirectory.appendingPathComponent(".codex", isDirectory: true)
        let codexConfig = codexDir.appendingPathComponent("config.toml")
        appendTarget(
            id: "codex",
            name: "Codex (T3 Code & CLI)",
            configURL: codexConfig,
            detectURLs: [codexConfig, codexDir],
            format: .codexTOML
        )

        // 2. Antigravity inside T3 Code (dynamic profile discovery)
        let t3AgRoot = homeDirectory.appendingPathComponent(
            ".t3/userdata/providers/antigravity", isDirectory: true)
        if let children = try? fm.contentsOfDirectory(
            at: t3AgRoot,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) {
            let profileConfigs =
                children
                .map { $0.appendingPathComponent("config", isDirectory: true) }
                .filter { fm.fileExists(atPath: $0.path) }
                .sorted { $0.path < $1.path }
            for (idx, cfgDir) in profileConfigs.enumerated() {
                let id = idx == 0 ? "t3-antigravity" : "t3-antigravity-\(idx + 1)"
                let name =
                    profileConfigs.count == 1
                    ? "Antigravity (T3 Code)"
                    : "Antigravity (T3 Code #\(idx + 1))"
                appendTarget(
                    id: id,
                    name: name,
                    configURL: cfgDir.appendingPathComponent("mcp_config.json"),
                    detectURLs: [cfgDir],
                    format: .mcpServersJSON
                )
            }
        }

        // 3. Antigravity (Standalone)
        let agDir = homeDirectory.appendingPathComponent(".gemini/config", isDirectory: true)
        let agConfig = agDir.appendingPathComponent("mcp_config.json")
        appendTarget(
            id: "antigravity",
            name: "Antigravity",
            configURL: agConfig,
            detectURLs: [agConfig, agDir],
            format: .mcpServersJSON
        )

        // 4. Claude Code (CLI & T3 Code Claude threads)
        let claudeConfig = homeDirectory.appendingPathComponent(".claude.json")
        let claudeDir = homeDirectory.appendingPathComponent(".claude", isDirectory: true)
        appendTarget(
            id: "claude-code",
            name: "Claude Code (T3 Code & CLI)",
            configURL: claudeConfig,
            detectURLs: [claudeConfig, claudeDir],
            format: .mcpServersJSON
        )

        // 5. Claude Desktop
        let claudeDesktopDir = homeDirectory.appendingPathComponent(
            "Library/Application Support/Claude", isDirectory: true)
        let claudeDesktopConfig = claudeDesktopDir.appendingPathComponent(
            "claude_desktop_config.json")
        appendTarget(
            id: "claude-desktop",
            name: "Claude Desktop",
            configURL: claudeDesktopConfig,
            detectURLs: [claudeDesktopConfig, claudeDesktopDir],
            format: .mcpServersJSON
        )

        // 6. Cursor
        let cursorDir = homeDirectory.appendingPathComponent(".cursor", isDirectory: true)
        let cursorConfig = cursorDir.appendingPathComponent("mcp.json")
        appendTarget(
            id: "cursor",
            name: "Cursor",
            configURL: cursorConfig,
            detectURLs: [cursorConfig, cursorDir],
            format: .mcpServersJSON
        )

        // 7. OpenCode (CLI & T3 Code OpenCode threads)
        let opencodeDir = homeDirectory.appendingPathComponent(
            ".config/opencode", isDirectory: true)
        let opencodeConfig = opencodeDir.appendingPathComponent("opencode.json")
        appendTarget(
            id: "opencode",
            name: "OpenCode (T3 Code & CLI)",
            configURL: opencodeConfig,
            detectURLs: [opencodeConfig, opencodeDir],
            format: .openCodeJSON
        )

        return targets
    }

    public static func isConnected(configPath: String, format: HarnessFormat) -> Bool {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: configPath)), !data.isEmpty
        else { return false }
        switch format {
        case .codexTOML:
            guard let text = String(data: data, encoding: .utf8) else { return false }
            return text.split(whereSeparator: \.isNewline).contains { raw in
                isCodexServerHeader(String(raw))
            }
        case .mcpServersJSON:
            guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                let servers = obj["mcpServers"] as? [String: Any]
            else { return false }
            return servers[serverKey] != nil
        case .openCodeJSON:
            guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                let servers = obj["mcp"] as? [String: Any]
            else { return false }
            return servers[serverKey] != nil
        }
    }

    public static func connect(target: HarnessTarget, cuaCommand: String) throws {
        try updateConfig(
            path: target.configPath, format: target.format, cuaCommand: cuaCommand)
    }

    public static func disconnect(target: HarnessTarget) throws {
        try updateConfig(path: target.configPath, format: target.format, cuaCommand: nil)
    }

    public static func genericMCPSnippet(cuaCommand: String) -> String {
        let escaped = escapeTOMLString(cuaCommand)
        return """
            {
              "mcpServers": {
                "\(serverKey)": {
                  "command": "\(escaped)",
                  "args": ["mcp"]
                }
              }
            }
            """
    }

    private static func updateConfig(
        path: String,
        format: HarnessFormat,
        cuaCommand: String?
    ) throws {
        let existingData: Data
        if FileManager.default.fileExists(atPath: path) {
            existingData = try Data(contentsOf: URL(fileURLWithPath: path))
        } else {
            existingData = Data()
        }

        let updatedData: Data
        switch format {
        case .codexTOML:
            let existingText = String(data: existingData, encoding: .utf8) ?? ""
            let updatedText = patchCodexTOML(existing: existingText, cuaCommand: cuaCommand)
            updatedData = Data(updatedText.utf8)
        case .mcpServersJSON, .openCodeJSON:
            updatedData = try patchJSON(
                existingData: existingData,
                path: path,
                format: format,
                cuaCommand: cuaCommand
            )
        }

        try writeAtomically(data: updatedData, to: path)
    }

    private static func patchJSON(
        existingData: Data,
        path: String,
        format: HarnessFormat,
        cuaCommand: String?
    ) throws -> Data {
        var root: [String: Any]
        let trimmed =
            String(data: existingData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty {
            root = [:]
        } else {
            let parsed = try? JSONSerialization.jsonObject(with: existingData) as? [String: Any]
            guard let parsed else {
                throw HarnessError.invalidJSON(path: path)
            }
            root = parsed
        }

        let containerKey = (format == .openCodeJSON) ? "mcp" : "mcpServers"
        var servers = root[containerKey] as? [String: Any] ?? [:]

        if let cmd = cuaCommand {
            if format == .openCodeJSON {
                servers[serverKey] = [
                    "type": "local",
                    "command": [cmd, "mcp"],
                ]
            } else {
                servers[serverKey] = [
                    "command": cmd,
                    "args": ["mcp"],
                ]
            }
            root[containerKey] = servers
        } else {
            servers.removeValue(forKey: serverKey)
            if servers.isEmpty {
                root.removeValue(forKey: containerKey)
            } else {
                root[containerKey] = servers
            }
        }

        var out = try JSONSerialization.data(
            withJSONObject: root,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
        out.append(0x0A)
        return out
    }

    private static func isCodexServerHeader(_ line: String) -> Bool {
        let stripped =
            line.split(separator: "#", maxSplits: 1).first?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard stripped.hasPrefix("["), stripped.hasSuffix("]") else { return false }
        let inner = String(stripped.dropFirst().dropLast())
            .trimmingCharacters(in: .whitespaces)
        return inner == "mcp_servers.\(serverKey)"
            || inner == "mcp_servers.\"\(serverKey)\""
            || inner == "mcp_servers.'\(serverKey)'"
            || inner.hasPrefix("mcp_servers.\(serverKey).")
            || inner.hasPrefix("mcp_servers.\"\(serverKey)\".")
            || inner.hasPrefix("mcp_servers.'\(serverKey)'.")
    }

    private static func isAnyTOMLHeader(_ line: String) -> Bool {
        let stripped =
            line.split(separator: "#", maxSplits: 1).first?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return stripped.hasPrefix("[") && stripped.hasSuffix("]")
    }

    private static func escapeTOMLString(_ raw: String) -> String {
        raw.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    private static func patchCodexTOML(existing: String, cuaCommand: String?) -> String {
        var lines = existing.components(separatedBy: "\n")
        if lines.last == "" {
            lines.removeLast()
        }

        var output: [String] = []
        var skipping = false
        var inserted = false

        let replacementBlock: [String] =
            cuaCommand.map { cmd in
                [
                    "[mcp_servers.\(serverKey)]",
                    "command = \"\(escapeTOMLString(cmd))\"",
                    "args = [\"mcp\"]",
                ]
            } ?? []

        for line in lines {
            if isCodexServerHeader(line) {
                if !inserted, !replacementBlock.isEmpty {
                    output.append(contentsOf: replacementBlock)
                    inserted = true
                }
                skipping = true
                continue
            }
            if skipping {
                if isAnyTOMLHeader(line) {
                    skipping = false
                    if !output.isEmpty, output.last != "" {
                        output.append("")
                    }
                    output.append(line)
                }
                continue
            }
            output.append(line)
        }

        if !inserted, !replacementBlock.isEmpty {
            while output.last == "" {
                output.removeLast()
            }
            if !output.isEmpty {
                output.append("")
            }
            output.append(contentsOf: replacementBlock)
        }

        while output.last == "" {
            output.removeLast()
        }
        if output.isEmpty {
            return ""
        }
        return output.joined(separator: "\n") + "\n"
    }

    private static func writeAtomically(data: Data, to path: String) throws {
        var st = stat()
        var mode: mode_t = 0o600
        if unsafe lstat(path, &st) == 0 {
            if (st.st_mode & S_IFMT) == S_IFLNK {
                throw HarnessError.symlinkNotAllowed(path: path)
            }
            let existingMode = st.st_mode & 0o777
            if existingMode != 0 {
                mode = existingMode
            }
        } else if errno != ENOENT {
            throw HarnessError.ioError(path: path, errnoValue: errno)
        }

        let targetURL = URL(fileURLWithPath: path)
        let parent = targetURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: parent,
            withIntermediateDirectories: true
        )

        let tmpPath = parent.appendingPathComponent(".mcu-harness.tmp.\(UUID().uuidString)").path
        let fd = unsafe open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        if fd < 0 {
            throw HarnessError.ioError(path: tmpPath, errnoValue: errno)
        }

        let writeErr: Int32 = unsafe data.withUnsafeBytes { raw -> Int32 in
            guard raw.count > 0 else { return 0 }
            guard let base = raw.baseAddress else { return EIO }
            return unsafe cua_write_all(fd, base, raw.count)
        }
        if writeErr != 0 {
            close(fd)
            _ = unsafe unlink(tmpPath)
            throw HarnessError.ioError(path: tmpPath, errnoValue: writeErr)
        }
        if fchmod(fd, mode) != 0 || fsync(fd) != 0 {
            let err = errno
            close(fd)
            _ = unsafe unlink(tmpPath)
            throw HarnessError.ioError(path: tmpPath, errnoValue: err)
        }
        close(fd)

        if unsafe rename(tmpPath, path) != 0 {
            let err = errno
            _ = unsafe unlink(tmpPath)
            throw HarnessError.ioError(path: path, errnoValue: err)
        }
    }
}
