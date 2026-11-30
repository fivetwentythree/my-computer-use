import CuaPeerAuthC
import Foundation

public let protocolVersion = 1
public let maxFrameBytes = 4 * 1024 * 1024

public enum JsonValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JsonValue])
    case object([String: JsonValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let a = try? container.decode([JsonValue].self) {
            self = .array(a)
        } else if let o = try? container.decode([String: JsonValue].self) {
            self = .object(o)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let b): try container.encode(b)
        case .int(let i): try container.encode(i)
        case .double(let d): try container.encode(d)
        case .string(let s): try container.encode(s)
        case .array(let a): try container.encode(a)
        case .object(let o): try container.encode(o)
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var intValue: Int? {
        switch self {
        case .int(let i): return Int(exactly: i)
        case .double(let d) where d.isFinite && d.rounded(.towardZero) == d: return Int(exactly: d)
        default: return nil
        }
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let d): return d
        case .int(let i): return Double(i)
        default: return nil
        }
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public var arrayValue: [JsonValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var objectValue: [String: JsonValue]? {
        if case .object(let o) = self { return o }
        return nil
    }
}

public struct RpcRequest: Codable, Equatable, Sendable {
    public let v: Int
    public let id: UInt64
    public let method: String
    public let sessionId: String?
    public let params: [String: JsonValue]?

    enum CodingKeys: String, CodingKey {
        case v, id, method
        case sessionId = "session_id"
        case params
    }

    public init(
        v: Int = protocolVersion,
        id: UInt64,
        method: String,
        sessionId: String? = nil,
        params: [String: JsonValue]? = nil
    ) {
        self.v = v
        self.id = id
        self.method = method
        self.sessionId = sessionId
        self.params = params
    }
}

public struct RpcError: Codable, Equatable, Sendable {
    public let code: String
    public let message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public struct RpcResponse: Codable, Equatable, Sendable {
    public let v: Int
    public let id: UInt64
    public let ok: Bool
    public let result: [String: JsonValue]?
    public let error: RpcError?

    public init(
        v: Int = protocolVersion,
        id: UInt64,
        ok: Bool,
        result: [String: JsonValue]? = nil,
        error: RpcError? = nil
    ) {
        self.v = v
        self.id = id
        self.ok = ok
        self.result = result
        self.error = error
    }

    public static func success(id: UInt64, result: [String: JsonValue]) -> RpcResponse {
        RpcResponse(v: protocolVersion, id: id, ok: true, result: result, error: nil)
    }

    public static func failure(id: UInt64, code: String, message: String) -> RpcResponse {
        RpcResponse(
            v: protocolVersion,
            id: id,
            ok: false,
            result: nil,
            error: RpcError(code: code, message: message)
        )
    }
}

public struct ElementFingerprint: Codable, Equatable, Sendable {
    public let role: String
    public let subrole: String?
    public let identifier: String?
    public let title: String?
    public let windowId: UInt32
    public let frame: [Double]

    enum CodingKeys: String, CodingKey {
        case role, subrole, identifier, title
        case windowId = "window_id"
        case frame
    }

    public init(
        role: String,
        subrole: String?,
        identifier: String?,
        title: String?,
        windowId: UInt32,
        frame: [Double]
    ) {
        self.role = role
        self.subrole = subrole
        self.identifier = identifier
        self.title = title
        self.windowId = windowId
        self.frame = frame
    }

    public var jsonValue: JsonValue {
        .object([
            "role": .string(role),
            "subrole": subrole.map(JsonValue.string) ?? .null,
            "identifier": identifier.map(JsonValue.string) ?? .null,
            "title": title.map(JsonValue.string) ?? .null,
            "window_id": .int(Int64(windowId)),
            "frame": .array(frame.map(JsonValue.double)),
        ])
    }

    public static func from(json: [String: JsonValue]) -> ElementFingerprint? {
        guard let role = json["role"]?.stringValue,
            let winId = json["window_id"]?.intValue, winId >= 0,
            let frameArr = json["frame"]?.arrayValue, frameArr.count == 4
        else { return nil }
        let nums = frameArr.compactMap(\.doubleValue)
        guard nums.count == 4, nums.allSatisfy(\.isFinite) else { return nil }
        return ElementFingerprint(
            role: role,
            subrole: json["subrole"]?.stringValue,
            identifier: json["identifier"]?.stringValue,
            title: json["title"]?.stringValue,
            windowId: UInt32(winId),
            frame: nums
        )
    }
}

public struct ElementSummary: Codable, Equatable, Sendable {
    public let index: Int
    public let role: String
    public let subrole: String?
    public let identifier: String?
    public let title: String?
    public let value: String?
    public let enabled: Bool
    public let focused: Bool
    public let actions: [String]
    public let frame: [Double]
    public let fingerprint: ElementFingerprint

    public init(
        index: Int,
        role: String,
        subrole: String?,
        identifier: String?,
        title: String?,
        value: String?,
        enabled: Bool,
        focused: Bool,
        actions: [String],
        frame: [Double],
        fingerprint: ElementFingerprint
    ) {
        self.index = index
        self.role = role
        self.subrole = subrole
        self.identifier = identifier
        self.title = title
        self.value = value
        self.enabled = enabled
        self.focused = focused
        self.actions = actions
        self.frame = frame
        self.fingerprint = fingerprint
    }

    public var jsonValue: JsonValue {
        .object([
            "index": .int(Int64(index)),
            "role": .string(role),
            "subrole": subrole.map(JsonValue.string) ?? .null,
            "identifier": identifier.map(JsonValue.string) ?? .null,
            "title": title.map(JsonValue.string) ?? .null,
            "value": value.map(JsonValue.string) ?? .null,
            "enabled": .bool(enabled),
            "focused": .bool(focused),
            "actions": .array(actions.map(JsonValue.string)),
            "frame": .array(frame.map(JsonValue.double)),
            "fingerprint": fingerprint.jsonValue,
        ])
    }
}

public enum FrameError: Error, Equatable, Sendable {
    case emptyFrame
    case frameTooLarge(Int)
    case ioFailed(Int32)
}

public enum FrameCodec {
    public static func encodeFrame(_ payload: Data) throws -> [UInt8] {
        guard !payload.isEmpty else { throw FrameError.emptyFrame }
        guard payload.count <= maxFrameBytes else { throw FrameError.frameTooLarge(payload.count) }
        var buf = [UInt8]()
        buf.reserveCapacity(4 + payload.count)
        let len = UInt32(payload.count)
        buf.append(UInt8((len >> 24) & 0xFF))
        buf.append(UInt8((len >> 16) & 0xFF))
        buf.append(UInt8((len >> 8) & 0xFF))
        buf.append(UInt8(len & 0xFF))
        buf.append(contentsOf: payload)
        return buf
    }

    public static func decodeLength(header: [UInt8]) throws -> Int {
        guard header.count == 4 else { throw FrameError.emptyFrame }
        let len =
            (UInt32(header[0]) << 24)
            | (UInt32(header[1]) << 16)
            | (UInt32(header[2]) << 8)
            | UInt32(header[3])
        if len == 0 { throw FrameError.emptyFrame }
        if Int(len) > maxFrameBytes { throw FrameError.frameTooLarge(Int(len)) }
        return Int(len)
    }

    public static func readFrame(fd: Int32, buffer: inout [UInt8]) throws -> Data {
        var header = [UInt8](repeating: 0, count: 4)
        let hdrErr = unsafe header.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return EINVAL }
            return unsafe cua_read_exact(fd, base, 4)
        }
        guard hdrErr == 0 else { throw FrameError.ioFailed(hdrErr) }
        let length = try decodeLength(header: header)
        if buffer.count < length {
            buffer = [UInt8](repeating: 0, count: length)
        }
        let bodyErr = unsafe buffer.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return EINVAL }
            return unsafe cua_read_exact(fd, base, length)
        }
        guard bodyErr == 0 else { throw FrameError.ioFailed(bodyErr) }
        return Data(buffer[0..<length])
    }

    public static func writeFrame(fd: Int32, payload: Data) throws {
        let framed = try encodeFrame(payload)
        let err = unsafe framed.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return EINVAL }
            return unsafe cua_write_all(fd, base, raw.count)
        }
        guard err == 0 else { throw FrameError.ioFailed(err) }
    }
}

public func hexEncode(_ bytes: some Sequence<UInt8>) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}
