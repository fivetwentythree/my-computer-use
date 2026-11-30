#![forbid(unsafe_code)]

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcRequest {
    pub v: u32,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub params: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcResponse {
    pub v: u32,
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub result: Option<Map<String, Value>>,
    #[serde(default)]
    pub error: Option<RpcError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ElementFingerprint {
    pub role: String,
    #[serde(default)]
    pub subrole: Option<String>,
    #[serde(default)]
    pub identifier: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub window_id: u32,
    pub frame: [f64; 4],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ElementSummary {
    pub index: usize,
    pub role: String,
    #[serde(default)]
    pub subrole: Option<String>,
    #[serde(default)]
    pub identifier: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    pub enabled: bool,
    pub focused: bool,
    pub actions: Vec<String>,
    pub frame: [f64; 4],
    pub fingerprint: ElementFingerprint,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    Empty,
    TooLarge(usize),
    Io(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "empty frame"),
            Self::TooLarge(n) => write!(f, "frame length {n} exceeds limit {MAX_FRAME_BYTES}"),
            Self::Io(msg) => write!(f, "frame I/O error: {msg}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Encode a payload with a 4-byte big-endian length prefix.
///
/// # Errors
/// Returns `FrameError::Empty` if `payload` is empty or `FrameError::TooLarge`
/// if it exceeds `MAX_FRAME_BYTES`.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.is_empty() {
        return Err(FrameError::Empty);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode and validate the 4-byte big-endian frame length header.
///
/// # Errors
/// Returns `FrameError::Empty` on zero length or `FrameError::TooLarge` if > `MAX_FRAME_BYTES`.
pub fn decode_length(header: [u8; 4]) -> Result<usize, FrameError> {
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    Ok(len)
}

/// Read one length-prefixed frame reusing `buf` to minimize allocations.
///
/// # Errors
/// Returns `FrameError` on invalid length header or I/O error.
pub fn read_frame<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> Result<(), FrameError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    let len = decode_length(header)?;
    buf.clear();
    buf.resize(len, 0);
    reader
        .read_exact(buf)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    Ok(())
}

/// Write one length-prefixed frame.
///
/// # Errors
/// Returns `FrameError` if payload violates bounds or write fails.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    let framed = encode_frame(payload)?;
    writer
        .write_all(&framed)
        .map_err(|e| FrameError::Io(e.to_string()))?;
    writer.flush().map_err(|e| FrameError::Io(e.to_string()))?;
    Ok(())
}

#[must_use]
pub fn default_socket_path() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    home.join("Library/Application Support/MyComputerUse/run/daemon.sock")
}

pub struct DaemonClient {
    stream: UnixStream,
    next_id: u64,
    read_buf: Vec<u8>,
}

impl DaemonClient {
    /// Connect to the authenticated `MyComputerUse.app` Unix socket.
    ///
    /// # Errors
    /// Returns an `io::Error` if the socket cannot be opened or timeouts fail.
    pub fn connect(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let timeout = Some(Duration::from_secs(10));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        Ok(Self {
            stream,
            next_id: 1,
            read_buf: Vec::with_capacity(16 * 1024),
        })
    }

    /// Send one v1 RPC request and read its response.
    ///
    /// # Errors
    /// Returns an error string on framing, transport, or JSON codec failure.
    pub fn call(
        &mut self,
        method: &str,
        session_id: Option<&str>,
        params: Option<Map<String, Value>>,
    ) -> Result<RpcResponse, String> {
        let req = RpcRequest {
            v: PROTOCOL_VERSION,
            id: self.next_id,
            method: method.to_owned(),
            session_id: session_id.map(str::to_owned),
            params,
        };
        self.next_id += 1;

        let encoded = serde_json::to_vec(&req).map_err(|e| format!("encode error: {e}"))?;
        write_frame(&mut self.stream, &encoded).map_err(|e| format!("write error: {e}"))?;
        read_frame(&mut self.stream, &mut self.read_buf).map_err(|e| format!("read error: {e}"))?;
        serde_json::from_slice(&self.read_buf).map_err(|e| format!("decode error: {e}"))
    }
}

/// Case-insensitive immutable hard-deny check mirrored in Rust for pre-flight validation.
#[must_use]
pub fn is_hard_denied_bundle_id(bundle_id: &str) -> bool {
    const EXACT: &[&str] = &[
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
    ];
    const PREFIXES: &[&str] = &[
        "com.1password.",
        "com.agilebits.",
        "com.bitwarden.",
        "com.dashlane.",
        "com.lastpass.",
        "org.keepassxc.",
        "me.proton.pass.",
        "in.sinew.enpass",
    ];
    let norm = bundle_id.trim().to_ascii_lowercase();
    EXACT.contains(&norm.as_str()) || PREFIXES.iter().any(|p| norm.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    #[derive(Deserialize)]
    struct Golden {
        protocol_version: u32,
        max_frame_bytes: usize,
        requests: Vec<RpcRequest>,
        responses: Vec<RpcResponse>,
    }

    #[test]
    fn golden_vectors_round_trip() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../protocol/v1/golden_vectors.json");
        let raw = std::fs::read_to_string(&path).expect("read golden_vectors.json");
        let golden: Golden = serde_json::from_str(&raw).expect("parse golden");
        assert_eq!(golden.protocol_version, PROTOCOL_VERSION);
        assert_eq!(golden.max_frame_bytes, MAX_FRAME_BYTES);
        assert_eq!(golden.requests.len(), 4);
        assert_eq!(golden.responses.len(), 2);

        for req in &golden.requests {
            let bytes = serde_json::to_vec(req).expect("serialize req");
            let framed = encode_frame(&bytes).expect("frame req");
            let mut cursor = Cursor::new(framed);
            let mut buf = Vec::new();
            read_frame(&mut cursor, &mut buf).expect("unframe req");
            let decoded: RpcRequest = serde_json::from_slice(&buf).expect("decode req");
            assert_eq!(&decoded, req);
        }
        for resp in &golden.responses {
            let bytes = serde_json::to_vec(resp).expect("serialize resp");
            let decoded: RpcResponse = serde_json::from_slice(&bytes).expect("decode resp");
            assert_eq!(&decoded, resp);
        }
    }

    #[test]
    fn frame_bounds_enforced() {
        assert_eq!(encode_frame(&[]), Err(FrameError::Empty));
        assert_eq!(decode_length([0, 0, 0, 0]), Err(FrameError::Empty));
        let over = u32::try_from(MAX_FRAME_BYTES + 1).expect("fits u32");
        assert_eq!(
            decode_length(over.to_be_bytes()),
            Err(FrameError::TooLarge(MAX_FRAME_BYTES + 1))
        );
    }

    proptest! {
        #[test]
        fn prop_frame_round_trip(payload in proptest::collection::vec(any::<u8>(), 1..4096)) {
            let framed = encode_frame(&payload).unwrap();
            let mut cursor = Cursor::new(framed);
            let mut out = Vec::new();
            read_frame(&mut cursor, &mut out).unwrap();
            prop_assert_eq!(out, payload);
        }

        #[test]
        fn prop_hard_deny_case_insensitive(
            prefix in prop_oneof![
                Just("com.1password."),
                Just("com.bitwarden."),
                Just("com.lastpass."),
                Just("org.keepassxc."),
            ],
            suffix in "[A-Za-z0-9]{1,16}",
            upper_mask in any::<u64>()
        ) {
            let combined = format!("{prefix}{suffix}");
            let mixed: String = combined.chars().enumerate().map(|(i, c)| {
                if (upper_mask >> (i % 64)) & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            }).collect();
            prop_assert!(is_hard_denied_bundle_id(&mixed));
        }

        #[test]
        fn prop_invalid_header_never_panics(header in any::<[u8; 4]>()) {
            let len = u32::from_be_bytes(header) as usize;
            let res = decode_length(header);
            if len == 0 {
                prop_assert_eq!(res, Err(FrameError::Empty));
            } else if len > MAX_FRAME_BYTES {
                prop_assert_eq!(res, Err(FrameError::TooLarge(len)));
            } else {
                prop_assert_eq!(res, Ok(len));
            }
        }
    }
}
