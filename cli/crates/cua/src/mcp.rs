use cua_proto::{DaemonClient, ElementFingerprint, RpcResponse};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, ImageContent, Implementation, ServerCapabilities, ServerConfig,
    TextContent,
};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct CuaMcpServer {
    socket: PathBuf,
    client: Arc<Mutex<Option<DaemonClient>>>,
    default_session: Arc<Mutex<Option<String>>>,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionStartArgs {
    /// Bundle IDs to request (must be permitted by ~/.config/my-cua/policy.toml).
    pub allow_apps: Vec<String>,
    /// Optional session TTL in seconds (capped by daemon policy).
    pub ttl_seconds: Option<u64>,
    /// Optional max mutating actions (capped by daemon policy).
    pub max_actions: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AppArg {
    /// Target app bundle identifier or name.
    pub app: String,
    /// Optional session ID override.
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SnapshotArgs {
    /// Target app bundle identifier or name.
    pub app: String,
    /// Tree filter: interactive (default), diff, or full.
    pub tree_mode: Option<String>,
    /// Screenshot mode: none (default), file, or inline.
    pub screenshot: Option<String>,
    /// Optional `CGWindowID` to target explicitly.
    pub window_id: Option<u32>,
    /// Optional max node cap (default 512, max 1200).
    pub max_nodes: Option<usize>,
    /// Optional max depth cap (default 32, max 64).
    pub max_depth: Option<usize>,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClickArgs {
    pub app: String,
    pub element_index: usize,
    pub fingerprint: Option<ElementFingerprint>,
    pub click_count: Option<usize>,
    pub button: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetValueArgs {
    pub app: String,
    pub element_index: usize,
    pub value: String,
    pub fingerprint: Option<ElementFingerprint>,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TypeTextArgs {
    pub app: String,
    pub text: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PressKeyArgs {
    pub app: String,
    pub key: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScrollArgs {
    pub app: String,
    pub element_index: usize,
    pub direction: String,
    pub pages: Option<f64>,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WaitArgs {
    pub app: String,
    pub role: Option<String>,
    pub identifier: Option<String>,
    pub title_contains: Option<String>,
    pub timeout_ms: Option<u64>,
    pub session_id: Option<String>,
}

fn to_map(val: Value) -> Map<String, Value> {
    match val {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn to_tool_result(resp: RpcResponse) -> CallToolResult {
    if resp.ok {
        let mut contents = Vec::new();
        if let Some(mut res) = resp.result {
            let b64 = res
                .remove("screenshot_base64")
                .and_then(|v| v.as_str().map(str::to_owned));
            let mime = res
                .get("screenshot_mime")
                .and_then(Value::as_str)
                .unwrap_or("image/jpeg")
                .to_owned();
            let text = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_owned());
            contents.push(ContentBlock::Text(TextContent::new(text)));
            if let Some(img) = b64 {
                contents.push(ContentBlock::Image(ImageContent::new(img, mime)));
            }
        } else {
            contents.push(ContentBlock::Text(TextContent::new("{}")));
        }
        CallToolResult::success(contents)
    } else {
        let msg = resp.error.map_or_else(
            || "daemon error".to_owned(),
            |e| format!("{}: {}", e.code, e.message),
        );
        CallToolResult::error(vec![ContentBlock::Text(TextContent::new(msg))])
    }
}

#[tool_router]
impl CuaMcpServer {
    pub fn new(socket: PathBuf, default_session: Option<String>) -> Self {
        Self {
            socket,
            client: Arc::new(Mutex::new(None)),
            default_session: Arc::new(Mutex::new(default_session)),
            tool_router: Self::tool_router(),
        }
    }

    fn resolve_session(&self, explicit: Option<String>) -> Option<String> {
        explicit.or_else(|| self.default_session.lock().ok().and_then(|g| g.clone()))
    }

    fn call_daemon(
        &self,
        method: &str,
        session_id: Option<&str>,
        params: Option<Map<String, Value>>,
    ) -> Result<RpcResponse, McpError> {
        let mut guard = self
            .client
            .lock()
            .map_err(|_| McpError::internal_error("daemon client lock poisoned", None))?;

        if let Some(client) = guard.as_mut() {
            if let Ok(resp) = client.call(method, session_id, params.clone()) {
                return Ok(resp);
            }
            *guard = None;
        }

        let mut fresh = DaemonClient::connect(&self.socket).map_err(|e| {
            McpError::internal_error(
                format!("daemon connect failed ({}): {e}", self.socket.display()),
                None,
            )
        })?;
        let resp = fresh
            .call(method, session_id, params)
            .map_err(|e| McpError::internal_error(e, None))?;
        *guard = Some(fresh);
        Ok(resp)
    }

    fn rpc(
        &self,
        method: &str,
        session_id: Option<&str>,
        params: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        Ok(to_tool_result(self.call_daemon(method, session_id, params)?))
    }

    #[tool(
        name = "daemon_status",
        description = "Check MyComputerUse daemon health, TCC grants, secure input state, and kill switch.",
        annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn daemon_status(&self) -> Result<CallToolResult, McpError> {
        self.rpc("daemon.status", None, None)
    }

    #[tool(
        name = "session_start",
        description = "Start a scoped automation session for policy-allowlisted macOS bundle IDs.",
        annotations(read_only_hint = false, destructive_hint = false, open_world_hint = false)
    )]
    async fn session_start(
        &self,
        Parameters(args): Parameters<SessionStartArgs>,
    ) -> Result<CallToolResult, McpError> {
        let resp = self.call_daemon(
            "session.create",
            None,
            Some(to_map(json!({
                "allow_apps": args.allow_apps,
                "ttl_seconds": args.ttl_seconds.unwrap_or(600),
                "max_actions": args.max_actions.unwrap_or(100),
            }))),
        )?;
        if resp.ok
            && let Some(sid) = resp
                .result
                .as_ref()
                .and_then(|r| r.get("session_id"))
                .and_then(Value::as_str)
            && let Ok(mut guard) = self.default_session.lock()
        {
            *guard = Some(sid.to_owned());
        }
        Ok(to_tool_result(resp))
    }

    #[tool(
        name = "list_apps",
        description = "List currently running apps permitted by the active session allowlist.",
        annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn list_apps(&self) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(None);
        self.rpc("apps.list", sid.as_deref(), None)
    }

    #[tool(
        name = "focus_app",
        description = "Activate and raise an allowlisted running macOS app and its window (unminimizing if needed).",
        annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn focus_app(
        &self,
        Parameters(args): Parameters<AppArg>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        self.rpc("app.focus", sid.as_deref(), Some(to_map(json!({ "app": args.app }))))
    }

    #[tool(
        name = "list_windows",
        description = "List windows owned by an allowlisted macOS app (on-screen first, plus off-Space windows).",
        annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn list_windows(
        &self,
        Parameters(args): Parameters<AppArg>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        self.rpc("windows.list", sid.as_deref(), Some(to_map(json!({ "app": args.app }))))
    }

    #[tool(
        name = "get_app_state",
        description = "Capture a batched accessibility snapshot and optional GPU-downscaled screenshot for an allowlisted app.",
        annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn get_app_state(
        &self,
        Parameters(args): Parameters<SnapshotArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        let mut p = to_map(json!({
            "app": args.app,
            "tree_mode": args.tree_mode.unwrap_or_else(|| "interactive".to_owned()),
            "screenshot": args.screenshot.unwrap_or_else(|| "none".to_owned()),
            "max_nodes": args.max_nodes.unwrap_or(512),
            "max_depth": args.max_depth.unwrap_or(32),
        }));
        if let Some(wid) = args.window_id {
            p.insert("window_id".to_owned(), json!(wid));
        }
        self.rpc("snapshot.capture", sid.as_deref(), Some(p))
    }

    #[tool(
        name = "click",
        description = "Click a fingerprinted UI element in an allowlisted app. Verifies fingerprint and reports honest delivery status.",
        annotations(read_only_hint = false, destructive_hint = true, open_world_hint = false)
    )]
    async fn click(
        &self,
        Parameters(args): Parameters<ClickArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        let mut p = to_map(json!({
            "app": args.app,
            "element_index": args.element_index,
            "click_count": args.click_count.unwrap_or(1),
            "button": args.button.unwrap_or_else(|| "left".to_owned()),
        }));
        if let Some(fp) = args.fingerprint
            && let Ok(v) = serde_json::to_value(fp)
        {
            p.insert("fingerprint".to_owned(), v);
        }
        self.rpc("input.click", sid.as_deref(), Some(p))
    }

    #[tool(
        name = "set_value",
        description = "Set AXValue on a fingerprinted settable element and verify via exact read-back.",
        annotations(read_only_hint = false, destructive_hint = true, open_world_hint = false)
    )]
    async fn set_value(
        &self,
        Parameters(args): Parameters<SetValueArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        let mut p = to_map(json!({
            "app": args.app,
            "element_index": args.element_index,
            "value": args.value,
        }));
        if let Some(fp) = args.fingerprint
            && let Ok(v) = serde_json::to_value(fp)
        {
            p.insert("fingerprint".to_owned(), v);
        }
        self.rpc("input.set_value", sid.as_deref(), Some(p))
    }

    #[tool(
        name = "type_text",
        description = "Type literal text into the focused non-secure element of an allowlisted app.",
        annotations(read_only_hint = false, destructive_hint = true, open_world_hint = false)
    )]
    async fn type_text(
        &self,
        Parameters(args): Parameters<TypeTextArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        self.rpc(
            "input.type_text",
            sid.as_deref(),
            Some(to_map(json!({ "app": args.app, "text": args.text }))),
        )
    }

    #[tool(
        name = "press_key",
        description = "Press a navigation key or allowlisted in-app editing shortcut (e.g. return, tab, shift+tab, cmd+a, cmd+z, cmd+shift+z, cmd+f). OS, destructive, and clipboard chords are blocked.",
        annotations(read_only_hint = false, destructive_hint = true, open_world_hint = false)
    )]
    async fn press_key(
        &self,
        Parameters(args): Parameters<PressKeyArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        self.rpc(
            "input.press_key",
            sid.as_deref(),
            Some(to_map(json!({ "app": args.app, "key": args.key }))),
        )
    }

    #[tool(
        name = "scroll",
        description = "Scroll a fingerprinted element up, down, left, or right.",
        annotations(read_only_hint = false, destructive_hint = true, open_world_hint = false)
    )]
    async fn scroll(
        &self,
        Parameters(args): Parameters<ScrollArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        self.rpc(
            "input.scroll",
            sid.as_deref(),
            Some(to_map(json!({
                "app": args.app,
                "element_index": args.element_index,
                "direction": args.direction,
                "pages": args.pages.unwrap_or(1.0),
            }))),
        )
    }

    #[tool(
        name = "wait_for",
        description = "Wait until a matching UI element appears in an allowlisted app or timeout expires.",
        annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn wait_for(
        &self,
        Parameters(args): Parameters<WaitArgs>,
    ) -> Result<CallToolResult, McpError> {
        let sid = self.resolve_session(args.session_id);
        let mut p = to_map(json!({
            "app": args.app,
            "timeout_ms": args.timeout_ms.unwrap_or(3000),
        }));
        if let Some(r) = args.role {
            p.insert("role".to_owned(), json!(r));
        }
        if let Some(id) = args.identifier {
            p.insert("identifier".to_owned(), json!(id));
        }
        if let Some(t) = args.title_contains {
            p.insert("title_contains".to_owned(), json!(t));
        }
        self.rpc("wait.for", sid.as_deref(), Some(p))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for CuaMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("my-computer-use", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Hardened macOS Computer Use server. Call session_start first with policy-allowlisted bundle IDs, then get_app_state before any mutating tool.",
            )
    }
}

pub async fn run_stdio(socket: PathBuf, default_session: Option<String>) -> Result<(), String> {
    let service = CuaMcpServer::new(socket, default_session)
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| format!("MCP stdio start failed: {e}"))?;
    service
        .waiting()
        .await
        .map_err(|e| format!("MCP stdio runtime error: {e}"))?;
    Ok(())
}
