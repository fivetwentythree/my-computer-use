#![forbid(unsafe_code)]

mod connect;
mod mcp;
mod setup;

use clap::{Parser, Subcommand};
use cua_proto::{
    DaemonClient, ElementFingerprint, default_socket_path, is_hard_denied_bundle_id,
};
use serde_json::{Map, Value, json};
use setup::McpTarget;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "cua",
    version,
    about = "Minimal hardened macOS computer-use CLI and MCP stdio client"
)]
struct Cli {
    /// Override daemon Unix socket path.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Active daemon session ID (or set `CUA_SESSION_ID`).
    #[arg(long, env = "CUA_SESSION_ID", global = true)]
    session: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize default-deny ~/.config/my-cua/policy.toml (mode 0600).
    Init,
    /// Check daemon health, peer attestation, policy permissions, and macOS TCC grants.
    Doctor {
        /// Open System Settings panes for any missing TCC permissions.
        #[arg(long)]
        open_settings: bool,
    },
    /// Auto-detect and connect installed AI harnesses (T3 Code, Codex, Claude, Antigravity, Cursor, `OpenCode`).
    Connect {
        /// Specific harness ID (e.g. codex, t3-antigravity, claude-code, cursor, opencode, or all).
        target: Option<String>,
        /// List detected AI harnesses and connection status without making changes.
        #[arg(long)]
        list: bool,
    },
    /// Remove `MyComputerUse` from an AI harness config (or 'all').
    Disconnect {
        /// Harness ID to disconnect (or 'all').
        target: String,
    },
    /// Print ready-to-paste MCP client configuration snippets.
    McpConfig {
        #[arg(value_enum, default_value_t = McpTarget::Generic)]
        target: McpTarget,
    },
    /// Query raw daemon.status JSON.
    Status,
    /// Engage daemon kill switch and revoke all active sessions.
    Kill,
    /// Manage scoped sessions.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// List running apps inside the active session allowlist.
    Apps,
    /// Activate and raise an allowlisted running app without shell workarounds.
    Focus { app: String },
    /// List windows owned by an allowlisted app.
    Windows { app: String },
    /// Capture batched AX snapshot (and optional GPU-downscaled JPEG screenshot).
    Snapshot {
        app: String,
        #[arg(long, default_value = "interactive")]
        tree_mode: String,
        #[arg(long, default_value = "none")]
        screenshot: String,
        #[arg(long)]
        window_id: Option<u32>,
        #[arg(long, default_value_t = 512)]
        max_nodes: usize,
        #[arg(long, default_value_t = 32)]
        max_depth: usize,
    },
    /// Click an element by index (fingerprint re-verified before dispatch).
    Click {
        app: String,
        element_index: usize,
        #[arg(long, default_value_t = 1)]
        click_count: usize,
        #[arg(long, default_value = "left")]
        button: String,
        #[arg(long)]
        fingerprint_json: Option<String>,
    },
    /// Set `AXValue` on a settable element with exact read-back verification.
    SetValue {
        app: String,
        element_index: usize,
        value: String,
        #[arg(long)]
        fingerprint_json: Option<String>,
    },
    /// Type literal text into the focused non-secure element.
    TypeText { app: String, text: String },
    /// Press a navigation key or allowlisted in-app editing shortcut (e.g. `cmd+a`, `cmd+z`).
    PressKey { app: String, key: String },
    /// Scroll a fingerprinted element.
    Scroll {
        app: String,
        element_index: usize,
        direction: String,
        #[arg(long, default_value_t = 1.0)]
        pages: f64,
    },
    /// Poll until a matching UI element appears or timeout expires.
    Wait {
        app: String,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        identifier: Option<String>,
        #[arg(long)]
        title_contains: Option<String>,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// Run the MCP stdio server over stdin/stdout.
    Mcp,
}

#[derive(Subcommand)]
enum SessionAction {
    /// Start a session scoped to specific allowlisted bundle IDs.
    Start {
        #[arg(long = "allow", required = true)]
        allow_apps: Vec<String>,
        #[arg(long, default_value_t = 600)]
        ttl: u64,
        #[arg(long, default_value_t = 100)]
        max_actions: u64,
    },
    /// Revoke the active session.
    Revoke,
}

fn map_from(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn parse_fingerprint(raw: Option<&str>) -> Result<Option<Value>, String> {
    let Some(text) = raw else { return Ok(None) };
    let fp: ElementFingerprint =
        serde_json::from_str(text).map_err(|e| format!("invalid --fingerprint-json: {e}"))?;
    let val = serde_json::to_value(fp).map_err(|e| format!("encode fingerprint: {e}"))?;
    Ok(Some(val))
}

type RpcCall = (&'static str, Option<Map<String, Value>>);

fn build_request(cmd: &Command) -> Result<RpcCall, String> {
    match cmd {
        Command::Status => Ok(("daemon.status", None)),
        Command::Kill => Ok(("daemon.kill", None)),
        Command::Session { action } => match action {
            SessionAction::Start {
                allow_apps,
                ttl,
                max_actions,
            } => {
                for app in allow_apps {
                    if is_hard_denied_bundle_id(app) {
                        return Err(format!("refused locally: '{app}' is hard-denied"));
                    }
                }
                Ok((
                    "session.create",
                    Some(map_from(json!({
                        "allow_apps": allow_apps,
                        "ttl_seconds": ttl,
                        "max_actions": max_actions
                    }))),
                ))
            }
            SessionAction::Revoke => Ok(("session.revoke", None)),
        },
        Command::Apps => Ok(("apps.list", None)),
        Command::Focus { app } => Ok(("app.focus", Some(map_from(json!({ "app": app }))))),
        Command::Windows { app } => Ok(("windows.list", Some(map_from(json!({ "app": app }))))),
        Command::Snapshot {
            app,
            tree_mode,
            screenshot,
            window_id,
            max_nodes,
            max_depth,
        } => {
            let mut p = map_from(json!({
                "app": app, "tree_mode": tree_mode, "screenshot": screenshot,
                "max_nodes": max_nodes, "max_depth": max_depth,
            }));
            if let Some(wid) = window_id {
                p.insert("window_id".to_owned(), json!(wid));
            }
            Ok(("snapshot.capture", Some(p)))
        }
        Command::Wait {
            app,
            role,
            identifier,
            title_contains,
            timeout_ms,
        } => {
            let mut p = map_from(json!({ "app": app, "timeout_ms": timeout_ms }));
            if let Some(r) = role {
                p.insert("role".to_owned(), json!(r));
            }
            if let Some(id) = identifier {
                p.insert("identifier".to_owned(), json!(id));
            }
            if let Some(t) = title_contains {
                p.insert("title_contains".to_owned(), json!(t));
            }
            Ok(("wait.for", Some(p)))
        }
        _ => build_input_request(cmd),
    }
}

fn build_input_request(cmd: &Command) -> Result<RpcCall, String> {
    match cmd {
        Command::Click {
            app,
            element_index,
            click_count,
            button,
            fingerprint_json,
        } => {
            let mut p = map_from(json!({
                "app": app, "element_index": element_index,
                "click_count": click_count, "button": button,
            }));
            if let Some(fp) = parse_fingerprint(fingerprint_json.as_deref())? {
                p.insert("fingerprint".to_owned(), fp);
            }
            Ok(("input.click", Some(p)))
        }
        Command::SetValue {
            app,
            element_index,
            value,
            fingerprint_json,
        } => {
            let mut p = map_from(json!({
                "app": app, "element_index": element_index, "value": value,
            }));
            if let Some(fp) = parse_fingerprint(fingerprint_json.as_deref())? {
                p.insert("fingerprint".to_owned(), fp);
            }
            Ok(("input.set_value", Some(p)))
        }
        Command::TypeText { app, text } => {
            Ok(("input.type_text", Some(map_from(json!({ "app": app, "text": text })))))
        }
        Command::PressKey { app, key } => {
            Ok(("input.press_key", Some(map_from(json!({ "app": app, "key": key })))))
        }
        Command::Scroll {
            app,
            element_index,
            direction,
            pages,
        } => Ok((
            "input.scroll",
            Some(map_from(json!({
                "app": app, "element_index": element_index,
                "direction": direction, "pages": pages,
            }))),
        )),
        _ => unreachable!(),
    }
}

fn dispatch_command(
    client: &mut DaemonClient,
    cmd: &Command,
    sid: Option<&str>,
) -> Result<cua_proto::RpcResponse, String> {
    let (method, params) = build_request(cmd)?;
    let use_sid = match cmd {
        Command::Status
        | Command::Kill
        | Command::Session {
            action: SessionAction::Start { .. },
        } => None,
        _ => sid,
    };
    client.call(method, use_sid, params)
}

fn run(cli: &Cli) -> Result<(), String> {
    let socket = cli.socket.clone().unwrap_or_else(default_socket_path);
    match cli.command {
        Command::Init => return setup::run_init(),
        Command::Doctor { open_settings } => return setup::run_doctor(&socket, open_settings),
        Command::Connect { ref target, list } => {
            let home = setup::home_dir();
            let cmd = setup::preferred_cua_command();
            return connect::run_connect(&home, &cmd, target.as_deref(), list);
        }
        Command::Disconnect { ref target } => {
            let home = setup::home_dir();
            return connect::run_disconnect(&home, target);
        }
        Command::McpConfig { target } => {
            setup::run_mcp_config(target);
            return Ok(());
        }
        Command::Mcp => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("tokio init failed: {e}"))?;
            return rt.block_on(mcp::run_stdio(socket, cli.session.clone()));
        }
        _ => {}
    }

    let mut client = DaemonClient::connect(&socket)
        .map_err(|e| format!("failed to connect to daemon at {}: {e}", socket.display()))?;
    let resp = dispatch_command(&mut client, &cli.command, cli.session.as_deref())?;
    let rendered =
        serde_json::to_string_pretty(&resp).map_err(|e| format!("format response: {e}"))?;
    println!("{rendered}");
    if resp.ok {
        Ok(())
    } else {
        Err(resp.error.map_or_else(
            || "daemon returned error".to_owned(),
            |e| format!("{}: {}", e.code, e.message),
        ))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
