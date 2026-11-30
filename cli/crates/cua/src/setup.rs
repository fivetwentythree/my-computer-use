use cua_proto::DaemonClient;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

const DEFAULT_POLICY_TEMPLATE: &str = "\
# MyComputerUse policy (owner-only 0600; default-deny).
# Add bundle IDs you explicitly trust an AI agent to automate, e.g.:
# allowed_bundle_ids = [\"dev.mycomputeruse.fixture\", \"com.apple.TextEdit\"]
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
";

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum McpTarget {
    Claude,
    Codex,
    Cursor,
    Antigravity,
    Opencode,
    Generic,
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
}

pub fn default_policy_path() -> PathBuf {
    home_dir().join(".config/my-cua/policy.toml")
}

pub fn run_init() -> Result<(), String> {
    let policy_path = default_policy_path();
    let dir = policy_path
        .parent()
        .ok_or_else(|| "invalid policy path".to_owned())?;
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 700 {}: {e}", dir.display()))?;

    if policy_path.exists() {
        let mode = fs::metadata(&policy_path)
            .map_err(|e| format!("stat {}: {e}", policy_path.display()))?
            .permissions()
            .mode()
            & 0o777;
        println!(
            "Policy already exists at {} (mode {:04o}; untouched).",
            policy_path.display(),
            mode
        );
        if mode != 0o600 {
            println!("Fix permissions: chmod 600 {}", policy_path.display());
        }
    } else {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&policy_path)
            .map_err(|e| format!("create {}: {e}", policy_path.display()))?;
        f.write_all(DEFAULT_POLICY_TEMPLATE.as_bytes())
            .map_err(|e| format!("write {}: {e}", policy_path.display()))?;
        println!(
            "Created default-deny policy at {} (mode 0600).",
            policy_path.display()
        );
    }

    println!("\nNext steps:");
    println!("  1. Launch MyComputerUse.app (it appears as a shield icon in your menu bar).");
    println!("  2. Grant Accessibility & Screen Recording to MyComputerUse.app.");
    println!(
        "  3. Click 'Allowed Apps -> Add App…' in the menu bar (or edit {}).",
        policy_path.display()
    );
    println!("  4. Verify with: cua doctor");
    Ok(())
}

pub fn run_doctor(socket: &Path, open_settings: bool) -> Result<(), String> {
    let policy_path = default_policy_path();
    let mut ready = true;

    println!("MyComputerUse Doctor");
    println!("--------------------");

    check_policy_file(&policy_path, &mut ready);

    let Ok(mut client) = DaemonClient::connect(socket) else {
        println!("[FAIL] Daemon not reachable at {}", socket.display());
        println!("       Launch: open -a MyComputerUse  (or open dist/MyComputerUse.app)");
        return Err("daemon is not running or rejected peer attestation".to_owned());
    };
    let resp = client.call("daemon.status", None, None)?;
    let Some(res) = resp.result else {
        return Err("daemon.status returned empty payload".to_owned());
    };
    let get_bool = |k: &str| res.get(k).and_then(Value::as_bool).unwrap_or(false);
    let get_i64 = |k: &str| res.get(k).and_then(Value::as_i64).unwrap_or(0);
    let version = res
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    println!(
        "[ OK ] Daemon running (v{version}, pid {}, peer attested)",
        get_i64("pid")
    );

    let ax = get_bool("tcc_accessibility");
    let sr = get_bool("tcc_screen_recording");
    let killed = get_bool("killed");
    let secure_input = get_bool("secure_input_active");
    let allowed = get_i64("allowed_apps_count");

    print_permission("Accessibility", ax, "Privacy_Accessibility", open_settings, &mut ready);
    print_permission(
        "Screen Recording",
        sr,
        "Privacy_ScreenCapture",
        open_settings,
        &mut ready,
    );

    if allowed > 0 {
        println!("[ OK ] Allowlist loaded ({allowed} bundle ID(s) allowed)");
    } else {
        println!(
            "[WARN] Allowlist is empty (default-deny). Click 'Allowed Apps -> Add App…' in the menu bar (or edit {}).",
            policy_path.display()
        );
    }
    if killed {
        println!("[FAIL] Kill switch is engaged. Click 'Resume Automation' in the menu bar.");
        ready = false;
    } else {
        println!("[ OK ] Kill switch disengaged");
    }
    if secure_input {
        println!("[WARN] macOS Secure Event Input is currently active (automation paused).");
    } else {
        println!("[ OK ] Secure Event Input inactive");
    }

    if ready {
        println!("\nReady for automation.");
        Ok(())
    } else {
        Err("one or more required checks failed (see above)".to_owned())
    }
}

fn check_policy_file(path: &Path, ready: &mut bool) {
    match fs::metadata(path) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode == 0o600 {
                println!("[ OK ] Policy file {} (mode 0600)", path.display());
            } else {
                println!(
                    "[FAIL] Policy file {} has mode {:04o} (must be 0600). Run: chmod 600 {}",
                    path.display(),
                    mode,
                    path.display()
                );
                *ready = false;
            }
        }
        Err(_) => {
            println!(
                "[WARN] Policy file missing at {} (running strict default-deny). Run: cua init",
                path.display()
            );
        }
    }
}

fn print_permission(name: &str, granted: bool, pane: &str, open_settings: bool, ready: &mut bool) {
    if granted {
        println!("[ OK ] {name} TCC granted to MyComputerUse.app");
    } else {
        println!("[FAIL] {name} TCC not granted to MyComputerUse.app");
        println!("       Enable MyComputerUse.app in System Settings -> Privacy & Security -> {name}");
        if open_settings {
            let url = format!("x-apple.systempreferences:com.apple.preference.security?{pane}");
            let _ = ProcessCommand::new("/usr/bin/open").arg(url).status();
        }
        *ready = false;
    }
}

pub fn preferred_cua_command() -> String {
    let installed = home_dir().join(".local/bin/cua");
    if installed.exists() {
        return installed.display().to_string();
    }
    let app_helper = PathBuf::from("/Applications/MyComputerUse.app/Contents/Helpers/cua");
    if app_helper.exists() {
        return app_helper.display().to_string();
    }
    std::env::current_exe().map_or_else(|_| "cua".to_owned(), |p| p.display().to_string())
}

pub fn run_mcp_config(target: McpTarget) {
    let cmd = preferred_cua_command();
    match target {
        McpTarget::Codex => {
            println!("# Add to ~/.codex/config.toml (or run: cua connect codex)");
            println!("[mcp_servers.my-computer-use]");
            println!("command = \"{cmd}\"");
            println!("args = [\"mcp\"]");
        }
        McpTarget::Claude => {
            println!("# Auto-connect: cua connect claude-code");
            println!("# Or via Claude Code CLI:");
            println!("claude mcp add my-computer-use -- \"{cmd}\" mcp");
            println!();
            println!("# Or add to ~/.claude.json / claude_desktop_config.json:");
            print_json_mcp_snippet(&cmd);
        }
        McpTarget::Opencode => {
            let obj = serde_json::json!({
                "mcp": {
                    "my-computer-use": {
                        "type": "local",
                        "command": [cmd, "mcp"]
                    }
                }
            });
            println!("# Add to ~/.config/opencode/opencode.json (or run: cua connect opencode)");
            if let Ok(text) = serde_json::to_string_pretty(&obj) {
                println!("{text}");
            }
        }
        McpTarget::Cursor | McpTarget::Antigravity | McpTarget::Generic => {
            print_json_mcp_snippet(&cmd);
        }
    }
}

fn print_json_mcp_snippet(cmd: &str) {
    let obj = serde_json::json!({
        "mcpServers": {
            "my-computer-use": {
                "command": cmd,
                "args": ["mcp"]
            }
        }
    });
    if let Ok(text) = serde_json::to_string_pretty(&obj) {
        println!("{text}");
    }
}
