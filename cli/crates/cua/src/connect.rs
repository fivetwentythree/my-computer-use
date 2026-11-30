use serde_json::{Map, Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SERVER_KEY: &str = "my-computer-use";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessFormat {
    McpServersJson,
    OpenCodeJson,
    CodexToml,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessTarget {
    pub id: String,
    pub name: String,
    pub config_path: PathBuf,
    pub format: HarnessFormat,
    pub detected: bool,
    pub connected: bool,
}

#[must_use]
pub fn discover_harnesses(home: &Path) -> Vec<HarnessTarget> {
    let mut out = Vec::new();

    let mut push = |id: &str, name: &str, config: PathBuf, detect: &[&Path], fmt: HarnessFormat| {
        let connected = is_connected(&config, fmt);
        let detected = connected || detect.iter().any(|p| p.exists());
        out.push(HarnessTarget {
            id: id.to_owned(),
            name: name.to_owned(),
            config_path: config,
            format: fmt,
            detected,
            connected,
        });
    };

    let codex_dir = home.join(".codex");
    let codex_cfg = codex_dir.join("config.toml");
    push(
        "codex",
        "Codex (T3 Code & CLI)",
        codex_cfg.clone(),
        &[codex_cfg.as_path(), codex_dir.as_path()],
        HarnessFormat::CodexToml,
    );

    let t3_ag_root = home.join(".t3/userdata/providers/antigravity");
    if let Ok(entries) = fs::read_dir(&t3_ag_root) {
        let mut profile_cfgs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("config"))
            .filter(|p| p.is_dir())
            .collect();
        profile_cfgs.sort();
        let multi = profile_cfgs.len() > 1;
        for (idx, cfg_dir) in profile_cfgs.into_iter().enumerate() {
            let id = if idx == 0 {
                "t3-antigravity".to_owned()
            } else {
                format!("t3-antigravity-{}", idx + 1)
            };
            let name = if multi {
                format!("Antigravity (T3 Code #{})", idx + 1)
            } else {
                "Antigravity (T3 Code)".to_owned()
            };
            let cfg_file = cfg_dir.join("mcp_config.json");
            push(
                &id,
                &name,
                cfg_file,
                &[cfg_dir.as_path()],
                HarnessFormat::McpServersJson,
            );
        }
    }

    let ag_dir = home.join(".gemini/config");
    let ag_cfg = ag_dir.join("mcp_config.json");
    push(
        "antigravity",
        "Antigravity",
        ag_cfg.clone(),
        &[ag_cfg.as_path(), ag_dir.as_path()],
        HarnessFormat::McpServersJson,
    );

    let claude_cfg = home.join(".claude.json");
    let claude_dir = home.join(".claude");
    push(
        "claude-code",
        "Claude Code (T3 Code & CLI)",
        claude_cfg.clone(),
        &[claude_cfg.as_path(), claude_dir.as_path()],
        HarnessFormat::McpServersJson,
    );

    let cd_dir = home.join("Library/Application Support/Claude");
    let cd_cfg = cd_dir.join("claude_desktop_config.json");
    push(
        "claude-desktop",
        "Claude Desktop",
        cd_cfg.clone(),
        &[cd_cfg.as_path(), cd_dir.as_path()],
        HarnessFormat::McpServersJson,
    );

    let cursor_dir = home.join(".cursor");
    let cursor_cfg = cursor_dir.join("mcp.json");
    push(
        "cursor",
        "Cursor",
        cursor_cfg.clone(),
        &[cursor_cfg.as_path(), cursor_dir.as_path()],
        HarnessFormat::McpServersJson,
    );

    let oc_dir = home.join(".config/opencode");
    let oc_cfg = oc_dir.join("opencode.json");
    push(
        "opencode",
        "OpenCode (T3 Code & CLI)",
        oc_cfg.clone(),
        &[oc_cfg.as_path(), oc_dir.as_path()],
        HarnessFormat::OpenCodeJson,
    );

    out
}

#[must_use]
pub fn is_connected(path: &Path, format: HarnessFormat) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    if bytes.is_empty() {
        return false;
    }
    match format {
        HarnessFormat::CodexToml => String::from_utf8(bytes)
            .is_ok_and(|s| s.lines().any(is_codex_server_header)),
        HarnessFormat::McpServersJson => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v.get("mcpServers")?.as_object().cloned())
            .is_some_and(|m| m.contains_key(SERVER_KEY)),
        HarnessFormat::OpenCodeJson => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v.get("mcp")?.as_object().cloned())
            .is_some_and(|m| m.contains_key(SERVER_KEY)),
    }
}

pub fn connect_target(target: &HarnessTarget, cua_cmd: &str) -> Result<(), String> {
    update_config(&target.config_path, target.format, Some(cua_cmd))
}

pub fn disconnect_target(target: &HarnessTarget) -> Result<(), String> {
    update_config(&target.config_path, target.format, None)
}

fn update_config(path: &Path, format: HarnessFormat, cua_cmd: Option<&str>) -> Result<(), String> {
    let existing = if path.exists() {
        fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?
    } else {
        Vec::new()
    };

    let updated = match format {
        HarnessFormat::CodexToml => {
            let text = String::from_utf8(existing)
                .map_err(|e| format!("{} is not valid UTF-8: {e}", path.display()))?;
            patch_codex_toml(&text, cua_cmd).into_bytes()
        }
        HarnessFormat::McpServersJson | HarnessFormat::OpenCodeJson => {
            patch_json(&existing, path, format, cua_cmd)?
        }
    };

    write_atomically(path, &updated)
}

fn patch_json(
    existing: &[u8],
    path: &Path,
    format: HarnessFormat,
    cua_cmd: Option<&str>,
) -> Result<Vec<u8>, String> {
    let trimmed = std::str::from_utf8(existing)
        .map_err(|e| format!("{} is not valid UTF-8: {e}", path.display()))?
        .trim();

    let mut root: Map<String, Value> = if trimmed.is_empty() {
        Map::new()
    } else {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => map,
            _ => {
                return Err(format!(
                    "existing config {} is not a valid JSON object (left untouched)",
                    path.display()
                ));
            }
        }
    };

    let container_key = match format {
        HarnessFormat::OpenCodeJson => "mcp",
        HarnessFormat::McpServersJson | HarnessFormat::CodexToml => "mcpServers",
    };

    let mut servers = root
        .remove(container_key)
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default();

    if let Some(cmd) = cua_cmd {
        let entry = if format == HarnessFormat::OpenCodeJson {
            json!({ "type": "local", "command": [cmd, "mcp"] })
        } else {
            json!({ "command": cmd, "args": ["mcp"] })
        };
        servers.insert(SERVER_KEY.to_owned(), entry);
        root.insert(container_key.to_owned(), Value::Object(servers));
    } else {
        servers.remove(SERVER_KEY);
        if !servers.is_empty() {
            root.insert(container_key.to_owned(), Value::Object(servers));
        }
    }

    let mut rendered = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| format!("encode JSON: {e}"))?;
    rendered.push('\n');
    Ok(rendered.into_bytes())
}

fn strip_toml_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim()
}

fn is_codex_server_header(line: &str) -> bool {
    let stripped = strip_toml_comment(line);
    if !stripped.starts_with('[') || !stripped.ends_with(']') {
        return false;
    }
    let inner = stripped[1..stripped.len() - 1].trim();
    inner == format!("mcp_servers.{SERVER_KEY}")
        || inner == format!("mcp_servers.\"{SERVER_KEY}\"")
        || inner == format!("mcp_servers.'{SERVER_KEY}'")
        || inner.starts_with(&format!("mcp_servers.{SERVER_KEY}."))
        || inner.starts_with(&format!("mcp_servers.\"{SERVER_KEY}\"."))
        || inner.starts_with(&format!("mcp_servers.'{SERVER_KEY}'."))
}

fn is_any_toml_header(line: &str) -> bool {
    let stripped = strip_toml_comment(line);
    stripped.starts_with('[') && stripped.ends_with(']')
}

fn escape_toml_string(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn patch_codex_toml(existing: &str, cua_cmd: Option<&str>) -> String {
    let mut output: Vec<String> = Vec::new();
    let mut skipping = false;
    let mut inserted = false;

    let block: Vec<String> = cua_cmd.map_or_else(Vec::new, |cmd| {
        vec![
            format!("[mcp_servers.{SERVER_KEY}]"),
            format!("command = \"{}\"", escape_toml_string(cmd)),
            "args = [\"mcp\"]".to_owned(),
        ]
    });

    for line in existing.lines() {
        if is_codex_server_header(line) {
            if !inserted && !block.is_empty() {
                output.extend(block.iter().cloned());
                inserted = true;
            }
            skipping = true;
            continue;
        }
        if skipping {
            if is_any_toml_header(line) {
                skipping = false;
                if output.last().is_some_and(|l| !l.is_empty()) {
                    output.push(String::new());
                }
                output.push(line.to_owned());
            }
            continue;
        }
        output.push(line.to_owned());
    }

    if !inserted && !block.is_empty() {
        while output.last().is_some_and(String::is_empty) {
            output.pop();
        }
        if !output.is_empty() {
            output.push(String::new());
        }
        output.extend(block);
    }

    while output.last().is_some_and(String::is_empty) {
        output.pop();
    }
    if output.is_empty() {
        String::new()
    } else {
        let mut s = output.join("\n");
        s.push('\n');
        s
    }
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut mode: u32 = 0o600;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refused to overwrite symlink {}", path.display()));
            }
            let existing = meta.permissions().mode() & 0o777;
            if existing != 0 {
                mode = existing;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    }

    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid path {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(".mcu-connect-{}-{nonce}.tmp", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", tmp_path.display()));
    }
    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("chmod {}: {e}", tmp_path.display()));
    }
    drop(file);

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename into {}: {e}", path.display())
    })
}

pub fn run_connect(
    home: &Path,
    cua_cmd: &str,
    target_filter: Option<&str>,
    list_only: bool,
) -> Result<(), String> {
    let targets = discover_harnesses(home);
    if list_only {
        println!("Detected AI Harnesses");
        println!("---------------------");
        for t in &targets {
            if !t.detected {
                continue;
            }
            let badge = if t.connected { "CONNECTED" } else { "  READY  " };
            println!("[{badge}] {:<16} {} ({})", t.id, t.name, t.config_path.display());
        }
        return Ok(());
    }

    let selected: Vec<&HarnessTarget> = match target_filter {
        None | Some("all") => targets.iter().filter(|t| t.detected).collect(),
        Some(name) => {
            let norm = name.to_lowercase();
            let matched: Vec<&HarnessTarget> = targets
                .iter()
                .filter(|t| t.id == norm || (norm == "claude" && t.id == "claude-code"))
                .collect();
            if matched.is_empty() {
                return Err(format!(
                    "unknown harness '{name}' (valid: codex, t3-antigravity, antigravity, claude-code, claude-desktop, cursor, opencode, all)"
                ));
            }
            matched
        }
    };

    if selected.is_empty() {
        println!("No supported AI harnesses detected on this Mac.");
        println!("Run `cua mcp-config generic` to print a ready-to-paste MCP config.");
        return Ok(());
    }

    let mut connected_any = false;
    for t in selected {
        connect_target(t, cua_cmd)?;
        println!("[ OK ] Connected {:<28} -> {}", t.name, t.config_path.display());
        connected_any = true;
    }
    if connected_any {
        println!("\nStart a new thread or restart your AI client to use MyComputerUse.");
    }
    Ok(())
}

pub fn run_disconnect(home: &Path, target_filter: &str) -> Result<(), String> {
    let targets = discover_harnesses(home);
    let norm = target_filter.to_lowercase();
    let selected: Vec<&HarnessTarget> = if norm == "all" {
        targets.iter().filter(|t| t.connected).collect()
    } else {
        targets
            .iter()
            .filter(|t| t.id == norm || (norm == "claude" && t.id == "claude-code"))
            .collect()
    };

    if selected.is_empty() {
        println!("Nothing to disconnect for '{target_filter}'.");
        return Ok(());
    }

    for t in selected {
        disconnect_target(t)?;
        println!("[ OK ] Disconnected {:<25} ({})", t.name, t.config_path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_and_disconnect_all_formats() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let fake_home = std::env::temp_dir().join(format!("cua-connect-test-{nonce}"));
        fs::create_dir_all(fake_home.join(".codex")).unwrap();
        fs::create_dir_all(fake_home.join(".t3/userdata/providers/antigravity/prof1/config"))
            .unwrap();
        fs::create_dir_all(fake_home.join(".config/opencode")).unwrap();

        let codex_cfg = fake_home.join(".codex/config.toml");
        fs::write(&codex_cfg, "# header\nmodel = \"o3\"\n").unwrap();
        fs::set_permissions(&codex_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let t3_cfg =
            fake_home.join(".t3/userdata/providers/antigravity/prof1/config/mcp_config.json");
        fs::write(&t3_cfg, "").unwrap();

        let cua_cmd = "/Users/example/.local/bin/cua";
        run_connect(&fake_home, cua_cmd, None, false).unwrap();

        let after = discover_harnesses(&fake_home);
        assert!(after.iter().find(|t| t.id == "codex").unwrap().connected);
        assert!(
            after
                .iter()
                .find(|t| t.id == "t3-antigravity")
                .unwrap()
                .connected
        );
        assert!(after.iter().find(|t| t.id == "opencode").unwrap().connected);

        let codex_text = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_text.contains("# header"));
        assert!(codex_text.contains("[mcp_servers.my-computer-use]"));
        assert_eq!(fs::metadata(&codex_cfg).unwrap().permissions().mode() & 0o777, 0o600);

        run_disconnect(&fake_home, "all").unwrap();
        let cleaned = fs::read_to_string(&codex_cfg).unwrap();
        assert!(cleaned.contains("# header"));
        assert!(!cleaned.contains("my-computer-use"));

        let _ = fs::remove_dir_all(&fake_home);
    }
}
