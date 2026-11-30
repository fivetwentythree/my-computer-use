<p align="left">
  <img src="assets/app-icon.png" alt="MyComputerUse app icon" width="96" height="96" />
</p>

# MyComputerUse

I wanted AI agents to actually use apps on my daily-driver Mac without handing them the keys to 1Password, Keychain, or an open local socket. Existing tools felt way too loose for a real personal machine, so I built the one I wanted to run myself.

It is two small native pieces:

- **`MyComputerUse.app`** (Swift 6.2, ~850 KB): a quiet menu bar app that is the *only* thing holding your Accessibility and Screen Recording permissions.
- **`cua`** (Rust, ~2.5 MB): a fast CLI and MCP stdio server that connects T3 Code, Claude Code, Codex, Antigravity, Cursor, OpenCode, or your own scripts to the daemon.

## Why I trust it on my own Mac

- **Default-deny.** Nothing is controllable until you explicitly allow it from the menu bar (`Allowed Apps -> Add App...` or `Running Apps`). Agents cannot edit or reload the allowlist.
- **Hard-blocked sensitive apps.** Password managers, Apple Passwords, Keychain Access, System Settings, and SecurityAgent are permanently off-limits.
- **Verified local IPC.** Every client connecting over the Unix socket is checked with macOS code signing, Hardened Runtime, Team ID / CDHash, and rejected if it has debugger/injection entitlements.
- **Instant kill switch.** Press `Ctrl+Option+Cmd+Esc` at any time (or lock your screen) to revoke every active session immediately. Automation also pauses automatically whenever macOS Secure Event Input is active, and password fields are never read or exposed in screenshots.
- **Tiny footprint.** Batched Accessibility reads, GPU-downscaled screenshots, flat memory usage, and zero network ports open.

## Setup

### 1. Install

- **From a `.dmg`:** Open `MyComputerUse-0.1.0-arm64.dmg` and drag **MyComputerUse.app** into **Applications**.
- **From source:** Requires macOS 14+, Swift 6.2+, Rust 1.85+, and an Apple Development / Developer ID signing certificate in your Keychain:

```bash
git clone https://github.com/fivetwentythree/my-computer-use.git
cd my-computer-use
make install
open /Applications/MyComputerUse.app
```

### 2. Guided 3-step onboarding (Menu Bar)

Click the **shield icon** in your macOS menu bar and follow the 3 steps at the top of the menu—no Terminal or manual JSON/TOML editing required:

1. **Grant permissions:** Click **Grant Accessibility Permission…** and **Grant Screen Recording Permission…** and toggle `MyComputerUse` on in System Settings.
2. **Allow the apps you trust:** Open **Allowed Apps → Add App…** (or click any open app under **Running Apps**). Click a checked app anytime to remove it and immediately revoke its active sessions.
3. **Connect your AI client:** Open **Connect AI Agent… → Connect All Detected** (or toggle individual clients). This automatically links `~/.local/bin/cua` and safely patches your client configs while preserving existing settings and `0600` permissions.
4. **Start a new thread** (or restart your AI client) so it loads the `my-computer-use` MCP tools, then try asking your agent:
   > *"Check `daemon_status` from my-computer-use and list my allowed apps."*

### Supported AI clients (auto-detected)

| Client | Config updated automatically |
| --- | --- |
| **Codex** *(T3 Code & CLI)* | `~/.codex/config.toml` |
| **Antigravity** *(T3 Code)* | `~/.t3/userdata/providers/antigravity/*/config/mcp_config.json` |
| **Antigravity** *(Standalone)* | `~/.gemini/config/mcp_config.json` |
| **Claude Code** *(T3 Code & CLI)* | `~/.claude.json` |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| **Cursor** | `~/.cursor/mcp.json` |
| **OpenCode** *(T3 Code & CLI)* | `~/.config/opencode/opencode.json` |
| **Any other MCP client** | Menu bar **Copy Generic MCP Config** (or `cua mcp-config generic`) |

### Terminal setup & usage (optional)

Make sure `~/.local/bin` is on your `PATH`, then you can manage connections, verify health, or drive apps directly from the CLI:

```bash
cua doctor             # verify daemon, peer attestation, TCC permissions, and policy
cua connect --list     # see detected AI clients and connection status
cua connect            # connect all detected AI clients
cua disconnect codex   # cleanly remove my-computer-use from a client config
```

Drive an allowlisted app directly from scripts or Terminal:

```bash
SESSION=$(cua session start --allow com.apple.TextEdit | jq -r .result.session_id)
cua --session "$SESSION" snapshot com.apple.TextEdit
cua --session "$SESSION" click com.apple.TextEdit 0
cua --session "$SESSION" set-value com.apple.TextEdit 2 "Hello"
cua kill               # emergency kill switch (or press Ctrl+Option+Cmd+Esc)
```

> **Tip:** To tune rate limits, session TTL, or screenshot dimensions, click **Edit `policy.toml`…** in the menu bar (`~/.config/my-cua/policy.toml`, mode `0600`) and then **Reload Policy**. If you trigger the kill switch (`Ctrl+Option+Cmd+Esc` or screen lock), click **Resume Automation** in the menu bar when you're ready to continue.

## Development

```bash
make lint       # swift format + clippy pedantic
make test       # Swift & Rust tests
make oracle     # adversarial security & perf checks
make dmg        # build signed DMG (set MCU_CODESIGN_IDENTITY & MCU_NOTARY_PROFILE to notarize)
make uninstall  # remove app and CLI symlink
```
