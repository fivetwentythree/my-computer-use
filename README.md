# MyComputerUse

I wanted AI agents to actually use apps on my daily-driver Mac without handing them the keys to 1Password, Keychain, or an open local socket. Existing tools felt way too loose for a real personal machine, so I built the one I wanted to run myself.

It is two small native pieces:

- **`MyComputerUse.app`** (Swift 6.2, ~740 KB): a quiet menu bar app that is the *only* thing holding your Accessibility and Screen Recording permissions.
- **`cua`** (Rust, ~2.4 MB): a fast CLI and MCP stdio server that connects Claude Code, Codex, Cursor, or your own scripts to the daemon.

## Why I trust it on my own Mac

- **Default-deny.** Nothing is controllable until you explicitly allow it from the menu bar (`Allowed Apps -> Add App...` or `Running Apps`). Agents cannot edit or reload the allowlist.
- **Hard-blocked sensitive apps.** Password managers, Apple Passwords, Keychain Access, System Settings, and SecurityAgent are permanently off-limits.
- **Verified local IPC.** Every client connecting over the Unix socket is checked with macOS code signing, Hardened Runtime, Team ID / CDHash, and rejected if it has debugger/injection entitlements.
- **Instant kill switch.** Press `Ctrl+Option+Cmd+Esc` at any time (or lock your screen) to revoke every active session immediately. Automation also pauses automatically whenever macOS Secure Event Input is active, and password fields are never read or exposed in screenshots.
- **Tiny footprint.** Batched Accessibility reads, GPU-downscaled screenshots, flat memory usage, and zero network ports open.

## Get started

### Install

Open the `.dmg` and drag **MyComputerUse.app** into **Applications**, or build and install straight from source (needs macOS 14+, Swift 6.2+, Rust, and a signing cert in your Keychain):

```bash
make install
```

### Set up

1. Open **MyComputerUse.app** and click the shield icon in your menu bar.
2. Grant **Accessibility** and **Screen Recording** when prompted.
3. Click **Install CLI (`~/.local/bin/cua`)**.
4. Pick the apps you want agents to use under **Allowed Apps**.
5. Check everything is green:

```bash
cua doctor
```

### Connect your agent

```bash
cua mcp-config claude
cua mcp-config codex
cua mcp-config cursor
```

Or drive it straight from the terminal:

```bash
SESSION=$(cua session start --allow com.apple.TextEdit | jq -r .result.session_id)
cua --session "$SESSION" snapshot com.apple.TextEdit
cua --session "$SESSION" click com.apple.TextEdit 0
cua --session "$SESSION" set-value com.apple.TextEdit 2 "Hello"
cua kill
```

## Development

```bash
make lint       # swift format + clippy pedantic
make test       # Swift & Rust tests
make oracle     # adversarial security & perf checks
make dmg        # build signed DMG (set MCU_CODESIGN_IDENTITY & MCU_NOTARY_PROFILE to notarize)
make uninstall  # remove app and CLI symlink
```
