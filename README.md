# MyComputerUse

A minimal, deeply hardened, standalone macOS computer-use daemon and CLI/MCP bridge built in **Swift 6.2** and **Rust**.

Designed for daily-driver macOS security and ultra-low overhead:
- **Single Trusted Computing Base (TCB):** `MyComputerUse.app` (~680 KB native Swift 6.2 menu bar app) is the sole holder of macOS `Accessibility` and `Screen Recording` TCC grants.
- **Cryptographic IPC Attestation:** Local `0600` Unix domain socket inside a `0700` directory. Every connecting peer is verified via `LOCAL_PEERTOKEN` + `SecCodeCopyGuestWithAttributes` + `CS_RUNTIME` + `LightweightCodeRequirements` (`SecTaskValidateForRequirement`) + Team ID / CDHash pinning, and rejected if carrying injection entitlements (`get-task-allow`, `disable-library-validation`, `allow-dyld-environment-variables`).
- **Default-Deny + Immutable Hard-Deny:** Requires an owner-only `0600` allowlist (`~/.config/my-cua/policy.toml`). Permanently blocks password managers (case-insensitive), Apple Passwords, Keychain Access, System Settings, SecurityAgent, and self-PID. Fails closed on macOS `IsSecureEventInputEnabled()`, screen lock, and hardware kill switch (`⌃⌥⌘⎋`).
- **Lean & Fast:** Batched `AXUIElementCopyMultipleAttributeValues`, GPU-downscaled `SCScreenshotManager` with black-box `AXSecureTextField` masking, persistent authenticated MCP UDS connection, flat RSS across runs, and `0` leaked bytes verified via `leaks --atExit`.
- **Standalone & Future-Proof:** One thin Rust `cua` binary (`#![forbid(unsafe_code)]`, ~2.3 MB) exposing both a stateful CLI and a standard MCP stdio server (`cua mcp`) that plugs into Claude Code, Codex, Cursor, OpenCode, or any future agent.

---

## Install & Use in 60 Seconds

### Option A: Drag-and-Drop DMG (End Users)
1. Open `dist/MyComputerUse-0.1.0-arm64.dmg` and drag **MyComputerUse.app** into **Applications**.
2. Launch **MyComputerUse.app** (a shield icon appears in your menu bar).
3. Click the shield icon in the menu bar:
   - Click **Grant Accessibility Permission…** and enable `MyComputerUse`.
   - Click **Grant Screen Recording Permission…** and enable `MyComputerUse`.
   - Click **Install CLI (`~/.local/bin/cua`)**.
   - Click **Allowed Apps → Add App…** (or pick any app under **Running Apps**) to allowlist apps with one click—no bundle IDs or manual TOML editing needed.
4. Verify in Terminal:
   ```bash
   cua doctor
   ```

### Option B: Build & Install from Source
Requires macOS 14+, Swift 6.2+, Rust 1.85+, and a valid `Apple Development` or `Developer ID Application` signing certificate in your Keychain.

```bash
make install          # builds, signs, installs /Applications/MyComputerUse.app & ~/.local/bin/cua
make dmg              # produces dist/MyComputerUse-0.1.0-arm64.dmg + .sha256
```

---

## Connect to Any AI Agent (MCP Stdio)

Generate ready-to-paste config snippets for your client:

```bash
cua mcp-config claude
cua mcp-config codex
cua mcp-config cursor
cua mcp-config generic
```

Or use the CLI directly from scripts or agents:

```bash
cua status
SESSION=$(cua session start --allow com.apple.TextEdit | jq -r .result.session_id)
cua --session "$SESSION" snapshot com.apple.TextEdit
cua --session "$SESSION" click com.apple.TextEdit 0
cua --session "$SESSION" set-value com.apple.TextEdit 2 "Hello world"
cua kill   # emergency revoke (or press Ctrl+Option+Cmd+Esc)
```

---

## Policy (`~/.config/my-cua/policy.toml`)

`MyComputerUse.app` creates a strict default-deny `0600` policy file on first launch (or run `cua init`). Only a human editing this file and clicking **Reload Policy** in the menu bar can widen allowed apps—agents cannot modify or reload policy over IPC.

```toml
allowed_bundle_ids = ["com.apple.TextEdit"]
allow_coordinate_clicks = false
max_session_ttl_seconds = 1800
max_actions_per_session = 200
max_actions_per_minute = 60
ax_timeout_seconds = 1.5
max_screenshot_dimension = 1024
jpeg_quality = 0.78
redact_secrets = true
```

---

## Public Release Notarization (Developer ID)

To distribute a Gatekeeper-approved DMG that anyone can download and run with zero macOS warnings:

```bash
export MCU_CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
export MCU_NOTARY_PROFILE="your-notarytool-profile"
make dmg
```

---

## Verification & Development

```bash
make lint             # swift format --strict + cargo clippy -- -D warnings -W clippy::pedantic
make test             # Swift Testing + Rust workspace & proptest
make oracle           # Adversarial security & performance oracle (writes artifacts/after.json)
make uninstall        # Removes /Applications/MyComputerUse.app and ~/.local/bin/cua
```
