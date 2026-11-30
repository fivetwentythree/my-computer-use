#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="${1:-0.1.0}"
arch="$(uname -m)"
app_src="${repo_root}/dist/MyComputerUse.app"
dmg_out="${repo_root}/dist/MyComputerUse-${version}-${arch}.dmg"
identity="${MCU_CODESIGN_IDENTITY:-}"

if [[ ! -d "${app_src}" ]]; then
    echo "Missing ${app_src}; run 'make all' first" >&2
    exit 1
fi
if [[ ! -x "${app_src}/Contents/Helpers/cua" ]]; then
    echo "Missing bundled CLI inside ${app_src}/Contents/Helpers/cua" >&2
    exit 1
fi

if [[ -z "${identity}" ]]; then
    identity="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Developer ID Application: .*\)"/\1/p' | head -n 1)"
fi
if [[ -z "${identity}" ]]; then
    identity="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Apple Development: .*\)"/\1/p' | head -n 1)"
fi

stage="$(mktemp -d "/tmp/mcu-dmg.XXXXXX")"
trap 'rm -rf "${stage}"' EXIT

ditto "${app_src}" "${stage}/MyComputerUse.app"
ln -s /Applications "${stage}/Applications"
cat > "${stage}/QUICKSTART.txt" <<'TXT'
MyComputerUse — Hardened macOS Computer-Use Daemon & CLI
========================================================

1. Drag MyComputerUse.app into Applications.
2. Open MyComputerUse.app (a shield icon appears in your menu bar).
3. Click the shield icon:
   - Grant Accessibility Permission…
   - Grant Screen Recording Permission…
   - Click "Install CLI (~/.local/bin/cua)"
   - Click "Edit policy.toml…" and add only the bundle IDs you trust
     (e.g. allowed_bundle_ids = ["com.apple.TextEdit"]), then click "Reload Policy".
4. Verify in Terminal:
   cua doctor
5. Connect any MCP client (Claude Code, Codex, Cursor, etc.):
   cua mcp-config claude
   cua mcp-config codex
   cua mcp-config cursor

Emergency hardware kill switch at any time: Ctrl + Option + Cmd + Esc
TXT

rm -f "${dmg_out}"
hdiutil create \
    -volname "MyComputerUse ${version}" \
    -srcfolder "${stage}" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "${dmg_out}" >/dev/null

if [[ -n "${identity}" ]]; then
    codesign --force --sign "${identity}" "${dmg_out}"
fi

# Optional Apple notarization + stapling for public Developer ID releases.
if [[ -n "${MCU_NOTARY_PROFILE:-}" ]]; then
    xcrun notarytool submit "${dmg_out}" --keychain-profile "${MCU_NOTARY_PROFILE}" --wait
    xcrun stapler staple "${dmg_out}"
    xcrun stapler validate "${dmg_out}"
fi

shasum -a 256 "${dmg_out}" | tee "${dmg_out}.sha256"
echo "Packaged ${dmg_out}"
