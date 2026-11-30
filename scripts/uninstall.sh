#!/usr/bin/env bash
set -euo pipefail

pkill -x MyComputerUse 2>/dev/null || true
rm -rf "/Applications/MyComputerUse.app"
rm -f "${HOME}/.local/bin/cua"
rm -rf "${HOME}/Library/Application Support/MyComputerUse/run"
echo "Removed /Applications/MyComputerUse.app and ~/.local/bin/cua."
echo "Your policy (~/.config/my-cua/policy.toml) and audit logs (~/Library/Logs/MyComputerUse) were preserved."
