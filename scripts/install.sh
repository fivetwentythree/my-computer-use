#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
app_src="${repo_root}/dist/MyComputerUse.app"
app_dest="/Applications/MyComputerUse.app"
bin_dir="${HOME}/.local/bin"
bin_link="${bin_dir}/cua"

if [[ ! -d "${app_src}" || ! -x "${app_src}/Contents/Helpers/cua" ]]; then
    echo "Building release artifacts..."
    make -C "${repo_root}" all
fi

echo "Installing MyComputerUse.app -> ${app_dest}"
pkill -x MyComputerUse 2>/dev/null || true
rm -rf "${app_dest}"
ditto "${app_src}" "${app_dest}"
codesign --verify --deep --strict "${app_dest}"

mkdir -p "${bin_dir}"
ln -sf "${app_dest}/Contents/Helpers/cua" "${bin_link}"
echo "Linked ${bin_link} -> ${app_dest}/Contents/Helpers/cua"

"${bin_link}" init
open "${app_dest}"
sleep 0.5
"${bin_link}" doctor || true
echo ""
echo "If ~/.local/bin is not in your PATH, add: export PATH=\"\$HOME/.local/bin:\$PATH\""
