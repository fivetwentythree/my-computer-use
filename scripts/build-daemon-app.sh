#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
config="${1:-release}"
identity="${MCU_CODESIGN_IDENTITY:-}"

if [[ -z "${identity}" ]]; then
    identity="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Developer ID Application: .*\)"/\1/p' | head -n 1)"
fi
if [[ -z "${identity}" ]]; then
    identity="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Apple Development: .*\)"/\1/p' | head -n 1)"
fi
if [[ -z "${identity}" ]]; then
    echo "No codesigning identity found; set MCU_CODESIGN_IDENTITY" >&2
    exit 1
fi

timestamp_flag=()
if [[ "${identity}" == "Developer ID Application:"* ]]; then
    timestamp_flag=(--timestamp)
fi

swift build --package-path "${repo_root}/daemon" \
    -c "${config}" \
    --product MyComputerUse \
    -Xswiftc -warnings-as-errors

bin_dir="$(swift build --package-path "${repo_root}/daemon" -c "${config}" --show-bin-path)"
app_root="${repo_root}/dist/MyComputerUse.app"
rm -rf "${app_root}"
mkdir -p "${app_root}/Contents/MacOS" "${app_root}/Contents/Resources" "${app_root}/Contents/Helpers"
cp "${bin_dir}/MyComputerUse" "${app_root}/Contents/MacOS/MyComputerUse"
chmod 755 "${app_root}/Contents/MacOS/MyComputerUse"

# Build native macOS .icns app icon from assets/app-icon.png
swift "${repo_root}/scripts/generate-icon.swift" \
    "${repo_root}/assets/app-icon.png" \
    "${app_root}/Contents/Resources/AppIcon.icns"

# Embed the signed Rust CLI helper inside the .app bundle if built
if [[ -x "${repo_root}/dist/cua" ]]; then
    cp "${repo_root}/dist/cua" "${app_root}/Contents/Helpers/cua"
    chmod 755 "${app_root}/Contents/Helpers/cua"
    codesign --force --options runtime "${timestamp_flag[@]}" \
        --identifier dev.mycomputeruse.cli \
        --sign "${identity}" \
        "${app_root}/Contents/Helpers/cua"
fi

cat > "${app_root}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDisplayName</key>
    <string>MyComputerUse</string>
    <key>CFBundleExecutable</key>
    <string>MyComputerUse</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>dev.mycomputeruse.daemon</string>
    <key>CFBundleName</key>
    <string>MyComputerUse</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

plutil -lint "${app_root}/Contents/Info.plist" >/dev/null
codesign --force --options runtime "${timestamp_flag[@]}" --sign "${identity}" "${app_root}"
codesign --verify --deep --strict "${app_root}"
if [[ -x "${app_root}/Contents/Helpers/cua" ]]; then
    codesign --verify --strict "${app_root}/Contents/Helpers/cua"
fi
echo "Built and signed ${app_root} with ${identity}"
