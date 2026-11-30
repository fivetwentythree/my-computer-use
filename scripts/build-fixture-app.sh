#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
config="${1:-release}"
identity="${MCU_CODESIGN_IDENTITY:-}"

if [[ -z "${identity}" ]]; then
    identity="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Apple Development: .*\)"/\1/p' | head -n 1)"
fi
if [[ -z "${identity}" ]]; then
    echo "No Apple Development signing identity found; set MCU_CODESIGN_IDENTITY" >&2
    exit 1
fi

swift build --package-path "${repo_root}/fixtures/FixtureApp" \
    -c "${config}" \
    -Xswiftc -warnings-as-errors

bin_dir="$(swift build --package-path "${repo_root}/fixtures/FixtureApp" -c "${config}" --show-bin-path)"
app_root="${repo_root}/dist/FixtureApp.app"
rm -rf "${app_root}"
mkdir -p "${app_root}/Contents/MacOS"
cp "${bin_dir}/FixtureApp" "${app_root}/Contents/MacOS/FixtureApp"
chmod 755 "${app_root}/Contents/MacOS/FixtureApp"

cat > "${app_root}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>FixtureApp</string>
    <key>CFBundleIdentifier</key>
    <string>dev.mycomputeruse.fixture</string>
    <key>CFBundleName</key>
    <string>FixtureApp</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

plutil -lint "${app_root}/Contents/Info.plist" >/dev/null
codesign --force --deep --options runtime --sign "${identity}" "${app_root}"
codesign --verify --deep --strict "${app_root}"
echo "Built and signed ${app_root} with ${identity}"
