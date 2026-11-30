#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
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

cargo build --manifest-path "${repo_root}/cli/Cargo.toml" --release --bin cua
mkdir -p "${repo_root}/dist"
cp "${repo_root}/cli/target/release/cua" "${repo_root}/dist/cua"
chmod 755 "${repo_root}/dist/cua"

codesign --force --options runtime "${timestamp_flag[@]}" \
    --identifier dev.mycomputeruse.cli \
    --sign "${identity}" \
    "${repo_root}/dist/cua"
codesign --verify --strict "${repo_root}/dist/cua"
echo "Built and signed ${repo_root}/dist/cua with ${identity}"
