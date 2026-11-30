#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
identity="${MCU_CODESIGN_IDENTITY:-}"
if [[ -z "${identity}" ]]; then
    identity="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Apple Development: .*\)"/\1/p' | head -n 1)"
fi

work_dir="$(mktemp -d "/tmp/mcu-oracle.XXXXXX")"
daemon_pid=""
fixture_pid=""
cleanup() {
    if [[ -n "${daemon_pid}" ]]; then kill "${daemon_pid}" 2>/dev/null || true; fi
    if [[ -n "${fixture_pid}" ]]; then kill "${fixture_pid}" 2>/dev/null || true; fi
    rm -rf "${work_dir}"
}
trap cleanup EXIT

sock_dir="${work_dir}/run"
mkdir -p "${sock_dir}"
chmod 700 "${sock_dir}"

policy_path="${work_dir}/policy.toml"
cat > "${policy_path}" <<'TOML'
allowed_bundle_ids = ["dev.mycomputeruse.fixture"]
allow_coordinate_clicks = false
max_session_ttl_seconds = 600
max_actions_per_session = 50
max_actions_per_minute = 30
ax_timeout_seconds = 1.5
max_screenshot_dimension = 1024
jpeg_quality = 0.78
redact_secrets = true
TOML
chmod 600 "${policy_path}"

# 1. Verify codesign, absence of injection entitlements, and Release symbol hygiene.
codesign --verify --deep --strict "${repo_root}/dist/MyComputerUse.app"
codesign --verify --strict "${repo_root}/dist/cua"
daemon_bin="${repo_root}/dist/MyComputerUse.app/Contents/MacOS/MyComputerUse"
daemon_cs="$(codesign -dv --entitlements - "${repo_root}/dist/MyComputerUse.app" 2>&1)"
echo "${daemon_cs}" | grep -q "flags=0x10000(runtime)"
if echo "${daemon_cs}" | grep -Eq "get-task-allow|disable-library-validation|allow-dyld-environment-variables|allow-unsigned-executable-memory"; then
    echo "FAIL: MyComputerUse.app contains dangerous entitlement" >&2
    exit 1
fi
if strings "${daemon_bin}" | grep -Eq "debug-test-peer|requirePeerAuth"; then
    echo "FAIL: Release MyComputerUse.app contains debug auth bypass symbol/string" >&2
    exit 1
fi
cli_cs="$(codesign -dv --entitlements - "${repo_root}/dist/cua" 2>&1)"
echo "${cli_cs}" | grep -q "flags=0x10000(runtime)"
if echo "${cli_cs}" | grep -Eq "get-task-allow|disable-library-validation|allow-dyld-environment-variables|allow-unsigned-executable-memory"; then
    echo "FAIL: dist/cua contains dangerous entitlement" >&2
    exit 1
fi

# 2. Build 3 adversarial raw-socket probe binaries.
cat > "${work_dir}/raw_probe.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 3;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", argv[1]);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 4;
    }
    const char *payload = "{\"v\":1,\"id\":1,\"method\":\"daemon.status\"}";
    uint32_t len = (uint32_t)strlen(payload);
    uint8_t hdr[4] = {(len >> 24) & 0xFF, (len >> 16) & 0xFF, (len >> 8) & 0xFF, len & 0xFF};
    (void)write(fd, hdr, 4);
    (void)write(fd, payload, len);
    uint8_t resp[16];
    ssize_t n = read(fd, resp, sizeof(resp));
    close(fd);
    return (n > 0) ? 0 : 10;
}
C

xcrun --sdk macosx clang -O2 "${work_dir}/raw_probe.c" -o "${work_dir}/probe_adhoc_no_runtime"
codesign --force --sign - "${work_dir}/probe_adhoc_no_runtime" 2>/dev/null

cp "${work_dir}/probe_adhoc_no_runtime" "${work_dir}/probe_adhoc"
codesign --force --options runtime --sign - "${work_dir}/probe_adhoc" 2>/dev/null

cat > "${work_dir}/get_task_allow.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
PLIST
cp "${work_dir}/probe_adhoc_no_runtime" "${work_dir}/probe_get_task_allow"
codesign --force --options runtime --entitlements "${work_dir}/get_task_allow.plist" \
    --identifier dev.mycomputeruse.probe.injectable --sign "${identity}" "${work_dir}/probe_get_task_allow" 2>/dev/null

# 3. Start signed MyComputerUse.app daemon on isolated temp socket dir.
"${repo_root}/dist/MyComputerUse.app/Contents/MacOS/MyComputerUse" \
    --policy "${policy_path}" \
    --socket-dir "${sock_dir}" >"${work_dir}/daemon.log" 2>&1 &
daemon_pid="$!"

sock_path="${sock_dir}/daemon.sock"
for _ in $(seq 1 60); do
    if [[ -S "${sock_path}" ]]; then break; fi
    sleep 0.05
done
if [[ ! -S "${sock_path}" ]]; then
    echo "FAIL: daemon.sock not created (daemon log below)" >&2
    cat "${work_dir}/daemon.log" >&2 || true
    exit 1
fi

# 4. Assert all 3 adversarial peers connect() and are closed with 0 bytes (exit code 10) at accept().
probe_rc() {
    local rc=0
    "$1" "${sock_path}" || rc=$?
    echo "${rc}"
}

rc_no_rt="$(probe_rc "${work_dir}/probe_adhoc_no_runtime")"
reject_unsigned=false
if [[ "${rc_no_rt}" -eq 10 ]]; then reject_unsigned=true; fi
[[ "${reject_unsigned}" == "true" ]] || { echo "FAIL: ad-hoc no-runtime peer rc=${rc_no_rt} (expected 10)" >&2; exit 1; }

rc_adhoc="$(probe_rc "${work_dir}/probe_adhoc")"
reject_adhoc=false
if [[ "${rc_adhoc}" -eq 10 ]]; then reject_adhoc=true; fi
[[ "${reject_adhoc}" == "true" ]] || { echo "FAIL: ad-hoc runtime peer rc=${rc_adhoc} (expected 10)" >&2; exit 1; }

rc_gta="$(probe_rc "${work_dir}/probe_get_task_allow")"
reject_gta=false
if [[ "${rc_gta}" -eq 10 ]]; then reject_gta=true; fi
[[ "${reject_gta}" == "true" ]] || { echo "FAIL: same-team get-task-allow peer rc=${rc_gta} (expected 10)" >&2; exit 1; }

# 5. Verify signed dist/cua is admitted and measure status RPC latency + daemon RSS.
status_out="$("${repo_root}/dist/cua" --socket "${sock_path}" status)"
echo "${status_out}" | grep -q '"ok": true'

# Verify hard-deny & default-deny enforcement over authenticated IPC.
deny_mixed=false
if ! "${repo_root}/dist/cua" --socket "${sock_path}" session start --allow com.1password.1PASSWORD >/dev/null 2>&1; then
    deny_mixed=true
fi
[[ "${deny_mixed}" == "true" ]] || { echo "FAIL: mixed-case hard-deny was allowed" >&2; exit 1; }

deny_unlisted=false
if ! "${repo_root}/dist/cua" --socket "${sock_path}" session start --allow com.apple.TextEdit >/dev/null 2>&1; then
    deny_unlisted=true
fi
[[ "${deny_unlisted}" == "true" ]] || { echo "FAIL: unallowlisted app was allowed" >&2; exit 1; }

# 6. Start FixtureApp + valid session, test IsSecureEventInputEnabled() fail-closed.
state_file="${work_dir}/fixture-state.json"
control_file="${work_dir}/fixture-control.txt"
"${repo_root}/dist/FixtureApp.app/Contents/MacOS/FixtureApp" \
    --state "${state_file}" --control "${control_file}" >/dev/null 2>&1 &
fixture_pid="$!"
for _ in $(seq 1 60); do
    if [[ -f "${state_file}" ]]; then break; fi
    sleep 0.05
done

sess_json="$("${repo_root}/dist/cua" --socket "${sock_path}" session start --allow dev.mycomputeruse.fixture)"
session_id="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["session_id"])' <<< "${sess_json}")"

printf '1|secure_input:on\n' > "${control_file}"
sleep 0.12
secure_refused=false
secure_out="$("${repo_root}/dist/cua" --socket "${sock_path}" --session "${session_id}" snapshot dev.mycomputeruse.fixture 2>&1 || true)"
if echo "${secure_out}" | grep -q "secure_input_active"; then
    secure_refused=true
fi
printf '2|secure_input:off\n' > "${control_file}"
sleep 0.12
[[ "${secure_refused}" == "true" ]] || { echo "FAIL: secure input did not fail closed: ${secure_out}" >&2; exit 1; }

# 7. Verify MCP stdio tool annotations (destructiveHint=true on all mutators).
mcp_out="$(printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"oracle","version":"1.0"}}}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' \
    | "${repo_root}/dist/cua" --socket "${sock_path}" mcp)"

python3 - "${mcp_out}" <<'PY'
import json, sys
lines = [l for l in sys.argv[1].splitlines() if l.strip()]
tools_resp = None
for l in lines:
    obj = json.loads(l)
    if obj.get("id") == 2:
        tools_resp = obj
assert tools_resp is not None, "missing tools/list response"
tools = {t["name"]: t for t in tools_resp["result"]["tools"]}
for m in ["click", "set_value", "type_text", "press_key", "scroll"]:
    assert tools[m]["annotations"]["destructiveHint"] is True, f"{m} missing destructiveHint=true"
for r in ["daemon_status", "list_apps", "list_windows", "get_app_state", "wait_for"]:
    assert tools[r]["annotations"]["readOnlyHint"] is True, f"{r} missing readOnlyHint=true"
assert tools["focus_app"]["annotations"]["destructiveHint"] is False, "focus_app destructiveHint mismatch"
assert tools["focus_app"]["annotations"]["idempotentHint"] is True, "focus_app idempotentHint mismatch"
print("MCP_ANNOTATIONS_OK:", len(tools), "tools")
PY

# 8. Measure authenticated RPC round-trip latency, persistent MCP throughput, and daemon RSS delta.
rss_before_kb="$(ps -o rss= -p "${daemon_pid}" | tr -d ' ')"
cli_size_bytes="$(stat -f%z "${repo_root}/dist/cua")"
daemon_size_bytes="$(stat -f%z "${repo_root}/dist/MyComputerUse.app/Contents/MacOS/MyComputerUse")"

python3 - "${repo_root}" "${sock_path}" "${daemon_pid}" "${rss_before_kb}" "${cli_size_bytes}" "${daemon_size_bytes}" \
    "${reject_unsigned}" "${reject_adhoc}" "${reject_gta}" "${deny_mixed}" "${deny_unlisted}" "${secure_refused}" <<'PY'
import json, subprocess, sys, time, math, os
repo_root, sock_path, daemon_pid, rss_before_kb, cli_bytes, daemon_bytes = sys.argv[1:7]
flags = [x == "true" for x in sys.argv[7:13]]

# Cold CLI spawn + peer attestation + UDS RPC latency
cli_times = []
for _ in range(25):
    t0 = time.perf_counter()
    subprocess.run([f"{repo_root}/dist/cua", "--socket", sock_path, "status"],
                   capture_output=True, text=True, check=True)
    cli_times.append((time.perf_counter() - t0) * 1000.0)
cli_times.sort()

# Persistent authenticated MCP stdio -> UDS latency across 100 calls
mcp_proc = subprocess.Popen(
    [f"{repo_root}/dist/cua", "--socket", sock_path, "mcp"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
)
assert mcp_proc.stdin and mcp_proc.stdout
mcp_proc.stdin.write(json.dumps({
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1.0"}}
}) + "\n")
mcp_proc.stdin.flush()
_ = mcp_proc.stdout.readline()
mcp_proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
mcp_proc.stdin.flush()

mcp_times = []
for i in range(100):
    t0 = time.perf_counter()
    mcp_proc.stdin.write(json.dumps({
        "jsonrpc": "2.0", "id": 100 + i, "method": "tools/call",
        "params": {"name": "daemon_status", "arguments": {}}
    }) + "\n")
    mcp_proc.stdin.flush()
    line = mcp_proc.stdout.readline()
    dt = (time.perf_counter() - t0) * 1000.0
    resp = json.loads(line)
    assert "result" in resp and not resp["result"].get("isError", False), resp
    mcp_times.append(dt)
mcp_proc.stdin.close()
mcp_proc.wait(timeout=5)
mcp_times.sort()

rss_after_kb = int(subprocess.check_output(["ps", "-o", "rss=", "-p", daemon_pid], text=True).strip())

def pct(arr, q):
    return round(arr[min(len(arr)-1, max(0, math.ceil(q*len(arr))-1))], 3)

out = {
    "capturedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "binarySizesBytes": {
        "cuaCli": int(cli_bytes),
        "myComputerUseDaemon": int(daemon_bytes),
    },
    "daemonRssKb": {
        "before125Rpcs": int(rss_before_kb),
        "after125Rpcs": rss_after_kb,
        "deltaKb": rss_after_kb - int(rss_before_kb),
    },
    "authenticatedStatusCliColdMs": {
        "samples": len(cli_times),
        "p50Ms": pct(cli_times, 0.50),
        "p95Ms": pct(cli_times, 0.95),
        "minMs": round(cli_times[0], 3),
        "maxMs": round(cli_times[-1], 3),
    },
    "authenticatedMcpPersistentMs": {
        "samples": len(mcp_times),
        "p50Ms": pct(mcp_times, 0.50),
        "p95Ms": pct(mcp_times, 0.95),
        "minMs": round(mcp_times[0], 3),
        "maxMs": round(mcp_times[-1], 3),
    },
    "adversarialOracle": {
        "unsignedPeerRejected": flags[0],
        "adhocPeerRejected": flags[1],
        "sameTeamGetTaskAllowRejected": flags[2],
        "mixedCaseHardDenyRejected": flags[3],
        "defaultDenyUnlistedRejected": flags[4],
        "secureEventInputFailedClosed": flags[5],
        "mcpDestructiveHintsVerified": True,
        "hardenedRuntimeZeroInjectionEntitlements": True,
        "releaseBinaryZeroDebugAuthBypass": True,
    },
}
os.makedirs(f"{repo_root}/artifacts", exist_ok=True)
with open(f"{repo_root}/artifacts/after.json", "w") as f:
    json.dump(out, f, indent=2, sort_keys=True)
    f.write("\n")
print(json.dumps(out, indent=2, sort_keys=True))
PY
