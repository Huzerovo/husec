#!/usr/bin/env bash
# 本地↔远程回环验收：配对 → 远程后端 → 经隧道读取 getInfo。
# 需要已编译的 husecd / husecctl / husec-remote，或直接运行本脚本自动编译。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d /tmp/husec-e2e.XXXXXX)"
PORT="${HUSEC_E2E_PORT:-18443}"
SOCK="$TMP/control.sock"
LOCAL_PID=""
REMOTE_PID=""
BR_PID=""

cleanup() {
    set +e
    [ -n "$LOCAL_PID" ] && kill "$LOCAL_PID" 2>/dev/null
    [ -n "$REMOTE_PID" ] && kill "$REMOTE_PID" 2>/dev/null
    [ -n "$BR_PID" ] && kill "$BR_PID" 2>/dev/null
    wait 2>/dev/null
    echo "==> 日志保留于 $TMP"
}
trap cleanup EXIT

echo "==> 编译"
cd "$ROOT"
cargo build -q -p husecd -p husecctl -p husec-remote -p husec-web-bridge

cat > "$TMP/local.yaml" <<YAML
version: 1
virtual_authenticator:
  enabled: true
  uhid_path: "$TMP/uhid-nonexistent"
active_backend: "software"
policy:
  default_backend: "software"
  fallback_order: ["remote", "software", "hardware"]
  allow_remote_create: false
discovery:
  mdns_enabled: false
manual_peers:
  - id: "remote"
    endpoint: "quic://127.0.0.1:$PORT"
tunnel:
  max_frame_payload: 32768
  idle_timeout_s: 60
  session_max_s: 3600
  approval_timeout_s: 10
  connect_timeout_s: 5
  bridge_socket: "$TMP/web.sock"
software:
  key_store: "file"
  allow_insecure_fallback: true
approval:
  auto_approve: true
  auto_approve_uv: true
  timeout_s: 10
storage:
  state_dir: "$TMP/local-state"
  audit_dir: "$TMP/local-log"
  audit_retention_days: 7
  audit_max_bytes: 1048576
YAML

cat > "$TMP/remote.yaml" <<YAML
version: 1
listen: "127.0.0.1:$PORT"
identity: "$TMP/remote-state/identity.pem"
max_frame_payload: 32768
idle_timeout_s: 60
approval:
  mode: "per_request"
  show_rp_id: true
  timeout_s: 10
  remember_ttl_s: 3600
backends:
  software:
    enabled: true
discovery:
  mdns_enabled: false
storage:
  state_dir: "$TMP/remote-state"
  audit_dir: "$TMP/remote-log"
  audit_retention_days: 7
  audit_max_bytes: 1048576
YAML

echo "==> 启动远程认证端"
HUSEC_REMOTE_AUTO_APPROVE=1 "$ROOT/target/debug/husec-remote" \
    --config "$TMP/remote.yaml" --state-dir "$TMP/remote-state" --pair \
    >"$TMP/remote.log" 2>&1 &
REMOTE_PID=$!

CODE=""
for _ in $(seq 1 100); do
    CODE="$(grep -oE '配对码 [0-9]{6}' "$TMP/remote.log" | head -1 | grep -oE '[0-9]{6}' || true)"
    [ -n "$CODE" ] && break
    sleep 0.1
done
if [ -z "$CODE" ]; then
    echo "!! 未能获取配对码"; cat "$TMP/remote.log"; exit 1
fi
echo "    配对码: $CODE"

echo "==> 启动本地守护进程"
"$ROOT/target/debug/husecd" --config "$TMP/local.yaml" --socket "$SOCK" --state-dir "$TMP/local-state" \
    >"$TMP/local.log" 2>&1 &
LOCAL_PID=$!

for _ in $(seq 1 100); do
    "$ROOT/target/debug/husecctl" --socket "$SOCK" status >/dev/null 2>&1 && break
    sleep 0.1
done

echo "==> 启动 web-bridge（普通用户）"
"$ROOT/target/debug/husec-web-bridge" --socket "$TMP/web.sock" --identity "$TMP/local-state/identity.pem" >"$TMP/bridge.log" 2>&1 &
BR_PID=$!
CTL=("$ROOT/target/debug/husecctl" --socket "$SOCK")

echo "==> 本地状态"
"${CTL[@]}" status

echo "==> 自检（本地）"
"${CTL[@]}" selftest

echo "==> 配对"
"${CTL[@]}" pair --endpoint "quic://127.0.0.1:$PORT" --code "$CODE" --peer-id remote

echo "==> 已配对设备"
"${CTL[@]}" peers

echo "==> 切换远程后端"
"${CTL[@]}" switch remote

echo "==> 经隧道自检（远程 getInfo）"
"${CTL[@]}" selftest

echo "==> 撤销配对"
"${CTL[@]}" revoke remote

echo "==> 通过"
