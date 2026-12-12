#!/usr/bin/env bash
# 经隧道验证完整 CTAP2 流程（makeCredential → getAssertion → 验签）。
#
# 依赖：python3 + cbor2 + cryptography（仅测试用）。
# 断言：凭据只存在于远程认证端；本地凭据库为空（证明未走回退路径）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d /tmp/husec-tunnel.XXXXXX)"
PORT="${HUSEC_E2E_PORT:-19443}"
LOCAL_PID=""; REMOTE_PID=""; BR_PID=""

cleanup() {
    set +e
    [ -n "$LOCAL_PID" ] && kill "$LOCAL_PID" 2>/dev/null
    [ -n "$REMOTE_PID" ] && kill "$REMOTE_PID" 2>/dev/null
    [ -n "$BR_PID" ] && kill "$BR_PID" 2>/dev/null
    wait 2>/dev/null
    echo "==> 日志保留于 $TMP"
}
trap cleanup EXIT

mkdir -p "$TMP/local-state" "$TMP/remote-state"

cat > "$TMP/local.yaml" <<YAML
version: 1
virtual_authenticator: { enabled: true, uhid_path: "/dev/uhid" }
active_backend: "remote"
policy:
  default_backend: "remote"
  fallback_order: ["remote", "software"]
  allow_remote_create: true
discovery: { mdns_enabled: false }
manual_peers:
  - id: "remote"
    endpoint: "quic://127.0.0.1:$PORT"
software: { key_store: "file", allow_insecure_fallback: true }
approval: { auto_approve: true, auto_approve_uv: true }
tunnel:
  bridge_socket: "$TMP/web.sock"
storage: { state_dir: "$TMP/local-state", audit_dir: "$TMP/local-log" }
YAML

cat > "$TMP/remote.yaml" <<YAML
version: 1
listen: "127.0.0.1:$PORT"
identity: "$TMP/remote-state/identity.pem"
idle_timeout_s: 120
approval: { mode: "per_request", timeout_s: 20 }
backends: { software: { enabled: true } }
discovery: { mdns_enabled: false }
storage: { state_dir: "$TMP/remote-state", audit_dir: "$TMP/remote-log" }
YAML

cd "$ROOT"
cargo build -q -p husecd -p husecctl -p husec-remote -p husec-web-bridge

echo "==> 启动远程认证端"
HUSEC_REMOTE_AUTO_APPROVE=1 "$ROOT/target/debug/husec-remote" \
    --config "$TMP/remote.yaml" --state-dir "$TMP/remote-state" --pair \
    </dev/null >"$TMP/remote.log" 2>&1 &
REMOTE_PID=$!
CODE=""
for _ in $(seq 1 100); do
    CODE="$(grep -oE '配对码 [0-9]{6}' "$TMP/remote.log" | head -1 | grep -oE '[0-9]{6}' || true)"
    [ -n "$CODE" ] && break
    sleep 0.1
done
[ -n "$CODE" ] || { echo "!! 未取得配对码"; cat "$TMP/remote.log"; exit 1; }
echo "    配对码 $CODE"

echo "==> 启动本地守护进程"
RUST_LOG=debug "$ROOT/target/debug/husecd" --config "$TMP/local.yaml" \
    --socket "$TMP/control.sock" --state-dir "$TMP/local-state" \
    </dev/null >"$TMP/local.log" 2>&1 &
LOCAL_PID=$!
for _ in $(seq 1 100); do
    "$ROOT/target/debug/husecctl" --socket "$TMP/control.sock" status >/dev/null 2>&1 && break
    sleep 0.1
done

echo "==> 启动 web-bridge（普通用户）"
"$ROOT/target/debug/husec-web-bridge" --socket "$TMP/web.sock" --identity "$TMP/local-state/identity.pem" >"$TMP/bridge.log" 2>&1 &
BR_PID=$!
CTL=("$ROOT/target/debug/husecctl" --socket "$TMP/control.sock")

echo "==> 配对"
"${CTL[@]}" pair --endpoint "quic://127.0.0.1:$PORT" --code "$CODE" --peer-id remote >/dev/null
"${CTL[@]}" peers

HID=""
for d in /sys/class/hidraw/hidraw*; do
    n="$(basename "$d")"
    if grep -q husec-virtual-authenticator "$d/device/uevent" 2>/dev/null; then
        HID="/dev/$n"
    fi
done
[ -n "$HID" ] || { echo "!! 未找到虚拟认证器"; exit 1; }
echo "==> 使用虚拟设备 $HID"

python3 - "$HID" <<'PY'
import os, select, struct, hashlib, sys
import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

dev = sys.argv[1]
fd = os.open(dev, os.O_RDWR | os.O_NONBLOCK)

def send_packet(pk):
    pk += b'\0' * (64 - len(pk))
    os.write(fd, b'\0' + pk)

def tx(cid, cmd, payload):
    send_packet(struct.pack('>I', cid) + bytes([cmd]) +
                struct.pack('>H', len(payload)) + payload[:57])
    off, seq = 57, 0
    while off < len(payload):
        send_packet(struct.pack('>I', cid) + bytes([seq]) + payload[off:off + 59])
        off += 59
        seq += 1

def rx(cid, timeout=30.0):
    buf, total = b'', None
    while True:
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return None
        d = os.read(fd, 64)
        if d[:4] != struct.pack('>I', cid):
            continue
        if d[4] == 0xBF:
            raise SystemExit(f"CTAPHID 错误 0x{d[7]:02x}")
        if d[4] == 0xBB:  # KEEPALIVE：远程审批期间会持续发送
            continue
        if d[4] & 0x80:
            total = struct.unpack('>H', d[5:7])[0]
            buf = d[7:7 + min(total, 57)]
        else:
            buf += d[5:]
        if total is not None and len(buf) >= total:
            return buf[:total]

tx(0xffffffff, 0x86, b'12345678')
init = rx(0xffffffff)
cid = struct.unpack('>I', init[8:12])[0]

cdh = hashlib.sha256(b'tunnel-challenge-1').digest()
req = {
    1: cdh,
    2: {'id': 'tunnel.example', 'name': 'Tunnel'},
    3: {'id': b'bob-id', 'name': 'bob', 'displayName': 'Bob'},
    4: [{'type': 'public-key', 'alg': -7}],
}
tx(cid, 0x90, b'\x01' + cbor2.dumps(req, canonical=True))
resp = rx(cid)
assert resp[0] == 0, f"makeCredential 失败 0x{resp[0]:02x} hex={resp[:40].hex()}"
m = cbor2.loads(resp[1:])
ad = m[2]
idlen = struct.unpack('>H', ad[53:55])[0]
cred_id = ad[55:55 + idlen]
cose = ad[55 + idlen:]
print(f"    makeCredential ok（fmt={m[1]}，credId {idlen}B）")

cdh2 = hashlib.sha256(b'tunnel-challenge-2').digest()
tx(cid, 0x90, b'\x02' + cbor2.dumps(
    {1: 'tunnel.example', 2: cdh2, 3: [{'id': cred_id, 'type': 'public-key'}]},
    canonical=True))
r2 = rx(cid)
assert r2[0] == 0, f"getAssertion 失败 0x{r2[0]:02x}"
a = cbor2.loads(r2[1:])
assert a[1]['id'] == cred_id

ck = cbor2.loads(cose)
pub = ec.EllipticCurvePublicNumbers(
    int.from_bytes(ck[-2], 'big'), int.from_bytes(ck[-3], 'big'), ec.SECP256R1()
).public_key()
der = a[3]
i, parts = 2, []
for _ in range(2):
    ln = der[i + 1]
    parts.append(int.from_bytes(der[i + 2:i + 2 + ln], 'big'))
    i += 2 + ln
pub.verify(encode_dss_signature(parts[0], parts[1]), a[2] + cdh2,
           ec.ECDSA(hashes.SHA256()))
print("    getAssertion ok，签名验证通过")
os.close(fd)
PY

REMOTE_CREDS=$(sqlite3 "$TMP/remote-state/authn.db" "select count(*) from credentials;")
LOCAL_CREDS=$(sqlite3 "$TMP/local-state/authn.db" "select count(*) from credentials;" 2>/dev/null || echo 0)
echo "==> 远程凭据数=$REMOTE_CREDS，本地凭据数=$LOCAL_CREDS"
[ "$REMOTE_CREDS" -ge 1 ] || { echo "!! 凭据未写到远程认证端"; exit 1; }
[ "$LOCAL_CREDS" -eq 0 ] || { echo "!! 请求走了本地回退，未走隧道"; exit 1; }

echo "==> 通过"
