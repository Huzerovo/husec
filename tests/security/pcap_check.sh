#!/usr/bin/env bash
# SEC-001：抓包检查隧道内无明文 CTAP 业务字段。
#
# 用法：sudo tests/security/pcap_check.sh [端口]
# 需要 tshark（或 dumpcap）且有抓包权限（wireshark 组 / CAP_NET_RAW）。
set -euo pipefail

PORT="${1:-19443}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PCAP="$(mktemp /tmp/husec-sec001.XXXXXX.pcapng)"
IFACE="${HUSEC_IFACE:-lo}"

if ! command -v tshark >/dev/null 2>&1; then
    echo "跳过：未安装 tshark"
    exit 0
fi

echo "==> 抓包 ${IFACE} udp/${PORT} → ${PCAP}"
tshark -i "$IFACE" -n -f "udp port ${PORT}" -w "$PCAP" >/dev/null 2>&1 &
TSHARK_PID=$!
sleep 1.5

echo "==> 运行隧道用例"
bash "$ROOT/tests/e2e/tunnel_ctap.sh" >/tmp/husec-sec001-run.log 2>&1 || {
    echo "用例失败，见 /tmp/husec-sec001-run.log"; kill "$TSHARK_PID" 2>/dev/null; exit 1;
}
sleep 1
kill "$TSHARK_PID" 2>/dev/null || true
wait "$TSHARK_PID" 2>/dev/null || true

QUIC=$(tshark -r "$PCAP" -Y quic 2>/dev/null | wc -l | tr -d ' ')
echo "==> QUIC 包数：${QUIC}"

FAIL=0
for marker in FIDO_2_0 FIDO_2_1 example.com public-key tunnel.example webauthn "credential" ; do
    if strings "$PCAP" | grep -q "$marker"; then
        echo "[失败] 抓包中发现明文: $marker"
        FAIL=1
    fi
done

if [ "$QUIC" -eq 0 ]; then
    echo "[失败] 未捕获到 QUIC 流量（检查端口/接口）"
    FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
    echo "SEC-001 未通过（pcap: $PCAP）"
    exit 1
fi
echo "SEC-001 通过：隧道内容均为 QUIC 加密载荷（pcap: $PCAP）"
