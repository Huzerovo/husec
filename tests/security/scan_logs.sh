#!/usr/bin/env bash
# SEC-002：日志红线扫描。发现疑似密钥/PIN/签名原文即失败。
set -euo pipefail

DIR="${1:-/var/log/husec}"
FAIL=0

scan() {
    local pattern="$1" desc="$2"
    if grep -rInE "$pattern" "$DIR" 2>/dev/null | head -5 | grep -q .; then
        echo "[失败] 发现疑似 $desc"
        grep -rInE "$pattern" "$DIR" 2>/dev/null | head -5
        FAIL=1
    else
        echo "[通过] 未发现 $desc"
    fi
}

echo "扫描目录：$DIR"
if [ ! -d "$DIR" ]; then
    echo "扫描失败：目录不存在"
    exit 2
fi

scan "BEGIN (EC |RSA |)PRIVATE KEY" "私钥 PEM"
scan "pinHash|pin_hash|sharedSecret|shared_secret" "PIN/共享密钥字段"
scan "\"privateKey\"|\"private_key\"|\"d\"\s*:\s*\"" "私钥字段"
scan "\"signature\"\s*:" "签名原文"
scan "\"clientDataJSON\"|clientDataJSON" "clientDataJSON 原文"
scan "\"authData\"\s*:" "authData 原文"
scan "指纹模板|biometric_template|fingertemplate" "生物特征模板"

if [ "$FAIL" -ne 0 ]; then
    echo "SEC-002 未通过"
    exit 1
fi
echo "SEC-002 通过"
