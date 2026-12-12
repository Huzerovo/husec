#!/usr/bin/env bash
# 构建 .deb 安装包。
# 用法：./packaging/deb/build.sh [VERSION]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
STAGE="$ROOT/target/deb/husec_${VERSION}_${ARCH}"
OUT="$ROOT/target/deb"

cd "$ROOT"
echo "==> 编译 release 二进制"
cargo build --release -p husecd -p husecctl -p husec-remote -p husec-web-bridge

echo "==> 组装包目录"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -r "$ROOT/packaging/deb/husec/." "$STAGE/"
install -Dm755 "$ROOT/target/release/husecd" "$STAGE/usr/bin/husecd"
install -Dm755 "$ROOT/target/release/husecctl" "$STAGE/usr/bin/husecctl"
install -Dm755 "$ROOT/target/release/husec-remote" "$STAGE/usr/bin/husec-remote"
install -Dm755 "$ROOT/target/release/husec-web-bridge" "$STAGE/usr/bin/husec-web-bridge"

install -Dm644 "$STAGE/etc/husec/config.yaml" "$STAGE/usr/share/husec/config.yaml.example"
install -Dm644 "$STAGE/etc/husec/remote.yaml" "$STAGE/usr/share/husec/remote.yaml.example"
install -Dm644 "$ROOT/README.md" "$STAGE/usr/share/doc/husec/README.md"
install -Dm644 "$ROOT/docs/PROTOCOL.md" "$STAGE/usr/share/doc/husec/PROTOCOL.md"

sed -i "s/^Version:.*/Version: ${VERSION}/" "$STAGE/DEBIAN/control"
sed -i "s/^Architecture:.*/Architecture: ${ARCH}/" "$STAGE/DEBIAN/control"

# 计算安装体积
SIZE="$(du -sk "$STAGE" | cut -f1)"
sed -i "s/^Installed-Size:.*/Installed-Size: ${SIZE}/" "$STAGE/DEBIAN/control"

chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm" 2>/dev/null || true

mkdir -p "$OUT"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT/husec_${VERSION}_${ARCH}.deb"
echo "==> 已生成 $OUT/husec_${VERSION}_${ARCH}.deb"
