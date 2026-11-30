#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VERSION="$(git describe --tags --abbrev=0 2>/dev/null || echo 0.10.23)"
VERSION="${VERSION#v}"
BUILDDATE="$(date +%s)"
DIST_DIR="$SCRIPT_DIR/dist"
mkdir -p "$DIST_DIR"

BUILD_DIR="$(mktemp -d)"
PKGDIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR" "$PKGDIR"' EXIT

echo "=== 正在构建 xdns-bpf (${VERSION}) ==="
cmake -B "$BUILD_DIR" -S . -DXDNS_MODE=HOST -DXDNS_BUILD_BPF=ON
cmake --build "$BUILD_DIR" -j"$(nproc)"

if [ ! -f "$BUILD_DIR/xdns-ctl" ] || [ ! -f "$BUILD_DIR/xdns_bpf.o" ]; then
    echo "Error: 构建产物缺失 (xdns-ctl 或 xdns_bpf.o)" >&2
    exit 1
fi

mkdir -p "$PKGDIR/usr/bin"
mkdir -p "$PKGDIR/usr/lib/bpf"
mkdir -p "$PKGDIR/etc/xdns"

cp "$BUILD_DIR/xdns-ctl" "$PKGDIR/usr/bin/"
cp "$BUILD_DIR/xdns_bpf.o" "$PKGDIR/usr/lib/bpf/"

cat << 'DOM' > "$PKGDIR/etc/xdns/proxy_domains.txt"
# xdns-bpf 加速域名列表 (支持子域名自动泛解析与动态 IP 学习)
github.com
githubusercontent.com
anthropic.com
claude.ai
openai.com
oaistatic.com
x.ai
grok.com
DOM

INSTALL_SIZE="$(du -sb "$PKGDIR/etc" "$PKGDIR/usr" | awk '{sum += $1} END {print sum}')"

cat << PKGINFO > "$PKGDIR/.PKGINFO"
pkgname = xdns-bpf
pkgbase = xdns-bpf
pkgver = ${VERSION}-1
pkgdesc = eBPF transparent socket DNS and TCP acceleration for Omarchy/Arch
url = https://github.com/liudf0716/xdns-bpf
builddate = ${BUILDDATE}
packager = liudf0716 <liudf0716@gmail.com>
size = ${INSTALL_SIZE}
arch = x86_64
license = GPL2
depend = bpftool
backup = etc/xdns/proxy_domains.txt
PKGINFO

tar --zstd -cf "$DIST_DIR/xdns-bpf-${VERSION}-1-x86_64.pkg.tar.zst" -C "$PKGDIR" .PKGINFO etc usr
echo "已生成 Omarchy/Arch 安装包: $DIST_DIR/xdns-bpf-${VERSION}-1-x86_64.pkg.tar.zst"
