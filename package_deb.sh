#!/bin/bash
set -euo pipefail

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VERSION="$(git describe --tags --abbrev=0 2>/dev/null || echo 0.10.23)"
VERSION="${VERSION#v}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo "amd64")"

BUILD_DIR="$(mktemp -d)"
PKG_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR" "$PKG_DIR"' EXIT

echo "=== 正在构建 xdns-bpf (${VERSION}) ==="
cmake -B "$BUILD_DIR" -S . -DXDNS_MODE=HOST -DXDNS_BUILD_BPF=ON
cmake --build "$BUILD_DIR" -j"$(nproc)"

if [ ! -f "$BUILD_DIR/xdns-ctl" ] || [ ! -f "$BUILD_DIR/xdns_bpf.o" ]; then
    echo "Error: 构建产物缺失 (xdns-ctl 或 xdns_bpf.o)" >&2
    exit 1
fi

DIST_DIR="$SCRIPT_DIR/dist"
mkdir -p "$DIST_DIR"

echo "=== 打包 xdns-bpf ==="
mkdir -p "$PKG_DIR/DEBIAN"
mkdir -p "$PKG_DIR/usr/bin"
mkdir -p "$PKG_DIR/usr/lib/bpf"
mkdir -p "$PKG_DIR/etc/xdns"

# 安装可执行文件与 eBPF 对象
cp "$BUILD_DIR/xdns-ctl" "$PKG_DIR/usr/bin/"
cp "$BUILD_DIR/xdns_bpf.o" "$PKG_DIR/usr/lib/bpf/"

# 预设常用 AI / 开发加速域名清单模板
cat << 'DOMAINS' > "$PKG_DIR/etc/xdns/proxy_domains.txt"
# xdns-bpf 常用加速域名列表 (每行一个，支持子域名自动加速)
github.com
githubusercontent.com
anthropic.com
claude.ai
openai.com
oaistatic.com
x.ai
grok.com
DOMAINS

INSTALL_BYTES="$(du -sb "$PKG_DIR/etc" "$PKG_DIR/usr" | awk '{sum += $1} END {print sum}')"
INSTALL_SIZE_KB="$(( (INSTALL_BYTES + 1023) / 1024 ))"

# deb control 信息
cat << CTRL > "$PKG_DIR/DEBIAN/control"
Package: xdns-bpf
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALL_SIZE_KB}
Maintainer: liudf0716 <liudf0716@gmail.com>
Depends: libc6, bpftool
Description: eBPF transparent socket DNS and TCP acceleration for Linux/Omarchy
CTRL

# 标记配置文件
echo "/etc/xdns/proxy_domains.txt" > "$PKG_DIR/DEBIAN/conffiles"

# 构建 deb
DEB_FILE="$DIST_DIR/xdns-bpf_${VERSION}_${ARCH}.deb"
dpkg-deb --build "$PKG_DIR" "$DEB_FILE"
echo "已生成 xdns-bpf 安装包: $DEB_FILE"
echo "=== xdns-bpf deb 安装包生成完毕 ==="
