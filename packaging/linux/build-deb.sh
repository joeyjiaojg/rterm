#!/usr/bin/env bash
# Build a Debian package for rterm from release binaries.
# Usage: packaging/linux/build-deb.sh <path-to-rterm> <path-to-rterm-ui> [out-dir]
# Environment: VERSION (default v0.2.0), ARCH (default amd64)
set -euo pipefail

CLI="${1:?usage: build-deb.sh <rterm> <rterm-ui> [out-dir]}"
GUI="${2:?usage: build-deb.sh <rterm> <rterm-ui> [out-dir]}"
OUT="${3:-dist}"
VERSION="${VERSION:-v0.2.0}"
VERSION="${VERSION#v}"
ARCH="${ARCH:-amd64}"
HERE="$(cd "$(dirname "$0")" && pwd)"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/doc/rterm"
install -m 0755 "$CLI" "$STAGE/usr/bin/rterm"
install -m 0755 "$GUI" "$STAGE/usr/bin/rterm-ui"
install -m 0644 "$HERE/rterm.desktop" "$STAGE/usr/share/applications/rterm.desktop"
install -m 0644 "$HERE/../../LICENSE" "$STAGE/usr/share/doc/rterm/copyright"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: rterm
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: libc6 (>= 2.35), libgcc-s1, libxkbcommon0, libxkbcommon-x11-0, libgl1, libx11-6, libxcursor1, libxi6, libxrandr2, libwayland-client0
Maintainer: joeyjiaojg <joeyjiaojg@users.noreply.github.com>
Homepage: https://github.com/joeyjiaojg/rterm
Description: MobaXterm-compatible SSH/SFTP/VNC/RDP remote workspace
 rterm is a pure-Rust remote workspace with SSH, SFTP, tunnels, VNC (VeNCrypt/TLS,
 Tight/ZRLE/Hextile), in-process RDP via IronRDP, Telnet, serial, MobaXterm
 .mxtsessions import/export, a CLI (rterm) and an egui desktop UI (rterm-ui).
EOF

mkdir -p "$OUT"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT/rterm_${VERSION}_${ARCH}.deb"
echo "Built $OUT/rterm_${VERSION}_${ARCH}.deb"
