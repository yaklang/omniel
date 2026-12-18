#!/bin/sh
# Builds release packages into dist/ for each architecture (default: amd64
# arm64): omniel-VERSION-linux-ARCH.tar.gz (binary, example configuration,
# systemd unit, install.sh) and omniel_VERSION_ARCH.deb. Run on Linux with
# Go, dpkg-deb and, for the non-native architecture, the GNU cross compiler
# (Debian/Ubuntu: gcc-aarch64-linux-gnu or gcc-x86-64-linux-gnu). The web
# UI is embedded from web/dist as committed.
#
#   VERSION=1.0.0 deploy/package.sh [amd64] [arm64]
set -eu
umask 022
cd "$(dirname "$0")/.."
VERSION=${VERSION:-0.0.0~git$(git log -1 --format=%cd.%h --date=format:%Y%m%d)}
[ $# -gt 0 ] || set -- amd64 arm64
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p dist

for arch in "$@"; do
	case $arch in
	amd64) cc=x86_64-linux-gnu-gcc ;;
	arm64) cc=aarch64-linux-gnu-gcc ;;
	*) echo "unsupported architecture $arch" >&2 && exit 2 ;;
	esac
	[ "$arch" != "$(go env GOHOSTARCH)" ] || cc=gcc
	bin=$work/omniel-$arch
	GOWORK=off GOOS=linux GOARCH=$arch CGO_ENABLED=1 CC=$cc \
		go build -trimpath -ldflags '-s -w' -o "$bin" ./cmd/omniel

	name=omniel-$VERSION-linux-$arch
	mkdir "$work/$name"
	cp "$bin" "$work/$name/omniel"
	cp deploy/omniel.example.yaml deploy/omniel.service deploy/install.sh "$work/$name/"
	tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "dist/$name.tar.gz" "$name"

	deb=$work/deb-$arch
	install -D -m 0755 "$bin" "$deb/usr/bin/omniel"
	install -D -m 0640 deploy/omniel.example.yaml "$deb/etc/omniel/omniel.yaml"
	mkdir -p "$deb/usr/lib/systemd/system" "$deb/DEBIAN"
	sed 's|/usr/local/bin/omniel|/usr/bin/omniel|g' deploy/omniel.service >"$deb/usr/lib/systemd/system/omniel.service"
	install -m 0755 deploy/deb/postinst deploy/deb/prerm "$deb/DEBIAN/"
	echo /etc/omniel/omniel.yaml >"$deb/DEBIAN/conffiles"
	cat >"$deb/DEBIAN/control" <<CONTROL
Package: omniel
Version: $VERSION
Architecture: $arch
Maintainer: yaklang <https://github.com/yaklang/omniel/issues>
Depends: libc6 (>= 2.34)
Recommends: libcap2-bin
Section: net
Priority: optional
Homepage: https://github.com/yaklang/omniel
Description: full-traffic capture, retention and analysis sensor
 Omniel captures one interface with AF_PACKET, keeps every packet in a PCAP
 store, writes connection and protocol logs to ClickHouse, runs detection
 and serves an API and web UI.
CONTROL
	dpkg-deb --root-owner-group -Zxz --build "$deb" "dist/omniel_${VERSION}_$arch.deb" >/dev/null
	echo "dist/$name.tar.gz dist/omniel_${VERSION}_$arch.deb"
done
