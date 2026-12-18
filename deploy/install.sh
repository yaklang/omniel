#!/bin/sh
# Installs omniel from an unpacked release tarball; run as root. Creates the
# omniel user and directories, installs the binary, the systemd unit and,
# unless one exists, /etc/omniel/omniel.yaml. Does not start the service.
set -eu
cd "$(dirname "$0")"

getent group omniel >/dev/null || groupadd --system omniel
getent passwd omniel >/dev/null ||
	useradd --system --gid omniel --home-dir /var/lib/omniel --no-create-home --shell /usr/sbin/nologin omniel
install -d -m 0750 -g omniel /etc/omniel
install -d -m 0700 -o omniel -g omniel /var/lib/omniel
install -m 0755 omniel /usr/local/bin/omniel
install -m 0644 omniel.example.yaml /etc/omniel/omniel.example.yaml
[ -e /etc/omniel/omniel.yaml ] || install -m 0640 -g omniel omniel.example.yaml /etc/omniel/omniel.yaml
install -m 0644 omniel.service /etc/systemd/system/omniel.service

# The unit grants these as ambient capabilities; the file capabilities are
# for running omniel by hand.
if command -v setcap >/dev/null; then
	setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/omniel
else
	echo "setcap not found (libcap2-bin / libcap): manual runs need root" >&2
fi
[ ! -d /run/systemd/system ] || systemctl daemon-reload

echo "Installed. Set capture.interface and clickhouse.* in /etc/omniel/omniel.yaml"
echo "(a ClickHouse password goes in /etc/omniel/env), then: systemctl enable --now omniel"
