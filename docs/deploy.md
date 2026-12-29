# Running omniel

`cmd/omniel` is the sensor: one process captures an interface, keeps every
packet in the PCAP store, writes conn and protocol logs to ClickHouse, runs
the built-in rules, follows Suricata's eve.json and serves the API and web
UI.

```
omniel -config /etc/omniel/omniel.yaml [-i eth1] [-cores 8] [-pcap-max 2TiB] ...
```

Configuration: [deploy/omniel.example.yaml](../deploy/omniel.example.yaml),
every key documented with its default. Flags override the file;
`OMNIEL_CLICKHOUSE_PASSWORD` overrides `clickhouse.password`. Unknown keys are
errors. systemd unit: [deploy/omniel.service](../deploy/omniel.service).

## Wiring

```
capture core i ──► pcapstore.Store.WritePacket
               └─► eventFanout ─► clickhouse.Sink   (events, flow records → conn)
                               └─► detect.Engine    (built-in rules) ─► AlertSink
detect.EveReader (eve.json) ───────────────────────────────────────────► AlertSink
api.Server ◄── api.ClickHouseStore (HTTP) + pcapstore (PCAP) + live capture stats
```

Flow table limits (`capture.max_tcp_flows`, `capture.max_other_flows`) are
totals split evenly across cores. Alerts go to the ClickHouse
`alerts` table and are served by `/api/v1/alerts`. With `notify.channels`
set, those that pass the `notify` filters and limits are also sent there.
While ClickHouse is away, eve.json is not read beyond the batch being retried
and alerts after it are stored and notified when ClickHouse is back.

## Lifecycle

Startup checks, each failing with the offending key: capture interface
exists and is up, `pcap.dir` and the eve checkpoint directory are writable,
ClickHouse native and HTTP endpoints answer (the schema is migrated, see
[schema.md](schema.md#schema-changes)),
`api.listen` is free, and the AF_PACKET rings open (`EPERM` means missing
`CAP_NET_RAW`/`CAP_NET_ADMIN`, `EINVAL` from `PACKET_FANOUT` a fanout ID
conflict, `ENOSPC` more than 256 sockets in the fanout group). Capture opens last because its rings fill immediately.

SIGINT/SIGTERM stops capture first; each core's analyzer flushes, so open
flows are written as conn rows with `close_reason` `ctx-canceled`. Then the
eve reader and the API stop, the PCAP store seals its open blocks, and the
ClickHouse sink flushes its buffers and closes. If ClickHouse does not take
the logs within 30 seconds, the remaining rows are given up and counted in
`failed` of the `clickhouse closed` log line. Suricata alerts not stored by
then are read from eve.json again at the next start, so keep rotated files
for as long as ClickHouse may be away. On restart the store reopens
the sealed blocks and they stay retrievable.

## Privileges

Run as an unprivileged user with `CAP_NET_RAW` (AF_PACKET) and
`CAP_NET_ADMIN` (promiscuous mode); the unit grants them as ambient
capabilities. For a manual run: `setcap cap_net_raw,cap_net_admin+ep omniel`
(not on a `nosuid` mount).

## Access control

`internal/auth` wraps the API and web UI (`auth` section of the
configuration). Files in `auth.dir` (default `/var/lib/omniel/auth`, mode
0700): `users.json` (users, roles, argon2id password hashes, SHA-256 of API
tokens), `audit.log` and the self-signed certificate.

- **First start**: with no users, `admin` is created with
  `auth.initial_admin_password` / `OMNIEL_ADMIN_PASSWORD`, or with a random
  password logged once (`level=WARN msg="created initial admin user"`).
  Lost every admin password: stop omniel, remove `users.json`, start again.
- **HTTPS**: `auth.tls: self-signed` (default; certificate kept in `auth.dir`),
  `files` with `tls_cert`/`tls_key`, or `off` behind a TLS-terminating proxy
  (set `trust_proxy: true` there so throttling and the audit log see client
  addresses; a last `X-Forwarded-For` entry that is not an IP address is
  ignored and the peer address used).
- **Roles**, each including the ones before it:

  | Role | Can |
  | --- | --- |
  | `viewer` | overview, alerts |
  | `analyst` | + flow and protocol queries, PCAP downloads, asset inventory (when enabled), file reconstruction and downloads (on probes) |
  | `admin` | + users, API tokens of others, audit log, probe management and configuration (on the manager) |

  The table is `apiRules` in `internal/auth/policy.go`; unlisted `/api/`
  routes need `analyst` for GET and `admin` for anything else.
- **Sessions**: an HttpOnly, SameSite=Strict cookie (Secure over HTTPS),
  `auth.session_ttl` long, in memory (a restart logs everyone out).
  Requests that change state with the cookie must send
  `X-Requested-With`. A user locks for 15 minutes after 5 failed passwords,
  a client address after 20.
- **API tokens** for scripts: create one under 我的账户 or
  `POST /api/v1/auth/tokens {"name":"…","expires_days":90}`, then
  `curl -H "Authorization: Bearer omn_…" https://host:8080/api/v1/flows`.
  A token has its owner's role.
- **Audit log**: JSON Lines in `auth.dir/audit.log`: logins, failures and
  lockouts (one entry per lock and client address, not per refused login),
  logouts, queries with their parameters, PCAP downloads, file downloads
  (`file_download`), denied requests, user and token changes. Admins read
  the newest entries under 审计日志 (`GET /api/v1/auth/audit?user=&action=&limit=`).

## Packages

```
VERSION=1.0.0 deploy/package.sh            # amd64 and arm64
deploy/package.sh amd64                    # one architecture
```

Output in `dist/`, per architecture:

- `omniel-VERSION-linux-ARCH.tar.gz`: `omniel`, `omniel.example.yaml`,
  `omniel.service`, `install.sh`
- `omniel_VERSION_ARCH.deb`

Without `VERSION` the version is `0.0.0~gitYYYYMMDD.<commit>`. The build
host needs Linux, Go, `dpkg-deb` and, for the other architecture, the GNU
cross compiler (`gcc-aarch64-linux-gnu` on amd64). libpcap is linked
statically from `github.com/yaklang/pcap`; the binary needs glibc 2.34 or
newer (Debian 12, Ubuntu 22.04, RHEL 9). The web UI is embedded from the
committed `web/dist`: rebuild it (`cd web && pnpm install && pnpm build`)
before packaging if `web/src` changed.

### Tarball

```
tar xzf omniel-VERSION-linux-amd64.tar.gz
sudo omniel-VERSION-linux-amd64/install.sh
```

`install.sh` creates the system user `omniel`, `/etc/omniel` (0750,
group omniel) and `/var/lib/omniel` (0700), installs
`/usr/local/bin/omniel` with `cap_net_raw,cap_net_admin` file capabilities
(when `setcap` exists) and `/etc/systemd/system/omniel.service`, and copies
the example configuration to `/etc/omniel/omniel.example.yaml` and, only if
absent, to `/etc/omniel/omniel.yaml`. Rerun it from a newer tarball to
upgrade, then `systemctl restart omniel`.

### Debian package

```
sudo apt install ./omniel_VERSION_amd64.deb
```

Installs `/usr/bin/omniel`, `/usr/lib/systemd/system/omniel.service` and
`/etc/omniel/omniel.yaml` (a conffile: upgrades keep local edits). The
post-install script creates the user and directories, sets the file
capabilities and restarts the service if it was running. Removing the
package stops and disables the service; `/var/lib/omniel` and the user
stay.

### First start

Both leave the service stopped. Set `capture.interface` and the
`clickhouse` keys in `/etc/omniel/omniel.yaml`, put a ClickHouse password in
`/etc/omniel/env` (`OMNIEL_CLICKHOUSE_PASSWORD=...`, mode 0600), then
`systemctl enable --now omniel` and check `journalctl -u omniel`. If
`pcap.dir` is outside `/var/lib/omniel`, add it to `ReadWritePaths` with
`systemctl edit omniel`.

## CI

`.github/workflows/ci.yml` runs on pull requests and pushes to main:
`go mod verify`, `go mod tidy -diff`, gofmt, `go vet`, `go test ./...` and
the web build. The ClickHouse tests (`OMNIEL_CLICKHOUSE`,
`OMNIEL_CLICKHOUSE_HTTP`) run in a separate job with a ClickHouse service
container on pushes to main and manual runs (`workflow_dispatch`).

## End-to-end test

`cmd/omniel-e2e` runs the whole product on one host and checks it through
the API, in about a minute:

```
go build -o bin/ ./cmd/omniel ./cmd/omniel-manager ./cmd/omniel-e2e
sudo bin/omniel-e2e -bin bin
```

It needs root (veth, AF_PACKET, tcpreplay), docker and `tcpreplay`, and
creates, then removes: the ClickHouse container `omniel-e2e-ch` with its
volumes, the veth pair `ome2ea`/`ome2eb` and the work directory
`/tmp/omniel-e2e`. It listens on loopback ports 37000–37006. `-name`,
`-veth`, `-ports`, `-fanout` and `-dir` move it out of the way of other
runs; `-keep` leaves everything in place (logs, configs, PCAP stores, the
container) for a look after a failure.

The traffic is generated, not recorded (`traffic.go`): DNS (one name on the
intel list, one overlong label), HTTP with Basic auth and to the intel
address, TLS 1.3 on 443 and TLS 1.2 on 4444 (real handshakes), SSH (real
handshake), FTP with a password, Modbus read and write, IEC 104, PostgreSQL,
ICMP, ARP and DHCP. `go test ./cmd/omniel-e2e` replays it offline through
the capture worker, schema mapper, built-in rules, intel matcher and asset
collector, without root.

Two scenarios, each starting omniel from `deploy/omniel.example.yaml` with
only the host-specific keys changed (interface, paths, ports, short idle
timeouts) plus a webhook channel to the tool, a local intel CSV and an
eve.json holding one Suricata alert:

- **standalone**: HTTPS and login, wrong password, viewer/analyst/admin
  permissions on every route group, the `X-Requested-With` check, API
  tokens; after the replay the live overview (active flows), every sample
  flow in the flow list with its packet count and application protocol,
  rows in seven protocol tables, alerts from four built-in rules, two
  intel matches and Suricata, the flow detail, webhook notifications for
  each, the asset inventory (services, ARP MAC, DHCP host name, ICS role,
  external addresses left out), PCAP download of a flow (valid pcap with
  exactly its packets, refused to viewers), the audit log, and a clean
  stop on SIGTERM without logged errors;
- **managed**: omniel-manager and two probes enrolling in turn with the token and
  CA pin, online with heartbeats; flows, protocols, alerts and the overview
  through the manager; PCAP retrieval through the manager; a global
  configuration with `capture.bpf`, `log.level` and a restart-only key,
  applied without restart (version, `pending_restart`) and the filter in
  effect on a second replay. The second probe inherits the filter, so
  the same IP has different services on the two probes. The manager checks
  cover asset list and detail permissions, probe and service filters, and
  separation of these services.

Each check prints `ok` or `FAIL`; the exit status is 1 if any failed.
