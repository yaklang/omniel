# Managing many probes

`cmd/omniel-manager` manages a fleet of `omniel` probes: enrollment,
heartbeats, versioned configuration, cross-probe queries and PCAP retrieval
from the probe that holds the packets.

```
probe (omniel + internal/agent) ──mTLS, outbound only──► omniel-manager :8443
   │  heartbeat every 10s, config pull, PCAP task long poll       │
   └─► ClickHouse db omniel_probe_<name> ◄── Merge tables ── omniel_fleet ◄── admin API + web UI :8090
```

## Enrollment and trust

1. omniel-manager creates its CA in `state_dir` on first start and logs
   `ca_sha256`, the CA fingerprint (also on the web UI's 探针管理 page).
2. A probe's `manager` section sets `url`, `token` and `ca_sha256`. Set
   `token` to the manager's `enroll_token`. On either side,
   `OMNIEL_ENROLL_TOKEN` overrides the configured value.
   On first start the probe generates
   an ECDSA key (it never leaves the probe), sends the token and a CSR over
   TLS, and accepts the server only if its chain holds the pinned CA and
   the leaf is valid for the URL's host. The manager signs a one-year
   client certificate with CN = probe name.
3. From then on every request is mTLS; the manager admits a certificate
   only while it is the probe's current one. Probes renew once two thirds
   of the lifetime are gone and reconnect with the new certificate; its
   first use revokes the one it replaced. Until then the old certificate
   stays valid, so a probe that missed the response can renew again.

A name can be enrolled once. Until the probe first uses its certificate, it
can repeat the request with the same key, kept in `manager.state_dir`, so a
lost response or a failed write does not block enrollment.

Deleting a probe on the manager revokes its
certificate (it gets 403) and drops its configuration scope; its
ClickHouse database and PCAPs stay. To enroll it again, delete
`manager.state_dir` on the probe and restart it.

## Heartbeats

Every `manager.heartbeat` the probe reports its build, interface, per-core
counters with open flows, pps and load since the last heartbeat, drop rate,
the PCAP volume (free/total, `pcap.max_size`), the ClickHouse writer (database,
rows, dropped and failed rows, HTTP health) and the managed config it runs.
A probe is offline after `offline_after` without one.

## Configuration

The manager keeps a `global` scope and one scope per probe, each a YAML
document in omniel.yaml syntax. Every save is a new revision from one
counter; the probe's effective configuration is global with the probe
scope merged over it (nested mappings merge, other values replace), plus
`clickhouse.database: <probe_prefix><name>` assigned by the manager. Its
version is the larger of the two revisions, so any change that reaches a
probe raises it. Starting the manager with another `probe_prefix` takes a
number from the same counter and raises every version, so running probes
fetch the new database and report it as pending a restart. Rolling back is saving an old revision again (the UI loads
it into the editor). The last 50 revisions per scope are kept.

The heartbeat response carries the effective version; a probe that runs
another one fetches it and lays it over its local file and flags:

- `capture.bpf`, `detect.rules` and `log.level` apply immediately;
- any other changed key is reported as pending a restart and applies on
  the next start;
- a document that fails to decode or validate is rejected as a whole; the
  probe keeps running and reports the error. If it restarts meanwhile, or
  cannot capture with the document (interface missing or down, capture
  fails to open), it tries the last configuration it accepted, then the
  last one it ran with, then its local configuration with the database
  assigned by the manager. Any other startup failure, such as ClickHouse
  being unreachable, stops the probe without trying another configuration.
  `clickhouse.ttl_days` is only set on existing tables, and stored packets
  and extracted files beyond the size limits are only removed, once the
  probe has started. Falling back to smaller local limits never removes
  any: these stay until new ones replace them, and the limits the probe
  last ran with go on in the same directories. New tables have no
  retention until the probe has started. With the local configuration,
  tables that have a retention keep it, so no stored logs expire early.
  Those without one yet, new or left by a start that failed or stopped
  early, get the `clickhouse.ttl_days` the probe last started with in that
  database (recorded in `manager.state_dir`), or the local one if it never
  did. The next start with an accepted configuration sets
  `clickhouse.ttl_days` on every table again; until then it is reported as
  pending a restart.

The `manager` section is always local. A probe that starts while the
manager is unreachable uses the last configuration it fetched (cached in
`manager.state_dir`).

## Logs: one database per probe

Every probe writes the sink's unchanged schema to its own database on the
shared ClickHouse. omniel-manager keeps `omniel_fleet` in step: once a
minute it creates one `Merge(REGEXP('^omniel_probe_'), '^<table>$')` table
per probe table, with the columns that every probe database has, and
replaces it atomically when they change. While one of them has an older
schema (a probe not upgraded yet, or the kept database of a deleted one),
the fleet does without the newer columns: alerts and protocol logs, for
example, then have no VLAN, and assets of every probe have no identity
facts (`claims`, `device` and `domains` are empty, and `q` only finds an asset
by address, host name, MAC or a device behind it). After a `probe_prefix` change the
tables cover the databases with the new prefix; logs in databases with the
old one stay there but no longer appear in `omniel_fleet`. A log or asset table no probe has
yet is created with the manager's own columns, so queries find it empty. The `_database` virtual column tells the
probe apart. This was chosen over a `probe` column because it needs no
schema change in the log tables and the alerts table, works with the
sink's migrations as they are, and costs nothing at write time. A probe
starting for the first time under a manager gets its database with the
first configuration; one that ran standalone before keeps its old data in
`omniel` and switches after a restart.

The admin listener serves the sensor API (`/api/v1/flows`, `protocols`,
`alerts`, `overview`, `assets`) over `omniel_fleet`, so the web UI searches every
probe. Overview live rates are the sum of the online probes' heartbeats.
Rebuilt files are only served by each probe's own API, so the manager has no
`/api/v1/files` and its web UI no 文件还原 page.
A flow seen by two probes (overlapping SPAN ports) appears once per probe.
Each flow has a `probe` name (empty on a standalone sensor). Pass `probe`
alongside `community_id` to `/api/v1/flows/detail` to select a probe, or
omit it for the latest observation. Protocol logs and alerts in the detail
come from the same probe as the flow. Each protocol log and alert also has
the `probe` it comes from.

For a multi-node ClickHouse cluster point `clickhouse.http` at a node that
holds every probe database, or put Distributed tables there.

## Asset inventory

Analysts and admins can open 资产清单 on the manager. The manager queries
the `assets`, `asset_services` and `asset_subdevices` Merge tables through
`clickhouse.http`. All three sync at startup, on a probe's first heartbeat
after it starts and every minute. Probes with `assets.enabled` collect the
inventory.
Stored observations remain searchable when a probe goes offline.

Each asset includes its `probe` name. Two probes can see different hosts at
the same IP, so the list counts them separately and service filters and
details only use services observed by the corresponding probe.

- `GET /api/v1/assets?probe=east&service=443` combines an exact probe name
  with the usual [asset filters](assets.md#api). Omit `probe` to search all
  probe databases.
- `GET /api/v1/assets/detail?ip=10.0.0.2&probe=east` selects the row shown
  in the list. Without `probe` the manager returns the most recently seen
  row for that IP.

## PCAP retrieval

`/api/v1/flows/pcap` on the manager takes the packets from the probe named
by `probe`, as the flow detail does, and fails if that probe is offline.
Without `probe` it looks up which probes logged the flow
in `omniel_fleet.conn` (in the VLAN given by `vlan`, if any) and picks the most recent one that is online. The
request goes to that probe as a task on its long poll; the probe streams
`pcapstore` export as the upload, which the manager passes through. Errors
keep their meaning (400 invalid, 410 evicted, 404 nothing matched). An
error after the first packet aborts the connection, so a truncated capture
never looks like a complete download. The manager applies `vlan` to the
upload as well, since probes of earlier releases ignore it. The
probe's own API and its authentication are not involved: it needs no
inbound port.

## Admin API

The admin listener (`listen`, default `127.0.0.1:8090`) serves HTTPS with a
self-signed certificate unless `auth.tls` says otherwise. The web UI needs a
login, the API a session or an API token. On first start the manager creates
the user `admin` with `auth.initial_admin_password` / `OMNIEL_ADMIN_PASSWORD`,
or with a random password logged once
(`level=WARN msg="created initial admin user"`). Roles, sessions and tokens
work as on a probe, see [Access control](deploy.md#access-control); the
endpoints below need the `admin` role.

| method | path | |
| --- | --- | --- |
| GET | `/api/v1/fleet/info` | CA fingerprint, TLS names, databases |
| GET | `/api/v1/fleet/probes` | probes with status and last heartbeat |
| GET | `/api/v1/fleet/probes/{name}` | one probe plus its effective config |
| DELETE | `/api/v1/fleet/probes/{name}` | revoke and forget a probe |
| GET | `/api/v1/fleet/config/{scope}` | current revision and history; scope `global` or a probe |
| GET | `/api/v1/fleet/config/{scope}/{rev}` | one revision |
| PUT | `/api/v1/fleet/config/{scope}` | `{"yaml": "...", "note": "..."}` saves a new revision |

## Trying it on one host

Two probes on the two ends of a veth pair, one ClickHouse:

```
docker run -d --name ch -p 127.0.0.1:9000:9000 -p 127.0.0.1:8123:8123 clickhouse/clickhouse-server:24.8
ip link add omA type veth peer name omB; ip link set omA up; ip link set omB up
omniel-manager -config manager.yaml          # tls_names: [127.0.0.1]
# web UI: https://127.0.0.1:8090, user admin, password from the manager's log
# probe configs: capture.interface omA / omB, different fanout_id and
# api.listen, manager.url https://127.0.0.1:8443, token, ca_sha256
omniel -config a.yaml & omniel -config b.yaml &
tcpreplay -i omA some.pcap                   # both probes see it
```
