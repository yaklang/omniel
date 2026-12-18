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
totals split evenly across cores. Alerts currently go to the log
(`level=WARN msg=alert`) until a ClickHouse `AlertSink` lands.

## Lifecycle

Startup checks, each failing with the offending key: capture interface
exists, `pcap.dir` and the eve checkpoint directory are writable,
ClickHouse native and HTTP endpoints answer (tables are created if missing),
`api.listen` is free, and the AF_PACKET rings open (`EPERM` means missing
`CAP_NET_RAW`/`CAP_NET_ADMIN`, `EINVAL` a fanout ID conflict). Capture opens
last because its rings fill immediately.

SIGINT/SIGTERM stops capture first; each core's analyzer flushes, so open
flows are written as conn rows with `close_reason` `ctx-canceled`. Then the
eve reader and the API stop, the ClickHouse sink flushes its buffers and
closes, and the PCAP store seals its open blocks. On restart the store
reopens the sealed blocks and they stay retrievable.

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
  addresses).
- **Roles**, each including the ones before it:

  | Role | Can |
  | --- | --- |
  | `viewer` | overview, alerts |
  | `analyst` | + flow and protocol queries, PCAP download |
  | `admin` | + users, API tokens of others, audit log |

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
  lockouts, logouts, queries with their parameters, PCAP downloads, denied
  requests, user and token changes. Admins read the newest entries under
  审计日志 (`GET /api/v1/auth/audit?user=&action=&limit=`).
