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
