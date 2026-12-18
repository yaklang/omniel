# Omniel architecture

Omniel is a full-traffic analysis product built on
[yaklang/shark](https://github.com/yaklang/shark). Shark turns raw frames into
protocol events. Omniel captures at line rate, retains every packet, stores
searchable metadata, detects threats and serves the UI.

```
NIC ── AF_PACKET v3 fanout ──► core 0..N-1, one shark analyzer each
                                 ├─► PacketSink: block PCAP store + flow index
                                 └─► EventSink:  normalized logs ──► ClickHouse
Suricata (same NIC, own fanout group) ── eve.json ──► detect ──► ClickHouse
API ◄── ClickHouse queries + PCAP retrieval ──► Web UI
```

## Contracts

- `internal/pipeline` holds the only shared interfaces: `PacketSink`,
  `EventSink` and `FlowRecord`. Change them only with agreement from every
  package that implements or calls them.
- Community ID v1 joins flows, protocol logs, stored packets and alerts.
  Every package computes it with shark (`pcaputil.CommunityID`, wrapped by
  `pipeline.CommunityID` for transport names; pcapstore indexes
  `pcaputil.CommunityIDHash`).
- Timestamps are Unix nanoseconds in UTC.
- Sinks are called serially per core and must copy any bytes they keep.

## Packages

| Path | Responsibility |
| --- | --- |
| `internal/capture` | AF_PACKET fanout, per-core workers, shark wiring, capture stats |
| `internal/pcapstore` | Time-block PCAP ring, flow index, retrieval by Community ID / 5-tuple and time |
| `internal/schema` | Normalized log schema per protocol, mapping from shark fields |
| `internal/sink/clickhouse` | DDL, batched writer implementing `EventSink` and `detect.AlertSink` |
| `internal/detect` | Suricata eve.json ingestion and metadata rules |
| `internal/files` | Files rebuilt by shark: files table, SHA-256 deduplicated storage, file-hash intel and rule 9100009, `/api/v1/files`, see [files.md](files.md) |
| `internal/asset` | Passive asset inventory (hosts, services, ICS roles), its tables and `/api/v1/assets`, see [assets.md](assets.md) |
| `internal/api`, `web/` | Query API and web UI |
| `internal/auth` | Users, roles, sessions, API tokens, audit log and HTTPS in front of the API |
| `cmd/omniel` | Single binary wiring the above, see [deploy.md](deploy.md) |
| `internal/agent` | Probe side of fleet management: enrollment, mTLS heartbeats, managed config, PCAP tasks |
| `internal/manager`, `cmd/omniel-manager` | Fleet manager, see [manager.md](manager.md) |

Shark changes (decode hot path, flow table, protocol stability) go to the
shark repository as separate pull requests, never as a fork inside Omniel.
For local co-development create an untracked `go.work` that uses a shark
checkout.
