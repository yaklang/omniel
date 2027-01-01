# Log schema and ClickHouse storage

`internal/schema` turns shark events and `pipeline.FlowRecord` into typed
rows; `internal/sink/clickhouse` buffers them per core and inserts them. The
row structs in `internal/schema/schema.go` are the schema: `ch` tags name the
columns, and `createTable` in `internal/sink/clickhouse/ddl.go` generates the
DDL from them.

## Common columns

Every table starts with `ts DateTime64(9,'UTC')`, `community_id` (Community
ID v1, seed 0), `src_ip/dst_ip IPv6` (IPv4 stored as `::ffff:a.b.c.d`),
`src_port/dst_port`, `transport` and `encapsulation`, the VLANs and tunnels
around the message from the outermost in, e.g. `/vlan:10` or
`/vxlan:192.0.2.1~192.0.2.2:100`, `/` when there are none.

The Community ID does not cover the encapsulation: the same addresses and
ports in two VLANs or tunnels are two connections with one Community ID.
Messages pair only within their encapsulation. `encapsulation` is empty
where it is not known: `conn` rows (they have the outermost VLAN in `vlan`),
Suricata alerts without a `vlan` field, alerts on files and rows written
before the column existed. Alerts on flows know the outermost VLAN only.
The flow detail API returns the protocol logs and alerts whose outermost
VLAN is the flow's or whose encapsulation is empty. Protocol logs and
alerts in API responses have that VLAN as `vlan` (0: untagged), or no `vlan`
when the encapsulation is empty.
`/api/v1/flows/pcap` takes the outermost VLAN as `vlan` (0: untagged);
without it the packets of every VLAN are exported.

- Request/response tables (http, dns, kerberos, ldap, mysql, modbus,
  dcerpc, postgresql): one row per transaction, `ts` and `src` are the
  request's. A half seen alone is still logged; a response-only row keeps
  the requester as `src`.
- Connection tables (tls, ssh, quic): one row per handshake; `src` is
  shark's direction-0 endpoint.
- Message tables (smb, ntlm, dnp3, s7comm, iec104, dhcp, local_names, arp,
  protocol_events): one row per decoded message, `src` is the sender.
  Endpoints without ports (ARP, ICMP) have port 0; ARP rows have no
  Community ID.
- `conn`: one row per `FlowRecord`; `ts` = first packet, bytes include IP
  headers.

Only events with `Status == "decoded"` produce rows. Open halves wait up to
`PairTimeout` (default 1 min, event time; idle cores use wall time) and at
most 65536 per core, then are written incomplete.

### protocol_events

Decoded messages of protocols without a table (SIP, SNMP, syslog, STP, ICMP,
NetBIOS datagrams, ...) go to `protocol_events`: `protocol`, `summary`
(shark's `Event.Summary`, or the packet/message name when the summary is
just the protocol) and `attrs Map(LowCardinality(String), String)`, the
top-level scalar values of the session view (strings up to 256 bytes,
numbers, booleans, string lists joined by commas, short binary values as
hex; at most 32, the alphabetically first). Ethernet-only protocols get
`::` endpoints and their MAC addresses in `attrs['src']`/`attrs['dst']`;
ICMP rows carry the ICMP Community ID (type/code as ports); IGMP, RSVP,
OSPF, PIM, VRRP and L2TPv3 directly over IP that of their IP protocol
number, the same as the `conn` row.

`clickhouse.protocol_events_per_sec` (default 10) caps the rows per
protocol, capture core and second of event time; 0 disables the table.
Rows over the cap are counted, not stored.

### Sink counters

`Stats.Unmapped` counts events that yield no row. `Undecoded` (status other
than decoded: encrypted QUIC packets, incomplete IP fragments, ESP, ...) and
`Limited` (over `protocol_events_per_sec`) are parts of it; the rest are
protocols without a table while protocol_events is off and table protocols
without IP endpoints.

## Storage layout

`MergeTree`, `PARTITION BY toDate(ts)`,
`ORDER BY (toStartOfHour(ts), <table key>, ts)`, every column
`CODEC(ZSTD(1))` (`ts`: `Delta, ZSTD(1)`), bloom filter skip indexes on
`community_id` and per-table lookup columns, optional
`TTL toDateTime(ts) + INTERVAL N DAY` with `ttl_only_drop_parts`. Every start
sets each table's TTL to `TTLDays` (`clickhouse.ttl_days`, at most 10000):
`MODIFY TTL`, or `REMOVE TTL` for 0. Existing parts only get their TTL recalculated
(`materialize_ttl_recalculate_only`), and expired days drop as whole parts.
A probe that starts without a usable managed config leaves the TTL of existing
tables alone (see [manager.md](manager.md#configuration)).

The sink retries a failed insert up to twice. The server may have stored the
batch although the reply was lost, so every attempt carries the batch's
`insert_deduplication_token` and the tables remember the last 10,000 inserted
blocks (`non_replicated_deduplication_window`): the batch is stored once. Every
start sets the window on tables without one and keeps a value set by hand.

Suricata alerts are inserted in batches of their own. The eve checkpoint moves
past a batch only once ClickHouse has stored it, and a failed insert is
retried until it succeeds; meanwhile the reader waits. The checkpoint names the
batch and its token before the insert, so a restart repeats the same batch and
it is stored once.

| table | sort key | extra skip indexes |
| --- | --- | --- |
| conn | src_ip, dst_ip | dst_port |
| http | host | src_ip, dst_ip, uri |
| dns | query | src_ip, answers |
| tls | sni | src_ip, dst_ip, ja3, ja4, cert_sha256 |
| kerberos | client | src_ip, service |
| alerts | severity, signature_id | src_ip, dst_ip |
| quic | sni | src_ip, dst_ip, ja4 |
| dhcp | client_mac | hostname, assigned_ip |
| local_names | protocol, query | src_ip, names |
| arp | src_ip | sender_mac, dst_ip (no community_id) |
| protocol_events | protocol, src_ip | dst_ip |
| others | src_ip, dst_ip | see `schema.Tables` |

## Schema changes

The sink upgrades the database on every start
(`internal/sink/clickhouse/migrate.go`):

1. Pending versioned migrations run in order and are recorded in
   `<db>.schema_migrations` (`version`, `name`, `applied_at`). The table
   `<db>.schema_migrations_lock` exists meanwhile, so instances starting
   together on one database wait for the one that migrates. A lock left by a
   crash expires after two minutes; one waiting instance then renames it to
   `schema_migrations_lock_<created>` and the migrating one drops it at the end.
   Startup outwaits such a lock: the wait does not count towards the 15 seconds
   ClickHouse has to answer and migrate.
2. Every table in `schema.Tables` is created if missing; missing columns are
   added with `ADD COLUMN IF NOT EXISTS ... AFTER <previous>` so upgraded and
   fresh tables have the same column order; missing skip indexes are added
   (they cover new parts only); the deduplication window and the TTL are set as
   above.
3. Startup fails, naming the column, if a column has another type than its
   row struct or a column exists that no struct has: inserts name every table
   column and would fail anyway.

So adding a field to a row struct, a table to `schema.Tables` or an entry to
`Indexes` needs nothing else. Everything else needs a migration appended to
`migrations` with the next version. Its `up` sees whatever an older release
left behind, including nothing on a fresh database, so it checks columns
(`columnTypes`) before altering them:

- **Remove a column** (or replace it with one of different meaning): drop it,
  `m.dropColumn(table, column, oldType)`; step 2 adds the replacement.
  Version 1 does this for `dnp3.func`.

Version 40 changes nothing itself: reconciliation adds the quic, dhcp,
local_names, dcerpc, arp and protocol_events tables and the new postgresql
columns. Its `applied_at` marks when postgresql switched from one row per
message to one row per query.
- **Rename a column**: `ALTER TABLE t RENAME COLUMN old TO new`, if `old`
  exists and `new` does not. Version 1 does this for the first release's
  `tls.alpn` (offered list, `Array(String)`), now `alpn_offered`.
- **Change a type** ClickHouse can cast (wider integer, `String` ↔
  `LowCardinality(String)`): `ALTER TABLE t MODIFY COLUMN c NewType CODEC(...)`.
  It rewrites the column in every part as a background mutation; check
  `system.mutations` on large tables.
- **Change a type** that needs a conversion: add `c_new` with
  `DEFAULT <expr of c>`, `MATERIALIZE COLUMN c_new`, wait for the mutation,
  drop `c`, rename `c_new` to `c`, `MODIFY COLUMN c REMOVE DEFAULT`.
- **Sort key or partitioning**: cannot be altered. Create the new table
  under another name, `INSERT INTO new SELECT * FROM old`, then
  `EXCHANGE TABLES old AND new` and drop the old one; do this for the days
  worth keeping only.

Rolling back to an older binary after a new column was added stops it at
startup (the column is not in its schema); drop the column by hand or stay
on the newer release.

## Field sources

`F.` = field tree (`VisitFields`, borrowed: kept strings are copied),
`S.` = `Event.Session`, `M.` = `Event.Metadata`. Shark integer widths
differ per parser; every number goes through one conversion (`num`).

| table | columns ← shark |
| --- | --- |
| http | method/uri/version ← `F.Message.HTTP Request.FirstLine`; host, user_agent, referrer, *_content_type, server, location ← `Headers` lines; forwarded_for ← last address of the last `X-Forwarded-For` line; *_body_len ← len(`Body.Octets`), chunked: sum over `Body.DataChunks[].Octets`; status ← `HTTP Response.FirstLine`; paired by `TransactionID`/`ResponseTo` |
| dns | `F.` (over TCP `S.DNS`) `ID/Flags/Opcode/RCODE/Truncated/Questions[0]/Answers[]` (value: Address, Target, ..., TXT `Text` strings joined, CAA `Value`); paired by `TransactionID`/`ResponseTo` |
| tls | sni, version, cipher, alpn (negotiated; empty for TLS 1.3, where it is encrypted), alpn_offered ← `S.Offered ALPN` of the ClientHello, certificate (leaf of `Handshake Messages[].Certificates`), `JA3/JA4/JA3S` ← `S.`; client_version ← first field of `S.JA3 String` |
| ssh | `S.Identification` by direction, `S.Kex Algorithm/Host Key Algorithm/Encryption */MAC */Host Key Fingerprint`; closes on `S.Encrypted` |
| smb | `S.Packet Name/Operation/Response/Status Name/Message ID/Session ID/Tree ID/Resource/File Name/FileId`, compound → `Command Names`/`Compound Operations` |
| ntlm | `S.Authentication(.Mechanism)`: Message Name, Domain, User Name, Workstation, Target Name, Server Challenge, Negotiate Flags |
| kerberos | `M.Semantic Summary`: Message Name, Client Principal, Realm, Server Principal, Error Code, Requested/Observed Encryption Types; paired per connection |
| ldap | `S.Message Name/Message ID/SASL Mechanism/Filter String/Result Code/Entries Returned`; object ← BindRequest Directory Name or SearchRequest Base Object; diagnostic ← `F.<Response>.Diagnostic Message` |
| mysql | `M.Layout Context/Command Name/Server Version/Error Code/Row Count/Affected Rows`, `F.Classic Packet.User Name/Query Bytes/Error Message`; paired by `S.Transaction ID` (0 = login); a login that switches to TLS has no `arg` and `success` false, its outcome is not visible |
| postgresql | one row per shark cycle (`TransactionID`: the startup or one query) from the first frontend message (`message`) to ReadyForQuery, ErrorResponse or the SSL answer; `M.Parameters` (user, database, application_name), `M.Mechanisms`; query ← `F.Message.Query Bytes` of Query and Parse; statement ← `S.Statement` of Parse and Bind (a Bind cycle names the statement a Parse cycle prepared); command ← last `M.Command Tag`, rows ← sum of the tags' trailing counts; error_code/error_msg ← `M.Message Fields` C and M. DataRow and other result messages are not stored; the capture worker has shark leave DataRow out (`WithPostgreSQLDataRows`) |
| modbus | `S.Transaction ID/Unit ID/Function Code/Address/Quantity/Exception/Exception Code`; `S.Role` tells requests from responses |
| dnp3 | `S.Source/Destination/Control/Application Control/Function/Role/In Reply To/IIN1/IIN2` |
| s7comm | `S.COTP Type/ROSCTR/Function/PDU Reference/Error Class/Error Code` |
| iec104 | apci ← `S.Format`; `S.TypeID/COT`, common address ← `S.ASDU.Common Address` |
| alerts | `detect.Alert` through `Sink.WriteAlert`; endpoints are `::` when the alert has none. `forwarded_for` is the last `X-Forwarded-For` address of an HTTP request, for Suricata alerts only: trust it when the packet came from your own reverse proxy |
| quic | opens on the client Initial carrying the complete ClientHello (`S.JA4` set): `S.Version/SNI/Offered ALPN/JA3/JA4`, dcid/scid ← hex `S.DCID/SCID`; closes on the server Initial: `S.JA3S`, answered |
| dhcp | `S.Packet Name/Xid/Hostname/Vendor Class/Client Identifier (hex)/Client IP/Requested IP/Offered IP (assigned_ip)/Server Identifier/Relay IP/Lease Seconds/Domain`, client_mac ← `S.CHADDR`; unset addresses are `::` |
| local_names | mdns and llmnr ← `S.DNS`, nbns ← `S`: `ID`/`Transaction ID`, `Opcode/Response/RCODE`, `Questions[0].Name/Type`; names/answers/answer_types/ttls ← every record of Answers, Authority and Additional except OPT (value: as in dns, NetBIOS `Addresses[0].Address`); NetBIOS names as `NAME<xx>` with `Suffix` |
| dcerpc | `S.Packet Name/Call ID/PType/OpNum/Security Trailer.Auth Type/Auth Level`; interface ← `S.Interface` or the `S.Abstract Syntax` UUID; Bind, AlterContext and Request pair with their reply by call id |
| arp | `S.Operation/Sender MAC`; src/dst ← sender/target IP |
| ldap | also cldap events (CLDAP netlogon pings); their responses usually need context shark lacks, so requests are written after `PairTimeout` |

Databases from the first release (`tls.alpn` was a list, `dnp3.function` was
`func`) are upgraded at startup like any other, see
[Schema changes](#schema-changes); no table has to be recreated or altered by
hand.

## Gaps in shark output

1. SMB1 security blobs stay opaque and LDAP SASL credentials are redacted,
   so those carriers yield no ntlm rows.
2. Kerberos, LDAP, SMB, Modbus and ICS events carry no
   `TransactionID`/`ResponseTo`; Omniel pairs them by connection or protocol
   ids.

## Measurements

Intel Core Ultra 9 285K, WSL2, ClickHouse 24.8 in Docker on tmpfs, Go 1.25.9.

Mapping cost on the capture core (`Mapper.Event`, `-cpu 1`, other jobs on
the host, medians of 8-12 runs): TLS records only (`BenchmarkMapperEvent`)
1037 ns and 18 allocations with the self-written JA3/JA4 parser, 319 ns and
3 allocations reading shark's fingerprints. All 2442 events of 13 sample
captures covering every table: 1560 → 1198 ns, 9 → 7 allocations.
Events that read the field tree (http, dns, ldap, mysql, postgresql):
1322 ns, 10 allocations with `GetFields`, 674 ns, 5 allocations with
`VisitFields`.

Insert throughput (`BenchmarkSink`, 2M synthetic rows per table, 8 producer
cores blocking on a full queue, 4 writers, 50k-row batches) and compressed
size after `OPTIMIZE FINAL`. Synthetic rows use production-like cardinality:
20k clients, 50k servers, 5000 names, 40 user agents, 60 fingerprints.

| table | rows/s | bytes/row ZSTD(1) | bytes/row default LZ4 |
| --- | ---: | ---: | ---: |
| conn | 1.86M | 45.9 | 69.8 |
| dns | 1.31M | 43.1 | |
| http | 0.98M | 47.9 | 76.8 |
| tls | 0.83M | 40.9 | |

`community_id` is 22 of conn's 46 bytes per row: it is a hash and does not
compress. With the default 10 ms `MaxBlock` the same producers outrun the
writers and half the rows are counted in `Stats.DroppedRows`; that is the
intended backpressure behaviour.

### Coverage

`cmd/omniel-schemacov` replays captures through the capture worker and the
mapper and lists the events without a row by protocol and reason. On the
ten captures of shark's enterprise batch (9,576 events):

| | before | dedicated tables | + protocol_events (10/s) |
| --- | ---: | ---: | ---: |
| events without a row | 30.6% | 21.4% | 14.3% |
| of them undecoded by shark | 14.2% | 14.2% | 14.2% |
| decoded, no row | 16.3% | 7.2% | 0.05% (over the cap) |
| rows (without conn) | 1,447 | 2,164 | 2,847 |

The undecoded rest is encrypted QUIC (8.6%: Handshake and 1-RTT packets),
incomplete IP fragments (4.3%), ESP and responses shark lacks context for;
no table can hold them. The new tables took arp 346 rows, local_names 170
(nbns 104, mdns 49, llmnr 17), dcerpc 134 (request/reply pairs), quic 18, dhcp 18 and
31 cldap requests in ldap; tshark 4.6 counts the same ARP, mDNS/LLMNR,
NBNS, DHCP messages and QUIC ClientHellos, with the same DHCP hostnames,
addresses and vendor classes. protocol_events got
stp 483, icmpv6 50, nbt-dg 47, igmp 25, icmp 15, ike 15, ssdp 12, wcf 12,
dhcpv6 10, nbss 10 and a few others.

PostgreSQL rows on shark's PostgreSQL captures, before (one per message)
→ after (one per query): 134 → 22, 113 → 12, 6 → 2; a result set adds no
rows however many DataRows it has.

Mapping cost per captured packet on the same captures
(`BenchmarkCorpusPerPacket` with `OMNIEL_CORPUS`, fresh mapper per pass,
rows buffered per table, `-cpu 1`, medians of 7 alternating runs, load
average about 4 from other jobs, single runs spread ±20%):

| | ns/packet | allocs/pass | rows/pass |
| --- | ---: | ---: | ---: |
| before | 499 | 34,924 | 1,447 |
| dedicated tables, protocol_events off | 565 | 41,202 | 2,164 |
| dedicated tables, protocol_events 10/s | 729 | 52,721 | 2,847 |

A protocol_events row costs about 4.5 µs (reading the session view into
the map); the cap bounds that to protocols × rate × 4.5 µs per core and
second, under 0.2% of a core for 30 active protocols at 10/s. These small
LAN captures have one fallback row per 28 packets, far more than a busy
link, where the cap makes the per-packet cost vanish.
