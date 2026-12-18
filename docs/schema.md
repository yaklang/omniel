# Log schema and ClickHouse storage

`internal/schema` turns shark events and `pipeline.FlowRecord` into typed
rows; `internal/sink/clickhouse` buffers them per core and inserts them. The
row structs in `internal/schema/schema.go` are the schema: `ch` tags name the
columns, DDL is generated from them (`clickhouse.DDL`).

## Common columns

Every table starts with `ts DateTime64(9,'UTC')`, `community_id` (Community
ID v1, seed 0), `src_ip/dst_ip IPv6` (IPv4 stored as `::ffff:a.b.c.d`),
`src_port/dst_port`, `transport`.

- Request/response tables (http, dns, kerberos, ldap, mysql, modbus): one
  row per transaction, `ts` and `src` are the request's. A half seen alone is
  still logged; a response-only row keeps the requester as `src`.
- Connection tables (tls, ssh): one row per handshake; `src` is shark's
  direction-0 endpoint.
- Message tables (smb, ntlm, postgresql, dnp3, s7comm, iec104): one row per
  decoded message, `src` is the sender.
- `conn`: one row per `FlowRecord`; `ts` = first packet, bytes include IP
  headers.

Only events with `Status == "decoded"` produce rows. Open halves wait up to
`PairTimeout` (default 1 min, event time; idle cores use wall time) and at
most 65536 per core, then are written incomplete.

## Storage layout

`MergeTree`, `PARTITION BY toDate(ts)`,
`ORDER BY (toStartOfHour(ts), <table key>, ts)`, every column
`CODEC(ZSTD(1))` (`ts`: `Delta, ZSTD(1)`), bloom filter skip indexes on
`community_id` and per-table lookup columns, optional
`TTL toDateTime(ts) + INTERVAL N DAY` with `ttl_only_drop_parts`. Every start
sets each table's TTL to `TTLDays` (`clickhouse.ttl_days`): `MODIFY TTL`, or
`REMOVE TTL` for 0. Existing parts only get their TTL recalculated
(`materialize_ttl_recalculate_only`), and expired days drop as whole parts.

| table | sort key | extra skip indexes |
| --- | --- | --- |
| conn | src_ip, dst_ip | dst_port |
| http | host | src_ip, dst_ip, uri |
| dns | query | src_ip, answers |
| tls | sni | src_ip, dst_ip, ja3, ja4, cert_sha256 |
| kerberos | client | src_ip, service |
| alerts | severity, signature_id | src_ip, dst_ip |
| others | src_ip, dst_ip | see `schema.Tables` |

## Schema changes

The sink upgrades the database on every start
(`internal/sink/clickhouse/migrate.go`):

1. Pending versioned migrations run in order and are recorded in
   `<db>.schema_migrations` (`version`, `name`, `applied_at`).
2. Every table in `schema.Tables` is created if missing; missing columns are
   added with `ADD COLUMN IF NOT EXISTS ... AFTER <previous>` so upgraded and
   fresh tables have the same column order; missing skip indexes are added
   (they cover new parts only); the TTL is set as above.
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
  Version 1 does this for `tls.alpn` (offered list, `Array(String)`) and
  `dnp3.func`.
- **Rename a column**: `ALTER TABLE t RENAME COLUMN old TO new`, if `old`
  exists and `new` does not.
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
| http | method/uri/version ← `F.Message.HTTP Request.FirstLine`; host, user_agent, referrer, *_content_type, server, location ← `Headers` lines; *_body_len ← len(`Body.Octets`); status ← `HTTP Response.FirstLine`; paired by `TransactionID`/`ResponseTo` |
| dns | `F.ID/Flags/Opcode/RCODE/Truncated/Questions[0]/Answers[]`; paired by `TransactionID`/`ResponseTo` |
| tls | sni, version, cipher, negotiated alpn, certificate (leaf of `Handshake Messages[].Certificates`), `JA3/JA4/JA3S` ← `S.`; client_version ← first field of `S.JA3 String` |
| ssh | `S.Identification` by direction, `S.Kex Algorithm/Host Key Algorithm/Encryption */MAC */Host Key Fingerprint`; closes on `S.Encrypted` |
| smb | `S.Packet Name/Operation/Response/Status Name/Message ID/Session ID/Tree ID/Resource/File Name/FileId`, compound → `Command Names`/`Compound Operations` |
| ntlm | `S.Authentication(.Mechanism)`: Message Name, Domain, User Name, Workstation, Target Name, Server Challenge, Negotiate Flags |
| kerberos | `M.Semantic Summary`: Message Name, Client Principal, Realm, Server Principal, Error Code, Requested/Observed Encryption Types; paired per connection |
| ldap | `S.Message Name/Message ID/SASL Mechanism/Filter String/Result Code/Entries Returned`; object ← BindRequest Directory Name or SearchRequest Base Object; diagnostic ← `F.<Response>.Diagnostic Message` |
| mysql | `M.Layout Context/Command Name/Server Version/Error Code/Row Count/Affected Rows`, `F.Classic Packet.User Name/Query Bytes/Error Message`; paired by `S.Transaction ID` (0 = login) |
| postgresql | `M.Message Name/Layout Context/Parameters (user, database, application_name)/Mechanisms`; query ← `F.Message.Query Bytes` of Query and Parse |
| modbus | `S.Transaction ID/Unit ID/Function Code/Address/Quantity/Exception/Exception Code`; `S.Role` tells requests from responses |
| dnp3 | `S.Source/Destination/Control/Application Control/Function/Role/In Reply To/IIN1/IIN2` |
| s7comm | `S.COTP Type/ROSCTR/Function/PDU Reference/Error Class/Error Code` |
| iec104 | apci ← `S.Format`; `S.TypeID/COT`, common address ← `S.ASDU.Common Address` |
| alerts | `detect.Alert` through `Sink.WriteAlert`; endpoints are `::` when the alert has none |

Columns added since the first release (`alpn` became the negotiated
String, `dnp3.func` became `function`) need the tables recreated or
altered; `CREATE TABLE IF NOT EXISTS` does not migrate.

## Gaps in shark output

1. The ClientHello ALPN offer list is not exposed for TLS (only DTLS has
   `Offered ALPN`); the alpn column is the negotiated protocol, empty for
   TLS 1.3 where it is encrypted.
2. SMB1 security blobs stay opaque and LDAP SASL credentials are redacted,
   so those carriers yield no ntlm rows.
3. Kerberos, LDAP, SMB, Modbus and ICS events carry no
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
