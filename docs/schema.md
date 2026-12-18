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
`TTL toDateTime(ts) + INTERVAL N DAY` with `ttl_only_drop_parts`. TTL is set
when a table is created; changing `TTLDays` later needs `ALTER TABLE ...
MODIFY TTL`.

| table | sort key | extra skip indexes |
| --- | --- | --- |
| conn | src_ip, dst_ip | dst_port |
| http | host | src_ip, dst_ip, uri |
| dns | query | src_ip, answers |
| tls | sni | src_ip, dst_ip, ja3, ja4, cert_sha256 |
| kerberos | client | src_ip, service |
| others | src_ip, dst_ip | see `schema.Tables` |

## Field sources

`F.` = `GetFields()`, `S.` = `Event.Session`, `M.` = `Event.Metadata`.

| table | columns ← shark |
| --- | --- |
| http | method/uri/version ← `F.Message.HTTP Request.FirstLine`; host, user_agent, referrer, *_content_type, server, location ← `Headers` lines; *_body_len ← len(`Body.Octets`); status ← `HTTP Response.FirstLine`; paired by `TransactionID`/`ResponseTo` |
| dns | `F.ID/Flags/Opcode/RCODE/Truncated/Questions[0]/Answers[]`; paired by `TransactionID`/`ResponseTo` |
| tls | sni, version, cipher, certificate (leaf of `Handshake Messages[].Certificates`) ← `S.`; ja3/ja3s/ja4/alpn/client_version parsed from the hello record in `Event.Raw` |
| ssh | `S.Identification` by direction, `S.Kex Algorithm/Host Key Algorithm/Encryption */MAC */Host Key Fingerprint`; closes on `S.Encrypted` |
| smb | `S.Packet Name/Operation/Response/Status Name/Message ID/Session ID/Tree ID/Resource/File Name/FileId`, compound → `Command Names`/`Compound Operations` |
| ntlm | `S.Authentication(.Mechanism)`: Message Name, Target Name, Server Challenge, Negotiate Flags, Domain Bytes; AUTHENTICATE domain/user/workstation parsed from `Mechanism Token` |
| kerberos | `M.Semantic Summary`: Message Name, Client Principal, Realm, Server Principal, Error Code, Requested/Observed Encryption Types; paired per connection |
| ldap | `S.Message Name/Message ID/SASL Mechanism`; object ← BindRequest Directory Name or SearchRequest Base Object; result ← `<Response>.Result Code`/`Diagnostic Message`; search entries counted |
| mysql | `M.Layout Context/Command Name/Server Version/Error Code/Row Count/Affected Rows`, `F.Classic Packet.User Name/Query Bytes`; paired by `S.Transaction ID` (0 = login) |
| postgresql | `M.Message Name/Layout Context/Parameters (user, database, application_name)/Mechanisms` |
| modbus | `F.Transaction ID/Unit ID/Function Code`; first frame of a transaction id is the request |
| dnp3 | `F.Source/Destination/Control`; app control and function from `Transport Data[1:3]` when FIR is set |
| s7comm | COTP type, ROSCTR, PDU reference and function read from `F.COTP` bytes |
| iec104 | APCI format from `F.Control[0]`; type, cause, common address from `F.ASDU[0..5]` |

## Gaps in shark output

Fields Omniel derives itself or cannot fill yet; they belong in shark:

1. TLS ClientHello cipher, extension, group, point-format and ALPN lists are
   not exposed, so JA3/JA4 are computed from raw records. Negotiated ALPN is
   empty for TLS 1.3 (it is in EncryptedExtensions).
2. NTLM AUTHENTICATE identity (domain, user, workstation) is not decoded; it
   is parsed from `Mechanism Token` bytes. SMB1 security blobs stay opaque and
   LDAP SASL credentials are redacted, so those carriers yield no ntlm rows.
3. LDAP search filters come only as a tree; there is no rendered filter
   string, so the ldap table has no filter column.
4. PostgreSQL stops after startup/authentication: simple and extended query
   messages after the startup phase are reported malformed (`unsupported
   frontend type or missing phase context`), so there is no query text.
5. MySQL ERR packet message text is not exposed (only `Error Code`).
6. Kerberos, LDAP, SMB, Modbus and ICS events carry no
   `TransactionID`/`ResponseTo`; Omniel pairs them by connection or protocol
   ids.
7. DNP3 is decoded at the link layer only; application function codes,
   objects and IIN are not decoded.
8. S7comm is decoded to TPKT only; COTP and the S7 header/parameters are raw
   bytes.
9. IEC 104 exposes APCI control bytes and a raw ASDU; type id, cause of
   transmission, common address and IOAs are not decoded.
10. `GetFields()` deep-copies the tree for rule-envelope and native events
    (~1-2 µs each). TLS and SMB therefore read `Session`; a borrow-only field
    accessor would cut the remaining cost for the other protocols.

## Measurements

Intel Core Ultra 9 285K, WSL2, ClickHouse 24.8 in Docker on tmpfs, Go 1.25.9.

Mapping cost on the capture core (`Mapper.Event`, all events of 24 sample
captures covering every table, 1057 events, replayed 200 times): 3.2 µs per
event before reading `Session` for TLS and SMB, 0.94 µs after (about 1M
events/s per core). TLS records only (`BenchmarkMapperEvent`): 2.5 µs and 36
allocations → 0.75 µs and 18 allocations.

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
