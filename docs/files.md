# File extraction

`internal/files` records the files shark rebuilds
(`pcaputil.WithOnFile`) from HTTP/1.x bodies, SMB2 READ/WRITE, FTP-DATA
and TFTP. The `files` section of
[omniel.example.yaml](../deploy/omniel.example.yaml) configures it; it is on
by default and keeps hashes only.

## Table

`<database>.files` is created at startup next to the log tables, with the
same layout: `PARTITION BY toDate(ts)`, `ORDER BY (toStartOfHour(ts), mime,
ts)`, `ttl_days` retention, bloom filters on `community_id`, `src_ip`,
`dst_ip`, `md5`, `sha1` and `sha256`. Every start sets the TTL of an existing
table to `ttl_days` like that of the log tables (see
[schema.md](schema.md#storage-layout)).

A failed insert is retried with the same rows and the same
`insert_deduplication_token` before newer rows are written, so a batch the
server stored although the reply was lost is stored once. The table remembers
the last 10,000 inserted blocks (`non_replicated_deduplication_window`); every
start sets the window on a table without one and keeps a value set by hand.

| column | meaning |
| --- | --- |
| `ts` | event time of the message that completed or abandoned the file |
| `community_id` | Community ID v1 of the connection, joins `conn`, the protocol logs, PCAP and alerts |
| `src_ip/src_port`, `dst_ip/dst_port` | sender and receiver of the bytes |
| `transport`, `protocol`, `direction` | `tcp`/`udp`; `http`, `smb2`, `ftp`, `tftp`; `download` or `upload` (client to server) |
| `filename`, `uri`, `host` | name, HTTP target or SMB2 share path, HTTP Host |
| `content_type`, `mime` | type declared by HTTP; type sniffed from the bytes (PE is `application/x-dosexec`, ELF `application/x-elf`, Mach-O `application/x-mach-binary`) |
| `declared_size`, `size` | announced size (-1 unknown) and bytes hashed |
| `complete`, `incomplete` | completeness and shark's reason otherwise |
| `md5`, `sha1`, `sha256` | hashes of the decoded content, empty for zero bytes |
| `storage` | `off`, `stored`, `duplicate`, `policy`, `incomplete`, `empty`, `too_large`, `no_buffer`, `busy` or `error` |

```sql
SELECT ts, protocol, filename, mime, size, sha256, storage
FROM omniel.files WHERE sha256 = '…' ORDER BY ts DESC
```

## Content storage

With `store: true` complete files selected by `protocols`, `mime` (an entry
ending in `/` takes a whole type) and `max_file_size` are written to
`dir/<first two hex digits>/<sha256>`, once per SHA-256. Shark keeps up to
`max_file_size` per file in memory while it is transferred; a single
goroutine writes completed files so capture cores never wait for the disk.
When its queue is full the file is recorded as `busy`. Beyond `max_size`
the oldest files are deleted; the `storage` of their rows still tells what
happened at capture time.

Shark also bounds what it assembles, so `max_file_size` stores files only up
to these sizes. SMB2 has no such bound.

| protocol | largest stored file | larger files |
| --- | --- | --- |
| HTTP | 64 MiB per message, with its header and chunk framing | `too_large`, or `incomplete` without hashes if chunked |
| FTP | 64 MiB in at most 4,096 captured data segments | no row |
| TFTP | 16 MiB | no row |

The bounds follow `max_file_size` between 16 MiB and 64 MiB: an FTP file
above both 16 MiB and `max_file_size` has no row. Each capture core buffers
up to 128 MiB of protocol data, and up to 256 MiB as `max_file_size` grows
beyond 31 MiB. File content collected from SMB2 has its own buffer of twice
`max_file_size`, at least 64 MiB, per core. When concurrent transfers on one
core fill these buffers, HTTP and SMB2 files within the size limits are
recorded as `no_buffer`: size and hashes are kept, the content is not. A
chunked HTTP body is `incomplete` without hashes instead. A `no_buffer` file
was not too large, so raising `max_file_size` may not help.

At startup the vault directory is indexed by modification time and leftovers
of interrupted writes are removed.

## Detection

- **Intel**: complete files are looked up with `md5`, `sha1` and `sha256`
  indicators of every intel feed (see [intel.md](intel.md)). A hit is an
  alert with `source = 'intel'`, signature ID 9200009, signature
  `OMNIEL intel <md5|sha1|sha256> match` and the indicator, matched field
  (`file.sha256`, …), observed hash and file name in `detail`.
- **Rule 9100009** `OMNIEL Executable downloaded from external host`: a PE,
  ELF or Mach-O file (by sniffed type, complete or not) sent from an
  external address to an internal one, with the address classes of rule
  9100008. It follows `detect.rules`.

Both alerts carry the file's Community ID; `src` is the sender.

## API

| route | role | audit |
| --- | --- | --- |
| `GET /api/v1/files?q=&protocol=&mime=&ip=&community_id=&stored=1&page=&page_size=` | analyst | query |
| `GET /api/v1/files/detail?sha256=` | analyst | query |
| `GET /api/v1/files/download?sha256=` | analyst | `file_download` |

`q` is a substring of the file name, URI or host, or an exact MD5, SHA1 or
SHA-256. `stored=1` returns the rows whose content can be downloaded now,
whatever their `storage`; none while `files.store` is off. Downloads are
always `application/octet-stream` attachments named `<sha256>.bin`; open them
only in an isolated analysis environment. The web UI lists them under
文件还原.

## Verification

```sh
go test -race ./internal/files
# Samples exported from shark's fixture archive, in a shark checkout:
for p in lateral-movement-psexec/capture.pcapng https-keylog-dridex/capture.pcap \
         https-keylog-dridex/capture.keys host-user-identification/Wireshark-tutorial-identifying-hosts-and-users-3-of-5.pcap \
         redline-infostealer-2023-07/capture.pcap http-dga-c2/capture.pcapng
do
    n=${p%%/*}; go run ./internal/trafficfixture/cmd/corpus exec -- \
        cp @testdata/enterprise-traffic-analysis/$p /tmp/samples/$n.${p##*.}
done
OMNIEL_FILES_SAMPLES=/tmp/samples go test ./internal/files -run TestSamples -v
OMNIEL_CLICKHOUSE=127.0.0.1:9000 go test ./internal/files -run TestStoreRoundTrip
```

`TestSamples` replays the five captures (the Dridex one with its TLS key
log) through the capture worker and finds all 74 files shark's own test
expects, with the hashes checked there against tshark exports. Only the
Dridex DLL, from an internet server to a LAN host, fires rule 9100009.

The live check replayed the same captures with tcpreplay onto a veth pair
captured by `omniel` (2 cores, ClickHouse 24.8, `files.store: true`, an IOC
file with the PSEXESVC.exe SHA-256 and the MD5 of a generated HTTP `.exe`
download from 203.0.113.80): 61 rows (one HTTP upload of the DGA capture
needs a frame above the veth MTU, so tcpreplay did not send it), 53 stored
and 8 duplicates, alerts 9200009 (sha256 on SMB2, md5 on HTTP) and 9100009,
viewer 403 on all three routes, analyst and admin downloads byte-identical
with `file_download` audited.

Cost per packet, `BenchmarkSamples` on the same captures (16.6k packets,
each replay a fresh capture worker, TLS decryption included), Go 1.25.9 on
a shared Core Ultra 9 285K under WSL2, `-cpu 1`, 5 runs of 20 replays,
median ns/packet:

| base (no extraction) | hashes only | hashes and storage |
| ---: | ---: | ---: |
| 7365 | 7593 (+228, +3.1%) | 8180 (+815, +11%) |

The load average was 4–6 on 24 cores; one base run measured 9035. Storage
runs include writing 1.9 MB per replay to tmpfs with GOMAXPROCS 1.
