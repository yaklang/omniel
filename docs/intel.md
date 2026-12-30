# Threat intelligence

The optional `intel` list in [omniel.example.yaml](../deploy/omniel.example.yaml)
connects an EventSink to the existing ClickHouse alert sink, independently
of `detect.rules`. Without configured sources or a [OpenXDR link](platform.md), the sensor performs no
matching and makes no feed requests.

Each entry needs a unique `name` and one of `path` or `url`. Local files
must parse at startup. Replace them by atomic rename. Each source refreshes
independently every `interval` (default 5m). Remote feeds start asynchronously
with capture and have no matches until the first successful download. The
HTTP client sends If-None-Match and If-Modified-Since when available, with a
one-minute timeout and a 256 MiB response limit. It follows redirects within
the configured host and to public addresses on other hosts, never from HTTPS
to HTTP. For redirects to another host through an HTTP or HTTPS proxy, the
sensor must be able to resolve the destination locally and every address
must be public. The proxy may resolve the name differently, so configure it
to enforce the same restriction when connecting. If only the proxy can
resolve the destination, configure the feed with its final URL.

The index of one remote feed may take an estimated 1 GiB, counting 256 bytes per
indicator and 16 per tag: about four million indicators. One row of a remote
CSV feed may have about a million commas, including those in comments before
it. A feed above either limit is a failed refresh. Local files have no such
limits. A failed refresh leaves
the previous index and validators intact. So does a remote response with
status 200 and a blank body (no bytes, or only whitespace or a byte
order mark) while the source has indicators. A feed with only comments,
a CSV header or a STIX bundle without objects is valid and clears the
index, as does emptying a local text or CSV file. State is in memory
only.

## Feeds that need a token

`token_file` names a file whose content is sent as `Authorization: Bearer`
to the `url`. It is read for every request, so replace it by atomic rename to
rotate the token. A missing or empty file is a failed refresh. The URL must
be https, except on loopback. A feed with a token follows redirects only on
the same scheme, host and port.

`ca_file` names a PEM file with the CA, or the self-signed certificate, to
trust for the configured host instead of those of the system. It is read at
startup and must hold a certificate.

Both files must be readable by the user `omniel`. Keep them in `/etc/omniel`,
the token with mode 0640 and group `omniel`.

[OpenXDR](https://github.com/yaklang/OpenXDR) exports its indicators in the
CSV format below. Create an integration with only the scope `intel:read` and
issue a token.

```yaml
intel:
  - name: openxdr
    url: https://xdr.example.com/api/integration/v1/intel?format=csv
    format: csv
    token_file: /etc/omniel/openxdr.token
    ca_file: /etc/omniel/openxdr-ca.crt # only for a private CA
    interval: 1m
```

The source of its indicators is `openxdr:manual`, `openxdr:confirmed` or
`openxdr:blocked`. The first two have the tag `severity:1` to `severity:5`.
`openxdr:blocked` lists public addresses blocked right now, until the block
ends. A scanner that is blocked keeps coming back, so expect many of these
matches. They confirm that the source is known, and are no new incidents.

Keep the name `openxdr`. Any CSV feed can write `openxdr:manual` in its source
column, so the OpenXDR connector goes by the name configured here, which
alerts carry as `feed`. With another name, start it with `--openxdr-feed`.

Put sources of your own imports that may be deleted as a whole in a feed of
their own, not in the URL of the default ones. OpenXDR answers 400 for a
source it no longer has, and a failed refresh keeps all previous indicators
of that URL.

## Public feeds

The commented examples use the [Feodo recommended IP list](https://feodotracker.abuse.ch/blocklist/)
and [SSLBL JA3 CSV](https://sslbl.abuse.ch/blacklist/). Check the provider's
[terms](https://abuse.ch/terms-of-use/) and data freshness before use.
JA3 matches can include benign clients.

## Feed formats

Source defaults include `confidence` (0–100, default 0), `tags` (list) and
`expires` (RFC3339, absent means no expiry). Per-indicator values override
defaults. The source name supplies the origin unless a CSV row specifies it.
Validity uses sensor wall time, including on replay. Text and CSV allow
blank lines and comments starting with `#`, both also with leading spaces or
tabs. Every format accepts a leading UTF-8 byte order mark.

- `format: text` (default) takes a type and a value separated by a space.
  With a fixed `type` in YAML, supply only the value on each line.
- `format: csv` accepts the columns below. Only the first two are required.
  The header is optional. Separate tags with `|`. A fixed `type` in YAML
  switches to reading only column one as the value, for feeds like SSLBL.
- `format: stix` accepts a STIX 2.1 indicator or bundle. Supported patterns
  are single equalities such as `[domain-name:value = 'example.test']`,
  `[ipv4-addr:value = '192.0.2.0/24']`, `[ipv6-addr:value = '2001:db8::1']`,
  `[url:value = 'http://example.test/path']`, `[file:hashes.'SHA-256' = '…']`
  (also MD5 and SHA-1) and SHA-256 on x509-certificate. Confidence, labels,
  valid_from and valid_until are honored. Non-indicators and revoked
  indicators are skipped. Unsupported patterns including compound expressions
  reject the update.

```csv
type,value,source,confidence,tags,expires
domain,example.test,lab,80,botnet|c2,2099-01-01T00:00:00Z
cidr,192.0.2.0/24
url,http://example.test/path?q=1
```

## Matches and alerts

- `ip` and `cidr` cover both families. An IP list can also contain CIDRs.
  Both endpoints are inspected at flow close and answer addresses on DNS
  responses. Overlapping prefixes and multiple sources can each match.
- `domain` matches a DNS question on a query, the ClientHello SNI of TLS,
  QUIC and DTLS, and HTTP Host or request `:authority`, including subdomains
  at label boundaries.
  Case and the final dot are ignored. Supply the base name without a
  wildcard.
- `url` matches HTTP request targets. Origin form uses http and Host.
  Absolute form carries its own http or https scheme. Decoded HTTP/2,
  gRPC and HTTP/3 requests match each distinct `:authority` and Host value
  with the request’s `:scheme` and `:path`.
  Default ports are normalized. The escaped path and query are case-sensitive.
  HTTPS paths inside encrypted TLS records are unavailable.
- `ja3`, `ja4` and `ja3s` match TLS and QUIC hellos, `cert_sha256` visible
  certificates in the chain of TLS and DTLS. Hex digests use contiguous
  digits.
  `md5`, `sha1` and `sha256` match files rebuilt from traffic, see
  [files.md](files.md).

Alerts use `source = 'intel'`, medium severity and the event or flow
Community ID. JSON in `detail` includes the indicator, source metadata,
the configured name of the feed as `feed`, matched field and observed value. Verify a running sensor with

```sql
SELECT ts, community_id, signature, detail FROM omniel.alerts
WHERE source = 'intel' ORDER BY ts DESC LIMIT 10
```

## Offline verification

```sh
go test -race ./internal/intel ./cmd/omniel
go test ./internal/intel -run 'TestWorkerReplay|TestTLSCapture' -v
for run in 1 2 3 4 5
do
    go test ./internal/intel -run '^$' -bench BenchmarkMillion -cpu 1 -benchtime 500000x -count 1
done
```

The worker test replays DNS and HTTP packets through shark, checks six
alerts including both closed flows, and needs no interface or database.
The TLS PCAP checks one alert each for SNI, JA3, JA4 and JA3S. Conditional
HTTP requests use an in-memory transport.

The benchmark builds one source with 200k each of IP, domain, URL, JA3
and JA4 plus two CIDRs. It rotates 64 or 4096 predecoded events per
protocol. `off` is an empty sink call. `on` includes field access and
matching. The separate DNS hit includes JSON evidence, Community ID and
delivery to a discard sink. Capture, decoding, fanout and ClickHouse I/O
are outside the measurement.

Go 1.25.9 on a shared Core Ultra 9 285K under WSL2, five alternating
off/on samples at 500k calls each. Median elapsed ns per miss, including
the empty sink baseline in each pair. All misses allocated zero bytes.

| Input | 64 off | 64 on | 4096 off | 4096 on |
| --- | ---: | ---: | ---: | ---: |
| Both flow endpoints | 0.93 | 75 | 0.92 | 145 |
| DNS question | 1.45 | 130 | 0.92 | 775 |
| DNS answer | 1.45 | 95 | 1.06 | 1098 |
| TLS ClientHello | 0.92 | 145 | 1.46 | 937 |
| HTTP request | 1.45 | 304 | 1.45 | 1366 |

The DNS hit took 4664 ns and 11 allocations (1024 bytes). The shared
machine's one-minute load average exceeded 50 during the runs. HTTP with
64 inputs ranged from 176 to 376 ns. With 4096 inputs the field trees
also have a much larger working set. Only flow lookups stayed under the
200 ns target at the median for both sizes.
