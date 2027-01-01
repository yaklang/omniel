# OpenXDR integration

The integration is off by default. An unlinked installation makes no platform
requests and creates no link files. Only administrators can view or change
the link in **产品对接**. Configuration changes are audited. Omniel never
executes a block.

## Connect

1. Create a one-time code for the NDR product on the platform. Choose the
   group and the required capabilities there.
2. In the console, choose **接入 OpenXDR**. Paste the code and verify the HTTPS
   origin and capabilities before confirming. The preview is local. Only the
   grants returned by the platform authorize operations.
3. On a standalone HTTPS sensor, optionally enable **流量回查** and enter
   the sensor's HTTPS origin without a path. For private PKI, enter the
   **public** CA certificate in PEM format. The sensor generates a separate
   read-only credential during exchange. Review and enable the source on the
   platform before requesting traffic.

The client verifies HTTPS certificates and refuses redirects. Private
networks, shared address space and IPv6 unique local addresses are supported.
Literal origins and every resolved dial target are checked for loopback,
link-local, multicast and unspecified addresses. Requests bypass proxies.
Set `OMNIEL_OPENXDR_CA_FILE` to a PEM trust bundle to
replace system roots for platform requests. A code is never saved. If an
exchange times out, generate another code. Use **重新接入** to rotate
credentials. Within the same origin and group, only the capabilities
returned by the platform are replaced. A skipped lookup retains its token.
A change of origin or group replaces the entire local link. **停用** interrupts
the current sync and disables locally linked capabilities. Only newly
granted capabilities resume when linking after a stop. A pending batch
remains available for the same alert identity.
Revoke the corresponding grants on the platform as well when retiring a link.

In a fleet, configure the manager once. It reads fleet alerts and distributes
indicator snapshots to updated probes over the existing mTLS channel.
Probes get no platform credentials. Traffic Query v1 is single-sensor only.

## Data and delivery

The worker reads stored alerts every 30 seconds and allows 15 seconds for
connections to settle. It rereads a 15-minute overlap, including the first
run. An interrupted scan resumes at its first unfinished range, oldest first.
The console shows the delay when delivery falls more than five minutes behind.
After seven days the worker skips expired alerts and reports the gap.

Updated probes include their Suricata reader progress in heartbeats. The
manager keeps reporting current alerts while a probe is behind or offline.
When its reader advances, the manager also checks the gap since the last
reported position. This replay survives manager restarts and uses the same
seven-day limit and deduplication bounds. Probes without reader progress
retain the normal 15-minute overlap.

Both deduplication maps use a 100,000-key limit. When the limit is reached,
the worker drops the oldest complete timestamps together and moves the start
of future replays past them. Late inserts before this boundary or outside
the replay window can be missed. A burst at a single timestamp stays together
until all of its pages have been processed.
The worker saves the exact outstanding batch before posting and retries it unchanged
after an outage. The platform deduplicates ambiguous acknowledgements. A
rejected line is skipped only on explicit validation or size rejection.

High, medium and low map to 4, 3 and 2. The default threshold is 3. Lower
severities and anomalies are evidence. Repeated evidence for one rule,
host pair, transport and service port is sent once per day. Direction is
declared inbound only for public-to-nonpublic TCP with a consistent client
endpoint and a server answer. A request that a reverse proxy forwards, naming
the client in `X-Forwarded-For`, is declared lateral under the same conditions
and carries the site name. When a connection carries requests for several
sites, the alert gets the site of the last request sent before it, or none if
only later requests name one and they differ. Missing, incomplete or conflicting connection
data leaves direction unknown. Direction lookups can use up to half the
50-second sync budget, and those for forwarded requests up to a further
fifth. If either budget runs out, the console warns that
some directions are unknown. The worker queries dispositions for up to
200 recent records no more than once per minute. Times are UTC.

With indicator access enabled, a CSV snapshot is refreshed every minute.
Managers and standalone sensors restore the last valid snapshot during an
outage, including after a restart. They discard expired indicators and
require the same origin, group and indicator integration. Disabling the
link, changing that identity or losing access clears the saved snapshot.
A heartbeat without a revision leaves probe indicators unchanged, including
when connected to an older manager. An explicit empty revision clears them.
Failed downloads back off from 30 seconds to ten minutes. A new revision
is tried immediately. Reserve the feed
name `openxdr` for this integration. Remove any manual source with that name
before enabling built-in indicator updates. Manual and confirmed indicators
use their severity tags. Hits on already blocked addresses remain evidence.

The independent HTTPS endpoint `POST /v1/query` accepts only its own Bearer
token. Supply version 1, a view (`sessions`, `records` or `activity`), an
address and inclusive RFC 3339 bounds `from` and `to`. Optional filters are `peer`,
`communityId`, `protocol` and `limit`. Queries are limited to one hour,
50 results, four concurrent calls, eight seconds and 1 MiB per response.
Check `truncated` before interpreting a partial result. Only selected protocol
fields are returned. Raw requests, headers such as Cookie and Authorization,
query strings, SQL statements, bodies, summaries and packet data are excluded.

The view `activity` counts the HTTP requests one address made, without
listing any of them. `via` names up to eight trusted proxies. The answer has
`direct` for requests the address sent itself and `forwarded` for requests
one of these proxies sent with the address last in `X-Forwarded-For`, each
with the number of requests, distinct paths and sites, and responses by
status class. A part without requests is absent. Plaintext requests to a
proxy can appear in both. Encrypted requests are only seen behind the proxy
that decrypts them. HTTP/2 requests are not counted. The other filters are refused in this view, and `via` in
the others.

## Storage and upgrades

In `auth.dir`, `link.json` contains settings sealed with AES-256-GCM.
`link-state.json` contains the cursor, pending sanitized events, counts and
recent dispositions. During delivery, `link-inflight.json` holds the latest
changes for the same checkpoint. If the cursor is corrupt, Omniel keeps
the damaged file under a unique name, resumes from the current time and
shows a one-time warning. Recent rows expire after 24 hours. The last
validated indicator snapshot is stored in `link-intel.json`. Treat this
state as sensitive telemetry. Files are replaced atomically with mode 0600.

By default a random 32-byte `link.key` is generated alongside the settings.
This only protects against disclosure of `link.json` on its own. For
separate storage, set `OMNIEL_LINK_KEY_FILE` to a file containing exactly
32 raw bytes before linking. Back up the key separately. If it is missing
or incorrect, capture continues with the integration disabled. Restore the
key and restart, or explicitly link again with a new code.

Stop any standalone forwarder before enabling built-in delivery. Its cursor
is separate. Disable the link before reverting to a version without it.
Older binaries ignore the additional files. User and capture schemas do not
change. A later upgrade reuses the saved settings.

## Deployment overrides

Set `OMNIEL_OPENXDR_URL` to the HTTPS origin and provide at least one token
file. Each configured token locks its capability. Use a code from the same
origin for the others. Codes requesting a locked capability are rejected
before exchange. Deployment credentials stay in their mounted files and
remain active when a local link is disabled.

| Variable | Access |
| --- | --- |
| `OMNIEL_OPENXDR_ALERTS_TOKEN_FILE` | Event submission and dispositions |
| `OMNIEL_OPENXDR_INTEL_TOKEN_FILE` | Indicator export |
| `OMNIEL_OPENXDR_LOOKUP_TOKEN_FILE` | Dedicated read-only traffic token on a standalone HTTPS sensor |

Use `OMNIEL_OPENXDR_LEAST` (1–5), `OMNIEL_OPENXDR_ALERTS_ONLY` (boolean)
and `OMNIEL_OPENXDR_RULES` (a JSON object mapping rule IDs to strings
`ignore`, `evidence` or `1` through `5`) to customize forwarding.
Restart after changing deployment files. Existing manually configured
intelligence sources continue to refresh independently.
