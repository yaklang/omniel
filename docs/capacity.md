# Capacity planning

These numbers come from one-hour soaks of a single omniel process on a
veth pair under WSL2, fed by tcpreplay from shark's enterprise corpus. They
are a starting point for sizing, not a guarantee: the traffic mix, the CPU
and the disks of a real sensor differ. Re-run `omniel-soak` (below) on the
target hardware with a capture of the customer's traffic before committing
to a size.

## Rule of thumb, per Gbit/s

At the replay's mean frame size of 570 bytes (about 220k packets/s per
Gbit/s):

| resource | per Gbit/s | notes |
| --- | --- | --- |
| capture cores | 4 | a core handles about 80k pps of this mix; plan for 70% load |
| other omniel CPU | 1.5 cores | GC, ClickHouse writers, PCAP store |
| ClickHouse CPU | 1–1.5 cores | ~28k rows/s inserted |
| omniel memory | 2.6 GB RSS at ~410k concurrent flows | about 6 KB RSS per concurrent flow; 1M flows ≈ 6–7 GB |
| kernel rings | 64 MiB per capture core | `ring_blocks` × `ring_block_size`, locked memory |
| ClickHouse rows | 28k rows/s | 2.4 billion rows/day |
| ClickHouse disk | 57 GB/day | 23.6 bytes/row compressed; 30-day TTL ≈ 1.7 TB |
| PCAP disk | 11 TB/day | 1.03 bytes per captured byte; size `pcap.max_size` for the retention you need |

Suricata and the operating system come on top. Memory scales with
concurrent flows, not with bandwidth: a link with many long-lived or
scanning connections needs more than the table says. Count 2.7 KB of live Go
heap per concurrent flow and plan RSS at about 2.3× that with the default
GOGC.

## Measurements

Machine: Intel Core Ultra 9 285K, 24 vCPUs under WSL2 (kernel 6.6), 93 GB
RAM, Go 1.25.9. ClickHouse 24.8 in Docker on the same machine; PCAP store on
tmpfs with `max_size: 4GiB`. Nine other heavy jobs shared the machine (load
average 10–40), so CPU numbers are pessimistic and drops cluster in the
minutes when the machine was oversubscribed.

Input: the ten pcap/pcapng files of shark's
`validation-enterprise-traffic-analysis-20261030` batch (18,494 frames,
10.6 MB: DNS, SMB, Kerberos/LDAP, TLS, HTTP), `tcpreplay --loop=0
--unique-ip`, so every loop opens new flows (about 9,900 closed flows/s).
tcpreplay alternates between ~184k and 220k pps from file to file at a
220k target.

### Single core

One capture core with ClickHouse, rules and the PCAP store processes 80k–87k
pps of this mix, half of what `omniel-capbench` reaches with counting sinks
(see [capture.md](capture.md)): schema mapping, the extra event fields and
the GC of a larger heap cost the rest. Under top-speed overload it keeps
~87k pps while dropping 92%.

### One hour at 70% × 4 cores

Target 220k pps on four cores (0.7 × ~80k × 4), default configuration
otherwise. Window: minutes 5–60, 331 samples.

| | before the fix | after the fix |
| --- | ---: | ---: |
| captured pps / Mbit/s | 196,582 / 897 | 207,773 / 948 |
| kernel drops | 6.16% | 0.57% (17 of 331 samples above 1%) |
| process CPU | 502% | 421% |
| capture core busy (wall clock) | 79–88% | 65–71% |
| ClickHouse rows/s | 23,231 | 26,443 |
| ClickHouse rows dropped | 6,654,895 (7.5%) | 0 |
| RSS start / end / max (MB) | 1999 / 2246 / 2547 | 2329 / 2598 / 2652 |
| goroutines | 20–24 | 20–24 |
| GC | 1.8/s, worst pause 39.6 ms | 1.6/s, worst pause 21.2 ms |

The fix: every core flushes all of its table buffers at once, so four cores
sent about 36 small inserts per second in one burst into a queue of 8, and a
core gave up after 10 ms. The writers were idle most of the time, waiting
on round trips. They now merge queued batches of the same table and the
queue holds one flush of every core. The blocked cores also explain part of
the kernel drops before the fix.

Memory: no leak found within the hour. Goroutines stay flat. The post-GC
heap stays between 1.1 and 1.27 GB from minute 5 to 60 (~100 MB/h drift);
the heap profiles attribute the difference to shark's open-flow tables,
whose size follows the replay rate of the last idle timeout (373k UDP flows
open at the end of the second run, 307k in the first). A multi-hour run is
needed to rule out a slow leak below that.

ClickHouse after one hour (second run):

| table | rows | on disk | bytes/row |
| --- | ---: | ---: | ---: |
| conn | 35.8M | 1.01 GiB | 30.5 |
| dns | 23.9M | 655 MiB | 28.8 |
| smb | 19.8M | 75 MiB | 4.0 |
| tls | 8.3M | 231 MiB | 29.2 |
| http | 2.9M | 43 MiB | 15.6 |
| kerberos | 2.3M | 58 MiB | 27.0 |
| ldap | 1.4M | 26 MiB | 19.0 |
| alerts | 0.8M | 21 MiB | 26.7 |
| ntlm | 0.1M | 2 MiB | 18.8 |

Compression is about 9× (19.4 GB uncompressed). The replayed corpus is DNS-
and SMB-heavy and fires the built-in rules far more often than real traffic
would; the alert rate here is not a planning number. About 30% of shark
events map to no table (`unmapped` in the sink stats); with the protocol
coverage tables that is 14%, all of it events shark leaves undecoded (see
[schema.md](schema.md#coverage)).

### Hot spots

CPU profile of one core at 60k pps: GC about 26% of samples, allocation
15%, shark's IPv4/IPv6 fragment reassembly 18% (`binParser.fragment` scans
every pending fragment set on each fragment to expire old ones; under packet
loss the table fills with incomplete sets), `cloneSession` 7%.

## Running a soak

`cmd/omniel-soak` drives omniel and tcpreplay and samples every 10 s:
process RSS and CPU, Go heap, goroutines and GC pauses (`/debug/vars`),
per-core packets, drops and busy time, ClickHouse sink inserted, dropped
and failed rows, ClickHouse parts, rows and disk bytes (`system.parts`), and
the PCAP directory size. It writes `soak.csv`, `summary.md` and heap and
goroutine profiles at the end of the warmup and of the run.

```
docker run -d --name omniel-soak-ch -p 127.0.0.1:30000:9000 -p 127.0.0.1:30001:8123 \
    -e CLICKHOUSE_SKIP_USER_SETUP=1 clickhouse/clickhouse-server:24.8
go build -o bin/ ./cmd/omniel ./cmd/omniel-soak
cat > soak.yaml <<EOF
capture: {interface: om10b, cores: 4, fanout_id: 28610}
pcap: {dir: /tmp/omniel-soak/pcap, max_size: 4GiB}
clickhouse: {addr: [127.0.0.1:30000], http: http://127.0.0.1:30001}
api: {listen: 127.0.0.1:30080, debug_listen: 127.0.0.1:30081}
EOF
sudo bin/omniel-soak -corpus corpus/ -pps 220000 -duration 60m -out run1 \
    -debug http://127.0.0.1:30081 -clickhouse http://127.0.0.1:30001 \
    -pcap-dir /tmp/omniel-soak/pcap -veth om10a:om10b -- bin/omniel -config soak.yaml
```

Pick `-pps` from a short single-core run first (`-cores 1` after `--`,
stepping the rate until drops start), then soak at 70% of that times the
core count. Read the memory slopes of the summary against the second-half
slope: a real leak grows in both. Compare profiles with
`go tool pprof -base run1/heap-start.pprof bin/omniel run1/heap-end.pprof`.
On real hardware, cable a second NIC to the capture NIC and pass it as
`-replay` instead of `-veth`; tcpreplay always runs on the soak host.
