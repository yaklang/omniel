# Capture engine

`internal/capture` opens one AF_PACKET TPACKET_V3 socket per core, all in one
`PACKET_FANOUT_HASH` group, and feeds each socket's frames straight from the
mmap ring into that core's `pcaputil.PacketAnalyzer` (no copy; shark borrows
the frame for the duration of `Feed`). The kernel's fanout hash is the
symmetric flow hash, so both directions of a flow reach the same core;
`TestFanoutKeepsFlowsOnOneCore` checks this on a veth pair. The core also
depends on the number of sockets in the group, so `Open` keeps a drop-all
filter on every socket until the last one has joined, then installs the
configured filter.

The fanout group ID defaults to `capture.DefaultFanoutID` (28525) instead of
the process ID, so restarts and the Suricata template can rely on it. Groups
are per network namespace: Suricata's af-packet `cluster-id` on the same
interface must differ (its template default is 99), captures on different
interfaces need different IDs (the kernel refuses the join with `EINVAL`),
and a second capture on the same interface with the same ID silently joins
the group and takes a share of the flows.

`Worker` is the per-core unit shared by live capture and offline replay.
Offline callers partition frames with `FlowHash`, which follows the kernel's
semantics (5-tuple, fragments by address only). IPv6 extension headers are
skipped to find the ports.

With an `EventSink`, every core also enables shark's flow records
(`pcaputil.WithOnFlowRecord`) and passes each closed flow to `WriteFlow`.
`Options.Reassembly.MaxFlows` and `Options.FlowLimits.MaxFlows` bound the TCP
and the UDP/ICMP/other flow tables of each core; `AllowIncomplete` is always
on.

Notes for sink implementers:

- Calls for one core never overlap, but on live input shark's idle expiry
  emits events from its own goroutine. Do not rely on goroutine identity.
- `WritePacket` frames point into the ring; copy what you keep.

## Known limitation: fragments leave their flow

Fragments hash by address only, unfragmented packets by 5-tuple, so a TCP
flow whose segments are sometimes fragmented is split across cores. The
kernel does the same for live capture (`PACKET_FANOUT_FLAG_DEFRAG` covers
IPv4 only and would replace the original fragments with the reassembled
datagram). In the test corpus one capture carries TCP over IPv6 fragments and
loses about 3% of its TLS events when split four ways. Hashing on the
address pair alone gives exact single-core results but balances worse when a
few host pairs dominate.

## Benchmarks

Machine: Intel Core Ultra 9 285K (8 P + 16 E cores, shown as 24 uniform vCPUs
under WSL2, kernel 6.6), Go 1.25.9, GOGC default. Input: the ten pcap/pcapng
files of shark's `validation-enterprise-traffic-analysis-20261030` batch
(18,494 frames, 10.6 MB), replicated with distinct addresses. Eager field
decoding, counting sinks. Run-to-run noise is about ±10%.

Offline, `omniel-capbench offline -cores 1,2,4,8,16,24 -copies 32 <files>`
(602,912 frames, 338 MB in memory):

| cores | packets/s | frame Mbit/s | speedup | per-core pps | busiest/mean packets |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 170k–189k | 764–848 | 1.0x | 170k–189k | 1.00 |
| 2 | 316k–323k | 1415–1447 | 1.7–1.9x | 169k–175k | 1.03–1.04 |
| 4 | 528k–585k | 2370–2623 | 2.8–3.3x | 172k–176k | 1.08–1.14 |
| 8 | 783k–877k | 3511–3932 | 4.1–4.7x | 141k–164k | 1.25–1.33 |
| 16 | 852k–1004k | 3819–4500 | 4.5–5.8x | 95k–116k | 1.60–1.79 |
| 24 | 761k–957k | 3413–4293 | 4.0–5.6x | 54k–73k | 2.00–2.07 |

Per-core pps is frames per busy second. Up to four cores it stays flat, so
the analyzers do not interfere; the speedup lost there is flow skew (the
corpus has a few elephant flows). Beyond eight cores it falls: workers land on
E cores and share L3 and memory bandwidth. Raising GOGC did not help.

Live, veth pair with `tcpreplay -t --loop=0 --unique-ip` for 20 s,
`omniel-capbench live`, 64 x 1 MiB ring blocks per core, steady-state
seconds 5–19:

| cores | senders | offered pps | processed pps | Mbit/s | kernel drops/s |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 1.13M | 189k | 813 | 829k |
| 2 | 1 | 1.04M | 372k | 1626 | 668k |
| 4 | 1 | 946k | 591k | 2619 | 361k |
| 8 | 1 | 817k | 720k | 3291 | 13k |
| 16 | 1 | 789k | 713k (all) | 3254 | 0 |
| 16 | 3 | 1.88M | 885k | 3934 | 963k |

One core processes as fast live as offline, so the ring path costs nothing
measurable next to shark. With 16 workers, three senders and their softirqs
on 24 vCPUs the box is oversubscribed; the 885k pps there is a machine limit.

## Shark hot spots

CPU profile of one core over the 32-copy corpus, as a share of time inside
`PacketAnalyzer.Feed`:

- `cloneSession` / `cloneSessionValue`, about 22%: every emitted event deep
  copies the session map (callers: `binParser.emit`, `decodeNativeDatagram`,
  `consumeTLS`, `binFlow.feed`, `ProtocolEvent.Decode`).
- Allocation and GC, about 30% of all samples (`mallocgc` 20%, background
  mark 10%); map growth (`maps.newarray`, `maps.Clone`) is a large part.
- TLS (`consumeTLS`, handshake and x509 parsing) about 15%; SMB2 about 6%.
- `observeSTP` 6%: STP frames are about 2% of the corpus.
