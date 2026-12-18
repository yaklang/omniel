# Asset identity lookup tables

`tables.go` embeds these files; each line is `key<TAB>value`, `#` starts a
comment. The tables are applied when assets are read, so editing them
relabels assets already stored.

| File | Content | Source | License |
| --- | --- | --- | --- |
| `bacnet_vendors.tsv` | BACnet vendor identifier → organization (1740 entries, IDs 0–1743) | ASHRAE SSPC 135 registry, <https://bacnet.org/assigned-vendor-ids/>, retrieved 2026-12-18 | Published registry of assigned identifiers; the page states no license. Factual assignments. For IDs up to 1174 it agrees with the BSD-3-Clause table of cisagov/icsnpp-bacnet except for later renames and punctuation |
| `cip_vendors.tsv` | CIP vendor ID → vendor (1307 entries, `Reserved` dropped) | `cip_vendors` in `scripts/consts.zeek` of [cisagov/icsnpp-enip](https://github.com/cisagov/icsnpp-enip) at 4d39b084 | BSD-3-Clause, `LICENSE-icsnpp.txt` |
| `cip_device_types.tsv` | CIP Identity object device type → device profile (codes 0–50 and 200) | `cip_device_types` in the same file. Its entries 100, 150 and 773 name products, not device profiles, and are left out | BSD-3-Clause, `LICENSE-icsnpp.txt` |
| `windows_versions.tsv` | NTLM VERSION → Windows release | Major.minor: Microsoft Learn, [Operating System Version](https://learn.microsoft.com/en-us/windows/win32/sysinfo/operating-system-version). Builds: [Windows 10](https://learn.microsoft.com/en-us/windows/release-health/release-information), [Windows 11](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) and [Windows Server](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info) release information, retrieved 2026-12-18. Builds those pages do not list (10240, 25398) fall back to major.minor | Factual version numbers |
| `dhcp_fingerprints.tsv` | DHCP option 55 list → OS | See below | Observations of our own |

## DHCP fingerprints

Only lists seen in captures where the same host also identified its OS
another way are included. The captures are in shark's traffic corpus
(`testdata/enterprise-traffic-analysis/...`, Wireshark tutorial captures
by Brad Duncan, malware-traffic-analysis.net).

| List | OS | Evidence |
| --- | --- | --- |
| `1,3,6,15,31,33,43,44,46,47,119,121,249,252` | Windows 10/11 | Three hosts in `redline-infostealer-2023-07` and `host-user-identification` 2 and 3: vendor class `MSFT 5.0`, User-Agent `Windows NT 10.0` (NT 10.0 is Windows 10 and 11) |
| `1,121,3,6,15,108,114,119,252,95,44,46` | macOS | `host-user-identification` 1: mDNS model `MacBookPro15,1`, User-Agent `Macintosh; Intel Mac OS X` |
| `1,121,3,6,15,108,114,119,252` | iOS | `host-user-identification` 5: mDNS model `D17AP`, User-Agent `iPhone OS 16_4_1` |
| `1,3,6,15,26,28,51,58,59,43,114,108` | Android | `host-user-identification` 4: vendor class `android-dhcp-13`, User-Agent `Android 13` |
| `1,3,6,12,15,28,42` | Linux (BusyBox udhcpc) | Wireshark test capture `wireshark-mdns.pcap`: vendor class `udhcp 1.31.0`. It is the list of options BusyBox udhcpc requests by default (`OPTION_REQ` in `networking/udhcp/common.c`, BusyBox 1_31_stable) |

## S7 manufacturer

`profibusVendors` in `identity.go` maps PROFIBUS/PROFINET manufacturer ID
0x002A, which S7 PLCs report in SZL 0x001C, to Siemens (PROFIBUS & PROFINET
International manufacturer ID list; the S7 captures in shark's corpus,
`ndpi-s7comm.pcap`, report it next to `Original Siemens Equipment`).
