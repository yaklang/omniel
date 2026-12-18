# Asset inventory

`internal/asset` builds an inventory of the hosts seen on the wire. It is an
`EventSink` (shark events and closed flows) and a `PacketSink` (TTL of TCP
SYN/SYN-ACK packets), enabled by `assets.enabled` in the configuration.

## What it records

An asset is an IP address inside `assets.networks` (private ranges by
default). Multicast, broadcast, loopback and unspecified addresses are
never assets. VLAN IDs are kept as an attribute, not as part of the key:
shark events carry no VLAN and TCP flow records report 0.

| Attribute | Source |
| --- | --- |
| MAC | ARP sender; DHCP client hardware address of an address the client owns or the server acknowledges |
| Host names | DHCP option 12; NBNS registrations and answers for the sender (workstation/server names, no groups); NetBIOS datagram source name; mDNS/LLMNR A/AAAA and PTR records the host announces for itself; Kerberos machine accounts (`NAME$`); NTLMSSP workstation in SMB |
| OS hints | DHCP vendor class; SMB1 native OS; HTTP User-Agent platform; server banners naming an OS; mDNS `_device-info` model; initial TTL of SYN packets. `os` in the API is the first hint naming an OS family, TTL last |
| Services | Responder port of a flow it accepted (TCP SYN-ACK; mid-stream TCP with a known protocol, lower port as server) or answered (UDP on a port below 1024 or with a known protocol), with shark's application protocol and software: HTTP `Server`, SSH server identification, FTP 220 greeting, MySQL server version |
| ICS | `<protocol> server` / `<protocol> client` for industrial application protocols; Modbus unit IDs; DNP3 outstation/master link addresses; IEC 104 common address; S7 rack/slot from the COTP called TSAP; BACnet I-Am senders |
| Counters | First/last seen (capture time), flows, packets and bytes sent and received |

DHCP option 55/81 (fingerprints, FQDN), NTLM OS version, BACnet device
instances, Modbus device identification, S7 SZL module data and EtherNet/IP
ListIdentity are not projected by shark yet, so they are not used.

## Storage

Each capture core aggregates into its own map; every `assets.flush_interval`
the maps are swapped out, merged and inserted. The tables `assets` and
`asset_services` are `AggregatingMergeTree` with `SimpleAggregateFunction`
columns (min/max times, summed counters, sets capped at 16 values), so each
insert is a delta that ClickHouse merges with what it holds; reads use
`FINAL`. Memory is bounded by one flush interval of activity and by
`assets.max_hosts_per_core`; further keys are dropped until the next flush.
`clickhouse.ttl_days` expires assets not seen for that long. The package
creates its tables itself; they are not part of `schema.Tables`.

## API

- `GET /api/v1/assets?net=10.0.0.0/8&service=502|modbus&ics=1&q=desktop&page=1&page_size=25`
  lists assets seen most recently first. `net` takes a CIDR or an address,
  `service` a port or an application protocol, `q` matches an address, host
  name or MAC.
- `GET /api/v1/assets/detail?ip=10.0.0.2` returns one asset with all its
  services.

The web UI shows them under 资产清单.
