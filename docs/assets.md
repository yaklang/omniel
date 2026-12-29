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
| Host names | DHCP option 12 and 81 (client FQDN) of the client's own messages, for the address it sends from or the server acknowledges in the same transaction; NTLM CHALLENGE target info (NetBIOS and DNS computer name of the server); NBNS registrations and answers for the sender (workstation/server names, no groups); NetBIOS datagram source name; mDNS/LLMNR A/AAAA and PTR records the host announces for the address it sends from; Kerberos machine accounts (`NAME$`) for request senders; NTLMSSP workstation in SMB |
| OS hints | DHCP vendor class; SMB1 native OS; HTTP User-Agent platform; server banners naming an OS; mDNS `_device-info` model; initial TTL of SYN packets |
| Identity facts | Fields a host reported about itself, kept as `<protocol> <field>: <value>` with shark's field name (table below). Conclusions are drawn from them when reading |
| Services | Responder port of a flow it accepted (TCP SYN-ACK; mid-stream TCP with a known protocol, lower port as server) or answered (UDP on a port below 1024 or with a known protocol); a flow recorded from the responder's first packet on is turned around by its SYN-ACK or UDP server port. Kept with shark's application protocol and software: HTTP `Server`, SSH server identification, FTP 220 greeting, MySQL server version |
| ICS | `<protocol> server` / `<protocol> client` for industrial application protocols; Modbus unit IDs; DNP3 outstation/master link addresses; IEC 104 common address; S7 rack/slot from the COTP called TSAP; BACnet I-Am senders; BACnet routers and BBMDs |
| Counters | First/last seen (capture time), flows, packets and bytes sent and received |

A DHCP client can identify its own source address directly. To learn client
details from acknowledged leases, set `assets.trusted_dhcp_servers` to the
IPv4 addresses of the DHCP servers. The list is empty by default, including
on upgrade. Without it, the collector skips lease-based attribution.

For relayed traffic, also list the relay's client-facing address (giaddr)
in `assets.trusted_dhcp_relays`. When monitoring the server link, include
the relay's forwarding source address if it differs. A relay forwarding
an ACK to the client identifies the server with option 54. These checks
rely on source addresses as observed at the capture point.

The collector pairs a REQUEST and ACK within 30 seconds by client MAC,
transaction ID, requested address and relay on the observed link. The
server must match the selection when present. INIT-REBOOT broadcasts
can omit the server selection. Only the client's options supply names
and fingerprints.

### Identity facts and claims

| Protocol | Fields | Sent by |
| --- | --- | --- |
| `dhcp` | `Parameter Request List` (option 55, the DHCP fingerprint), `Client FQDN` (option 81) | the client, attributed like its host name |
| `ntlm` | `Version` | the sender of a CHALLENGE or AUTHENTICATE, in SMB, SMB2, HTTP and LDAP |
| `ntlm` | `NetBIOS Computer Name`, `DNS Computer Name`, `NetBIOS Domain Name`, `DNS Domain Name` | the server, from its CHALLENGE only: the client's AUTHENTICATE echoes the server's target info. A domain equal to the computer name (no domain) is skipped |
| `bacnet` | `Device Instance`, `Vendor ID` (I-Am); `Object Name`, `Model Name`, `Firmware Revision`, `Application Software Version`, `Location`, `Vendor Name` (ReadProperty answers for the device object) | the device, or the sub-device behind a router or BBMD |
| `modbus` | `Vendor Name`, `Product Code`, `Major Minor Revision`, `Product Name`, `Model Name`, `User Application Name` (Read Device Identification) | the device |
| `s7comm` | `Manufacturer ID`, `Order Number`, `Module Type Name`, `Firmware Version`, `PLC Name`, `Module Name`, `Serial Number`, `Plant Identification`, `Location` (Read SZL answers) | the PLC |
| `enip` | `Vendor ID`, `Device Type`, `Product Code`, `Product Name`, `Revision`, `Serial Number` (ListIdentity) | the device |

`Claims` (`claimRules` in `identity.go`) turns each fact into claims:
`attribute`, `value`, the `source` (protocol and field) and the `evidence`
(the value observed). Vendor IDs (BACnet, CIP, S7's PROFIBUS manufacturer
ID), CIP device types, NTLM versions (Windows releases) and DHCP
fingerprints (OS) are looked up in the tables in `internal/asset/data`,
whose README names their sources and licenses. Lookups happen when reading,
so a table update relabels stored assets. The DHCP fingerprint table only
holds lists observed together with other OS evidence for the same host.

`os` in the API is the strongest OS evidence: the Windows release of an
NTLM version, SMB native OS, a known DHCP fingerprint, other hints naming
an OS family (banners, DHCP vendor class, mDNS model), User-Agent
platforms, then TTL. `os_source` names the hint or fact it rests on.

### Devices behind routers

BACnet devices on MS/TP (or other) networks reach BACnet/IP through a
router, so one IP answers for many devices. A message the router forwarded
carries the source network and MAC (NPDU SNET/SADR, shark's `Source
Network` and `Source MAC`). Such a message makes its sender a sub-device of
the router, keyed by (router IP, network, MAC), and its identity facts go
to the sub-device instead of the router. The router stays one asset with
the ICS role `bacnet router` (also set by I-Am-Router-To-Network); its own
device object (an I-Am without SNET) stays on the asset as before.

A BBMD forwards broadcasts from other IP subnets as Forwarded-NPDU, which
names the original sender. Only the forwarding host vouches for that
address, so the device is recorded as a sub-device of the forwarding host
(ICS role `bacnet bbmd`) and the asset at the named address is not changed.
The sub-device has network 0 and `address:port` as its MAC, or the source
network and MAC if the message was also routed. A device seen sending its
own messages is an asset as usual.

## Storage

Each capture core aggregates into its own map; every `assets.flush_interval`
the maps are swapped out, merged and inserted. The tables `assets`,
`asset_services` and `asset_subdevices` (ordered by `ip, network, mac`) are `AggregatingMergeTree` with `SimpleAggregateFunction`
columns (min/max times, summed counters, sets capped at 16 values), so each
insert is a delta that ClickHouse merges with what it holds; reads use
`FINAL`. Memory is bounded by one flush interval of activity and by
`assets.max_hosts_per_core`; further keys are dropped until the next flush.
`clickhouse.ttl_days` expires assets not seen for that long; like on the log
tables, every start applies it to existing tables. The package
creates its tables itself; they are not part of `schema.Tables` or the
versioned migrations. Columns added later are added to existing tables by
`ALTER TABLE ... ADD COLUMN IF NOT EXISTS` at startup (`identity`, from
the identity facts on).

## API

- `GET /api/v1/assets?net=10.0.0.0/8&service=502|modbus&ics=1&q=desktop&page=1&page_size=25`
  lists assets seen most recently first. `net` takes a CIDR or an address,
  `service` a port or an application protocol, `q` matches an address, host
  name, MAC or identity fact.
- `GET /api/v1/assets/detail?ip=10.0.0.2` returns one asset with all its
  services.

Both endpoints require the analyst or admin role and record a `query`
event with the request path and query parameters.

Each asset carries `os` and `os_source`, `domains`, `device` (the first
claim per device attribute: `vendor`, `model`, `firmware`, `serial`,
`device_name`, `device_type`, `device_id`, `location`, ...) and `claims`.
`subdevices` lists the devices behind a router, each with `network`, `mac`,
first/last seen, `device` and `claims`; on the manager they are matched to
the router by probe and IP like services. It holds at most 1000 devices per
asset, the first by network and MAC; `subdevices_total` counts all of them.

The web UI shows them under 资产清单. With `assets.enabled: false` the
server has no `/api/v1/assets`, `GET /api/v1/health` reports
`"assets_enabled": false` and the UI has no 资产清单 entry.
