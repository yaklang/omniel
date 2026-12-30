package asset

import (
	"encoding/binary"
	"net/netip"
	"strconv"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/pipeline"
)

// ICS application protocols as shark names them.
var icsProtocols = map[string]bool{
	"modbus": true, "s7comm": true, "s7comm-plus": true, "dnp3": true, "iec104": true,
	"bacnet": true, "enip": true, "cip": true, "opcua": true, "mms": true, "fins": true,
	"hart-ip": true, "goose": true, "sv": true, "profinet": true, "profinet-dcp": true,
	"ethercat": true, "slmp": true, "dlms": true, "dlms-wrapper": true, "knx": true,
	"c37118": true, "atg": true,
}

// udpServerPorts are registered UDP server ports by the protocol shark
// identifies on them. Ports below 1024 are listed only for ONC RPC, whose
// clients send from such ports too.
var udpServerPorts = map[uint16]string{
	111: "onc-rpc", 1812: "radius", 1813: "radius", 2049: "onc-rpc", 3671: "knx", 4059: "dlms-wrapper", 4713: "c37118",
	5094: "hart-ip", 9600: "fins", 44818: "enip", 47808: "bacnet",
}

func udpServerPort(port uint16, app string) bool {
	return port < 1024 && app != "onc-rpc" || app != "" && udpServerPorts[port] == app
}

const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

// WriteFlow counts a closed flow for both endpoints. The responder becomes
// an asset only if it answered, and gains a service if it accepted the
// connection (TCP SYN-ACK) or answered a UDP flow on a well-known port or
// with an identified protocol. A TCP flow picked up mid-stream is
// oriented by shark's first packet; if its protocol is known the lower
// port is taken as the server's instead. A flow answered in both directions
// may also have been picked up at the responder's first packet: the sender
// of a TCP SYN-ACK whose peer sent no SYN is the server if its port is the
// lower one (otherwise the SYN-ACK is the packet that is missing), and so is
// the sender on a UDP server port if the other port is none.
func (c *Collector) WriteFlow(core int, f *pipeline.FlowRecord) error {
	cli, err1 := netip.ParseAddr(f.SrcIP)
	srv, err2 := netip.ParseAddr(f.DstIP)
	if err1 != nil || err2 != nil {
		return nil
	}
	c.s7DropFlow(f, cli, srv)
	lower, both := f.SrcPort < f.DstPort, f.Packets[0] > 0 && f.Packets[1] > 0
	midstream, swap := false, false
	switch f.Transport {
	case "tcp":
		midstream = f.TCPFlags[0]&tcpSYN == 0 && f.TCPFlags[1]&tcpSYN == 0 && f.ApplicationProtocol != ""
		synAck := f.TCPFlags[0]&(tcpSYN|tcpACK) == tcpSYN|tcpACK && f.TCPFlags[1]&tcpSYN == 0
		swap = lower && (midstream || synAck && both)
	case "udp":
		swap = both && udpServerPort(f.SrcPort, f.ApplicationProtocol) && !udpServerPort(f.DstPort, f.ApplicationProtocol)
	}
	up, port := 0, f.DstPort
	if swap {
		cli, srv, up, port = srv, cli, 1, f.SrcPort
	}
	down := 1 - up
	serves := false
	switch f.Transport {
	case "tcp":
		serves = midstream || f.TCPFlags[down]&(tcpSYN|tcpACK) == tcpSYN|tcpACK
	case "udp":
		serves = f.ApplicationProtocol != "" || port < 1024
	}
	app, ics := f.ApplicationProtocol, icsProtocols[f.ApplicationProtocol]
	answered := f.Packets[down] > 0
	s := c.lock(core)
	defer s.mu.Unlock()
	if h := c.flowHost(s, cli, f, up); h != nil && ics && answered {
		h.ICS = add(h.ICS, app+" client")
	}
	if !answered {
		return nil
	}
	h := c.flowHost(s, srv, f, down)
	if h == nil || !serves {
		return nil
	}
	if ics {
		h.ICS = add(h.ICS, app+" server")
	}
	if v := c.service(s, h, f.Transport, port, f.FirstSeenNs, f.LastSeenNs); v != nil {
		v.Flows++
		v.Protocols = add(v.Protocols, app)
	}
	return nil
}

// flowHost counts f for ip, which sent direction out of it.
func (c *Collector) flowHost(s *shard, ip netip.Addr, f *pipeline.FlowRecord, out int) *Host {
	h := c.host(s, ip, f.FirstSeenNs, f.LastSeenNs)
	if h == nil {
		return nil
	}
	h.Flows++
	h.PacketsOut += f.Packets[out]
	h.PacketsIn += f.Packets[1-out]
	h.BytesOut += f.Bytes[out]
	h.BytesIn += f.Bytes[1-out]
	h.VLANs = addVLAN(h.VLANs, f.VLAN)
	return h
}

// WritePacket reads the IP TTL (hop limit) of TCP SYN and SYN-ACK packets,
// the classic passive OS hint, and the VLAN they arrived on. Every other
// packet costs a few header reads.
func (c *Collector) WritePacket(core int, ci gopacket.CaptureInfo, link layers.LinkType, data []byte) error {
	var vlan uint16
	switch link {
	case layers.LinkTypeEthernet:
		if len(data) < 14 {
			return nil
		}
		etype, off := binary.BigEndian.Uint16(data[12:]), 14
		for (etype == 0x8100 || etype == 0x88a8) && len(data) >= off+4 {
			if vlan == 0 {
				vlan = binary.BigEndian.Uint16(data[off:]) & 0x0fff
			}
			etype, off = binary.BigEndian.Uint16(data[off+2:]), off+4
		}
		if etype != 0x0800 && etype != 0x86dd {
			return nil
		}
		data = data[off:]
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6:
	default:
		return nil
	}
	src, ttl, ok := synSource(data)
	if !ok {
		return nil
	}
	s := c.lock(core)
	if h := c.host(s, src, ci.Timestamp.UnixNano(), ci.Timestamp.UnixNano()); h != nil {
		h.OSHints = add(h.OSHints, "ttl: "+strconv.Itoa(initialTTL(ttl)))
		h.VLANs = addVLAN(h.VLANs, vlan)
	}
	s.mu.Unlock()
	return nil
}

// synSource returns the source and TTL of an unfragmented TCP SYN packet.
func synSource(ip []byte) (netip.Addr, uint8, bool) {
	if len(ip) < 1 {
		return netip.Addr{}, 0, false
	}
	var tcp []byte
	var src netip.Addr
	var ttl uint8
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0f) * 4
		if len(ip) < ihl+14 || ihl < 20 || ip[9] != 6 || binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 {
			return src, 0, false
		}
		src, ttl, tcp = netip.AddrFrom4([4]byte(ip[12:16])), ip[8], ip[ihl:]
	case 6:
		if len(ip) < 54 || ip[6] != 6 {
			return src, 0, false
		}
		src, ttl, tcp = netip.AddrFrom16([16]byte(ip[8:24])), ip[7], ip[40:]
	default:
		return src, 0, false
	}
	return src, ttl, tcp[13]&tcpSYN != 0
}

// initialTTL rounds an observed TTL up to the usual initial values.
func initialTTL(ttl uint8) int {
	for _, t := range []int{32, 64, 128} {
		if int(ttl) <= t {
			return t
		}
	}
	return 255
}

// WriteEvent extracts identity from the protocols listed in extractors.
func (c *Collector) WriteEvent(core int, e *shark.Event) error {
	fn := extractors[e.Protocol]
	if fn == nil {
		return nil
	}
	m := &msg{c: c, e: e, ts: e.Timestamp.UnixNano()}
	m.src, m.sport = endpoint(e.Source)
	m.dst, m.dport = endpoint(e.Destination)
	m.s = c.lock(core)
	defer m.s.mu.Unlock()
	fn(m)
	return nil
}

func (c *Collector) Close() error { return nil }

func endpoint(s string) (netip.Addr, uint16) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), ap.Port()
	}
	a, _ := netip.ParseAddr(s)
	return a.Unmap(), 0
}
