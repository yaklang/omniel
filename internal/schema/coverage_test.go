package schema

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
)

var (
	hostMAC   = net.HardwareAddr{0x52, 0x54, 0x00, 0x4a, 0x04, 0xaf}
	serverMAC = net.HardwareAddr{0x52, 0x54, 0x00, 0x36, 0x3e, 0xff}
	bcastMAC  = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// lanCapture writes frames built from layers into a pcap, one per
// millisecond.
func lanCapture(t *testing.T, frames ...[]gopacket.SerializableLayer) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, ls := range frames {
		for _, l := range ls {
			if u, ok := l.(*layers.UDP); ok {
				u.SetNetworkLayerForChecksum(ls[1].(gopacket.NetworkLayer))
			}
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatal(err)
		}
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
		if err := w.WritePacket(ci, buf.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	return &out
}

func udp4(src, dst net.HardwareAddr, sip, dip string, sport, dport uint16, payload gopacket.SerializableLayer) []gopacket.SerializableLayer {
	return []gopacket.SerializableLayer{
		&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(sip), DstIP: net.ParseIP(dip)},
		&layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)},
		payload,
	}
}

func dhcp(op layers.DHCPOp, typ layers.DHCPMsgType, yiaddr string, opts ...layers.DHCPOption) *layers.DHCPv4 {
	return &layers.DHCPv4{
		Operation: op, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x0706f0f8,
		ClientIP: net.IPv4zero, YourClientIP: net.ParseIP(yiaddr).To4(), NextServerIP: net.IPv4zero, RelayAgentIP: net.IPv4zero,
		ClientHWAddr: hostMAC,
		Options:      append([]layers.DHCPOption{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(typ)})}, opts...),
	}
}

// Real shark output for the LAN protocols, from frames built here.
func TestLANProtocolsFromCapture(t *testing.T) {
	ptr := &layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("38.1.16.172.in-addr.arpa"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120, PTR: []byte("jeremiahs-MacBook-Pro.local"),
	}}}
	llmnr := &layers.DNS{ID: 37622, Questions: []layers.DNSQuestion{{Name: []byte("isatap"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	capture := lanCapture(t,
		udp4(hostMAC, bcastMAC, "0.0.0.0", "255.255.255.255", 68, 67, dhcp(layers.DHCPOpRequest, layers.DHCPMsgTypeRequest, "0.0.0.0",
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("jeremiahs-MBP")),
			layers.NewDHCPOption(layers.DHCPOptRequestIP, []byte{172, 16, 1, 38}),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")))),
		udp4(serverMAC, hostMAC, "172.16.1.1", "172.16.1.38", 67, 68, dhcp(layers.DHCPOpReply, layers.DHCPMsgTypeAck, "172.16.1.38",
			layers.NewDHCPOption(layers.DHCPOptServerID, []byte{172, 16, 1, 1}),
			layers.NewDHCPOption(layers.DHCPOptLeaseTime, []byte{0, 9, 0x3a, 0x80}))),
		[]gopacket.SerializableLayer{
			&layers.Ethernet{SrcMAC: hostMAC, DstMAC: bcastMAC, EthernetType: layers.EthernetTypeARP},
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
				SourceHwAddress: hostMAC, SourceProtAddress: []byte{172, 16, 1, 38}, DstHwAddress: make([]byte, 6), DstProtAddress: []byte{172, 16, 1, 1}},
		},
		udp4(hostMAC, net.HardwareAddr{1, 0, 0x5e, 0, 0, 0xfb}, "172.16.1.38", "224.0.0.251", 5353, 5353, ptr),
		udp4(hostMAC, net.HardwareAddr{1, 0, 0x5e, 0, 0, 0xfc}, "172.16.1.38", "224.0.0.252", 52918, 5355, llmnr),
	)
	m, rows := collect()
	if _, err := shark.Analyze(context.Background(), capture, func(e *shark.Event) error { m.Event(e); return nil }); err != nil {
		t.Fatal(err)
	}
	m.Close()
	v4 := netip.MustParseAddr
	want := []Row{
		&DHCP{MsgType: "Request", XID: 0x0706f0f8, ClientMAC: hostMAC.String(), Hostname: "jeremiahs-MBP", VendorClass: "MSFT 5.0",
			ClientIP: netip.IPv6Unspecified(), RequestedIP: v4("172.16.1.38"), AssignedIP: netip.IPv6Unspecified(), ServerID: netip.IPv6Unspecified(), RelayIP: netip.IPv6Unspecified()},
		&DHCP{MsgType: "Ack", XID: 0x0706f0f8, ClientMAC: hostMAC.String(),
			ClientIP: netip.IPv6Unspecified(), RequestedIP: netip.IPv6Unspecified(), AssignedIP: v4("172.16.1.38"), ServerID: v4("172.16.1.1"), RelayIP: netip.IPv6Unspecified(), LeaseSecs: 604800},
		&ARP{Operation: 1, SenderMAC: hostMAC.String()},
		&LocalName{Protocol: "mdns", IsResponse: true, Names: []string{"38.1.16.172.in-addr.arpa"}, Answers: []string{"jeremiahs-MacBook-Pro.local"}, AnswerTypes: []uint16{12}, TTLs: []uint32{120}},
		&LocalName{Protocol: "llmnr", TransID: 37622, Query: "isatap", QType: 1},
	}
	if len(*rows) != len(want) {
		t.Fatalf("got %d rows: %+v", len(*rows), *rows)
	}
	for i, r := range *rows {
		*want[i].meta() = *r.meta()
		if !reflect.DeepEqual(r, want[i]) {
			t.Errorf("got %+v\nwant %+v", r, want[i])
		}
	}
	if a := (*rows)[2].(*ARP); a.SrcIP != v4("172.16.1.38") || a.DstIP != v4("172.16.1.1") || a.CommunityID != "" {
		t.Errorf("arp meta %+v", a.Meta)
	}
	if d := (*rows)[0].(*DHCP); d.SrcPort != 68 || d.CommunityID == "" {
		t.Errorf("dhcp meta %+v", d.Meta)
	}
}

func TestNBNSNamesCarrySuffix(t *testing.T) {
	m, rows := collect()
	e := event("nbns", "192.168.100.121:137", "192.168.100.255:137", 0, nil)
	e.Transport = "udp"
	e.Session = map[string]any{
		"Transaction ID": uint16(61654), "Opcode": uint16(5), "Response": false, "RCODE": uint16(0),
		"Questions":  []map[string]any{{"Name": "WORKGROUP", "Suffix": uint8(0x1e), "Type": uint16(32)}},
		"Additional": []map[string]any{{"Name": "WORKGROUP", "Suffix": uint8(0x1e), "Type": uint16(32), "TTL": uint32(300000), "Addresses": []map[string]any{{"Address": "192.168.100.121"}}}},
	}
	m.Event(e)
	want := &LocalName{Protocol: "nbns", TransID: 61654, Opcode: 5, Query: "WORKGROUP<1e>", QType: 32,
		Names: []string{"WORKGROUP<1e>"}, Answers: []string{"192.168.100.121"}, AnswerTypes: []uint16{32}, TTLs: []uint32{300000}}
	if len(*rows) != 1 {
		t.Fatalf("got %d rows", len(*rows))
	}
	want.Meta = *(*rows)[0].meta()
	if !reflect.DeepEqual((*rows)[0], want) {
		t.Fatalf("got %+v", (*rows)[0])
	}
}

func TestQUICPairsInitials(t *testing.T) {
	m, rows := collect()
	client := map[string]any{
		"Packet Name": "Initial", "Version": uint32(1), "SNI": "update.googleapis.com", "Offered ALPN": []string{"h3"},
		"JA3": "47289266f97f72ec73efd6dba9298ef7", "JA4": "q13d0410h3_66859890b71d_cd85d2d88918", "DCID": []byte{0x8c, 0x1f}, "SCID": []byte(nil),
	}
	quic := func(src, dst string, dir int, at time.Duration, s map[string]any) *shark.Event {
		e := event("quic", src, dst, at, nil)
		e.Transport, e.Direction, e.Session = "udp", dir, s
		return e
	}
	// The first client Initial misses part of the ClientHello: no JA4 yet.
	m.Event(quic("172.16.1.141:54106", "142.250.113.94:443", 0, 0, map[string]any{"Packet Name": "Initial", "Version": uint32(1)}))
	m.Event(quic("172.16.1.141:54106", "142.250.113.94:443", 0, time.Millisecond, client))
	if len(*rows) != 0 {
		t.Fatal("row emitted before the server Initial")
	}
	m.Event(quic("142.250.113.94:443", "172.16.1.141:54106", 1, 20*time.Millisecond, map[string]any{
		"Packet Name": "Initial", "Version": uint32(1), "SNI": "update.googleapis.com", "JA3S": "15af977ce25de452b96affa2addb1036", "SCID": []byte{0xa0, 0x0a},
	}))
	m.Event(quic("172.16.1.141:54106", "142.250.113.94:443", 0, 21*time.Millisecond, map[string]any{"Packet Name": "Handshake"}))
	if len(*rows) != 1 {
		t.Fatalf("got %d rows", len(*rows))
	}
	r := (*rows)[0].(*QUIC)
	want := QUIC{Meta: r.Meta, Version: 1, SNI: "update.googleapis.com", ALPN: []string{"h3"}, JA3: "47289266f97f72ec73efd6dba9298ef7",
		JA4: "q13d0410h3_66859890b71d_cd85d2d88918", JA3S: "15af977ce25de452b96affa2addb1036", DCID: "8c1f", Answered: true}
	if !reflect.DeepEqual(*r, want) || r.SrcPort != 54106 || !r.TS.Equal(t0.Add(time.Millisecond)) {
		t.Fatalf("got %+v", r)
	}
}

func TestDCERPCPairsCalls(t *testing.T) {
	m, rows := collect()
	pdu := func(dir int, at time.Duration, s map[string]any) {
		src, dst := "172.16.1.141:49675", "172.16.1.16:135"
		if dir == 1 {
			src, dst = dst, src
		}
		e := event("dcerpc", src, dst, at, nil)
		e.Direction, e.Session = dir, s
		m.Event(e)
	}
	pdu(0, 0, map[string]any{"Packet Name": "Bind", "Call ID": uint32(2), "PType": uint8(11), "Abstract Syntax": "0883afe11f5dc91191a408002b14a0fa"})
	pdu(1, time.Millisecond, map[string]any{"Packet Name": "BindAck", "Call ID": uint32(2), "PType": uint8(12)})
	pdu(0, 2*time.Millisecond, map[string]any{"Packet Name": "EPM.ept_map", "Call ID": uint32(3), "PType": uint8(0), "OpNum": uint16(3), "Interface": "EPM"})
	pdu(0, 3*time.Millisecond, map[string]any{"Packet Name": "Request", "Call ID": uint32(4), "PType": uint8(0),
		"Security Trailer": map[string]any{"Auth Type": uint8(9), "Auth Level": uint8(6)}})
	pdu(1, 5*time.Millisecond, map[string]any{"Packet Name": "Response", "Call ID": uint32(3), "PType": uint8(2)})
	m.Close()
	if len(*rows) != 3 {
		t.Fatalf("got %d rows", len(*rows))
	}
	bind, call, open := (*rows)[0].(*DCERPC), (*rows)[1].(*DCERPC), (*rows)[2].(*DCERPC)
	if bind.Request != "Bind" || bind.Reply != "BindAck" || bind.Interface != "e1af8308-5d1f-11c9-91a4-08002b14a0fa" || bind.LatencyNs != int64(time.Millisecond) {
		t.Errorf("bind %+v", bind)
	}
	if call.Request != "EPM.ept_map" || call.Interface != "EPM" || call.OpNum != 3 || call.Reply != "Response" || call.SrcPort != 49675 {
		t.Errorf("call %+v", call)
	}
	if open.Request != "Request" || open.AuthType != 9 || open.AuthLevel != 6 || open.Reply != "" {
		t.Errorf("unanswered call %+v", open)
	}
}

func TestPostgreSQLOneRowPerCycle(t *testing.T) {
	m, rows := collect()
	at := time.Duration(0)
	pg := func(dir int, id uint64, meta map[string]any, fields map[string]any, session ...any) {
		src, dst := "192.0.2.1:12345", "192.0.2.2:5432"
		if dir == 1 {
			src, dst = dst, src
			if meta["Layout Context"] == nil {
				meta["Layout Context"] = "backend"
			}
		}
		at += time.Millisecond
		e := event("postgresql", src, dst, at, fields)
		e.Direction, e.TransactionID, e.Metadata = dir, id, meta
		if len(session) == 2 {
			e.Session = map[string]any{session[0].(string): session[1]}
		}
		m.Event(e)
	}
	query := func(sql string) map[string]any {
		return map[string]any{"Message": map[string]any{"Query Bytes": []byte(sql)}}
	}
	pg(0, 0, map[string]any{"Layout Context": "ssl-request"}, nil)
	pg(1, 0, map[string]any{"Layout Context": "ssl-response", "Response Code": "N"}, nil)
	pg(0, 0, map[string]any{"Layout Context": "startup", "Parameters": []any{
		map[string]any{"Name": []byte("user"), "Value": []byte("m2")}, map[string]any{"Name": []byte("database"), "Value": []byte("postgres")},
	}}, nil)
	pg(1, 0, map[string]any{"Message Name": "Authentication", "Mechanisms": []string{"SCRAM-SHA-256"}}, nil)
	pg(1, 0, map[string]any{"Message Name": "ParameterStatus"}, nil)
	pg(1, 0, map[string]any{"Message Name": "ReadyForQuery"}, nil)
	pg(0, 4, map[string]any{"Layout Context": "frontend", "Message Name": "Query"}, query("SELECT n FROM m2"))
	pg(1, 4, map[string]any{"Message Name": "RowDescription"}, nil)
	for range 3 {
		pg(1, 4, map[string]any{"Message Name": "DataRow"}, nil)
	}
	pg(1, 4, map[string]any{"Message Name": "CommandComplete", "Command Tag": []byte("SELECT 3")}, nil)
	pg(1, 4, map[string]any{"Message Name": "ReadyForQuery"}, nil)
	pg(0, 9, map[string]any{"Layout Context": "frontend", "Message Name": "Parse"}, query("SELECT 1/$1"), "Statement", "s1")
	pg(0, 9, map[string]any{"Layout Context": "frontend", "Message Name": "Sync"}, nil)
	pg(1, 9, map[string]any{"Message Name": "ParseComplete"}, nil)
	pg(1, 9, map[string]any{"Message Name": "ReadyForQuery"}, nil)
	pg(0, 10, map[string]any{"Layout Context": "frontend", "Message Name": "Bind"}, nil, "Statement", "s1")
	for _, name := range []string{"Execute", "Sync"} {
		pg(0, 10, map[string]any{"Layout Context": "frontend", "Message Name": name}, nil)
	}
	pg(1, 10, map[string]any{"Message Name": "ErrorResponse", "Message Fields": []any{
		map[string]any{"Code": uint8('S'), "Value": []byte("ERROR")}, map[string]any{"Code": uint8('C'), "Value": []byte("22012")},
		map[string]any{"Code": uint8('M'), "Value": []byte("division by zero")},
	}}, nil)
	pg(1, 10, map[string]any{"Message Name": "ReadyForQuery"}, nil)
	pg(0, 12, map[string]any{"Layout Context": "frontend", "Message Name": "Terminate"}, nil)
	m.Close()
	want := []*PostgreSQL{
		{Message: "ssl-request"},
		{Message: "startup", User: "m2", Database: "postgres", AuthMethod: "SCRAM-SHA-256"},
		{Message: "Query", Query: "SELECT n FROM m2", Command: "SELECT 3", Rows: 3},
		{Message: "Parse", Query: "SELECT 1/$1", Statement: "s1"},
		{Message: "Bind", Statement: "s1", ErrorCode: "22012", ErrorMsg: "division by zero"},
	}
	if len(*rows) != len(want) {
		t.Fatalf("got %d rows: %+v", len(*rows), *rows)
	}
	for i, r := range *rows {
		want[i].Meta = *r.meta()
		if !reflect.DeepEqual(r, want[i]) {
			t.Errorf("got %+v\nwant %+v", r, want[i])
		}
		if r.meta().SrcPort != 12345 {
			t.Errorf("row %d src %v", i, r.meta().SrcIP)
		}
	}
}

func TestTagRows(t *testing.T) {
	for tag, n := range map[string]uint64{"SELECT 3": 3, "INSERT 0 5": 5, "COPY 2": 2, "BEGIN": 0, "": 0, "SELECT": 0} {
		if got := tagRows(tag); got != n {
			t.Errorf("tagRows(%q) = %d, want %d", tag, got, n)
		}
	}
}

func TestProtocolEventsFallback(t *testing.T) {
	stp := func(at time.Duration) *shark.Event {
		e := event("stp", "fe:54:00:b9:4c:39", "01:80:c2:00:00:00", at, nil)
		e.Transport, e.Summary = "ethernet", "STP Configuration"
		e.Session = map[string]any{"Root MAC": "52:54:00:2f:9e:49", "Root Path Cost": uint32(0), "Topology Change": true,
			"Wire Field Ranges": map[string]any{"Flags": []int{4, 5}}, "Raw": bytes.Repeat([]byte{0xff}, 300)}
		return e
	}
	m, rows := collect()
	m.Event(stp(0))
	if len(*rows) != 0 || m.Unmapped != 1 || m.Limited != 0 {
		t.Fatalf("protocol_events off: %d rows, unmapped %d limited %d", len(*rows), m.Unmapped, m.Limited)
	}

	m, rows = collect()
	m.ProtocolEventsPerSec = 2
	for i := range 5 {
		m.Event(stp(time.Duration(i) * 100 * time.Millisecond))
	}
	m.Event(stp(time.Second))
	icmp := event("icmp", "192.168.100.121", "192.168.100.2", time.Second, nil)
	icmp.Transport, icmp.Summary = "network", "ICMP DestinationUnreachable(Port)"
	icmp.Session = map[string]any{"Type": uint8(3), "Code": uint8(3), "Quoted Packet": []byte{0x45, 0, 0, 0x49}}
	m.Event(icmp)
	dhcp6 := event("dhcpv6", "[fe80::a179:b3ff:199:2314]:546", "[ff02::1:2]:547", time.Second, nil)
	dhcp6.Transport, dhcp6.Summary = "udp", "dhcpv6"
	dhcp6.Session = map[string]any{"Message Type": uint8(1), "Transaction ID": uint32(6380964), "Packet Name": "Solicit"}
	m.Event(dhcp6)
	if len(*rows) != 5 || m.Limited != 3 || m.Unmapped != 3 {
		t.Fatalf("got %d rows, limited %d, unmapped %d", len(*rows), m.Limited, m.Unmapped)
	}
	s := (*rows)[0].(*ProtocolEvent)
	if s.Protocol != "stp" || s.Summary != "STP Configuration" || s.SrcIP != netip.IPv6Unspecified() ||
		!reflect.DeepEqual(s.Attrs, map[string]string{"Root MAC": "52:54:00:2f:9e:49", "Root Path Cost": "0", "Topology Change": "true",
			"src": "fe:54:00:b9:4c:39", "dst": "01:80:c2:00:00:00"}) {
		t.Errorf("stp %+v", s)
	}
	i := (*rows)[3].(*ProtocolEvent)
	if i.Transport != "icmp" || i.CommunityID == "" || i.SrcIP != netip.MustParseAddr("192.168.100.121") || i.Attrs["Quoted Packet"] != "45000049" || i.Attrs["src"] != "" {
		t.Errorf("icmp %+v", i)
	}
	d := (*rows)[4].(*ProtocolEvent)
	if d.Summary != "Solicit" || d.SrcPort != 546 || d.Attrs["Transaction ID"] != "6380964" {
		t.Errorf("dhcpv6 %+v", d)
	}
}

func TestScalarsKeepsFirstKeys(t *testing.T) {
	f := map[string]any{}
	for i := range eventFields + 6 {
		f[string(rune('a'+i))] = i
	}
	got := scalars(f, false)
	if len(got) != eventFields || got["a"] != "0" || got[string(rune('a'+eventFields))] != "" {
		t.Fatalf("got %v", got)
	}
}

// Sessions interleave, so event time may step back to an earlier second.
func TestProtocolEventsCapOutOfOrder(t *testing.T) {
	m, rows := collect()
	m.ProtocolEventsPerSec = 2
	for range 3 {
		for _, sec := range []time.Duration{1, 1, 2, 2, 90} {
			e := event("stp", "fe:54:00:b9:4c:39", "01:80:c2:00:00:00", sec*time.Second, nil)
			e.Transport = "ethernet"
			m.Event(e)
		}
	}
	perSec := map[int64]int{}
	for _, r := range *rows {
		perSec[r.(*ProtocolEvent).TS.Unix()-t0.Unix()]++
	}
	if want := map[int64]int{1: 2, 2: 2, 90: 2}; !reflect.DeepEqual(perSec, want) || m.Limited != 9 {
		t.Fatalf("rows per second %v, want %v; limited %d, want 9", perSec, want, m.Limited)
	}
}
