package asset

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
)

var t0 = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

func event(proto, transport, src, dst string, fields, session map[string]any, meta any) *shark.Event {
	return &shark.Event{Protocol: proto, Transport: transport, Source: src, Destination: dst,
		Timestamp: t0, Fields: fields, Session: session, Metadata: meta}
}

func drain(t *testing.T, c *Collector) (map[string]*Host, map[string]*Service) {
	t.Helper()
	hs, ss := c.Drain()
	hosts, svcs := map[string]*Host{}, map[string]*Service{}
	for _, h := range hs {
		hosts[h.IP.String()] = h
	}
	for _, v := range ss {
		svcs[v.IP.String()+" "+v.Transport+"/"+strconv.Itoa(int(v.Port))] = v
	}
	return hosts, svcs
}

func TestFlowRoles(t *testing.T) {
	c := NewCollector(Config{Cores: 2, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	ns := t0.UnixNano()
	flows := []pipeline.FlowRecord{
		// accepted TCP: service on the server
		{Transport: "tcp", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 50000, DstPort: 502, Packets: [2]uint64{3, 2}, Bytes: [2]uint64{300, 200},
			TCPFlags: [2]uint8{tcpSYN | tcpACK, tcpSYN | tcpACK}, ApplicationProtocol: "modbus", FirstSeenNs: ns, LastSeenNs: ns + 5},
		// refused TCP: the responder exists but serves nothing
		{Transport: "tcp", SrcIP: "10.0.0.1", DstIP: "10.0.0.3", SrcPort: 50001, DstPort: 22, Packets: [2]uint64{1, 1},
			TCPFlags: [2]uint8{tcpSYN, 0x14}, FirstSeenNs: ns, LastSeenNs: ns},
		// unanswered: no responder asset
		{Transport: "udp", SrcIP: "10.0.0.1", DstIP: "10.0.0.4", SrcPort: 5000, DstPort: 53, Packets: [2]uint64{1, 0}, FirstSeenNs: ns, LastSeenNs: ns},
		// mid-stream, recorded from the server side: lower port serves
		{Transport: "tcp", SrcIP: "10.0.0.5", DstIP: "10.0.0.6", SrcPort: 2404, DstPort: 40000, Packets: [2]uint64{4, 4},
			TCPFlags: [2]uint8{tcpACK, tcpACK}, ApplicationProtocol: "iec104", FirstSeenNs: ns, LastSeenNs: ns},
		// opening seen from the SYN-ACK on: its sender serves
		{Transport: "tcp", SrcIP: "10.0.1.2", DstIP: "10.0.1.1", SrcPort: 502, DstPort: 50000, Packets: [2]uint64{2, 3}, Bytes: [2]uint64{200, 300},
			TCPFlags: [2]uint8{tcpSYN | tcpACK, tcpACK}, ApplicationProtocol: "modbus", FirstSeenNs: ns, LastSeenNs: ns},
		// SYN-ACK missing: the SYN's sender stays the client
		{Transport: "tcp", SrcIP: "10.0.1.1", DstIP: "10.0.1.3", SrcPort: 50001, DstPort: 502, Packets: [2]uint64{3, 2},
			TCPFlags: [2]uint8{tcpSYN | tcpACK, tcpACK}, ApplicationProtocol: "modbus", FirstSeenNs: ns, LastSeenNs: ns},
		// outside Networks
		{Transport: "tcp", SrcIP: "10.0.0.1", DstIP: "8.8.8.8", SrcPort: 50002, DstPort: 443, Packets: [2]uint64{1, 1},
			TCPFlags: [2]uint8{tcpSYN, tcpSYN | tcpACK}, FirstSeenNs: ns, LastSeenNs: ns},
	}
	for i := range flows {
		c.WriteFlow(i%2, &flows[i])
	}
	hosts, svcs := drain(t, c)
	if len(hosts) != 8 || hosts["10.0.0.4"] != nil || hosts["8.8.8.8"] != nil {
		t.Fatalf("hosts %v", keys(hosts))
	}
	if len(svcs) != 3 || svcs["10.0.0.2 tcp/502"] == nil || svcs["10.0.0.5 tcp/2404"] == nil || svcs["10.0.1.2 tcp/502"] == nil {
		t.Fatalf("services %v", keys(svcs))
	}
	cl := hosts["10.0.0.1"]
	if cl.Flows != 4 || cl.PacketsOut != 6 || cl.BytesIn != 200 || !slices.Equal(cl.ICS, []string{"modbus client"}) {
		t.Fatalf("client %+v", cl)
	}
	if !slices.Equal(hosts["10.0.0.2"].ICS, []string{"modbus server"}) || !slices.Equal(hosts["10.0.0.5"].ICS, []string{"iec104 server"}) {
		t.Fatalf("ics %v %v", hosts["10.0.0.2"].ICS, hosts["10.0.0.5"].ICS)
	}
	if h := hosts["10.0.1.2"]; !slices.Equal(h.ICS, []string{"modbus server"}) || h.PacketsOut != 2 || h.BytesIn != 300 {
		t.Fatalf("SYN-ACK sender %+v", h)
	}
	if h := hosts["10.0.1.1"]; !slices.Equal(h.ICS, []string{"modbus client"}) {
		t.Fatalf("SYN-ACK receiver %+v", h)
	}
	if !hosts["10.0.0.2"].LastSeen.Equal(time.Unix(0, ns+5)) {
		t.Fatalf("last seen %v", hosts["10.0.0.2"].LastSeen)
	}
	if h, _ := c.Drain(); len(h) != 0 {
		t.Fatal("drain did not reset")
	}
}

// A UDP flow may be recorded from the response on.
func TestUDPFlowDirection(t *testing.T) {
	for name, tc := range map[string]struct {
		sport, dport uint16
		app          string
		answers      uint64
		want         []string
	}{
		"request first":              {40000, 53, "dns", 1, []string{"10.0.0.2 udp/53"}},
		"response first":             {53, 40000, "dns", 1, []string{"10.0.0.1 udp/53"}},
		"response only":              {53, 40000, "dns", 0, nil},
		"response first, unknown":    {161, 40000, "", 1, []string{"10.0.0.1 udp/161"}},
		"high port, request first":   {40000, 47808, "bacnet", 1, []string{"10.0.0.2 udp/47808"}},
		"high port, response first":  {47808, 50000, "bacnet", 1, []string{"10.0.0.1 udp/47808"}},
		"privileged client port":     {800, 2049, "onc-rpc", 1, []string{"10.0.0.2 udp/2049"}},
		"privileged RPC client":      {800, 20048, "onc-rpc", 1, []string{"10.0.0.2 udp/20048"}},
		"RPC response first":         {2049, 800, "onc-rpc", 1, []string{"10.0.0.1 udp/2049"}},
		"same port":                  {47808, 47808, "bacnet", 1, []string{"10.0.0.2 udp/47808"}},
		"neither port is well known": {40000, 50000, "stun", 1, []string{"10.0.0.2 udp/50000"}},
	} {
		c := NewCollector(Config{})
		c.WriteFlow(0, &pipeline.FlowRecord{Transport: "udp", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: tc.sport, DstPort: tc.dport,
			Packets: [2]uint64{1, tc.answers}, ApplicationProtocol: tc.app})
		if _, svcs := drain(t, c); !slices.Equal(keys(svcs), tc.want) {
			t.Errorf("%s: services %v, want %v", name, keys(svcs), tc.want)
		}
	}
}

func TestDrainMergesCores(t *testing.T) {
	c := NewCollector(Config{Cores: 2})
	for core, mac := range []string{"00:00:00:00:00:01", "00:00:00:00:00:02"} {
		e := event("arp", "network", "10.0.0.1", "10.0.0.2", map[string]any{"Sender IP": "10.0.0.1", "Sender MAC": mac}, nil, nil)
		e.Timestamp = t0.Add(time.Duration(core) * time.Second)
		c.WriteEvent(core, e)
	}
	hosts, _ := drain(t, c)
	h := hosts["10.0.0.1"]
	if len(hosts) != 1 || len(h.MACs) != 2 || !h.FirstSeen.Equal(t0) || !h.LastSeen.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v", h)
	}
}

func TestMaxHosts(t *testing.T) {
	c := NewCollector(Config{MaxHosts: 1})
	for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
		c.WriteEvent(0, event("arp", "network", ip, "", map[string]any{"Sender IP": ip, "Sender MAC": "00:00:00:00:00:01"}, nil, nil))
	}
	if hosts, _ := drain(t, c); len(hosts) != 1 || c.Dropped() != 1 {
		t.Fatalf("hosts %d dropped %d", len(hosts), c.Dropped())
	}
}

func TestDHCPAttribution(t *testing.T) {
	mac := []byte{0, 0, 0, 0, 0, 1}
	const server = "192.0.2.254:67"
	msg := func(typ uint8, xid uint32, src, ciaddr, yiaddr, name string) *shark.Event {
		dst := "255.255.255.255:67"
		fields := map[string]any{"Message Type": typ, "Xid": xid, "CHADDR": mac,
			"Client IP": ciaddr, "Offered IP": yiaddr, "Hostname": []byte(name)}
		switch {
		case typ == 5:
			dst = "255.255.255.255:68"
		case src == "0.0.0.0:68":
			fields["Requested IP"], fields["Server Identifier"] = "192.0.2.5", "192.0.2.254"
		}
		return event("dhcp", "udp", src, dst, fields, nil, nil)
	}
	const none = "0.0.0.0"
	relayRequest := msg(3, 1, "192.0.2.1:67", "192.0.2.5", none, "a")
	relayRequest.Destination, relayRequest.Fields["Relay IP"] = server, "192.0.2.1"
	relayAck := msg(5, 1, server, "192.0.2.5", "192.0.2.5", "")
	relayAck.Destination, relayAck.Fields["Relay IP"] = "192.0.2.1:67", "192.0.2.1"
	request := msg(3, 1, "0.0.0.0:68", none, none, "a")
	ack := msg(5, 1, server, none, "192.0.2.5", "b")
	wrongAddress := msg(3, 1, "0.0.0.0:68", none, none, "b")
	wrongAddress.Fields["Requested IP"] = "192.0.2.6"
	noServer := msg(3, 1, "0.0.0.0:68", none, none, "a")
	delete(noServer.Fields, "Server Identifier")
	noAddress := msg(3, 1, "0.0.0.0:68", none, none, "b")
	delete(noAddress.Fields, "Requested IP")
	otherServer := msg(5, 1, "192.0.2.253:67", none, "192.0.2.5", "")
	forwarded := msg(5, 1, "192.0.2.1:67", none, "192.0.2.5", "")
	forwarded.Fields["Relay IP"], forwarded.Fields["Server Identifier"] = "192.0.2.1", "192.0.2.254"
	unicast := *forwarded
	unicast.Destination = "192.0.2.5:68"
	routed := msg(3, 1, "198.51.100.1:67", none, none, "a")
	routed.Destination, routed.Fields["Relay IP"], routed.Fields["Requested IP"] = server, "192.0.2.1", "192.0.2.5"
	routed.Fields["Server Identifier"] = "192.0.2.254"
	reboot := msg(3, 1, "198.51.100.1:67", none, none, "a")
	reboot.Destination, reboot.Fields["Relay IP"], reboot.Fields["Requested IP"] = server, "192.0.2.1", "192.0.2.5"
	rebootAck := msg(5, 1, server, none, "192.0.2.5", "")
	rebootAck.Destination, rebootAck.Fields["Relay IP"] = "192.0.2.1:67", "192.0.2.1"
	const backup = "192.0.2.252:67"
	backupAck := *rebootAck
	backupAck.Source = backup
	forwardTo := func(req *shark.Event, dst string) *shark.Event {
		forwarded := *req
		forwarded.Destination = dst
		return &forwarded
	}
	servers := []netip.Addr{netip.MustParseAddr("192.0.2.254"), netip.MustParseAddr("192.0.2.252")}
	relays := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")}
	for name, tc := range map[string]struct {
		cfg      Config
		req, ack *shark.Event
	}{
		"broadcast":      {Config{}, request, ack},
		"relay":          {Config{}, relayRequest, relayAck},
		"server only":    {Config{TrustedDHCPServers: servers}, request, forwarded},
		"relay only":     {Config{TrustedDHCPRelays: relays}, relayRequest, relayAck},
		"unknown uplink": {Config{TrustedDHCPServers: servers, TrustedDHCPRelays: relays[:1]}, routed, relayAck},
	} {
		c := NewCollector(tc.cfg)
		c.WriteEvent(0, tc.req)
		c.WriteEvent(0, tc.ack)
		if hosts, _ := drain(t, c); len(hosts) != 0 {
			t.Errorf("%s: got hosts %v, pending %d", name, hosts, len(c.dhcp))
		}
	}
	for name, tc := range map[string]struct {
		events []*shark.Event
		names  []string
		mac    bool
	}{
		"lease":                {[]*shark.Event{msg(3, 1, "0.0.0.0:68", none, none, ""), ack}, nil, true},
		"other transaction":    {[]*shark.Event{request, msg(3, 2, "0.0.0.0:68", none, none, "b"), ack}, []string{"a"}, true},
		"renewal":              {[]*shark.Event{msg(3, 1, "192.0.2.5:68", "192.0.2.5", none, "a"), msg(5, 1, server, "192.0.2.5", "192.0.2.5", "")}, []string{"a"}, true},
		"relayed renewal":      {[]*shark.Event{relayRequest, relayAck}, []string{"a"}, true},
		"inform":               {[]*shark.Event{msg(8, 1, "192.0.2.5:68", "192.0.2.5", none, "a"), msg(5, 1, server, "192.0.2.5", none, "")}, []string{"a"}, true},
		"server options":       {[]*shark.Event{request, ack}, []string{"a"}, true},
		"no request":           {[]*shark.Event{ack}, nil, false},
		"wrong address":        {[]*shark.Event{wrongAddress, ack}, nil, false},
		"no requested address": {[]*shark.Event{noAddress, ack}, nil, false},
		"init reboot":          {[]*shark.Event{noServer, ack}, []string{"a"}, true},
		"relay to broadcast":   {[]*shark.Event{request, forwarded}, []string{"a"}, true},
		"relay to client":      {[]*shark.Event{request, &unicast}, []string{"a"}, true},
		"routed relay":         {[]*shark.Event{routed, relayAck}, []string{"a"}, true},
		"relay init reboot":    {[]*shark.Event{reboot, forwardTo(reboot, backup), rebootAck}, []string{"a"}, true},
		"relay rebinding":      {[]*shark.Event{relayRequest, forwardTo(relayRequest, backup), relayAck}, []string{"a"}, true},
		"relay not selected":   {[]*shark.Event{routed, &backupAck}, nil, false},
		"untrusted relay dst":  {[]*shark.Event{forwardTo(reboot, "192.0.2.253:67"), rebootAck}, nil, false},
		"relay destination":    {[]*shark.Event{routed, ack}, nil, false},
		"untrusted reboot":     {[]*shark.Event{noServer, otherServer}, nil, false},
		"not selected":         {[]*shark.Event{request, msg(5, 1, "192.0.2.252:67", none, "192.0.2.5", "")}, nil, false},
		"wrong server":         {[]*shark.Event{request, otherServer}, nil, false},
		"matching reply later": {[]*shark.Event{request, otherServer, ack}, []string{"a"}, true},
		"unrelated sender":     {[]*shark.Event{msg(3, 1, "192.0.2.9:68", none, none, "b"), ack}, nil, false},
		"not a server":         {[]*shark.Event{request, msg(5, 1, "192.0.2.254:40000", "192.0.2.5", none, "b")}, nil, false},
		"other sender":         {[]*shark.Event{msg(3, 1, "192.0.2.9:68", "192.0.2.5", none, "b")}, nil, false},
	} {
		c := NewCollector(Config{Cores: 2, TrustedDHCPServers: servers, TrustedDHCPRelays: relays})
		for i, e := range tc.events {
			c.WriteEvent(i%2, e)
		}
		hosts, _ := drain(t, c)
		h := hosts["192.0.2.5"]
		if h == nil {
			h = &Host{}
		}
		if !slices.Equal(h.Hostnames, tc.names) || (len(h.MACs) == 1) != tc.mac {
			t.Errorf("%s: host names %v, MACs %v", name, h.Hostnames, h.MACs)
		}
	}
}

// A flush between a client's REQUEST and the ACK keeps what the client said,
// until the request is too old to be answered.
func TestDHCPPendingAcrossDrain(t *testing.T) {
	mac := []byte{0, 0, 0, 0, 0, 1}
	request := event("dhcp", "udp", "0.0.0.0:68", "255.255.255.255:67", map[string]any{"Message Type": uint8(3), "Xid": uint32(1), "CHADDR": mac,
		"Requested IP": "192.0.2.5", "Server Identifier": "192.0.2.254", "Hostname": []byte("a")}, nil, nil)
	ack := event("dhcp", "udp", "192.0.2.254:67", "255.255.255.255:68", map[string]any{"Message Type": uint8(5), "Xid": uint32(1), "CHADDR": mac,
		"Offered IP": "192.0.2.5"}, nil, nil)
	c := NewCollector(Config{TrustedDHCPServers: []netip.Addr{netip.MustParseAddr("192.0.2.254")}})
	c.WriteEvent(0, request)
	c.Drain()
	c.Drain()
	c.WriteEvent(0, ack)
	hosts, _ := drain(t, c)
	if h := hosts["192.0.2.5"]; h == nil || !slices.Equal(h.Hostnames, []string{"a"}) {
		t.Fatalf("after a flush: %+v", h)
	}

	expire := func() {
		c.WriteEvent(0, request)
		for k, v := range c.dhcp {
			v.seen = v.seen.Add(-dhcpTTL - time.Second)
			c.dhcp[k] = v
		}
	}
	expire()
	c.WriteEvent(0, ack)
	if hosts, _ := drain(t, c); len(hosts) != 0 {
		t.Errorf("expired request created hosts: %v", hosts)
	}
	expire()
	c.Drain()
	if len(c.dhcp) != 0 {
		t.Fatalf("%d expired requests kept", len(c.dhcp))
	}
}

func TestIdentity(t *testing.T) {
	c := NewCollector(Config{Cores: 2, TrustedDHCPServers: []netip.Addr{netip.MustParseAddr("192.0.2.16")}})
	mac := []byte{0x00, 0x51, 0x8a, 0x93, 0xd2, 0xf6}
	events := []*shark.Event{
		// DHCP: the request names the client, the ACK on another core gives its address.
		event("dhcp", "udp", "0.0.0.0:68", "255.255.255.255:67", map[string]any{"Message Type": uint8(3), "Xid": uint32(1), "CHADDR": mac, "Client IP": "0.0.0.0",
			"Requested IP": "192.0.2.141", "Server Identifier": "192.0.2.16", "Hostname": []byte("DESKTOP-HSJD5R8"), "Vendor Class": []byte("MSFT 5.0")}, nil, nil),
		event("dhcp", "udp", "192.0.2.16:67", "192.0.2.141:68", map[string]any{"Message Type": uint8(5), "Xid": uint32(1), "CHADDR": mac, "Client IP": "0.0.0.0",
			"Offered IP": "192.0.2.141"}, nil, nil),
		// NBNS registration; the group name is skipped.
		event("nbns", "udp", "172.16.1.38:137", "172.16.1.255:137", map[string]any{"Additional": []map[string]any{
			{"Name": "JEREMIAHS-MBP", "Suffix": uint8(0), "Addresses": []any{map[string]any{"Address": "172.16.1.38", "Flags": uint16(0x6000)}}},
			{"Name": "WORKGROUP", "Suffix": uint8(0), "Addresses": []any{map[string]any{"Address": "172.16.1.38", "Flags": uint16(0xe000)}}},
		}}, nil, nil),
		// mDNS: an A/AAAA record for the sender's address, PTR for its reverse name.
		event("mdns", "udp", "[fe80::dc7b:3b48:16ba:e914]:5353", "[ff02::fb]:5353", map[string]any{"Response": true, "Answers": []any{
			map[string]any{"Type": uint16(28), "Name": "DESKTOP-HSJD5R8.local", "Address": "fe80::dc7b:3b48:16ba:e914"},
			map[string]any{"Type": uint16(1), "Name": "DESKTOP-HSJD5R8.local", "Address": "192.0.2.141"},
		}}, nil, nil),
		event("mdns", "udp", "172.16.1.35:5353", "224.0.0.251:5353", map[string]any{"Response": true, "Answers": []any{
			map[string]any{"Type": uint16(12), "Name": "35.1.16.172.in-addr.arpa", "Target": "Maurices-iPhone.local"},
			map[string]any{"Type": uint16(16), "Name": "Maurice’s iPhone._device-info._tcp.local", "Text": []string{"model=D17AP"}},
		}}, nil, nil),
		// Kerberos machine account from the AS-REQ sender.
		event("kerberos", "tcp", "172.16.1.142:49673", "172.16.1.16:88", nil, nil, map[string]any{"Semantic Summary": map[string]any{
			"Message Name": "AS-REQ", "Client Principal": "desktop-x1$"}}),
		// NTLMSSP workstation from the SMB client.
		event("smb2", "tcp", "172.16.1.143:50000", "172.16.1.16:445", nil, map[string]any{"Authentication": map[string]any{
			"Mechanism": map[string]any{"Protocol": "NTLMSSP", "Workstation": "WS-7"}}}, nil),
		// Banners.
		event("ssh", "tcp", "172.16.1.20:22", "172.16.1.38:50000", nil, map[string]any{"Packet Name": "identification",
			"Identification": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"}, nil),
		event("ssh", "tcp", "172.16.1.38:50000", "172.16.1.20:22", nil, map[string]any{"Packet Name": "identification",
			"Identification": "SSH-2.0-OpenSSH_9.0"}, nil),
		event("http", "tcp", "172.16.1.21:80", "172.16.1.62:40000", map[string]any{"Message": map[string]any{"HTTP Response": map[string]any{
			"Headers": []string{"Server: nginx/1.24.0", ""}}}}, nil, nil),
		event("http", "tcp", "172.16.1.62:40000", "172.16.1.21:80", map[string]any{"Message": map[string]any{"HTTP Request": map[string]any{
			"Headers": []string{"User-Agent: Mozilla/5.0 (Linux; Android 13; Pixel 4a (5G)) Chrome/120", ""}}}}, nil, nil),
		// ICS identities.
		event("modbus", "tcp", "10.1.0.2:502", "10.1.0.1:50000", nil, map[string]any{"Role": "response", "Unit ID": 7}, nil),
		event("dnp3", "tcp", "10.1.0.3:20000", "10.1.0.1:50001", nil, map[string]any{"Role": "response", "Source": 4}, nil),
		event("iec104", "tcp", "10.1.0.4:2404", "10.1.0.1:50002", nil, map[string]any{"Format": "I", "Role": "response",
			"ASDU": map[string]any{"Common Address": uint16(10516)}}, nil),
		event("s7comm", "tcp", "10.1.0.1:50003", "10.1.0.5:102", nil, map[string]any{"Packet Name": "Connection Request",
			"Parameters": []map[string]any{{"Code": uint8(0xc1), "Value": []byte{1, 0}}, {"Code": uint8(0xc2), "Value": []byte{1, 2}}}}, nil),
		event("s7comm", "tcp", "10.1.0.5:102", "10.1.0.1:50003", nil, map[string]any{"Packet Name": "Connection Confirm"}, nil),
		event("bacnet", "udp", "10.1.0.6:47808", "10.1.0.255:47808", nil, map[string]any{"Service": "I-Am"}, nil),
	}
	for i, e := range events {
		c.WriteEvent(i%2, e)
	}
	hosts, svcs := drain(t, c)
	want := map[string]struct{ names, macs, hints, ics []string }{
		"192.0.2.141":               {names: []string{"DESKTOP-HSJD5R8"}, macs: []string{"00:51:8a:93:d2:f6"}, hints: []string{"dhcp vendor: MSFT 5.0"}},
		"fe80::dc7b:3b48:16ba:e914": {names: []string{"DESKTOP-HSJD5R8"}},
		"172.16.1.38":               {names: []string{"JEREMIAHS-MBP"}},
		"172.16.1.35":               {names: []string{"Maurices-iPhone"}, hints: []string{"mdns model: D17AP"}},
		"172.16.1.142":              {names: []string{"desktop-x1"}},
		"172.16.1.143":              {names: []string{"WS-7"}},
		"172.16.1.20":               {hints: []string{"banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"}},
		"172.16.1.21":               {},
		"172.16.1.62":               {hints: []string{"ua: Linux; Android 13; Pixel 4a (5G"}},
		"10.1.0.2":                  {ics: []string{"modbus unit 7"}},
		"10.1.0.3":                  {ics: []string{"dnp3 outstation 4"}},
		"10.1.0.4":                  {ics: []string{"iec104 common address 10516"}},
		"10.1.0.5":                  {ics: []string{"s7 rack 0 slot 2"}},
		"10.1.0.6":                  {ics: []string{"bacnet device"}},
	}
	if len(hosts) != len(want) {
		t.Fatalf("hosts %v", keys(hosts))
	}
	for ip, w := range want {
		h := hosts[ip]
		if h == nil || !slices.Equal(h.Hostnames, w.names) || !slices.Equal(h.MACs, w.macs) || !slices.Equal(h.OSHints, w.hints) || !slices.Equal(h.ICS, w.ics) {
			t.Errorf("%s: %+v", ip, h)
		}
	}
	if v := svcs["172.16.1.20 tcp/22"]; v == nil || !slices.Equal(v.Software, []string{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"}) || !slices.Equal(v.Protocols, []string{"ssh"}) {
		t.Errorf("ssh service %+v", v)
	}
	if v := svcs["172.16.1.21 tcp/80"]; v == nil || !slices.Equal(v.Software, []string{"nginx/1.24.0"}) {
		t.Errorf("http service %+v", v)
	}
	if len(svcs) != 2 {
		t.Errorf("services %v", keys(svcs))
	}
}

// An mDNS or LLMNR response names its sender only, whatever other addresses it lists.
func TestMulticastDNSNamesSender(t *testing.T) {
	for _, proto := range []string{"mdns", "llmnr"} {
		c := NewCollector(Config{})
		c.WriteEvent(0, event(proto, "udp", "10.0.0.1:5353", "224.0.0.251:5353", map[string]any{"Response": true, "Answers": []any{
			map[string]any{"Type": uint16(1), "Name": "a.local", "Address": "10.0.0.1"},
			map[string]any{"Type": uint16(1), "Name": "a.local", "Address": "10.0.0.2"},
		}}, nil, nil))
		hosts, _ := drain(t, c)
		if h := hosts["10.0.0.1"]; len(hosts) != 1 || h == nil || !slices.Equal(h.Hostnames, []string{"a"}) {
			t.Errorf("%s: hosts %v, sender %+v", proto, keys(hosts), h)
		}
	}
}

func TestWritePacketTTL(t *testing.T) {
	c := NewCollector(Config{})
	syn := frame(t, 100, true)
	c.WritePacket(0, gopacket.CaptureInfo{Timestamp: t0}, layers.LinkTypeEthernet, syn)
	c.WritePacket(0, gopacket.CaptureInfo{Timestamp: t0}, layers.LinkTypeEthernet, frame(t, 60, false))
	hosts, _ := drain(t, c)
	h := hosts["10.0.0.1"]
	if len(hosts) != 1 || !slices.Equal(h.OSHints, []string{"ttl: 128"}) || !slices.Equal(h.VLANs, []uint16{42}) {
		t.Fatalf("%v %+v", keys(hosts), h)
	}
}

// frame is a VLAN-tagged TCP packet from 10.0.0.1 (SYN) or 10.0.0.9.
func frame(t *testing.T, ttl uint8, syn bool) []byte {
	src := []byte{10, 0, 0, 9}
	if syn {
		src = []byte{10, 0, 0, 1}
	}
	eth := &layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeDot1Q}
	vlan := &layers.Dot1Q{VLANIdentifier: 42, Type: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: ttl, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: []byte{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 80, SYN: syn, ACK: !syn, Window: 1024}
	tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, vlan, ip, tcp); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGuessOS(t *testing.T) {
	for hints, want := range map[string]string{
		"ttl: 64|ua: Linux; Android 13":         "Android",
		"ttl: 128":                              "Windows (TTL)",
		"ttl: 64|ua: Macintosh; Intel Mac OS X": "macOS",
		"dhcp vendor: MSFT 5.0":                 "Windows",
		"banner: Apache/2.4.41 (Ubuntu)":        "Linux",
		"ttl: 32":                               "",
	} {
		if got, _ := GuessOS(strings.Split(hints, "|"), nil); got != want {
			t.Errorf("%s: %q, want %q", hints, got, want)
		}
	}
}

func TestAddrRange(t *testing.T) {
	for in, want := range map[string][2]string{
		"10.1.0.0/16": {"::ffff:10.1.0.0", "::ffff:10.1.255.255"},
		"10.1.2.3":    {"::ffff:10.1.2.3", "::ffff:10.1.2.3"},
		"fd00::/120":  {"fd00::", "fd00::ff"},
	} {
		lo, hi, err := addrRange(in)
		if err != nil || lo != want[0] || hi != want[1] {
			t.Errorf("%s: %s %s %v", in, lo, hi, err)
		}
	}
	if _, _, err := addrRange("nope"); err == nil {
		t.Error("accepted nope")
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestTrackedLeavesOutBroadcast(t *testing.T) {
	c := NewCollector(Config{Networks: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.1/32"), netip.MustParsePrefix("fc00::/7")}})
	for ip, want := range map[string]bool{
		"192.168.0.24": true, "192.168.0.255": false, "192.168.1.5": false,
		"10.0.1.255": true, "10.255.255.255": false, "172.16.0.1": true, "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": true,
	} {
		if got := c.tracked(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}

func TestKerberosMachineNameFromRequestOnly(t *testing.T) {
	c := NewCollector(Config{})
	for _, kind := range []string{"AS-REP", "TGS-REP", "KRB-ERROR"} {
		c.WriteEvent(0, event("kerberos", "udp", "192.0.2.1:88", "192.0.2.2:50000", nil, nil,
			map[string]any{"Semantic Summary": map[string]any{"Message Name": kind, "Client Principal": "workstation$"}}))
	}
	if hosts, _ := drain(t, c); len(hosts) != 0 {
		t.Errorf("unexpected hosts from replies: %v", hosts)
	}
	c.WriteEvent(0, event("kerberos", "udp", "192.0.2.2:50000", "192.0.2.1:88", nil, nil,
		map[string]any{"Semantic Summary": map[string]any{"Message Name": "AS-REQ", "Client Principal": "workstation$"}}))
	hosts, _ := drain(t, c)
	if h := hosts["192.0.2.2"]; h == nil || !slices.Equal(h.Hostnames, []string{"workstation"}) {
		t.Fatalf("request sender: %+v", h)
	}
}

func TestAssetValueLengthAndSetByteBudget(t *testing.T) {
	c := NewCollector(Config{Cores: 2})
	// Empty and control-byte User-Agent platforms are ignored.
	for _, ua := range []string{"Agent ()", "Agent (   )", "Agent (Linux\x00bad)", "Agent (Linux\x07bell)"} {
		c.WriteEvent(0, event("http", "tcp", "10.0.0.10:40000", "10.0.0.20:80",
			map[string]any{"Message": map[string]any{"HTTP Request": map[string]any{
				"Headers": []string{"User-Agent: " + ua},
			}}}, nil, nil))
	}
	// Non-printable mDNS model is ignored.
	c.WriteEvent(0, event("mdns", "udp", "10.0.0.10:5353", "224.0.0.251:5353",
		map[string]any{"Response": true, "Answers": []any{
			map[string]any{"Type": uint16(16), "Name": "dev._device-info._tcp.local", "Text": []string{"model=bad\x01model"}},
		}}, nil, nil))
	if hosts, _ := drain(t, c); hosts["10.0.0.10"] != nil && len(hosts["10.0.0.10"].OSHints) != 0 {
		t.Fatalf("expected no hints for empty/non-printable values, got %q", hosts["10.0.0.10"].OSHints)
	}

	// Distinct long User-Agent platforms across both cores stay bounded per value and per set.
	for i := range 16 {
		platform := "Linux; id=" + strconv.Itoa(i) + "; " + strings.Repeat("中", 200)
		c.WriteEvent(i%2, event("http", "tcp", "10.0.0.1:40000", "10.0.0.2:80",
			map[string]any{"Message": map[string]any{"HTTP Request": map[string]any{
				"Headers": []string{"User-Agent: Mozilla/5.0 (" + platform + ")"},
			}}}, nil, nil))
	}
	// Long HTTP Server banner stays bounded in both service software and OS hints.
	for i := range 16 {
		banner := "Apache/2.4 (Ubuntu) id=" + strconv.Itoa(i) + " " + strings.Repeat("b", 1024)
		c.WriteEvent(i%2, event("http", "tcp", "10.0.0.2:80", "10.0.0.1:40000",
			map[string]any{"Message": map[string]any{"HTTP Response": map[string]any{
				"Headers": []string{"Server: " + banner},
			}}}, nil, nil))
	}

	hosts, svcs := drain(t, c)
	checkSet := func(name string, vals []string) {
		t.Helper()
		if len(vals) == 0 {
			t.Fatalf("%s: expected non-empty set", name)
		}
		total := 0
		for _, v := range vals {
			if len(v) > 256 {
				t.Errorf("%s: value length %d exceeds 256", name, len(v))
			}
			if !utf8.ValidString(v) {
				t.Errorf("%s: truncated value is not valid UTF-8: %q", name, v)
			}
			total += len(v)
		}
		if total > 1024 {
			t.Errorf("%s: total bytes %d exceeds 1024", name, total)
		}
	}
	checkSet("client OSHints", hosts["10.0.0.1"].OSHints)
	checkSet("server OSHints", hosts["10.0.0.2"].OSHints)
	checkSet("server Software", svcs["10.0.0.2 tcp/80"].Software)

	// Truncation at a malformed UTF-8 boundary keeps a valid prefix.
	bad := add(nil, strings.Repeat("a", maxValueBytes-1)+"\xe4b")
	if len(bad) != 1 || len(bad[0]) != maxValueBytes-1 || !utf8.ValidString(bad[0]) {
		t.Fatalf("unexpected truncated value: %q", bad)
	}
}

func TestIEC104CommonAddressAttribution(t *testing.T) {
	c := NewCollector(Config{Cores: 2})
	// Unanswered request must not create an asset or attribute a common address to destination.
	c.WriteEvent(0, event("iec104", "tcp", "10.0.0.9:50000", "10.0.0.5:2404", nil, map[string]any{
		"Format": "I", "Role": "request",
		"ASDU": map[string]any{"Common Address": uint16(5161), "Cause": uint8(6)},
	}, nil))
	if hosts, _ := drain(t, c); len(hosts) != 0 {
		t.Fatalf("one-way request created hosts: %v", keys(hosts))
	}

	// Negative or unknown-address replies must not record a common address.
	c.WriteEvent(0, event("iec104", "tcp", "10.0.0.5:2404", "10.0.0.9:50000", nil, map[string]any{
		"Format": "I", "Role": "response",
		"ASDU": map[string]any{"Common Address": uint16(9999), "Cause": uint8(7), "Negative": true},
	}, nil))
	c.WriteEvent(1, event("iec104", "tcp", "10.0.0.5:2404", "10.0.0.9:50000", nil, map[string]any{
		"Format": "I", "Role": "indication",
		"ASDU": map[string]any{"Common Address": uint16(9998), "Cause": uint8(46)},
	}, nil))
	if hosts, _ := drain(t, c); len(hosts) != 0 {
		t.Fatalf("negative/error reply created hosts: %v", keys(hosts))
	}

	// Positive response and indication record the sender's own common address.
	c.WriteEvent(0, event("iec104", "tcp", "10.0.0.5:2404", "10.0.0.9:50000", nil, map[string]any{
		"Format": "I", "Role": "response",
		"ASDU": map[string]any{"Common Address": uint16(5161), "Cause": uint8(7)},
	}, nil))
	c.WriteEvent(1, event("iec104", "tcp", "10.0.0.6:2404", "10.0.0.9:50001", nil, map[string]any{
		"Format": "I", "Role": "indication",
		"ASDU": map[string]any{"Common Address": uint16(42), "Cause": uint8(3)},
	}, nil))
	hosts, _ := drain(t, c)
	if h := hosts["10.0.0.5"]; h == nil || !slices.Equal(h.ICS, []string{"iec104 common address 5161"}) {
		t.Errorf("response sender: %+v", h)
	}
	if h := hosts["10.0.0.6"]; h == nil || !slices.Equal(h.ICS, []string{"iec104 common address 42"}) {
		t.Errorf("indication sender: %+v", h)
	}
	if hosts["10.0.0.9"] != nil {
		t.Errorf("unexpected client host: %+v", hosts["10.0.0.9"])
	}
}

func TestS7RackSlotAttribution(t *testing.T) {
	cr := func(src, dst string, rackSlot byte) *shark.Event {
		return event("s7comm", "tcp", src, dst, nil, map[string]any{
			"Packet Name": "Connection Request",
			"Parameters":  []map[string]any{{"Code": uint8(0xc2), "Value": []byte{1, rackSlot}}},
		}, nil)
	}

	c := NewCollector(Config{Cores: 2})
	// Unanswered Connection Request must not create an asset on the destination.
	c.WriteEvent(0, cr("10.0.0.9:50000", "10.0.0.6:102", 0x02))
	// Forward-direction Connection Confirm cannot confirm the destination.
	c.WriteEvent(1, event("s7comm", "tcp", "10.0.0.9:50000", "10.0.0.6:102", nil, map[string]any{
		"Packet Name": "Connection Confirm",
	}, nil))
	if hosts, _ := drain(t, c); hosts["10.0.0.6"] != nil {
		t.Fatalf("unanswered S7 request attributed destination: %+v", hosts["10.0.0.6"])
	}

	// Confirming on the reverse 4-tuple after a drain commits the pending rack/slot to the responder.
	c.WriteEvent(1, event("s7comm", "tcp", "10.0.0.6:102", "10.0.0.9:50000", nil, map[string]any{
		"Packet Name": "Connection Confirm",
	}, nil))
	hosts, _ := drain(t, c)
	if h := hosts["10.0.0.6"]; h == nil || !slices.Equal(h.ICS, []string{"s7 rack 0 slot 2"}) {
		t.Fatalf("confirmed responder: %+v", h)
	}

	// Connection Confirm carrying its own called TSAP takes precedence over a pending request.
	c.WriteEvent(0, cr("10.0.0.9:50001", "10.0.0.7:102", 0x02))
	c.WriteEvent(1, event("s7comm", "tcp", "10.0.0.7:102", "10.0.0.9:50001", nil, map[string]any{
		"Packet Name": "Connection Confirm",
		"Parameters":  []map[string]any{{"Code": uint8(0xc2), "Value": []byte{1, (1 << 5) | 3}}},
	}, nil))
	hosts, _ = drain(t, c)
	if h := hosts["10.0.0.7"]; h == nil || !slices.Equal(h.ICS, []string{"s7 rack 1 slot 3"}) {
		t.Fatalf("confirm with TSAP: %+v", h)
	}

	// An S7 response PDU also confirms a pending Connection Request when CC was missed.
	c.WriteEvent(0, cr("10.0.0.9:50002", "10.0.0.8:102", 0x04))
	c.WriteEvent(1, event("s7comm", "tcp", "10.0.0.8:102", "10.0.0.9:50002", nil, map[string]any{
		"Packet Name": "S7 PDU", "ROSCTR": uint8(3),
	}, nil))
	hosts, _ = drain(t, c)
	if h := hosts["10.0.0.8"]; h == nil || !slices.Equal(h.ICS, []string{"s7 rack 0 slot 4"}) {
		t.Fatalf("confirmed by S7 response: %+v", h)
	}

	// Expired pending S7 requests are pruned and do not match later confirms.
	expire := func() {
		c.WriteEvent(0, cr("10.0.0.9:50003", "10.0.0.11:102", 0x05))
		for k, v := range c.s7 {
			v.seen = v.seen.Add(-s7TTL - time.Second)
			c.s7[k] = v
		}
	}
	expire()
	c.WriteEvent(1, event("s7comm", "tcp", "10.0.0.11:102", "10.0.0.9:50003", nil, map[string]any{
		"Packet Name": "Connection Confirm",
	}, nil))
	if hosts, _ := drain(t, c); len(hosts) != 0 {
		t.Errorf("expired S7 request created hosts: %v", hosts)
	}
	expire()
	c.Drain()
	if len(c.s7) != 0 {
		t.Fatalf("%d expired S7 requests kept", len(c.s7))
	}
}

func TestOneWayIEC104AndS7PacketsDoNotAttributeDestination(t *testing.T) {
	c := NewCollector(Config{Cores: 1})
	w, err := capture.NewWorker(0, capture.Options{Packets: c, Events: c})
	if err != nil {
		t.Fatal(err)
	}
	feedTCP := func(srcIP, dstIP []byte, sport, dport uint16, seq uint32, payload []byte, ts time.Time) {
		eth := &layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, ACK: true, PSH: true, Window: 4096}
		tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		w.Feed(raw, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet)
	}

	// An unanswered IEC 104 interrogation request must not attribute a common address to the destination.
	iecReq := []byte{0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 100, 1, 6, 0, 0x29, 0x14, 0, 0, 0, 20}
	feedTCP([]byte{10, 0, 0, 9}, []byte{10, 0, 0, 5}, 50000, 2404, 1, iecReq, t0)

	// Unanswered S7 connection and setup requests must not attribute a rack/slot role to the destination.
	cotpCR := []byte{3, 0, 0, 22, 17, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, 10, 0xc1, 2, 1, 0, 0xc2, 2, 1, 2}
	s7Setup := []byte{3, 0, 0, 25, 2, 0xf0, 0x80, 0x32, 1, 0, 0, 0, 1, 0, 8, 0, 0, 0xf0, 0, 0, 1, 0, 1, 1, 0xe0}
	feedTCP([]byte{10, 0, 0, 9}, []byte{10, 0, 0, 6}, 50001, 102, 1, cotpCR, t0.Add(time.Millisecond))
	feedTCP([]byte{10, 0, 0, 9}, []byte{10, 0, 0, 6}, 50001, 102, 1+uint32(len(cotpCR)), s7Setup, t0.Add(2*time.Millisecond))

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	hosts, _ := drain(t, c)
	if hosts["10.0.0.5"] != nil {
		t.Errorf("one-way IEC 104 packet attributed destination: %+v", hosts["10.0.0.5"])
	}
	if hosts["10.0.0.6"] != nil {
		t.Errorf("one-way S7 packet attributed destination: %+v", hosts["10.0.0.6"])
	}
}

func TestDHCPFQDNAndOversizedStructuredFacts(t *testing.T) {
	// 244-byte valid FQDN: host + 4 labels + example.org.
	wantDomain := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 44) + ".example.org"
	fqdn := "host." + wantDomain
	if len(fqdn) != 244 {
		t.Fatalf("fqdn len = %d, want 244", len(fqdn))
	}

	// Real capture chain: DHCP INFORM carrying Option 81 (Client FQDN) of 244 bytes.
	c := NewCollector(Config{Cores: 2})
	w, err := capture.NewWorker(0, capture.Options{Packets: c, Events: c})
	if err != nil {
		t.Fatal(err)
	}
	dhcpPayload := make([]byte, 240)
	dhcpPayload[0] = 1 // BOOTREQUEST
	dhcpPayload[1] = 1 // Ethernet
	dhcpPayload[2] = 6 // HLEN
	copy(dhcpPayload[4:8], []byte{0x11, 0x22, 0x33, 0x44})
	copy(dhcpPayload[12:16], []byte{10, 0, 0, 25})                  // ciaddr
	copy(dhcpPayload[28:34], []byte{0x02, 0x00, 0x00, 0x00, 0, 25}) // chaddr
	copy(dhcpPayload[236:240], []byte{99, 130, 83, 99})             // DHCP magic cookie
	dhcpPayload = append(dhcpPayload, 53, 1, 8)                     // DHCP INFORM
	dhcpPayload = append(dhcpPayload, 81, byte(3+len(fqdn)), 0, 0, 0)
	dhcpPayload = append(dhcpPayload, []byte(fqdn)...)
	dhcpPayload = append(dhcpPayload, 255)

	eth := &layers.Ethernet{SrcMAC: []byte{0x02, 0, 0, 0, 0, 25}, DstMAC: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{10, 0, 0, 25}, DstIP: []byte{255, 255, 255, 255}}
	udp := &layers.UDP{SrcPort: 68, DstPort: 67}
	udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(dhcpPayload)); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	w.Feed(raw, gopacket.CaptureInfo{Timestamp: t0, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Also record a second event on core 1 to exercise cross-core merge on Drain.
	c.WriteEvent(1, event("arp", "network", "10.0.0.25", "10.0.0.1", map[string]any{"Sender IP": "10.0.0.25", "Sender MAC": "02:00:00:00:00:19"}, nil, nil))

	hosts, _ := drain(t, c)
	h := hosts["10.0.0.25"]
	if h == nil {
		t.Fatal("missing host 10.0.0.25")
	}
	if !slices.Equal(h.Hostnames, []string{fqdn}) {
		t.Fatalf("hostnames = %q, want [%q]", h.Hostnames, fqdn)
	}
	if !slices.Equal(h.Identity, []string{"dhcp Client FQDN: " + fqdn}) {
		t.Fatalf("identity = %q, want full 244-byte FQDN", h.Identity)
	}
	claims := Claims(h.Identity)
	var gotHost, gotDomain string
	for _, cl := range claims {
		switch cl.Attribute {
		case "hostname":
			gotHost = cl.Value
		case "domain":
			gotDomain = cl.Value
		}
	}
	if gotHost != fqdn || gotDomain != wantDomain {
		t.Fatalf("claims hostname=%q (len %d) domain=%q, want len %d and %q", gotHost, len(gotHost), gotDomain, len(fqdn), wantDomain)
	}

	// Oversized structured identity fields (> maxValueBytes) must not produce truncated claims,
	// both on direct DHCP messages and through pending REQUEST -> ACK correlation.
	oversizedFQDN := "host." + strings.Repeat("x", 260) + ".example.org"
	oversizedPRL := "1,3,6,15," + strings.Repeat("1,", 150) + "252"
	c2 := NewCollector(Config{Cores: 2, TrustedDHCPServers: []netip.Addr{netip.MustParseAddr("192.0.2.9")}})
	mac := []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x30}
	c2.WriteEvent(0, event("dhcp", "udp", "192.0.2.30:68", "192.0.2.9:67", map[string]any{
		"Message Type": uint8(8), "Xid": uint32(1), "CHADDR": mac, "Client IP": "192.0.2.30",
		"Client FQDN": oversizedFQDN, "Parameter Request List String": oversizedPRL,
	}, nil, nil))
	c2.WriteEvent(0, event("dhcp", "udp", "0.0.0.0:68", "255.255.255.255:67", map[string]any{
		"Message Type": uint8(3), "Xid": uint32(2), "CHADDR": mac, "Client IP": "0.0.0.0",
		"Requested IP": "192.0.2.31", "Server Identifier": "192.0.2.9",
		"Client FQDN": oversizedFQDN, "Parameter Request List String": oversizedPRL,
	}, nil, nil))
	c2.WriteEvent(1, event("dhcp", "udp", "192.0.2.9:67", "255.255.255.255:68", map[string]any{
		"Message Type": uint8(5), "Xid": uint32(2), "CHADDR": mac, "Client IP": "0.0.0.0",
		"Offered IP": "192.0.2.31",
	}, nil, nil))
	hosts, _ = drain(t, c2)
	for _, ipStr := range []string{"192.0.2.30", "192.0.2.31"} {
		h := hosts[ipStr]
		if h == nil {
			t.Fatalf("missing host %s", ipStr)
		}
		if len(h.Identity) != 0 || len(Claims(h.Identity)) != 0 {
			t.Errorf("%s: oversized fields produced identity=%q claims=%+v", ipStr, h.Identity, Claims(h.Identity))
		}
	}
}

func TestS7PendingIsolationByDomainAndLifecycle(t *testing.T) {
	// 1. Two VLANs reusing the same 4-tuple concurrently must keep separate pending rack/slot roles.
	c := NewCollector(Config{Cores: 1})
	w, err := capture.NewWorker(0, capture.Options{Packets: c, Events: c})
	if err != nil {
		t.Fatal(err)
	}
	feedVLAN := func(vid uint16, srcIP, dstIP []byte, sport, dport uint16, seq, ack uint32, syn, ackFlag bool, payload []byte, ts time.Time) {
		eth := &layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeDot1Q}
		dot1q := &layers.Dot1Q{VLANIdentifier: vid, Type: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Ack: ack, SYN: syn, ACK: ackFlag, PSH: len(payload) > 0, Window: 4096}
		tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, dot1q, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		w.Feed(raw, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet)
	}
	cli, srv := []byte{10, 0, 0, 9}, []byte{10, 0, 0, 6}
	cotpCR := func(slot byte) []byte {
		return []byte{3, 0, 0, 22, 17, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, 10, 0xc1, 2, 1, 0, 0xc2, 2, 1, slot}
	}
	// COTP Connection Confirm without a called TSAP (0xc2), plus S7 Setup Communication request/ack.
	cotpCC := []byte{3, 0, 0, 11, 6, 0xd0, 0, 1, 0, 2, 0}
	s7SetupReq := []byte{3, 0, 0, 25, 2, 0xf0, 0x80, 0x32, 1, 0, 0, 0, 1, 0, 8, 0, 0, 0xf0, 0, 0, 1, 0, 1, 1, 0xe0}
	s7SetupAck := []byte{3, 0, 0, 27, 2, 0xf0, 0x80, 0x32, 3, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0xf0, 0, 0, 1, 0, 1, 1, 0xe0}

	ts := t0
	// Handshake + CR on VLAN 10 (slot 2), then handshake + CR on VLAN 20 (slot 3) before either replies.
	for _, tc := range []struct {
		vid  uint16
		slot byte
	}{{10, 2}, {20, 3}} {
		feedVLAN(tc.vid, cli, srv, 50000, 102, 100, 0, true, false, nil, ts)
		ts = ts.Add(time.Millisecond)
		feedVLAN(tc.vid, srv, cli, 102, 50000, 200, 101, true, true, nil, ts)
		ts = ts.Add(time.Millisecond)
		cr := cotpCR(tc.slot)
		feedVLAN(tc.vid, cli, srv, 50000, 102, 101, 201, false, true, cr, ts)
		ts = ts.Add(time.Millisecond)
		feedVLAN(tc.vid, cli, srv, 50000, 102, 101+uint32(len(cr)), 201, false, true, s7SetupReq, ts)
		ts = ts.Add(time.Millisecond)
	}
	// Replies arrive on both VLANs.
	for _, vid := range []uint16{10, 20} {
		cliNext := uint32(101 + 22 + len(s7SetupReq))
		feedVLAN(vid, srv, cli, 102, 50000, 201, cliNext, false, true, cotpCC, ts)
		ts = ts.Add(time.Millisecond)
		feedVLAN(vid, srv, cli, 102, 50000, 201+uint32(len(cotpCC)), cliNext, false, true, s7SetupAck, ts)
		ts = ts.Add(time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	hosts, _ := drain(t, c)
	h := hosts["10.0.0.6"]
	if h == nil {
		t.Fatal("missing responder 10.0.0.6")
	}
	slices.Sort(h.ICS)
	if want := []string{"s7 rack 0 slot 2", "s7 rack 0 slot 3", "s7comm server"}; !slices.Equal(h.ICS, want) {
		t.Fatalf("VLAN S7 ICS = %q, want %q", h.ICS, want)
	}

	// 2. Closing a TCP flow clears its pending S7 record only when the full capture
	// domain and TCP stream generation match; outer-VLAN FlowRecords and mismatched
	// close events leave other connections untouched.
	c2 := NewCollector(Config{Cores: 2})
	cr10 := event("s7comm", "tcp", "10.0.0.9:50010", "10.0.0.7:102", nil, map[string]any{
		"Packet Name": "Connection Request",
		"Parameters":  []map[string]any{{"Code": uint8(0xc2), "Value": []byte{1, 0x02}}},
	}, nil)
	cr10.Domain = pcaputil.CaptureDomain{Encapsulation: "/vlan:10"}
	cr10.TCPFlowID = 10
	cr20 := event("s7comm", "tcp", "10.0.0.9:50010", "10.0.0.7:102", nil, map[string]any{
		"Packet Name": "Connection Request",
		"Parameters":  []map[string]any{{"Code": uint8(0xc2), "Value": []byte{1, 0x03}}},
	}, nil)
	cr20.Domain = pcaputil.CaptureDomain{Encapsulation: "/vlan:20"}
	cr20.TCPFlowID = 20

	c2.WriteEvent(0, cr10)
	c2.WriteEvent(0, cr20)
	// Outer-VLAN FlowRecord alone, zero TCPFlowID, wrong TCPFlowID, and double-VLAN
	// close must not remove single-VLAN 10's pending entry.
	c2.WriteFlow(0, &pipeline.FlowRecord{
		Transport: "tcp", SrcIP: "10.0.0.9", DstIP: "10.0.0.7", SrcPort: 50010, DstPort: 102,
		VLAN: 10, Packets: [2]uint64{1, 0}, FirstSeenNs: t0.UnixNano(), LastSeenNs: t0.UnixNano(),
	})
	src10, dst10 := netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("10.0.0.7")
	c2.CloseTCPFlow(0, pipeline.TCPFlowClose{
		Domain: pcaputil.CaptureDomain{Encapsulation: "/vlan:10"}, TCPFlowID: 0,
		SrcIP: src10, DstIP: dst10, SrcPort: 50010, DstPort: 102,
	})
	c2.CloseTCPFlow(0, pipeline.TCPFlowClose{
		Domain: pcaputil.CaptureDomain{Encapsulation: "/vlan:10"}, TCPFlowID: 99,
		SrcIP: src10, DstIP: dst10, SrcPort: 50010, DstPort: 102,
	})
	c2.CloseTCPFlow(0, pipeline.TCPFlowClose{
		Domain: pcaputil.CaptureDomain{Encapsulation: "/vlan:10/vlan:20"}, TCPFlowID: 10,
		SrcIP: src10, DstIP: dst10, SrcPort: 50010, DstPort: 102,
	})
	if got := c2.s7Count.Load(); got != 2 {
		t.Fatalf("pending S7 count after non-matching closes = %d, want 2", got)
	}
	// Exact close of VLAN 10 generation 10 removes only its pending entry.
	c2.CloseTCPFlow(0, pipeline.TCPFlowClose{
		Domain: pcaputil.CaptureDomain{Encapsulation: "/vlan:10"}, TCPFlowID: 10,
		SrcIP: src10, DstIP: dst10, SrcPort: 50010, DstPort: 102,
	})
	if got := c2.s7Count.Load(); got != 1 {
		t.Fatalf("pending S7 count after exact close = %d, want 1", got)
	}
	// Reused 4-tuple on VLAN 10 sends Connection Confirm without 0xc2: must not inherit slot 2.
	cc10 := event("s7comm", "tcp", "10.0.0.7:102", "10.0.0.9:50010", nil, map[string]any{"Packet Name": "Connection Confirm"}, nil)
	cc10.Domain = pcaputil.CaptureDomain{Encapsulation: "/vlan:10"}
	cc10.TCPFlowID = 11
	c2.WriteEvent(1, cc10)
	// VLAN 20's open connection confirms on its matching generation and keeps slot 3.
	cc20 := event("s7comm", "tcp", "10.0.0.7:102", "10.0.0.9:50010", nil, map[string]any{"Packet Name": "Connection Confirm"}, nil)
	cc20.Domain = pcaputil.CaptureDomain{Encapsulation: "/vlan:20"}
	cc20.TCPFlowID = 20
	c2.WriteEvent(1, cc20)

	hosts, _ = drain(t, c2)
	if h := hosts["10.0.0.7"]; h == nil || !slices.Equal(h.ICS, []string{"s7 rack 0 slot 3"}) {
		t.Fatalf("after flow close: %+v, want only slot 3", h)
	}

	// 3. Different TCPFlowID generation on the same 4-tuple must not consume an earlier generation's CR,
	// and a late close from an earlier generation must not clear a newer generation's pending CR.
	crGen1 := event("s7comm", "tcp", "10.0.0.9:50011", "10.0.0.8:102", nil, map[string]any{
		"Packet Name": "Connection Request",
		"Parameters":  []map[string]any{{"Code": uint8(0xc2), "Value": []byte{1, 0x05}}},
	}, nil)
	crGen1.TCPFlowID = 10
	ccGen2 := event("s7comm", "tcp", "10.0.0.8:102", "10.0.0.9:50011", nil, map[string]any{"Packet Name": "Connection Confirm"}, nil)
	ccGen2.TCPFlowID = 11
	c2.WriteEvent(0, crGen1)
	c2.WriteEvent(0, ccGen2)
	if hosts, _ := drain(t, c2); hosts["10.0.0.8"] != nil {
		t.Fatalf("new TCP generation inherited prior slot: %+v", hosts["10.0.0.8"])
	}

	crGen2 := event("s7comm", "tcp", "10.0.0.9:50012", "10.0.0.8:102", nil, map[string]any{
		"Packet Name": "Connection Request",
		"Parameters":  []map[string]any{{"Code": uint8(0xc2), "Value": []byte{1, 0x06}}},
	}, nil)
	crGen2.TCPFlowID = 21
	c2.WriteEvent(0, crGen2)
	// Late close for generation 20 on the same 4-tuple must not clear generation 21.
	c2.CloseTCPFlow(0, pipeline.TCPFlowClose{
		TCPFlowID: 20,
		SrcIP:     netip.MustParseAddr("10.0.0.9"), DstIP: netip.MustParseAddr("10.0.0.8"),
		SrcPort: 50012, DstPort: 102,
	})
	ccGen2OK := event("s7comm", "tcp", "10.0.0.8:102", "10.0.0.9:50012", nil, map[string]any{"Packet Name": "Connection Confirm"}, nil)
	ccGen2OK.TCPFlowID = 21
	c2.WriteEvent(1, ccGen2OK)
	if hosts, _ := drain(t, c2); hosts["10.0.0.8"] == nil || !slices.Equal(hosts["10.0.0.8"].ICS, []string{"s7 rack 0 slot 6"}) {
		t.Fatalf("late close of prior generation evicted active slot: %+v", hosts["10.0.0.8"])
	}
}

func TestS7PendingDoubleVLANClosePreservesSingleVLAN(t *testing.T) {
	feedVLANs := func(w *capture.Worker, vids []uint16, srcIP, dstIP []byte, sport, dport uint16, seq, ack uint32, syn, ackFlag, rst, fin bool, payload []byte, ts time.Time) {
		var ls []gopacket.SerializableLayer
		ethType := layers.EthernetTypeIPv4
		if len(vids) > 0 {
			ethType = layers.EthernetTypeDot1Q
		}
		ls = append(ls, &layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: ethType})
		for i, vid := range vids {
			next := layers.EthernetTypeIPv4
			if i+1 < len(vids) {
				next = layers.EthernetTypeDot1Q
			}
			ls = append(ls, &layers.Dot1Q{VLANIdentifier: vid, Type: next})
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
		tcp := &layers.TCP{
			SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport),
			Seq: seq, Ack: ack, SYN: syn, ACK: ackFlag, RST: rst, FIN: fin,
			PSH: len(payload) > 0, Window: 4096,
		}
		tcp.SetNetworkLayerForChecksum(ip)
		ls = append(ls, ip, tcp, gopacket.Payload(payload))
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		w.Feed(raw, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet)
	}

	cli, srv := []byte{10, 0, 0, 9}, []byte{10, 0, 0, 6}
	cotpCR := func(slot byte) []byte {
		return []byte{3, 0, 0, 22, 17, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, 10, 0xc1, 2, 1, 0, 0xc2, 2, 1, slot}
	}
	cotpCC := []byte{3, 0, 0, 11, 6, 0xd0, 0, 1, 0, 2, 0}
	s7SetupReq := []byte{3, 0, 0, 25, 2, 0xf0, 0x80, 0x32, 1, 0, 0, 0, 1, 0, 8, 0, 0, 0xf0, 0, 0, 1, 0, 1, 1, 0xe0}
	s7SetupAck := []byte{3, 0, 0, 27, 2, 0xf0, 0x80, 0x32, 3, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0xf0, 0, 0, 1, 0, 1, 1, 0xe0}

	for _, closeMode := range []string{"rst", "fin"} {
		t.Run("outer-vlan-close-"+closeMode, func(t *testing.T) {
			c := NewCollector(Config{Cores: 1})
			w, err := capture.NewWorker(0, capture.Options{
				Packets: c,
				Events:  c,
				Shark:   []shark.CaptureOption{pcaputil.WithCaptureReplayClock()},
			})
			if err != nil {
				t.Fatal(err)
			}
			ts := t0
			step := func() time.Time { ts = ts.Add(time.Millisecond); return ts }

			// Open single-VLAN 10 S7 flow and stage slot 2.
			cr := cotpCR(2)
			feedVLANs(w, []uint16{10}, cli, srv, 50000, 102, 100, 0, true, false, false, false, nil, step())
			feedVLANs(w, []uint16{10}, srv, cli, 102, 50000, 200, 101, true, true, false, false, nil, step())
			feedVLANs(w, []uint16{10}, cli, srv, 50000, 102, 101, 201, false, true, false, false, cr, step())
			feedVLANs(w, []uint16{10}, cli, srv, 50000, 102, 101+uint32(len(cr)), 201, false, true, false, false, s7SetupReq, step())
			if got := c.s7Count.Load(); got != 1 {
				t.Fatalf("pending S7 count before double-VLAN close = %d, want 1", got)
			}

			// Open and close a double-VLAN 10/20 TCP flow on the same 4-tuple.
			feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 300, 0, true, false, false, false, nil, step())
			feedVLANs(w, []uint16{10, 20}, srv, cli, 102, 50000, 400, 301, true, true, false, false, nil, step())
			if closeMode == "rst" {
				feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 301, 401, false, true, true, false, nil, step())
			} else {
				feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 301, 401, false, true, false, true, nil, step())
				feedVLANs(w, []uint16{10, 20}, srv, cli, 102, 50000, 401, 302, false, true, false, true, nil, step())
				feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 302, 402, false, true, false, false, nil, step())
			}
			if got := c.s7Count.Load(); got != 1 {
				t.Fatalf("pending S7 count after double-VLAN %s close = %d, want 1", closeMode, got)
			}

			// Single-VLAN 10 responder confirms and sends S7 ack on the original connection.
			cliNext := uint32(101 + len(cr) + len(s7SetupReq))
			feedVLANs(w, []uint16{10}, srv, cli, 102, 50000, 201, cliNext, false, true, false, false, cotpCC, step())
			feedVLANs(w, []uint16{10}, srv, cli, 102, 50000, 201+uint32(len(cotpCC)), cliNext, false, true, false, false, s7SetupAck, step())
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}

			hosts, _ := drain(t, c)
			h := hosts["10.0.0.6"]
			if h == nil {
				t.Fatal("missing responder 10.0.0.6")
			}
			slices.Sort(h.ICS)
			if want := []string{"s7 rack 0 slot 2", "s7comm server"}; !slices.Equal(h.ICS, want) {
				t.Fatalf("ICS = %q, want %q", h.ICS, want)
			}
		})
	}

	t.Run("double-vlan-own-close-clears-pending-without-affecting-single-vlan", func(t *testing.T) {
		c := NewCollector(Config{Cores: 1})
		w, err := capture.NewWorker(0, capture.Options{
			Packets: c,
			Events:  c,
			Shark:   []shark.CaptureOption{pcaputil.WithCaptureReplayClock()},
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := t0
		step := func() time.Time { ts = ts.Add(time.Millisecond); return ts }

		// Single-VLAN 10 stages slot 2.
		cr2 := cotpCR(2)
		feedVLANs(w, []uint16{10}, cli, srv, 50000, 102, 100, 0, true, false, false, false, nil, step())
		feedVLANs(w, []uint16{10}, srv, cli, 102, 50000, 200, 101, true, true, false, false, nil, step())
		feedVLANs(w, []uint16{10}, cli, srv, 50000, 102, 101, 201, false, true, false, false, cr2, step())
		feedVLANs(w, []uint16{10}, cli, srv, 50000, 102, 101+uint32(len(cr2)), 201, false, true, false, false, s7SetupReq, step())

		// Double-VLAN 10/20 stages slot 4, then resets without server reply.
		cr4 := cotpCR(4)
		feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 300, 0, true, false, false, false, nil, step())
		feedVLANs(w, []uint16{10, 20}, srv, cli, 102, 50000, 400, 301, true, true, false, false, nil, step())
		feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 301, 401, false, true, false, false, cr4, step())
		feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 301+uint32(len(cr4)), 401, false, true, false, false, s7SetupReq, step())
		if got := c.s7Count.Load(); got != 2 {
			t.Fatalf("pending S7 count before double-VLAN reset = %d, want 2", got)
		}
		feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 301+uint32(len(cr4)+len(s7SetupReq)), 401, false, true, true, false, nil, step())
		if got := c.s7Count.Load(); got != 1 {
			t.Fatalf("pending S7 count after double-VLAN reset = %d, want 1", got)
		}

		// Reused 4-tuple on double-VLAN 10/20 confirms without 0xc2: must not inherit slot 4.
		feedVLANs(w, []uint16{10, 20}, cli, srv, 50000, 102, 5000, 0, true, false, false, false, nil, step())
		feedVLANs(w, []uint16{10, 20}, srv, cli, 102, 50000, 6000, 5001, true, true, false, false, nil, step())
		feedVLANs(w, []uint16{10, 20}, srv, cli, 102, 50000, 6001, 5001, false, true, false, false, cotpCC, step())
		feedVLANs(w, []uint16{10, 20}, srv, cli, 102, 50000, 6001+uint32(len(cotpCC)), 5001, false, true, false, false, s7SetupAck, step())

		// Single-VLAN 10 confirms and keeps slot 2.
		cliNext := uint32(101 + len(cr2) + len(s7SetupReq))
		feedVLANs(w, []uint16{10}, srv, cli, 102, 50000, 201, cliNext, false, true, false, false, cotpCC, step())
		feedVLANs(w, []uint16{10}, srv, cli, 102, 50000, 201+uint32(len(cotpCC)), cliNext, false, true, false, false, s7SetupAck, step())
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		hosts, _ := drain(t, c)
		h := hosts["10.0.0.6"]
		if h == nil {
			t.Fatal("missing responder 10.0.0.6")
		}
		slices.Sort(h.ICS)
		if want := []string{"s7 rack 0 slot 2", "s7comm server"}; !slices.Equal(h.ICS, want) {
			t.Fatalf("ICS = %q, want %q", h.ICS, want)
		}
	})
}
