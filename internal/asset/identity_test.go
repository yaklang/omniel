package asset

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/yaklang/shark"
)

func TestIdentityFacts(t *testing.T) {
	c := NewCollector(Config{Cores: 2, TrustedDHCPServers: []netip.Addr{netip.MustParseAddr("192.0.2.9")}})
	mac := []byte{0x80, 0x86, 0x5b, 0xab, 0x1e, 0xc4}
	challenge := map[string]any{"Protocol": "NTLMSSP", "Message Name": "CHALLENGE", "Version": "10.0.14393", "Target Info": map[string]any{
		"NetBIOS Computer Name": "01566S-WIN16-IR", "NetBIOS Domain Name": "3B",
		"DNS Computer Name": "01566s-win16-ir.threebeesco.com", "DNS Domain Name": "threebeesco.com", "DNS Tree Name": "threebeesco.com"}}
	events := []*shark.Event{
		// The REQUEST's FQDN and request list wait for the ACK on another core.
		event("dhcp", "udp", "0.0.0.0:68", "255.255.255.255:67", map[string]any{"Message Type": uint8(3), "Xid": uint32(1), "CHADDR": mac, "Client IP": "0.0.0.0",
			"Requested IP": "192.0.2.47", "Server Identifier": "192.0.2.9",
			"Hostname": []byte("DESKTOP-9PEA63H"), "Client FQDN": "DESKTOP-9PEA63H.coolweathercoat.com",
			"Parameter Request List String": "1,3,6,15,31,33,43,44,46,47,119,121,249,252"}, nil, nil),
		event("dhcp", "udp", "192.0.2.9:67", "255.255.255.255:68", map[string]any{"Message Type": uint8(5), "Xid": uint32(1), "CHADDR": mac, "Client IP": "0.0.0.0",
			"Offered IP": "192.0.2.47"}, nil, nil),
		// SMB2: the server's CHALLENGE, the client's AUTHENTICATE.
		event("smb2", "tcp", "172.16.66.36:445", "172.16.66.1:52445", nil, map[string]any{"Authentication": map[string]any{
			"Protocol": "SPNEGO", "Mechanism": challenge}}, nil),
		event("smb2", "tcp", "172.16.66.1:52445", "172.16.66.36:445", nil, map[string]any{"Authentication": map[string]any{
			"Protocol": "SPNEGO", "Mechanism": map[string]any{"Protocol": "NTLMSSP", "Message Name": "AUTHENTICATE",
				"Version": "10.0.10586", "Workstation": "02694W-WIN10"}}}, nil),
		// HTTP from a workgroup server: its domain is its own name.
		event("http", "tcp", "10.0.0.80:80", "10.0.0.9:50000", nil, map[string]any{"Authentication": map[string]any{
			"Protocol": "NTLMSSP", "Message Name": "CHALLENGE", "Version": "6.1.7601", "Target Info": map[string]any{
				"NetBIOS Computer Name": "WEB", "NetBIOS Domain Name": "WEB", "DNS Computer Name": "web", "DNS Domain Name": "web"}}}, nil),
		// LDAP, a version without a build (Samba-like): a fact, no OS.
		event("ldap", "tcp", "10.0.0.88:389", "10.0.0.9:50001", nil, map[string]any{"Authentication": map[string]any{
			"Protocol": "NTLMSSP", "Message Name": "CHALLENGE", "Version": "6.1.0"}}, nil),
		// BACnet I-Am and device object properties; other objects are not the device.
		event("bacnet", "udp", "172.20.32.109:47808", "172.20.32.255:47808", nil, map[string]any{"Service": "I-Am",
			"Device Instance": uint32(501), "Vendor ID": uint32(85), "Max APDU Length Accepted": uint32(1024)}, nil),
		event("bacnet", "udp", "172.20.32.109:47808", "172.20.32.200:47808", nil, map[string]any{"APDU Type": "ComplexACK",
			"Object Type": uint32(8), "Object Instance": uint32(501), "Model Name": "HIY-054"}, nil),
		event("bacnet", "udp", "172.20.32.109:47808", "172.20.32.200:47808", nil, map[string]any{"APDU Type": "ComplexACK",
			"Object Type": uint32(0), "Location": "not the device"}, nil),
		// Modbus Read Device Identification.
		event("modbus", "tcp", "10.2.0.2:502", "10.2.0.1:47785", nil, map[string]any{"Role": "response", "Unit ID": 1, "Function Code": 43,
			"Vendor Name": "Zeek Modbus Test", "Product Code": "Protocol Parsing is fun!", "Major Minor Revision": "1.2.3.6"}, nil),
		// S7 Read SZL answers; the request does not name the client.
		event("s7comm", "tcp", "10.1.0.1:51212", "10.1.0.5:102", nil, map[string]any{"Userdata Type": "request", "SZL ID": uint16(0x11)}, nil),
		event("s7comm", "tcp", "10.1.0.5:102", "10.1.0.1:51212", nil, map[string]any{"Userdata Type": "response", "Userdata Service": "Read SZL",
			"Order Number": "6ES7 315-2EH14-0AB0", "Firmware Version": "V3.2.7"}, nil),
		event("s7comm", "tcp", "10.1.0.5:102", "10.1.0.1:51212", nil, map[string]any{"Userdata Type": "response", "Userdata Service": "Read SZL",
			"PLC Name": "S7300/ET200M station_1", "Serial Number": "S C-B1U393142011", "Manufacturer ID": uint16(0x2a), "Plant Identification": ""}, nil),
		// EtherNet/IP ListIdentity.
		event("enip", "udp", "10.1.1.167:50123", "10.1.1.255:44818", nil, map[string]any{"Role": "ListIdentity Request"}, nil),
		event("enip", "udp", "10.1.1.164:44818", "10.1.1.167:50123", nil, map[string]any{"Role": "ListIdentity Response",
			"Vendor ID": uint16(1), "Device Type": uint16(12), "Product Code": uint16(58), "Product Name": "1756-ENBT/A",
			"Revision": "4.03", "Serial Number": uint32(0x00524d8e)}, nil),
	}
	for i, e := range events {
		c.WriteEvent(i%2, e)
	}
	hosts, _ := drain(t, c)
	want := map[string]struct {
		names, identity []string
		os              string
		claims          map[string][]string
	}{
		"192.0.2.47": {
			names:    []string{"DESKTOP-9PEA63H", "DESKTOP-9PEA63H.coolweathercoat.com"},
			identity: []string{"dhcp Client FQDN: DESKTOP-9PEA63H.coolweathercoat.com", "dhcp Parameter Request List: 1,3,6,15,31,33,43,44,46,47,119,121,249,252"},
			os:       "Windows 10/11",
			claims: map[string][]string{"hostname": {"DESKTOP-9PEA63H.coolweathercoat.com"}, "domain": {"coolweathercoat.com"},
				"dhcp_fingerprint": {"1,3,6,15,31,33,43,44,46,47,119,121,249,252"}, "os": {"Windows 10/11"}},
		},
		"172.16.66.36": {
			names: []string{"01566S-WIN16-IR", "01566s-win16-ir.threebeesco.com"},
			identity: []string{"ntlm DNS Computer Name: 01566s-win16-ir.threebeesco.com", "ntlm DNS Domain Name: threebeesco.com",
				"ntlm NetBIOS Computer Name: 01566S-WIN16-IR", "ntlm NetBIOS Domain Name: 3B", "ntlm Version: 10.0.14393"},
			os: "Windows 10 1607 / Server 2016",
			claims: map[string][]string{"hostname": {"01566s-win16-ir.threebeesco.com", "01566S-WIN16-IR"},
				"domain": {"threebeesco.com", "3B"}, "os": {"Windows 10 1607 / Server 2016"}},
		},
		"172.16.66.1": {
			names: []string{"02694W-WIN10"}, identity: []string{"ntlm Version: 10.0.10586"}, os: "Windows 10 1511",
			claims: map[string][]string{"os": {"Windows 10 1511"}},
		},
		"10.0.0.80": {
			names:    []string{"WEB"},
			identity: []string{"ntlm DNS Computer Name: web", "ntlm NetBIOS Computer Name: WEB", "ntlm Version: 6.1.7601"},
			os:       "Windows 7 / Server 2008 R2",
			claims:   map[string][]string{"hostname": {"web", "WEB"}, "os": {"Windows 7 / Server 2008 R2"}},
		},
		"10.0.0.88": {identity: []string{"ntlm Version: 6.1.0"}, claims: map[string][]string{}},
		"172.20.32.109": {
			identity: []string{"bacnet Device Instance: 501", "bacnet Model Name: HIY-054", "bacnet Vendor ID: 85"},
			claims: map[string][]string{"device_id": {"501"}, "model": {"HIY-054"},
				"vendor": {"Yamatake Building Systems Co., Ltd."}},
		},
		"10.2.0.2": {
			identity: []string{"modbus Major Minor Revision: 1.2.3.6", "modbus Product Code: Protocol Parsing is fun!", "modbus Vendor Name: Zeek Modbus Test"},
			claims:   map[string][]string{"firmware": {"1.2.3.6"}, "model": {"Protocol Parsing is fun!"}, "vendor": {"Zeek Modbus Test"}},
		},
		"10.1.0.5": {
			identity: []string{"s7comm Firmware Version: V3.2.7", "s7comm Manufacturer ID: 42", "s7comm Order Number: 6ES7 315-2EH14-0AB0",
				"s7comm PLC Name: S7300/ET200M station_1", "s7comm Serial Number: S C-B1U393142011"},
			claims: map[string][]string{"firmware": {"V3.2.7"}, "vendor": {"Siemens"}, "model": {"6ES7 315-2EH14-0AB0"},
				"device_name": {"S7300/ET200M station_1"}, "serial": {"S C-B1U393142011"}},
		},
		"10.1.1.164": {
			identity: []string{"enip Device Type: 12", "enip Product Code: 58", "enip Product Name: 1756-ENBT/A", "enip Revision: 4.03",
				"enip Serial Number: 5393806", "enip Vendor ID: 1"},
			claims: map[string][]string{"device_type": {"Communications Adapter"}, "product_code": {"58"}, "model": {"1756-ENBT/A"},
				"firmware": {"4.03"}, "serial": {"0x00524d8e"}, "vendor": {"Rockwell Automation/Allen-Bradley"}},
		},
	}
	for ip, w := range want {
		h := hosts[ip]
		if h == nil {
			t.Errorf("%s: no asset", ip)
			continue
		}
		slices.Sort(h.Identity)
		claims := Claims(h.Identity)
		got := map[string][]string{}
		for _, c := range claims {
			got[c.Attribute] = append(got[c.Attribute], c.Value)
		}
		os, _ := GuessOS(h.OSHints, claims)
		if !slices.Equal(h.Hostnames, w.names) || !slices.Equal(h.Identity, w.identity) || os != w.os || !equalSets(got, w.claims) {
			t.Errorf("%s: names %q identity %q os %q claims %q", ip, h.Hostnames, h.Identity, os, got)
		}
	}
	for _, ip := range []string{"10.1.0.1", "10.1.1.167", "172.20.32.200"} {
		if h := hosts[ip]; h != nil && len(h.Identity) > 0 {
			t.Errorf("%s: identity %q from a request", ip, h.Identity)
		}
	}
}

func equalSets(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func TestGuessOSRank(t *testing.T) {
	ntlm := []Claim{{Attribute: "os", Value: "Windows 10 2004", Source: "ntlm Version", Evidence: "10.0.19041"}}
	fp := []Claim{{Attribute: "os", Value: "Windows 10/11", Source: "dhcp Parameter Request List", Evidence: "1,3,6"}}
	for _, tc := range []struct {
		hints      []string
		claims     []Claim
		os, source string
	}{
		{[]string{"ttl: 128", "ua: Windows NT 10.0"}, ntlm, "Windows 10 2004", "ntlm Version: 10.0.19041"},
		{[]string{"dhcp vendor: MSFT 5.0"}, fp, "Windows 10/11", "dhcp Parameter Request List: 1,3,6"},
		{[]string{"smb: Windows 5.1"}, fp, "Windows", "smb: Windows 5.1"},
		{[]string{"ttl: 64", "ua: X11; Linux x86_64"}, nil, "Linux", "ua: X11; Linux x86_64"},
		{[]string{"ttl: 255"}, nil, "Network device (TTL)", "ttl: 255"},
	} {
		if os, src := GuessOS(tc.hints, tc.claims); os != tc.os || src != tc.source {
			t.Errorf("%q %v: %q %q, want %q %q", tc.hints, tc.claims, os, src, tc.os, tc.source)
		}
	}
}

func TestTables(t *testing.T) {
	for name, got := range map[string]string{
		"bacnet 85":   bacnetVendors[85],
		"cip 1":       cipVendors[1],
		"cip type 14": cipDeviceTypes[14],
		"10.0.26100":  windowsRelease("10.0.26100"),
		"10.0.10240":  windowsRelease("10.0.10240"),
		"5.1.2600":    windowsRelease("5.1.2600"),
	} {
		want := map[string]string{
			"bacnet 85": "Yamatake Building Systems Co., Ltd.", "cip 1": "Rockwell Automation/Allen-Bradley",
			"cip type 14": "Programmable Logic Controller", "10.0.26100": "Windows 11 24H2 / Server 2025",
			"10.0.10240": "Windows 10/11 / Server 2016+", "5.1.2600": "Windows XP",
		}[name]
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if len(bacnetVendors) < 1700 || len(cipVendors) < 1300 || len(dhcpOS) != 5 {
		t.Errorf("table sizes %d %d %d", len(bacnetVendors), len(cipVendors), len(dhcpOS))
	}
}

// Values of frames 274, 287, 331, 626 and 636 of icsnpp-bacnet
// bacnet_services.pcap (see shark's core_protocol_contract_bacnet_test.go):
// 192.168.0.24 routes for MS/TP network 3 and announces its own device.
func TestBACnetRouter(t *testing.T) {
	c := NewCollector(Config{Cores: 2})
	routed := func(mac string, session map[string]any) map[string]any {
		session["Source Network"], session["Source MAC"] = uint16(3), mac
		return session
	}
	events := []*shark.Event{
		event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.255:47808", nil, map[string]any{"Network Message": "I-Am-Router-To-Network",
			"Networks": []uint16{2, 3}}, nil),
		event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.255:47808", nil, routed("6c", map[string]any{"Service": "I-Am",
			"Device Instance": uint32(108), "Vendor ID": uint32(42), "Destination Network": uint16(65535)}), nil),
		event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.255:47808", nil, routed("0a", map[string]any{"Service": "I-Am",
			"Device Instance": uint32(10), "Vendor ID": uint32(42)}), nil),
		event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.50:47808", nil, routed("1d", map[string]any{"APDU Type": "ComplexACK",
			"Object Type": uint32(8), "Object Instance": uint32(29), "Object Name": "112E1"}), nil),
		event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.50:47808", nil, routed("1d", map[string]any{"APDU Type": "ComplexACK",
			"Object Type": uint32(8), "Object Instance": uint32(29), "Model Name": "SYSC MLX", "Vendor Name": "Lithonia Lighting, Inc."}), nil),
		// The router's own device object, not routed.
		event("bacnet", "udp", "192.168.0.24:47808", "192.168.0.255:47808", nil, map[string]any{"Service": "I-Am",
			"Device Instance": uint32(4194303), "Vendor ID": uint32(24)}, nil),
	}
	for i, e := range events {
		c.WriteEvent(i%2, e)
	}
	hosts, _ := drain(t, c)
	router := hosts["192.168.0.24"]
	if len(hosts) != 1 || router == nil || !slices.Equal(router.ICS, []string{"bacnet router", "bacnet device"}) {
		t.Fatalf("hosts %v %+v", keys(hosts), router)
	}
	slices.Sort(router.Identity)
	if !slices.Equal(router.Identity, []string{"bacnet Device Instance: 4194303", "bacnet Vendor ID: 24"}) {
		t.Errorf("router identity %v", router.Identity)
	}
	got := map[string]SubDeviceJSON{}
	for _, d := range c.DrainSubDevices() {
		if d.IP.String() != "192.168.0.24" || d.Network != 3 {
			t.Errorf("subdevice %+v", d)
		}
		got[d.MAC] = subDeviceJSON(*d)
	}
	want := map[string]map[string]string{
		"6c": {"device_id": "108", "vendor": "Acuity Brands Lighting, Inc."},
		"0a": {"device_id": "10", "vendor": "Acuity Brands Lighting, Inc."},
		"1d": {"device_name": "112E1", "model": "SYSC MLX", "vendor": "Lithonia Lighting, Inc."},
	}
	if len(got) != len(want) {
		t.Fatalf("subdevices %+v", got)
	}
	for mac, w := range want {
		if !maps.Equal(got[mac].Device, w) {
			t.Errorf("%s: %v, want %v", mac, got[mac].Device, w)
		}
	}
	if len(c.DrainSubDevices()) != 0 {
		t.Error("drain kept subdevices")
	}
}

// A BBMD (192.168.0.1) forwards I-Am messages. The devices they name are
// recorded behind the BBMD; the addresses it names as their origin, one of
// them an asset of its own, gain nothing.
func TestBACnetBBMD(t *testing.T) {
	c := NewCollector(Config{Cores: 1, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}})
	forwarded := func(origin string, session map[string]any) {
		session["Original Source Address"], session["Original Source Port"] = origin, uint16(47808)
		c.WriteEvent(0, event("bacnet", "udp", "192.168.0.1:47808", "192.168.0.255:47808", nil, session, nil))
	}
	iAm := func(instance uint32) map[string]any {
		return map[string]any{"Service": "I-Am", "Device Instance": instance, "Vendor ID": uint32(24)}
	}
	routed := iAm(78)
	routed["Source Network"], routed["Source MAC"] = uint16(4), "56"
	c.WriteEvent(0, event("bacnet", "udp", "10.20.0.5:47808", "10.20.0.255:47808", nil, iAm(5), nil))
	forwarded("10.20.0.5", iAm(77))
	forwarded("10.20.0.6", routed)
	forwarded("10.20.0.7", map[string]any{"Service": "Who-Is"})
	forwarded("10.20.0.8", map[string]any{"Network Message": "I-Am-Router-To-Network"})
	forwarded("203.0.113.9", iAm(79)) // outside the inventoried networks
	forwarded("192.168.0.1", iAm(1))  // the BBMD's own device

	hosts, _ := drain(t, c)
	bbmd, dev := hosts["192.168.0.1"], hosts["10.20.0.5"]
	if len(hosts) != 2 || bbmd == nil || dev == nil {
		t.Fatalf("hosts %v", keys(hosts))
	}
	if !slices.Equal(bbmd.ICS, []string{"bacnet bbmd", "bacnet device"}) || !slices.Equal(bbmd.Identity, []string{"bacnet Device Instance: 1", "bacnet Vendor ID: 24"}) {
		t.Errorf("bbmd %+v", bbmd)
	}
	if !slices.Equal(dev.ICS, []string{"bacnet device"}) || !slices.Equal(dev.Identity, []string{"bacnet Device Instance: 5", "bacnet Vendor ID: 24"}) {
		t.Errorf("device %+v", dev)
	}
	got := map[string][]string{}
	for _, d := range c.DrainSubDevices() {
		got[fmt.Sprintf("%s %d %s", d.IP, d.Network, d.MAC)] = d.Identity
	}
	want := map[string][]string{
		"192.168.0.1 0 10.20.0.5:47808": {"bacnet Device Instance: 77", "bacnet Vendor ID: 24"},
		"192.168.0.1 4 56":              {"bacnet Device Instance: 78", "bacnet Vendor ID: 24"},
	}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("subdevices %v, want %v", got, want)
	}
}
