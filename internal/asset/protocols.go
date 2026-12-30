package asset

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/pipeline"
)

// msg is one event being read, with its shard locked.
type msg struct {
	c            *Collector
	s            *shard
	e            *shark.Event
	ts           int64
	src, dst     netip.Addr
	sport, dport uint16
	sub          *SubDevice // the sender behind the router at src, see bacnet
}

func (m *msg) host(ip netip.Addr) *Host { return m.c.host(m.s, ip, m.ts, m.ts) }

// fields reads the borrowed field tree; fn must not keep it. (Session
// views differ per protocol, e.g. mDNS nests the message under "DNS".)
func (m *msg) fields(fn func(f map[string]any)) {
	m.e.VisitFields(func(f map[string]any) error {
		fn(f)
		return nil
	})
}

// software records a server banner on the sender's port, and its OS
// family as a hint when the banner names one.
func (m *msg) software(banner string) {
	banner = strings.TrimSpace(truncateUTF8(strings.TrimSpace(banner), maxValueBytes))
	h := m.host(m.src)
	if h == nil || banner == "" {
		return
	}
	if v := m.c.service(m.s, h, m.e.Transport, m.sport, m.ts, m.ts); v != nil {
		v.Software = add(v.Software, banner)
		v.Protocols = add(v.Protocols, m.e.Protocol)
	}
	if osFamily(banner) != "" {
		h.OSHints = add(h.OSHints, "banner: "+banner)
	}
}

func (m *msg) ics(ip netip.Addr, id string) {
	if h := m.host(ip); h != nil {
		h.ICS = add(h.ICS, id)
	}
}

var extractors = map[string]func(*msg){
	"arp":      arp,
	"dhcp":     dhcp,
	"nbns":     nbns,
	"nbt-dg":   nbtDatagram,
	"mdns":     multicastDNS,
	"llmnr":    multicastDNS,
	"kerberos": kerberos,
	"smb":      smb,
	"smb2":     smb,
	"http":     httpMessage,
	"ssh":      ssh,
	"ftp":      ftp,
	"mysql":    mysql,
	"modbus":   modbus,
	"dnp3":     dnp3,
	"iec104":   iec104,
	"s7comm":   s7comm,
	"bacnet":   bacnet,
	"enip":     enip,
	"ldap":     ldap,
}

// ARP binds the sender's address to its MAC; probes from 0.0.0.0 do not.
func arp(m *msg) {
	m.fields(func(f map[string]any) {
		ip, err := netip.ParseAddr(str(f["Sender IP"]))
		if err != nil {
			return
		}
		if h := m.host(ip); h != nil {
			h.MACs = add(h.MACs, strings.ToLower(str(f["Sender MAC"])))
		}
	})
}

// Learn directly from a client's own address. Otherwise keep its options
// until the selected server acknowledges the same lease, possibly on another core.
func dhcp(m *msg) {
	m.fields(func(f map[string]any) {
		typ, _ := num(f["Message Type"])
		chaddr, _ := f["CHADDR"].([]byte)
		if len(chaddr) != 6 || m.e.Transport != "udp" {
			return
		}
		xid, hasXID := num(f["Xid"])
		key := dhcpKey{[6]byte(chaddr), uint32(xid)}
		ip := dhcpAddr(f["Client IP"])
		var client dhcpClient
		switch typ {
		case 1, 3, 4, 7, 8: // DISCOVER, REQUEST, DECLINE, RELEASE, INFORM
			if m.dport != 67 {
				return
			}
			client = dhcpClient{name: printable(str(f["Hostname"])), vendor: strings.TrimSpace(printable(str(f["Vendor Class"]))),
				fqdn: printable(str(f["Client FQDN"])), prl: printable(str(f["Parameter Request List String"]))}
			if m.sport == 68 && ip.IsValid() && ip == m.src {
				break
			}
			if typ == 3 && hasXID {
				if lease, ok := m.dhcpRequest(f, ip); ok {
					client.lease = lease
					m.c.dhcpPending(key, client)
				}
			}
			return
		case 5: // ACK
			if m.sport != 67 || !hasXID {
				return
			}
			if offered := dhcpAddr(f["Offered IP"]); offered.IsValid() {
				if ip.IsValid() && ip != offered {
					return
				}
				ip = offered
			}
			lease, ok := m.dhcpAck(f, ip)
			if !ok {
				return
			}
			client, ok = m.c.dhcpTake(key, lease)
			if !ok {
				return
			}
		default:
			return
		}
		h := m.host(ip)
		if h == nil {
			return
		}
		h.MACs = add(h.MACs, net.HardwareAddr(chaddr).String())
		h.Hostnames = add(h.Hostnames, client.name)
		if len(strings.TrimSpace(client.fqdn)) <= maxValueBytes {
			h.Hostnames = add(h.Hostnames, client.fqdn)
		}
		h.fact("dhcp", "Client FQDN", client.fqdn)
		h.fact("dhcp", "Parameter Request List", client.prl)
		if client.vendor != "" {
			h.OSHints = add(h.OSHints, "dhcp vendor: "+client.vendor)
		}
	})
}

// A relay can forward the same INIT-REBOOT or REBINDING request to
// multiple servers. Only the client's server identifier binds the ACK.
func (m *msg) dhcpRequest(f map[string]any, ip netip.Addr) (dhcpLease, bool) {
	cfg := &m.c.cfg
	server, relay := dhcpAddr(f["Server Identifier"]), dhcpAddr(f["Relay IP"])
	if relay.IsValid() {
		if m.sport != 67 || !slices.Contains(cfg.TrustedDHCPRelays, m.src) ||
			!slices.Contains(cfg.TrustedDHCPRelays, relay) || m.dst == relay ||
			!slices.Contains(cfg.TrustedDHCPServers, m.dst) || (server.IsValid() && server != m.dst) {
			return dhcpLease{}, false
		}
	} else if m.sport != 68 || m.src != netip.IPv4Unspecified() || m.dst != broadcast || ip.IsValid() {
		return dhcpLease{}, false
	} else if len(cfg.TrustedDHCPServers) == 0 || (server.IsValid() && !slices.Contains(cfg.TrustedDHCPServers, server)) {
		return dhcpLease{}, false
	}
	if requested := dhcpAddr(f["Requested IP"]); requested.IsValid() {
		if ip.IsValid() && ip != requested {
			return dhcpLease{}, false
		}
		ip = requested
	}
	return dhcpLease{ip, server, relay}, ip.IsGlobalUnicast()
}

func (m *msg) dhcpAck(f map[string]any, ip netip.Addr) (dhcpLease, bool) {
	cfg := &m.c.cfg
	server, relay := dhcpAddr(f["Server Identifier"]), dhcpAddr(f["Relay IP"])
	if relay.IsValid() && !slices.Contains(cfg.TrustedDHCPRelays, relay) {
		return dhcpLease{}, false
	}
	switch m.dport {
	case 67: // Server to relay.
		if !relay.IsValid() || m.dst != relay {
			return dhcpLease{}, false
		}
	case 68: // On the client link, the original broadcast had no relay.
		if m.dst != ip && m.dst != broadcast {
			return dhcpLease{}, false
		}
		if relay.IsValid() && m.src == relay {
			return dhcpLease{ip: ip, server: server}, slices.Contains(cfg.TrustedDHCPServers, server)
		}
		relay = netip.Addr{}
	default:
		return dhcpLease{}, false
	}
	if server.IsValid() && server != m.src {
		return dhcpLease{}, false
	}
	return dhcpLease{ip, m.src, relay}, slices.Contains(cfg.TrustedDHCPServers, m.src)
}

func dhcpAddr(v any) netip.Addr {
	a, err := netip.ParseAddr(str(v))
	if err != nil || a.IsUnspecified() {
		return netip.Addr{}
	}
	return a
}

// NBNS registrations, refreshes and answers name the address that sent
// them. Group names (domains, workgroups) and service suffixes other than
// workstation and server are skipped.
func nbns(m *msg) {
	m.fields(func(f map[string]any) {
		for _, sec := range []string{"Answers", "Additional"} {
			for _, rr := range list(f[sec]) {
				suffix, _ := num(get(rr, "Suffix"))
				if suffix != 0x00 && suffix != 0x20 {
					continue
				}
				for _, a := range list(get(rr, "Addresses")) {
					flags, _ := num(get(a, "Flags"))
					if flags&0x8000 == 0 && str(get(a, "Address")) == m.src.String() {
						m.name(m.src, str(get(rr, "Name")))
					}
				}
			}
		}
	})
}

// NetBIOS datagrams (browser announcements) carry the sender's name.
func nbtDatagram(m *msg) {
	m.fields(func(f map[string]any) {
		suffix, _ := num(f["Source Name Suffix"])
		if (suffix == 0x00 || suffix == 0x20) && str(f["Source IP Text"]) == m.src.String() {
			m.name(m.src, str(f["Source Name"]))
		}
	})
}

// mDNS and LLMNR responders announce their own names: an A/AAAA record
// for the sender's address and a PTR record for its reverse name name the
// sender. Records for other addresses name nobody. Apple devices also
// announce a model in _device-info TXT records.
func multicastDNS(m *msg) {
	m.fields(func(f map[string]any) {
		if r, _ := f["Response"].(bool); !r {
			return
		}
		var rrs []any
		for _, sec := range []string{"Answers", "Additional"} {
			rrs = append(rrs, list(f[sec])...)
		}
		reverse := reverseName(m.src)
		for _, rr := range rrs {
			typ, _ := num(get(rr, "Type"))
			name := str(get(rr, "Name"))
			switch {
			case (typ == 1 || typ == 28) && str(get(rr, "Address")) == m.src.String():
				m.name(m.src, name)
			case typ == 12 && strings.EqualFold(name, reverse):
				m.name(m.src, str(get(rr, "Target")))
			case typ == 16 && strings.Contains(name, "._device-info._tcp."):
				for _, t := range list(get(rr, "Text")) {
					if model, ok := strings.CutPrefix(str(t), "model="); ok {
						if model = strings.TrimSpace(printable(model)); model != "" {
							if h := m.host(m.src); h != nil {
								h.OSHints = add(h.OSHints, "mdns model: "+model)
							}
						}
					}
				}
			}
		}
	})
}

func reverseName(ip netip.Addr) string {
	b := ip.AsSlice()
	var parts []string
	if ip.Is4() {
		for i := len(b) - 1; i >= 0; i-- {
			parts = append(parts, strconv.Itoa(int(b[i])))
		}
		return strings.Join(parts, ".") + ".in-addr.arpa"
	}
	for i := len(b) - 1; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x.%x", b[i]&0x0f, b[i]>>4))
	}
	return strings.Join(parts, ".") + ".ip6.arpa"
}

// name records a host name without the .local suffix.
func (m *msg) name(ip netip.Addr, name string) {
	name = strings.TrimSuffix(strings.TrimSuffix(name, "."), ".local")
	if h := m.host(ip); h != nil {
		h.Hostnames = add(h.Hostnames, printable(name))
	}
}

// Only a Kerberos request names its sender through a machine account (NAME$).
func kerberos(m *msg) {
	meta, _ := m.e.Metadata.(map[string]any)
	s, _ := meta["Semantic Summary"].(map[string]any)
	if !strings.HasSuffix(str(s["Message Name"]), "-REQ") {
		return
	}
	principal, ok := strings.CutSuffix(str(s["Client Principal"]), "$")
	if !ok || strings.Contains(principal, "/") {
		return
	}
	principal, _, _ = strings.Cut(principal, "@")
	m.name(m.src, principal)
}

// SMB carries NTLMSSP; SMB1 session setups carry the sender's native OS.
func smb(m *msg) {
	ntlm(m, m.e.Session["Authentication"])
	if m.e.Protocol != "smb" {
		return
	}
	m.e.VisitFields(func(f map[string]any) error {
		if v := printable(str(get(f, "Body", "Native OS"))); v != "" {
			if h := m.host(m.src); h != nil {
				h.OSHints = add(h.OSHints, "smb: "+v)
			}
		}
		return nil
	})
}

// HTTP: the response Server header is the server's software; the request
// User-Agent platform (its first parenthesized part) is a client OS hint.
// NTLM authentication headers carry NTLMSSP.
func httpMessage(m *msg) {
	ntlm(m, m.e.Session["Authentication"])
	m.e.VisitFields(func(f map[string]any) error {
		msg := get(f, "Message")
		if req, ok := get(msg, "HTTP Request").(map[string]any); ok {
			ua := header(req["Headers"], "User-Agent")
			if _, rest, ok := strings.Cut(ua, "("); ok {
				platform, _, _ := strings.Cut(rest, ")")
				if platform = strings.TrimSpace(printable(platform)); platform != "" {
					if h := m.host(m.src); h != nil {
						h.OSHints = add(h.OSHints, "ua: "+platform)
					}
				}
			}
			return nil
		}
		if resp, ok := get(msg, "HTTP Response").(map[string]any); ok {
			m.software(printable(header(resp["Headers"], "Server")))
		}
		return nil
	})
}

// Both SSH peers send an identification string; the one from the lower
// port is the server's.
func ssh(m *msg) {
	if str(m.e.Session["Packet Name"]) == "identification" && m.sport < m.dport {
		m.software(printable(str(m.e.Session["Identification"])))
	}
}

func ftp(m *msg) {
	if code, _ := num(m.e.Session["Reply Code"]); code == 220 {
		m.software(printable(str(m.e.Session["Reply Text"])))
	}
}

func mysql(m *msg) {
	meta, _ := m.e.Metadata.(map[string]any)
	if str(meta["Layout Context"]) == "greeting" {
		m.software(printable(str(meta["Server Version"])))
	}
}

// Modbus responses come from the device serving the unit; Read Device
// Identification responses name the device.
func modbus(m *msg) {
	if str(m.e.Session["Role"]) != "response" {
		return
	}
	if unit, ok := num(m.e.Session["Unit ID"]); ok {
		m.ics(m.src, "modbus unit "+strconv.FormatUint(unit, 10))
	}
	if fc, _ := num(m.e.Session["Function Code"]); fc == 43 {
		device(m)
	}
}

// DNP3 link addresses: outstations respond, masters request.
func dnp3(m *msg) {
	s := m.e.Session
	addr, ok := num(s["Source"])
	if !ok {
		return
	}
	switch str(s["Role"]) {
	case "response":
		m.ics(m.src, "dnp3 outstation "+strconv.FormatUint(addr, 10))
	case "request":
		m.ics(m.src, "dnp3 master "+strconv.FormatUint(addr, 10))
	}
}

// IEC 104 common address of the controlled station, from its own positive
// responses and indications.
func iec104(m *msg) {
	s := m.e.Session
	if str(s["Format"]) != "I" {
		return
	}
	role := str(s["Role"])
	if role != "response" && role != "indication" {
		return
	}
	asdu := get(s, "ASDU")
	if neg, _ := get(asdu, "Negative").(bool); neg {
		return
	}
	if cot, ok := num(get(asdu, "Cause")); ok && cot >= 44 && cot <= 47 {
		return
	}
	if ca, ok := num(get(asdu, "Common Address")); ok {
		m.ics(m.src, "iec104 common address "+strconv.FormatUint(ca, 10))
	}
}

func s7Domain(e *shark.Event) pcaputil.CaptureDomain {
	d := e.Domain
	d.Encapsulation = pipeline.Encapsulation(e)
	return d
}

// S7 connection requests address the PLC by rack and slot in the called
// TSAP (COTP parameter 0xc2). The role waits until the PLC answers on the
// same connection; Read SZL responses identify the PLC directly.
func s7comm(m *msg) {
	s := m.e.Session
	if str(s["Userdata Type"]) == "response" && str(s["Userdata Service"]) == "Read SZL" {
		device(m)
	}
	dom := s7Domain(m.e)
	switch str(s["Packet Name"]) {
	case "Connection Request":
		if role := s7TSAPRole(s["Parameters"]); role != "" && m.src.IsValid() && m.dst.IsValid() {
			m.c.s7Pend(s7Key{domain: dom, cli: m.src, srv: m.dst, cport: m.sport, sport: m.dport}, role, m.e.TCPFlowID, m.ts)
		}
		return
	case "Connection Confirm":
		pending := m.c.s7Take(s7Key{domain: dom, cli: m.dst, srv: m.src, cport: m.dport, sport: m.sport}, m.e.TCPFlowID)
		if role := s7TSAPRole(s["Parameters"]); role != "" {
			m.ics(m.src, role)
			return
		}
		if pending != "" {
			m.ics(m.src, pending)
		}
		return
	}
	rosctr, _ := num(s["ROSCTR"])
	if rosctr == 2 || rosctr == 3 || str(s["Userdata Type"]) == "response" {
		if pending := m.c.s7Take(s7Key{domain: dom, cli: m.dst, srv: m.src, cport: m.dport, sport: m.sport}, m.e.TCPFlowID); pending != "" {
			m.ics(m.src, pending)
		}
	}
}

func s7TSAPRole(params any) string {
	for _, p := range list(params) {
		code, _ := num(get(p, "Code"))
		tsap, _ := get(p, "Value").([]byte)
		if code == 0xc2 && len(tsap) == 2 {
			return fmt.Sprintf("s7 rack %d slot %d", tsap[1]>>5, tsap[1]&0x1f)
		}
	}
	return ""
}

// BACnet devices announce themselves with I-Am and answer ReadProperty
// for their device object. A router forwarding a message from another
// BACnet network adds the source network and MAC (SNET/SADR): the sender
// is then a sub-device behind the router at the source address, which
// also announces itself with I-Am-Router-To-Network. A BBMD forwarding a
// message from another IP subnet (Forwarded-NPDU) names the original
// sender, see bacnetForwarded.
func bacnet(m *msg) {
	s := m.e.Session
	if orig, err := netip.ParseAddr(str(s["Original Source Address"])); err == nil {
		m.ics(m.src, "bacnet bbmd")
		if orig = orig.Unmap(); orig != m.src {
			bacnetForwarded(m, orig)
			return
		}
	}
	if network, ok := num(s["Source Network"]); ok {
		m.ics(m.src, "bacnet router")
		if m.sub = m.c.subDevice(m.s, m.src, uint16(network), str(s["Source MAC"]), m.ts); m.sub == nil {
			return
		}
	}
	if str(s["Network Message"]) == "I-Am-Router-To-Network" {
		m.ics(m.src, "bacnet router")
	}
	if str(s["Service"]) == "I-Am" && m.sub == nil {
		m.ics(m.src, "bacnet device")
	}
	if bacnetIdentity(s) {
		device(m)
	}
}

// bacnetIdentity reports whether the message describes the device sending it.
func bacnetIdentity(s map[string]any) bool {
	typ, _ := num(s["Object Type"])
	return str(s["Service"]) == "I-Am" || typ == 8 && str(s["APDU Type"]) == "ComplexACK"
}

// bacnetForwarded records the device a Forwarded-NPDU describes as a
// sub-device of the host that sent it. Only that host vouches for the
// origin, so the asset at the origin's address is left alone. A device on
// BACnet/IP has no network number here (0) and its address and port as MAC.
func bacnetForwarded(m *msg, orig netip.Addr) {
	s := m.e.Session
	if !bacnetIdentity(s) || !m.c.tracked(orig) {
		return
	}
	port, _ := num(s["Original Source Port"])
	network, mac := uint64(0), netip.AddrPortFrom(orig, uint16(port)).String()
	if n, ok := num(s["Source Network"]); ok {
		network, mac = n, str(s["Source MAC"])
	}
	if m.sub = m.c.subDevice(m.s, m.src, uint16(network), mac, m.ts); m.sub != nil {
		device(m)
	}
}

// printable drops values with control bytes and trims NUL padding.
func printable(s string) string {
	s = strings.TrimRight(s, "\x00 ")
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return ""
		}
	}
	return s
}
