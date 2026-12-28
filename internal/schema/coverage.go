package schema

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/pipeline"
)

// QUIC is one connection's cleartext Initial exchange: the client's
// ClientHello and, when seen, the server's ServerHello.
type QUIC struct {
	Meta
	Version  uint32   `ch:"version"`
	SNI      string   `ch:"sni"`
	ALPN     []string `ch:"alpn"`
	JA3      string   `ch:"ja3"`
	JA4      string   `ch:"ja4"`
	JA3S     string   `ch:"ja3s"`
	DCID     string   `ch:"dcid"`
	SCID     string   `ch:"scid"`
	Answered bool     `ch:"answered"`
}

// DHCP is one DHCPv4 message. Requests and replies of a lease share xid.
type DHCP struct {
	Meta
	MsgType     string     `ch:"msg_type" type:"LowCardinality(String)"`
	XID         uint32     `ch:"xid"`
	ClientMAC   string     `ch:"client_mac"`
	Hostname    string     `ch:"hostname"`
	VendorClass string     `ch:"vendor_class" type:"LowCardinality(String)"`
	ClientID    string     `ch:"client_id"`
	ClientIP    netip.Addr `ch:"client_ip"`
	RequestedIP netip.Addr `ch:"requested_ip"`
	AssignedIP  netip.Addr `ch:"assigned_ip"`
	ServerID    netip.Addr `ch:"server_id"`
	RelayIP     netip.Addr `ch:"relay_ip"`
	LeaseSecs   uint32     `ch:"lease_secs"`
	Domain      string     `ch:"domain"`
}

// LocalName is one mDNS, LLMNR or NetBIOS name service message. Records of
// every section are listed (names[i] → answers[i]); NetBIOS names carry
// their suffix as <xx>.
type LocalName struct {
	Meta
	Protocol    string   `ch:"protocol" type:"LowCardinality(String)"`
	TransID     uint16   `ch:"trans_id"`
	Opcode      uint8    `ch:"opcode"`
	IsResponse  bool     `ch:"is_response"`
	RCode       uint8    `ch:"rcode"`
	Query       string   `ch:"query"`
	QType       uint16   `ch:"qtype"`
	Names       []string `ch:"names"`
	Answers     []string `ch:"answers"`
	AnswerTypes []uint16 `ch:"answer_types"`
	TTLs        []uint32 `ch:"ttls"`
}

// DCERPC is one connection-oriented call: a request PDU (Bind,
// AlterContext, Request) and its reply; either half may be missing.
// Request is shark's packet name, Interface.Operation when the stub is in
// cleartext.
type DCERPC struct {
	Meta
	CallID    uint32 `ch:"call_id"`
	Request   string `ch:"request" type:"LowCardinality(String)"`
	Reply     string `ch:"reply" type:"LowCardinality(String)"`
	Interface string `ch:"interface" type:"LowCardinality(String)"`
	OpNum     uint16 `ch:"opnum"`
	AuthType  uint8  `ch:"auth_type"`
	AuthLevel uint8  `ch:"auth_level"`
	LatencyNs int64  `ch:"latency_ns"`
}

// ARP is one request or reply; src is the sender, dst the target.
type ARP struct {
	Meta
	Operation uint16 `ch:"operation"`
	SenderMAC string `ch:"sender_mac"`
}

// ProtocolEvent is a decoded message of a protocol without its own table:
// shark's summary and the scalar fields of its session view (attrs).
// Endpoints that are not IP addresses are :: with the originals in attrs
// src/dst.
type ProtocolEvent struct {
	Meta
	Protocol string            `ch:"protocol" type:"LowCardinality(String)"`
	Summary  string            `ch:"summary"`
	Attrs    map[string]string `ch:"attrs" type:"Map(LowCardinality(String), String)"`
}

func (*QUIC) Table() string          { return "quic" }
func (*DHCP) Table() string          { return "dhcp" }
func (*LocalName) Table() string     { return "local_names" }
func (*DCERPC) Table() string        { return "dcerpc" }
func (*ARP) Table() string           { return "arp" }
func (*ProtocolEvent) Table() string { return "protocol_events" }

// A QUIC row opens with the client Initial that completes the ClientHello
// (shark computes JA4 then) and closes with the server's Initial.
func mapQUIC(c *msg) {
	s := c.e.Session
	if str(s["Packet Name"]) != "Initial" {
		return
	}
	r, _ := c.take("quic", 0).(*QUIC)
	if c.e.Direction == 0 {
		if r == nil && str(s["JA4"]) != "" {
			r = &QUIC{
				Meta: c.meta, Version: uint32(num(s["Version"])), SNI: str(s["SNI"]), ALPN: strs(s["Offered ALPN"]),
				JA3: str(s["JA3"]), JA4: str(s["JA4"]), DCID: hexOf(s["DCID"]), SCID: hexOf(s["SCID"]),
			}
		}
		if r != nil {
			c.keep(0, r)
		}
		return
	}
	if r == nil {
		r = &QUIC{Meta: c.reply(), Version: uint32(num(s["Version"])), SNI: str(s["SNI"])}
	}
	r.JA3S, r.Answered = str(s["JA3S"]), true
	c.emit(r)
}

func mapDHCP(c *msg) {
	s := c.e.Session
	name := str(s["Packet Name"])
	if name == "" {
		return
	}
	r := &DHCP{
		Meta: c.meta, MsgType: name, XID: uint32(num(s["Xid"])),
		Hostname: text(s["Hostname"]), VendorClass: text(s["Vendor Class"]), ClientID: hexOf(s["Client Identifier"]),
		ClientIP: ip(s["Client IP"]), RequestedIP: ip(s["Requested IP"]), AssignedIP: ip(s["Offered IP"]),
		ServerID: ip(s["Server Identifier"]), RelayIP: ip(s["Relay IP"]),
		LeaseSecs: uint32(num(s["Lease Seconds"])), Domain: text(s["Domain"]),
	}
	if b, ok := s["CHADDR"].([]byte); ok {
		r.ClientMAC = net.HardwareAddr(b).String()
	}
	c.emit(r)
}

// mDNS and LLMNR nest a DNS message under "DNS"; NBNS is the message.
func mapLocalName(c *msg) {
	s := c.e.Session
	m, ok := s["DNS"].(map[string]any)
	if !ok {
		m = s
	}
	if m == nil {
		return
	}
	r := &LocalName{
		Meta: c.meta, Protocol: c.e.Protocol, TransID: uint16(num(first2(m["ID"], m["Transaction ID"]))),
		Opcode: uint8(num(m["Opcode"])), IsResponse: boolean(m["Response"]), RCode: uint8(num(m["RCODE"])),
	}
	if q := list(m["Questions"]); len(q) > 0 {
		r.Query, r.QType = nbName(q[0]), uint16(num(get(q[0], "Type")))
	}
	for _, section := range []string{"Answers", "Authority", "Additional"} {
		for _, rr := range list(m[section]) {
			typ := uint16(num(get(rr, "Type")))
			if typ == 41 { // OPT
				continue
			}
			v := dnsValue(rr)
			if a := list(get(rr, "Addresses")); v == "" && len(a) > 0 {
				v = own(get(a[0], "Address"))
			}
			r.Names = append(r.Names, nbName(rr))
			r.Answers = append(r.Answers, v)
			r.AnswerTypes = append(r.AnswerTypes, typ)
			r.TTLs = append(r.TTLs, uint32(num(get(rr, "TTL"))))
		}
	}
	c.emit(r)
}

// nbName is a record or question name, NetBIOS names with their suffix.
func nbName(v any) string {
	name := own(get(v, "Name"))
	if s := get(v, "Suffix"); s != nil {
		return fmt.Sprintf("%s<%02x>", name, num(s))
	}
	return name
}

// DCE/RPC PDU types that answer a request (C706 12.6.4).
var dcerpcReplies = map[uint64]bool{2: true, 3: true, 12: true, 13: true, 15: true}

// DCE/RPC calls pair by call id within the connection.
func mapDCERPC(c *msg) {
	s := c.e.Session
	name := str(s["Packet Name"])
	if name == "" {
		return
	}
	id, ptype := num(s["Call ID"]), num(s["PType"])
	if !dcerpcReplies[ptype] {
		r := &DCERPC{Meta: c.meta, CallID: uint32(id), Request: name, Interface: dcerpcInterface(s), OpNum: uint16(num(s["OpNum"]))}
		r.AuthType, r.AuthLevel = uint8(num(get(s, "Security Trailer", "Auth Type"))), uint8(num(get(s, "Security Trailer", "Auth Level")))
		if ptype == 0 || ptype == 11 || ptype == 14 {
			c.keep(id, r)
		} else {
			c.emit(r)
		}
		return
	}
	r, _ := c.take("dcerpc", id).(*DCERPC)
	if r == nil {
		r = &DCERPC{Meta: c.reply(), CallID: uint32(id), Interface: dcerpcInterface(s)}
	} else {
		r.LatencyNs = c.since(r)
	}
	r.Reply = name
	c.emit(r)
}

// dcerpcInterface is shark's interface name or the abstract syntax UUID.
func dcerpcInterface(s map[string]any) string {
	if v := str(s["Interface"]); v != "" {
		return v
	}
	return wireUUID(str(s["Abstract Syntax"]))
}

// wireUUID formats a UUID shark prints as 32 hex digits in NDR (little
// endian first three fields) order.
func wireUUID(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return h
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%x-%x", b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8:10], b[10:])
}

func mapARP(c *msg) {
	s := c.e.Session
	c.emit(&ARP{Meta: c.meta, Operation: uint16(num(s["Operation"])), SenderMAC: str(s["Sender MAC"])})
}

// protocol_events limits: fields per row and bytes per value.
const (
	eventFields   = 32
	eventValueLen = 256
)

// networkProtocols are the IP protocol numbers of the protocols without ports
// that shark reports with the transport "network". ICMP is not among them: its
// Community ID needs the type and code.
var networkProtocols = map[string]layers.IPProtocol{
	"igmp": layers.IPProtocolIGMP,
	"rsvp": 46,
	"ospf": layers.IPProtocolOSPF,
	"pim":  103,
	"vrrp": layers.IPProtocolVRRP,
	"l2tp": 115,
}

func mapProtocolEvent(c *msg) {
	s := c.e.Session
	r := &ProtocolEvent{Meta: c.meta, Protocol: c.e.Protocol, Summary: c.e.Summary}
	r.Attrs = scalars(s, false)
	if s == nil {
		c.visit(func(f map[string]any) { r.Attrs = scalars(f, true) })
	}
	if r.Summary == "" || r.Summary == c.e.Protocol {
		r.Summary = first(r.Attrs["Packet Name"], r.Attrs["Message Name"], r.Attrs["Operation"])
	}
	if !c.ip {
		r.Attrs["src"], r.Attrs["dst"] = c.e.Source, c.e.Destination
	}
	if p := c.e.Protocol; p == "icmp" || p == "icmpv6" { // type and code stand in for ports
		r.Transport = p
		r.CommunityID = pipeline.CommunityID(p, r.SrcIP, r.DstIP, uint16(num(s["Type"])), uint16(num(s["Code"])))
	} else if n := networkProtocols[p]; n != 0 && c.ip && c.e.Transport == "network" {
		r.CommunityID = pcaputil.CommunityID(n, r.SrcIP.Unmap(), r.DstIP.Unmap(), 0, 0)
	}
	c.emit(r)
}

// scalars returns the top-level scalar values of a field tree as strings
// (nested maps and lists other than of strings are left out), copied when
// the tree is borrowed. Over eventFields entries the alphabetically first
// ones are kept. The map has room for src and dst.
func scalars(f map[string]any, borrowed bool) map[string]string {
	var buf [64]struct{ k, v string }
	kvs := buf[:0]
	for k, v := range f {
		s, ok := scalar(v)
		if !ok {
			continue
		}
		if len(s) > eventValueLen {
			s = strings.ToValidUTF8(s[:eventValueLen], "")
		}
		if borrowed {
			k, s = strings.Clone(k), strings.Clone(s)
		}
		kvs = append(kvs, struct{ k, v string }{k, s})
	}
	if len(kvs) > eventFields {
		slices.SortFunc(kvs, func(a, b struct{ k, v string }) int { return strings.Compare(a.k, b.k) })
		kvs = kvs[:eventFields]
	}
	out := make(map[string]string, len(kvs)+2)
	for _, kv := range kvs {
		out[kv.k] = kv.v
	}
	return out
}

func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case []byte:
		if s := strings.TrimRight(string(t), "\x00"); printable(s) {
			return s, s != ""
		}
		if len(t) <= eventValueLen/2 {
			return hex.EncodeToString(t), true
		}
	case bool:
		return strconv.FormatBool(t), true
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64), true
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano), true
	case []string:
		return strings.Join(t, ","), len(t) > 0
	case int, int8, int16, int32, int64:
		return strconv.FormatInt(int64(num(t)), 10), true
	case uint, uint8, uint16, uint32, uint64:
		return strconv.FormatUint(num(t), 10), true
	}
	return "", false
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// text is a []byte or string field as text, trailing NULs removed.
func text(v any) string { return strings.TrimRight(str(v), "\x00") }

func hexOf(v any) string {
	if b, ok := v.([]byte); ok {
		return hex.EncodeToString(b)
	}
	return str(v)
}

// ip parses an address field; missing and unspecified addresses are ::.
func ip(v any) netip.Addr {
	a, err := netip.ParseAddr(str(v))
	if err != nil || a.IsUnspecified() {
		return netip.IPv6Unspecified()
	}
	return a
}

func first2(a, b any) any {
	if a != nil {
		return a
	}
	return b
}
