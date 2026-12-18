package schema

import (
	"encoding/binary"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// protocols maps shark protocol names to their mapping functions.
var protocols = map[string]func(*msg){
	"http":       mapHTTP,
	"dns":        mapDNS,
	"tls":        mapTLS,
	"ssh":        mapSSH,
	"smb":        mapSMB,
	"smb2":       mapSMB,
	"kerberos":   mapKerberos,
	"ldap":       mapLDAP,
	"mysql":      mapMySQL,
	"postgresql": mapPostgreSQL,
	"modbus":     mapModbus,
	"dnp3":       mapDNP3,
	"s7comm":     mapS7Comm,
	"iec104":     mapIEC104,
}

// HTTP requests carry shark's transaction id; responses point back to it.
func mapHTTP(c *msg) {
	message := get(c.f(), "Message")
	if req, ok := get(message, "HTTP Request").(map[string]any); ok {
		line, h := get(req, "FirstLine"), strs(get(req, "Headers"))
		c.keep(c.e.TransactionID, &HTTP{
			Meta:   c.meta,
			Method: str(get(line, "Method")), URI: str(get(line, "Path")), Version: str(get(line, "Version")),
			Host: header(h, "Host"), UserAgent: header(h, "User-Agent"), Referrer: header(h, "Referer"),
			ReqContentType: header(h, "Content-Type"),
			ReqBodyLen:     uint64(len(str(get(req, "Body", "Octets")))),
		})
		return
	}
	resp, ok := get(message, "HTTP Response").(map[string]any)
	if !ok {
		return
	}
	r, _ := c.take("http", c.e.ResponseTo).(*HTTP)
	if r == nil {
		r = &HTTP{Meta: c.reply()}
	} else {
		r.LatencyNs = c.since(r)
	}
	line, h := get(resp, "FirstLine"), strs(get(resp, "Headers"))
	if r.Version == "" {
		r.Version = str(get(line, "Version"))
	}
	r.StatusCode = uint16(atoi(str(get(line, "Status"))))
	r.StatusMsg = str(get(line, "Message"))
	r.RespContentType = header(h, "Content-Type")
	r.Server = header(h, "Server")
	r.Location = header(h, "Location")
	r.RespBodyLen = uint64(len(str(get(resp, "Body", "Octets"))))
	c.emit(r)
}

// A DNS response repeats the question, so it alone can fill a row.
func mapDNS(c *msg) {
	f := c.f()
	if f == nil {
		return
	}
	if !boolean(f["Response"]) {
		r := &DNS{Meta: c.meta}
		dnsHeader(r, f)
		c.keep(c.e.TransactionID, r)
		return
	}
	r, _ := c.take("dns", c.e.ResponseTo).(*DNS)
	if r == nil {
		r = &DNS{Meta: c.reply()}
	} else {
		r.RTTNs = c.since(r)
	}
	dnsHeader(r, f)
	flags := uint16(num(f["Flags"]))
	r.Answered = true
	r.RCode = uint8(num(f["RCODE"]))
	r.AA, r.RA = flags&0x0400 != 0, flags&0x0080 != 0
	r.TC = boolean(f["Truncated"])
	for _, a := range list(f["Answers"]) {
		r.Answers = append(r.Answers, dnsValue(a))
		r.AnswerTypes = append(r.AnswerTypes, uint16(num(get(a, "Type"))))
		r.TTLs = append(r.TTLs, uint32(num(get(a, "TTL"))))
	}
	c.emit(r)
}

func dnsHeader(r *DNS, f map[string]any) {
	r.TransID = uint16(num(f["ID"]))
	r.Opcode = uint8(num(f["Opcode"]))
	r.RD = uint16(num(f["Flags"]))&0x0100 != 0
	if q := list(f["Questions"]); len(q) > 0 {
		r.Query = str(get(q[0], "Name"))
		r.QType = uint16(num(get(q[0], "Type")))
		r.QClass = uint16(num(get(q[0], "Class")))
	}
}

func dnsValue(rr any) string {
	for _, k := range []string{"Address", "Target", "Exchange", "MNAME", "Text"} {
		if v := str(get(rr, k)); v != "" {
			return v
		}
	}
	return ""
}

// A TLS row opens with the first handshake record and closes with the
// first non-handshake record of the connection, after which nothing of the
// handshake is in cleartext that shark reports. Every record is an event,
// so the session view is read instead of GetFields' deep copy.
func mapTLS(c *msg) {
	f := c.e.Session
	if f == nil {
		return
	}
	r, _ := c.take("tls", 0).(*TLS)
	if typ := num(f["Record Type"]); typ != 22 {
		if r != nil {
			r.Established = r.Version != 0 && typ != 21
			c.emit(r)
		}
		return
	}
	msgs := list(f["Handshake Messages"])
	if r == nil {
		if !slices.ContainsFunc(msgs, func(hm any) bool { t := num(get(hm, "Type")); return t == 1 || t == 2 || t == 11 }) {
			return
		}
		r = &TLS{Meta: c.client()}
	}
	if sni := str(f["SNI"]); sni != "" {
		r.SNI = sni
	}
	for _, hm := range msgs {
		switch num(get(hm, "Type")) {
		case 1:
			if h, err := parseHello(c.e.Raw, 1); err == nil {
				r.ClientVersion, r.ALPN, r.JA3, r.JA4 = h.version, h.alpn, h.JA3(), h.JA4()
			}
		case 2:
			r.Version, r.Cipher = uint16(num(f["Negotiated Version"])), uint16(num(f["Cipher Suite"]))
			if h, err := parseHello(c.e.Raw, 2); err == nil {
				r.JA3S = h.JA3S()
			}
		case 11:
			certs := list(get(hm, "Certificates"))
			if len(certs) == 0 {
				continue
			}
			leaf := certs[0]
			r.ChainLen = uint8(min(len(certs), 255))
			r.Subject, r.Issuer = str(get(leaf, "Subject")), str(get(leaf, "Issuer"))
			r.Serial, r.CertSHA256 = str(get(leaf, "Serial")), str(get(leaf, "SHA256"))
			r.NotBefore, _ = get(leaf, "Not Before").(time.Time)
			r.NotAfter, _ = get(leaf, "Not After").(time.Time)
			r.SAN = strs(get(leaf, "DNS Names"))
		}
	}
	c.keep(0, r)
}

// shark's SSH session view accumulates the negotiation; the row closes once
// the transport turns encrypted.
func mapSSH(c *msg) {
	s := c.e.Session
	if s == nil {
		return
	}
	r, _ := c.take("ssh", 0).(*SSH)
	if r == nil {
		if name := str(s["Packet Name"]); name != "identification" && name != "KEXINIT" {
			return
		}
		r = &SSH{Meta: c.client()}
	}
	if id := str(s["Identification"]); id != "" {
		if c.e.Direction == 0 {
			r.Client = id
		} else {
			r.Server = id
		}
	}
	set := func(dst *string, key string) {
		if v := str(s[key]); v != "" {
			*dst = v
		}
	}
	set(&r.KexAlg, "Kex Algorithm")
	set(&r.HostKeyAlg, "Host Key Algorithm")
	set(&r.CipherC2S, "Encryption C2S")
	set(&r.CipherS2C, "Encryption S2C")
	set(&r.MACC2S, "MAC C2S")
	set(&r.MACS2C, "MAC S2C")
	set(&r.HostKeyFP, "Host Key Fingerprint")
	if boolean(s["Encrypted"]) {
		c.emit(r)
		return
	}
	c.keep(0, r)
}

// SMB1 and SMB2 share shark's semantic projection (Packet Name, Operation,
// Resource, Status Name). SPNEGO-wrapped NTLMSSP also yields an ntlm row.
// The session view mirrors those fields without GetFields' deep copy.
func mapSMB(c *msg) {
	f := c.e.Session
	if f == nil {
		return
	}
	r := &SMB{
		Meta: c.meta, Version: "SMB2",
		Command: str(f["Packet Name"]), Operation: str(f["Operation"]),
		IsResponse: boolean(f["Response"]), Status: str(f["Status Name"]),
		MessageID: num(f["Message ID"]), SessionID: num(f["Session ID"]), TreeID: uint32(num(f["Tree ID"])),
		Resource: str(f["Resource"]), FileName: str(f["File Name"]), FileID: str(f["FileId"]),
	}
	if c.e.Protocol == "smb" {
		r.Version = "SMB1"
	}
	if boolean(f["Compound"]) {
		r.Command = strings.Join(strs(f["Command Names"]), ",")
		r.Operation = strings.Join(strs(f["Compound Operations"]), ",")
	}
	if r.FileName == "" {
		r.FileName = str(f["File Context"])
	}
	c.emit(r)
	if auth, ok := f["Authentication"].(map[string]any); ok {
		mapNTLM(c, c.e.Protocol, auth)
	}
}

func mapNTLM(c *msg, carrier string, auth map[string]any) {
	token, _ := auth["Mechanism Token"].([]byte)
	if mech, ok := auth["Mechanism"].(map[string]any); ok {
		auth = mech
	}
	if str(auth["Protocol"]) != "NTLMSSP" {
		return
	}
	r := &NTLM{
		Meta: c.meta, Carrier: carrier,
		MsgType: str(auth["Message Name"]), Domain: utf16le(auth["Domain Bytes"]),
		TargetName: str(auth["Target Name"]), Challenge: str(auth["Server Challenge"]),
		Flags: uint32(num(auth["Negotiate Flags"])),
	}
	if r.MsgType == "AUTHENTICATE" {
		r.Domain, r.User, r.Workstation = ntlmIdentity(token)
	}
	c.emit(r)
}

// ntlmIdentity reads the domain, user and workstation security buffers of
// an NTLMSSP AUTHENTICATE message, which shark keeps only as token bytes.
func ntlmIdentity(t []byte) (domain, user, host string) {
	if len(t) < 64 || string(t[:8]) != "NTLMSSP\x00" || binary.LittleEndian.Uint32(t[8:]) != 3 {
		return "", "", ""
	}
	unicode := binary.LittleEndian.Uint32(t[60:])&1 != 0
	field := func(at int) string {
		n, off := int(binary.LittleEndian.Uint16(t[at:])), int(binary.LittleEndian.Uint32(t[at+4:]))
		if off+n > len(t) {
			return ""
		}
		if unicode {
			return decodeUTF16(t[off : off+n])
		}
		return string(t[off : off+n])
	}
	return field(28), field(36), field(44)
}

// Kerberos requests and replies pair per connection; shark's semantic
// summary carries the principals.
func mapKerberos(c *msg) {
	meta, _ := c.e.Metadata.(map[string]any)
	s, ok := meta["Semantic Summary"].(map[string]any)
	if !ok {
		return
	}
	name := str(s["Message Name"])
	if strings.HasSuffix(name, "-REQ") {
		c.keep(0, &Kerberos{
			Meta: c.meta, Request: name,
			Client: str(s["Client Principal"]), Realm: str(s["Realm"]), Service: str(s["Server Principal"]),
			ReqETypes: int32s(s["Requested Encryption Types"]),
		})
		return
	}
	r, _ := c.take("kerberos", 0).(*Kerberos)
	if r == nil {
		r = &Kerberos{Meta: c.reply()}
	}
	r.Reply = name
	r.ErrorCode = int32(num(s["Error Code"]))
	r.RepETypes = int32s(s["Observed Encryption Types"])
	if v := str(s["Client Principal"]); v != "" && r.Client == "" {
		r.Client = v
	}
	if r.Realm == "" {
		r.Realm = first(str(s["Realm"]), str(s["Client Realm"]))
	}
	if r.Service == "" {
		r.Service = str(s["Ticket Server"])
	}
	c.emit(r)
}

// LDAP operations pair by message id; search entries are counted on the
// open search.
func mapLDAP(c *msg) {
	s := c.e.Session
	name, id := str(s["Message Name"]), num(s["Message ID"])
	body, _ := get(c.f(), "LDAPMessage", name).(map[string]any)
	switch {
	case name == "UnbindRequest" || name == "AbandonRequest":
		c.emit(&LDAP{Meta: c.meta, MessageID: id, Opcode: name, ResultCode: -1})
	case strings.HasSuffix(name, "Request"):
		r := &LDAP{Meta: c.meta, MessageID: id, Opcode: name, ResultCode: -1, Scope: -1, SASLMech: str(s["SASL Mechanism"])}
		r.Object = first(str(get(body, "Directory Name Encoding", "Directory Name")), str(get(body, "Base Object Encoding", "Base Object")))
		if v, ok := get(body, "Scope Encoding", "Scope").(uint32); ok {
			r.Scope = int8(v)
		}
		c.keep(id, r)
	case name == "SearchResultEntry" || name == "SearchResultReference":
		if r, _ := c.take("ldap", id).(*LDAP); r != nil {
			r.Entries++
			c.keep(id, r)
		}
	case name != "":
		r, _ := c.take("ldap", id).(*LDAP)
		if r == nil {
			r = &LDAP{Meta: c.reply(), MessageID: id, Opcode: name, Scope: -1}
		}
		r.ResultCode = int32(num(get(body, "Result Code Encoding", "Result Code")))
		r.Diagnostic = str(get(body, "Diagnostic Message Encoding", "Diagnostic Message"))
		c.emit(r)
	}
}

// MySQL pairs by shark's per-connection transaction counter: transaction 0
// is the login, then one per command.
func mapMySQL(c *msg) {
	meta, _ := c.e.Metadata.(map[string]any)
	layout := str(meta["Layout Context"])
	if layout == "" {
		return
	}
	id := num(c.e.Session["Transaction ID"])
	pkt := get(c.f(), "Classic Packet")
	r, _ := c.take("mysql", id).(*MySQL)
	switch layout {
	case "greeting":
		c.keep(id, &MySQL{Meta: c.reply(), Command: "login", ServerVersion: str(meta["Server Version"])})
	case "response41", "response320":
		if r == nil {
			r = &MySQL{Meta: c.meta, Command: "login"}
		}
		r.Arg = str(get(pkt, "User Name"))
		c.keep(id, r)
	case "command":
		c.keep(id, &MySQL{Meta: c.meta, Command: str(meta["Command Name"]), Arg: str(get(pkt, "Query Bytes"))})
	case "auth-switch", "auth-response", "auth-more-data":
		if r != nil {
			c.keep(id, r)
		}
	default: // ok / err / result set
		if r == nil {
			r = &MySQL{Meta: c.reply()}
		}
		r.ErrorCode = uint16(num(meta["Error Code"]))
		r.Success = r.ErrorCode == 0 && !strings.HasPrefix(layout, "err")
		r.Rows, r.AffectedRows = num(meta["Row Count"]), num(meta["Affected Rows"])
		c.emit(r)
	}
}

// Shark decodes the PostgreSQL startup, SSL and authentication phases.
func mapPostgreSQL(c *msg) {
	meta, _ := c.e.Metadata.(map[string]any)
	name := str(meta["Message Name"])
	if name == "" {
		name = str(meta["Layout Context"])
	}
	if name == "" {
		return
	}
	r := &PostgreSQL{Meta: c.meta, Message: name, AuthMethod: strings.Join(strs(meta["Mechanisms"]), ",")}
	for _, p := range list(meta["Parameters"]) {
		switch v := str(get(p, "Value")); str(get(p, "Name")) {
		case "user":
			r.User = v
		case "database":
			r.Database = v
		case "application_name":
			r.Application = v
		}
	}
	c.emit(r)
}

// Modbus pairs by transaction id: the first frame is the request.
func mapModbus(c *msg) {
	f := c.f()
	if f == nil {
		return
	}
	id := num(f["Transaction ID"])
	fn := uint8(num(f["Function Code"]))
	if r, _ := c.take("modbus", id).(*Modbus); r != nil {
		r.Answered, r.Exception = true, fn&0x80 != 0
		c.emit(r)
		return
	}
	c.keep(id, &Modbus{Meta: c.meta, TransID: uint16(id), UnitID: uint8(num(f["Unit ID"])), Func: fn})
}

// Shark decodes the DNP3 link layer; application control and function code
// come from the first transport segment when it starts a fragment.
func mapDNP3(c *msg) {
	f := c.f()
	if f == nil {
		return
	}
	r := &DNP3{
		Meta: c.meta, SrcAddr: uint16(num(f["Source"])), DstAddr: uint16(num(f["Destination"])),
		LinkControl: uint8(num(f["Control"])),
	}
	if td, _ := f["Transport Data"].([]byte); len(td) >= 3 && td[0]&0x40 != 0 {
		r.AppControl, r.Func = td[1], td[2]
	}
	c.emit(r)
}

// Shark stops at TPKT; the COTP header and S7 header are read from its
// COTP bytes.
func mapS7Comm(c *msg) {
	f := c.f()
	cotp, _ := f["COTP"].([]byte)
	if len(cotp) < 2 {
		return
	}
	r := &S7Comm{Meta: c.meta, COTPType: cotp[1]}
	if s7 := cotp[min(int(cotp[0])+1, len(cotp)):]; len(s7) >= 10 && s7[0] == 0x32 {
		r.ROSCTR, r.PDURef = s7[1], binary.BigEndian.Uint16(s7[4:])
		param := 10
		if r.ROSCTR == 2 || r.ROSCTR == 3 {
			param = 12
		}
		if len(s7) > param && binary.BigEndian.Uint16(s7[6:]) > 0 {
			r.Func = s7[param]
		}
	}
	c.emit(r)
}

// IEC 104 APCI format comes from the control field; type, cause and common
// address from the ASDU header.
func mapIEC104(c *msg) {
	f := c.f()
	ctl, _ := f["Control"].([]byte)
	if len(ctl) < 1 {
		return
	}
	r := &IEC104{Meta: c.meta, APCI: "I"}
	switch {
	case ctl[0]&1 == 0:
	case ctl[0]&3 == 1:
		r.APCI = "S"
	default:
		r.APCI = "U"
	}
	if asdu, _ := f["ASDU"].([]byte); len(asdu) >= 6 {
		r.TypeID, r.COT, r.CommonAddr = asdu[0], asdu[2]&0x3f, binary.LittleEndian.Uint16(asdu[4:])
	}
	c.emit(r)
}

func first(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func atoi(s string) uint64 {
	var n uint64
	for i := 0; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		n = n*10 + uint64(s[i]-'0')
	}
	return n
}

// utf16le decodes shark's NTLM byte strings, which are UTF-16LE unless the
// OEM code page was negotiated.
func utf16le(v any) string {
	b, _ := v.([]byte)
	if len(b)%2 != 0 || len(b) >= 2 && b[1] != 0 {
		return string(b)
	}
	return decodeUTF16(b)
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
