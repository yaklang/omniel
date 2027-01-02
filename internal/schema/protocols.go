package schema

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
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
	"cldap":      mapLDAP,
	"quic":       mapQUIC,
	"dhcp":       mapDHCP,
	"mdns":       mapLocalName,
	"llmnr":      mapLocalName,
	"nbns":       mapLocalName,
	"dcerpc":     mapDCERPC,
	"arp":        mapARP,
}

// HTTP requests carry shark's transaction id; responses point back to it.
func mapHTTP(c *msg) { c.visit(func(f map[string]any) { httpMessage(c, get(f, "Message")) }) }

func httpMessage(c *msg, message any) {
	if req, ok := get(message, "HTTP Request").(map[string]any); ok {
		line, h := get(req, "FirstLine"), strs(get(req, "Headers"))
		c.keep(c.e.TransactionID, &HTTP{
			Meta:   c.meta,
			Method: own(get(line, "Method")), URI: own(get(line, "Path")), Version: own(get(line, "Version")),
			Host: header(h, "Host"), UserAgent: header(h, "User-Agent"), Referrer: header(h, "Referer"),
			ReqContentType: header(h, "Content-Type"),
			ReqBodyLen:     bodyLen(get(req, "Body")),
			ForwardedFor:   forwardedFor(h),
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
		r.Version = own(get(line, "Version"))
	}
	r.StatusCode = uint16(atoi(str(get(line, "Status"))))
	r.StatusMsg = own(get(line, "Message"))
	r.RespContentType = header(h, "Content-Type")
	r.Server = header(h, "Server")
	r.Location = header(h, "Location")
	r.RespBodyLen = bodyLen(get(resp, "Body"))
	c.emit(r)
}

// forwardedFor is the address the nearest proxy appended to
// X-Forwarded-For. Earlier entries may come from the client itself.
func forwardedFor(h []string) string {
	last := ""
	for _, l := range h {
		// Exact name: a proxy passes "X-Forwarded-For :" on as some other header.
		if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "X-Forwarded-For") {
			last = v
		}
	}
	last = strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])
	a, err := netip.ParseAddr(last)
	if err != nil {
		if strings.HasSuffix(last, "]") {
			last += ":0"
		}
		p, err := netip.ParseAddrPort(last)
		if err != nil {
			return ""
		}
		a = p.Addr()
	}
	return a.Unmap().WithZone("").String()
}

// bodyLen counts the body bytes; a chunked body has them per chunk.
func bodyLen(body any) uint64 {
	n := len(str(get(body, "Octets")))
	for _, chunk := range list(get(body, "DataChunks")) {
		n += len(str(get(chunk, "Octets")))
	}
	return uint64(n)
}

// A DNS response repeats the question, so it alone can fill a row.
func mapDNS(c *msg) { pipeline.VisitDNS(c.e, func(f map[string]any) { dnsMessage(c, f) }) }

func dnsMessage(c *msg, f map[string]any) {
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
		r.Query = own(get(q[0], "Name"))
		r.QType = uint16(num(get(q[0], "Type")))
		r.QClass = uint16(num(get(q[0], "Class")))
	}
}

// dnsValue is the main value of a record: the property value of CAA, the
// joined character-strings of TXT.
func dnsValue(rr any) string {
	for _, k := range []string{"Address", "Target", "Exchange", "MNAME", "Text", "Value"} {
		if v := own(get(rr, k)); v != "" {
			return v
		}
	}
	return strings.Clone(strings.Join(strs(get(rr, "Text")), ""))
}

// A TLS row opens with the first handshake record and closes with the
// first non-handshake record of the connection, after which nothing of the
// handshake is in cleartext that shark reports. Every record is an event,
// so the session view is read instead of GetFields' deep copy. The
// ClientHello legacy version is the first JA3 field.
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
	if alpn := str(f["ALPN"]); alpn != "" {
		r.ALPN = alpn
	}
	for _, hm := range msgs {
		switch num(get(hm, "Type")) {
		case 1:
			r.JA3, r.JA4 = str(f["JA3"]), str(f["JA4"])
			r.ClientVersion = uint16(atoi(str(f["JA3 String"])))
			r.ALPNOffered = strs(f["Offered ALPN"])
		case 2:
			r.Version, r.Cipher = uint16(num(f["Negotiated Version"])), uint16(num(f["Cipher Suite"]))
			r.JA3S = str(f["JA3S"])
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
	if mech, ok := auth["Mechanism"].(map[string]any); ok {
		auth = mech
	}
	if str(auth["Protocol"]) != "NTLMSSP" {
		return
	}
	c.emit(&NTLM{
		Meta: c.meta, Carrier: carrier, MsgType: str(auth["Message Name"]),
		Domain: str(auth["Domain"]), User: str(auth["User Name"]), Workstation: str(auth["Workstation"]),
		TargetName: str(auth["Target Name"]), Challenge: str(auth["Server Challenge"]),
		Flags: uint32(num(auth["Negotiate Flags"])),
	})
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

// LDAP operations pair by message id; shark counts search entries.
func mapLDAP(c *msg) {
	s := c.e.Session
	name, id := str(s["Message Name"]), num(s["Message ID"])
	switch {
	case name == "UnbindRequest" || name == "AbandonRequest":
		c.emit(&LDAP{Meta: c.meta, MessageID: id, Opcode: name, ResultCode: -1})
	case strings.HasSuffix(name, "Request"):
		r := &LDAP{
			Meta: c.meta, MessageID: id, Opcode: name, ResultCode: -1, Scope: -1,
			SASLMech: str(s["SASL Mechanism"]), Filter: str(s["Filter String"]),
		}
		c.visit(func(f map[string]any) {
			body := get(f, "LDAPMessage", name)
			r.Object = own(first(str(get(body, "Directory Name Encoding", "Directory Name")), str(get(body, "Base Object Encoding", "Base Object"))))
			if v, ok := get(body, "Scope Encoding", "Scope").(uint32); ok {
				r.Scope = int8(v)
			}
		})
		c.keep(id, r)
	case name == "SearchResultEntry" || name == "SearchResultReference":
	case name != "":
		r, _ := c.take("ldap", id).(*LDAP)
		if r == nil {
			r = &LDAP{Meta: c.reply(), MessageID: id, Opcode: name, Scope: -1}
		}
		r.ResultCode = int32(num(s["Result Code"]))
		r.Entries = uint32(num(s["Entries Returned"]))
		c.visit(func(f map[string]any) {
			r.Diagnostic = own(get(f, "LDAPMessage", name, "Diagnostic Message Encoding", "Diagnostic Message"))
		})
		c.emit(r)
	}
}

// mysqlPreparedKeyBit separates prepared-statement TransactionIDs from classic
// MySQL's per-connection Transaction ID counter in Mapper.open.
const mysqlPreparedKeyBit = uint64(1) << 63

// MySQL pairs by shark's per-connection transaction counter: transaction 0
// is the login, then one per command. Binary prepared statements carry their
// decoded fields in Session with Profile "prepared" and pair by TransactionID.
func mapMySQL(c *msg) {
	if str(c.e.Session["Profile"]) == "prepared" {
		mapMySQLPrepared(c)
		return
	}
	meta, _ := c.e.Metadata.(map[string]any)
	layout := str(meta["Layout Context"])
	if layout == "" {
		return
	}
	id := num(c.e.Session["Transaction ID"])
	pkt := func(key string) (v string) {
		c.visit(func(f map[string]any) { v = own(get(f, "Classic Packet", key)) })
		return v
	}
	r, _ := c.take("mysql", id).(*MySQL)
	switch layout {
	case "greeting":
		c.keep(id, &MySQL{Meta: c.reply(), Command: "login", ServerVersion: str(meta["Server Version"])})
	case "response41", "mariadb-response41", "response320":
		if r == nil {
			r = &MySQL{Meta: c.meta, Command: "login"}
		}
		r.Arg = pkt("User Name")
		c.keep(id, r)
	case "command":
		c.keep(id, &MySQL{Meta: c.meta, Command: str(meta["Command Name"]), Arg: pkt("Query Bytes")})
	case "auth-switch", "auth-response", "auth-more":
		if r != nil {
			c.keep(id, r)
		}
	case "ssl-request", "mariadb-ssl-request": // the rest of the login is encrypted
		if r == nil {
			r = &MySQL{Meta: c.meta, Command: "login"}
		}
		c.emit(r)
	default: // ok / err / result set
		if r == nil {
			r = &MySQL{Meta: c.reply()}
		}
		r.ErrorCode = uint16(num(meta["Error Code"]))
		r.Success = r.ErrorCode == 0 && !strings.HasPrefix(layout, "err")
		if !r.Success {
			r.ErrorMsg = pkt("Error Message")
		}
		r.Rows, r.AffectedRows = num(meta["Row Count"]), num(meta["Affected Rows"])
		c.emit(r)
	}
}

func mapMySQLPrepared(c *msg) {
	s := c.e.Session
	id := c.e.TransactionID
	if id == 0 {
		id = c.e.ResponseTo
	}
	id |= mysqlPreparedKeyBit
	if cmd := str(s["Command"]); cmd != "" {
		arg := str(s["SQL"])
		if arg == "" {
			if v, ok := s["Statement ID"]; ok {
				arg = strconv.FormatUint(num(v), 10)
			}
		}
		r := &MySQL{Meta: c.meta, Command: cmd, Arg: arg}
		if v, ok := s["Response Expected"]; ok && !boolean(v) || str(s["Next Phase"]) == "command" {
			c.emit(r)
			return
		}
		c.keep(id, r)
		return
	}
	r, _ := c.take("mysql", id).(*MySQL)
	// When CLIENT_DEPRECATE_EOF is negotiated and a prepared statement has
	// parameters but no result columns, shark ends the response with
	// Next Phase == "command" without setting Response Complete.
	complete := boolean(s["Response Complete"]) || str(s["Next Phase"]) == "command"
	if !complete {
		if r != nil {
			updateMySQLPreparedCounts(r, s, c.e.Raw)
			c.keep(id, r)
		}
		return
	}
	if r == nil {
		r = &MySQL{Meta: c.reply()}
		if v, ok := s["Statement ID"]; ok {
			r.Arg = strconv.FormatUint(num(v), 10)
		}
	}
	_, failed := s["Error Code"]
	r.ErrorCode = uint16(num(s["Error Code"]))
	r.Success = !failed && r.ErrorCode == 0
	if !r.Success {
		r.ErrorMsg = mysqlPreparedErrorMsg(s, c.e.Raw, r.ErrorCode)
	}
	updateMySQLPreparedCounts(r, s, c.e.Raw)
	c.emit(r)
}

func updateMySQLPreparedCounts(r *MySQL, s map[string]any, raw []byte) {
	if v, ok := s["Rows Observed"]; ok {
		r.Rows = num(v)
	} else if _, ok := s["Values"]; ok {
		r.Rows++
	}
	if n, ok := mysqlPreparedAffectedRows(s, raw); ok {
		r.AffectedRows += n
	}
}

func mysqlPacketBody(raw []byte) ([]byte, bool) {
	if len(raw) < 5 {
		return nil, false
	}
	n := int(raw[0]) | int(raw[1])<<8 | int(raw[2])<<16
	if n <= 0 || 4+n != len(raw) {
		return nil, false
	}
	return raw[4:], true
}

func mysqlLenEncInt(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	var n int
	switch b[0] {
	case 0xfc:
		n = 2
	case 0xfd:
		n = 3
	case 0xfe:
		n = 8
	case 0xfb, 0xff:
		return 0, 0, false
	default:
		return uint64(b[0]), 1, true
	}
	if len(b) < 1+n {
		return 0, 0, false
	}
	var v uint64
	for i := 0; i < n; i++ {
		v |= uint64(b[1+i]) << (8 * i)
	}
	return v, 1 + n, true
}

func mysqlPreparedAffectedRows(s map[string]any, raw []byte) (uint64, bool) {
	if v, ok := s["Affected Rows"]; ok {
		return num(v), true
	}
	// Only OK packets from result/reset stages carry affected_rows; checking
	// Status Flags and Prepared Stage avoids misreading PREPARE_OK or binary
	// rows, which also start with 0x00.
	statusVal, hasStatus := s["Status Flags"]
	if !hasStatus {
		return 0, false
	}
	stage := str(s["Prepared Stage"])
	if stage != "" && stage != "result" && stage != "reset" {
		return 0, false
	}
	b, ok := mysqlPacketBody(raw)
	if !ok || b[0] != 0x00 {
		return 0, false
	}
	affected, u, ok := mysqlLenEncInt(b[1:])
	if !ok {
		return 0, false
	}
	_, v, ok := mysqlLenEncInt(b[1+u:])
	if !ok || len(b) < 1+u+v+4 {
		return 0, false
	}
	if binary.LittleEndian.Uint16(b[1+u+v:]) != uint16(num(statusVal)) {
		return 0, false
	}
	return affected, true
}

func mysqlPreparedErrorMsg(s map[string]any, raw []byte, code uint16) string {
	if msg := str(s["Error Message"]); msg != "" {
		return msg
	}
	b, ok := mysqlPacketBody(raw)
	if !ok || b[0] != 0xff || len(b) < 3 {
		return ""
	}
	if binary.LittleEndian.Uint16(b[1:3]) != code {
		return ""
	}
	if len(b) >= 4 && b[3] == '#' {
		if len(b) < 9 {
			return ""
		}
		return string(b[9:])
	}
	return string(b[3:])
}

// A PostgreSQL row is one cycle of shark's (TransactionID): the startup
// or one query, from its first frontend message to ReadyForQuery, an
// error or the SSL answer. Query and Parse carry the SQL, Parse and Bind
// the prepared statement name that links a Bind cycle to the SQL; result
// rows are not stored, only the counts of the command tags.
func mapPostgreSQL(c *msg) {
	meta, _ := c.e.Metadata.(map[string]any)
	name := first(str(meta["Message Name"]), str(meta["Layout Context"]))
	if name == "" {
		return
	}
	id, layout := c.e.TransactionID, str(meta["Layout Context"])
	backend := layout == "backend" || layout == "ssl-response"
	if backend && !pgBackendKept[name] {
		return // DataRow and the like: nothing to keep
	}
	r, _ := c.take("postgresql", id).(*PostgreSQL)
	if !backend {
		if r == nil && name == "Terminate" {
			return
		}
		if r == nil {
			r = &PostgreSQL{Meta: c.meta, Message: name}
		}
		if (name == "Query" || name == "Parse") && r.Query == "" {
			c.visit(func(f map[string]any) { r.Query = own(get(f, "Message", "Query Bytes")) })
		}
		if v := str(c.e.Session["Statement"]); v != "" && (name == "Parse" || name == "Bind") {
			r.Statement = v
		}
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
		c.keep(id, r)
		return
	}
	if r == nil {
		if name != "CommandComplete" && name != "ErrorResponse" {
			return
		}
		r = &PostgreSQL{Meta: c.reply()}
	}
	switch name {
	case "Authentication":
		if m := strs(meta["Mechanisms"]); len(m) > 0 {
			r.AuthMethod = strings.Join(m, ",")
		}
	case "CommandComplete":
		r.Command = str(meta["Command Tag"])
		r.Rows += tagRows(r.Command)
	case "ErrorResponse":
		for _, f := range list(meta["Message Fields"]) {
			switch num(get(f, "Code")) {
			case 'C':
				r.ErrorCode = str(get(f, "Value"))
			case 'M':
				r.ErrorMsg = str(get(f, "Value"))
			}
		}
	}
	if name == "ReadyForQuery" || name == "ErrorResponse" || layout == "ssl-response" {
		c.emit(r)
		return
	}
	c.keep(id, r)
}

// pgBackendKept are the backend messages a PostgreSQL row takes values or
// its end from.
var pgBackendKept = map[string]bool{"Authentication": true, "CommandComplete": true, "ErrorResponse": true, "ReadyForQuery": true, "ssl-response": true}

// tagRows is the row count ending a command tag ("INSERT 0 5", "SELECT 3").
func tagRows(tag string) uint64 {
	i := strings.LastIndexByte(tag, ' ')
	if i < 0 {
		return 0
	}
	return atoi(tag[i+1:])
}

// Modbus pairs by transaction id; shark tells requests from responses.
func mapModbus(c *msg) {
	s := c.e.Session
	if s == nil {
		return
	}
	id, fn := num(s["Transaction ID"]), uint8(num(s["Function Code"]))
	if str(s["Role"]) != "response" {
		c.keep(id, &Modbus{
			Meta: c.meta, TransID: uint16(id), UnitID: uint8(num(s["Unit ID"])), Func: fn,
			Address: uint16(num(s["Address"])), Quantity: uint16(num(s["Quantity"])),
		})
		return
	}
	r, _ := c.take("modbus", id).(*Modbus)
	if r == nil {
		r = &Modbus{Meta: c.reply(), TransID: uint16(id), UnitID: uint8(num(s["Unit ID"])), Func: fn &^ 0x80}
	}
	r.Answered, r.Exception = true, boolean(s["Exception"])
	r.ExceptionCode = uint8(num(s["Exception Code"]))
	c.emit(r)
}

func mapDNP3(c *msg) {
	s := c.e.Session
	if s == nil {
		return
	}
	c.emit(&DNP3{
		Meta: c.meta, SrcAddr: uint16(num(s["Source"])), DstAddr: uint16(num(s["Destination"])),
		LinkControl: uint8(num(s["Control"])), AppControl: uint8(num(s["Application Control"])),
		Function: str(s["Function"]), Role: str(s["Role"]), InReplyTo: str(s["In Reply To"]),
		IIN1: uint8(num(s["IIN1"])), IIN2: uint8(num(s["IIN2"])),
	})
}

func mapS7Comm(c *msg) {
	s := c.e.Session
	if s == nil {
		return
	}
	c.emit(&S7Comm{
		Meta: c.meta, COTPType: uint8(num(s["COTP Type"])), ROSCTR: uint8(num(s["ROSCTR"])),
		Func: uint8(num(s["Function"])), PDURef: uint16(num(s["PDU Reference"])),
		ErrorClass: uint8(num(s["Error Class"])), ErrorCode: uint8(num(s["Error Code"])),
	})
}

func mapIEC104(c *msg) {
	s := c.e.Session
	format := str(s["Format"])
	if format == "" {
		return
	}
	c.emit(&IEC104{
		Meta: c.meta, APCI: format, TypeID: uint8(num(s["TypeID"])), COT: uint8(num(s["COT"])),
		CommonAddr: uint16(num(get(s, "ASDU", "Common Address"))),
	})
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
