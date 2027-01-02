package detect

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/yaklang/omniel/internal/pipeline"
)

// BuiltinRules returns the default metadata rules. IDs stay stable because
// alerts are stored with them.
func BuiltinRules() []Rule {
	return []Rule{
		{ID: 9100001, Signature: "OMNIEL DNS query with overlong name, possible tunnel", Category: "Potential DNS tunnel", Severity: SeverityMedium, Protocols: []string{"dns"}, Event: dnsLongName},
		{ID: 9100002, Signature: "OMNIEL DNS large TXT answer, possible tunnel", Category: "Potential DNS tunnel", Severity: SeverityMedium, Protocols: []string{"dns"}, Event: dnsLargeTXT},
		{ID: 9100003, Signature: "OMNIEL TLS ClientHello on non-standard port", Category: "Suspicious encrypted channel", Severity: SeverityLow, Protocols: []string{"tls"}, Event: tlsOddPort},
		{ID: 9100004, Signature: "OMNIEL SMB executable written to remote share", Category: "Lateral movement", Severity: SeverityMedium, Protocols: []string{"smb2"}, Event: smbExecutableWrite},
		{ID: 9100005, Signature: "OMNIEL SMB PsExec-style service pipe opened", Category: "Lateral movement", Severity: SeverityHigh, Protocols: []string{"smb2"}, Event: smbRemoteExecPipe},
		{ID: 9100006, Signature: "OMNIEL Cleartext credentials", Category: "Credential exposure", Severity: SeverityMedium, Protocols: []string{"ftp", "pop3", "imap", "smtp", "http", "http2", "grpc", "doh"}, Event: cleartextCredentials},
		{ID: 9100007, Signature: "OMNIEL ICS write or control command", Category: "ICS control", Severity: SeverityMedium, Protocols: []string{"modbus", "s7comm", "dnp3"}, Event: icsWrite},
		{ID: 9100008, Signature: "OMNIEL Large upload to external host", Category: "Possible exfiltration", Severity: SeverityLow, Flow: largeUpload},
	}
}

const (
	dnsMaxName     = 100
	dnsMaxLabel    = 50
	dnsMaxTXT      = 200
	uploadMinBytes = 1 << 30
	ephemeralPort  = 32768 // lowest default client port on current systems
	tcpSYN         = 0x02
)

// The DNS rules skip messages too short to qualify before decoding.
func dnsLongName(e *Event) (string, bool) {
	if len(e.Raw) < 12+dnsMaxLabel {
		return "", false
	}
	return e.visitDNS(func(f map[string]any) (string, bool) {
		if f["Response"] != false {
			return "", false
		}
		for _, q := range list(f["Questions"]) {
			name, _ := q["Name"].(string)
			nameLen, maxLabel := dnsQuestionLengths(q, name)
			if nameLen > dnsMaxName || maxLabel > dnsMaxLabel {
				return "query=" + name, true
			}
		}
		return "", false
	})
}

func dnsQuestionLengths(q map[string]any, name string) (nameLen, maxLabel int) {
	if wire, ok := q["Name Wire"].([]byte); ok {
		if n, l, ok := dnsWireLengths(wire); ok {
			return n, l
		}
	}
	return dnsNameLengths(name)
}

// dnsWireLengths returns the unescaped dotted name length and longest label
// length from an expanded RFC 1035 wire-format domain name.
func dnsWireLengths(wire []byte) (nameLen, maxLabel int, ok bool) {
	for at := 0; at < len(wire); {
		l := int(wire[at])
		at++
		if l == 0 {
			return nameLen, maxLabel, at == len(wire)
		}
		if l > 63 || l > len(wire)-at {
			return 0, 0, false
		}
		if nameLen > 0 {
			nameLen++
		}
		nameLen += l
		maxLabel = max(maxLabel, l)
		at += l
	}
	return 0, 0, false
}

// dnsNameLengths returns the unescaped dotted name length and longest label
// length of an RFC 1035 escaped presentation name.
func dnsNameLengths(name string) (nameLen, maxLabel int) {
	label := 0
	for i := 0; i < len(name); {
		switch name[i] {
		case '.':
			maxLabel = max(maxLabel, label)
			label = 0
			nameLen++
			i++
		case '\\':
			if i+3 < len(name) && isASCIIDigit(name[i+1]) && isASCIIDigit(name[i+2]) && isASCIIDigit(name[i+3]) {
				i += 4
			} else if i+1 < len(name) {
				i += 2
			} else {
				i++
			}
			label++
			nameLen++
		default:
			label++
			nameLen++
			i++
		}
	}
	maxLabel = max(maxLabel, label)
	return nameLen, maxLabel
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }

// dnsLargeTXT skips SPF, DKIM and DMARC records.
func dnsLargeTXT(e *Event) (string, bool) {
	if len(e.Raw) < dnsMaxTXT {
		return "", false
	}
	return e.visitDNS(func(f map[string]any) (string, bool) {
		if f["Response"] != true {
			return "", false
		}
		for _, a := range list(f["Answers"]) {
			if t, _ := num(a["Type"]); t != 16 {
				continue
			}
			text := strings.Join(strs(a["Text"]), "")
			if len(text) > dnsMaxTXT && !mailPolicy(text) {
				name, _ := a["Name"].(string)
				return fmt.Sprintf("name=%s txt_bytes=%d", name, len(text)), true
			}
		}
		return "", false
	})
}

// mailPolicy reports whether a TXT record starts with the version tag of
// SPF, DKIM or DMARC.
func mailPolicy(text string) bool {
	tag := text[:max(strings.IndexAny(text, " \t;"), 0)]
	return strings.EqualFold(tag, "v=spf1") || strings.EqualFold(tag, "v=DKIM1") || strings.EqualFold(tag, "v=DMARC1")
}

var tlsPorts = map[uint16]bool{
	443: true, 465: true, 563: true, 636: true, 853: true, 989: true, 990: true, 992: true,
	993: true, 994: true, 995: true, 3269: true, 3389: true, 5061: true, 5223: true,
	5986: true, 8443: true, 8883: true,
}

// tlsOddPort reads the record and handshake type from Raw: a ClientHello
// is a handshake record (22) whose first message has type 1.
func tlsOddPort(e *Event) (string, bool) {
	raw := e.Raw
	port := endpointPort(e.Destination)
	if len(raw) < 6 || raw[0] != 22 || raw[5] != 1 || tlsPorts[port] {
		return "", false
	}
	return e.Visit(func(f map[string]any) (string, bool) {
		sni, _ := f["SNI"].(string)
		return fmt.Sprintf("port=%d sni=%s", port, sni), true
	})
}

var executableExts = []string{".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta"}

// smbWriteAccess names the access rights that allow writing file content.
var smbWriteAccess = []string{"write-data", "append-data", "generic-write", "generic-all"}

func smbExecutableWrite(e *Event) (string, bool) {
	return smbCreate(e, func(name string, f map[string]any) (string, bool) {
		if !slices.ContainsFunc(strs(f["Access Intent"]), func(a string) bool { return slices.Contains(smbWriteAccess, a) }) {
			return "", false
		}
		// Either the file or its NTFS stream may carry the extension.
		for _, part := range strings.Split(strings.ToLower(name), ":") {
			for _, ext := range executableExts {
				if strings.HasSuffix(part, ext) {
					return "file=" + name, true
				}
			}
		}
		return "", false
	})
}

// Control pipes of PsExec, RemCom and CSExec; the binaries can be renamed,
// the pipes rarely are.
var remoteExecPipes = map[string]bool{"psexesvc": true, "remcom_communicaton": true, "csexecsvc": true}

func smbRemoteExecPipe(e *Event) (string, bool) {
	return smbCreate(e, func(name string, _ map[string]any) (string, bool) {
		if !remoteExecPipes[strings.ToLower(name)] {
			return "", false
		}
		return "pipe=" + name, true
	})
}

// smbCreate runs match on SMB2 CREATE requests with the base file name,
// including CREATE commands inside compound PDUs. It checks the SMB2 header in
// Raw (NetBIOS length, then the SMB2 header) before decoding, since SMB2 field
// trees are costly to build.
func smbCreate(e *Event, match func(name string, f map[string]any) (string, bool)) (string, bool) {
	raw := e.Raw
	if len(raw) < 21 || string(raw[4:8]) != "\xfeSMB" || raw[20]&1 != 0 {
		return "", false
	}
	isCreate := raw[16] == 5 && raw[17] == 0
	isCompound := len(raw) >= 28 && (raw[24]|raw[25]|raw[26]|raw[27]) != 0
	if !isCreate && !isCompound {
		return "", false
	}
	check := func(f map[string]any) (string, bool) {
		if cmds := list(f["Commands"]); len(cmds) > 0 {
			for _, cmd := range cmds {
				if detail, ok := smbCreateCommand(cmd, match); ok {
					return detail, true
				}
			}
			return "", false
		}
		return smbCreateCommand(f, match)
	}
	if len(e.Session) > 0 {
		return check(e.Session)
	}
	return e.Visit(check)
}

func smbCreateCommand(f map[string]any, match func(name string, f map[string]any) (string, bool)) (string, bool) {
	if f["Packet Name"] != "CREATE" || f["Response"] != false {
		return "", false
	}
	name, _ := f["File Name"].(string)
	name = name[strings.LastIndexByte(name, '\\')+1:]
	if name == "" {
		return "", false
	}
	return match(name, f)
}

// cleartextCredentials inspects client commands only. The evidence names
// the mechanism and never the secret.
func cleartextCredentials(e *Event) (string, bool) {
	raw := e.Raw
	protocol := e.Protocol
	if protocol == "doh" {
		// Shark relabels HTTP messages of either version that carry DNS.
		switch {
		case e.Session["HTTP Version"] == "2":
			protocol = "http2"
		case bytes.HasPrefix(raw, []byte("HTTP/")): // response
			return "", false
		default:
			protocol = "http"
		}
	}
	switch protocol {
	case "http2", "grpc":
		// Shark decodes the header block into Session. Raw holds HPACK.
		if e.Direction != e.Session["Client Direction"] {
			return "", false
		}
		for _, h := range list(e.Session["Headers"]) {
			name, _ := h["Name"].(string)
			value, _ := h["Value"].(string)
			if basicAuth([]byte(name), []byte(value)) {
				return "http basic auth", true
			}
		}
		return "", false
	case "http":
		head, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
		for _, line := range bytes.Split(head, []byte("\r\n")) {
			name, value, _ := bytes.Cut(line, []byte(":"))
			if basicAuth(name, value) {
				return "http basic auth", true
			}
		}
		return "", false
	}
	// Inspect command session events only; skip message data events.
	if s := e.Session; len(s) > 0 {
		if role, ok := s["Role"].(string); ok && role != "command" {
			return "", false
		}
		if name, _ := s["Packet Name"].(string); name == "DATA Body" || name == "DATA" {
			return "", false
		}
	}
	// Only the first line is split, in place, to avoid copying large payloads.
	line, _, _ := bytes.Cut(raw, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	first, line := cutWord(line)
	second, line := cutWord(line)
	third, _ := cutWord(line)
	switch {
	case len(second) > 0 && bytes.EqualFold(first, []byte("PASS")) && (e.Protocol == "ftp" || e.Protocol == "pop3"):
		return e.Protocol + " PASS", true
	case len(third) > 0 && bytes.EqualFold(second, []byte("LOGIN")) && e.Protocol == "imap":
		return "imap LOGIN", true
	case bytes.EqualFold(first, []byte("AUTH")) && e.Protocol != "imap" && cleartextMechanism(second) != "":
		return e.Protocol + " AUTH " + cleartextMechanism(second), true
	case bytes.EqualFold(second, []byte("AUTHENTICATE")) && e.Protocol == "imap" && cleartextMechanism(third) != "":
		return "imap AUTHENTICATE " + cleartextMechanism(third), true
	}
	return "", false
}

// basicAuth reports whether an HTTP header carries Basic credentials.
func basicAuth(name, value []byte) bool {
	if !bytes.EqualFold(name, []byte("authorization")) && !bytes.EqualFold(name, []byte("proxy-authorization")) {
		return false
	}
	value = bytes.TrimLeft(value, " \t")
	i := bytes.IndexAny(value, " \t")
	return i >= 0 && bytes.EqualFold(value[:i], []byte("basic"))
}

// cutWord returns the first word of line and what follows it. Words are
// separated by spaces and tabs.
func cutWord(line []byte) (word, rest []byte) {
	line = bytes.TrimLeft(line, " \t")
	word = line
	for _, sep := range []byte(" \t") {
		if i := bytes.IndexByte(word, sep); i >= 0 {
			word = word[:i]
		}
	}
	return word, line[len(word):]
}

// cleartextMechanism returns the name of a SASL mechanism that sends the
// password unprotected, or "".
func cleartextMechanism(word []byte) string {
	for _, m := range []string{"PLAIN", "LOGIN"} {
		if bytes.EqualFold(word, []byte(m)) {
			return m
		}
	}
	return ""
}

var (
	modbusWrites = map[int64]string{5: "write coil", 6: "write register", 15: "write coils", 16: "write registers", 22: "mask write register", 23: "read/write registers"}
	s7Controls   = map[int64]string{0x05: "write var", 0x1a: "request download", 0x1b: "download block", 0x1c: "download ended", 0x28: "PI service", 0x29: "PLC stop"}
	dnp3Controls = map[string]string{"WRITE": "write", "FC 3": "select", "FC 4": "operate", "FC 5": "direct operate", "FC 6": "direct operate no ack", "FC 13": "cold restart", "FC 14": "warm restart", "FC 18": "stop application"}
)

func icsWrite(e *Event) (string, bool) {
	// Session has the reassembled application fields. VisitFields alone
	// exposes only the wire envelope for these protocols.
	s := e.Session
	switch e.Protocol {
	case "modbus":
		if len(s) == 0 && endpointPort(e.Destination) == 502 {
			// Shark recognizes FC 22/23 only in the MBAP field tree on
			// established connections. Without Role, keep the port check.
			return e.Visit(func(f map[string]any) (string, bool) {
				fc, _ := num(f["Function Code"])
				if fc != 22 && fc != 23 {
					return "", false
				}
				return modbusWrite(f)
			})
		}
		if s["Role"] == "request" && s["Exception"] != true && !modbusEcho(e, s) {
			return modbusWrite(s)
		}
	case "s7comm":
		kind, _ := num(s["ROSCTR"])
		fn, _ := num(s["Function"])
		if op, ok := s7Controls[fn]; kind == 1 && ok {
			return "s7comm " + op, true
		}
	case "dnp3":
		if len(s) == 0 {
			return e.Visit(dnp3Write)
		}
		return dnp3Write(s)
	}
	return "", false
}

// modbusEcho reports whether a request is the reply to a write whose request
// was not captured. Replies to FC 5, 6 and 22 repeat the request, so shark
// takes the first one for a request. Port 502 on one side only marks the
// server. Otherwise the side seen first is the client, unless the capture
// began with server traffic and the ports show it. Other writes differ from
// their replies.
func modbusEcho(e *Event, s map[string]any) bool {
	if fc, _ := num(s["Function Code"]); fc != 5 && fc != 6 && fc != 22 {
		return false
	}
	src, dst := endpointPort(e.Source), endpointPort(e.Destination)
	if (src == 502) != (dst == 502) {
		return src == 502
	}
	return e.Direction == 1 && (src < ephemeralPort || dst >= ephemeralPort)
}

func modbusWrite(f map[string]any) (string, bool) {
	fc, _ := num(f["Function Code"])
	op, ok := modbusWrites[fc]
	if !ok {
		return "", false
	}
	unit, _ := num(f["Unit ID"])
	detail := fmt.Sprintf("modbus unit=%d fc=%d %s", unit, fc, op)
	if addr, ok := num(f["Address"]); ok {
		detail += fmt.Sprintf(" address=%d", addr)
	}
	if quantity, ok := num(f["Quantity"]); ok {
		detail += fmt.Sprintf(" quantity=%d", quantity)
	}
	return detail, true
}

func dnp3Write(f map[string]any) (string, bool) {
	fn, _ := f["Function"].(string)
	op, ok := dnp3Controls[fn]
	if !ok || f["Role"] != nil && f["Role"] != "request" {
		return "", false
	}
	return "dnp3 " + op, true
}

func largeUpload(f *pipeline.FlowRecord) (string, bool) {
	if max(f.Bytes[0], f.Bytes[1]) < uploadMinBytes {
		return "", false
	}
	src, err1 := netip.ParseAddr(f.SrcIP)
	dst, err2 := netip.ParseAddr(f.DstIP)
	if err1 != nil || err2 != nil || internal(src) == internal(dst) {
		return "", false
	}
	client, server := f.Bytes[0], f.Bytes[1]
	if internal(dst) {
		if !serverFirst(f) {
			return "", false
		}
		client, server = server, client
	}
	if client < uploadMinBytes {
		return "", false
	}
	return fmt.Sprintf("client_bytes=%d server_bytes=%d", client, server), true
}

// serverFirst reports whether the capture began with server traffic, so that
// f has the server as its source: the ports show it, and the other side did
// not answer a SYN.
func serverFirst(f *pipeline.FlowRecord) bool {
	return f.SrcPort < ephemeralPort && f.DstPort >= ephemeralPort && f.TCPFlags[1]&tcpSYN == 0
}

func internal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || !a.IsGlobalUnicast()
}

func list(v any) []map[string]any {
	switch v := v.(type) {
	case []map[string]any:
		return v
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func strs(v any) []string {
	switch v := v.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func num(v any) (int64, bool) {
	switch v := v.(type) {
	case int:
		return int64(v), true
	case int64:
		return v, true
	case uint8:
		return int64(v), true
	case uint16:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint64:
		return int64(v), true
	case float64:
		return int64(v), true
	}
	return 0, false
}

func endpointPort(endpoint string) uint16 {
	ap, _ := netip.ParseAddrPort(endpoint)
	return ap.Port()
}
