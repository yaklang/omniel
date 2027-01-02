package intel

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
)

var _ pipeline.EventSink = (*Engine)(nil)

func (g *Engine) Close() error { return nil }

type match struct {
	sink  detect.AlertSink
	event *shark.Event
	flow  *pipeline.FlowRecord
	err   error
}

func (g *Engine) WriteFlow(_ int, f *pipeline.FlowRecord) error {
	m := match{sink: g.sink, flow: f}
	for _, feed := range g.feeds {
		x := feed.current.Load()
		if x == nil || !x.hasIP() {
			continue
		}
		m.ip(x, "src_ip", f.SrcIP)
		m.ip(x, "dst_ip", f.DstIP)
	}
	return m.err
}

func httpPayloadOmitted(e *shark.Event) bool {
	return e.Protocol == "http" && e.Status == "limited" && e.Completeness == "headers" && e.ExpertCode == "HTTPPayloadOmitted"
}

func (g *Engine) WriteEvent(_ int, e *shark.Event) error {
	if e.Status != "decoded" && !httpPayloadOmitted(e) || len(g.feeds) == 1 && g.feeds[0].current.Load() == nil {
		return nil
	}
	m := match{sink: g.sink, event: e}
	switch e.Protocol {
	case "tls", "quic", "dtls":
		for _, f := range g.feeds {
			if x := f.current.Load(); x != nil {
				m.tls(x, e.Session)
			}
		}
	case "dns":
		pipeline.VisitDNS(e, func(fields map[string]any) {
			for _, f := range g.feeds {
				if x := f.current.Load(); x != nil {
					m.dns(x, fields)
				}
			}
		})
	case "http2", "grpc":
		g.requestHeaders(&m, e.Session)
	case "http3":
		for _, frame := range list(e.Session["HTTP3 Frames"]) {
			g.requestHeaders(&m, frame)
		}
	case "http", "ipp":
		g.visitHTTP(&m, e)
	case "doh":
		if e.Session["HTTP Version"] == "2" || e.Session["Header Kind"] == "request" {
			g.requestHeaders(&m, e.Session)
		} else {
			g.visitHTTP(&m, e)
		}
		if dns, ok := e.Session["DNS"].(map[string]any); ok {
			for _, f := range g.feeds {
				if x := f.current.Load(); x != nil {
					m.dns(x, dns)
				}
			}
		}
	}
	return m.err
}

func (g *Engine) visitHTTP(m *match, e *shark.Event) {
	// Visit synchronously. Only the JSON evidence outlives the visit.
	e.VisitFields(func(fields map[string]any) error {
		for _, f := range g.feeds {
			if x := f.current.Load(); x != nil {
				m.http(x, fields)
			}
		}
		return nil
	})
}

func (x *index) hasIP() bool { return x.hosts != nil || x.v4 != nil || x.v6 != nil }

func (m *match) ip(x *index, field, v string) {
	addr, err := netip.ParseAddr(v)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	if e := x.hosts[addr]; e != nil {
		m.emit(e, field, v)
	}
	n := x.v6
	if addr.Is4() {
		n = x.v4
	}
	for n != nil && n.prefix.Contains(addr) {
		if n.head != nil {
			m.emit(n.head, field, v)
		}
		if n.prefix.IsSingleIP() {
			break
		}
		n = n.child[bit(addr.As16(), 128-addr.BitLen()+n.prefix.Bits())]
	}
}

func (m *match) domain(x *index, field, v string) {
	if !x.hasDomains || v == "" {
		return
	}
	m.suffix(x, field, v, domain(v))
}

func (m *match) suffix(x *index, field, v, name string) {
	if len(name) >= len(x.domains) {
		// Stored indicators are at most len(x.domains)-1 bytes; skip leading
		// labels until the remaining suffix fits the length-indexed table.
		_, name, _ = strings.Cut(name[len(name)-len(x.domains):], ".")
	}
	for name != "" {
		if e := x.domains[len(name)][name]; e != nil {
			m.emit(e, field, v)
		}
		_, name, _ = strings.Cut(name, ".")
	}
}

func str(v any) string         { s, _ := v.(string); return s }
func obj(v any) map[string]any { f, _ := v.(map[string]any); return f }

func (m *match) dns(x *index, f map[string]any) {
	if f["Response"] != true {
		questions, _ := f["Questions"].([]map[string]any)
		for _, q := range questions {
			m.domain(x, "query", str(q["Name"]))
		}
	} else if x.hasIP() {
		answers, _ := f["Answers"].([]map[string]any)
		for _, a := range answers {
			if addr := str(a["Address"]); addr != "" {
				m.ip(x, "answer", addr)
			}
		}
	}
}

func list(v any) []map[string]any { l, _ := v.([]map[string]any); return l }

// tls matches the handshake messages of a TLS, QUIC or DTLS event. TLS and
// QUIC describe the hello in the session, DTLS in the message itself.
func (m *match) tls(x *index, s map[string]any) {
	switch m.event.Protocol {
	case "tls":
		for _, msg := range list(s["Handshake Messages"]) {
			m.handshake(x, s, msg)
		}
	case "quic":
		for _, msg := range list(s["TLS Handshakes"]) {
			m.handshake(x, s, msg)
		}
	case "dtls":
		for _, record := range list(s["Records"]) {
			for _, msg := range list(record["Handshakes"]) {
				m.handshake(x, msg, msg)
			}
		}
	}
}

// SNI persists on later records. Use the current handshake message
// to avoid alerting again on every encrypted record.
func (m *match) handshake(x *index, hello, msg map[string]any) {
	switch msg["Type"] {
	case byte(1), 1:
		m.domain(x, "sni", str(hello["SNI"]))
		m.fingerprint(x, "ja3", str(hello["JA3"]))
		m.fingerprint(x, "ja4", str(hello["JA4"]))
	case byte(2), 2:
		m.fingerprint(x, "ja3s", str(hello["JA3S"]))
	case byte(11), 11:
		for _, cert := range list(msg["Certificates"]) {
			m.fingerprint(x, "cert_sha256", str(cert["SHA256"]))
		}
	}
}

func (m *match) fingerprint(x *index, kind, v string) {
	if e := x.hashes[kind][v]; e != nil {
		m.emit(e, kind, v)
	}
}

func hostHeader(headers any) string {
	switch h := headers.(type) {
	case []any:
		for _, v := range h {
			if host := hostLine(str(v)); host != "" {
				return host
			}
		}
	case []string:
		for _, v := range h {
			if host := hostLine(v); host != "" {
				return host
			}
		}
	}
	return ""
}

func hostLine(line string) string {
	k, v, ok := strings.Cut(line, ":")
	if ok && strings.EqualFold(strings.TrimSpace(k), "Host") {
		return strings.TrimSpace(v)
	}
	return ""
}

func (m *match) http(x *index, f map[string]any) {
	if !x.hasDomains && x.urls == nil {
		return
	}
	req := obj(obj(f["Message"])["HTTP Request"])
	var method, host, target string
	if req != nil {
		line := obj(req["FirstLine"])
		method = str(line["Method"])
		host = hostHeader(req["Headers"])
		target = str(line["Path"])
	} else {
		method, host, target = str(f["Method"]), str(f["Host"]), str(f["Request URI"])
	}
	m.request(x, method, "http", host, target)
}

func (g *Engine) requestHeaders(m *match, frame map[string]any) {
	if frame["Header Kind"] != "request" {
		return
	}
	var method, scheme, target string
	headers := list(frame["Headers"])
	for _, h := range headers {
		switch h["Name"] {
		case ":method":
			method = str(h["Value"])
		case ":scheme":
			scheme = strings.ToLower(str(h["Value"]))
		case ":path":
			target = str(h["Value"])
		}
	}
	seen := make(map[string]bool)
	var hosts []string
	for _, h := range headers {
		if h["Name"] != ":authority" && h["Name"] != "host" {
			continue
		}
		host := strings.TrimSpace(str(h["Value"]))
		if key := authority(host, scheme); key != "" && !seen[key] {
			seen[key] = true
			hosts = append(hosts, host)
		}
	}
	var seenDomains map[string]bool
	if target != "" && !strings.HasPrefix(target, "/") {
		seenDomains = make(map[string]bool, len(hosts))
		for _, host := range hosts {
			if name, _, _ := strings.Cut(authority(host, scheme), ":"); name != "" {
				seenDomains[name] = true
			}
		}
	}
	for _, f := range g.feeds {
		if x := f.current.Load(); x != nil && (x.hasDomains || x.urls != nil) {
			if !strings.HasPrefix(target, "/") {
				for _, host := range hosts {
					m.request(x, method, scheme, host, "")
				}
				// An absolute or authority-form target supplies its own host. Match it once.
				m.requestTarget(x, method, target, seenDomains)
				continue
			}
			for _, host := range hosts {
				m.request(x, method, scheme, host, target)
			}
		}
	}
}

func (m *match) request(x *index, method, scheme, host, target string) {
	author := authority(host, scheme)
	var hostName string
	if x.hasDomains && host != "" {
		hostName, _, _ = strings.Cut(author, ":")
		m.suffix(x, "host", host, hostName)
	}
	if target == "" {
		return
	}
	if target[0] != '/' {
		if x.hasDomains {
			if obs, name := targetHost(method, target); name != "" && name != hostName {
				m.suffix(x, "host", obs, name)
			}
		}
		if x.urls == nil {
			return
		}
		if k, ok := absoluteURL(target); ok {
			if e := x.urls[k]; e != nil {
				m.emit(e, "url", k.scheme+"://"+k.host+k.target)
			}
		}
		return
	}
	if x.urls == nil {
		return
	}
	k := urlKey{scheme, author, target}
	if e := x.urls[k]; e != nil {
		m.emit(e, "url", k.scheme+"://"+k.host+k.target)
	}
}

func (m *match) requestTarget(x *index, method, target string, seenDomains map[string]bool) {
	if target == "" {
		return
	}
	if x.hasDomains {
		if obs, name := targetHost(method, target); name != "" && !seenDomains[name] {
			m.suffix(x, "host", obs, name)
		}
	}
	if x.urls == nil {
		return
	}
	if k, ok := absoluteURL(target); ok {
		if e := x.urls[k]; e != nil {
			m.emit(e, "url", k.scheme+"://"+k.host+k.target)
		}
	}
}

var signatureIDs = map[string]uint64{
	"ip": 9200001, "cidr": 9200002, "domain": 9200003, "url": 9200004,
	"ja3": 9200005, "ja4": 9200006, "ja3s": 9200007, "cert_sha256": 9200008,
}

func (m *match) emit(head *entry, field, observed string) {
	now := time.Now()
	for e := head; e != nil && m.err == nil; e = e.next {
		if !e.active(now) {
			continue
		}
		detail, err := json.Marshal(struct {
			Indicator
			Field    string `json:"field"`
			Observed string `json:"observed"`
		}{e.Indicator, field, observed})
		if err != nil {
			m.err = err
			return
		}
		a := &detect.Alert{Source: detect.SourceIntel, Type: detect.TypeAlert, SignatureID: signatureIDs[e.Type],
			Signature: "OMNIEL intel " + e.Type + " match", Category: "Threat intelligence", Severity: detect.SeverityMedium, Detail: string(detail)}
		if f := m.flow; f != nil {
			a.TsNs, a.CommunityID = f.LastSeenNs, f.CommunityID
			a.Transport, a.AppProto, a.Encapsulation = f.Transport, f.ApplicationProtocol, f.Encapsulation()
			a.SrcIP, a.SrcPort, a.DstIP, a.DstPort = f.SrcIP, f.SrcPort, f.DstIP, f.DstPort
		} else {
			ev := m.event
			src, _ := netip.ParseAddrPort(ev.Source)
			dst, _ := netip.ParseAddrPort(ev.Destination)
			a.TsNs, a.Transport, a.AppProto = ev.Timestamp.UnixNano(), ev.Transport, ev.Protocol
			a.CommunityID = pipeline.CommunityID(ev.Transport, src.Addr(), dst.Addr(), src.Port(), dst.Port())
			a.Encapsulation = pipeline.Encapsulation(ev)
			if src.IsValid() {
				a.SrcIP, a.SrcPort = src.Addr().Unmap().String(), src.Port()
			}
			if dst.IsValid() {
				a.DstIP, a.DstPort = dst.Addr().Unmap().String(), dst.Port()
			}
		}
		m.err = m.sink.WriteAlert(a)
	}
}
