// Package platform connects Omniel to OpenXDR.
package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/yaklang/omniel/internal/api"
)

type object = map[string]any

// The standalone forwarder hashes an ASCII JSON array, with spaces after
// commas for alert IDs only. Keep IDs stable across upgrades and retries.
func digest(sep string, values ...any) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, v := range values {
		if i > 0 {
			b.WriteString(sep)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
		for _, r := range string(raw) {
			if r == 127 {
				b.WriteString(`\u007f`)
				continue
			}
			if r < 127 {
				b.WriteRune(r)
				continue
			}
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, "\\u%04x", u)
			}
		}
	}
	b.WriteByte(']')
	h := sha256.Sum256([]byte(b.String()))
	return fmt.Sprintf("%x", h[:16])
}

func identity(a api.Alert) string {
	var detail any
	if a.Detail != "" {
		detail = a.Detail
	}
	return "omniel:" + digest(", ", a.TimestampNs, a.CommunityID, a.Source, a.Type, a.SignatureID, a.Signature, a.Transport, a.SrcIP, a.SrcPort, a.DstIP, a.DstPort, detail)
}

var controls = regexp.MustCompile("[\x00-\x1f\x7f-\u009f]+")
var letters = regexp.MustCompile("^[A-Za-z]+$")
var siteName = regexp.MustCompile("^[a-zA-Z0-9.:_\\[\\]-]{1,253}$")

// A rule may include a short diagnostic. Never copy arbitrary packet text,
// structured intel evidence (including observed URLs), or request headers.
var diagnostic = regexp.MustCompile("^(pipe|file|query|port|name|client_bytes)=[a-zA-Z0-9_.:$-]{1,253}( (sni|txt_bytes|server_bytes)=[a-zA-Z0-9_.:-]{1,253})?$|^http basic auth$")

func printable(s string) string { return strings.TrimSpace(controls.ReplaceAllString(s, " ")) }
func ruleID(a api.Alert) string {
	name := strconv.FormatUint(a.SignatureID, 10)
	if a.SignatureID == 0 {
		name = printable(a.Signature)
	}
	s := a.Source + ":" + name
	if len(s) > 256 {
		s = strings.ToValidUTF8(s[:256], "")
	}
	return s
}

func conversation(a api.Alert) string {
	p := a.DstPort
	if a.SrcPort < 32768 && a.DstPort >= 32768 {
		p = a.SrcPort
	}
	return digest(",", ruleID(a), min(a.SrcIP, a.DstIP), max(a.SrcIP, a.DstIP), a.Transport, p)
}

func level(a api.Alert, c config) (int, bool) {
	n := 2
	switch a.SeverityNum {
	case 0, 1:
		n = 4
	case 2:
		n = 3
	}
	choice := c.Rules[ruleID(a)]
	var hit struct {
		Feed, Source string
		Tags         []any
	}
	if a.Source == "intel" && json.Unmarshal([]byte(a.Detail), &hit) == nil && hit.Feed == feedName {
		origin, ok := strings.CutPrefix(hit.Source, "openxdr:")
		if ok && origin == "blocked" {
			return n, false
		}
		if ok && (origin == "manual" || origin == "confirmed") && choice == "" {
			for k := 5; k > 0; k-- {
				for _, tag := range hit.Tags {
					if tag == "severity:"+strconv.Itoa(k) {
						return k, true
					}
				}
			}
			return n, true
		}
	}
	if choice == "evidence" || choice == "ignore" {
		return n, false
	}
	if v, err := strconv.Atoi(choice); err == nil && v >= 1 && v <= 5 {
		return v, true
	}
	return n, a.Type == "alert" && n >= c.Least
}

// public classifies traffic evidence. A private platform can still receive it.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}
var globalV6 = netip.MustParsePrefix("2000::/3")

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" || a.Is6() && !globalV6.Contains(a) {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func ip(s string) netip.Addr { a, _ := netip.ParseAddr(s); return a.Unmap() }
func endpoint(addr netip.Addr, port uint16, transport string) object {
	o := object{"ip": addr.String()}
	switch transport {
	case "tcp", "udp", "sctp":
		o["port"] = port
	}
	return o
}

type connection struct {
	logs  []api.ProtocolLog
	flows []api.Flow
}
type lookupKey struct {
	community string
	bucket    int64
}
type round struct {
	store         api.Store
	cache         map[lookupKey]connection
	warning       string
	directionTime time.Duration
	forwardedTime time.Duration
	limited       bool
	incomplete    bool
}

// forwardedShare bounds lookups for forwarded requests on their own, so they never use the time of public ones.
const forwardedShare = roundTimeout / 5

func (r *round) connection(ctx context.Context, a api.Alert) connection {
	const around = int64(10 * time.Minute)
	key := lookupKey{a.CommunityID, a.TimestampNs / around}
	if v, ok := r.cache[key]; ok {
		return v
	}
	if key.community == "" {
		return connection{}
	}
	spent, share := &r.directionTime, roundTimeout/2
	if forwarded(a).IsValid() {
		spent, share = &r.forwardedTime, forwardedShare
	}
	remaining := share - *spent
	if remaining <= 0 {
		r.limited = true
		return connection{}
	}
	began := time.Now()
	ctx, cancel := context.WithTimeout(ctx, min(remaining, 5*time.Second))
	defer func() {
		*spent += time.Since(began)
		if ctx.Err() == context.DeadlineExceeded && *spent >= share {
			r.limited = true
		}
		cancel()
	}()
	// Bound retained evidence independently of the lookup budget.
	if len(r.cache) >= 200 {
		clear(r.cache)
	}
	start, end := a.TimestampNs-around, a.TimestampNs+around
	logs, err := r.store.QueryProtocols(ctx, api.ProtocolFilter{CommunityID: a.CommunityID, StartNs: start, EndNs: end, Page: 1, PageSize: 200})
	var c connection
	if err == nil && logs.Total <= len(logs.Items) {
		flows, e := r.store.QueryFlows(ctx, api.FlowFilter{CommunityID: a.CommunityID, StartNs: start, EndNs: end, Page: 1, PageSize: 200})
		if e == nil && flows.Total <= len(flows.Items) {
			// Only retain direction evidence in the per-round cache.
			c.flows = flows.Items
			for _, v := range logs.Items {
				fields := object{}
				for _, k := range []string{"status_code", "ja3s", "client", "server", "host", "sni", "method"} {
					if val, ok := v.Fields[k]; ok {
						fields[k] = val
					}
				}
				v.Fields = fields
				v.Summary = ""
				c.logs = append(c.logs, v)
			}
		} else {
			r.incomplete = true
		}
	} else {
		r.incomplete = true
	}
	r.cache[key] = c
	return c
}

// clockSkew is how far the engine may date an alert before the end of its request.
const clockSkew = 10 * time.Millisecond

// opened reports whether the source of the alert opened an answered connection, the site it asked for and the reply.
func (c connection) opened(a api.Alert) (bool, string, string) {
	answered := false
	same := func(addr string, port uint16, probe string) bool {
		return ip(addr) == ip(a.SrcIP) && port == a.SrcPort && probe == a.Probe
	}
	for _, f := range c.flows {
		if !same(f.SrcIP, f.SrcPort, f.Probe) {
			return false, "", ""
		}
		answered = answered || f.TCPFlagsS2C&0x1a == 0x1a
	}
	// A connection may carry requests for several sites. The alert is about the last one sent before it.
	until := a.TimestampNs + int64(clockSkew)
	sort.SliceStable(c.logs, func(i, j int) bool {
		x, y := c.logs[i].TimestampNs, c.logs[j].TimestampNs
		if x > until && y > until {
			return x < y
		}
		return y > until || x <= until && x > y
	})
	var host, outcome string
	guess, unclear := false, false // the site comes from later requests, and they disagree
	for _, l := range c.logs {
		if !same(l.SrcIP, l.SrcPort, l.Probe) {
			return false, "", ""
		}
		fields := l.Fields
		status, _ := number(fields["status_code"])
		var name string
		switch l.Protocol {
		case "http":
			answered = answered || status > 0
			name = str(fields["host"])
		case "tls":
			answered = answered || str(fields["ja3s"]) != ""
			name = str(fields["sni"])
		case "ssh":
			answered = answered || (str(fields["client"]) != "" && str(fields["server"]) != "")
		}
		if !siteName.MatchString(printable(name)) {
			continue
		}
		if guess && printable(name) != host {
			unclear = true
		}
		if host == "" {
			host, guess = printable(name), l.TimestampNs > until
			if method := str(fields["method"]); l.Protocol == "http" && status > 0 && letters.MatchString(method) {
				outcome = fmt.Sprintf("%s answered %d", method, status)
			}
		}
	}
	if !answered {
		return false, "", ""
	}
	if unclear {
		return true, "", ""
	}
	return true, host, outcome
}

// forwarded is the client an internal proxy names for a request to an internal server, or the zero address.
func forwarded(a api.Alert) netip.Addr {
	src, dst, client := ip(a.SrcIP), ip(a.DstIP), ip(a.XFF)
	if !src.IsValid() || !dst.IsValid() || public(src) || public(dst) || client == src {
		return netip.Addr{}
	}
	return client
}

func (r *round) finding(ctx context.Context, a api.Alert, uid string, n int, raised bool) object {
	rule := ruleID(a)
	title := printable(a.Signature)
	if title == "" {
		title = rule
	}
	analytic := object{"uid": rule, "type_id": 1}
	put(analytic, "name", strings.ReplaceAll(a.Signature, "\x00", "\\x00"))
	conn := object{"protocol_name": a.Transport, "direction_id": 0}
	put(conn, "community_uid", a.CommunityID)
	evidence := object{"connection_info": conn}
	src, dst := ip(a.SrcIP), ip(a.DstIP)
	if src.IsValid() && !src.IsUnspecified() {
		evidence["src_endpoint"] = endpoint(src, a.SrcPort, a.Transport)
	}
	if dst.IsValid() && !dst.IsUnspecified() {
		evidence["dst_endpoint"] = endpoint(dst, a.DstPort, a.Transport)
	}
	outcome := ""
	if src.IsValid() && dst.IsValid() && !public(dst) {
		request := object{}
		client := forwarded(a)
		proxied := client.IsValid()
		if proxied {
			request["x_forwarded_for"] = []string{client.String()}
		}
		if raised && a.Type == "alert" && a.Transport == "tcp" && (public(src) || proxied) {
			if ok, host, result := r.connection(ctx, a).opened(a); ok {
				// Lateral still says who opened the connection: the proxy, for the client it names.
				conn["direction_id"] = 1
				if proxied {
					conn["direction_id"] = 3
				}
				outcome = result
				if host != "" {
					request["url"] = object{"hostname": host}
				}
			}
		}
		if len(request) > 0 {
			evidence["http_request"] = request
		}
	}
	event := object{
		"metadata":  object{"uid": uid, "version": "1.10.0", "product": object{"name": "Omniel", "vendor_name": "Yaklang"}, "log_name": a.Source},
		"class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401, "severity_id": n, "time": a.TimestampNs / 1e6, "is_alert": raised,
		"finding_info": object{"uid": uid, "title": title, "analytic": analytic}, "evidences": []object{evidence},
	}
	var parts []string
	for _, s := range []string{a.Category, a.AppProto, a.Action, outcome} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if a.Source == "rule" && diagnostic.MatchString(a.Detail) {
		parts = append(parts, a.Detail)
	}
	put(event, "message", strings.Join(parts, " | "))
	return event
}
