package schema

import (
	"context"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/shark"
)

// TLS fingerprints below were cross-checked with Suricata's ja3, ja3s and
// ja4 output on the same traffic.

func collect() (*Mapper, *[]Row) {
	var rows []Row
	return NewMapper(func(r Row) { rows = append(rows, r) }), &rows
}

func TestTLSHandshakeFromCapture(t *testing.T) {
	f, err := os.Open("testdata/tls13-sni.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, rows := collect()
	if _, err := shark.Analyze(context.Background(), f, func(e *shark.Event) error { m.Event(e); return nil }); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if len(*rows) != 1 {
		t.Fatalf("got %d rows, want one handshake", len(*rows))
	}
	r := (*rows)[0].(*TLS)
	want := TLS{
		Meta: r.Meta, ClientVersion: 0x0303, Version: 0x0304, Cipher: 0x1302, SNI: "omniel.test",
		ALPNOffered: []string{"h2", "http/1.1"},
		JA3:         "0149f47eabf9a20d0893e2a44e5a6323", JA3S: "15af977ce25de452b96affa2addb1036",
		JA4: "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6", Established: true,
	}
	if !reflect.DeepEqual(*r, want) {
		t.Fatalf("got %+v", r)
	}
	if r.CommunityID != "1:Sn7PCqJ+A7jFwVox49YIJjZDaZ8=" || r.SrcPort != 59262 || r.DstPort != 18443 {
		t.Fatalf("meta %+v", r.Meta)
	}
}

var t0 = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

func event(proto, src, dst string, at time.Duration, fields map[string]any) *shark.Event {
	return &shark.Event{Protocol: proto, Status: "decoded", Transport: "tcp", Source: src, Destination: dst, Timestamp: t0.Add(at), Fields: fields}
}

func TestHTTPPairsRequestAndResponse(t *testing.T) {
	m, rows := collect()
	req := event("http", "10.0.0.1:40000", "10.0.0.2:80", 0, map[string]any{"Message": map[string]any{"HTTP Request": map[string]any{
		"FirstLine": map[string]any{"Method": "POST", "Path": "/login", "Version": "HTTP/1.1"},
		"Headers":   []any{"Host: example.test", "User-Agent: curl/8", "Content-Type: text/plain", "X-Forwarded-For: 203.0.113.7", ""},
		"Body":      map[string]any{"Octets": "hello"},
	}}})
	req.TransactionID = 7
	resp := event("http", "10.0.0.2:80", "10.0.0.1:40000", 30*time.Millisecond, map[string]any{"Message": map[string]any{"HTTP Response": map[string]any{
		"FirstLine": map[string]any{"Status": "302", "Message": "Found", "Version": "HTTP/1.1"},
		"Headers":   []any{"Location: /home", "Server: nginx", ""},
	}}})
	resp.TransactionID, resp.ResponseTo, resp.Direction = 7, 7, 1
	m.Event(req)
	if len(*rows) != 0 {
		t.Fatal("request emitted before its response")
	}
	m.Event(resp)
	if len(*rows) != 1 {
		t.Fatalf("got %d rows", len(*rows))
	}
	r := (*rows)[0].(*HTTP)
	if r.Method != "POST" || r.Host != "example.test" || r.URI != "/login" || r.ReqBodyLen != 5 ||
		r.StatusCode != 302 || r.Location != "/home" || r.ForwardedFor != "203.0.113.7" || r.Server != "nginx" ||
		r.LatencyNs != int64(30*time.Millisecond) || r.SrcPort != 40000 || !r.TS.Equal(t0) {
		t.Fatalf("got %+v", r)
	}
}

// Only the entry of the nearest proxy counts: a client can send its own.
func TestForwardedFor(t *testing.T) {
	for want, headers := range map[string][][]string{
		"203.0.113.7": {
			{"X-Forwarded-For: 203.0.113.7"}, {"x-forwarded-for:198.51.100.1, 203.0.113.7 "}, {"X-Forwarded-For: 203.0.113.7:4711"},
			{"X-Forwarded-For: 198.51.100.1", "X-Forwarded-For: 203.0.113.7"}, {"X-Forwarded-For: ::ffff:203.0.113.7"},
		},
		"2001:db8::7": {{"X-Forwarded-For: 2001:DB8::7"}, {"X-Forwarded-For: [2001:db8::7]:4711"}, {"X-Forwarded-For: [2001:db8::7]"}},
		"":            {nil, {"Host: example.test"}, {"X-Forwarded-For: "}, {"X-Forwarded-For: 203.0.113.7, unknown"}, {"X-Forwarded-For: 203.0.113.7,"}, {"X-Forwarded-For : 203.0.113.7"}, {"X-Forwarded-For: [203.0.113.7]"}, {"X-Forwarded-For: [[2001:db8::7]"}},
	} {
		for _, h := range headers {
			if got := forwardedFor(h); got != want {
				t.Errorf("%q: got %q, want %q", h, got, want)
			}
		}
	}
}

func TestDNSResponseWithoutQueryKeepsClientAsSource(t *testing.T) {
	m, rows := collect()
	resp := event("dns", "8.8.8.8:53", "10.0.0.1:5353", 0, map[string]any{
		"Response": true, "ID": uint16(9), "Flags": uint16(0x8180), "RCODE": uint16(0),
		"Questions": []map[string]any{{"Name": "example.test", "Type": uint16(1), "Class": uint16(1)}},
		"Answers":   []map[string]any{{"Type": uint16(5), "TTL": uint32(60), "Target": "a.example.test"}, {"Type": uint16(1), "TTL": uint32(30), "Address": "192.0.2.1"}},
	})
	resp.Transport, resp.ResponseTo = "udp", 3
	m.Event(resp)
	r := (*rows)[0].(*DNS)
	if r.Query != "example.test" || !r.RD || !r.RA || len(r.Answers) != 2 || r.Answers[1] != "192.0.2.1" ||
		r.AnswerTypes[0] != 5 || r.SrcPort != 5353 || r.DstIP.String() != "8.8.8.8" {
		t.Fatalf("got %+v", r)
	}
}

func TestOpenRowsExpireAndOverflow(t *testing.T) {
	m, rows := collect()
	m.MaxOpen = 2
	query := func(port int, at time.Duration) *shark.Event {
		e := event("dns", "10.0.0.1:"+strconv.Itoa(port), "10.0.0.53:53", at, map[string]any{"ID": uint16(port), "Questions": []any{}})
		e.Transport, e.TransactionID = "udp", 1
		return e
	}
	m.Event(query(1000, 0))
	m.Event(query(1001, 0))
	m.Event(query(1002, 0)) // open set full
	if len(*rows) != 1 || m.Overflow != 1 {
		t.Fatalf("rows %d overflow %d", len(*rows), m.Overflow)
	}
	m.Event(&shark.Event{Protocol: "arp"})
	if m.Unmapped != 1 {
		t.Fatalf("unmapped %d", m.Unmapped)
	}
	m.Expire(t0.Add(m.Timeout + time.Second))
	if len(*rows) != 3 {
		t.Fatalf("rows %d after expiry", len(*rows))
	}
	for _, r := range *rows {
		if r.(*DNS).Answered {
			t.Fatal("unanswered query marked answered")
		}
	}
}

func TestOpenRowsByteBudget(t *testing.T) {
	m, rows := collect()
	ua := "User-Agent: " + strings.Repeat("a", 24<<10)
	httpReq := func(txID uint64, at time.Duration) *shark.Event {
		e := event("http", "10.0.0.1:40000", "10.0.0.2:80", at, map[string]any{"Message": map[string]any{"HTTP Request": map[string]any{
			"FirstLine": map[string]any{"Method": "GET", "Path": "/", "Version": "HTTP/1.1"},
			"Headers":   []any{"Host: example.test", ua},
		}}})
		e.TransactionID = txID
		return e
	}
	const total = 2000 // ~48 MiB of headers, well below MaxOpen (65536)
	for i := range total {
		m.Event(httpReq(uint64(i+1), 0))
	}
	if m.Overflow == 0 || len(*rows) == 0 {
		t.Fatalf("expected byte budget overflow before MaxOpen: open=%d emitted=%d overflow=%d", len(m.open), len(*rows), m.Overflow)
	}
	if len(m.open) >= total {
		t.Fatalf("all %d large requests stayed open", len(m.open))
	}
	if m.openBytes > m.maxOpenBytes {
		t.Fatalf("openBytes=%d exceeded budget=%d", m.openBytes, m.maxOpenBytes)
	}

	// Expiring frees the budget so subsequent requests pair normally again.
	m.Expire(t0.Add(m.Timeout + time.Second))
	if len(m.open) != 0 || m.openBytes != 0 || len(*rows) != total {
		t.Fatalf("after expire: open=%d openBytes=%d emitted=%d want %d", len(m.open), m.openBytes, len(*rows), total)
	}
	req := httpReq(99999, m.Timeout+2*time.Second)
	resp := event("http", "10.0.0.2:80", "10.0.0.1:40000", m.Timeout+2*time.Second+10*time.Millisecond, map[string]any{"Message": map[string]any{"HTTP Response": map[string]any{
		"FirstLine": map[string]any{"Status": "200", "Message": "OK", "Version": "HTTP/1.1"},
	}}})
	resp.TransactionID, resp.ResponseTo, resp.Direction = 99999, 99999, 1
	m.Event(req)
	if len(m.open) != 1 || m.openBytes == 0 {
		t.Fatalf("request after expire did not stay open: open=%d openBytes=%d", len(m.open), m.openBytes)
	}
	// Replacing an existing open key keeps openBytes accurate.
	m.Event(req)
	m.Event(resp)
	if len(m.open) != 0 || m.openBytes != 0 || len(*rows) != total+1 {
		t.Fatalf("paired request: open=%d openBytes=%d emitted=%d", len(m.open), m.openBytes, len(*rows))
	}
	if got := (*rows)[len(*rows)-1].(*HTTP); got.StatusCode != 200 || got.Method != "GET" {
		t.Fatalf("paired row = %+v", got)
	}
}

// When the open set is at MaxOpen, a new request reusing an open transaction ID
// must overflow and emit immediately instead of overwriting the existing row.
func TestOpenRowsFullEmitsSameKeyRequest(t *testing.T) {
	m, rows := collect()
	modbusReq := func(port, txID, addr int) *shark.Event {
		e := event("modbus", "10.0.0.1:"+strconv.Itoa(port), "10.0.0.2:502", 0, nil)
		e.Session = map[string]any{
			"Role":           "request",
			"Transaction ID": txID,
			"Unit ID":        1,
			"Function Code":  3,
			"Address":        addr,
			"Quantity":       1,
		}
		return e
	}
	// Fill the default 65,536 open rows across 1,024 connections x 64 tx IDs.
	for conn := range 1024 {
		for tx := range 64 {
			m.Event(modbusReq(10000+conn, tx, 100))
		}
	}
	if len(m.open) != m.MaxOpen || m.Overflow != 0 {
		t.Fatalf("filled open=%d max=%d overflow=%d", len(m.open), m.MaxOpen, m.Overflow)
	}
	// Reusing an open key with a different address must not overwrite the first row.
	m.Event(modbusReq(10000, 0, 200))
	if m.Overflow != 1 || len(*rows) != 1 {
		t.Fatalf("after duplicate-key at MaxOpen: overflow=%d emitted=%d, want 1 and 1", m.Overflow, len(*rows))
	}
	m.Close()
	if len(*rows) != m.MaxOpen+1 {
		t.Fatalf("total rows = %d, want %d", len(*rows), m.MaxOpen+1)
	}
	var sawOld, sawNew bool
	for _, r := range *rows {
		mb := r.(*Modbus)
		if mb.SrcPort == 10000 && mb.TransID == 0 {
			switch mb.Address {
			case 100:
				sawOld = true
			case 200:
				sawNew = true
			}
		}
	}
	if !sawOld || !sawNew {
		t.Fatalf("missing request after close: sawOld=%v sawNew=%v", sawOld, sawNew)
	}
}

// An event far ahead of the others does not hold up expiry.
func TestExpireAfterTimeMovesBack(t *testing.T) {
	m, rows := collect()
	m.Timeout = 10 * time.Second
	query := func(port int, at time.Duration) *shark.Event {
		e := event("dns", "10.0.0.1:"+strconv.Itoa(port), "10.0.0.53:53", at, map[string]any{"ID": uint16(port), "Questions": []any{}})
		e.Transport, e.TransactionID = "udp", 1
		return e
	}
	m.Event(query(1000, 100*time.Second))
	m.Event(query(1001, 10*time.Second))
	m.Event(query(1002, 25*time.Second))
	if len(*rows) != 1 || (*rows)[0].(*DNS).SrcPort != 1001 {
		t.Fatalf("expired %d rows, want the query from port 1001", len(*rows))
	}
}

// Sweeps stay in proportion to the events when old and new event time
// alternate, also after the open rows are gone.
func TestSweepsWhenTimeAlternates(t *testing.T) {
	const open, events = 1000, 4000
	m := NewMapper(func(Row) {})
	query := func(port int, at time.Duration) *shark.Event {
		e := event("dns", "10.0.0.1:"+strconv.Itoa(port), "10.0.0.53:53", at, map[string]any{"ID": uint16(port), "Questions": []any{}})
		e.Transport, e.TransactionID = "udp", 1
		return e
	}
	// swept reports whether the event made the mapper look at every open row:
	// a sweep always takes the row planted here.
	planted := openKey{table: "planted"}
	swept := func(e *shark.Event) int {
		m.open[planted] = openRow{row: &DNS{}}
		m.Event(e)
		if _, ok := m.open[planted]; ok {
			return 0
		}
		return 1
	}
	const now = 1000 * time.Second
	for i := range open {
		m.Event(query(1000+i, now))
	}
	alternate := func(name string) {
		sweeps := 0
		for i := range events / 2 {
			sweeps += swept(query(1, now-2*m.Timeout))
			sweeps += swept(query(2, now+time.Duration(i)*time.Microsecond))
		}
		if limit := 2*events/open + 1; sweeps > limit {
			t.Errorf("%s: %d sweeps in %d events, want at most %d", name, sweeps, events, limit)
		}
	}
	alternate("open rows")
	clear(m.open)
	alternate("after the rows closed")

	sweeps := 0
	for range open {
		sweeps += swept(query(1, now-2*m.Timeout))
	}
	if sweeps == 0 {
		t.Error("no sweep after time moved back for good")
	}
}

func session(proto string, at time.Duration, s map[string]any) *shark.Event {
	e := event(proto, "10.0.0.1:40000", "10.0.0.2:502", at, nil)
	e.Session = s
	return e
}

func TestNTLMFromSMB2Session(t *testing.T) {
	m, rows := collect()
	m.Event(session("smb2", 0, map[string]any{
		"Packet Name": "SESSION_SETUP", "Operation": "session.setup",
		"Authentication": map[string]any{"Mechanism": map[string]any{
			"Protocol": "NTLMSSP", "Message Name": "AUTHENTICATE", "Negotiate Flags": uint32(0xe2888215),
			"User Name": "backdoor", "Domain": "3B", "Workstation": "02694W-WIN10",
		}},
	}))
	if len(*rows) != 2 {
		t.Fatalf("got %d rows", len(*rows))
	}
	r := (*rows)[1].(*NTLM)
	if r.Carrier != "smb2" || r.MsgType != "AUTHENTICATE" || r.User != "backdoor" || r.Domain != "3B" ||
		r.Workstation != "02694W-WIN10" || r.Flags != 0xe2888215 {
		t.Fatalf("got %+v", r)
	}
}

func TestModbusPairsByRole(t *testing.T) {
	m, rows := collect()
	m.Event(session("modbus", 0, map[string]any{"Role": "request", "Transaction ID": 7, "Unit ID": 1, "Function Code": 3, "Address": 100, "Quantity": 2}))
	resp := session("modbus", time.Millisecond, map[string]any{"Role": "response", "Transaction ID": 7, "Unit ID": 1, "Function Code": 131, "Exception": true, "Exception Code": 2})
	resp.Source, resp.Destination = resp.Destination, resp.Source
	m.Event(resp)
	orphan := session("modbus", 2*time.Millisecond, map[string]any{"Role": "response", "Transaction ID": 8, "Function Code": 6})
	orphan.Source, orphan.Destination = orphan.Destination, orphan.Source
	m.Event(orphan)
	if len(*rows) != 2 {
		t.Fatalf("got %d rows", len(*rows))
	}
	r := (*rows)[0].(*Modbus)
	if r.Func != 3 || r.Address != 100 || r.Quantity != 2 || !r.Answered || !r.Exception || r.ExceptionCode != 2 || r.SrcPort != 40000 {
		t.Fatalf("got %+v", r)
	}
	if o := (*rows)[1].(*Modbus); o.Func != 6 || o.SrcPort != 40000 || !o.Answered {
		t.Fatalf("orphan response %+v", o)
	}
}

func TestDomainsWithTheSameTuplePairSeparately(t *testing.T) {
	for _, domains := range [][2]string{
		{"/vlan:10", "/vlan:20"},
		{"/vxlan:192.0.2.1~192.0.2.2:100", "/vxlan:192.0.2.1~192.0.2.2:200"},
		{"", "/vlan:20"},
	} {
		m, rows := collect()
		send := func(domain, role string, at time.Duration, function int) {
			e := session("modbus", at, map[string]any{"Role": role, "Transaction ID": 1, "Unit ID": 1, "Function Code": function})
			if role == "response" {
				e.Source, e.Destination, e.Direction = e.Destination, e.Source, 1
			}
			e.Domain.Encapsulation = domain
			m.Event(e)
		}
		send(domains[0], "request", 0, 3)
		send(domains[1], "request", time.Millisecond, 6)
		send(domains[0], "response", 2*time.Millisecond, 3)
		send(domains[1], "response", 3*time.Millisecond, 6)
		if len(*rows) != 2 {
			t.Fatalf("%q: got %d rows, want 2", domains, len(*rows))
		}
		for i, function := range []uint8{3, 6} {
			r := (*rows)[i].(*Modbus)
			want := domains[i]
			if want == "" {
				want = "/"
			}
			if r.Func != function || !r.Answered || r.Encapsulation != want {
				t.Errorf("%q: row %d = %+v", domains, i, r)
			}
		}
	}
}

func TestICSFromSession(t *testing.T) {
	m, rows := collect()
	m.Event(session("dnp3", 0, map[string]any{
		"Source": 4, "Destination": 3, "Control": 68, "Application Control": 247,
		"Function": "RESPONSE", "Role": "response", "In Reply To": "WRITE", "IIN1": 16, "IIN2": 0,
	}))
	m.Event(session("s7comm", 0, map[string]any{
		"COTP Type": uint8(0xf0), "ROSCTR": uint8(3), "Function": uint8(4), "PDU Reference": uint16(256),
		"Error Class": uint8(0x81), "Error Code": uint8(4),
	}))
	m.Event(session("iec104", 0, map[string]any{
		"Format": "I", "TypeID": 36, "COT": 3, "ASDU": map[string]any{"Common Address": uint16(10516)},
	}))
	want := []Row{
		&DNP3{SrcAddr: 4, DstAddr: 3, LinkControl: 68, AppControl: 247, Function: "RESPONSE", Role: "response", InReplyTo: "WRITE", IIN1: 16},
		&S7Comm{COTPType: 0xf0, ROSCTR: 3, Func: 4, PDURef: 256, ErrorClass: 0x81, ErrorCode: 4},
		&IEC104{APCI: "I", TypeID: 36, COT: 3, CommonAddr: 10516},
	}
	if len(*rows) != len(want) {
		t.Fatalf("got %d rows", len(*rows))
	}
	for i, r := range *rows {
		*want[i].meta() = *r.meta()
		if !reflect.DeepEqual(r, want[i]) {
			t.Errorf("got %+v, want %+v", r, want[i])
		}
	}
}

// BenchmarkMapperEvent measures the per-event cost paid on a capture core.
func BenchmarkMapperEvent(b *testing.B) {
	f, err := os.Open("testdata/tls13-sni.pcap")
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	var events []*shark.Event
	if _, err := shark.Analyze(context.Background(), f, func(e *shark.Event) error { events = append(events, e); return nil }); err != nil {
		b.Fatal(err)
	}
	m := NewMapper(func(Row) {})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.Event(events[i%len(events)])
	}
}
