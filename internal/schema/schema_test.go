package schema

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/yaklang/shark"
)

// Expected values below were cross-checked with Suricata's community_id,
// ja3, ja3s and ja4 output on the same traffic.

func TestCommunityID(t *testing.T) {
	ip := netip.MustParseAddr
	cases := []struct {
		proto uint8
		src   string
		sport uint16
		dst   string
		dport uint16
		want  string
	}{
		{ProtoTCP, "141.142.228.5", 53595, "54.243.55.129", 80, "1:7zk18sCQWV61teAppYK6Zte/E+g="},
		{ProtoUDP, "10.20.1.31", 53, "207.158.192.40", 53, "1:Su9/8LDmfvzhr3e66UCQD2s8CeA="},
		{ProtoTCP, "127.0.0.1", 59262, "127.0.0.1", 18443, "1:Sn7PCqJ+A7jFwVox49YIJjZDaZ8="},
	}
	for _, c := range cases {
		fwd := CommunityID(c.proto, ip(c.src), c.sport, ip(c.dst), c.dport)
		rev := CommunityID(c.proto, ip(c.dst), c.dport, ip(c.src), c.sport)
		if fwd != c.want || rev != c.want {
			t.Errorf("%s:%d -> %s:%d = %s / %s, want %s", c.src, c.sport, c.dst, c.dport, fwd, rev, c.want)
		}
	}
}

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
		ClientVersion: 0x0303, Version: 0x0304, Cipher: 0x1302, SNI: "omniel.test",
		JA3: "0149f47eabf9a20d0893e2a44e5a6323", JA3S: "15af977ce25de452b96affa2addb1036",
		JA4: "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6", Established: true,
	}
	if r.ClientVersion != want.ClientVersion || r.Version != want.Version || r.Cipher != want.Cipher ||
		r.SNI != want.SNI || r.JA3 != want.JA3 || r.JA3S != want.JA3S || r.JA4 != want.JA4 || !r.Established {
		t.Fatalf("got %+v", r)
	}
	if len(r.ALPN) != 2 || r.ALPN[0] != "h2" || r.SrcPort != 59262 || r.DstPort != 18443 {
		t.Fatalf("alpn %v, %d -> %d", r.ALPN, r.SrcPort, r.DstPort)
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
		"Headers":   []any{"Host: example.test", "User-Agent: curl/8", "Content-Type: text/plain", ""},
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
		r.StatusCode != 302 || r.Location != "/home" || r.Server != "nginx" ||
		r.LatencyNs != int64(30*time.Millisecond) || r.SrcPort != 40000 || !r.TS.Equal(t0) {
		t.Fatalf("got %+v", r)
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

func TestNTLMIdentity(t *testing.T) {
	tok := make([]byte, 64)
	copy(tok, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(tok[8:], 3)
	binary.LittleEndian.PutUint32(tok[60:], 1) // unicode
	put := func(at int, s string) {
		var b []byte
		for _, r := range s {
			b = binary.LittleEndian.AppendUint16(b, uint16(r))
		}
		binary.LittleEndian.PutUint16(tok[at:], uint16(len(b)))
		binary.LittleEndian.PutUint32(tok[at+4:], uint32(len(tok)))
		tok = append(tok, b...)
	}
	put(28, "CORP")
	put(36, "张三")
	put(44, "WS01")
	d, u, h := ntlmIdentity(tok)
	if d != "CORP" || u != "张三" || h != "WS01" {
		t.Fatalf("got %q %q %q", d, u, h)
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
