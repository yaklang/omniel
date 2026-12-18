package detect

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
)

type alerts struct {
	mu   sync.Mutex
	list []*Alert
}

func (s *alerts) WriteAlert(a *Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, a)
	return nil
}

func (s *alerts) snapshot() []*Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Alert(nil), s.list...)
}

func TestCommunityID(t *testing.T) {
	// Vectors from the Community ID specification baseline.
	for _, c := range []struct{ transport, src, dst, want string }{
		{"tcp", "128.232.110.120:34855", "66.35.250.204:80", "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
		{"tcp", "66.35.250.204:80", "128.232.110.120:34855", "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
		{"udp", "192.168.1.52:54585", "8.8.8.8:53", "1:d/FP5EW3wiY1vCndhwleRRKHowQ="},
		{"icmp", "192.168.1.52:0", "8.8.8.8:0", ""},
	} {
		got := communityID(c.transport, netip.MustParseAddrPort(c.src), netip.MustParseAddrPort(c.dst))
		if got != c.want {
			t.Errorf("%s %s>%s = %q, want %q", c.transport, c.src, c.dst, got, c.want)
		}
	}
}

type msg struct {
	dir  int
	data string
}

// sessionEvents runs bytes through a real shark session.
func sessionEvents(t *testing.T, port uint16, msgs ...msg) []*shark.Event {
	t.Helper()
	s, err := shark.NewSession("tcp", 50000, port, shark.Budget{})
	if err != nil {
		t.Fatal(err)
	}
	var out []*shark.Event
	for _, m := range msgs {
		out = append(out, s.Feed(m.dir, time.Unix(1700000000, 0), []byte(m.data)).Events...)
	}
	out = append(out, s.Close("eof")...)
	for _, e := range out {
		e.Source, e.Destination = "10.0.0.1:50000", "10.0.0.2:"+strconv.Itoa(int(port))
		if e.Direction == 1 {
			e.Source, e.Destination = e.Destination, e.Source
		}
	}
	return out
}

func unhex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func run(events ...*shark.Event) []*Alert {
	sink := &alerts{}
	g := NewEngine(sink, BuiltinRules())
	for _, e := range events {
		g.WriteEvent(0, e)
	}
	return sink.list
}

func expect(t *testing.T, name string, got []*Alert, sid uint64, detail string) {
	t.Helper()
	if detail == "" {
		if len(got) != 0 {
			t.Errorf("%s: unexpected alert %+v", name, *got[0])
		}
		return
	}
	if len(got) != 1 || got[0].SignatureID != sid || got[0].Detail != detail {
		t.Errorf("%s: got %d alerts, want one %d %q", name, len(got), sid, detail)
		for _, a := range got {
			t.Logf("  %d %q", a.SignatureID, a.Detail)
		}
	}
}

func TestCleartextCredentials(t *testing.T) {
	for _, c := range []struct {
		name   string
		port   uint16
		msgs   []msg
		detail string
	}{
		{"ftp", 21, []msg{{1, "220 hi\r\n"}, {0, "USER bob\r\n"}, {1, "331 pw\r\n"}, {0, "PASS secret\r\n"}, {1, "230 ok\r\n"}}, "ftp PASS"},
		{"pop3", 110, []msg{{1, "+OK hi\r\n"}, {0, "USER bob\r\n"}, {1, "+OK\r\n"}, {0, "PASS secret\r\n"}, {1, "+OK\r\n"}}, "pop3 PASS"},
		{"imap", 143, []msg{{1, "* OK hi\r\n"}, {0, "a1 LOGIN bob secret\r\n"}, {1, "a1 OK done\r\n"}}, "imap LOGIN"},
		{"smtp", 25, []msg{{1, "220 hi\r\n"}, {0, "EHLO x\r\n"}, {1, "250-x\r\n250 AUTH PLAIN LOGIN\r\n"}, {0, "AUTH PLAIN AGJvYgBzZWNyZXQ=\r\n"}, {1, "235 ok\r\n"}}, "smtp AUTH PLAIN"},
		{"http", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nauthorization: Basic Ym9iOnNlY3JldA==\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, "http basic auth"},
		{"http bearer", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer x\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, ""},
	} {
		got := run(sessionEvents(t, c.port, c.msgs...)...)
		expect(t, c.name, got, 9100006, c.detail)
		if len(got) == 1 && got[0].DstPort != c.port {
			t.Errorf("%s: alert dst port %d", c.name, got[0].DstPort)
		}
	}
}

func TestICSWrite(t *testing.T) {
	cr := unhex("0300001611e00000000100c0010ac1020100c2020102")
	cc := unhex("0300001611d00001000100c0010ac1020100c2020102")
	setup := unhex("0300001902f08032010000000100080000f0000001000101e0")
	ack := unhex("0300001b02f080320300000001000800000000f0000001000100f0")
	write := unhex("0300002502f080320100000002000e00060501120a10020001000184000000000400100102")
	read := unhex("0300001f02f080320100000003000e00000401120a10020001000184000000")
	for _, c := range []struct {
		name   string
		port   uint16
		msgs   []msg
		detail string
	}{
		{"modbus write", 502, []msg{{0, unhex("000100000006010600010003")}, {1, unhex("000100000006010600010003")}}, "modbus unit=1 fc=6 write register"},
		{"modbus read", 502, []msg{{0, unhex("000200000006010300000002")}, {1, unhex("00020000000701030400010002")}}, ""},
		{"s7 write", 102, []msg{{0, cr}, {1, cc}, {0, setup}, {1, ack}, {0, write}}, "s7comm write var"},
		{"s7 read", 102, []msg{{0, cr}, {1, cc}, {0, setup}, {1, ack}, {0, read}}, ""},
	} {
		expect(t, c.name, run(sessionEvents(t, c.port, c.msgs...)...), 9100007, c.detail)
	}
	dnp3 := &shark.Event{Protocol: "dnp3", Transport: "tcp", Source: "10.0.0.1:1", Destination: "10.0.0.2:20000", Fields: map[string]any{"Function": "FC 5"}}
	expect(t, "dnp3", run(dnp3), 9100007, "dnp3 direct operate")
}

func TestDNSTunnel(t *testing.T) {
	long := "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHR1bm5lbGVkIHBheWxvYWQgY2h1bmsx.t.example.com"
	raw := make([]byte, 300)
	query := func(name string) *shark.Event {
		return &shark.Event{Protocol: "dns", Transport: "udp", Source: "10.0.0.1:5353", Destination: "10.0.0.53:53", Raw: raw,
			Fields: map[string]any{"Response": false, "Questions": []any{map[string]any{"Name": name, "Type": 16}}}}
	}
	txt := func(text ...any) *shark.Event {
		return &shark.Event{Protocol: "dns", Transport: "udp", Source: "10.0.0.53:53", Destination: "10.0.0.1:5353", Raw: raw,
			Fields: map[string]any{"Response": true, "Answers": []any{map[string]any{"Name": "t.example.com", "Type": 16, "Text": text}}}}
	}
	big := string(make([]byte, 240))
	expect(t, "long label", run(query(long)), 9100001, "query="+long)
	expect(t, "short", run(query("www.example.com")), 0, "")
	expect(t, "large txt", run(txt(big[:120], big[:120])), 9100002, "name=t.example.com txt_bytes=240")
	expect(t, "spf", run(txt("v=spf1 "+big)), 0, "")
	expect(t, "small txt", run(txt("hello")), 0, "")
}

func TestTLSOddPort(t *testing.T) {
	hello := func(dst string) *shark.Event {
		return &shark.Event{Protocol: "tls", Transport: "tcp", Source: "10.0.0.1:50000", Destination: dst,
			Raw: []byte{22, 3, 1, 0, 0xa4, 1, 0, 0, 0xa0}, Fields: map[string]any{"SNI": "c2.example"}}
	}
	expect(t, "odd port", run(hello("1.2.3.4:4444")), 9100003, "port=4444 sni=c2.example")
	expect(t, "443", run(hello("1.2.3.4:443")), 0, "")
	serverHello := hello("10.0.0.1:50000")
	serverHello.Raw = []byte{22, 3, 3, 0, 0x50, 2}
	expect(t, "server hello", run(serverHello), 0, "")
}

func smb2Create(response bool, name string, intent ...any) *shark.Event {
	raw := make([]byte, 80)
	copy(raw[4:], "\xfeSMB")
	raw[16] = 5
	if response {
		raw[20] = 1
	}
	return &shark.Event{Protocol: "smb2", Transport: "tcp", Source: "172.16.66.1:52445", Destination: "172.16.66.36:445", Raw: raw,
		Fields: map[string]any{"Packet Name": "CREATE", "Response": response, "File Name": name, "Access Intent": intent}}
}

func TestSMBLateral(t *testing.T) {
	expect(t, "exe write", run(smb2Create(false, `Windows\PSEXESVC.exe`, "write-data", "append-data")), 9100004, "file=PSEXESVC.exe")
	expect(t, "exe read", run(smb2Create(false, "tool.exe", "read-data")), 0, "")
	expect(t, "response", run(smb2Create(true, "tool.exe", "write-data")), 0, "")
	expect(t, "pipe", run(smb2Create(false, "PSEXESVC", "read-data", "write-data")), 9100005, "pipe=PSEXESVC")
	expect(t, "stdin pipe", run(smb2Create(false, "PSEXESVC-HOST-1-stdin", "write-data")), 0, "")
}

func TestEngineAlertFields(t *testing.T) {
	e := smb2Create(false, "PSEXESVC")
	e.Timestamp = time.Unix(1700000000, 123)
	got := run(e)
	if len(got) != 1 {
		t.Fatalf("got %d alerts", len(got))
	}
	a := got[0]
	want := Alert{TsNs: 1700000000_000000123, CommunityID: a.CommunityID, Source: SourceRule, Type: TypeAlert, SignatureID: 9100005,
		Signature: "OMNIEL SMB PsExec-style service pipe opened", Category: "Lateral movement", Severity: SeverityHigh,
		Transport: "tcp", SrcIP: "172.16.66.1", SrcPort: 52445, DstIP: "172.16.66.36", DstPort: 445, AppProto: "smb2", Detail: "pipe=PSEXESVC"}
	if *a != want || a.CommunityID == "" {
		t.Errorf("got %+v", *a)
	}
}

func TestLargeUpload(t *testing.T) {
	sink := &alerts{}
	g := NewEngine(sink, BuiltinRules())
	flow := func(src, dst string, up uint64) *pipeline.FlowRecord {
		return &pipeline.FlowRecord{CommunityID: "1:x", Transport: "tcp", SrcIP: src, DstIP: dst, SrcPort: 50000, DstPort: 443, LastSeenNs: 42, Bytes: [2]uint64{up, 10}}
	}
	g.WriteFlow(0, flow("10.0.0.1", "8.8.8.8", 2<<30))
	g.WriteFlow(0, flow("10.0.0.1", "10.0.0.2", 2<<30))
	g.WriteFlow(0, flow("10.0.0.1", "8.8.8.8", 1<<20))
	if len(sink.list) != 1 || sink.list[0].SignatureID != 9100008 || sink.list[0].CommunityID != "1:x" || sink.list[0].TsNs != 42 {
		t.Fatalf("got %d alerts: %+v", len(sink.list), sink.list)
	}
}
