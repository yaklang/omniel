package detect

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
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

type msg struct {
	dir  int
	data string
}

// sessionEvents runs bytes through a real shark session.
func sessionEvents(t *testing.T, port uint16, msgs ...msg) []*shark.Event {
	t.Helper()
	return portEvents(t, 50000, port, msgs...)
}

// portEvents is sessionEvents with a chosen client port. Direction 0 is the
// side seen first.
func portEvents(t *testing.T, client, port uint16, msgs ...msg) []*shark.Event {
	t.Helper()
	s, err := shark.NewSession("tcp", client, port, shark.Budget{})
	if err != nil {
		t.Fatal(err)
	}
	var out []*shark.Event
	for _, m := range msgs {
		out = append(out, s.Feed(m.dir, time.Unix(1700000000, 0), []byte(m.data)).Events...)
	}
	out = append(out, s.Close("eof")...)
	for _, e := range out {
		e.Source, e.Destination = "10.0.0.1:"+strconv.Itoa(int(client)), "10.0.0.2:"+strconv.Itoa(int(port))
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
	longTag := strings.Repeat("a", 70)
	body := "--=_NextPart_" + strings.Repeat("0", 54) + "\r\nLogin details:\r\n"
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
		{"http no space", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization:Basic Ym9iOnNlY3JldA==\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, "http basic auth"},
		{"http two spaces", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization:  Basic Ym9iOnNlY3JldA==\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, "http basic auth"},
		{"http tabs", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization:\tBasic\tYm9iOnNlY3JldA==\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, "http basic auth"},
		{"http proxy no space", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nProxy-Authorization:Basic Ym9iOnNlY3JldA==\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, "http basic auth"},
		{"http other scheme", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basically x\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, ""},
		{"imap long tag", 143, []msg{{1, "* OK hi\r\n"}, {0, longTag + " LOGIN bob secret\r\n"}, {1, longTag + " OK done\r\n"}}, "imap LOGIN"},
		{"imap long tag authenticate", 143, []msg{{1, "* OK hi\r\n"}, {0, longTag + " AUTHENTICATE PLAIN\r\n"}, {1, "+ \r\n"}}, "imap AUTHENTICATE PLAIN"},
		{"imap tabs", 143, []msg{{1, "* OK hi\r\n"}, {0, "a1\tlogin\tbob secret\r\n"}, {1, "a1 OK done\r\n"}}, "imap LOGIN"},
		{"imap literal lines", 143, []msg{{1, "* OK hi\r\n"}, {0, "a1 FETCH 1 BODY[]\r\n"}, {1, imapLiteral(body)}, {1, "a1 OK done\r\n"}}, ""},
		{"imap fetch literal auth line", 143, []msg{{1, "* OK hi\r\n"}, {0, "a1 FETCH 1 BODY[]\r\n"}, {1, imapLiteral("AUTH PLAIN AGJvYgBzZWNyZXQ=\r\n")}, {1, "a1 OK done\r\n"}}, ""},
		{"imap fetch literal login line", 143, []msg{{1, "* OK hi\r\n"}, {0, "a1 FETCH 1 BODY[]\r\n"}, {1, imapLiteral("a1 LOGIN bob secret\r\n")}, {1, "a1 OK done\r\n"}}, ""},
		{"imap append literal login line", 143, []msg{{1, "* OK hi\r\n"}, {0, "a1 APPEND INBOX {21}\r\n"}, {1, "+ ready\r\n"}, {0, "a1 LOGIN bob secret\r\n"}, {0, "\r\n"}, {1, "a1 OK done\r\n"}}, ""},
		{"smtp data body auth plain", 25, []msg{{1, "220 hi\r\n"}, {0, "EHLO x\r\n"}, {1, "250 ok\r\n"}, {0, "MAIL FROM:<a@b>\r\n"}, {1, "250 ok\r\n"}, {0, "RCPT TO:<c@d>\r\n"}, {1, "250 ok\r\n"}, {0, "DATA\r\n"}, {1, "354 go\r\n"}, {0, "AUTH PLAIN AGJvYgBzZWNyZXQ=\r\n.\r\n"}, {1, "250 ok\r\n"}}, ""},
		{"smtp data body auth login", 25, []msg{{1, "220 hi\r\n"}, {0, "EHLO x\r\n"}, {1, "250 ok\r\n"}, {0, "MAIL FROM:<a@b>\r\n"}, {1, "250 ok\r\n"}, {0, "RCPT TO:<c@d>\r\n"}, {1, "250 ok\r\n"}, {0, "DATA\r\n"}, {1, "354 go\r\n"}, {0, "AUTH LOGIN\r\n.\r\n"}, {1, "250 ok\r\n"}}, ""},
		{"pop3 retr body pass line", 110, []msg{{1, "+OK hi\r\n"}, {0, "RETR 1\r\n"}, {1, "+OK\r\n"}, {1, "PASS secret\r\n.\r\n"}}, ""},
		{"http doh", 80, []msg{{0, "GET /dns-query?dns=" + dnsQuery + " HTTP/1.1\r\nHost: a\r\nAuthorization: Basic Ym9iOnNlY3JldA==\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, "http basic auth"},
		{"http doh response header", 80, []msg{{0, "GET /dns-query?dns=" + dnsQuery + " HTTP/1.1\r\nHost: a\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nAuthorization: Basic Ym9iOnNlY3JldA==\r\nContent-Length: 0\r\n\r\n"}}, ""},
		{"http bearer", 80, []msg{{0, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer x\r\n\r\n"}, {1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}}, ""},
	} {
		got := run(sessionEvents(t, c.port, c.msgs...)...)
		expect(t, c.name, got, 9100006, c.detail)
		if len(got) == 1 && got[0].DstPort != c.port {
			t.Errorf("%s: alert dst port %d", c.name, got[0].DstPort)
		}
	}
}

// h2Headers returns SETTINGS and one header block on stream 1, which stays
// open. The fields alternate names and values.
func h2Headers(t *testing.T, fields ...string) string {
	t.Helper()
	var out, block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for i := 0; i < len(fields); i += 2 {
		if err := enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]}); err != nil {
			t.Fatal(err)
		}
	}
	fr := http2.NewFramer(&out, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// dnsQuery is an A query for a.test in base64url.
const dnsQuery = "AAABAAABAAAAAAAAAWEEdGVzdAAAAQAB"

func TestCleartextCredentialsHTTP2(t *testing.T) {
	const basic = "Basic Ym9iOnNlY3JldA=="
	const dnsPath = "/dns-query?dns=" + dnsQuery
	dnsMedia := []string{"content-type", "application/dns-message"}
	for _, c := range []struct {
		name, proto       string
		client            int
		request, response []string
		detail            string
	}{
		{"authorization", "http2", 0, []string{"authorization", basic}, nil, "http basic auth"},
		{"proxy authorization", "http2", 0, []string{"proxy-authorization", basic}, nil, "http basic auth"},
		{"scheme case", "http2", 0, []string{"authorization", "bASIC  Ym9iOnNlY3JldA=="}, nil, "http basic auth"},
		{"server seen first", "http2", 1, []string{"authorization", basic}, nil, "http basic auth"},
		{"grpc", "grpc", 0, []string{"content-type", "application/grpc", "authorization", basic}, []string{"content-type", "application/grpc", "grpc-status", "0"}, "http basic auth"},
		{"doh", "doh", 0, []string{":path", dnsPath, "authorization", basic}, dnsMedia, "http basic auth"},
		{"doh proxy authorization", "doh", 0, []string{":path", dnsPath, "proxy-authorization", basic}, dnsMedia, "http basic auth"},
		{"doh server seen first", "doh", 1, []string{":path", dnsPath, "authorization", basic}, dnsMedia, "http basic auth"},
		{"doh other path", "doh", 0, []string{":path", "/v1/a?dns=" + dnsQuery, "authorization", basic}, dnsMedia, "http basic auth"},
		{"doh post", "doh", 0, []string{":method", "POST", "content-type", "application/dns-message", "authorization", basic}, dnsMedia, "http basic auth"},
		{"doh grpc", "doh", 0, []string{":path", dnsPath, "content-type", "application/grpc", "authorization", basic}, dnsMedia, "http basic auth"},
		{"doh bearer", "doh", 0, []string{":path", dnsPath, "authorization", "Bearer x"}, dnsMedia, ""},
		{"doh response header", "doh", 0, []string{":path", dnsPath}, append([]string{"authorization", basic}, dnsMedia...), ""},
		{"bearer", "http2", 0, []string{"authorization", "Bearer x"}, nil, ""},
		{"other scheme", "http2", 0, []string{"authorization", "Basically x"}, nil, ""},
		{"other header", "http2", 0, []string{"x-note", basic}, nil, ""},
		{"no credentials", "http2", 0, nil, nil, ""},
		{"response header", "http2", 0, nil, []string{"authorization", basic}, ""},
	} {
		// A case may start with its own method and path.
		request := []string{":scheme", "http", ":authority", "a.test"}
		if !slices.Contains(c.request, ":method") {
			request = append(request, ":method", "GET")
		}
		if !slices.Contains(c.request, ":path") {
			request = append(request, ":path", "/")
		}
		request = append(request, c.request...)
		response := append([]string{":status", "200"}, c.response...)
		msgs := []msg{
			{c.client, http2.ClientPreface + h2Headers(t, request...)},
			{1 - c.client, h2Headers(t, response...)}}
		if c.client == 1 {
			// An empty SETTINGS frame from the server arrives first.
			msgs = append([]msg{{0, unhex("000000040000000000")}}, msgs...)
		}
		events := sessionEvents(t, 80, msgs...)
		blocks := 0
		for _, e := range events {
			if e.Protocol == c.proto && e.Status == "decoded" && e.Session["Headers"] != nil {
				blocks++
			}
		}
		if blocks != 2 {
			t.Errorf("%s: %d decoded %s header blocks, want 2", c.name, blocks, c.proto)
		}
		got := run(events...)
		expect(t, c.name, got, 9100006, c.detail)
		if len(got) == 1 && got[0].AppProto != c.proto {
			t.Errorf("%s: alert protocol %q", c.name, got[0].AppProto)
		}
	}
}

func imapLiteral(body string) string {
	return "* 1 FETCH (BODY[] {" + strconv.Itoa(len(body)) + "}\r\n" + body + ")\r\n"
}

// Message bodies reach the rule as IMAP literals and must not be copied.
func TestCleartextCredentialsLargeLiteral(t *testing.T) {
	const size = 1 << 20
	for name, fill := range map[string]string{"text": "A", "binary": "\x80", "lines": "AAAAAAA\n"} {
		body := strings.Repeat(fill, size/len(fill))
		found := false
		for _, e := range sessionEvents(t, 143, msg{1, "* OK hi\r\n"}, msg{0, "a1 FETCH 1 BODY[]\r\n"}, msg{1, imapLiteral(body)}) {
			if e.Protocol != "imap" || len(e.Raw) != size {
				continue
			}
			found = true
			ev := &Event{Event: e}
			if n := testing.AllocsPerRun(10, func() { cleartextCredentials(ev) }); n != 0 {
				t.Errorf("%s: %v allocations", name, n)
			}
		}
		if !found {
			t.Errorf("%s: no literal event", name)
		}
	}
}

// The single register write is from shark's ics-01-modbus.pcapng.
// S7 stop and DNP3 messages are from ndpi-s7comm.pcap and ndpi-dnp3.pcap.
func TestICSWrite(t *testing.T) {
	cr := unhex("0300001611e00000000100c0010ac1020100c2020102")
	cc := unhex("0300001611d00001000100c0010ac1020100c2020102")
	setup := unhex("0300001902f08032010000000100080000f0000001000101e0")
	ack := unhex("0300001b02f080320300000001000800000000f0000001000100f0")
	write := unhex("0300002502f080320100000002000e00060501120a10020001000184000000000400100102")
	read := unhex("0300001f02f080320100000003000e00000401120a10020001000184000000")
	stop := unhex("0300002102f080320100001c000010000029000000000009505f50524f4752414d")
	stopped := unhex("0300001402f080320300001c00000100000029")
	multi := unhex("00030000000b0110000000020400010002")
	readRegs := unhex("000100000006010300010001")
	for _, c := range []struct {
		name   string
		port   uint16
		msgs   []msg
		detail string
	}{
		{"modbus write", 502, []msg{{0, unhex("00020000000601060064002a")}, {1, unhex("00020000000601060064002a")}}, "modbus unit=1 fc=6 write register address=100"},
		{"modbus echo only", 502, []msg{{1, unhex("00020000000601060064002a")}}, ""},
		{"modbus read", 502, []msg{{0, unhex("000200000006010300000002")}, {1, unhex("00020000000701030400010002")}}, ""},
		{"modbus off port", 1502, []msg{{0, multi}, {1, unhex("000300000006011000000002")}}, "modbus unit=1 fc=16 write registers address=0 quantity=2"},
		{"modbus mask", 502, []msg{{0, readRegs}, {0, unhex("0002000000080116000100fffe00")}}, "modbus unit=1 fc=22 mask write register address=1"},
		{"modbus read/write", 502, []msg{{0, readRegs}, {0, unhex("00030000000d01170001000100020001020003")}}, "modbus unit=1 fc=23 read/write registers"},
		{"modbus exception", 502, []msg{{0, readRegs}, {1, unhex("000100000003018302")}}, ""},
		{"s7 stop", 102, []msg{{0, cr}, {1, cc}, {0, setup}, {1, ack}, {0, stop}, {1, stopped}}, "s7comm PLC stop"},
		{"s7 fragmented", 102, []msg{{0, cr}, {1, cc}, {0, setup}, {1, ack},
			{0, unhex("0300000f02f000") + write[7:15]}, {0, unhex("0300001d02f080") + write[15:]}}, "s7comm write var"},
		{"dnp3 write", 20000, []msg{{0, unhex("056412c4040003001e7cc1c10232010701ebe45a87ff002801")}, {1, unhex("05640a44030004007caee7c18100003bdb")}}, "dnp3 write"},
		{"dnp3 restart", 20000, []msg{{0, unhex("056408c404000300b4b8cdc30daf84")}}, "dnp3 cold restart"},
		{"dnp3 read", 20000, []msg{{0, unhex("05640bc404000300e42bc1c20102000678a6")}}, ""},
		{"s7 write", 102, []msg{{0, cr}, {1, cc}, {0, setup}, {1, ack}, {0, write}}, "s7comm write var"},
		{"s7 read", 102, []msg{{0, cr}, {1, cc}, {0, setup}, {1, ack}, {0, read}}, ""},
	} {
		expect(t, c.name, run(sessionEvents(t, c.port, c.msgs...)...), 9100007, c.detail)
	}
	dnp3 := &shark.Event{Protocol: "dnp3", Transport: "tcp", Source: "10.0.0.1:1", Destination: "10.0.0.2:20000", Fields: map[string]any{"Function": "FC 5"}}
	expect(t, "dnp3", run(dnp3), 9100007, "dnp3 direct operate")
}

func TestModbusWriteDirection(t *testing.T) {
	single := unhex("00020000000601060064002a") // the reply is identical
	mask := unhex("0002000000080116000100fffe00")
	multi := unhex("00030000000b0110000000020400010002")
	multiReply := unhex("000300000006011000000002")
	const (
		singleDetail = "modbus unit=1 fc=6 write register address=100"
		maskDetail   = "modbus unit=1 fc=22 mask write register address=1"
		multiDetail  = "modbus unit=1 fc=16 write registers address=0 quantity=2"
	)
	for _, c := range []struct {
		name         string
		client, port uint16
		msgs         []msg
		detail       string
	}{
		{"single write between 502 ports", 502, 502, []msg{{0, single}, {1, single}}, singleDetail},
		{"multiple write between 502 ports", 502, 502, []msg{{0, multi}, {1, multiReply}}, multiDetail},
		{"multiple write from 502 off port", 502, 1502, []msg{{0, multi}, {1, multiReply}}, multiDetail},
		{"single write off port", 50000, 1502, []msg{{0, single}, {1, single}}, singleDetail},
		{"single write off port, low client port", 1024, 1502, []msg{{0, single}, {1, single}}, singleDetail},
		{"single write to high port, low client port", 1024, 50200, []msg{{0, single}, {1, single}}, singleDetail},
		{"mask write to high port, low client port", 1024, 50200, []msg{{0, mask}, {1, mask}}, maskDetail},
		{"single write, server seen first", 502, 50000, []msg{{1, single}, {0, single}}, singleDetail},
		{"single write off port, server seen first", 1502, 50000, []msg{{1, single}, {0, single}}, singleDetail},
		{"echo only", 50000, 502, []msg{{1, single}}, ""},
		{"echo only, low client port", 1024, 502, []msg{{1, single}}, ""},
		{"echo only off port", 50000, 1502, []msg{{1, single}}, ""},
		{"echo only off port, low client port", 1024, 1502, []msg{{1, single}}, ""},
		{"echo only from high port", 50000, 50200, []msg{{1, single}}, ""},
		{"echo only between 502 ports", 502, 502, []msg{{1, single}}, ""},
		{"mask write echo only off port", 50000, 1502, []msg{{1, mask}}, ""},
	} {
		expect(t, c.name, run(portEvents(t, c.client, c.port, c.msgs...)...), 9100007, c.detail)
	}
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
	expect(t, "spf upper case", run(txt("V=SPF1 "+big)), 0, "")
	expect(t, "dkim", run(txt("v=DKIM1; k=rsa; p="+big[:120], big[:120])), 0, "")
	expect(t, "dkim space before semicolon", run(txt("v=DKIM1 ; p="+big)), 0, "")
	expect(t, "dmarc", run(txt("v=DMARC1; p=none; rua="+big)), 0, "")
	expect(t, "unknown version", run(txt("v="+big)), 9100002, "name=t.example.com txt_bytes=242")
	expect(t, "longer version", run(txt("v=spf10 "+big)), 9100002, "name=t.example.com txt_bytes=248")
	expect(t, "small txt", run(txt("hello")), 0, "")
}

// The DNS rules read messages over TCP as they do over UDP.
func TestDNSTunnelOverTCP(t *testing.T) {
	frame := func(flags, counts, body string) string {
		m := "\x00\x01" + flags + counts + "\x00\x00\x00\x00" + body
		return string([]byte{byte(len(m) >> 8), byte(len(m))}) + m
	}
	label := strings.Repeat("a", dnsMaxLabel+1)
	question := "\x33" + label + "\x04test\x00\x00\x10\x00\x01"
	text := strings.Repeat("b", dnsMaxTXT+1)
	short := "\x01a\x04test\x00\x00\x10\x00\x01"
	answer := "\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\xca\xc9" + text
	expect(t, "long label", run(sessionEvents(t, 53, msg{0, frame("\x01\x00", "\x00\x01\x00\x00", question)})...),
		9100001, "query="+label+".test")
	expect(t, "large txt", run(sessionEvents(t, 53,
		msg{0, frame("\x01\x00", "\x00\x01\x00\x00", short)},
		msg{1, frame("\x81\x80", "\x00\x01\x00\x01", short+answer)})...),
		9100002, "name=a.test txt_bytes=201")
}

func TestDNSLongNameEscapedLabels(t *testing.T) {
	tcpQuery := func(labels ...string) []*shark.Event {
		var q strings.Builder
		for _, l := range labels {
			q.WriteByte(byte(len(l)))
			q.WriteString(l)
		}
		q.WriteString("\x00\x00\x10\x00\x01")
		m := "\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q.String()
		framed := string([]byte{byte(len(m) >> 8), byte(len(m))}) + m
		return sessionEvents(t, 53, msg{0, framed})
	}

	dotLabel := strings.Repeat("a", 25) + "." + strings.Repeat("b", 25) // 51 wire bytes
	escapedDot := strings.Repeat("a", 25) + `\.` + strings.Repeat("b", 25)
	expect(t, "51-byte label with dot", run(tcpQuery(dotLabel, "test")...), 9100001, "query="+escapedDot+".test")

	binLabel := strings.Repeat("\x01", 26)
	expect(t, "short binary label", run(tcpQuery(binLabel, strings.Repeat("a", 30))...), 0, "")

	backslashBin := strings.Repeat(`\`, 20) + strings.Repeat("\x01", 20) // 40 wire bytes
	expect(t, "escaped backslash and binary label", run(tcpQuery(backslashBin, "test")...), 0, "")

	expect(t, "100-byte name at limit", run(tcpQuery(strings.Repeat("a", 49), strings.Repeat("b", 50))...), 0, "")
	expect(t, "101-byte name over limit", run(tcpQuery(strings.Repeat("a", 50), strings.Repeat("b", 50))...),
		9100001, "query="+strings.Repeat("a", 50)+"."+strings.Repeat("b", 50))

	// Fallback when Name Wire is not populated on a synthetic event.
	raw := make([]byte, 128)
	synth := func(name string) *shark.Event {
		return &shark.Event{Protocol: "dns", Transport: "udp", Source: "10.0.0.1:5353", Destination: "10.0.0.53:53", Raw: raw,
			Fields: map[string]any{"Response": false, "Questions": []any{map[string]any{"Name": name, "Type": 16}}}}
	}
	expect(t, "synthetic escaped dot", run(synth(escapedDot+".test")), 9100001, "query="+escapedDot+".test")
	expect(t, "synthetic escaped binary", run(synth(strings.Repeat(`\001`, 26)+"."+strings.Repeat("a", 30))), 0, "")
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
	for _, intent := range []string{"append-data", "generic-write", "generic-all"} {
		expect(t, "exe "+intent, run(smb2Create(false, "tool.exe", intent)), 9100004, "file=tool.exe")
		expect(t, "text "+intent, run(smb2Create(false, "notes.txt", intent)), 0, "")
	}
	expect(t, "exe read", run(smb2Create(false, "tool.exe", "read-data")), 0, "")
	expect(t, "exe generic read", run(smb2Create(false, "tool.exe", "generic-read", "generic-execute")), 0, "")
	expect(t, "response", run(smb2Create(true, "tool.exe", "write-data")), 0, "")
	expect(t, "pipe", run(smb2Create(false, "PSEXESVC", "read-data", "write-data")), 9100005, "pipe=PSEXESVC")
	expect(t, "stdin pipe", run(smb2Create(false, "PSEXESVC-HOST-1-stdin", "write-data")), 0, "")
}

func TestSMBExecutableStreams(t *testing.T) {
	for _, name := range []string{"tool.exe::$DATA", "tool.EXE::$data", "tool.exe:metadata", "notes.txt:tool.exe", "notes.txt:tool.exe:$DATA"} {
		expect(t, name, run(smb2Create(false, `dir\`+name, "write-data")), 9100004, "file="+name)
	}
	for _, name := range []string{"notes.txt::$DATA", "notes.txt:metadata:$DATA", "tool.exe.txt::$DATA"} {
		expect(t, name, run(smb2Create(false, name, "write-data")), 0, "")
	}
	expect(t, "stream read", run(smb2Create(false, "tool.exe::$DATA", "read-data")), 0, "")
}

func smb2WireFrame(payload []byte) []byte {
	return append([]byte{0, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func smb2WireHeader(cmd uint16, flags uint32, mid, sid uint64, tid uint32) []byte {
	h := make([]byte, 64)
	binary.LittleEndian.PutUint32(h[0:], 0x424d53fe)
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 1)
	binary.LittleEndian.PutUint32(h[16:], flags)
	binary.LittleEndian.PutUint64(h[24:], mid)
	binary.LittleEndian.PutUint32(h[36:], tid)
	binary.LittleEndian.PutUint64(h[40:], sid)
	return h
}

func smb2UTF16LE(s string) []byte {
	out := make([]byte, len(s)*2)
	for i := 0; i < len(s); i++ {
		out[i*2] = s[i]
	}
	return out
}

func smb2WireTreeConnect(mid, sid uint64, path string) []byte {
	p := smb2UTF16LE(path)
	body := make([]byte, 8+len(p))
	binary.LittleEndian.PutUint16(body[0:], 9)
	binary.LittleEndian.PutUint16(body[4:], 72)
	binary.LittleEndian.PutUint16(body[6:], uint16(len(p)))
	copy(body[8:], p)
	return smb2WireFrame(append(smb2WireHeader(3, 0, mid, sid, 0), body...))
}

func smb2WireCreate(mid, sid uint64, tid uint32, access uint32, name string) []byte {
	n := smb2UTF16LE(name)
	body := make([]byte, 56+len(n))
	binary.LittleEndian.PutUint16(body[0:], 57)
	binary.LittleEndian.PutUint32(body[4:], 2)
	binary.LittleEndian.PutUint32(body[24:], access)
	binary.LittleEndian.PutUint32(body[36:], 1)
	binary.LittleEndian.PutUint16(body[44:], 120)
	binary.LittleEndian.PutUint16(body[46:], uint16(len(n)))
	copy(body[56:], n)
	return smb2WireFrame(append(smb2WireHeader(5, 0, mid, sid, tid), body...))
}

func smb2WireCreateResp(mid, sid uint64, tid uint32) []byte {
	body := make([]byte, 88)
	binary.LittleEndian.PutUint16(body[0:], 89)
	return smb2WireFrame(append(smb2WireHeader(5, 1, mid, sid, tid), body...))
}

func smb2WireCompound(related bool, frames ...[]byte) []byte {
	const smb2FlagRelated = 0x00000004
	var payload []byte
	for i, f := range frames {
		cmd := bytes.Clone(f[4:])
		if related && i > 0 {
			binary.LittleEndian.PutUint32(cmd[16:20], binary.LittleEndian.Uint32(cmd[16:20])|smb2FlagRelated)
		}
		if i < len(frames)-1 {
			for len(cmd)%8 != 0 {
				cmd = append(cmd, 0)
			}
			binary.LittleEndian.PutUint32(cmd[20:24], uint32(len(cmd)))
		}
		payload = append(payload, cmd...)
	}
	return smb2WireFrame(payload)
}

func TestSMBCompoundCreate(t *testing.T) {
	const (
		sid         = uint64(0x11)
		tid         = uint32(1)
		accessRead  = uint32(0x00000001)
		accessWrite = uint32(0x00000002)
	)
	for _, c := range []struct {
		name   string
		frame  []byte
		dir    int
		sid    uint64
		detail string
	}{
		{
			name:   "single exe write",
			frame:  smb2WireCreate(1, sid, tid, accessWrite, `dir\tool.exe`),
			sid:    9100004,
			detail: "file=tool.exe",
		},
		{
			name:   "single service pipe",
			frame:  smb2WireCreate(1, sid, tid, accessWrite, "PSEXESVC"),
			sid:    9100005,
			detail: "pipe=PSEXESVC",
		},
		{
			name: "related tree connect and exe write",
			frame: smb2WireCompound(true,
				smb2WireTreeConnect(1, sid, `\\srv\ADMIN$`),
				smb2WireCreate(2, sid, 0xffffffff, accessWrite, `dir\tool.exe`),
			),
			sid:    9100004,
			detail: "file=tool.exe",
		},
		{
			name: "related tree connect and service pipe",
			frame: smb2WireCompound(true,
				smb2WireTreeConnect(1, sid, `\\srv\IPC$`),
				smb2WireCreate(2, sid, 0xffffffff, accessWrite, "PSEXESVC"),
			),
			sid:    9100005,
			detail: "pipe=PSEXESVC",
		},
		{
			name: "unrelated create notes then exe write",
			frame: smb2WireCompound(false,
				smb2WireCreate(1, sid, tid, accessWrite, "notes.txt"),
				smb2WireCreate(2, sid, tid, accessWrite, "tool.exe"),
			),
			sid:    9100004,
			detail: "file=tool.exe",
		},
		{
			name: "unrelated create notes then service pipe",
			frame: smb2WireCompound(false,
				smb2WireCreate(1, sid, tid, accessWrite, "notes.txt"),
				smb2WireCreate(2, sid, tid, accessWrite, "PSEXESVC"),
			),
			sid:    9100005,
			detail: "pipe=PSEXESVC",
		},
		{
			name: "unrelated read exe then write exe",
			frame: smb2WireCompound(false,
				smb2WireCreate(1, sid, tid, accessRead, "first.exe"),
				smb2WireCreate(2, sid, tid, accessWrite, "second.exe"),
			),
			sid:    9100004,
			detail: "file=second.exe",
		},
		{
			name: "compound non-matching creates",
			frame: smb2WireCompound(false,
				smb2WireCreate(1, sid, tid, accessWrite, "notes.txt"),
				smb2WireCreate(2, sid, tid, accessRead, "tool.exe"),
			),
		},
		{
			name: "compound responses",
			frame: smb2WireCompound(false,
				smb2WireCreateResp(1, sid, tid),
				smb2WireCreateResp(2, sid, tid),
			),
			dir: 1,
		},
	} {
		events := sessionEvents(t, 445, msg{c.dir, string(c.frame)})
		decoded := 0
		for _, e := range events {
			if e.Protocol == "smb2" && e.Status == "decoded" {
				decoded++
			}
		}
		if decoded != 1 {
			for i, e := range events {
				t.Logf("%s event[%d]: proto=%q status=%q summary=%q err=%q", c.name, i, e.Protocol, e.Status, e.Summary, e.Error)
			}
			t.Fatalf("%s: got %d decoded smb2 events, want 1", c.name, decoded)
		}
		expect(t, c.name, run(events...), c.sid, c.detail)
	}

	// One compound PDU containing both a write-intent executable and a service
	// pipe should trigger both rules.
	bothFrame := smb2WireCompound(false,
		smb2WireCreate(1, sid, tid, accessWrite, "tool.exe"),
		smb2WireCreate(2, sid, tid, accessWrite, "PSEXESVC"),
	)
	bothEvents := sessionEvents(t, 445, msg{0, string(bothFrame)})
	decoded := 0
	for _, e := range bothEvents {
		if e.Protocol == "smb2" && e.Status == "decoded" {
			decoded++
		}
	}
	if decoded != 1 {
		t.Fatalf("both: got %d decoded smb2 events, want 1", decoded)
	}
	got := run(bothEvents...)
	if len(got) != 2 || got[0].SignatureID != 9100004 || got[0].Detail != "file=tool.exe" || got[1].SignatureID != 9100005 || got[1].Detail != "pipe=PSEXESVC" {
		t.Fatalf("both: got %d alerts: %+v", len(got), got)
	}
}

func TestEngineAlertFields(t *testing.T) {
	e := smb2Create(false, "PSEXESVC")
	e.Timestamp = time.Unix(1700000000, 123)
	e.Domain.Encapsulation = "/vlan:10"
	got := run(e)
	if len(got) != 1 {
		t.Fatalf("got %d alerts", len(got))
	}
	a := got[0]
	want := Alert{TsNs: 1700000000_000000123, CommunityID: a.CommunityID, Source: SourceRule, Type: TypeAlert, SignatureID: 9100005,
		Signature: "OMNIEL SMB PsExec-style service pipe opened", Category: "Lateral movement", Severity: SeverityHigh,
		Transport: "tcp", SrcIP: "172.16.66.1", SrcPort: 52445, DstIP: "172.16.66.36", DstPort: 445, AppProto: "smb2", Detail: "pipe=PSEXESVC", Encapsulation: "/vlan:10"}
	if *a != want || a.CommunityID == "" {
		t.Errorf("got %+v", *a)
	}
}

func TestLargeUpload(t *testing.T) {
	sink := &alerts{}
	g := NewEngine(sink, BuiltinRules())
	flow := func(src, dst string, up uint64) *pipeline.FlowRecord {
		return &pipeline.FlowRecord{CommunityID: "1:x", Transport: "tcp", SrcIP: src, DstIP: dst, SrcPort: 50000, DstPort: 443, VLAN: 10, LastSeenNs: 42, Bytes: [2]uint64{up, 10}}
	}
	g.WriteFlow(0, flow("10.0.0.1", "8.8.8.8", 2<<30))
	g.WriteFlow(0, flow("10.0.0.1", "10.0.0.2", 2<<30))
	g.WriteFlow(0, flow("10.0.0.1", "8.8.8.8", 1<<20))
	if len(sink.list) != 1 || sink.list[0].SignatureID != 9100008 || sink.list[0].CommunityID != "1:x" || sink.list[0].TsNs != 42 || sink.list[0].Encapsulation != "/vlan:10" {
		t.Fatalf("got %d alerts: %+v", len(sink.list), sink.list)
	}
}

// A capture that begins with server traffic takes the server for the client.
// The ports and the missing SYN tell, and the internal host's bytes count.
func TestLargeUploadServerSeenFirst(t *testing.T) {
	const syn, ack = 0x02, 0x10
	for _, c := range []struct {
		name             string
		transport        string
		src, dst         string
		srcPort, dstPort uint16
		flags            [2]uint8
		bytes            [2]uint64
		detail           string
	}{
		{"tcp", "tcp", "8.8.8.8", "10.0.0.1", 443, 50000, [2]uint8{syn | ack, ack}, [2]uint64{10, 2 << 30}, "client_bytes=2147483648 server_bytes=10"},
		{"udp", "udp", "8.8.8.8", "10.0.0.1", 443, 50000, [2]uint8{}, [2]uint64{10, 2 << 30}, "client_bytes=2147483648 server_bytes=10"},
		{"download", "tcp", "8.8.8.8", "10.0.0.1", 443, 50000, [2]uint8{syn | ack, ack}, [2]uint64{2 << 30, 10}, ""},
		{"external client", "tcp", "8.8.8.8", "10.0.0.1", 50000, 443, [2]uint8{ack, ack}, [2]uint64{10, 2 << 30}, ""},
		{"external client with handshake", "tcp", "8.8.8.8", "10.0.0.1", 20000, 40000, [2]uint8{syn | ack, syn | ack}, [2]uint64{10, 2 << 30}, ""},
		{"internal client on a low port", "tcp", "10.0.0.1", "8.8.8.8", 20000, 40000, [2]uint8{ack, ack}, [2]uint64{2 << 30, 10}, "client_bytes=2147483648 server_bytes=10"},
		{"both internal", "tcp", "10.0.0.2", "10.0.0.1", 443, 50000, [2]uint8{ack, ack}, [2]uint64{10, 2 << 30}, ""},
	} {
		sink := &alerts{}
		NewEngine(sink, BuiltinRules()).WriteFlow(0, &pipeline.FlowRecord{Transport: c.transport, SrcIP: c.src, DstIP: c.dst,
			SrcPort: c.srcPort, DstPort: c.dstPort, TCPFlags: c.flags, Bytes: c.bytes})
		detail := ""
		if len(sink.list) == 1 {
			detail = sink.list[0].Detail
		}
		if len(sink.list) > 1 || detail != c.detail {
			t.Errorf("%s: %d alerts, detail %q, want %q", c.name, len(sink.list), detail, c.detail)
		}
	}
}
