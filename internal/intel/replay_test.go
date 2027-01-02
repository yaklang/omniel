package intel

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
)

// Exercise the same worker and shark field projections as live capture.
func TestWorkerReplay(t *testing.T) {
	g, r := fixture(t)
	w, err := capture.NewWorker(0, capture.Options{Events: g, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
	if err != nil {
		t.Fatal(err)
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(192, 0, 2, 9)}
	ts := time.Unix(1800000000, 0)
	send := func(transport, payload gopacket.SerializableLayer) {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, transport, payload); err != nil {
			t.Fatal(err)
		}
		wire := buf.Bytes()
		w.Feed(wire, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
		ts = ts.Add(time.Millisecond)
	}
	ip.Protocol = layers.IPProtocolUDP
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	udp.SetNetworkLayerForChecksum(ip)
	q := layers.DNSQuestion{Name: []byte("sub.omniel.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}
	msg := &layers.DNS{ID: 21, RD: true, Questions: []layers.DNSQuestion{q}}
	send(udp, msg)
	ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	udp.SrcPort, udp.DstPort = udp.DstPort, udp.SrcPort
	msg.QR = true
	msg.Answers = []layers.DNSResourceRecord{{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60, IP: net.IPv4(192, 0, 2, 7)}}
	send(udp, msg)

	ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	ip.Protocol = layers.IPProtocolTCP
	tcp := &layers.TCP{SrcPort: 44000, DstPort: 80, Seq: 1, ACK: true, PSH: true, Window: 65535}
	tcp.SetNetworkLayerForChecksum(ip)
	send(tcp, gopacket.Payload("GET /a?b=2 HTTP/1.1\r\nHost: sub.omniel.test\r\n\r\n"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if stats := w.Stats(); stats.SinkErrors+stats.FeedErrors != 0 {
		t.Fatal(stats)
	}
	for _, a := range r.alerts {
		if a.CommunityID == "" {
			t.Fatalf("missing Community ID: %+v", a)
		}
		t.Log(a.AppProto, a.CommunityID, a.Detail)
	}
	r.check(t, "query", "answer", "host", "url", "dst_ip", "dst_ip")
}

func TestDTLSReplay(t *testing.T) {
	g, r := engine(t, "domain", "omniel.test")
	w, err := capture.NewWorker(0, capture.Options{Events: g, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
	if err != nil {
		t.Fatal(err)
	}
	const name = "sub.omniel.test"
	n := byte(len(name))
	ext := append([]byte{0, 0, 0, n + 5, 0, n + 3, 0, 0, n}, name...)
	hello := append([]byte{0xfe, 0xfd}, make([]byte, 32)...)                            // version, random
	hello = append(hello, 0, 0, 0, 2, 0xc0, 0x2b, 1, 0, 0, byte(len(ext)))              // session, cookie, suites, compression
	hello = append(hello, ext...)                                                       // SNI
	size := byte(len(hello))                                                            // one unfragmented message
	msg := append([]byte{1, 0, 0, size, 0, 0, 0, 0, 0, 0, 0, size}, hello...)           // handshake header
	rec := append([]byte{22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, size + 12}, msg...) // record header

	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(192, 0, 2, 9)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4433}
	udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, udp, gopacket.Payload(rec)); err != nil {
		t.Fatal(err)
	}
	wire := buf.Bytes()
	for i := range 2 { // the retransmission does not alert again
		w.Feed(wire, gopacket.CaptureInfo{Timestamp: time.Unix(1800000000, int64(i)), CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r.check(t, "sni")
}

func TestHTTP2RequestReplay(t *testing.T) {
	for _, proto := range []string{"http2", "grpc"} {
		t.Run(proto, func(t *testing.T) {
			g, r := engine(t, "domain", "omniel.test", "url", "http://sub.omniel.test/a?b=2")
			w, err := capture.NewWorker(0, capture.Options{Events: g, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
			if err != nil {
				t.Fatal(err)
			}
			var payload, block bytes.Buffer
			payload.WriteString(http2.ClientPreface)
			fr := http2.NewFramer(&payload, nil)
			if err := fr.WriteSettings(); err != nil {
				t.Fatal(err)
			}
			enc := hpack.NewEncoder(&block)
			enc.WriteField(hpack.HeaderField{Name: ":method", Value: "POST"})
			enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "http"})
			enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "Sub.Omniel.test:80"})
			enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/a?b=2"})
			if proto == "grpc" {
				enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "application/grpc"})
			}
			if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
				t.Fatal(err)
			}
			ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(192, 0, 2, 9)}
			tcp := &layers.TCP{SrcPort: 44000, DstPort: 80, Seq: 1, ACK: true, PSH: true, Window: 65535}
			tcp.SetNetworkLayerForChecksum(ip)
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(payload.Bytes())); err != nil {
				t.Fatal(err)
			}
			wire := buf.Bytes()
			w.Feed(wire, gopacket.CaptureInfo{Timestamp: time.Unix(1800000000, 0), CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			for _, a := range r.alerts {
				if a.AppProto != proto || a.CommunityID == "" {
					t.Fatalf("bad metadata %+v", a)
				}
			}
			r.check(t, "host", "url")
		})
	}
}

func TestHTTPOmittedPayloadReplay(t *testing.T) {
	type segment struct {
		fromServer bool
		payload    string
	}
	for _, c := range []struct {
		name     string
		segments []segment
		want     []string
	}{
		{
			name: "fixed content-length over limit",
			segments: []segment{
				{payload: "POST /a?b=2 HTTP/1.1\r\nHost: sub.omniel.test\r\nContent-Length: 20000000\r\n\r\n"},
			},
			want: []string{"host", "url"},
		},
		{
			name: "chunked size over limit",
			segments: []segment{
				{payload: "POST /a?b=2 HTTP/1.1\r\nHost: sub.omniel.test\r\nTransfer-Encoding: chunked\r\n\r\n1000001\r\n"},
			},
			want: []string{"host", "url"},
		},
		{
			name: "response over limit",
			segments: []segment{
				{payload: "GET /ok HTTP/1.1\r\nHost: benign.example\r\n\r\n"},
				{fromServer: true, payload: "HTTP/1.1 200 OK\r\nContent-Length: 20000000\r\n\r\n"},
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, r := engine(t, "domain", "omniel.test", "url", "http://sub.omniel.test/a?b=2")
			omitted := 0
			sink := eventFunc(func(core int, e *shark.Event) error {
				if e.Protocol == "http" && e.Status == "limited" && e.Completeness == "headers" && e.ExpertCode == "HTTPPayloadOmitted" {
					omitted++
				}
				return g.WriteEvent(core, e)
			})
			w, err := capture.NewWorker(0, capture.Options{Events: sink, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
			if err != nil {
				t.Fatal(err)
			}
			ts := time.Unix(1800000000, 0)
			var seq [2]uint32
			seq[0], seq[1] = 1, 1
			for _, seg := range c.segments {
				srcIP, dstIP := net.IPv4(198, 51, 100, 1), net.IPv4(192, 0, 2, 9)
				srcPort, dstPort := layers.TCPPort(44000), layers.TCPPort(80)
				dir := 0
				if seg.fromServer {
					srcIP, dstIP = dstIP, srcIP
					srcPort, dstPort = dstPort, srcPort
					dir = 1
				}
				ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
				tcp := &layers.TCP{SrcPort: srcPort, DstPort: dstPort, Seq: seq[dir], Ack: seq[1-dir], ACK: true, PSH: true, Window: 65535}
				tcp.SetNetworkLayerForChecksum(ip)
				buf := gopacket.NewSerializeBuffer()
				if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(seg.payload)); err != nil {
					t.Fatal(err)
				}
				wire := buf.Bytes()
				w.Feed(wire, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
				seq[dir] += uint32(len(seg.payload))
				ts = ts.Add(time.Millisecond)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if omitted != 1 {
				t.Fatalf("got %d HTTPPayloadOmitted events, want 1", omitted)
			}
			r.check(t, c.want...)
		})
	}
}

type eventFunc func(core int, e *shark.Event) error

func (f eventFunc) WriteEvent(core int, e *shark.Event) error { return f(core, e) }
func (eventFunc) WriteFlow(int, *pipeline.FlowRecord) error   { return nil }
func (eventFunc) Close() error                                { return nil }

func TestDoHAndIPPReplay(t *testing.T) {
	const (
		dnsQuestion = "\x01a\x05query\x04test\x00\x00\x01\x00\x01"
		dnsQuery    = "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + dnsQuestion
		dnsAnswer   = "\x00\x00\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + dnsQuestion +
			"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x10"
		ippPayload = "\x02\x00\x00\x0b\x00\x00\x00\x01\x03"
	)
	dnsB64 := base64.RawURLEncoding.EncodeToString([]byte(dnsQuery))

	var h2Post bytes.Buffer
	h2Post.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&h2Post, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	enc.WriteField(hpack.HeaderField{Name: ":method", Value: "POST"})
	enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "http"})
	enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "sub.omniel.test"})
	enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/dns-query"})
	enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "application/dns-message"})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteData(1, true, []byte(dnsQuery)); err != nil {
		t.Fatal(err)
	}

	type segment struct {
		fromServer bool
		payload    []byte
	}
	for _, c := range []struct {
		name      string
		wantProto string
		segments  []segment
		want      []string
	}{
		{
			name:      "http1 doh get",
			wantProto: "doh",
			segments: []segment{
				{payload: []byte(fmt.Sprintf("GET /lookup?dns=%s HTTP/1.1\r\nHost: sub.omniel.test\r\n\r\n", dnsB64))},
			},
			want: []string{"host", "url", "query"},
		},
		{
			name:      "http1 doh post and response",
			wantProto: "doh",
			segments: []segment{
				{payload: []byte(fmt.Sprintf("POST /dns-query HTTP/1.1\r\nHost: sub.omniel.test\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n%s", len(dnsQuery), dnsQuery))},
				{fromServer: true, payload: []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n%s", len(dnsAnswer), dnsAnswer))},
			},
			want: []string{"host", "url", "query", "answer"},
		},
		{
			name:      "http2 doh post",
			wantProto: "doh",
			segments: []segment{
				{payload: h2Post.Bytes()},
			},
			want: []string{"host", "url", "query"},
		},
		{
			name:      "http1 ipp post",
			wantProto: "ipp",
			segments: []segment{
				{payload: []byte(fmt.Sprintf("POST /ipp/print HTTP/1.1\r\nHost: sub.omniel.test\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n%s", len(ippPayload), ippPayload))},
			},
			want: []string{"host", "url"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, r := engine(t,
				"domain", "omniel.test",
				"domain", "query.test",
				"ip", "192.0.2.16",
				"url", "http://sub.omniel.test/lookup?dns="+dnsB64,
				"url", "http://sub.omniel.test/dns-query",
				"url", "http://sub.omniel.test/ipp/print",
			)
			matchedProto := 0
			sink := eventFunc(func(core int, e *shark.Event) error {
				if e.Protocol == c.wantProto && e.Status == "decoded" {
					matchedProto++
				}
				return g.WriteEvent(core, e)
			})
			w, err := capture.NewWorker(0, capture.Options{Events: sink, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
			if err != nil {
				t.Fatal(err)
			}
			ts := time.Unix(1800000000, 0)
			var seq [2]uint32
			seq[0], seq[1] = 1, 1
			for _, seg := range c.segments {
				srcIP, dstIP := net.IPv4(198, 51, 100, 1), net.IPv4(192, 0, 2, 9)
				srcPort, dstPort := layers.TCPPort(44000), layers.TCPPort(80)
				dir := 0
				if seg.fromServer {
					srcIP, dstIP = dstIP, srcIP
					srcPort, dstPort = dstPort, srcPort
					dir = 1
				}
				ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
				tcp := &layers.TCP{SrcPort: srcPort, DstPort: dstPort, Seq: seq[dir], Ack: seq[1-dir], ACK: true, PSH: true, Window: 65535}
				tcp.SetNetworkLayerForChecksum(ip)
				buf := gopacket.NewSerializeBuffer()
				if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(seg.payload)); err != nil {
					t.Fatal(err)
				}
				wire := buf.Bytes()
				w.Feed(wire, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
				seq[dir] += uint32(len(seg.payload))
				ts = ts.Add(time.Millisecond)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if matchedProto == 0 {
				t.Fatalf("expected at least one decoded %q event", c.wantProto)
			}
			r.check(t, c.want...)
		})
	}
}

func TestRequestTargetDomainReplay(t *testing.T) {
	var h2Abs bytes.Buffer
	h2Abs.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&h2Abs, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
	enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "http"})
	enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "other.example"})
	enc.WriteField(hpack.HeaderField{Name: ":path", Value: "http://sub.target.test/p"})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name    string
		payload []byte
	}{
		{"http11 absolute", []byte("GET http://sub.target.test/p HTTP/1.1\r\nHost: other.example\r\n\r\n")},
		{"http10 absolute", []byte("GET http://sub.target.test/p HTTP/1.0\r\n\r\n")},
		{"http11 connect", []byte("CONNECT sub.target.test:443 HTTP/1.1\r\nHost: other.example\r\n\r\n")},
		{"http10 connect", []byte("CONNECT sub.target.test:443 HTTP/1.0\r\n\r\n")},
		{"http2 absolute", h2Abs.Bytes()},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, r := engine(t, "domain", "target.test")
			w, err := capture.NewWorker(0, capture.Options{Events: g, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
			if err != nil {
				t.Fatal(err)
			}
			ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(192, 0, 2, 9)}
			tcp := &layers.TCP{SrcPort: 44000, DstPort: 80, Seq: 1, ACK: true, PSH: true, Window: 65535}
			tcp.SetNetworkLayerForChecksum(ip)
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(c.payload)); err != nil {
				t.Fatal(err)
			}
			wire := buf.Bytes()
			w.Feed(wire, gopacket.CaptureInfo{Timestamp: time.Unix(1800000000, 0), CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			r.check(t, "host")
		})
	}
}

func TestLongDomainSuffixReplay(t *testing.T) {
	longHost := strings.Repeat("a", 250) + ".omniel.test"

	// Build a minimal RFC 1035 DNS query whose escaped presentation name exceeds 254 bytes.
	var dnsWire bytes.Buffer
	dnsWire.Write([]byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	dnsWire.WriteByte(32)
	dnsWire.Write(bytes.Repeat([]byte{0x01}, 32))
	dnsWire.WriteByte(32)
	dnsWire.Write(bytes.Repeat([]byte{0x01}, 32))
	dnsWire.Write([]byte{6, 'o', 'm', 'n', 'i', 'e', 'l', 4, 't', 'e', 's', 't', 0, 0x00, 0x01, 0x00, 0x01})

	// Build a minimal HTTP/2 request with a >254-byte :authority.
	var h2Long bytes.Buffer
	h2Long.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&h2Long, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
	enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "http"})
	enc.WriteField(hpack.HeaderField{Name: ":authority", Value: longHost})
	enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/"})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}

	// Build a minimal TLS ClientHello with a >254-byte SNI.
	sniLen := len(longHost)
	ext := []byte{
		0x00, 0x00, byte((sniLen + 5) >> 8), byte(sniLen + 5),
		byte((sniLen + 3) >> 8), byte(sniLen + 3),
		0x00, byte(sniLen >> 8), byte(sniLen),
	}
	ext = append(ext, longHost...)
	hello := append([]byte{0x03, 0x03}, make([]byte, 32)...) // TLS 1.2 legacy version + random
	hello = append(hello, 0x00, 0x00, 0x02, 0xc0, 0x2b, 0x01, 0x00, byte(len(ext)>>8), byte(len(ext)))
	hello = append(hello, ext...)
	hs := append([]byte{0x01, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}, hello...)
	tlsRec := append([]byte{22, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)

	for _, c := range []struct {
		name    string
		udp     bool
		dstPort uint16
		payload []byte
		want    string
	}{
		{"dns escaped label", true, 53, dnsWire.Bytes(), "query"},
		{"http11 long host", false, 80, []byte("GET / HTTP/1.1\r\nHost: " + longHost + "\r\n\r\n"), "host"},
		{"http2 long authority", false, 80, h2Long.Bytes(), "host"},
		{"tls long sni", false, 443, tlsRec, "sni"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, r := engine(t, "domain", "omniel.test")
			w, err := capture.NewWorker(0, capture.Options{Events: g, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
			if err != nil {
				t.Fatal(err)
			}
			ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(192, 0, 2, 9)}
			var transport gopacket.SerializableLayer
			if c.udp {
				ip.Protocol = layers.IPProtocolUDP
				u := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(c.dstPort)}
				u.SetNetworkLayerForChecksum(ip)
				transport = u
			} else {
				ip.Protocol = layers.IPProtocolTCP
				tc := &layers.TCP{SrcPort: 44000, DstPort: layers.TCPPort(c.dstPort), Seq: 1, ACK: true, PSH: true, Window: 65535}
				tc.SetNetworkLayerForChecksum(ip)
				transport = tc
			}
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, transport, gopacket.Payload(c.payload)); err != nil {
				t.Fatal(err)
			}
			wire := buf.Bytes()
			w.Feed(wire, gopacket.CaptureInfo{Timestamp: time.Unix(1800000000, 0), CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			r.check(t, c.want)
		})
	}
}
