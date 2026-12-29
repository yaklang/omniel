package intel

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/yaklang/omniel/internal/capture"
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
