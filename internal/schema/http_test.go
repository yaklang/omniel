package schema

import (
	"context"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
)

// Body lengths count the body bytes, not the chunk framing.
func TestHTTPBodyLengthFromCapture(t *testing.T) {
	const (
		request  = "POST / HTTP/1.1\r\nHost: example.test\r\n"
		response = "HTTP/1.1 200 OK\r\n"
	)
	for _, tt := range []struct {
		name, req, resp   string
		reqBody, respBody uint64
	}{
		{"content length", "Content-Length: 5\r\n\r\nhello", "Content-Length: 2\r\n\r\nok", 5, 2},
		{"chunked", "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3;x=y\r\nabc\r\n0\r\n\r\n",
			"Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Trailer: v\r\n\r\n", 8, 2},
		{"empty chunked", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			seq := [2]uint32{1000, 2000}
			var frames [][]gopacket.SerializableLayer
			segment := func(dir int, syn, ack bool, payload string) {
				ips, ports := [2]string{"192.0.2.1", "192.0.2.2"}, [2]layers.TCPPort{40000, 80}
				f := udp4(hostMAC, serverMAC, ips[dir], ips[1-dir], 0, 0, gopacket.Payload(payload))
				ip := f[1].(*layers.IPv4)
				ip.Protocol = layers.IPProtocolTCP
				tcp := &layers.TCP{SrcPort: ports[dir], DstPort: ports[1-dir], Seq: seq[dir], Ack: seq[1-dir],
					SYN: syn, ACK: ack, PSH: payload != "", Window: 65535}
				tcp.SetNetworkLayerForChecksum(ip)
				f[2] = tcp
				frames = append(frames, f)
				seq[dir] += uint32(len(payload))
				if syn {
					seq[dir]++
				}
			}
			segment(0, true, false, "")
			segment(1, true, true, "")
			segment(0, false, true, "")
			segment(0, false, true, request+tt.req)
			segment(1, false, true, response+tt.resp)

			m, rows := collect()
			if _, err := shark.Analyze(context.Background(), lanCapture(t, frames...), func(e *shark.Event) error { m.Event(e); return nil }); err != nil {
				t.Fatal(err)
			}
			m.Close()
			if len(*rows) != 1 {
				t.Fatalf("got %d rows: %+v", len(*rows), *rows)
			}
			r := (*rows)[0].(*HTTP)
			if r.Method != "POST" || r.StatusCode != 200 || r.ReqBodyLen != tt.reqBody || r.RespBodyLen != tt.respBody {
				t.Fatalf("got %+v, want body lengths %d and %d", r, tt.reqBody, tt.respBody)
			}
		})
	}
}
