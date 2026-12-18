package intel

import (
	"fmt"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
)

type discard struct{}

func (discard) WriteAlert(*detect.Alert) error            { return nil }
func (discard) WriteEvent(int, *shark.Event) error        { return nil }
func (discard) WriteFlow(int, *pipeline.FlowRecord) error { return nil }
func (discard) Close() error                              { return nil }

// BenchmarkMillion measures the complete EventSink call. Rotate inputs
// so a miss isn't always a lookup in the same hot map bucket.
func BenchmarkMillion(b *testing.B) {
	x := new(index)
	add := func(t, v string) {
		if err := x.add(Indicator{Type: t, Value: v, Source: "million"}); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < 200000; i++ {
		n := strconv.Itoa(i)
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		add("ip", addr.String())
		if i%2 == 0 {
			add("domain", "api.site"+n+".example")
		} else {
			add("domain", "site"+n+".example")
		}
		add("url", "http://site"+n+".example/a")
		add("ja3", fmt.Sprintf("%032x", i))
		add("ja4", fmt.Sprintf("t13d1516h2_123456789abc_%012x", i))
	}
	add("cidr", "192.0.2.0/24")
	add("cidr", "2001:db8::/32")
	f := new(feed)
	f.current.Store(x)
	g := &Engine{sink: discard{}, feeds: []*feed{f}}
	for _, size := range []int{64, 4096} {
		b.Run(strconv.Itoa(size), func(b *testing.B) { benchEvents(b, g, size) })
	}
}

func benchEvents(b *testing.B, g *Engine, size int) {
	flows := make([]pipeline.FlowRecord, size)
	dns, answer, tls, http := make([]shark.Event, size), make([]shark.Event, size), make([]shark.Event, size), make([]shark.Event, size)
	for i := range flows {
		addr := netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)}).String()
		flows[i] = pipeline.FlowRecord{SrcIP: addr, DstIP: "203.0.113.25", Transport: "tcp"}
		name := "www.safe" + strconv.Itoa(i) + ".example"
		ev := shark.Event{Protocol: "dns", Status: "decoded", Timestamp: time.Unix(1800000000, 0), Source: "192.0.2.1:3456", Destination: "192.0.2.2:53", Transport: "udp"}
		dns[i] = ev
		dns[i].Fields = map[string]any{"Response": false, "Questions": []map[string]any{{"Name": name}}}
		answer[i] = ev
		answer[i].Fields = map[string]any{"Response": true, "Answers": []map[string]any{{"Address": addr}}}
		tls[i] = ev
		tls[i].Protocol = "tls"
		tls[i].Session = map[string]any{"Handshake Messages": []map[string]any{{"Type": byte(1)}}, "SNI": name,
			"JA3": "0149f47eabf9a20d0893e2a44e5a6323", "JA4": "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6"}
		http[i] = ev
		http[i].Protocol = "http"
		http[i].Fields = map[string]any{"Message": map[string]any{"HTTP Request": map[string]any{
			"FirstLine": map[string]any{"Path": "/index.html"}, "Headers": []any{"Host: " + name, "Accept: */*"}}}}
	}
	hit := dns[0]
	hit.Fields = map[string]any{"Questions": []map[string]any{{"Name": "www.site123.example"}}}
	for _, c := range []struct {
		name   string
		events []shark.Event
	}{
		{"conn", nil}, {"dns", dns}, {"answer", answer}, {"tls", tls}, {"http", http}, {"dns-hit", []shark.Event{hit}},
	} {
		if c.name == "dns-hit" && size != 64 {
			continue
		}
		for _, s := range []struct {
			name string
			sink pipeline.EventSink
		}{{"off", discard{}}, {"on", g}} {
			b.Run(c.name+"/"+s.name, func(b *testing.B) {
				b.ReportAllocs()
				if c.events == nil {
					for i := 0; i < b.N; i++ {
						s.sink.WriteFlow(0, &flows[i&(size-1)])
					}
				} else {
					for i := 0; i < b.N; i++ {
						s.sink.WriteEvent(0, &c.events[i&(len(c.events)-1)])
					}
				}
			})
		}
	}
}
