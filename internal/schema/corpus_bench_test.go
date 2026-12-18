package schema

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

// BenchmarkCorpusPerPacket maps every event of the captures in
// $OMNIEL_CORPUS through a fresh Mapper per pass and buffers the rows per
// table like the sink does; ns/pkt is the capture-core cost per packet.
func BenchmarkCorpusPerPacket(b *testing.B) {
	dir := os.Getenv("OMNIEL_CORPUS")
	if dir == "" {
		b.Skip("OMNIEL_CORPUS not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*", "*.pcap*"))
	var events []*shark.Event
	packets := 0
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := shark.Analyze(context.Background(), f, func(e *shark.Event) error { events = append(events, e); return nil }, pcaputil.WithCaptureReplayClock()); err != nil {
			b.Fatal(err)
		}
		f.Seek(0, 0)
		r, err := pcaputil.NewCaptureReader(f)
		if err != nil {
			b.Fatal(err)
		}
		for {
			if _, _, err := r.ReadPacketData(); err != nil {
				break
			}
			packets++
		}
		f.Close()
	}
	rate, _ := strconv.Atoi(os.Getenv("RATE"))
	rows := 0
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bufs := map[string][]Row{}
		m := NewMapper(func(r Row) { t := r.Table(); bufs[t] = append(bufs[t], r); rows++ })
		m.ProtocolEventsPerSec = rate
		for _, e := range events {
			m.Event(e)
		}
		m.Close()
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(packets), "ns/pkt")
	b.ReportMetric(float64(rows)/float64(b.N), "rows/pass")
	b.ReportMetric(float64(len(events)), "events")
	b.ReportMetric(float64(packets), "pkts")
}
