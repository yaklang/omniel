package asset

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
)

type nopSink struct{}

func (nopSink) WriteEvent(int, *shark.Event) error                                   { return nil }
func (nopSink) WriteFlow(int, *pipeline.FlowRecord) error                            { return nil }
func (nopSink) Close() error                                                         { return nil }
func (nopSink) WritePacket(int, gopacket.CaptureInfo, layers.LinkType, []byte) error { return nil }

type packet struct {
	data []byte
	ci   gopacket.CaptureInfo
}

type capFile struct {
	link    layers.LinkType
	packets []packet
}

// BenchmarkReplay runs the capture worker over $OMNIEL_ASSET_PCAPS with a
// no-op sink (base) and with the collector as event and packet sink
// (assets); the difference is the inventory's cost per packet.
func BenchmarkReplay(b *testing.B) {
	var files []capFile
	for _, g := range strings.Split(os.Getenv("OMNIEL_ASSET_PCAPS"), ",") {
		paths, _ := filepath.Glob(g)
		for _, p := range paths {
			f, err := os.Open(p)
			if err != nil {
				b.Fatal(err)
			}
			src, link := packetSource(b, f)
			cf := capFile{link: link}
			for {
				data, ci, err := src.ReadPacketData()
				if err == io.EOF {
					break
				}
				if err != nil {
					b.Fatal(err)
				}
				cf.packets = append(cf.packets, packet{append([]byte(nil), data...), ci})
			}
			f.Close()
			files = append(files, cf)
		}
	}
	if len(files) == 0 {
		b.Skip("set OMNIEL_ASSET_PCAPS")
	}
	run := func(b *testing.B, sink func() (pipeline.EventSink, pipeline.PacketSink)) {
		n := 0
		for range b.N {
			events, packets := sink()
			for _, cf := range files {
				w, err := capture.NewWorker(0, capture.Options{Packets: packets, Events: events, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
				if err != nil {
					b.Fatal(err)
				}
				for _, p := range cf.packets {
					w.Feed(p.data, p.ci, cf.link)
				}
				w.Close()
				n += len(cf.packets)
			}
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(n), "ns/pkt")
	}
	// The timed variants measure time spent inside the sink calls, with
	// the caches as warm as in production; timed-base is the timer's own
	// cost.
	timedRun := func(b *testing.B, mk func() sinks) {
		var spent time.Duration
		run(b, func() (pipeline.EventSink, pipeline.PacketSink) {
			t := &timed{s: mk(), spent: &spent}
			return t, t
		})
		b.ReportMetric(float64(spent.Nanoseconds())/float64(b.N*total(files)), "sink-ns/pkt")
	}
	b.Run("base", func(b *testing.B) {
		run(b, func() (pipeline.EventSink, pipeline.PacketSink) { return nopSink{}, nopSink{} })
	})
	b.Run("assets", func(b *testing.B) {
		run(b, func() (pipeline.EventSink, pipeline.PacketSink) {
			c := NewCollector(Config{})
			return c, c
		})
	})
	b.Run("timed-base", func(b *testing.B) { timedRun(b, func() sinks { return nopSink{} }) })
	b.Run("timed-assets", func(b *testing.B) { timedRun(b, func() sinks { return NewCollector(Config{}) }) })
}

type sinks interface {
	pipeline.EventSink
	pipeline.PacketSink
}

type timed struct {
	s       sinks
	spent   *time.Duration
	scratch []byte
}

func (t *timed) WriteEvent(core int, e *shark.Event) error {
	start := time.Now()
	err := t.s.WriteEvent(core, e)
	*t.spent += time.Since(start)
	return err
}

func (t *timed) WriteFlow(core int, f *pipeline.FlowRecord) error {
	start := time.Now()
	err := t.s.WriteFlow(core, f)
	*t.spent += time.Since(start)
	return err
}

func (t *timed) CloseTCPFlow(core int, f pipeline.TCPFlowClose) {
	cs, ok := t.s.(pipeline.TCPFlowCloseSink)
	if !ok {
		return
	}
	start := time.Now()
	cs.CloseTCPFlow(core, f)
	*t.spent += time.Since(start)
}

// WritePacket first copies the frame untimed, as the PCAP store does
// before the inventory sees it in production.
func (t *timed) WritePacket(core int, ci gopacket.CaptureInfo, link layers.LinkType, data []byte) error {
	t.scratch = append(t.scratch[:0], data...)
	start := time.Now()
	err := t.s.WritePacket(core, ci, link, data)
	*t.spent += time.Since(start)
	return err
}

func (t *timed) Close() error { return nil }

func total(files []capFile) int {
	n := 0
	for _, f := range files {
		n += len(f.packets)
	}
	return n
}

func BenchmarkWritePacket(b *testing.B) {
	c := NewCollector(Config{})
	ci := gopacket.CaptureInfo{Timestamp: t0}
	ack, syn := frame(nil, 64, false), frame(nil, 64, true)
	b.Run("ack", func(b *testing.B) {
		for range b.N {
			c.WritePacket(0, ci, layers.LinkTypeEthernet, ack)
		}
	})
	b.Run("syn", func(b *testing.B) {
		for range b.N {
			c.WritePacket(0, ci, layers.LinkTypeEthernet, syn)
		}
	})
}

// recorder keeps what a replay hands the sinks.
type recorder struct {
	events  []*shark.Event
	flows   []pipeline.FlowRecord
	packets int
}

func (r *recorder) WriteEvent(_ int, e *shark.Event) error {
	r.events = append(r.events, e)
	return nil
}
func (r *recorder) WriteFlow(_ int, f *pipeline.FlowRecord) error {
	r.flows = append(r.flows, *f)
	return nil
}
func (r *recorder) Close() error { return nil }
func (r *recorder) WritePacket(int, gopacket.CaptureInfo, layers.LinkType, []byte) error {
	r.packets++
	return nil
}

// BenchmarkCollector isolates the inventory from shark: it replays the
// events, flows and frames one capture produced into a fresh collector.
func BenchmarkCollector(b *testing.B) {
	var paths []string
	for _, g := range strings.Split(os.Getenv("OMNIEL_ASSET_PCAPS"), ",") {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	if len(paths) == 0 {
		b.Skip("set OMNIEL_ASSET_PCAPS")
	}
	rec := &recorder{}
	var frames []capFile
	for _, p := range paths {
		f, _ := os.Open(p)
		src, link := packetSource(b, f)
		cf := capFile{link: link}
		for {
			data, ci, err := src.ReadPacketData()
			if err != nil {
				break
			}
			cf.packets = append(cf.packets, packet{append([]byte(nil), data...), ci})
		}
		f.Close()
		frames = append(frames, cf)
		w, _ := capture.NewWorker(0, capture.Options{Packets: rec, Events: rec, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
		for _, p := range cf.packets {
			w.Feed(p.data, p.ci, cf.link)
		}
		w.Close()
	}
	b.ResetTimer()
	for range b.N {
		c := NewCollector(Config{})
		for _, cf := range frames {
			for _, p := range cf.packets {
				c.WritePacket(0, p.ci, cf.link, p.data)
			}
		}
		for _, e := range rec.events {
			c.WriteEvent(0, e)
		}
		for i := range rec.flows {
			c.WriteFlow(0, &rec.flows[i])
		}
		c.Drain()
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*rec.packets), "ns/pkt")
	b.ReportMetric(float64(rec.packets), "pkts")
	b.ReportMetric(float64(len(rec.events)), "events")
	b.ReportMetric(float64(len(rec.flows)), "flows")
}
