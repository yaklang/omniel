// Package capture runs one shark analyzer per core. Frames reach a core either
// from an AF_PACKET TPACKET_V3 fanout socket (live) or from a caller that
// partitions offline traffic with FlowHash; both paths share Worker.
package capture

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/pipeline"
)

// Options are shared by every core. Nil sinks are skipped.
type Options struct {
	Packets pipeline.PacketSink
	Events  pipeline.EventSink
	// Reassembly limits of each core's TCP flow table (MaxFlows is per
	// core). AllowIncomplete is always set: live traffic has gaps.
	Reassembly pcaputil.TCPReassemblyOptions
	// FlowLimits bound each core's UDP/ICMP/other flow table. They apply
	// only when Events is set, which enables flow records.
	FlowLimits pcaputil.FlowRecordLimits
	// Shark options are appended to the analyzer defaults, so they may
	// override them.
	Shark []shark.CaptureOption
}

// CoreStats are cumulative counters of one core.
type CoreStats struct {
	Core       int
	Packets    uint64 // frames fed to the analyzer
	Bytes      uint64 // captured bytes fed to the analyzer
	Drops      uint64 // kernel ring drops (live only)
	Freezes    uint64 // kernel ring queue freezes (live only)
	Events     uint64 // protocol events emitted by shark
	Flows      uint64 // closed-flow records
	Active     uint64 // flows still open in the analyzer (a gauge)
	FeedErrors uint64
	SinkErrors uint64
	BusyNs     uint64 // time spent processing; divide by wall time for load
}

// Add accumulates o into s, leaving s.Core unchanged.
func (s *CoreStats) Add(o CoreStats) {
	s.Packets += o.Packets
	s.Bytes += o.Bytes
	s.Drops += o.Drops
	s.Freezes += o.Freezes
	s.Events += o.Events
	s.Flows += o.Flows
	s.Active += o.Active
	s.FeedErrors += o.FeedErrors
	s.SinkErrors += o.SinkErrors
	s.BusyNs += o.BusyNs
}

type counters struct {
	packets, bytes, drops, freezes, events, flows, feedErrors, sinkErrors, busyNs atomic.Uint64
}

// Worker owns one analyzer. Feed and Close must be called from one goroutine;
// Stats may be read from any goroutine.
type Worker struct {
	core     int
	analyzer *pcaputil.PacketAnalyzer
	packets  pipeline.PacketSink
	// sinkMu keeps this core's sink calls serial: on live input shark's idle
	// expiry emits events from its own goroutine.
	sinkMu sync.Mutex
	c      counters
}

// NewWorker creates the analyzer for one core. Pass
// pcaputil.WithCaptureReplayClock() in opts.Shark for offline input.
func NewWorker(core int, opts Options) (*Worker, error) {
	w := &Worker{core: core, packets: opts.Packets}
	onEvent := func(e *shark.Event) { w.c.events.Add(1) }
	if events := opts.Events; events != nil {
		onEvent = func(e *shark.Event) {
			w.c.events.Add(1)
			w.sinkMu.Lock()
			err := events.WriteEvent(core, e)
			w.sinkMu.Unlock()
			if err != nil {
				w.c.sinkErrors.Add(1)
			}
		}
	}
	// Live traffic always has gaps; without AllowIncomplete the first one
	// becomes a sticky analyzer error.
	reassembly := opts.Reassembly
	reassembly.AllowIncomplete = true
	base := []shark.CaptureOption{
		pcaputil.WithTCPReassemblyOptions(reassembly),
		pcaputil.WithOnProtocolMessage(onEvent),
		// No sink reads result rows, and a large result fills a core.
		pcaputil.WithPostgreSQLDataRows(false),
	}
	if events := opts.Events; events != nil {
		onFlow := func(r *pcaputil.FlowRecord) {
			w.c.flows.Add(1)
			f := pipeline.FlowRecord(*r)
			f.Transport = pipeline.CanonicalTransport(f.Transport)
			w.sinkMu.Lock()
			err := events.WriteFlow(core, &f)
			w.sinkMu.Unlock()
			if err != nil {
				w.c.sinkErrors.Add(1)
			}
		}
		base = append(base, pcaputil.WithFlowRecordLimits(opts.FlowLimits), pcaputil.WithOnFlowRecord(onFlow))
		if closeSink, ok := events.(pipeline.TCPFlowCloseSink); ok {
			onTCPClose := func(_ pcaputil.TrafficFlowCloseReason, flow *pcaputil.TrafficFlow) {
				if flow == nil || flow.ClientConn == nil || flow.ServerConn == nil {
					return
				}
				src, ok1 := netip.AddrFromSlice(flow.ClientConn.LocalIP())
				dst, ok2 := netip.AddrFromSlice(flow.ServerConn.LocalIP())
				lp, rp := flow.ClientConn.LocalPort(), flow.ServerConn.LocalPort()
				if !ok1 || !ok2 || lp < 0 || lp > 0xffff || rp < 0 || rp > 0xffff {
					return
				}
				f := pipeline.TCPFlowClose{
					Domain:    flow.CaptureDomain(),
					TCPFlowID: flow.Index,
					SrcIP:     src.Unmap(),
					DstIP:     dst.Unmap(),
					SrcPort:   uint16(lp),
					DstPort:   uint16(rp),
				}
				w.sinkMu.Lock()
				closeSink.CloseTCPFlow(core, f)
				w.sinkMu.Unlock()
			}
			base = append(base, pcaputil.WithOnTrafficFlowClosed(onTCPClose))
		}
	}
	a, err := pcaputil.NewPacketAnalyzer(append(base, opts.Shark...)...)
	if err != nil {
		return nil, err
	}
	w.analyzer = a
	return w, nil
}

// Feed hands one borrowed frame to the packet sink and the analyzer.
func (w *Worker) Feed(data []byte, ci gopacket.CaptureInfo, link layers.LinkType) {
	w.c.packets.Add(1)
	w.c.bytes.Add(uint64(len(data)))
	if w.packets != nil {
		w.sinkMu.Lock()
		err := w.packets.WritePacket(w.core, ci, link, data)
		w.sinkMu.Unlock()
		if err != nil {
			w.c.sinkErrors.Add(1)
		}
	}
	// Not under sinkMu: the analyzer calls back into onEvent.
	if w.analyzer.Feed(data, ci, link) != nil {
		w.c.feedErrors.Add(1)
	}
}

// Busy records processing time measured by the caller around a batch.
func (w *Worker) Busy(d time.Duration) { w.c.busyNs.Add(uint64(d)) }

// Close flushes the analyzer; final events are delivered before it returns.
func (w *Worker) Close() error {
	start := time.Now()
	err := w.analyzer.Close()
	w.Busy(time.Since(start))
	return err
}

func (w *Worker) Stats() CoreStats {
	return CoreStats{
		Core:       w.core,
		Packets:    w.c.packets.Load(),
		Bytes:      w.c.bytes.Load(),
		Drops:      w.c.drops.Load(),
		Freezes:    w.c.freezes.Load(),
		Events:     w.c.events.Load(),
		Flows:      w.c.flows.Load(),
		Active:     uint64(w.analyzer.ActiveFlows()),
		FeedErrors: w.c.feedErrors.Load(),
		SinkErrors: w.c.sinkErrors.Load(),
		BusyNs:     w.c.busyNs.Load(),
	}
}
