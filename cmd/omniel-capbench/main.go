// Command omniel-capbench measures the capture engine.
//
//	omniel-capbench offline [-cores 1,2,4] [-copies 8] [-cpuprofile f] files...
//	omniel-capbench live -i iface [-cores N] [-duration 30s]
//
// offline loads pcap/pcapng files into memory, replicates them with distinct
// addresses, partitions frames by flow hash and feeds one analyzer per core.
// live runs the AF_PACKET fanout engine and prints per-second and per-core
// statistics.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: omniel-capbench offline|live [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "offline":
		err = offline(os.Args[2:])
	case "live":
		err = live(os.Args[2:])
	default:
		err = fmt.Errorf("unknown mode %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// countSink is the counting PacketSink/EventSink. Each core writes only its
// own padded slot.
type countSink struct{ slots []slot }

type slot struct {
	packets, bytes, events uint64
	_                      [40]byte
}

func newCountSink(cores int) *countSink { return &countSink{slots: make([]slot, cores)} }

func (s *countSink) WritePacket(core int, _ gopacket.CaptureInfo, _ layers.LinkType, data []byte) error {
	s.slots[core].packets++
	s.slots[core].bytes += uint64(len(data))
	return nil
}
func (s *countSink) WriteEvent(core int, _ *shark.Event) error { s.slots[core].events++; return nil }
func (s *countSink) WriteFlow(int, *pipeline.FlowRecord) error { return nil }
func (s *countSink) Close() error                              { return nil }

// corpus keeps frames in one arena with pointer-free records, so the
// in-memory input adds nothing for the garbage collector to scan.
type corpus struct {
	arena []byte
	recs  []record
}

type record struct {
	off, n, wire int
	ts           int64 // Unix ns
	link         layers.LinkType
}

func (c *corpus) add(data []byte, wire int, ts int64, link layers.LinkType) {
	c.recs = append(c.recs, record{off: len(c.arena), n: len(data), wire: wire, ts: ts, link: link})
	c.arena = append(c.arena, data...)
}

func (c *corpus) frame(r record) []byte { return c.arena[r.off : r.off+r.n] }

func offline(args []string) error {
	fs := flag.NewFlagSet("offline", flag.ExitOnError)
	coresFlag := fs.String("cores", "1,2,4,8,16", "comma-separated core counts")
	copies := fs.Int("copies", 8, "replicas of the input with distinct addresses")
	profile := fs.String("cpuprofile", "", "write a CPU profile covering all runs")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return fmt.Errorf("offline: no capture files")
	}
	var cores []int
	for _, f := range strings.Split(*coresFlag, ",") {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 {
			return fmt.Errorf("bad core count %q", f)
		}
		cores = append(cores, n)
	}
	in, err := load(fs.Args(), *copies)
	if err != nil {
		return err
	}
	fmt.Printf("input: %d files x %d copies, %d packets, %.1f MB, GOMAXPROCS=%d\n",
		fs.NArg(), *copies, len(in.recs), float64(len(in.arena))/1e6, runtime.GOMAXPROCS(0))
	if *profile != "" {
		f, err := os.Create(*profile)
		if err != nil {
			return err
		}
		defer f.Close()
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}
	// per-core-pps is packets per busy second: flat means the work itself
	// scales and any lost speedup comes from flow skew (imbalance).
	fmt.Println("cores  packets/s  frame-Mbit/s  events/s  speedup  per-core-pps  max-load  min-load  imbalance   events")
	var base float64
	for _, n := range cores {
		r, err := replay(in, n)
		if err != nil {
			return err
		}
		pps := float64(r.total.Packets) / r.wall.Seconds()
		if base == 0 {
			base = pps / float64(n)
		}
		fmt.Printf("%5d  %9.0f  %12.1f  %8.0f  %6.2fx  %12.0f  %7.0f%%  %7.0f%%  %9.2f  %7d\n",
			n, pps, float64(r.total.Bytes)*8/r.wall.Seconds()/1e6, float64(r.total.Events)/r.wall.Seconds(),
			pps/base, float64(r.total.Packets)/time.Duration(r.total.BusyNs).Seconds(),
			r.maxLoad*100, r.minLoad*100, r.imbalance, r.total.Events)
		if r.total.FeedErrors+r.total.SinkErrors != 0 {
			fmt.Printf("       feed errors %d, sink errors %d\n", r.total.FeedErrors, r.total.SinkErrors)
		}
	}
	return nil
}

// load reads every file and appends copies with distinct addresses, each
// segment shifted to start after the previous one ends.
func load(files []string, copies int) (*corpus, error) {
	out := &corpus{}
	var clock int64
	for fi, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		r, err := pcaputil.NewCaptureReader(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		orig := &corpus{}
		for {
			data, ci, err := r.ReadPacketData()
			if err != nil {
				break
			}
			orig.add(data, ci.Length, ci.Timestamp.UnixNano(), r.LinkType())
		}
		f.Close()
		if len(orig.recs) == 0 {
			continue
		}
		start := orig.recs[0].ts
		if clock == 0 {
			clock = start
		}
		for k := 0; k < copies; k++ {
			id := uint16(fi*copies + k)
			for _, p := range orig.recs {
				out.add(orig.frame(p), p.wire, clock+p.ts-start, p.link)
				relabel(out.frame(out.recs[len(out.recs)-1]), p.link, id)
			}
			clock = out.recs[len(out.recs)-1].ts + int64(time.Millisecond)
		}
	}
	return out, nil
}

// relabel XORs id into the second and third octet of both IPv4 addresses (or
// bytes 2-3 of both IPv6 addresses), a bijection that keeps every flow intact.
// Checksums are left stale; shark does not verify them.
func relabel(data []byte, link layers.LinkType, id uint16) {
	ip := capture.NetworkLayer(data, link)
	var offs []int
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4:
		offs = []int{13, 17}
	case len(ip) >= 40 && ip[0]>>4 == 6:
		offs = []int{10, 26}
	}
	for _, o := range offs {
		ip[o] ^= byte(id)
		ip[o+1] ^= byte(id >> 8)
	}
}

type result struct {
	total            capture.CoreStats
	wall             time.Duration
	maxLoad, minLoad float64
	imbalance        float64 // busiest core's packets / mean
}

func replay(in *corpus, n int) (result, error) {
	parts := make([]corpus, n)
	for _, p := range in.recs {
		data := in.frame(p)
		parts[capture.FlowHash(data, p.link)%uint32(n)].add(data, p.wire, p.ts, p.link)
	}
	sink := newCountSink(n)
	workers := make([]*capture.Worker, n)
	for i := range workers {
		w, err := capture.NewWorker(i, capture.Options{Packets: sink, Events: sink, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
		if err != nil {
			return result{}, err
		}
		workers[i] = w
	}
	runtime.GC()
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := time.Now()
	for i, w := range workers {
		wg.Add(1)
		go func(i int, w *capture.Worker) {
			defer wg.Done()
			t := time.Now()
			part := &parts[i]
			for _, p := range part.recs {
				ci := gopacket.CaptureInfo{Timestamp: time.Unix(0, p.ts), CaptureLength: p.n, Length: p.wire}
				w.Feed(part.frame(p), ci, p.link)
			}
			w.Busy(time.Since(t))
			errs[i] = w.Close()
		}(i, w)
	}
	wg.Wait()
	r := result{wall: time.Since(start), minLoad: 1}
	var maxPkts uint64
	for i, w := range workers {
		if errs[i] != nil {
			return r, fmt.Errorf("core %d: %w", i, errs[i])
		}
		s := w.Stats()
		r.total.Add(s)
		load := float64(s.BusyNs) / float64(r.wall)
		r.maxLoad, r.minLoad = max(r.maxLoad, load), min(r.minLoad, load)
		maxPkts = max(maxPkts, s.Packets)
	}
	r.imbalance = float64(maxPkts) * float64(n) / float64(r.total.Packets)
	return r, nil
}

func live(args []string) error {
	fs := flag.NewFlagSet("live", flag.ExitOnError)
	iface := fs.String("i", "", "interface")
	cores := fs.Int("cores", runtime.NumCPU(), "fanout members")
	duration := fs.Duration("duration", 30*time.Second, "capture time; 0 runs until interrupted")
	blocks := fs.Int("blocks", 64, "1 MiB ring blocks per core")
	fs.Parse(args)
	sink := newCountSink(*cores)
	e, err := capture.Open(capture.Config{Interface: *iface, Cores: *cores, FanoutID: uint16(os.Getpid()), Blocks: *blocks, Options: capture.Options{Packets: sink, Events: sink}})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- e.Run(ctx) }()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var prev capture.CoreStats
	fmt.Println("  time  packets/s  frame-Mbit/s  events/s  drops/s")
	for {
		select {
		case err := <-done:
			printCores(e.Stats(), time.Since(start))
			return err
		case <-tick.C:
			cur := sum(e.Stats())
			fmt.Printf("%5.0fs  %9d  %12.1f  %8d  %7d\n", time.Since(start).Seconds(), cur.Packets-prev.Packets,
				float64(cur.Bytes-prev.Bytes)*8/1e6, cur.Events-prev.Events, cur.Drops-prev.Drops)
			prev = cur
		}
	}
}

func sum(cs []capture.CoreStats) capture.CoreStats {
	var s capture.CoreStats
	for _, c := range cs {
		s.Add(c)
	}
	return s
}

func printCores(cs []capture.CoreStats, wall time.Duration) {
	fmt.Println("core   packets      bytes   drops  freezes  events  feed-err  load")
	row := func(name string, c capture.CoreStats, load float64) {
		fmt.Printf("%4s  %8d  %9d  %6d  %7d  %6d  %8d  %3.0f%%\n", name, c.Packets, c.Bytes, c.Drops, c.Freezes,
			c.Events, c.FeedErrors, load*100)
	}
	for _, c := range cs {
		row(strconv.Itoa(c.Core), c, float64(c.BusyNs)/float64(wall))
	}
	all := sum(cs)
	row("all", all, float64(all.BusyNs)/float64(wall)/float64(len(cs)))
}
