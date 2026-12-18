package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// writeSummary prints summary.md and saves it next to soak.csv. Samples
// before the warmup are left out; the final drain sample too, since the
// replay had stopped.
func (s *sampler) writeSummary() error {
	var w []row
	for _, r := range s.rows[:max(len(s.rows)-1, 0)] {
		if r.elapsed >= s.o.warmup.Seconds() {
			w = append(w, r)
		}
	}
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	p("# omniel soak summary\n")
	p("- command: `%s`", strings.Join(s.o.omniel, " "))
	p("- replay: %s on %s, target %s, duration %s, sampled every %s; %d samples after a %s warmup",
		s.o.corpus, s.o.replay, rateName(s.o.pps), s.o.duration, s.o.interval, len(w), s.o.warmup)
	if len(s.failure) > 0 {
		p("- sampling failures: %d, first: %s", len(s.failure), s.failure[0])
	}
	if len(w) < 2 {
		p("\nNot enough samples after the warmup.")
		return s.save(b.String())
	}
	first, last := w[0], w[len(w)-1]
	hours := (last.elapsed - first.elapsed) / 3600
	half := w[len(w)/2:]

	p("\n## Throughput\n")
	p("| offered pps | captured pps | Mbit/s | drop %% | events/s | flows/s | process CPU %% |")
	p("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	p("| %.0f | %.0f | %.0f | %.2f | %.0f | %.0f | %.0f |", mean(w, func(r row) float64 { return r.offeredPPS }),
		mean(w, func(r row) float64 { return r.pps }), mean(w, func(r row) float64 { return r.mbps }),
		mean(w, func(r row) float64 { return r.dropPct }), mean(w, func(r row) float64 { return r.eventsPS }),
		mean(w, func(r row) float64 { return r.flowsPS }), mean(w, func(r row) float64 { return r.cpuPct }))
	p("\n| core | busy %% (mean) | drop %% (mean) | drop %% (worst sample) |")
	p("| ---: | ---: | ---: | ---: |")
	for i := range s.cores {
		p("| %d | %.0f | %.2f | %.2f |", i, mean(w, func(r row) float64 { return r.coreBusy[i] }),
			mean(w, func(r row) float64 { return r.coreDropPct[i] }), maxOf(w, func(r row) float64 { return r.coreDropPct[i] }))
	}

	p("\n## Memory and runtime\n")
	p("Slopes are least-squares fits over the window and over its second half.\n")
	p("| metric | start | end | max | slope MB/h | slope MB/h, 2nd half |")
	p("| --- | ---: | ---: | ---: | ---: | ---: |")
	for _, m := range []struct {
		name string
		f    func(row) float64
	}{
		{"RSS MB", func(r row) float64 { return r.rssMB }},
		{"Go heap in use MB", func(r row) float64 { return r.heapInuseMB }},
		{"Go heap live+garbage MB", func(r row) float64 { return r.heapAllocMB }},
		{"Go runtime Sys MB", func(r row) float64 { return r.goSysMB }},
		{"goroutines", func(r row) float64 { return float64(r.goroutines) }},
	} {
		p("| %s | %.0f | %.0f | %.0f | %.1f | %.1f |", m.name, m.f(first), m.f(last), maxOf(w, m.f), slope(w, m.f), slope(half, m.f))
	}
	var gcs, pauseMs float64
	for _, r := range w {
		gcs += r.gcPS * s.o.interval.Seconds()
		pauseMs += r.gcTotalMs
	}
	p("\nGC: %.1f cycles/s, mean pause %.3f ms, worst pause %.2f ms.",
		gcs/(hours*3600), pauseMs/max(gcs, 1), maxOf(w, func(r row) float64 { return r.gcMaxMs }))

	p("\n## ClickHouse\n")
	diskPerRow := 0.0
	if last.chRows > 0 {
		diskPerRow = last.chDiskMB * (1 << 20) / float64(last.chRows)
	}
	rowsPS := mean(w, func(r row) float64 { return r.chRowsPS })
	p("- inserted %.0f rows/s; at the end %d rows in %d active parts (max %d), %.0f MB on disk, %.0f MB uncompressed",
		rowsPS, last.chRows, last.chParts, uint64(maxOf(w, func(r row) float64 { return float64(r.chParts) })), last.chDiskMB, last.chRawMB)
	p("- %.1f bytes/row on disk, so %.1f GB/day at this rate", diskPerRow, rowsPS*diskPerRow*86400/1e9)
	p("- dropped rows (queue full): %d, failed rows (insert errors): %d, unmapped events: %d, overflowed fields: %d",
		last.chDropped, last.chFailed, last.chUnmapped, last.chOverflow)

	p("\n## PCAP store\n")
	ratio := s.pcapRatio()
	mbps := mean(w, func(r row) float64 { return r.mbps })
	p("- %.3f bytes on disk per captured byte (measured while the directory was under half its final size), so %.1f TB/day at %.0f Mbit/s",
		ratio, mbps/8*1e6*ratio*86400/1e12, mbps)
	p("- directory at the end: %.0f MB", last.pcapMB)

	p("\n## Errors\n")
	p("- capture feed errors %d, sink errors %d", last.feedErrors, last.sinkErrors)
	p("- profiles: heap-start/heap-end (`go tool pprof -base heap-start.pprof heap-end.pprof`), goroutine-*.pprof")
	return s.save(b.String())
}

func (s *sampler) save(text string) error {
	fmt.Print("\n" + text)
	return os.WriteFile(filepath.Join(s.o.out, "summary.md"), []byte(text), 0o644)
}

// pcapRatio is PCAP directory growth per captured byte, taken from the
// last sample below half the directory's largest size: past that the ring
// may already delete blocks between samples.
func (s *sampler) pcapRatio() float64 {
	top := maxOf(s.rows, func(r row) float64 { return r.pcapMB })
	var at row
	for _, r := range s.rows {
		if r.pcapMB < top/2 {
			at = r
		}
	}
	if at.capturedBytes == 0 {
		return 0
	}
	return (at.pcapMB*(1<<20) - float64(s.first.pcapBytes)) / float64(at.capturedBytes)
}

func rateName(pps int) string {
	if pps == 0 {
		return "top speed"
	}
	return fmt.Sprintf("%d pps", pps)
}

func mean(rs []row, f func(row) float64) float64 {
	var sum float64
	for _, r := range rs {
		sum += f(r)
	}
	return sum / float64(len(rs))
}

func maxOf(rs []row, f func(row) float64) float64 {
	var m float64
	for _, r := range rs {
		m = max(m, f(r))
	}
	return m
}

// slope is the least-squares slope of f per hour.
func slope(rs []row, f func(row) float64) float64 {
	if len(rs) < 2 {
		return 0
	}
	n := float64(len(rs))
	var sx, sy, sxx, sxy float64
	for _, r := range rs {
		x, y := r.elapsed/3600, f(r)
		sx, sy, sxx, sxy = sx+x, sy+y, sxx+x*x, sxy+x*y
	}
	return (n*sxy - sx*sy) / (n*sxx - sx*sx)
}
