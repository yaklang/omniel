package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
)

const clockTicks = 100 // USER_HZ on Linux

// vars is the part of omniel's /debug/vars the soak reads.
type vars struct {
	Goroutines int
	Memstats   struct {
		HeapAlloc, HeapInuse, Sys uint64
		NumGC                     uint32
		PauseNs                   [256]uint64
	}
	Capture    []capture.CoreStats
	ClickHouse clickhouse.Stats
}

// point is one raw sample; rows are differences of consecutive points.
type point struct {
	at                 time.Time
	tx                 uint64 // replay interface tx_packets
	rssKB, cpuTicks    uint64
	v                  vars
	pcapBytes          uint64
	chParts, chRows    uint64
	chDisk, chRaw      uint64
	capturedBytes, pkt uint64
}

// row is one CSV line. Rates are per second over the interval.
type row struct {
	elapsed                              float64
	offeredPPS, pps, mbps, dropPPS       float64
	dropPct                              float64
	coreDropPct, coreBusy                []float64
	eventsPS, flowsPS, cpuPct            float64
	rssMB, heapAllocMB, heapInuseMB      float64
	goSysMB                              float64
	goroutines                           int
	gcPS, gcMaxMs, gcTotalMs             float64
	chRowsPS                             float64
	chDropped, chFailed, chUnmapped      uint64
	chOverflow, chParts, chRows          uint64
	chDiskMB, chRawMB, pcapMB            float64
	sinkErrors, feedErrors               uint64
	capturedBytes, packets, offeredTotal uint64
}

type sampler struct {
	o       options
	pid     int
	start   time.Time
	first   point // after the replay started
	prev    point
	rows    []row
	csv     *csv.Writer
	file    *os.File
	cores   int
	failure []string
}

func newSampler(o options, pid int) (*sampler, error) {
	s := &sampler{o: o, pid: pid, start: time.Now()}
	p, err := s.point(s.start)
	if err != nil {
		return nil, err
	}
	s.first, s.prev, s.cores = p, p, len(p.v.Capture)
	s.file, err = os.Create(filepath.Join(o.out, "soak.csv"))
	if err != nil {
		return nil, err
	}
	s.csv = csv.NewWriter(s.file)
	s.csv.Write(s.header())
	return s, nil
}

func (s *sampler) close() { s.csv.Flush(); s.file.Close() }

// loop samples until the duration ends, ctx is cancelled or a process exits.
func (s *sampler) loop(ctx context.Context, d time.Duration, omDone, trDone chan error) error {
	t := time.NewTicker(s.o.interval)
	defer t.Stop()
	end := time.After(d)
	warm := time.After(s.o.warmup)
	for {
		select {
		case now := <-t.C:
			s.sample(now)
		case <-warm:
			saveProfiles(s.o.api, s.o.out, "start")
		case <-end:
			return nil
		case <-ctx.Done():
			return nil
		case err := <-omDone:
			omDone <- err
			return fmt.Errorf("omniel exited during the soak: %v", err)
		case err := <-trDone:
			trDone <- err
			return fmt.Errorf("tcpreplay exited during the soak: %v (see tcpreplay.log)", err)
		}
	}
}

func (s *sampler) sample(now time.Time) {
	p, err := s.point(now)
	if err != nil {
		s.failure = append(s.failure, fmt.Sprintf("%.0fs: %v", now.Sub(s.start).Seconds(), err))
		fmt.Fprintln(os.Stderr, "sample:", err)
		return
	}
	r := s.diff(s.prev, p)
	s.prev = p
	s.rows = append(s.rows, r)
	s.csv.Write(s.record(r))
	s.csv.Flush()
	fmt.Printf("%6.0fs  %7.0f pps offered  %7.0f captured  drop %5.2f%%  rss %6.0f MB  heap %6.0f MB  gr %5d  ch %6.0f rows/s  ch-drop %d\n",
		r.elapsed, r.offeredPPS, r.pps, r.dropPct, r.rssMB, r.heapInuseMB, r.goroutines, r.chRowsPS, r.chDropped)
}

func (s *sampler) point(now time.Time) (point, error) {
	p := point{at: now}
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	tx, err := readUint("/sys/class/net/" + s.o.replay + "/statistics/tx_packets")
	p.tx = tx
	add(err)
	p.rssKB, p.cpuTicks, err = procStats(s.pid)
	add(err)
	add(getJSON(s.o.api+"/debug/vars", &p.v))
	for _, c := range p.v.Capture {
		p.capturedBytes += c.Bytes
		p.pkt += c.Packets
	}
	p.pcapBytes, err = diskUsage(s.o.pcapDir)
	add(err)
	add(s.clickhouseParts(&p))
	return p, errors.Join(errs...)
}

func (s *sampler) diff(a, b point) row {
	dt := b.at.Sub(a.at).Seconds()
	rate := func(x, y uint64) float64 { return float64(y-x) / dt }
	r := row{
		elapsed:       b.at.Sub(s.start).Seconds(),
		offeredPPS:    rate(a.tx, b.tx),
		cpuPct:        rate(a.cpuTicks, b.cpuTicks) * 100 / clockTicks,
		rssMB:         float64(b.rssKB) / 1024,
		heapAllocMB:   mb(b.v.Memstats.HeapAlloc),
		heapInuseMB:   mb(b.v.Memstats.HeapInuse),
		goSysMB:       mb(b.v.Memstats.Sys),
		goroutines:    b.v.Goroutines,
		gcPS:          rate(uint64(a.v.Memstats.NumGC), uint64(b.v.Memstats.NumGC)),
		chRowsPS:      rate(a.v.ClickHouse.Rows, b.v.ClickHouse.Rows),
		chDropped:     b.v.ClickHouse.DroppedRows,
		chFailed:      b.v.ClickHouse.FailedRows,
		chUnmapped:    b.v.ClickHouse.Unmapped,
		chOverflow:    b.v.ClickHouse.Overflow,
		chParts:       b.chParts,
		chRows:        b.chRows,
		chDiskMB:      mb(b.chDisk),
		chRawMB:       mb(b.chRaw),
		pcapMB:        mb(b.pcapBytes),
		capturedBytes: b.capturedBytes - s.first.capturedBytes,
		packets:       b.pkt - s.first.pkt,
		offeredTotal:  b.tx - s.first.tx,
	}
	// The last 256 pauses are kept in a ring indexed by GC number.
	for n := max(a.v.Memstats.NumGC, b.v.Memstats.NumGC-min(b.v.Memstats.NumGC, 256)); n < b.v.Memstats.NumGC; n++ {
		ms := float64(b.v.Memstats.PauseNs[n%256]) / 1e6
		r.gcMaxMs, r.gcTotalMs = max(r.gcMaxMs, ms), r.gcTotalMs+ms
	}
	var ca, cb capture.CoreStats
	for i, c := range b.v.Capture {
		var o capture.CoreStats
		if i < len(a.v.Capture) {
			o = a.v.Capture[i]
		}
		ca.Add(o)
		cb.Add(c)
		r.coreDropPct = append(r.coreDropPct, pct(c.Drops-o.Drops, c.Packets-o.Packets+c.Drops-o.Drops))
		r.coreBusy = append(r.coreBusy, float64(c.BusyNs-o.BusyNs)/1e7/dt)
	}
	r.pps = rate(ca.Packets, cb.Packets)
	r.mbps = rate(ca.Bytes, cb.Bytes) * 8 / 1e6
	r.dropPPS = rate(ca.Drops, cb.Drops)
	r.dropPct = pct(cb.Drops-ca.Drops, cb.Packets-ca.Packets+cb.Drops-ca.Drops)
	r.eventsPS = rate(ca.Events, cb.Events)
	r.flowsPS = rate(ca.Flows, cb.Flows)
	r.sinkErrors, r.feedErrors = cb.SinkErrors, cb.FeedErrors
	return r
}

func (s *sampler) header() []string {
	h := []string{"elapsed_s", "offered_pps", "captured_pps", "capture_mbps", "drop_pps", "drop_pct"}
	for i := range s.cores {
		h = append(h, fmt.Sprintf("drop_pct_core%d", i))
	}
	for i := range s.cores {
		h = append(h, fmt.Sprintf("busy_pct_core%d", i))
	}
	return append(h, "events_ps", "flows_ps", "cpu_pct", "rss_mb", "heap_alloc_mb", "heap_inuse_mb", "go_sys_mb",
		"goroutines", "gc_ps", "gc_pause_max_ms", "gc_pause_total_ms", "ch_rows_ps", "ch_dropped_rows",
		"ch_failed_rows", "ch_unmapped", "ch_overflow", "ch_parts", "ch_rows", "ch_disk_mb", "ch_raw_mb", "pcap_mb",
		"sink_errors", "feed_errors")
}

func (s *sampler) record(r row) []string {
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	rec := []string{f(r.elapsed), f(r.offeredPPS), f(r.pps), f(r.mbps), f(r.dropPPS), f(r.dropPct)}
	for _, v := range r.coreDropPct {
		rec = append(rec, f(v))
	}
	for _, v := range r.coreBusy {
		rec = append(rec, f(v))
	}
	return append(rec, f(r.eventsPS), f(r.flowsPS), f(r.cpuPct), f(r.rssMB), f(r.heapAllocMB), f(r.heapInuseMB),
		f(r.goSysMB), strconv.Itoa(r.goroutines), f(r.gcPS), f(r.gcMaxMs), f(r.gcTotalMs), f(r.chRowsPS),
		u(r.chDropped), u(r.chFailed), u(r.chUnmapped), u(r.chOverflow), u(r.chParts), u(r.chRows),
		f(r.chDiskMB), f(r.chRawMB), f(r.pcapMB), u(r.sinkErrors), u(r.feedErrors))
}

func (s *sampler) clickhouseParts(p *point) error {
	q := "SELECT count(), sum(rows), sum(bytes_on_disk), sum(data_uncompressed_bytes) FROM system.parts " +
		"WHERE active AND database = " + quote(s.o.database) + " FORMAT TSV"
	resp, err := http.Get(s.o.clickhouse + "/?query=" + url.QueryEscape(q))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	f := strings.Fields(string(body))
	if len(f) != 4 {
		return fmt.Errorf("clickhouse: unexpected %q", body)
	}
	for i, dst := range []*uint64{&p.chParts, &p.chRows, &p.chDisk, &p.chRaw} {
		if *dst, err = strconv.ParseUint(f[i], 10, 64); err != nil {
			return fmt.Errorf("clickhouse column %d: %w", i, err)
		}
	}
	return nil
}

func quote(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }

func getJSON(u string, v any) error {
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// procStats returns VmRSS in KiB and utime+stime in clock ticks.
func procStats(pid int) (rssKB, ticks uint64, err error) {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			rssKB, _ = strconv.ParseUint(strings.Fields(v)[0], 10, 64)
		}
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, err
	}
	// Fields after the parenthesised command name; utime and stime are 14 and 15.
	f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(f) < 13 {
		return 0, 0, fmt.Errorf("/proc/%d/stat: short", pid)
	}
	u, _ := strconv.ParseUint(f[11], 10, 64)
	st, _ := strconv.ParseUint(f[12], 10, 64)
	return rssKB, u + st, nil
}

// diskUsage sums allocated blocks like du.
func diskUsage(dir string) (uint64, error) {
	var total uint64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // retired while walking
			}
			return err
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			total += uint64(st.Blocks) * 512
		}
		return nil
	})
	return total, err
}

func readUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

func mb(b uint64) float64 { return float64(b) / (1 << 20) }

func pct(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}
