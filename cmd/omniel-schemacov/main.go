// Command omniel-schemacov replays captures through the capture worker and
// the schema mapper, as the ClickHouse sink does, and reports which shark
// events yield no row, by protocol and reason, and the rows per table.
//
//	omniel-schemacov [-protocol-events-per-sec N] capture.pcap ...
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/schema"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

type counter struct {
	m        *schema.Mapper
	events   uint64
	noRow    map[string]uint64 // "protocol\treason"
	rows     map[string]uint64
	fallback map[string]uint64 // protocol_events rows by protocol
}

func (c *counter) WriteEvent(_ int, e *shark.Event) error {
	c.events++
	u, d, l := c.m.Unmapped, c.m.Undecoded, c.m.Limited
	c.m.Event(e)
	var reason string
	switch {
	case c.m.Unmapped == u:
		return nil
	case c.m.Undecoded != d:
		reason = "undecoded (" + e.Status + ")"
	case c.m.Limited != l:
		reason = "over protocol_events_per_sec"
	case !isIP(e.Source):
		reason = "no IP endpoints"
	default:
		reason = "no table"
	}
	c.noRow[e.Protocol+"\t"+reason]++
	return nil
}

func isIP(s string) bool {
	if _, err := netip.ParseAddrPort(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func (c *counter) WriteFlow(_ int, f *pipeline.FlowRecord) error { c.m.Flow(f); return nil }
func (c *counter) Close() error                                  { return nil }

func main() {
	rate := flag.Int("protocol-events-per-sec", 10, "clickhouse.protocol_events_per_sec; 0 disables protocol_events")
	flag.Parse()
	c := &counter{noRow: map[string]uint64{}, rows: map[string]uint64{}, fallback: map[string]uint64{}}
	c.m = schema.NewMapper(func(r schema.Row) {
		c.rows[r.Table()]++
		if p, ok := r.(*schema.ProtocolEvent); ok {
			c.fallback[p.Protocol]++
		}
	})
	c.m.ProtocolEventsPerSec = *rate
	for _, name := range flag.Args() {
		if err := replay(c, name); err != nil {
			fmt.Fprintln(os.Stderr, name+":", err)
		}
	}
	c.m.Close()
	pct := func(n uint64) float64 { return 100 * float64(n) / float64(max(c.events, 1)) }
	fmt.Printf("events %d, no row %d (%.1f%%): undecoded %d (%.1f%%), over the protocol_events cap %d (%.1f%%)\n",
		c.events, c.m.Unmapped, pct(c.m.Unmapped), c.m.Undecoded, pct(c.m.Undecoded), c.m.Limited, pct(c.m.Limited))
	report("no row", c.noRow, pct)
	report("rows", c.rows, nil)
	report("protocol_events rows", c.fallback, nil)
}

func report(title string, m map[string]uint64, pct func(uint64) float64) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return int(m[b]) - int(m[a]) })
	fmt.Printf("\n%s:\n", title)
	for _, k := range keys {
		if pct != nil {
			fmt.Printf("%8d %5.1f%%  %s\n", m[k], pct(m[k]), strings.ReplaceAll(k, "\t", "  "))
		} else {
			fmt.Printf("%8d  %s\n", m[k], k)
		}
	}
}

func replay(c *counter, name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := pcaputil.NewCaptureReader(f)
	if err != nil {
		return err
	}
	w, err := capture.NewWorker(0, capture.Options{Events: c, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
	if err != nil {
		return err
	}
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			break
		}
		w.Feed(data, ci, r.LinkType())
	}
	return w.Close()
}
