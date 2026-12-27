package main

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/schema"
)

// replayRows returns the rows of frames sent one millisecond apart, sorted,
// and the number of shark events.
func replayRows(t *testing.T, frames [][]byte, opts ...shark.CaptureOption) ([]string, uint64) {
	t.Helper()
	var rows []string
	m := schema.NewMapper(func(r schema.Row) { rows = append(rows, fmt.Sprintf("%s %+v", r.Table(), r)) })
	w, err := capture.NewWorker(0, capture.Options{Events: mapperSink{m}, Shark: append([]shark.CaptureOption{pcaputil.WithCaptureReplayClock()}, opts...)})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1700000000, 0)
	for _, f := range frames {
		ts = ts.Add(time.Millisecond)
		w.Feed(f, gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(f), Length: len(f)}, layers.LinkTypeEthernet)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	m.Close()
	slices.Sort(rows)
	return rows, w.Stats().Events
}

// The worker leaves PostgreSQL result rows out of shark's events. No table
// may show it.
func TestPostgreSQLWithoutResultRows(t *testing.T) {
	row := func(v string) []byte {
		return pgMsg('D', append(binary.BigEndian.AppendUint32([]byte{0, 1}, uint32(len(v))), v...))
	}
	columns, ready := pgMsg('T', pgRowDescription("name")), pgMsg('Z', []byte("I"))
	done := func(tag string) []byte { return pgMsg('C', []byte(tag+"\x00")) }
	query := func(sql string) seg { return seg{true, pgMsg('Q', []byte(sql+"\x00"))} }
	bind := func(limit byte) []byte {
		return concat(pgMsg('B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00")), pgMsg('D', []byte("P\x00")), pgMsg('E', []byte{0, 0, 0, 0, limit}))
	}
	failure := pgMsg('E', []byte("SERROR\x00C22012\x00Mdivision by zero\x00\x00"))
	sync, parsed, bound, suspended := pgMsg('S', nil), pgMsg('1', nil), pgMsg('2', nil), pgMsg('s', nil)
	large := slices.Clone(columns)
	for i := range 2000 {
		large = append(large, row(fmt.Sprintf("customer %d", i))...)
	}

	s := &sample{port: 40000}
	s.tcp("postgresql", endpoint{dbServer, 5432}, []seg{
		{true, pgStartup("erp_app", "erp")},
		{false, concat(pgMsg('R', []byte{0, 0, 0, 0}), ready)},
		query("SELECT name FROM customers"),
		{false, concat(large, done("SELECT 2000"), ready)},
		{true, concat(pgMsg('P', []byte("s1\x00SELECT name FROM orders\x00\x00\x00")), bind(0), sync, bind(1), sync)},
		{false, concat(parsed, bound, columns, row("a"), row("b"), done("SELECT 2"), ready, bound, columns, row("c"), suspended, ready)},
		query("SELECT 1/n FROM t"),
		{false, concat(columns, row("d"), failure, ready)},
		{true, concat(bind(0), sync)},
		{false, concat(bound, columns, row("e"), failure, ready)},
		query("COPY t TO STDOUT"),
		{false, concat(pgMsg('H', []byte{0, 0, 1, 0, 0}), pgMsg('d', []byte("x\n")), pgMsg('c', nil), done("COPY 1"), ready)},
		query("COPY t FROM STDIN"),
		{false, pgMsg('G', []byte{0, 0, 1, 0, 0})},
		{true, concat(pgMsg('d', []byte("y\n")), pgMsg('c', nil))},
		{false, concat(done("COPY 1"), ready)},
		query("SELECT name FROM last"),
		{false, concat(columns, row("f"), done("SELECT 1"), ready)},
		{true, pgMsg('X', nil)},
	})
	for name, frames := range map[string][][]byte{
		"complete":     s.frames,
		"lost segment": slices.Concat(s.frames[:15], s.frames[16:]),
		"midstream":    s.frames[8:],
	} {
		t.Run(name, func(t *testing.T) {
			want, all := replayRows(t, frames, pcaputil.WithPostgreSQLDataRows(true))
			got, events := replayRows(t, frames)
			if !slices.Equal(got, want) {
				t.Errorf("got %q\nwant %q", got, want)
			}
			if len(want) < 5 || events >= all {
				t.Errorf("%d rows, %d of %d events", len(want), events, all)
			}
			if name == "complete" {
				// startup, 3 SELECTs, 1 Parse and 2 Bind cycles, 2 COPYs, conn
				if len(want) != 10 {
					t.Errorf("%d rows: %q", len(want), want)
				}
				if all-events != 2006 {
					t.Errorf("%d events without result rows, %d with them", events, all)
				}
			}
		})
	}
}
