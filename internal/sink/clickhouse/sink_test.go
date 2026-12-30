package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/schema"
	"github.com/yaklang/shark"
)

// Set OMNIEL_CLICKHOUSE (host:port of the native protocol) to run.
func testAddr(t testing.TB) string {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	return addr
}

func TestSinkRoundTrip(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	db := "omniel_test_roundtrip"
	s, err := New(ctx, Config{Addr: []string{addr}, Database: db, TTLDays: 30, Cores: 2, FlushInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })

	f, err := os.Open("../../schema/testdata/tls13-sni.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := shark.Analyze(ctx, f, func(e *shark.Event) error { return s.WriteEvent(1, e) }); err != nil {
		t.Fatal(err)
	}
	flow := &pipeline.FlowRecord{
		CommunityID: "1:Sn7PCqJ+A7jFwVox49YIJjZDaZ8=", Transport: "tcp",
		SrcIP: "127.0.0.1", DstIP: "127.0.0.1", SrcPort: 59262, DstPort: 18443,
		FirstSeenNs: 1797555375347849000, LastSeenNs: 1797555375447849000,
		Packets: [2]uint64{10, 8}, Bytes: [2]uint64{900, 3000}, TCPFlags: [2]uint8{0x1b, 0x1b},
		CloseReason: "fin", ApplicationProtocol: "tls",
	}
	if err := s.WriteFlow(0, flow); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFlow(2, flow); err == nil {
		t.Fatal("core outside the configured range accepted")
	}
	alert := &detect.Alert{
		TsNs: flow.LastSeenNs, CommunityID: flow.CommunityID, Source: detect.SourceRule, Type: detect.TypeAlert,
		SignatureID: 9100003, Signature: "OMNIEL TLS ClientHello on non-standard port", Category: "Suspicious encrypted channel",
		Severity: detect.SeverityLow, Transport: "tcp", SrcIP: "127.0.0.1", SrcPort: 59262, DstIP: "127.0.0.1", DstPort: 18443,
		AppProto: "tls", Detail: "port 18443",
	}
	if err := s.WriteAlert(alert); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteAlert(&detect.Alert{TsNs: flow.LastSeenNs, Source: detect.SourceSuricata, Type: detect.TypeAnomaly, Signature: "decoder.ipv4.trunc_pkt", Severity: detect.SeverityLow}); err != nil {
		t.Fatal(err)
	}
	conn := s.conn
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Rows != 4 || st.DroppedRows+st.FailedRows != 0 {
		t.Fatalf("stats %+v", st)
	}

	conn, err = ch.Open(&ch.Options{Addr: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	s.conn = conn // for cleanup
	var sni, ja4, cid, src string
	var version uint16
	row := conn.QueryRow(ctx, "SELECT sni, ja4, version, community_id, toString(src_ip) FROM "+db+".tls")
	if err := row.Scan(&sni, &ja4, &version, &cid, &src); err != nil {
		t.Fatal(err)
	}
	if sni != "omniel.test" || ja4 != "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6" || version != 0x0304 || cid != flow.CommunityID || src != "::ffff:127.0.0.1" {
		t.Fatalf("tls row: %s %s %x %s %s", sni, ja4, version, cid, src)
	}
	var dur int64
	var reason string
	var ts time.Time
	if err := conn.QueryRow(ctx, "SELECT duration_ns, close_reason, ts FROM "+db+".conn").Scan(&dur, &reason, &ts); err != nil {
		t.Fatal(err)
	}
	if dur != 100_000_000 || reason != "fin" || ts.UnixNano() != flow.FirstSeenNs {
		t.Fatalf("conn row: %d %s %v", dur, reason, ts)
	}
	var sig, detail, dst string
	var sid uint64
	var sev uint8
	row = conn.QueryRow(ctx, "SELECT signature_id, signature, severity, detail, community_id, toString(dst_ip), ts FROM "+db+".alerts WHERE source = 'rule'")
	if err := row.Scan(&sid, &sig, &sev, &detail, &cid, &dst, &ts); err != nil {
		t.Fatal(err)
	}
	if sid != alert.SignatureID || sig != alert.Signature || sev != alert.Severity || detail != alert.Detail ||
		cid != alert.CommunityID || dst != "::ffff:127.0.0.1" || ts.UnixNano() != alert.TsNs {
		t.Fatalf("alert row: %d %s %d %s %s %s %v", sid, sig, sev, detail, cid, dst, ts)
	}
}

func TestWriterMergesQueuedBatches(t *testing.T) {
	s := &Sink{cfg: Config{BatchRows: 5}, queue: make(chan batch, 8)}
	rows := func(n int) []schema.Row { return make([]schema.Row, n) }
	for _, b := range []batch{{"dns", rows(2)}, {"conn", rows(1)}, {"dns", rows(3)}, {"dns", rows(1)}} {
		s.queue <- b
	}
	got := s.merge(<-s.queue)
	var desc []string
	for _, b := range got {
		desc = append(desc, fmt.Sprintf("%s:%d", b.table, len(b.rows)))
	}
	if want := "dns:5 conn:1 dns:1"; strings.Join(desc, " ") != want {
		t.Fatalf("merged %v, want %s", desc, want)
	}
	if len(s.queue) != 0 {
		t.Fatalf("%d batches left in the queue", len(s.queue))
	}
}

func TestShortFlushInterval(t *testing.T) {
	s := &Sink{cfg: Config{FlushInterval: time.Nanosecond}, stop: make(chan struct{}), idle: make(chan struct{})}
	close(s.stop)
	s.ticker()
}

// Every table takes a row of its struct with zero values and valid
// addresses: the DDL and the driver's struct mapping agree.
func TestEveryTableAcceptsRows(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	db := "omniel_test_tables"
	s, err := New(ctx, Config{Addr: []string{addr}, Database: db})
	if err != nil {
		t.Fatal(err)
	}
	defer s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
	addrType := reflect.TypeOf(netip.Addr{})
	for _, tbl := range schema.Tables {
		v := reflect.New(reflect.TypeOf(tbl.Row).Elem())
		var fill func(reflect.Value)
		fill = func(v reflect.Value) {
			for i := 0; i < v.NumField(); i++ {
				switch f := v.Field(i); {
				case f.Type() == addrType:
					f.Set(reflect.ValueOf(netip.IPv6Unspecified()))
				case f.Kind() == reflect.Struct && v.Type().Field(i).Anonymous:
					fill(f)
				case f.Kind() == reflect.Map:
					f.Set(reflect.MakeMap(f.Type()))
					f.SetMapIndex(reflect.ValueOf("k"), reflect.ValueOf("v"))
				}
			}
		}
		fill(v.Elem())
		if err := s.send(ctx, batch{tbl.Name, []schema.Row{v.Interface().(schema.Row)}}, tbl.Name); err != nil {
			t.Errorf("%s: %v", tbl.Name, err)
		}
	}
	var attrs map[string]string
	if err := s.conn.QueryRow(ctx, "SELECT attrs FROM "+db+".protocol_events").Scan(&attrs); err != nil || attrs["k"] != "v" {
		t.Fatalf("protocol_events attrs %v %v", attrs, err)
	}
}

// lostReplyConn stores the first batch but reports its insert as failed.
type lostReplyConn struct {
	driver.Conn
	sends int
}

func (c *lostReplyConn) PrepareBatch(ctx context.Context, query string, opts ...driver.PrepareBatchOption) (driver.Batch, error) {
	b, err := c.Conn.PrepareBatch(ctx, query, opts...)
	return &lostReplyBatch{b, c}, err
}

type lostReplyBatch struct {
	driver.Batch
	conn *lostReplyConn
}

func (b *lostReplyBatch) Send() error {
	err := b.Batch.Send()
	if b.conn.sends++; err == nil && b.conn.sends == 1 {
		return errors.New("connection reset")
	}
	return err
}

// A retried insert stores its rows once, also in tables created without a
// deduplication window. Separate batches with equal rows are all kept.
func TestRetriedInsertStoresRowsOnce(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	for name, upgrade := range map[string]bool{"fresh": false, "upgraded": true} {
		t.Run(name, func(t *testing.T) {
			db := "omniel_test_retry_" + name
			conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
			must(t, err)
			must(t, conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
			t.Cleanup(func() {
				conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
				conn.Close()
			})
			if upgrade {
				createFirstSchema(t, conn, db)
			}
			must(t, migrate(ctx, conn, db, 0, false))

			lost := &lostReplyConn{Conn: conn}
			s := &Sink{cfg: Config{Database: db}, conn: lost, ctx: ctx}
			// Two days make two partitions, each deduplicated on its own.
			now := time.Now().UTC()
			b := batch{"alerts", []schema.Row{alertAt(now), alertAt(now.Add(-24 * time.Hour))}}
			for i, want := range []uint64{2, 4} {
				s.insert(b)
				var rows uint64
				must(t, conn.QueryRow(ctx, "SELECT count() FROM "+db+".alerts").Scan(&rows))
				if rows != want || lost.sends != i+2 || s.rows.Load() != want || s.failed.Load() != 0 {
					t.Fatalf("batch %d: %d rows stored, want %d; %d sends, %d counted, %d failed", i, rows, want, lost.sends, s.rows.Load(), s.failed.Load())
				}
			}
		})
	}
}

func alertAt(ts time.Time) *schema.Alert {
	return &schema.Alert{Meta: schema.Meta{TS: ts, SrcIP: netip.IPv6Unspecified(), DstIP: netip.IPv6Unspecified()}}
}

type delayedProxy struct {
	addr  string
	delay atomic.Int64

	mu    sync.Mutex
	conns []net.Conn
}

func startDelayedProxy(t *testing.T, target string) *delayedProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &delayedProxy{addr: ln.Addr().String()}
	t.Cleanup(func() {
		ln.Close()
		p.dropAll()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c, target)
		}
	}()
	return p
}

func (p *delayedProxy) track(cs ...net.Conn) {
	p.mu.Lock()
	p.conns = append(p.conns, cs...)
	p.mu.Unlock()
}

func (p *delayedProxy) dropAll() {
	p.mu.Lock()
	cs := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

func (p *delayedProxy) handle(client net.Conn, target string) {
	up, err := net.Dial("tcp", target)
	if err != nil {
		client.Close()
		return
	}
	p.track(client, up)
	if d := time.Duration(p.delay.Load()); d > 0 {
		time.Sleep(d)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		dst.Close()
	}
	go pipe(up, client)
	go pipe(client, up)
	wg.Wait()
}

// StartTimeout applies only to startup migration; runtime reconnects keep
// the driver's default dial timeout.
func TestRuntimeReconnectNotBoundedByStartTimeout(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	db := "omniel_test_runtime_reconnect"
	admin, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer admin.Close()
	must(t, admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db))
	t.Cleanup(func() { admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })
	// Pre-create the schema so startup migration finishes well within StartTimeout.
	must(t, migrate(ctx, admin, db, 0, false))

	proxy := startDelayedProxy(t, addr)
	const startTimeout = 650 * time.Millisecond
	s, err := New(ctx, Config{
		Addr:          []string{proxy.addr},
		Database:      db,
		StartTimeout:  startTimeout,
		FlushInterval: 50 * time.Millisecond,
	})
	must(t, err)

	// Confirm the pool is ready, then drop its idle connection and delay the
	// reconnect handshake past StartTimeout.
	must(t, s.WriteAlerts(ctx, "warm", []*detect.Alert{{
		TsNs:   time.Now().UTC().UnixNano(),
		Source: detect.SourceRule,
		Type:   detect.TypeAlert,
	}}))
	proxy.dropAll()
	proxy.delay.Store(int64(900 * time.Millisecond))

	must(t, s.WriteAlert(&detect.Alert{
		TsNs:   time.Now().UTC().UnixNano(),
		Source: detect.SourceRule,
		Type:   detect.TypeAlert,
	}))
	must(t, s.Close())

	if st := s.Stats(); st.Rows != 2 || st.FailedRows != 0 {
		t.Fatalf("stats %+v, want Rows=2 FailedRows=0", st)
	}
	var rows uint64
	must(t, admin.QueryRow(ctx, "SELECT count() FROM "+db+".alerts").Scan(&rows))
	if rows != 2 {
		t.Fatalf("alerts rows = %d, want 2", rows)
	}
}

// New leaves the connection pool ready for immediate writes; an initial burst
// does not stall waiting for a fresh handshake and drop queued batches.
func TestStartupConnectionReusedForFirstFlush(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	db := fmt.Sprintf("omniel_test_first_flush_%d", time.Now().UnixNano())
	admin, err := ch.Open(&ch.Options{Addr: []string{addr}})
	must(t, err)
	defer admin.Close()
	t.Cleanup(func() { admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db) })

	proxy := startDelayedProxy(t, addr)
	proxy.delay.Store(int64(900 * time.Millisecond))
	s, err := New(ctx, Config{
		Addr:         []string{proxy.addr},
		Database:     db,
		StartTimeout: 15 * time.Second,
		BatchRows:    100,
	})
	must(t, err)

	const batches = 32
	const batchRows = 100
	const wantRows = batches * batchRows
	t0 := time.Now()
	for b := range batches {
		time.Sleep(time.Until(t0.Add(time.Duration(b) * 15 * time.Millisecond)))
		for i := range batchRows {
			f := &pipeline.FlowRecord{
				Transport: "tcp", SrcIP: "192.0.2.1", DstIP: "192.0.2.2",
				SrcPort: uint16(b*batchRows + i + 1), DstPort: 443,
				FirstSeenNs: t0.UnixNano(), LastSeenNs: t0.UnixNano(),
			}
			must(t, s.WriteFlow(0, f))
		}
	}
	must(t, s.Close())

	if st := s.Stats(); st.Rows != wantRows || st.DroppedRows != 0 || st.FailedRows != 0 {
		t.Fatalf("stats %+v, want Rows=%d DroppedRows=0 FailedRows=0", st, wantRows)
	}
	var count uint64
	must(t, admin.QueryRow(ctx, "SELECT count() FROM "+db+".conn").Scan(&count))
	if count != wantRows {
		t.Fatalf("conn rows = %d, want %d", count, wantRows)
	}
}
