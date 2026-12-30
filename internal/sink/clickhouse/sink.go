// Package clickhouse stores normalized logs in ClickHouse. It implements
// pipeline.EventSink: each core maps events into rows and buffers them per
// table; full or aged buffers go through a bounded queue to insert workers.
// A core waits at most MaxBlock for queue space, then drops the batch.
// It also implements detect.AlertSink with one more buffer of its own, and
// detect.BatchSink with inserts that the caller waits for.
package clickhouse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/schema"
	"github.com/yaklang/shark"
)

// MaxTTLDays is the longest retention. ClickHouse computes the expiry as a
// 32-bit DateTime, which ends in 2106 and wraps around beyond.
const MaxTTLDays = 10000

// Config configures the sink. Zero values take the defaults in brackets.
type Config struct {
	Addr     []string // native protocol endpoints [127.0.0.1:9000]
	Database string   // [omniel]
	Username string   // [default]
	Password string
	TTLDays  int  // retention of every table, at most MaxTTLDays; 0 keeps data forever
	KeepTTL  bool // TTLDays only applies to tables New creates
	Cores    int  // number of worker cores calling the sink [1]
	// StartTimeout bounds New, except for the time it waits for another
	// instance's migration lock [no limit but the context]
	StartTimeout time.Duration

	BatchRows     int           // rows per table buffer before it is queued [50000]
	FlushInterval time.Duration // longest a row waits in a core buffer [1s]
	Writers       int           // concurrent inserts [2]
	QueueBatches  int           // queued batches awaiting a writer [one flush of every core: Cores*tables, at least 4*Writers]
	MaxBlock      time.Duration // longest a core waits for queue space [10ms]
	PairTimeout   time.Duration // how long a request waits for its response [1m]
	CloseTimeout  time.Duration // longest Close keeps inserting [30s]
	// ProtocolEventsPerSec caps protocol_events rows per protocol, core and
	// second; 0 leaves protocols without a table out.
	ProtocolEventsPerSec int
}

// Stats are cumulative counters.
type Stats struct {
	Rows, Batches      uint64 // inserted
	DroppedRows        uint64 // queue stayed full for MaxBlock
	FailedRows         uint64 // insert failed after retries or cut off by Close
	Unmapped, Overflow uint64 // see schema.Mapper
	Undecoded, Limited uint64 // parts of Unmapped, see schema.Mapper
}

type batch struct {
	table string
	rows  []schema.Row
}

type core struct {
	mu     sync.Mutex
	mapper *schema.Mapper
	bufs   map[string][]schema.Row
	oldest time.Time // wall time of the oldest buffered row
	seen   time.Time // wall time of the last event
	send   func(batch)
}

// Sink is a pipeline.EventSink and detect.AlertSink writing to ClickHouse.
type Sink struct {
	cfg   Config
	conn  driver.Conn
	cores []*core // Cores worker cores, then the alert buffer
	queue chan batch
	stop  chan struct{}
	idle  chan struct{} // closed when the ticker has returned
	wg    sync.WaitGroup

	ctx    context.Context // of every insert
	cancel context.CancelFunc

	rows, batches, dropped, failed atomic.Uint64
}

var (
	_ pipeline.EventSink = (*Sink)(nil)
	_ detect.BatchSink   = (*Sink)(nil)
)

// New connects, migrates the schema (see migrate.go) and starts the writers.
func New(ctx context.Context, cfg Config) (*Sink, error) {
	if cfg.TTLDays < 0 {
		return nil, fmt.Errorf("clickhouse: negative TTLDays %d", cfg.TTLDays)
	}
	if cfg.TTLDays > MaxTTLDays {
		return nil, fmt.Errorf("clickhouse: TTLDays %d above %d, use 0 to keep data forever", cfg.TTLDays, MaxTTLDays)
	}
	cfg = withDefaults(cfg)
	var startupDone atomic.Bool
	conn, err := ch.Open(&ch.Options{
		Addr:         cfg.Addr,
		Auth:         ch.Auth{Database: "default", Username: cfg.Username, Password: cfg.Password},
		Compression:  &ch.Compression{Method: ch.CompressionLZ4},
		MaxOpenConns: cfg.Writers + 1,
		DialStrategy: func(ctx context.Context, connID int, opt *ch.Options, dial ch.Dial) (ch.DialResult, error) {
			if startupDone.Load() {
				return ch.DefaultDialStrategy(ctx, connID, opt, dial)
			}
			return ctxBoundDialStrategy(ctx, connID, opt, dial)
		},
	})
	if err != nil {
		return nil, err
	}
	m := &migrator{ctx: ctx, conn: conn, db: cfg.Database}
	if cfg.StartTimeout > 0 {
		defer m.setTimeout(cfg.StartTimeout)()
	}
	if err := m.migrate(cfg.TTLDays, cfg.KeepTTL); err != nil {
		_ = conn.Close()
		return nil, err
	}
	startupDone.Store(true)
	return start(cfg, conn), nil
}

// ctxBoundDialStrategy bounds each dial and native handshake to the active
// context's remaining deadline and cancellation.
func ctxBoundDialStrategy(ctx context.Context, connID int, opt *ch.Options, dial ch.Dial) (ch.DialResult, error) {
	return ch.DefaultDialStrategy(ctx, connID, opt, func(ctx context.Context, addr string, opt *ch.Options) (ch.DialResult, error) {
		if err := ctx.Err(); err != nil {
			return ch.DialResult{}, err
		}
		attempt := *opt
		if deadline, ok := ctx.Deadline(); ok {
			rem := time.Until(deadline)
			if rem <= 0 {
				return ch.DialResult{}, context.DeadlineExceeded
			}
			if attempt.DialTimeout <= 0 || rem < attempt.DialTimeout {
				attempt.DialTimeout = rem
			}
		}
		var raw net.Conn
		var stop func() bool
		attempt.DialContext = func(ctx context.Context, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: attempt.DialTimeout}).DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			raw = c
			stop = context.AfterFunc(ctx, func() { _ = c.Close() })
			return c, nil
		}
		res, err := dial(ctx, addr, &attempt)
		if stop != nil && !stop() {
			_ = raw.Close()
			return ch.DialResult{}, ctx.Err()
		}
		if err != nil && raw != nil {
			_ = raw.Close()
		}
		return res, err
	})
}

func start(cfg Config, conn driver.Conn) *Sink {
	s := &Sink{cfg: cfg, conn: conn, queue: make(chan batch, cfg.QueueBatches), stop: make(chan struct{}), idle: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	for range cfg.Cores + 1 {
		c := &core{bufs: map[string][]schema.Row{}, send: s.enqueue}
		c.mapper = schema.NewMapper(func(r schema.Row) { s.buffer(c, r) })
		c.mapper.Timeout = cfg.PairTimeout
		c.mapper.ProtocolEventsPerSec = cfg.ProtocolEventsPerSec
		s.cores = append(s.cores, c)
	}
	s.wg.Add(cfg.Writers)
	for range cfg.Writers {
		go s.writer()
	}
	go s.ticker()
	return s
}

func withDefaults(c Config) Config {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	defDur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	if len(c.Addr) == 0 {
		c.Addr = []string{"127.0.0.1:9000"}
	}
	if c.Database == "" {
		c.Database = "omniel"
	}
	if c.Username == "" {
		c.Username = "default"
	}
	def(&c.Cores, 1)
	def(&c.BatchRows, 50000)
	def(&c.Writers, 2)
	def(&c.QueueBatches, max(4*c.Writers, c.Cores*len(schema.Tables)))
	defDur(&c.FlushInterval, time.Second)
	defDur(&c.MaxBlock, 10*time.Millisecond)
	defDur(&c.PairTimeout, time.Minute)
	defDur(&c.CloseTimeout, 30*time.Second)
	return c
}

func (s *Sink) core(i int) (*core, error) {
	if i < 0 || i >= s.cfg.Cores {
		return nil, fmt.Errorf("clickhouse: core %d outside 0..%d", i, s.cfg.Cores-1)
	}
	return s.cores[i], nil
}

// WriteEvent maps e into rows on the calling core.
func (s *Sink) WriteEvent(i int, e *shark.Event) error {
	c, err := s.core(i)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.seen = time.Now()
	c.mapper.Event(e)
	c.mu.Unlock()
	return nil
}

// WriteFlow stores a conn row.
func (s *Sink) WriteFlow(i int, f *pipeline.FlowRecord) error {
	c, err := s.core(i)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.mapper.Flow(f)
	c.mu.Unlock()
	return nil
}

// WriteAlert stores an alert. It is safe for concurrent use.
func (s *Sink) WriteAlert(a *detect.Alert) error {
	c := s.cores[s.cfg.Cores]
	c.mu.Lock()
	s.buffer(c, alertRow(a))
	c.mu.Unlock()
	return nil
}

// WriteAlerts inserts alerts at once, without a retry, and returns when
// ClickHouse has them. It skips those already stored under token.
func (s *Sink) WriteAlerts(ctx context.Context, token string, alerts []*detect.Alert) error {
	if len(alerts) == 0 {
		return nil
	}
	b := batch{rows: make([]schema.Row, len(alerts))}
	for i, a := range alerts {
		b.rows[i] = alertRow(a)
	}
	b.table = b.rows[0].Table()
	if err := s.send(ctx, b, token); err != nil {
		return err
	}
	s.rows.Add(uint64(len(b.rows)))
	s.batches.Add(1)
	return nil
}

func alertRow(a *detect.Alert) *schema.Alert {
	return &schema.Alert{
		Meta: schema.Meta{
			TS: time.Unix(0, a.TsNs).UTC(), CommunityID: a.CommunityID, Transport: a.Transport,
			SrcIP: addr(a.SrcIP), SrcPort: a.SrcPort, DstIP: addr(a.DstIP), DstPort: a.DstPort,
			Encapsulation: a.Encapsulation,
		},
		Source: a.Source, Type: a.Type, SignatureID: a.SignatureID, Signature: a.Signature,
		Category: a.Category, Severity: a.Severity, AppProto: a.AppProto, Action: a.Action, Detail: a.Detail,
		XFF: a.XFF,
	}
}

func addr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.IPv6Unspecified()
	}
	return a
}

// buffer runs under c.mu.
func (s *Sink) buffer(c *core, r schema.Row) {
	t := r.Table()
	if c.oldest.IsZero() {
		c.oldest = time.Now()
	}
	buf := append(c.bufs[t], r)
	if len(buf) < s.cfg.BatchRows {
		c.bufs[t] = buf
		return
	}
	delete(c.bufs, t)
	c.send(batch{t, buf})
}

func (s *Sink) enqueue(b batch) {
	select {
	case s.queue <- b:
		return
	default:
	}
	timer := time.NewTimer(s.cfg.MaxBlock)
	defer timer.Stop()
	select {
	case s.queue <- b:
	case <-timer.C:
		s.dropped.Add(uint64(len(b.rows)))
	}
}

// ticker flushes buffers older than FlushInterval and expires open rows of
// idle cores.
func (s *Sink) ticker() {
	t := time.NewTicker(max(time.Nanosecond, s.cfg.FlushInterval/4))
	defer t.Stop()
	defer close(s.idle)
	for {
		select {
		case <-s.stop:
			return
		case now := <-t.C:
			for _, c := range s.cores {
				c.mu.Lock()
				if idle := now.Sub(c.seen); !c.seen.IsZero() && idle > s.cfg.FlushInterval {
					c.mapper.Expire(c.mapper.Last().Add(idle))
				}
				if !c.oldest.IsZero() && now.Sub(c.oldest) >= s.cfg.FlushInterval {
					s.flush(c)
				}
				c.mu.Unlock()
			}
		}
	}
}

// flush runs under c.mu.
func (s *Sink) flush(c *core) {
	for t, buf := range c.bufs {
		delete(c.bufs, t)
		c.send(batch{t, buf})
	}
	c.oldest = time.Time{}
}

// writer inserts queued batches. Every core flushes all its tables at
// once, so it merges whatever else is queued for the same table up to
// BatchRows rows: when inserts are slow they grow instead of piling up.
func (s *Sink) writer() {
	defer s.wg.Done()
	for b := range s.queue {
		for _, b := range s.merge(b) {
			s.insert(b)
		}
	}
}

func (s *Sink) merge(first batch) []batch {
	out := []batch{first}
	at := map[string]int{first.table: 0}
	for {
		select {
		case b, ok := <-s.queue:
			if !ok {
				return out
			}
			if i, ok := at[b.table]; ok && len(out[i].rows)+len(b.rows) <= s.cfg.BatchRows {
				out[i].rows = append(out[i].rows, b.rows...)
				continue
			}
			at[b.table] = len(out)
			out = append(out, b)
		default:
			return out
		}
	}
}

// insert retries b under one deduplication token: a failed attempt may have
// been stored, and ClickHouse then skips the rows it already has.
func (s *Sink) insert(b batch) {
	id := make([]byte, 16)
	rand.Read(id)
	token := hex.EncodeToString(id)
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * time.Second):
			case <-s.ctx.Done():
			}
		}
		if err := s.send(s.ctx, b, token); err == nil {
			s.rows.Add(uint64(len(b.rows)))
			s.batches.Add(1)
			return
		}
	}
	s.failed.Add(uint64(len(b.rows)))
}

func (s *Sink) send(parent context.Context, b batch, token string) error {
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	ctx = ch.Context(ctx, ch.WithSettings(ch.Settings{"insert_deduplicate": 1, "insert_deduplication_token": token}))
	ib, err := s.prepare(ctx, parent, "INSERT INTO "+s.cfg.Database+"."+b.table)
	if err != nil {
		return err
	}
	for _, r := range b.rows {
		if err := ib.AppendStruct(r); err != nil {
			return errors.Join(err, ib.Abort())
		}
	}
	return ib.Send()
}

// prepare does not wait for the driver once parent is done, as when Close
// gives up: dials and handshakes ignore the context.
func (s *Sink) prepare(ctx, parent context.Context, query string) (driver.Batch, error) {
	type result struct {
		ib  driver.Batch
		err error
	}
	done := make(chan result, 1)
	go func() {
		ib, err := s.conn.PrepareBatch(ctx, query)
		done <- result{ib, err}
	}()
	select {
	case r := <-done:
		return r.ib, r.err
	case <-parent.Done():
		return nil, parent.Err()
	}
}

// Stats returns cumulative counters.
func (s *Sink) Stats() Stats {
	st := Stats{Rows: s.rows.Load(), Batches: s.batches.Load(), DroppedRows: s.dropped.Load(), FailedRows: s.failed.Load()}
	for _, c := range s.cores {
		c.mu.Lock()
		st.Unmapped += c.mapper.Unmapped
		st.Overflow += c.mapper.Overflow
		st.Undecoded += c.mapper.Undecoded
		st.Limited += c.mapper.Limited
		c.mu.Unlock()
	}
	return st
}

// Close emits open rows, flushes every buffer and waits for the writers.
// After CloseTimeout it gives up on the remaining rows and counts them as
// failed. Callers must have stopped writing.
func (s *Sink) Close() error {
	defer s.cancel()
	defer time.AfterFunc(s.cfg.CloseTimeout, s.cancel).Stop()
	close(s.stop)
	<-s.idle
	for _, c := range s.cores {
		c.mu.Lock()
		c.send = func(b batch) { s.queue <- b } // wait for the writers
		c.mapper.Close()
		s.flush(c)
		c.mu.Unlock()
	}
	close(s.queue)
	s.wg.Wait()
	return s.conn.Close()
}
