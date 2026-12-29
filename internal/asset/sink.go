package asset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
)

// SinkConfig configures the ClickHouse-backed inventory. Zero values take
// the defaults in brackets.
type SinkConfig struct {
	Config
	Addr          []string // native protocol endpoints [127.0.0.1:9000]
	Database      string   // [omniel]
	Username      string   // [default]
	Password      string
	TTLDays       int           // forget assets not seen for this long; 0 keeps them
	KeepTTL       bool          // leave existing tables' TTL alone and that of new ones pending, see SetPendingTTL
	FlushInterval time.Duration // [10s]
	CloseTimeout  time.Duration // longest Close keeps inserting [10s]
}

// Sink is a pipeline.EventSink and pipeline.PacketSink that flushes the
// collector into ClickHouse every FlushInterval.
type Sink struct {
	*Collector
	*Store
	interval     time.Duration
	closeTimeout time.Duration
	stop         chan struct{}
	wg           sync.WaitGroup
	closed       sync.Once
	failed       atomic.Uint64
	dropped      uint64 // Dropped() at the last flush

	ctx    context.Context // of every insert
	cancel context.CancelFunc
}

var (
	_ pipeline.EventSink  = (*Sink)(nil)
	_ pipeline.PacketSink = (*Sink)(nil)
)

// New connects, creates missing tables, sets their TTL and starts flushing.
func New(ctx context.Context, cfg SinkConfig) (*Sink, error) {
	if len(cfg.Addr) == 0 {
		cfg.Addr = []string{"127.0.0.1:9000"}
	}
	if cfg.Database == "" {
		cfg.Database = "omniel"
	}
	if cfg.Username == "" {
		cfg.Username = "default"
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 10 * time.Second
	}
	if cfg.CloseTimeout <= 0 {
		cfg.CloseTimeout = 10 * time.Second
	}
	conn, err := ch.Open(&ch.Options{
		Addr: cfg.Addr,
		Auth: ch.Auth{Database: "default", Username: cfg.Username, Password: cfg.Password},
	})
	if err != nil {
		return nil, err
	}
	ttlDays := cfg.TTLDays
	if cfg.KeepTTL {
		ttlDays = 0
	}
	for _, stmt := range DDL(cfg.Database, ttlDays) {
		if cfg.KeepTTL && strings.HasPrefix(stmt, "CREATE TABLE ") {
			stmt = clickhouse.PendingTTL(stmt)
		}
		if err := conn.Exec(ctx, stmt); err != nil {
			conn.Close()
			return nil, fmt.Errorf("asset tables: %w", err)
		}
	}
	if !cfg.KeepTTL {
		if err := setTTL(ctx, conn, cfg.Database, cfg.TTLDays); err != nil {
			conn.Close()
			return nil, fmt.Errorf("asset tables: %w", err)
		}
	}
	return start(cfg, conn), nil
}

// SetTTL forgets assets not seen for ttlDays; 0 keeps them.
func (s *Sink) SetTTL(ctx context.Context, ttlDays int) error {
	return setTTL(ctx, s.conn, s.db, ttlDays)
}

// SetPendingTTL is SetTTL for only the tables that KeepTTL left without one.
func (s *Sink) SetPendingTTL(ctx context.Context, ttlDays int) error {
	for _, t := range Tables {
		if err := clickhouse.SetPendingTTL(ctx, s.conn, s.db, t.Name, "last_seen", ttlDays); err != nil {
			return err
		}
	}
	return nil
}

func setTTL(ctx context.Context, conn driver.Conn, db string, ttlDays int) error {
	for _, t := range Tables {
		if err := clickhouse.SetTTL(ctx, conn, db, t.Name, "last_seen", ttlDays); err != nil {
			return err
		}
	}
	return nil
}

func start(cfg SinkConfig, conn driver.Conn) *Sink {
	s := &Sink{
		Collector:    NewCollector(cfg.Config),
		Store:        &Store{conn: conn, db: cfg.Database},
		interval:     cfg.FlushInterval,
		closeTimeout: cfg.CloseTimeout,
		stop:         make(chan struct{}),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(1)
	go s.run()
	return s
}

func (s *Sink) run() {
	defer s.wg.Done()
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.Flush()
		}
	}
}

// Flush inserts everything collected since the last flush. A failed
// insert is logged and counted; the delta is lost, later deltas still
// carry the hosts that stay active.
func (s *Sink) Flush() {
	if d := s.Dropped(); d != s.dropped {
		slog.Warn("asset buffers full, updates dropped (raise assets.max_hosts_per_core)", "dropped", d-s.dropped)
		s.dropped = d
	}
	hosts, svcs := s.Drain()
	subs := s.DrainSubDevices()
	if len(hosts) == 0 && len(svcs) == 0 && len(subs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	if err := s.await(func() error { return s.insert(ctx, hosts, svcs) }); err != nil {
		s.failed.Add(uint64(len(hosts) + len(svcs)))
		slog.Warn("asset flush failed", "hosts", len(hosts), "services", len(svcs), "err", err)
	}
	if err := s.await(func() error { return s.insertSubDevices(ctx, subs) }); err != nil {
		s.failed.Add(uint64(len(subs)))
		slog.Warn("asset flush failed", "subdevices", len(subs), "err", err)
	}
}

// await runs insert but does not wait for it once Close gives up: dials and
// handshakes of the driver ignore the context.
func (s *Sink) await(insert func() error) error {
	done := make(chan error, 1)
	go func() { done <- insert() }()
	select {
	case err := <-done:
		return err
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

// Failed counts host and service rows lost to failed inserts.
func (s *Sink) Failed() uint64 { return s.failed.Load() }

// Close flushes what is left and closes the connection, also for queries.
// After CloseTimeout, which covers a flush under way too, it gives up on the
// remaining rows. It reports rows it could not write. Callers must have
// stopped writing. Later calls do nothing.
func (s *Sink) Close() (err error) {
	s.closed.Do(func() {
		defer s.cancel()
		defer time.AfterFunc(s.closeTimeout, s.cancel).Stop()
		failed := s.Failed()
		close(s.stop)
		s.wg.Wait()
		s.Flush()
		if lost := s.Failed() - failed; lost > 0 {
			err = fmt.Errorf("assets: %d rows not written", lost)
		}
		err = errors.Join(err, s.conn.Close())
	})
	return err
}
