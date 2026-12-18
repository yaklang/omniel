package asset

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"

	"github.com/yaklang/omniel/internal/pipeline"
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
	FlushInterval time.Duration // [10s]
}

// Sink is a pipeline.EventSink and pipeline.PacketSink that flushes the
// collector into ClickHouse every FlushInterval.
type Sink struct {
	*Collector
	*Store
	interval time.Duration
	stop     chan struct{}
	wg       sync.WaitGroup
	closed   sync.Once
	failed   atomic.Uint64
	dropped  uint64 // Dropped() at the last flush
}

var (
	_ pipeline.EventSink  = (*Sink)(nil)
	_ pipeline.PacketSink = (*Sink)(nil)
)

// New connects, creates missing tables and starts flushing.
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
	conn, err := ch.Open(&ch.Options{
		Addr: cfg.Addr,
		Auth: ch.Auth{Database: "default", Username: cfg.Username, Password: cfg.Password},
	})
	if err != nil {
		return nil, err
	}
	for _, stmt := range DDL(cfg.Database, cfg.TTLDays) {
		if err := conn.Exec(ctx, stmt); err != nil {
			conn.Close()
			return nil, fmt.Errorf("asset tables: %w", err)
		}
	}
	s := &Sink{
		Collector: NewCollector(cfg.Config),
		Store:     &Store{conn: conn, db: cfg.Database},
		interval:  cfg.FlushInterval,
		stop:      make(chan struct{}),
	}
	s.wg.Add(1)
	go s.run()
	return s, nil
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
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := s.insert(ctx, hosts, svcs); err != nil {
		s.failed.Add(uint64(len(hosts) + len(svcs)))
		slog.Warn("asset flush failed", "hosts", len(hosts), "services", len(svcs), "err", err)
	}
	if err := s.insertSubDevices(ctx, subs); err != nil {
		s.failed.Add(uint64(len(subs)))
		slog.Warn("asset flush failed", "subdevices", len(subs), "err", err)
	}
}

// Failed counts host and service rows lost to failed inserts.
func (s *Sink) Failed() uint64 { return s.failed.Load() }

// Close flushes what is left and closes the connection, also for queries.
// Callers must have stopped writing. Later calls do nothing.
func (s *Sink) Close() (err error) {
	s.closed.Do(func() {
		close(s.stop)
		s.wg.Wait()
		s.Flush()
		err = s.conn.Close()
	})
	return err
}
