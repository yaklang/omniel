package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/asset"
	"github.com/yaklang/omniel/internal/auth"
	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/debugvars"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/intel"
	"github.com/yaklang/omniel/internal/notify"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/platform"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
	"github.com/yaklang/omniel/web"
)

const (
	startTimeout    = 15 * time.Second
	shutdownTimeout = 10 * time.Second
	statsInterval   = time.Second
	statsLogEvery   = 60 // samples
	eveRetry        = 10 * time.Second
	ttlRetry        = time.Minute
)

// node holds everything opened at startup; close releases whatever is set.
type node struct {
	cfg      Config
	pcaps    *pcapstore.Store
	ch       *clickhouse.Sink
	alerts   detect.AlertSink
	notifier *notify.Dispatcher
	events   eventFanout
	store    *api.ClickHouseStore
	ln       net.Listener
	engine   *capture.Engine
	intel    *intel.Engine
	feed     *intel.PlatformFeed
	auth     *auth.Service
	rules    *ruleSwitch
	mgr      *managed
	assets   *asset.Sink
	files    *fileNode
}

func run(ctx context.Context, cfg Config) error {
	mgr, cfg, err := joinManager(ctx, cfg)
	if err != nil {
		return fmt.Errorf("manager: %w", err)
	}
	n, err := openNode(ctx, mgr, cfg, (*node).open)
	if err != nil {
		return err
	}
	cfg = n.cfg
	slog.Info("omniel started", "interface", cfg.Capture.Interface, "cores", cfg.Capture.Cores,
		"fanout_id", cfg.Capture.FanoutID, "pcap_dir", cfg.PCAP.Dir, "pcap_max", cfg.PCAP.MaxSize,
		"clickhouse", cfg.ClickHouse.Addr, "listen", n.ln.Addr().String(), "eve", cfg.Detect.Eve)
	err = n.serve(ctx)
	return errors.Join(err, n.close())
}

// openNode opens a node with cfg or, on a managed probe that cannot capture
// with it, with the first fallback that opens.
func openNode(ctx context.Context, mgr *managed, cfg Config, open func(*node, context.Context) error) (*node, error) {
	var errs []error
	for {
		n := &node{cfg: cfg, mgr: mgr}
		err := open(n, ctx)
		if err == nil {
			if mgr != nil {
				mgr.opened()
			}
			return n, nil
		}
		errs = append(errs, err, n.close())
		if mgr == nil || ctx.Err() != nil {
			return nil, errors.Join(errs...)
		}
		next, ok := mgr.rollbackStart(err)
		if !ok {
			return nil, errors.Join(errs...)
		}
		slog.Error("config failed to open, retrying with a fallback",
			"interface", cfg.Capture.Interface, "fallback_interface", next.Capture.Interface, "fallback_version", mgr.boot.Version, "err", err)
		cfg = next
	}
}

// open checks the environment and opens every component. Capture opens
// last: its rings fill as soon as they exist.
func (n *node) open(ctx context.Context) error {
	cfg := n.cfg
	if err := checkInterface(cfg.Capture.Interface); err != nil {
		return &captureStartError{err}
	}
	if err := checkWritable(cfg.PCAP.Dir); err != nil {
		return fmt.Errorf("pcap.dir: %w", err)
	}
	if cfg.Detect.Eve != "" && cfg.Detect.Checkpoint != "" {
		if err := checkWritable(filepath.Dir(cfg.Detect.Checkpoint)); err != nil {
			return fmt.Errorf("detect.eve_checkpoint: %w", err)
		}
	}
	if _, err := os.Stat(cfg.Detect.Eve); cfg.Detect.Eve != "" && err != nil {
		slog.Warn("eve.json not readable yet, waiting for Suricata", "path", cfg.Detect.Eve, "err", err)
	}

	var err error
	openStore := pcapstore.Open
	if n.mgr != nil {
		openStore = pcapstore.OpenKeeping // see trimStored
	}
	n.pcaps, err = openStore(pcapstore.Config{
		Dir:           cfg.PCAP.Dir,
		Cores:         cfg.Capture.Cores,
		BlockDuration: cfg.PCAP.BlockDuration,
		BlockBytes:    int64(cfg.PCAP.BlockSize),
		MaxBytes:      int64(cfg.PCAP.MaxSize),
	})
	if err != nil {
		return fmt.Errorf("pcap store %s: %w", cfg.PCAP.Dir, err)
	}

	ch := cfg.ClickHouse
	n.ch, err = clickhouse.New(ctx, clickhouse.Config{
		Addr:          ch.Addr,
		Database:      ch.Database,
		Username:      ch.Username,
		Password:      ch.Password,
		TTLDays:       ch.TTLDays,
		KeepTTL:       n.keepTTL(),
		Cores:         cfg.Capture.Cores,
		BatchRows:     ch.BatchRows,
		FlushInterval: ch.FlushInterval,
		Writers:       ch.Writers,
		StartTimeout:  startTimeout,

		ProtocolEventsPerSec: ch.ProtocolEventsPerSec,
	})
	if err != nil {
		return fmt.Errorf("clickhouse %v (clickhouse.addr): %w", ch.Addr, err)
	}
	startCtx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	n.alerts = n.ch
	if len(cfg.Notify.Channels) > 0 {
		n.notifier, err = notify.New(cfg.Notify)
		if err != nil {
			return fmt.Errorf("notify: %w", err)
		}
		n.alerts = notify.TeeSink(n.ch, n.notifier)
	}
	n.rules = newRuleSwitch(n.alerts, cfg.Detect.Rules)
	n.events = eventFanout{n.ch, n.rules}
	if err := n.openAssets(startCtx); err != nil {
		return err
	}
	n.store, err = api.NewClickHouseStore(api.ClickHouseConfig{
		Endpoint: ch.HTTP,
		Username: ch.Username,
		Password: ch.Password,
		Schema:   api.ClickHouseSchema{Database: ch.Database},
	})
	if err == nil {
		err = n.store.Health(startCtx)
	}
	if err != nil {
		return fmt.Errorf("clickhouse %s (clickhouse.http): %w", ch.HTTP, err)
	}

	if n.auth, err = auth.Open(cfg.Auth); err != nil {
		return err
	}
	n.ln, err = net.Listen("tcp", cfg.API.Listen)
	if err != nil {
		return fmt.Errorf("api.listen: %w", err)
	}
	n.ln = n.auth.Listener(n.ln)

	n.intel, err = intel.New(cfg.Intel, n.alerts)
	if err != nil {
		return err
	}
	n.feed = n.intel.AttachPlatform()
	n.events = append(n.events, n.intel)
	if err := n.openFiles(startCtx); err != nil {
		return err
	}

	c := cfg.Capture
	n.engine, err = capture.Open(capture.Config{
		Interface:    c.Interface,
		Cores:        c.Cores,
		FanoutID:     c.FanoutID,
		BlockSize:    int(c.RingBlock),
		Blocks:       c.RingBlocks,
		BlockTimeout: c.BlockTimeout,
		Promisc:      c.Promisc,
		BPF:          c.BPF,
		Options: capture.Options{
			Packets:    n.packets(),
			Events:     n.events,
			Reassembly: pcaputil.TCPReassemblyOptions{MaxFlows: perCore(c.MaxTCPFlows, c.Cores), IdleTimeout: c.TCPIdle},
			FlowLimits: pcaputil.FlowRecordLimits{MaxFlows: perCore(c.MaxFlows, c.Cores), IdleTimeout: c.FlowIdle},
			Shark:      n.fileOptions(),
		},
	})
	if err != nil {
		return &captureStartError{captureError(c, err)}
	}
	return n.settleTTL(ctx)
}

// captureStartError is a failure to open caused by the capture settings.
type captureStartError struct{ err error }

func (e *captureStartError) Error() string { return e.err.Error() }
func (e *captureStartError) Unwrap() error { return e.err }

// captureError adds the likely cause to an error from capture.Open.
func captureError(c CaptureConfig, err error) error {
	switch {
	case errors.Is(err, syscall.EPERM):
		return fmt.Errorf("capture %s: %w (needs CAP_NET_RAW, and CAP_NET_ADMIN for promisc)", c.Interface, err)
	case errors.Is(err, capture.ErrFanout) && errors.Is(err, syscall.EINVAL):
		return fmt.Errorf("capture %s: %w (fanout_id %d may be in use on another interface or with other settings)", c.Interface, err, c.FanoutID)
	case errors.Is(err, capture.ErrFanout) && errors.Is(err, syscall.ENOSPC):
		return fmt.Errorf("capture %s: %w (a fanout group holds at most %d sockets; another capture may share fanout_id %d)", c.Interface, err, capture.MaxCores, c.FanoutID)
	}
	return fmt.Errorf("capture %s: %w", c.Interface, err)
}

// serve runs until ctx is done or a component fails, then stops capture
// (which flushes every analyzer into the sinks), the eve reader and the API.
func (n *node) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu    sync.Mutex
		first error
	)
	fail := func(what string, err error) {
		if err != nil && !errors.Is(err, context.Canceled) {
			mu.Lock()
			if first == nil {
				first = fmt.Errorf("%s: %w", what, err)
			}
			mu.Unlock()
		}
		cancel()
	}

	stats := newLiveStats(n.engine)
	capDone := make(chan struct{})
	go func() {
		defer close(capDone)
		fail("capture", n.engine.Run(ctx))
	}()

	webFS, err := web.DistFS()
	if err != nil {
		slog.Warn("web UI unavailable", "err", err)
		webFS = nil
	}
	app := api.NewServer(api.ServerConfig{ManagedProbe: n.mgr != nil, Store: n.store, PCAP: n.pcaps, Stats: stats, WebFS: webFS, Assets: n.assetAPI(), Files: n.filesAPI()})
	var handler http.Handler
	var bg sync.WaitGroup
	var eve *detect.EveReader
	if n.cfg.Detect.Eve != "" {
		eve = &detect.EveReader{Path: n.cfg.Detect.Eve, Checkpoint: n.cfg.Detect.Checkpoint, Sink: n.alerts}
	}
	if n.mgr == nil {
		link := platform.New(n.cfg.Auth.Dir, buildVersion(), n.cfg.Auth.TLS != auth.TLSOff, n.store, n.feed, nil)
		if eve != nil {
			link.AlertsUntil = eve.CaughtUp
		}
		handler = link.Handler(n.auth, app)
		bg.Add(1)
		go func() { defer bg.Done(); link.Run(ctx) }()
	} else {
		handler = n.auth.Handler(app)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if n.cfg.API.DebugListen != "" {
		dbg := &http.Server{
			Addr: n.cfg.API.DebugListen,
			Handler: debugvars.Handler(http.NotFoundHandler(), map[string]func() any{
				"capture":    func() any { return n.engine.Stats() },
				"clickhouse": func() any { return n.ch.Stats() },
				"files":      func() any { return n.files.stats() },
			}),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := dbg.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				slog.Warn("debug listener", "err", err)
			}
		}()
		defer dbg.Close()
	}
	go func() {
		if err := srv.Serve(n.ln); !errors.Is(err, http.ErrServerClosed) {
			fail("api", err)
		}
	}()

	if n.intel != nil {
		bg.Add(1)
		go func() {
			defer bg.Done()
			n.intel.Run(ctx)
		}()
	}
	if eve != nil {
		bg.Add(1)
		go func() {
			defer bg.Done()
			followEve(ctx, eve)
		}()
	}
	bg.Add(1)
	go func() {
		defer bg.Done()
		n.sampleStats(ctx, stats)
	}()
	if n.mgr != nil {
		bg.Add(1)
		go func() {
			defer bg.Done()
			n.trimStored(ctx)
		}()
		bg.Add(1)
		go func() {
			defer bg.Done()
			n.applyTTL(ctx)
		}()
		n.mgr.n = n
		n.mgr.eve = eve
		bg.Add(1)
		go func() {
			defer bg.Done()
			n.mgr.agent.Run(ctx, n.mgr)
		}()
	}

	<-ctx.Done()
	slog.Info("stopping capture")
	<-capDone
	bg.Wait()
	shutCtx, done := context.WithTimeout(context.Background(), shutdownTimeout)
	defer done()
	if err := srv.Shutdown(shutCtx); err != nil {
		slog.Warn("api shutdown", "err", err)
	}
	return first
}

// trimStored applies the size limits to the packets and files a managed probe
// had stored before this start. Opening leaves them alone because the start
// may still fail or fall back to another configuration, and the local fallback
// never removes them for limits smaller than those they were stored under.
func (n *node) trimStored(ctx context.Context) {
	if n.cfg.KeepStored {
		return
	}
	if err := n.pcaps.Trim(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("pcap store over its size limit", "dir", n.cfg.PCAP.Dir, "err", err)
	}
	if n.files == nil || n.files.vault == nil {
		return
	}
	if err := n.files.vault.Trim(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("file vault over its size limit", "dir", n.cfg.Files.Dir, "err", err)
	}
}

// keepTTL reports whether opening leaves the TTL of existing tables alone and
// that of new ones pending until capture opened. A managed probe may still
// fail to start or fall back to another configuration.
func (n *node) keepTTL() bool { return n.mgr != nil || n.cfg.ClickHouse.KeepTTL }

// settleTTL sets the TTL of the tables where it is pending, once capture
// opened and before anything is stored. Failing to is a failure to open, so a
// table whose TTL is pending never holds logs, and any configuration that
// opens can set its own there.
func (n *node) settleTTL(ctx context.Context) error {
	if !n.keepTTL() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := n.setTTL(ctx, n.cfg.ClickHouse.TTLDays, true); err != nil {
		return fmt.Errorf("clickhouse.ttl_days of new tables: %w", err)
	}
	return nil
}

// applyTTL sets clickhouse.ttl_days on the existing tables of a managed probe
// that started, retrying until ctx is done. The local fallback leaves them
// alone.
func (n *node) applyTTL(ctx context.Context) {
	if n.cfg.ClickHouse.KeepTTL {
		return
	}
	for {
		err := n.setTTL(ctx, n.cfg.ClickHouse.TTLDays, false)
		if err == nil || ctx.Err() != nil {
			return
		}
		slog.Error("clickhouse.ttl_days not applied, retrying", "ttl_days", n.cfg.ClickHouse.TTLDays, "err", err, "retry", ttlRetry)
		select {
		case <-ctx.Done():
			return
		case <-time.After(ttlRetry):
		}
	}
}

// setTTL sets the TTL of every table, or only where it is pending.
func (n *node) setTTL(ctx context.Context, days int, pendingOnly bool) error {
	type store interface {
		SetTTL(ctx context.Context, ttlDays int) error
		SetPendingTTL(ctx context.Context, ttlDays int) error
	}
	stores := []store{n.ch}
	if n.assets != nil {
		stores = append(stores, n.assets)
	}
	if n.files != nil {
		stores = append(stores, n.files.store)
	}
	var errs []error
	for _, s := range stores {
		if pendingOnly {
			errs = append(errs, s.SetPendingTTL(ctx, days))
		} else {
			errs = append(errs, s.SetTTL(ctx, days))
		}
	}
	return errors.Join(errs...)
}

// followEve restarts the reader after errors; alerts are delivered at least once.
func followEve(ctx context.Context, r *detect.EveReader) {
	for {
		err := r.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		slog.Error("eve reader failed, retrying", "path", r.Path, "err", err, "retry", eveRetry)
		select {
		case <-ctx.Done():
			return
		case <-time.After(eveRetry):
		}
	}
}

func (n *node) sampleStats(ctx context.Context, stats *liveStats) {
	t := time.NewTicker(statsInterval)
	defer t.Stop()
	var last capture.CoreStats
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cur := stats.sample(now)
			if i%statsLogEvery != 0 {
				continue
			}
			secs := float64(statsLogEvery) * statsInterval.Seconds()
			ch := n.ch.Stats()
			slog.Info("stats",
				"pps", int((cur.Packets-last.Packets)/uint64(secs)),
				"mbps", float64(cur.Bytes-last.Bytes)*8/1e6/secs,
				"drops", cur.Drops-last.Drops,
				"events", cur.Events-last.Events,
				"flows", cur.Flows-last.Flows,
				"feed_errors", cur.FeedErrors, "sink_errors", cur.SinkErrors,
				"ch_rows", ch.Rows, "ch_dropped", ch.DroppedRows, "ch_failed", ch.FailedRows)
			last = cur
		}
	}
}

// close flushes the sinks and the PCAP store. Capture must have stopped.
func (n *node) close() error {
	var errs []error
	// Sealing the PCAP blocks does not wait for ClickHouse.
	if n.pcaps != nil {
		errs = append(errs, n.pcaps.Close())
	}
	// Files alert through the ClickHouse sink: finish them first.
	if n.files != nil {
		errs = append(errs, n.files.recorder.Close())
	}
	if n.events != nil {
		slog.Info("flushing logs to ClickHouse")
		errs = append(errs, n.events.Close())
		st := n.ch.Stats()
		slog.Info("clickhouse closed", "rows", st.Rows, "dropped", st.DroppedRows, "failed", st.FailedRows)
	}
	if n.notifier != nil {
		errs = append(errs, n.notifier.Close())
		st := n.notifier.Stats()
		slog.Info("notifier closed", "sent", st.Sent, "failed", st.Failed, "deduped", st.Deduped, "rate_limited", st.RateLimited, "dropped", st.Dropped)
	}
	if n.files != nil {
		errs = append(errs, n.files.store.Close())
	}
	if n.ln != nil {
		n.ln.Close()
	}
	if n.auth != nil {
		errs = append(errs, n.auth.Close())
	}
	return errors.Join(errs...)
}

var interfaceByName = net.InterfaceByName

func checkInterface(name string) error {
	iface, err := interfaceByName(name)
	if err != nil {
		return fmt.Errorf("capture.interface %q: %w", name, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("capture.interface %q is down", name)
	}
	return nil
}

func checkWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".omniel-write-check-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

func perCore(total, cores int) int { return (total + cores - 1) / cores }
